//! Milestone 6 (`v1.0.0 GA`) — `broomie-monitor` Security & Safety Audit Probes.
//!
//! Verifies:
//! 1. `EcmpProbeConfig::validate` rejects leading `-`, whitespace, and shell metacharacters
//!    as well as out-of-range hop/flow/timeout values.
//! 2. `normalize_prometheus_bind` normalizes `:9100` / `9100` / `localhost:9100` strictly to
//!    `127.0.0.1:9100` (never `0.0.0.0` implicitly).
//! 3. Live HTTP `/metrics` server returns `200 OK` on `GET /metrics`, `404 Not Found` on other
//!    paths, `405 Method Not Allowed` on `POST`, `431` on oversized requests, and shuts down
//!    cleanly on `CancellationToken`.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use broomie_monitor::{
    EcmpProbeConfig, MAX_PROMETHEUS_REQUEST_BYTES, PrometheusMetricsSnapshot,
    normalize_prometheus_bind, serve_prometheus_metrics_on_listener,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn v100_ecmp_probe_config_rejects_injection_whitespace_and_metachars() {
    for good in ["8.8.8.8", "::1", "2001:db8::1", "gw.homelab.local"] {
        let cfg = EcmpProbeConfig {
            target: good.to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "expected valid ECMP target {good:?} to pass"
        );
    }

    let hostile = [
        "",
        "-oProxyCommand=id",
        "--help",
        "-n",
        "8.8.8.8 -p 22",
        "8.8.8.8\tid",
        "8.8.8.8;id",
        "8.8.8.8|cat",
        "8.8.8.8&id",
        "8.8.8.8$(whoami)",
        "$(whoami)",
        "`id`",
        "8.8.8.8`id`",
        "8.8.8.8\nid",
        "8.8.8.8\r\nid",
        "8.8.8.8\0evil",
        "../etc/passwd",
        "..",
        "[::1]",
        "ssh://user@host:/path",
    ];
    for bad in hostile {
        let cfg = EcmpProbeConfig {
            target: bad.to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "EcmpProbeConfig::validate must reject {bad:?}"
        );
    }

    for (max_hops, flows, timeout_ms) in [
        (0, 4, 1000),
        (65, 4, 1000),
        (16, 0, 1000),
        (16, 17, 1000),
        (16, 4, 49),
        (16, 4, 30_001),
    ] {
        let cfg = EcmpProbeConfig {
            target: "8.8.8.8".to_string(),
            max_hops,
            flows,
            timeout_ms,
        };
        assert!(
            cfg.validate().is_err(),
            "out-of-bounds ECMP config must fail validation"
        );
    }
}

#[test]
fn v100_prometheus_bind_normalization_defaults_to_localhost() -> TestResult {
    let expected_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100);
    assert_eq!(normalize_prometheus_bind(":9100")?, expected_v4);
    assert_eq!(normalize_prometheus_bind("9100")?, expected_v4);
    assert_eq!(normalize_prometheus_bind("localhost:9100")?, expected_v4);
    assert_eq!(
        normalize_prometheus_bind("[::1]:9100")?,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9100)
    );

    for bad in [
        "",
        "   ",
        ":65536",
        "0.0.0.0",
        "127.0.0.1:9100\nevil",
        "-1",
        "not-a-bind",
    ] {
        assert!(
            normalize_prometheus_bind(bad).is_err(),
            "normalize_prometheus_bind({bad:?}) must fail"
        );
    }

    Ok(())
}

async fn send_http_request(addr: SocketAddr, req: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(req).await?;
    stream.flush().await?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[test]
fn v100_prometheus_http_metrics_methods_and_clean_cancellation_shutdown() -> TestResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();

        let server_task = tokio::spawn(async move {
            serve_prometheus_metrics_on_listener(
                listener,
                PrometheusMetricsSnapshot::default,
                server_cancel,
            )
            .await
        });

        let ok_resp =
            send_http_request(addr, b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await?;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp}");

        let healthz_resp =
            send_http_request(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await?;
        assert!(
            healthz_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "{healthz_resp}"
        );

        let not_found_resp =
            send_http_request(addr, b"GET /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await?;
        assert!(
            not_found_resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{not_found_resp}"
        );

        let method_not_allowed_resp = send_http_request(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        )
        .await?;
        assert!(
            method_not_allowed_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{method_not_allowed_resp}"
        );

        let prefix = b"GET /metrics HTTP/1.1\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = MAX_PROMETHEUS_REQUEST_BYTES - prefix.len() - suffix.len() + 1;
        let mut over_req = Vec::with_capacity(MAX_PROMETHEUS_REQUEST_BYTES + 1);
        over_req.extend_from_slice(prefix);
        over_req.extend(std::iter::repeat_n(b'A', pad_len));
        over_req.extend_from_slice(suffix);
        let over_resp = send_http_request(addr, &over_req).await?;
        assert!(over_resp.starts_with("HTTP/1.1 431 "), "{over_resp}");

        cancel.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(2), server_task).await??;
        assert!(joined.is_ok());
        Ok::<(), Box<dyn Error>>(())
    })?;

    Ok(())
}
