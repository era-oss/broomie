#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use broomie_monitor::{
    BluetoothBatteryDevice, EcmpProbeConfig, HardwareHealthSnapshot, MAX_PROMETHEUS_REQUEST_BYTES,
    PrometheusMetricsSnapshot, SmartHealthGrade, SmartPredictiveReport, SmartProtocol,
    build_smart_story_report, normalize_prometheus_bind, probe_ssd_trim_and_benchmark,
    render_prometheus_metrics, render_rma_pdf_bytes, serve_prometheus_metrics_on_listener,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

#[test]
fn challenger_v14_ecmp_config_validation_probes() {
    for good in ["8.8.8.8", "::1", "2001:db8::1", "edge-gw.homelab.local"] {
        let cfg = EcmpProbeConfig {
            target: good.to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "expected valid ECMP target '{good}' to pass"
        );
    }

    // Reject option/flag injection, shell metachars, newlines, traversal, and URI colons/brackets.
    for bad in [
        "",
        "-oProxyCommand=id",
        "--help",
        "1.1.1.1;id",
        "1.1.1.1$(whoami)",
        "$(whoami)",
        "`id`",
        "1.1.1.1`whoami`",
        "1.1.1.1\nid",
        "1.1.1.1\r\nid",
        "../etc/passwd",
        "a..b",
        "..",
        "[::1]",
        "ssh://user@host:/path",
        "host:0",
        "1.1.1.1\0id",
    ] {
        let cfg = EcmpProbeConfig {
            target: bad.to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "EcmpProbeConfig::validate must reject hostile target: {bad:?}"
        );
    }

    // Bounds on max_hops, flows, timeout_ms.
    for (hops, flows, timeout) in [
        (0, 4, 1000),
        (65, 4, 1000),
        (16, 0, 1000),
        (16, 17, 1000),
        (16, 4, 49),
        (16, 4, 30_001),
    ] {
        let cfg = EcmpProbeConfig {
            target: "8.8.8.8".to_string(),
            max_hops: hops,
            flows,
            timeout_ms: timeout,
        };
        assert!(cfg.validate().is_err());
    }
}

#[test]
fn challenger_v14_prometheus_bind_normalization_and_label_escaping() {
    assert_eq!(
        normalize_prometheus_bind(":9100").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100)
    );
    assert_eq!(
        normalize_prometheus_bind("9100").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100)
    );
    assert_eq!(
        normalize_prometheus_bind("localhost:9100").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100)
    );
    assert_eq!(
        normalize_prometheus_bind("[::1]:9100").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9100)
    );
    for bad in ["", "   ", ":65536", "0.0.0.0", "127.0.0.1:9100\nevil", "-1"] {
        assert!(
            normalize_prometheus_bind(bad).is_err(),
            "expected normalize_prometheus_bind({bad:?}) to fail"
        );
    }

    // Verify newline/quote/backslash escaping prevents OpenMetrics line injection.
    let snap = PrometheusMetricsSnapshot {
        hardware: Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: Vec::new(),
            bluetooth_batteries: vec![BluetoothBatteryDevice {
                name: "Mouse\"\nbroomie_fake_metric 999".to_string(),
                address: Some("AA:BB:CC:DD:EE:FF".to_string()),
                kind: "mouse\\test".to_string(),
                battery_percent: Some(77),
                charging: Some(false),
                source: "upower".to_string(),
                ..Default::default()
            }],
        }),
        ..Default::default()
    };
    let rendered = render_prometheus_metrics(&snap);
    assert!(!rendered.contains("\nbroomie_fake_metric 999"));
    assert!(rendered.contains("Mouse\\\"\\nbroomie_fake_metric 999"));
}

async fn send_raw_http_bytes(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    String::from_utf8_lossy(&resp).into_owned()
}

#[test]
fn challenger_v14_prometheus_http_hardening_8kib_boundaries_and_shutdown() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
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

        // 1. GET /metrics and GET /metrics?query -> 200 OK
        let r_ok = send_raw_http_bytes(
            addr,
            b"GET /metrics?format=openmetrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(r_ok.starts_with("HTTP/1.1 200 OK\r\n"), "{r_ok}");

        // 2. GET /other -> 404
        let r_404 =
            send_raw_http_bytes(addr, b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(r_404.starts_with("HTTP/1.1 404 Not Found\r\n"), "{r_404}");

        // 3. POST /metrics -> 405
        let r_405 =
            send_raw_http_bytes(addr, b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            r_405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{r_405}"
        );

        // 4. Exact 8192-byte request succeeds (<= 8 KiB); 8193-byte request fails with 431.
        let prefix = b"GET /metrics HTTP/1.1\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let exact_pad = MAX_PROMETHEUS_REQUEST_BYTES - prefix.len() - suffix.len();
        let mut exact_req = Vec::with_capacity(MAX_PROMETHEUS_REQUEST_BYTES);
        exact_req.extend_from_slice(prefix);
        exact_req.extend(std::iter::repeat_n(b'B', exact_pad));
        exact_req.extend_from_slice(suffix);
        assert_eq!(exact_req.len(), MAX_PROMETHEUS_REQUEST_BYTES);
        let r_exact = send_raw_http_bytes(addr, &exact_req).await;
        assert!(r_exact.starts_with("HTTP/1.1 200 OK\r\n"), "{r_exact}");

        let mut over_req = Vec::with_capacity(MAX_PROMETHEUS_REQUEST_BYTES + 1);
        over_req.extend_from_slice(prefix);
        over_req.extend(std::iter::repeat_n(b'C', exact_pad + 1));
        over_req.extend_from_slice(suffix);
        assert_eq!(over_req.len(), MAX_PROMETHEUS_REQUEST_BYTES + 1);
        let r_over = send_raw_http_bytes(addr, &over_req).await;
        assert!(
            r_over.starts_with("HTTP/1.1 431 "),
            "expected 431 on 8193B request, got: {r_over}"
        );

        // 5. Chunked streaming > 8 KiB (drip 1024-byte chunks without header terminator) -> 431 without OOM.
        let mut stream = TcpStream::connect(addr).await.expect("connect chunked");
        let mut resp = Vec::new();
        for _ in 0..10 {
            if stream.write_all(&[b'X'; 1024]).await.is_err() {
                break;
            }
            drop(stream.flush().await);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(stream.read_to_end(&mut resp).await);
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(
            resp_s.is_empty() || resp_s.starts_with("HTTP/1.1 431 "),
            "unexpected chunked overflow response: {resp_s}"
        );

        // 6. Clean cancellation shutdown.
        cancel.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("shutdown within 2s")
            .expect("join");
        assert!(joined.is_ok());
    });
}

#[test]
fn challenger_v14_ssd_benchmark_refuses_failing_and_warning_drives_and_symlinks() {
    let tmp = TempDir::new().expect("tempdir");
    let bench_dir = tmp.path().join("bench");
    std::fs::create_dir_all(&bench_dir).expect("mkdir");

    for grade in [SmartHealthGrade::Failing, SmartHealthGrade::Warning] {
        let rep = probe_ssd_trim_and_benchmark("/dev/sda", grade, Some(&bench_dir))
            .expect("refusal returns report with skipped_reason");
        assert!(rep.sequential_read_mb_per_sec.is_none());
        assert!(rep.sequential_write_mb_per_sec.is_none());
        assert!(
            rep.benchmark_skipped_reason
                .as_deref()
                .is_some_and(|s| s.contains("Refused scratch benchmark writes")),
            "expected skipped reason for {grade:?}, got: {rep:?}"
        );
        // Zero scratch files written into bench_dir.
        assert_eq!(std::fs::read_dir(&bench_dir).unwrap().count(), 0);
    }

    #[cfg(unix)]
    {
        let link_dir = tmp.path().join("bench_forbidden_link");
        std::os::unix::fs::symlink("/etc", &link_dir).expect("symlink");
        assert!(
            probe_ssd_trim_and_benchmark("/dev/sda", SmartHealthGrade::Healthy, Some(&link_dir))
                .is_err(),
            "symlink benchmark_dir targeting protected /etc must be rejected"
        );
    }
}

#[test]
fn challenger_v14_rma_pdf_has_valid_header_xref_byte_offsets_and_eof() {
    let mut reports = Vec::new();
    for i in 0..4 {
        reports.push(SmartPredictiveReport {
            device_id: format!("/dev/nvme{i}n1"),
            model: format!("SSD (Model \\ #{i})"),
            protocol: SmartProtocol::Nvme,
            grade: if i == 0 {
                SmartHealthGrade::Failing
            } else {
                SmartHealthGrade::Warning
            },
            temperature_c: Some(61),
            wear_percent: Some(92),
            power_on_hours: Some(15_000),
            data_units_written_tb: Some(420.5),
            nvme_media_errors: Some(12),
            reasons: vec![
                "Media errors (12) detected (critical)".to_string(),
                "Rated endurance 92% used".to_string(),
            ],
            recommend_image_first: true,
            ..Default::default()
        });
    }
    let stories: Vec<_> = reports.iter().map(build_smart_story_report).collect();
    let pdf = render_rma_pdf_bytes(&stories);
    let pdf_str = String::from_utf8(pdf.clone()).expect("ASCII PDF 1.4");

    assert!(pdf.starts_with(b"%PDF-1.4\n"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    assert!(pdf_str.contains("/Type /Catalog"));
    assert!(pdf_str.contains("/BaseFont /Helvetica"));

    // Parse startxref and verify every xref entry points to the exact `<id> 0 obj\n` offset!
    let startxref_pos = pdf_str.rfind("startxref\n").expect("startxref");
    let after_startxref = &pdf_str[startxref_pos + "startxref\n".len()..];
    let xref_off: usize = after_startxref
        .lines()
        .next()
        .expect("xref offset line")
        .trim()
        .parse()
        .expect("numeric startxref");
    assert!(
        pdf[xref_off..].starts_with(b"xref\n"),
        "startxref {xref_off} does not point to 'xref\\n'"
    );

    let xref_section = &pdf_str[xref_off..startxref_pos];
    let mut obj_lines = xref_section.lines().skip(2); // skip "xref" and "0 N"
    let free_line = obj_lines.next().expect("free obj 0");
    assert_eq!(free_line, "0000000000 65535 f ");

    for (idx, line) in obj_lines.enumerate() {
        if line == "trailer" {
            break;
        }
        let obj_id = idx + 1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "malformed xref row: {line:?}");
        assert_eq!(parts[1], "00000");
        assert_eq!(parts[2], "n");
        let off: usize = parts[0].parse().expect("object offset");
        let expected_hdr = format!("{obj_id} 0 obj\n");
        assert!(
            pdf_str[off..].starts_with(&expected_hdr),
            "xref object {obj_id} at offset {off} did not start with {expected_hdr:?}"
        );
    }
}
