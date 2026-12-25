#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use broomie_monitor::{
    AgentUsageReport, BluetoothBatteryDevice, DeepSensorsSnapshot, DiskSmartHealth, DiskStats,
    EcmpHopFlowSample, EcmpProbeConfig, EcmpProbeRunner, EcmpTracerouteReport,
    HardwareHealthSnapshot, HarnessUsageSummary, HealthGrade, MonitorError, NpuTelemetry,
    PrometheusMetricsSnapshot, ResourceSnapshot, SmartHealthGrade, SmartPredictiveReport,
    SmartProtocol, SystemEcmpProbeRunner, SystemHealthScore, UsageTokenTotals,
    aggregate_ecmp_report, normalize_prometheus_bind, parse_mtr_output,
    parse_paris_traceroute_output, parse_traceroute_output, parse_tracert_output,
    render_prometheus_metrics, run_ecmp_traceroute_with_runner,
    serve_prometheus_metrics_on_listener,
};
use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

fn sample_prometheus_snapshot() -> PrometheusMetricsSnapshot {
    let now = Utc::now();
    PrometheusMetricsSnapshot {
        resources: Some(ResourceSnapshot {
            captured_at: now,
            cpu_total_percent: 37.5,
            cpu_per_core: vec![30.0, 45.0],
            load_avg: [1.25, 1.10, 0.95],
            mem_total_bytes: 32 * 1024 * 1024 * 1024,
            mem_used_bytes: 16 * 1024 * 1024 * 1024,
            mem_available_bytes: 16 * 1024 * 1024 * 1024,
            swap_total_bytes: 8 * 1024 * 1024 * 1024,
            swap_used_bytes: 512 * 1024 * 1024,
            net_rx_bytes_per_sec: 125_000.0,
            net_tx_bytes_per_sec: 42_500.0,
            net_total_rx_bytes: 9_876_543_210,
            net_total_tx_bytes: 1_234_567_890,
            disks: vec![DiskStats {
                name: "/dev/nvme0n1p2".to_string(),
                mount_point: PathBuf::from("/"),
                total_bytes: 1_000_000_000_000,
                available_bytes: 420_000_000_000,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
            }],
            top_processes: Vec::new(),
            process_energy: Vec::new(),
            cpu_temp_celsius: Some(54.5),
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        }),
        hardware: Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0".to_string(),
                model: Some("Samsung 990 PRO".to_string()),
                wear_percent_used: Some(4),
                temperature_celsius: Some(39.0),
                power_on_hours: Some(1200),
                data_units_written_tb: Some(14.5),
                healthy: Some(true),
                detail: "Healthy".to_string(),
            }],
            bluetooth_batteries: vec![BluetoothBatteryDevice {
                name: "Keychron \"K2\"".to_string(),
                address: Some("AA:BB:CC:DD:EE:FF".to_string()),
                kind: "keyboard".to_string(),
                battery_percent: Some(82),
                charging: Some(false),
                source: "upower".to_string(),
                ..Default::default()
            }],
        }),
        smart_reports: vec![SmartPredictiveReport {
            device_id: "/dev/nvme0".to_string(),
            model: "Samsung 990 PRO".to_string(),
            protocol: SmartProtocol::Nvme,
            grade: SmartHealthGrade::Healthy,
            temperature_c: Some(40),
            wear_percent: Some(5),
            ..Default::default()
        }],
        sensors: Some(DeepSensorsSnapshot {
            captured_at: now,
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: Vec::new(),
            npu: Some(NpuTelemetry {
                available: true,
                vendor: Some("AMD".to_string()),
                model: Some("Ryzen AI XDNA".to_string()),
                driver: Some("amdxdna".to_string()),
                utilization_percent: Some(22.5),
                power_watts: Some(4.75),
                memory_used_bytes: None,
                note: None,
            }),
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: broomie_monitor::ThermalThrottleState::Unknown,
            fanless_hint: false,
        }),
        agent_usage: Some(AgentUsageReport {
            totals: UsageTokenTotals {
                input_tokens: 100_000,
                output_tokens: 25_000,
                cache_create_tokens: 10_000,
                cache_read_tokens: 500_000,
                total_tokens: 635_000,
                prompt_cache_hit_ratio_pct: 81.9,
                estimated_usd: 4.321,
            },
            by_harness: vec![HarnessUsageSummary {
                harness_id: "claude".to_string(),
                totals: UsageTokenTotals {
                    total_tokens: 635_000,
                    estimated_usd: 4.321,
                    ..Default::default()
                },
                file_count: 3,
                last_activity_at: Some(now),
            }],
            ..Default::default()
        }),
        health_score: Some(SystemHealthScore {
            score: 94,
            grade: HealthGrade::Healthy,
            factors: Vec::new(),
            warnings: Vec::new(),
            backup_readiness: None,
        }),
    }
}

#[test]
fn prometheus_bind_normalization_defaults_to_loopback_never_unspecified() {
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
    assert_eq!(
        normalize_prometheus_bind("0.0.0.0:9100").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9100)
    );

    for bad in ["", "   ", "abc", ":99999", "*:9100", "host:9100"] {
        assert!(
            normalize_prometheus_bind(bad).is_err(),
            "expected invalid bind '{bad}' to fail"
        );
    }
}

#[test]
fn renders_openmetrics_text_gauges_for_all_required_subsystems() {
    let rendered = render_prometheus_metrics(&sample_prometheus_snapshot());

    for expected in [
        "# TYPE broomie_cpu_usage_percent gauge",
        "broomie_cpu_usage_percent 37.500",
        "broomie_memory_total_bytes ",
        "broomie_memory_available_bytes ",
        "broomie_swap_used_bytes ",
        "broomie_disk_available_bytes{device=\"/dev/nvme0n1p2\",mount=\"/\"} 420000000000",
        "broomie_smart_temperature_celsius{device=\"/dev/nvme0\",model=\"Samsung 990 PRO\"} 40.00",
        "broomie_smart_wear_percent{device=\"/dev/nvme0\",model=\"Samsung 990 PRO\"} 5",
        "broomie_npu_utilization_percent{vendor=\"AMD\",model=\"Ryzen AI XDNA\",driver=\"amdxdna\"} 22.50",
        "broomie_agent_tokens_total{kind=\"all\"} 635000",
        "broomie_agent_estimated_usd_total 4.321000",
        "broomie_network_rx_bytes_per_sec 125000.00",
        "broomie_network_tx_bytes_per_sec 42500.00",
        "broomie_bluetooth_battery_percent{name=\"Keychron \\\"K2\\\"\",address=\"AA:BB:CC:DD:EE:FF\",kind=\"keyboard\",source=\"upower\"} 82",
        "broomie_health_score 94",
    ] {
        assert!(
            rendered.contains(expected),
            "missing expected metric fragment '{expected}' in:\n{rendered}"
        );
    }
    assert!(rendered.ends_with("# EOF\n"));
}

async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    String::from_utf8_lossy(&resp).into_owned()
}

#[test]
fn live_localhost_prometheus_server_serves_metrics_404_405_and_shuts_down() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current-thread runtime");
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();

        let server_task = tokio::spawn(async move {
            serve_prometheus_metrics_on_listener(
                listener,
                sample_prometheus_snapshot,
                server_cancel,
            )
            .await
        });

        // 1. GET /metrics -> 200 OK OpenMetrics text
        let ok_resp = send_raw_http(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp}");
        assert!(
            ok_resp.contains("application/openmetrics-text"),
            "{ok_resp}"
        );
        assert!(ok_resp.contains("broomie_health_score 94"), "{ok_resp}");

        // 2. HEAD /metrics -> 200 OK with no body
        let head_resp = send_raw_http(
            addr,
            b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(head_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{head_resp}");
        let (_, head_body) = head_resp.split_once("\r\n\r\n").expect("http separator");
        assert!(head_body.is_empty(), "HEAD must not emit body");

        // 3. GET /healthz & /readyz -> 200 OK; GET /other -> 404 Not Found
        let healthz_resp = send_raw_http(
            addr,
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            healthz_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "{healthz_resp}"
        );
        let readyz_resp = send_raw_http(
            addr,
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            readyz_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "{readyz_resp}"
        );
        let not_found_resp = send_raw_http(
            addr,
            b"GET /unknown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            not_found_resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{not_found_resp}"
        );

        // 4. POST /metrics -> 405 Method Not Allowed
        let method_resp = send_raw_http(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            method_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{method_resp}"
        );

        // 5. Oversized > 8 KiB request -> 431
        let mut big_req = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        big_req.extend(std::iter::repeat_n(b'A', 9000));
        big_req.extend_from_slice(b"\r\n\r\n");
        let big_resp = send_raw_http(addr, &big_req).await;
        assert!(
            big_resp.starts_with("HTTP/1.1 431 "),
            "expected 431 for >8 KiB request, got: {big_resp}"
        );

        // 6. Clean cancellation shutdown
        cancel.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server shutdown within 2s")
            .expect("task join");
        assert!(joined.is_ok());
    });
}

struct MockEcmpRunner {
    samples: Vec<EcmpHopFlowSample>,
}

impl EcmpProbeRunner for MockEcmpRunner {
    fn run_probe(&self, config: &EcmpProbeConfig) -> Result<EcmpTracerouteReport, MonitorError> {
        Ok(aggregate_ecmp_report(
            &config.target,
            "mock",
            &self.samples,
            Vec::new(),
        ))
    }
}

#[test]
fn ecmp_config_rejects_flag_and_shell_injection() {
    for good in ["8.8.8.8", "2001:4860:4860::8888", "core-gw.homelab.lan"] {
        let cfg = EcmpProbeConfig {
            target: good.to_string(),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok(), "expected '{good}' to validate");
    }

    for bad in [
        "",
        "-n",
        "-oProxyCommand=evil",
        "8.8.8.8;id",
        "8.8.8.8 | cat",
        "8.8.8.8 $(id)",
        "8.8.8.8\nid",
        "8.8.8.8 1.1.1.1",
        "../etc/passwd",
    ] {
        let cfg = EcmpProbeConfig {
            target: bad.to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "expected invalid ECMP target '{bad}' to be rejected"
        );
    }

    let bad_hops = EcmpProbeConfig {
        target: "8.8.8.8".to_string(),
        max_hops: 0,
        ..Default::default()
    };
    assert!(bad_hops.validate().is_err());

    let bad_flows = EcmpProbeConfig {
        target: "8.8.8.8".to_string(),
        flows: 0,
        ..Default::default()
    };
    assert!(bad_flows.validate().is_err());
}

#[test]
fn parses_paris_traceroute_traceroute_mtr_tracert_and_detects_divergent_ecmp_paths() {
    // 1. Multi-responder inline paris-traceroute output showing ECMP split at hop 2.
    let paris_out = "\
traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  10.0.0.1 (10.0.0.1)  0.400 ms  0.450 ms  0.500 ms
 2  192.0.2.1 (192.0.2.1)  2.100 ms  192.0.2.2 (192.0.2.2)  2.400 ms  192.0.2.1 (192.0.2.1)  2.200 ms
 3  [AS15169] 8.8.8.8 (8.8.8.8)  8.000 ms  8.200 ms  8.100 ms
";
    let paris_samples = parse_paris_traceroute_output(paris_out);
    let report = aggregate_ecmp_report("8.8.8.8", "paris-traceroute", &paris_samples, Vec::new());
    assert!(report.ecmp_detected);
    assert_eq!(report.distinct_path_count, 2);
    assert_eq!(report.divergent_hops, vec![2]);
    assert_eq!(report.flows_probed, 3);
    let hop2 = report.hops.iter().find(|h| h.hop_ttl == 2).unwrap();
    assert!(hop2.is_divergent);
    assert_eq!(
        hop2.responders,
        vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()]
    );
    assert!((hop2.min_rtt_ms.unwrap() - 2.1).abs() < 1e-6);
    assert!((hop2.max_rtt_ms.unwrap() - 2.4).abs() < 1e-6);
    let hop3 = report.hops.iter().find(|h| h.hop_ttl == 3).unwrap();
    assert_eq!(hop3.asns, vec!["AS15169".to_string()]);

    // 2. Concatenated single-probe traceroute runs across 2 flows with different hop 2 routers.
    let tr_out = "\
traceroute to 1.1.1.1 (1.1.1.1), 30 hops max
 1  10.0.0.1  0.4 ms
 2  198.51.100.10  3.2 ms
 3  1.1.1.1  9.1 ms
traceroute to 1.1.1.1 (1.1.1.1), 30 hops max
 1  10.0.0.1  0.5 ms
 2  198.51.100.20  3.6 ms
 3  1.1.1.1  9.4 ms
";
    let tr_samples = parse_traceroute_output(tr_out);
    let tr_report = aggregate_ecmp_report("1.1.1.1", "traceroute", &tr_samples, Vec::new());
    assert!(tr_report.ecmp_detected);
    assert_eq!(tr_report.distinct_path_count, 2);
    assert_eq!(tr_report.divergent_hops, vec![2]);

    // 3. `mtr -r` output with ECMP continuation line (`|-- 198.51.100.2`).
    let mtr_out = "\
Start: 2026-01-01T00:00:00+0000
HOST: homelab                     Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 10.0.0.1                   0.0%    10    0.4   0.5   0.3   0.8   0.1
  2.|-- 198.51.100.1               0.0%    10    4.1   4.2   3.9   4.8   0.2
    |-- 198.51.100.2
  3.|-- 1.1.1.1                    0.0%    10    9.5   9.6   9.2  10.1   0.3
";
    let mtr_samples = parse_mtr_output(mtr_out);
    let mtr_report = aggregate_ecmp_report("1.1.1.1", "mtr", &mtr_samples, Vec::new());
    assert!(mtr_report.ecmp_detected);
    assert_eq!(mtr_report.divergent_hops, vec![2]);

    // 4. Windows `tracert` single-path output with `<1 ms` and timeout `*`.
    let tracert_out = "\
Tracing route to dns.google [8.8.8.8]
over a maximum of 30 hops:

  1    <1 ms     1 ms     1 ms  router.local [192.168.1.1]
  2     *        *        *     Request timed out.
  3    11 ms    12 ms    11 ms  8.8.8.8

Trace complete.
";
    let tracert_samples = parse_tracert_output(tracert_out);
    let tracert_report = aggregate_ecmp_report("8.8.8.8", "tracert", &tracert_samples, Vec::new());
    assert!(!tracert_report.ecmp_detected);
    assert_eq!(tracert_report.distinct_path_count, 1);
    assert_eq!(tracert_report.hops.len(), 3);
    assert_eq!(tracert_report.hops[1].lost_flows, 3);

    // 5. Injectable runner validates config and returns report.
    let cfg = EcmpProbeConfig {
        target: "8.8.8.8".to_string(),
        max_hops: 16,
        flows: 2,
        timeout_ms: 500,
    };
    let runner = MockEcmpRunner {
        samples: paris_samples,
    };
    let via_runner = run_ecmp_traceroute_with_runner(&cfg, &runner).expect("runner ok");
    assert!(via_runner.ecmp_detected);

    // 6. System runner on loopback validates and executes cleanly without crashing.
    let local_cfg = EcmpProbeConfig {
        target: "127.0.0.1".to_string(),
        max_hops: 2,
        flows: 2,
        timeout_ms: 200,
    };
    let sys_runner = SystemEcmpProbeRunner;
    let sys_res = run_ecmp_traceroute_with_runner(&local_cfg, &sys_runner);
    assert!(
        sys_res.is_ok(),
        "loopback ECMP probe should succeed: {sys_res:?}"
    );
}
