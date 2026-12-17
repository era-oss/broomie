use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use broomie_monitor::{
    AlertSeverity, BandwidthCaptureMode, CausalEdgeKind, CausalForensicsInput, CausalNodeKind,
    LINKTYPE_RAW, MmdbReader, NetworkAnomalyDetector, NetworkAnomalyKind, PcapCaptureConfig,
    PcapWriter, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessSocketSummary,
    RemoteHostTraffic, ServicePortCatalog, build_causal_forensics_graph,
    build_causal_forensics_graph_from_input, build_flow_rollup_records_from_snapshot,
    build_network_timeline_summary, build_synthetic_ip_packet, detect_silent_focus_mode,
    discover_local_mmdb_paths, enrich_remote_host_traffic, enrich_socket_remote_endpoints,
    export_bandwidth_snapshot_to_pcap, inspect_pcap_bytes, inspect_pcap_file, lookup_merged,
    parse_bsd_win_arp, parse_ip_neigh, parse_linux_iw_link, parse_linux_proc_arp,
    parse_macos_airport, parse_macos_system_profiler_wifi, parse_nmcli_wifi,
    parse_windows_netsh_wlan,
};
use broomie_platform::{ProcessInfo, ProcessStatus};
use broomie_storage::{NetworkFlowRollupRecord, StorageDb};
use chrono::{Duration, Utc};
use rusqlite::Connection;
use tempfile::tempdir;

// --- Compact synthetic MMDB binary builder for integration tests ---

fn mmdb_ctrl(type_id: u16, len: usize, out: &mut Vec<u8>) {
    let (base, ext) = if type_id <= 7 {
        (type_id as u8, None)
    } else {
        (0u8, Some((type_id - 7) as u8))
    };
    let (size_bits, extra): (u8, Vec<u8>) = if len < 29 {
        (len as u8, Vec::new())
    } else if len < 285 {
        (29, vec![(len - 29) as u8])
    } else {
        let rem = (len - 285) as u16;
        (30, rem.to_be_bytes().to_vec())
    };
    out.push((base << 5) | size_bits);
    if let Some(e) = ext {
        out.push(e);
    }
    out.extend_from_slice(&extra);
}

fn mmdb_str(s: &str, out: &mut Vec<u8>) {
    mmdb_ctrl(2, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

fn mmdb_uint(type_id: u16, val: u64, out: &mut Vec<u8>) {
    let bytes = val.to_be_bytes();
    let nz = bytes.iter().position(|&b| b != 0).unwrap_or(8);
    let slice = &bytes[nz..];
    mmdb_ctrl(type_id, slice.len(), out);
    out.extend_from_slice(slice);
}

fn build_single_prefix_v6_mmdb(
    bits: &[bool],
    country_iso: &str,
    country_en: &str,
    asn: u32,
    asn_org: &str,
) -> Vec<u8> {
    let mut data = Vec::new();
    mmdb_ctrl(7, 3, &mut data);
    mmdb_str("country", &mut data);
    mmdb_ctrl(7, 2, &mut data);
    mmdb_str("iso_code", &mut data);
    mmdb_str(country_iso, &mut data);
    mmdb_str("names", &mut data);
    mmdb_ctrl(7, 1, &mut data);
    mmdb_str("en", &mut data);
    mmdb_str(country_en, &mut data);
    mmdb_str("autonomous_system_number", &mut data);
    mmdb_uint(6, u64::from(asn), &mut data);
    mmdb_str("autonomous_system_organization", &mut data);
    mmdb_str(asn_org, &mut data);

    let mut nodes: Vec<[u32; 2]> = vec![[u32::MAX, u32::MAX]];
    let mut cur = 0usize;
    for (idx, &bit) in bits.iter().enumerate() {
        let side = usize::from(bit);
        if idx + 1 == bits.len() {
            nodes[cur][side] = u32::MAX - 1; // data offset 0 sentinel
        } else {
            let next = nodes.len() as u32;
            nodes.push([u32::MAX, u32::MAX]);
            nodes[cur][side] = next;
            cur = next as usize;
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::new();
    for pair in &nodes {
        for &v in pair {
            let resolved = if v == u32::MAX {
                node_count
            } else if v == u32::MAX - 1 {
                node_count + 16
            } else {
                v
            };
            out.extend_from_slice(&resolved.to_be_bytes()); // 32-bit records
        }
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    mmdb_ctrl(7, 6, &mut out);
    mmdb_str("node_count", &mut out);
    mmdb_uint(6, u64::from(node_count), &mut out);
    mmdb_str("record_size", &mut out);
    mmdb_uint(5, 32, &mut out);
    mmdb_str("ip_version", &mut out);
    mmdb_uint(5, 6, &mut out);
    mmdb_str("database_type", &mut out);
    mmdb_str("GeoLite2-Test", &mut out);
    mmdb_str("binary_format_major_version", &mut out);
    mmdb_uint(5, 2, &mut out);
    mmdb_str("binary_format_minor_version", &mut out);
    mmdb_uint(5, 0, &mut out);
    out
}

#[test]
fn service_port_catalog_loads_over_6000_entries_under_2mb_and_supports_override() {
    let embedded = ServicePortCatalog::embedded().expect("embedded catalog");
    assert!(
        embedded.len() >= 6_000,
        "expected >= 6,000 entries, got {}",
        embedded.len()
    );
    assert!(embedded.embedded_bytes() < 2 * 1024 * 1024);
    assert_eq!(
        embedded.lookup(443, "tcp").map(|e| e.service.as_str()),
        Some("https")
    );
    assert_eq!(
        embedded.lookup(51820, "udp").map(|e| e.service.as_str()),
        Some("wireguard")
    );

    let dir = tempdir().expect("tempdir");
    let override_path = dir.path().join("services_ports.tsv");
    std::fs::write(
        &override_path,
        "port/proto\tservice\tcategory\tdescription\n44444/tcp\tmy-custom-rpc\tdev\tCustom RPC service\n",
    )
    .expect("write override");
    let merged = ServicePortCatalog::embedded_plus_override(Some(&override_path))
        .expect("load with override");
    let custom = merged
        .lookup(44444, "tcp")
        .expect("custom override entry present");
    assert_eq!(custom.service, "my-custom-rpc");
    assert_eq!(custom.category, "dev");
}

#[test]
fn mmdb_reader_looks_up_ipv4_ipv6_country_asn_and_enriches_network_endpoints() {
    let mut v4_bits = vec![false; 96];
    let ip_u32 = u32::from(Ipv4Addr::new(93, 184, 216, 0));
    for i in 0..24 {
        v4_bits.push(((ip_u32 >> (31 - i)) & 1) != 0);
    }
    let mmdb_bytes = build_single_prefix_v6_mmdb(&v4_bits, "DE", "Germany", 15133, "Edgecast Inc.");
    let reader = MmdbReader::from_bytes(mmdb_bytes).expect("parse synthetic mmdb");

    let info = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        .expect("93.184.216.34 found");
    assert_eq!(info.country_code.as_deref(), Some("DE"));
    assert_eq!(info.country_name.as_deref(), Some("Germany"));
    assert_eq!(info.asn, Some(15133));
    assert_eq!(info.asn_org.as_deref(), Some("Edgecast Inc."));

    // IPv6 prefix test
    let v6_addr: Ipv6Addr = "2001:db8::".parse().expect("v6");
    let v6_u128 = u128::from(v6_addr);
    let v6_bits: Vec<bool> = (0..32).map(|i| ((v6_u128 >> (127 - i)) & 1) != 0).collect();
    let v6_mmdb = build_single_prefix_v6_mmdb(&v6_bits, "JP", "Japan", 64512, "DocNet");
    let v6_reader = MmdbReader::from_bytes(v6_mmdb).expect("parse v6 mmdb");
    let merged = lookup_merged(
        Some(&v6_reader),
        Some(&reader),
        "2001:db8::1".parse().expect("ip"),
    )
    .expect("merged v6");
    assert_eq!(merged.country_code.as_deref(), Some("JP"));

    // Local discovery with empty dir returns (None, None) with zero network calls.
    let empty_dir = tempdir().expect("tempdir");
    assert_eq!(discover_local_mmdb_paths(empty_dir.path()), (None, None));

    // Integration with `network.rs` enrichment helpers.
    let catalog = ServicePortCatalog::embedded().expect("catalog");
    let host = RemoteHostTraffic {
        remote_host: "93.184.216.34".to_string(),
        remote_port: Some(443),
        rx_bytes: 2048,
        tx_bytes: 512,
        rx_bytes_per_sec: 1024,
        tx_bytes_per_sec: 256,
        connections: 1,
    };
    let enriched = enrich_remote_host_traffic(&host, Some(&catalog), Some(&reader), Some(&reader));
    assert_eq!(enriched.service_name.as_deref(), Some("https"));
    assert_eq!(enriched.country_code.as_deref(), Some("DE"));
    assert_eq!(enriched.asn, Some(15133));

    let sock_summary = ProcessSocketSummary {
        pid: 42,
        process_name: "curl".to_string(),
        tcp_established: 1,
        tcp_listen: 0,
        udp_sockets: 0,
        local_ports: vec![55000],
        remote_endpoints: vec!["93.184.216.34:443".to_string()],
        enriched_remotes: Vec::new(),
    };
    let sock_enriched =
        enrich_socket_remote_endpoints(&sock_summary, Some(&catalog), Some(&reader), Some(&reader));
    assert_eq!(sock_enriched.len(), 1);
    assert_eq!(sock_enriched[0].service_name.as_deref(), Some("https"));
    assert_eq!(sock_enriched[0].country_code.as_deref(), Some("DE"));
}

#[test]
fn pcap_writer_and_bandwidth_export_enforce_bounds_and_roundtrip() {
    let dir = tempdir().expect("tempdir");
    let pcap_path = dir.path().join("capture.pcap");

    let snap = ProcessBandwidthSnapshot {
        captured_at: Utc::now(),
        capture_mode: BandwidthCaptureMode::KernelZeroDriver,
        fallback_note: None,
        total_rx_bytes_per_sec: 4096,
        total_tx_bytes_per_sec: 1024,
        processes: vec![ProcessBandwidthEntry {
            pid: 500,
            process_name: "cargo".to_string(),
            rx_bytes_total: 10_000,
            tx_bytes_total: 2_000,
            rx_bytes_per_sec: 4096,
            tx_bytes_per_sec: 1024,
            active_sockets: 2,
            top_hosts: vec![
                RemoteHostTraffic {
                    remote_host: "1.1.1.1".to_string(),
                    remote_port: Some(443),
                    rx_bytes: 5_000,
                    tx_bytes: 1_000,
                    rx_bytes_per_sec: 2048,
                    tx_bytes_per_sec: 512,
                    connections: 1,
                },
                RemoteHostTraffic {
                    remote_host: "2606:4700:4700::1111".to_string(),
                    remote_port: Some(443),
                    rx_bytes: 5_000,
                    tx_bytes: 1_000,
                    rx_bytes_per_sec: 2048,
                    tx_bytes_per_sec: 512,
                    connections: 1,
                },
                RemoteHostTraffic {
                    remote_host: "8.8.8.8".to_string(),
                    remote_port: Some(53),
                    rx_bytes: 100,
                    tx_bytes: 100,
                    rx_bytes_per_sec: 10,
                    tx_bytes_per_sec: 10,
                    connections: 1,
                },
            ],
        }],
        top_remote_hosts: Vec::new(),
    };

    let report = export_bandwidth_snapshot_to_pcap(
        &snap,
        &pcap_path,
        &PcapCaptureConfig {
            max_packets: 2,
            max_bytes: 64 * 1024,
        },
    )
    .expect("export pcap");
    assert_eq!(report.magic, "0xa1b2c3d4");
    assert_eq!(report.linktype, LINKTYPE_RAW);
    assert_eq!(report.packet_count, 2);
    assert!(report.truncated);

    let re_inspected = inspect_pcap_file(&pcap_path, 10).expect("inspect file");
    assert_eq!(re_inspected.packet_count, 2);
    assert_eq!(re_inspected.packets[0].dst_ip.as_deref(), Some("1.1.1.1"));
    assert_eq!(re_inspected.packets[0].dst_port, Some(443));
    assert_eq!(
        re_inspected.packets[1].dst_ip.as_deref(),
        Some("2606:4700:4700::1111")
    );

    // Direct UDP IPv4 roundtrip check.
    let udp_pkt = build_synthetic_ip_packet(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        53000,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        53,
        true,
        b"dns",
    );
    let mut mem = Vec::new();
    let mut pw = PcapWriter::new(&mut mem, PcapCaptureConfig::default(), LINKTYPE_RAW).unwrap();
    assert!(pw.write_packet(Utc::now(), &udp_pkt).unwrap());
    pw.flush().unwrap();
    let parsed = inspect_pcap_bytes(&mem, 10).unwrap();
    assert_eq!(parsed.packets[0].protocol.as_deref(), Some("udp"));
    assert_eq!(parsed.packets[0].dst_port, Some(53));
}

#[test]
fn network_time_machine_rollups_causal_spikes_and_v10_fallback() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("telemetry.db");
    let storage = StorageDb::open(&db_path).expect("open v11 db");

    let now = Utc::now();
    let records = vec![
        NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: (now - Duration::hours(2)).timestamp_millis(),
            bucket_secs: 60,
            pid: 1001,
            process_name: "cargo".to_string(),
            app_group: "exe:cargo".to_string(),
            remote_ip: "104.16.0.1".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: Some(13335),
            asn_org: Some("Cloudflare".to_string()),
            country_code: Some("US".to_string()),
            service_name: Some("https".to_string()),
            rx_bytes: 25_000_000,
            tx_bytes: 1_000_000,
        },
        NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: (now - Duration::days(6)).timestamp_millis(),
            bucket_secs: 60,
            pid: 1002,
            process_name: "ollama".to_string(),
            app_group: "systemd:ollama.service".to_string(),
            remote_ip: "151.101.1.1".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: Some(54113),
            asn_org: Some("Fastly".to_string()),
            country_code: Some("DE".to_string()),
            service_name: Some("https".to_string()),
            rx_bytes: 50_000_000,
            tx_bytes: 2_000_000,
        },
    ];
    let inserted = storage
        .insert_network_flow_rollups_batch(&records)
        .expect("insert rollups");
    assert_eq!(inserted, 2);

    // 7d summary includes both buckets.
    let report_7d =
        build_network_timeline_summary(&storage, 24 * 7, 3600, None, None).expect("7d report");
    assert_eq!(report_7d.total_rx_bytes, 75_000_000);
    assert_eq!(report_7d.total_tx_bytes, 3_000_000);
    assert_eq!(report_7d.buckets.len(), 2);
    assert_eq!(report_7d.top_apps[0].app_group, "systemd:ollama.service");
    assert_eq!(report_7d.top_countries[0].country_code, "DE");

    // Country filter works cleanly.
    let report_us =
        build_network_timeline_summary(&storage, 24 * 30, 3600, None, Some("US")).expect("US");
    assert_eq!(report_us.total_rx_bytes, 25_000_000);
    assert_eq!(report_us.top_asns[0].asn, Some(13335));

    // Causal Forensics connects network_flow_rollups spikes into nodes, edges, and spikes.
    let graph = build_causal_forensics_graph(Some(&storage), None, None, 24 * 7)
        .expect("causal forensics with rollups");
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.kind == CausalNodeKind::RemoteHost && n.label == "151.101.1.1")
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::DownloadedFrom)
    );
    assert!(!graph.spikes.is_empty());
    assert!(graph.spikes.iter().any(|s| s.network_rx_bytes_per_sec > 0));

    // Pure input causal forensics test with rollup spike.
    let pure = build_causal_forensics_graph_from_input(&CausalForensicsInput {
        now,
        window_hours: 24,
        network_rollups: vec![records[0].clone()],
        ..Default::default()
    });
    assert!(
        pure.edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::DownloadedFrom)
    );
    assert!(!pure.spikes.is_empty());

    // Helper converts bandwidth snapshot into rollup records.
    let catalog = ServicePortCatalog::embedded().expect("catalog");
    let snap = ProcessBandwidthSnapshot {
        captured_at: now,
        capture_mode: BandwidthCaptureMode::KernelZeroDriver,
        fallback_note: None,
        total_rx_bytes_per_sec: 1000,
        total_tx_bytes_per_sec: 200,
        processes: vec![ProcessBandwidthEntry {
            pid: 1001,
            process_name: "cargo".to_string(),
            rx_bytes_total: 60_000,
            tx_bytes_total: 12_000,
            rx_bytes_per_sec: 1000,
            tx_bytes_per_sec: 200,
            active_sockets: 1,
            top_hosts: vec![RemoteHostTraffic {
                remote_host: "104.16.0.1".to_string(),
                remote_port: Some(443),
                rx_bytes: 60_000,
                tx_bytes: 12_000,
                rx_bytes_per_sec: 1000,
                tx_bytes_per_sec: 200,
                connections: 1,
            }],
        }],
        top_remote_hosts: Vec::new(),
    };
    let mut app_map = HashMap::new();
    app_map.insert(1001, "exe:cargo".to_string());
    let built =
        build_flow_rollup_records_from_snapshot(&snap, 60, &app_map, Some(&catalog), None, None);
    assert_eq!(built.len(), 1);
    assert_eq!(built[0].service_name.as_deref(), Some("https"));
    assert_eq!(built[0].rx_bytes, 60_000);

    // V5-V10 read-only fallback: DB lacking `network_flow_rollups` returns empty cleanly.
    let v10_path = dir.path().join("legacy_v10.db");
    {
        let conn = Connection::open(&v10_path).expect("create legacy db");
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations (version, applied_at) VALUES (10, '2026-01-01');
             CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, session_id TEXT, timestamp_ms INTEGER, cleaner_id TEXT, path TEXT, size_bytes INTEGER, deletion_mode TEXT, risk_level TEXT, outcome TEXT, error_msg TEXT);",
        )
        .expect("init legacy v10 schema");
    }
    let ro_v10 = StorageDb::open_read_only(&v10_path)
        .expect("open legacy read-only")
        .expect("legacy db exists");
    let empty_report = build_network_timeline_summary(&ro_v10, 24, 300, None, None)
        .expect("v10 fallback must succeed with empty report");
    assert_eq!(empty_report.record_count, 0);
    assert!(empty_report.buckets.is_empty());
}

#[test]
fn network_anomalies_detect_first_seen_evil_twin_lan_and_silent_mode() {
    let now = Utc::now();
    let mk_proc = |pid: u32, name: &str, exe: &str| ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: Some(PathBuf::from(exe)),
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent: 1.0,
        memory_bytes: 1024,
        written_bytes: 0,
        start_time_secs: 10,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    };

    // Silent / Focus Mode triggers on manual toggle or presentation/meeting process.
    assert!(detect_silent_focus_mode(&[], true));
    assert!(!detect_silent_focus_mode(
        &[mk_proc(1, "cargo", "/usr/bin/cargo")],
        false
    ));
    assert!(detect_silent_focus_mode(
        &[mk_proc(2, "obs", "/usr/bin/obs")],
        false
    ));

    let mut detector = NetworkAnomalyDetector::new();

    // 1. First-Seen Binary Outbound (tick 0 seeds baseline, tick 1 detects new binary).
    let procs0 = vec![mk_proc(10, "curl", "/usr/bin/curl")];
    let socks0 = vec![ProcessSocketSummary {
        pid: 10,
        process_name: "curl".to_string(),
        tcp_established: 1,
        tcp_listen: 0,
        udp_sockets: 0,
        local_ports: vec![50000],
        remote_endpoints: vec!["1.1.1.1:443".to_string()],
        enriched_remotes: Vec::new(),
    }];
    assert!(
        detector
            .detect_first_seen_binaries(&procs0, &socks0, false, now)
            .is_empty()
    );

    let procs1 = vec![
        mk_proc(10, "curl", "/usr/bin/curl"),
        mk_proc(20, "mystery-updater", "/tmp/mystery-updater"),
    ];
    let socks1 = vec![
        socks0[0].clone(),
        ProcessSocketSummary {
            pid: 20,
            process_name: "mystery-updater".to_string(),
            tcp_established: 1,
            tcp_listen: 0,
            udp_sockets: 0,
            local_ports: vec![50001],
            remote_endpoints: vec!["203.0.113.99:8443".to_string()],
            enriched_remotes: Vec::new(),
        },
    ];
    let bin_alerts = detector.detect_first_seen_binaries(&procs1, &socks1, true, now);
    assert_eq!(bin_alerts.len(), 1);
    assert_eq!(
        bin_alerts[0].kind,
        NetworkAnomalyKind::FirstSeenBinaryOutbound
    );
    assert!(bin_alerts[0].suppressed_by_silent_mode);

    // 2. Wi-Fi Evil-Twin / Security Downgrade across Linux/macOS/Windows parsers.
    let nmcli_clean = "yes:CafeNet:11\\:22\\:33\\:44\\:55\\:66:WPA2:80\n";
    let obs_clean = parse_nmcli_wifi(nmcli_clean);
    assert!(
        detector
            .evaluate_wifi_observations(&obs_clean, false, now)
            .is_empty()
    );

    let nmcli_evil = "yes:CafeNet:11\\:22\\:33\\:44\\:55\\:66:WPA2:80\nno:CafeNet:aa\\:bb\\:cc\\:dd\\:ee\\:ff:--:95\n";
    let obs_evil = parse_nmcli_wifi(nmcli_evil);
    let wifi_alerts = detector.evaluate_wifi_observations(&obs_evil, false, now);
    assert_eq!(wifi_alerts.len(), 1);
    assert_eq!(
        wifi_alerts[0].kind,
        NetworkAnomalyKind::WifiEvilTwinOrDowngrade
    );
    assert_eq!(wifi_alerts[0].severity, AlertSeverity::Critical);
    assert_eq!(wifi_alerts[0].ssid.as_deref(), Some("CafeNet"));

    // Security downgrade on connected Windows/macOS/Linux interface.
    let win_strong = parse_windows_netsh_wlan(
        "    Name : Wi-Fi\n    State : connected\n    SSID : Lab\n    BSSID : 00:11:22:33:44:55\n    Authentication : WPA3-Personal\n",
    )
    .expect("win strong");
    assert!(
        detector
            .evaluate_wifi_observations(&[win_strong], false, now)
            .is_empty()
    );
    let mac_weak = parse_macos_airport(
        "     SSID: Lab\n     BSSID: 66:77:88:99:aa:bb\n     link auth: none\n     agrCtlRSSI: -35\n",
    )
    .expect("mac weak");
    let downgrade_alerts = detector.evaluate_wifi_observations(&[mac_weak], false, now);
    assert_eq!(downgrade_alerts.len(), 1);
    assert_eq!(
        downgrade_alerts[0].kind,
        NetworkAnomalyKind::WifiEvilTwinOrDowngrade
    );
    let mac_sp = parse_macos_system_profiler_wifi(
        &serde_json::json!({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_connected",
                    "spairport_current_network_information": {
                        "_name": "Lab",
                        "spairport_security_mode": "spairport_security_mode_none"
                    }
                }]
            }]
        })
        .to_string(),
    );
    assert_eq!(mac_sp.len(), 1);
    assert!(
        !detector
            .evaluate_wifi_observations(&mac_sp, false, now)
            .is_empty()
    );
    assert!(parse_linux_iw_link("Connected to 00:11:22:33:44:55\n\tSSID: Lab\n").is_some());

    // 3. New LAN Device detection across ARP / ip neigh / BSD-Windows parsers.
    let arp0 = parse_linux_proc_arp(
        "IP address HW type Flags HW address Mask Device\n192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * eth0\n",
    );
    assert!(
        detector
            .evaluate_lan_neighbors(&arp0, false, now)
            .is_empty()
    );

    let mut arp1 = parse_ip_neigh("192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n");
    arp1.extend(parse_bsd_win_arp(
        "? (192.168.1.77) at de:ad:be:ef:00:01 on en0 ifscope [ethernet]\n",
    ));
    let lan_alerts = detector.evaluate_lan_neighbors(&arp1, false, now);
    assert_eq!(lan_alerts.len(), 1);
    assert_eq!(lan_alerts[0].kind, NetworkAnomalyKind::NewLanDevice);
    assert_eq!(lan_alerts[0].mac_addr.as_deref(), Some("de:ad:be:ef:00:01"));
}
