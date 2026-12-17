use std::path::PathBuf;
use std::time::Instant;

use broomie_monitor::{
    BatteryHealth, BluetoothBatteryDevice, DiskSmartHealth, DiskStats, EnergyImpactTier,
    HardwareHealthSnapshot, HealthGrade, ProcSocketEntry, ProcessEnergyInput, ProcessSocketSummary,
    ResourceSnapshot, SocketProtocol, SocketState, TopProcessEntry, compute_health_score,
    compute_health_score_with_hardware, compute_process_energy_impacts, parse_linux_battery_values,
    parse_linux_upower_bluetooth_batteries, parse_lsof_network_output,
    parse_macos_bluetooth_batteries_json, parse_macos_ioreg_battery, parse_nvme_smart_json,
    parse_proc_net_table, parse_smartctl_json, parse_windows_bluetooth_batteries_json,
    parse_windows_netstat_ano, sample_hardware_health, sample_process_network_connections,
    sample_process_network_connections_with_processes,
};
use broomie_platform::{
    MockProcessBackend, PlatformError, ProcessInfo, ProcessInspector, SysProcessBackend,
};
use chrono::Utc;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: f64 = 1024.0 * 1024.0;

fn base_healthy_snapshot() -> ResourceSnapshot {
    ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 10.0,
        cpu_per_core: vec![10.0; 8],
        load_avg: [0.5, 0.5, 0.5],
        mem_total_bytes: 32 * GIB,
        mem_used_bytes: 8 * GIB,
        mem_available_bytes: 24 * GIB,
        swap_total_bytes: 8 * GIB,
        swap_used_bytes: 0,
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 100_000,
        net_total_tx_bytes: 50_000,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p2".to_string(),
            mount_point: PathBuf::from("/"),
            total_bytes: 500 * GIB,
            available_bytes: 350 * GIB,
            read_bytes_per_sec: 2.0 * MIB,
            write_bytes_per_sec: 1.0 * MIB,
        }],
        top_processes: vec![TopProcessEntry {
            pid: 100,
            name: "cargo".to_string(),
            cpu_percent: 5.0,
            mem_bytes: 128 * 1024 * 1024,
            disk_write_bytes_per_sec: 512.0,
            energy_impact_score: None,
            ..Default::default()
        }],
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(48.0),
        gpu_temp_celsius: Some(42.0),
        gpu_usage_percent: Some(3.0),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

#[test]
fn linux_battery_parser_handles_charging_discharging_and_missing() {
    let charging = parse_linux_battery_values(
        Some("87\n"),
        Some("Charging\n"),
        Some("142\n"),
        Some("4200000\n"),
        Some("5000000\n"),
    );
    assert!(charging.present);
    assert_eq!(charging.percent, Some(87.0));
    assert!(charging.charging);
    assert_eq!(charging.cycle_count, Some(142));
    assert_eq!(charging.max_capacity_percent, Some(84.0));

    let not_charging = parse_linux_battery_values(
        Some("105"),
        Some("Not charging"),
        Some("0"),
        Some("3000"),
        Some("0"),
    );
    assert!(not_charging.present);
    assert_eq!(not_charging.percent, Some(100.0));
    assert!(!not_charging.charging);
    assert_eq!(not_charging.cycle_count, Some(0));
    assert_eq!(not_charging.max_capacity_percent, None);

    let absent = parse_linux_battery_values(None, None, None, None, None);
    assert!(!absent.present);
    assert_eq!(absent.percent, None);
    assert!(!absent.charging);
    assert_eq!(absent.cycle_count, None);
    assert_eq!(absent.max_capacity_percent, None);
}

#[test]
fn macos_ioreg_battery_parser_handles_apple_silicon_intel_and_absent() {
    let apple_silicon = r#"
+-o AppleSmartBattery  <class AppleSmartBattery, id 0x1000002d0, registered, matched, active, busy 0 (0 ms), retain 6>
    {
      "BatteryInstalled" = Yes
      "IsCharging" = Yes
      "CurrentCapacity" = 82
      "MaxCapacity" = 100
      "AppleRawMaxCapacity" = 3950
      "DesignCapacity" = 5000
      "CycleCount" = 187
    }
"#;
    let Some(parsed) = parse_macos_ioreg_battery(apple_silicon) else {
        panic!("expected Apple Silicon battery to parse");
    };
    assert!(parsed.present);
    assert_eq!(parsed.percent, Some(82.0));
    assert!(parsed.charging);
    assert_eq!(parsed.cycle_count, Some(187));
    assert_eq!(parsed.max_capacity_percent, Some(79.0));

    let intel = r#"
    {
      "BatteryInstalled" = Yes
      "IsCharging" = No
      "CurrentCapacity" = 3600
      "MaxCapacity" = 4000
      "DesignCapacity" = 5000
      "CycleCount" = 412
    }
"#;
    let Some(parsed_intel) = parse_macos_ioreg_battery(intel) else {
        panic!("expected Intel battery to parse");
    };
    assert!(parsed_intel.present);
    assert_eq!(parsed_intel.percent, Some(90.0));
    assert!(!parsed_intel.charging);
    assert_eq!(parsed_intel.cycle_count, Some(412));
    assert_eq!(parsed_intel.max_capacity_percent, Some(80.0));

    let uninstalled = r#"
    {
      "BatteryInstalled" = No
    }
"#;
    let Some(no_bat) = parse_macos_ioreg_battery(uninstalled) else {
        panic!("expected BatteryInstalled = No to return present=false");
    };
    assert!(!no_bat.present);

    assert_eq!(parse_macos_ioreg_battery(""), None);
    assert_eq!(parse_macos_ioreg_battery("no battery info"), None);
}

#[test]
fn smartctl_and_nvme_json_parsers_extract_wear_tbw_temp_and_health() {
    let smartctl_healthy = r#"{
        "model_name": "Samsung SSD 990 PRO 2TB",
        "smart_status": { "passed": true },
        "temperature": { "current": 41 },
        "power_on_time": { "hours": 1520 },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 41,
            "percentage_used": 3,
            "data_units_written": 19531250
        }
    }"#;
    let Some(disk) = parse_smartctl_json("/dev/nvme0", smartctl_healthy) else {
        panic!("expected smartctl JSON to parse");
    };
    assert_eq!(disk.device, "/dev/nvme0");
    assert_eq!(disk.model.as_deref(), Some("Samsung SSD 990 PRO 2TB"));
    assert_eq!(disk.wear_percent_used, Some(3));
    assert_eq!(disk.temperature_celsius, Some(41.0));
    assert_eq!(disk.power_on_hours, Some(1520));
    assert_eq!(disk.healthy, Some(true));
    let Some(tb) = disk.data_units_written_tb else {
        panic!("expected data_units_written_tb");
    };
    // 19_531_250 * 512_000 / 1e12 = 10.0 TB
    assert!((tb - 10.0).abs() < 1e-6, "expected 10.0 TB, got {tb}");

    let smartctl_failing = r#"{
        "model_name": "WDC PC SN810",
        "smart_status": { "passed": false },
        "nvme_smart_health_information_log": {
            "percentage_used": 98,
            "temperature": 67,
            "power_on_hours": 18000,
            "data_units_written": 500000000
        }
    }"#;
    let Some(failing) = parse_smartctl_json("/dev/nvme1", smartctl_failing) else {
        panic!("expected failing smartctl JSON to parse");
    };
    assert_eq!(failing.healthy, Some(false));
    assert_eq!(failing.wear_percent_used, Some(98));
    assert_eq!(failing.temperature_celsius, Some(67.0));
    assert_eq!(failing.power_on_hours, Some(18000));

    let nvme_kelvin = r#"{
        "critical_warning": 0,
        "temperature": 310,
        "avail_spare": 100,
        "spare_thresh": 10,
        "percent_used": 12,
        "data_units_written": 1953125,
        "power_on_hours": 420
    }"#;
    let Some(nvme_ok) = parse_nvme_smart_json("/dev/nvme0n1", nvme_kelvin) else {
        panic!("expected nvme smart-log JSON to parse");
    };
    assert_eq!(nvme_ok.healthy, Some(true));
    assert_eq!(nvme_ok.wear_percent_used, Some(12));
    assert_eq!(nvme_ok.power_on_hours, Some(420));
    let Some(nvme_temp) = nvme_ok.temperature_celsius else {
        panic!("expected converted temperature");
    };
    assert!((nvme_temp - 36.85).abs() < 0.05, "got {nvme_temp}");
    let Some(nvme_tb) = nvme_ok.data_units_written_tb else {
        panic!("expected TBW");
    };
    assert!((nvme_tb - 1.0).abs() < 1e-6, "got {nvme_tb}");

    let nvme_crit = r#"{
        "critical_warning": 4,
        "temperature": 55,
        "avail_spare": 5,
        "spare_thresh": 10,
        "percent_used": 96
    }"#;
    let Some(nvme_bad) = parse_nvme_smart_json("/dev/nvme0", nvme_crit) else {
        panic!("expected critical nvme smart-log JSON to parse");
    };
    assert_eq!(nvme_bad.healthy, Some(false));
    assert_eq!(nvme_bad.temperature_celsius, Some(55.0));
    assert_eq!(nvme_bad.wear_percent_used, Some(96));

    assert_eq!(parse_smartctl_json("/dev/nvme0", "not json"), None);
    assert_eq!(parse_smartctl_json("/dev/nvme0", "{}"), None);
    assert_eq!(parse_nvme_smart_json("/dev/nvme0", "not json"), None);
    assert_eq!(parse_nvme_smart_json("/dev/nvme0", "{}"), None);
}

#[test]
fn compute_health_score_with_hardware_enforces_smart_caps_and_warnings() {
    let snap = base_healthy_snapshot();
    let baseline = compute_health_score(&snap, 0);
    assert_eq!(compute_health_score_with_hardware(&snap, 0, None), baseline);

    // 1. Failing SMART caps overall score <= 44 (Critical).
    let failing_hw = HardwareHealthSnapshot {
        battery: None,
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0".to_string(),
            model: Some("Test NVMe".to_string()),
            wear_percent_used: Some(25),
            temperature_celsius: Some(45.0),
            power_on_hours: Some(500),
            data_units_written_tb: Some(12.0),
            healthy: Some(false),
            detail: "SMART FAILED".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    };
    let res_fail = compute_health_score_with_hardware(&snap, 0, Some(&failing_hw));
    assert!(
        res_fail.score <= 44,
        "expected failing SMART score <= 44, got {}",
        res_fail.score
    );
    assert_eq!(res_fail.grade, HealthGrade::Critical);
    assert!(
        res_fail
            .warnings
            .iter()
            .any(|w| w.contains("Critical") && w.contains("/dev/nvme0")),
        "expected critical SMART warning, got {:?}",
        res_fail.warnings
    );

    // 2. Wear >= 95% caps overall score <= 44 (Critical).
    let worn_out_hw = HardwareHealthSnapshot {
        battery: None,
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme1".to_string(),
            model: None,
            wear_percent_used: Some(95),
            temperature_celsius: None,
            power_on_hours: None,
            data_units_written_tb: None,
            healthy: Some(true),
            detail: "95% wear".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    };
    let res_95 = compute_health_score_with_hardware(&snap, 0, Some(&worn_out_hw));
    assert!(
        res_95.score <= 44,
        "expected wear >= 95% score <= 44, got {}",
        res_95.score
    );
    assert_eq!(res_95.grade, HealthGrade::Critical);
    assert!(
        res_95
            .warnings
            .iter()
            .any(|w| w.contains("95%") && w.contains("/dev/nvme1")),
        "expected 95% wear warning, got {:?}",
        res_95.warnings
    );

    // 3. Wear >= 80% (< 95%) emits wear warning without critical cap.
    let elevated_wear_hw = HardwareHealthSnapshot {
        battery: None,
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0".to_string(),
            model: None,
            wear_percent_used: Some(82),
            temperature_celsius: None,
            power_on_hours: None,
            data_units_written_tb: None,
            healthy: Some(true),
            detail: "82% wear".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    };
    let res_82 = compute_health_score_with_hardware(&snap, 0, Some(&elevated_wear_hw));
    assert_eq!(res_82.score, baseline.score);
    assert!(
        res_82
            .warnings
            .iter()
            .any(|w| w.contains("82%") && w.contains("/dev/nvme0")),
        "expected 82% wear warning, got {:?}",
        res_82.warnings
    );

    // 4. Battery max capacity < 75.0% emits degradation warning.
    let degraded_bat_hw = HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(60.0),
            charging: false,
            cycle_count: Some(720),
            max_capacity_percent: Some(72.5),
            detail: "60%, health 72.5%".to_string(),
            ..Default::default()
        }),
        smart_disks: Vec::new(),
        bluetooth_batteries: Vec::new(),
    };
    let res_bat = compute_health_score_with_hardware(&snap, 0, Some(&degraded_bat_hw));
    assert!(
        res_bat
            .warnings
            .iter()
            .any(|w| w.to_ascii_lowercase().contains("battery") && w.contains("72.5%")),
        "expected battery degradation warning, got {:?}",
        res_bat.warnings
    );

    // Battery at exactly 75.0% does NOT emit degradation warning.
    let ok_bat_hw = HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(80.0),
            charging: true,
            cycle_count: Some(300),
            max_capacity_percent: Some(75.0),
            detail: "80%, health 75.0%".to_string(),
            ..Default::default()
        }),
        smart_disks: Vec::new(),
        bluetooth_batteries: Vec::new(),
    };
    let res_bat_ok = compute_health_score_with_hardware(&snap, 0, Some(&ok_bat_hw));
    assert!(res_bat_ok.warnings.is_empty());
}

#[test]
fn sample_hardware_health_degrades_gracefully_within_budget() {
    let start = Instant::now();
    let hw = sample_hardware_health();
    let elapsed = start.elapsed();
    let is_ci = std::env::var_os("CI").is_some();
    let max_secs = match (cfg!(windows), is_ci) {
        (true, true) => 15.0,
        (true, false) => 6.0,
        (false, true) => 10.0,
        (false, false) => 3.5,
    };
    assert!(
        elapsed.as_secs_f64() <= max_secs,
        "sample_hardware_health took too long: {elapsed:?}"
    );

    let json = serde_json::to_string(&hw);
    assert!(json.is_ok());
}

#[test]
fn proc_net_table_parser_decodes_ipv4_ipv6_tcp_and_udp() {
    let proc_tcp_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1A90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 34869 1 00000000 100 0 0 10 0
   1: 8A01A8C0:A9D2 5DB8D822:01BB 01 00000000:00000000 02:0000030B 00000000  1000        0 99001 2 00000000 24 4 26 10 0
   2: bad_line
";
    let entries_v4 = parse_proc_net_table(proc_tcp_v4, false, false);
    assert_eq!(entries_v4.len(), 2);
    assert_eq!(
        entries_v4[0],
        ProcSocketEntry {
            protocol: SocketProtocol::Tcp,
            is_ipv6: false,
            local_addr: "127.0.0.1".to_string(),
            local_port: 6800,
            remote_addr: "0.0.0.0".to_string(),
            remote_port: 0,
            state: SocketState::Listen,
            state_hex: "0A".to_string(),
            inode: 34869,
        }
    );
    assert_eq!(entries_v4[1].local_addr, "192.168.1.138");
    assert_eq!(entries_v4[1].local_port, 43474);
    assert_eq!(entries_v4[1].remote_addr, "34.216.184.93");
    assert_eq!(entries_v4[1].remote_port, 443);
    assert_eq!(entries_v4[1].state, SocketState::Established);
    assert_eq!(entries_v4[1].inode, 99001);

    let proc_tcp_v6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13770 1 00000000 100 0 0 10 0
   1: 00000000000000000000000001000000:9E26 60480120000447480000000000000000:01BB 01 00000000:00000000 02:00000B72 00000000  1000        0 6205257 2 00000000 24 4 32 18 -1
";
    let entries_v6 = parse_proc_net_table(proc_tcp_v6, true, false);
    assert_eq!(entries_v6.len(), 2);
    assert!(entries_v6[0].is_ipv6);
    assert_eq!(entries_v6[0].local_addr, "::1");
    assert_eq!(entries_v6[0].local_port, 631);
    assert_eq!(entries_v6[0].remote_addr, "::");
    assert_eq!(entries_v6[0].state, SocketState::Listen);
    assert_eq!(entries_v6[0].inode, 13770);

    assert_eq!(entries_v6[1].local_addr, "::1");
    assert_eq!(entries_v6[1].local_port, 40486);
    assert_eq!(entries_v6[1].remote_addr, "2001:4860:4847:400::");
    assert_eq!(entries_v6[1].remote_port, 443);
    assert_eq!(entries_v6[1].state, SocketState::Established);
    assert_eq!(entries_v6[1].inode, 6205257);

    let proc_udp_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   974        0 2879 2 00000000 0
";
    let entries_udp = parse_proc_net_table(proc_udp_v4, false, true);
    assert_eq!(entries_udp.len(), 1);
    assert_eq!(entries_udp[0].protocol, SocketProtocol::Udp);
    assert_eq!(entries_udp[0].local_addr, "127.0.0.53");
    assert_eq!(entries_udp[0].local_port, 53);
    assert_eq!(entries_udp[0].state, SocketState::Other);
    assert_eq!(entries_udp[0].inode, 2879);
}

#[test]
fn lsof_network_output_parser_attributes_tcp_and_udp_sockets() {
    let sample_lsof = "\
p101
cnode
n*:3000
TST=LISTEN
n127.0.0.1:3000
TST=LISTEN
n192.168.1.10:52314->93.184.216.34:443
TST=ESTABLISHED
n192.168.1.10:52315->93.184.216.34:443
TST=ESTABLISHED
n*:5353
p202
ccurl
n[::1]:50123->[::1]:8080
TST=ESTABLISHED
";

    let summaries = parse_lsof_network_output(sample_lsof);
    assert_eq!(summaries.len(), 2);

    assert_eq!(summaries[0].pid, 101);
    assert_eq!(summaries[0].process_name, "node");
    assert_eq!(summaries[0].tcp_listen, 2);
    assert_eq!(summaries[0].tcp_established, 2);
    assert_eq!(summaries[0].udp_sockets, 1);
    assert_eq!(summaries[0].local_ports, vec![3000, 5353, 52314, 52315]);
    assert_eq!(
        summaries[0].remote_endpoints,
        vec!["93.184.216.34:443".to_string()]
    );

    assert_eq!(summaries[1].pid, 202);
    assert_eq!(summaries[1].process_name, "curl");
    assert_eq!(summaries[1].tcp_established, 1);
    assert_eq!(summaries[1].tcp_listen, 0);
    assert_eq!(summaries[1].udp_sockets, 0);
    assert_eq!(summaries[1].local_ports, vec![50123]);
    assert_eq!(
        summaries[1].remote_endpoints,
        vec!["[::1]:8080".to_string()]
    );
}

#[test]
fn windows_netstat_ano_parser_groups_tcp_and_udp_by_pid() {
    let sample_netstat = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1104
  TCP    127.0.0.1:5037         0.0.0.0:0              LISTENING       8420
  TCP    192.168.1.50:54122     52.96.165.130:443      ESTABLISHED     8420
  TCP    [::1]:51234            [::1]:8080             ESTABLISHED     8420
  UDP    0.0.0.0:5353           *:*                                    8420
  UDP    [::]:5353              *:*                                    1104
";

    let summaries = parse_windows_netstat_ano(sample_netstat);
    assert_eq!(summaries.len(), 2);

    assert_eq!(summaries[0].pid, 8420);
    assert_eq!(summaries[0].tcp_listen, 1);
    assert_eq!(summaries[0].tcp_established, 2);
    assert_eq!(summaries[0].udp_sockets, 1);
    assert_eq!(summaries[0].local_ports, vec![5037, 5353, 51234, 54122]);
    assert_eq!(
        summaries[0].remote_endpoints,
        vec!["52.96.165.130:443".to_string(), "[::1]:8080".to_string()]
    );

    assert_eq!(summaries[1].pid, 1104);
    assert_eq!(summaries[1].tcp_listen, 1);
    assert_eq!(summaries[1].tcp_established, 0);
    assert_eq!(summaries[1].udp_sockets, 1);
    assert_eq!(summaries[1].local_ports, vec![135, 5353]);
    assert!(summaries[1].remote_endpoints.is_empty());
}

struct FailingInspector;

impl ProcessInspector for FailingInspector {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        Err(PlatformError::System("simulated failure".to_string()))
    }

    fn is_process_alive(&self, _pid: u32) -> bool {
        false
    }

    fn current_pid(&self) -> u32 {
        std::process::id()
    }

    fn protected_ancestor_pids(&self) -> Vec<u32> {
        vec![0, 1, self.current_pid()]
    }
}

#[test]
fn sample_process_network_connections_handles_live_and_failing_inspectors() {
    let sys_backend = SysProcessBackend::new();
    let results = sample_process_network_connections(&sys_backend, 5);
    assert!(results.len() <= 5);
    for pair in results.windows(2) {
        let total_a = pair[0].tcp_established + pair[0].tcp_listen + pair[0].udp_sockets;
        let total_b = pair[1].tcp_established + pair[1].tcp_listen + pair[1].udp_sockets;
        assert!(total_a >= total_b, "expected descending sort order");
    }

    assert!(sample_process_network_connections(&sys_backend, 0).is_empty());
    assert!(sample_process_network_connections(&FailingInspector, 10).is_empty());

    let mock_backend = MockProcessBackend::new(vec![], std::process::id());
    assert!(sample_process_network_connections(&mock_backend, 10).is_empty());
    assert!(sample_process_network_connections_with_processes(&[], 10).is_empty());

    let listed = sys_backend
        .list_processes()
        .expect("list processes for network connection test");
    assert!(sample_process_network_connections_with_processes(&listed, 0).is_empty());
    let with_procs = sample_process_network_connections_with_processes(&listed, 5);
    assert!(with_procs.len() <= 5);
    for pair in with_procs.windows(2) {
        let total_a = pair[0].tcp_established + pair[0].tcp_listen + pair[0].udp_sockets;
        let total_b = pair[1].tcp_established + pair[1].tcp_listen + pair[1].udp_sockets;
        assert!(total_a >= total_b, "expected descending sort order");
    }

    let sample = ProcessSocketSummary {
        pid: 42,
        process_name: "demo".to_string(),
        tcp_established: 1,
        tcp_listen: 2,
        udp_sockets: 3,
        local_ports: vec![80, 443],
        remote_endpoints: vec!["1.1.1.1:443".to_string()],
        enriched_remotes: Vec::new(),
    };
    let Ok(encoded) = serde_json::to_string(&sample) else {
        panic!("expected ProcessSocketSummary serialization to succeed");
    };
    let Ok(decoded) = serde_json::from_str::<ProcessSocketSummary>(&encoded) else {
        panic!("expected ProcessSocketSummary deserialization to succeed");
    };
    assert_eq!(decoded, sample);
}

#[test]
fn bluetooth_batteries_and_process_energy_impact_integration() {
    let bt_win = parse_windows_bluetooth_batteries_json(
        r#"{"Name":"MX Keys","Address":"11:22:33:44:55:66","Class":"Bluetooth","BatteryPercent":78,"Charging":false}"#,
    );
    assert_eq!(bt_win.len(), 1);
    let dev: &BluetoothBatteryDevice = &bt_win[0];
    assert_eq!(dev.kind, "keyboard");
    assert_eq!(dev.battery_percent, Some(78));

    let bt_mac = parse_macos_bluetooth_batteries_json(
        r#"{"SPBluetoothDataType":[{"device_connected":[{"AirPods":{"device_batteryLevelMain":"92%"}}]}]}"#,
    );
    assert_eq!(bt_mac.len(), 1);
    assert_eq!(bt_mac[0].battery_percent, Some(92));

    assert!(parse_linux_upower_bluetooth_batteries("").is_empty());

    let energy = compute_process_energy_impacts(
        &[
            ProcessEnergyInput {
                pid: 1,
                name: "low".to_string(),
                cpu_percent: 1.0,
                wakeups_per_sec: 5.0,
                disk_io_bytes_per_sec: 0.0,
                gpu_busy_percent: None,
            },
            ProcessEnergyInput {
                pid: 2,
                name: "heavy".to_string(),
                cpu_percent: 70.0,
                wakeups_per_sec: 200.0,
                disk_io_bytes_per_sec: 4.0 * 1024.0 * 1024.0,
                gpu_busy_percent: Some(30.0),
            },
        ],
        5,
    );
    assert_eq!(energy.len(), 2);
    assert_eq!(energy[0].pid, 2);
    assert_eq!(energy[0].impact_tier, EnergyImpactTier::VeryHigh);
    assert_eq!(energy[1].impact_tier, EnergyImpactTier::Low);
}
