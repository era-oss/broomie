use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use broomie_monitor::MonitorError;
use broomie_monitor::boot_profile::{
    BootPhaseKind, parse_macos_boot_profile, parse_windows_boot_events_xml,
};
use broomie_monitor::hardware::{
    SmartHealthGrade, parse_smartctl_json, parse_smartctl_predictive_json,
};
use broomie_monitor::junk_radar::timer::radar_timer_status_with_runner;
use broomie_monitor::junk_radar::{TimerCommandRunner, install_radar_timer};
use broomie_monitor::network::{
    MacOsProcSocketEndpoint, SocketProtocol, SocketState,
    build_macos_socket_summaries_from_endpoints, enrich_nettop_rows_with_endpoints,
    parse_macos_nettop_csv, parse_windows_etw_network_event, parse_windows_tcp_estats_data_rod,
    parse_windows_tcp4_table_bytes, parse_windows_tcp6_table_bytes, parse_windows_udp_table_bytes,
    summarize_windows_socket_rows,
};
use broomie_monitor::sensors::{
    aggregate_pdh_gpu_utilization, normalize_gpu_vendor_id, parse_macos_ioaccelerator_ioreg,
    parse_macos_ioreport_channels, parse_pdh_gpu_engine_instance,
};
use broomie_monitor::sentinel::{install_sentinel_service, sentinel_service_status_with_runner};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, StandardPaths};
use tempfile::TempDir;

struct ScriptedTimerRunner {
    responses: Mutex<HashMap<String, Result<String, String>>>,
    calls: Mutex<Vec<String>>,
}

impl ScriptedTimerRunner {
    fn new(entries: &[(&str, Result<&str, &str>)]) -> Self {
        let mut map = HashMap::new();
        for (k, v) in entries {
            let val = match v {
                Ok(s) => Ok((*s).to_string()),
                Err(e) => Err((*e).to_string()),
            };
            map.insert((*k).to_string(), val);
        }
        Self {
            responses: Mutex::new(map),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl TimerCommandRunner for ScriptedTimerRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        let key = format!("{program} {}", args.join(" "));
        if let Ok(mut c) = self.calls.lock() {
            c.push(key.clone());
        }
        let guard = self
            .responses
            .lock()
            .map_err(|_| MonitorError::TimerCommand("mock mutex poisoned".to_string()))?;
        if let Some(res) = guard.get(&key) {
            return res.clone().map_err(MonitorError::TimerCommand);
        }
        Ok(String::new())
    }
}

// ===========================================================================
// 1. Windows IP Helper / GetPerTcpConnectionEStats / ETW / PDH / BootSessionId
// ===========================================================================

#[test]
fn windows_ip_helper_estats_etw_pdh_and_boot_session_parsers() {
    // 1. MIB_TCPTABLE_OWNER_PID (24-byte row): state=5 (ESTAB), local=127.0.0.1:8080, remote=93.184.216.34:443, pid=4242.
    let mut tcp4 = Vec::new();
    tcp4.extend_from_slice(&1u32.to_le_bytes());
    tcp4.extend_from_slice(&5u32.to_le_bytes()); // ESTAB
    tcp4.extend_from_slice(&[127, 0, 0, 1]);
    tcp4.extend_from_slice(&u32::from(8080u16.to_be()).to_le_bytes());
    tcp4.extend_from_slice(&[93, 184, 216, 34]);
    tcp4.extend_from_slice(&u32::from(443u16.to_be()).to_le_bytes());
    tcp4.extend_from_slice(&4242u32.to_le_bytes());
    let rows4 = parse_windows_tcp4_table_bytes(&tcp4);
    assert_eq!(rows4.len(), 1);
    assert_eq!(rows4[0].pid, 4242);
    assert_eq!(rows4[0].local_port, 8080);
    assert_eq!(rows4[0].remote_addr, "93.184.216.34");
    assert_eq!(rows4[0].remote_port, 443);
    assert_eq!(rows4[0].state, SocketState::Established);

    // 2. MIB_TCP6TABLE_OWNER_PID (56-byte row) & MIB_UDPTABLE_OWNER_PID (12-byte row).
    let mut tcp6 = Vec::new();
    tcp6.extend_from_slice(&1u32.to_le_bytes());
    tcp6.extend_from_slice(&[0u8; 15]);
    tcp6.push(1); // ::1
    tcp6.extend_from_slice(&0u32.to_le_bytes());
    tcp6.extend_from_slice(&u32::from(9000u16.to_be()).to_le_bytes());
    tcp6.extend_from_slice(&[
        0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
    ]);
    tcp6.extend_from_slice(&0u32.to_le_bytes());
    tcp6.extend_from_slice(&u32::from(443u16.to_be()).to_le_bytes());
    tcp6.extend_from_slice(&5u32.to_le_bytes());
    tcp6.extend_from_slice(&4242u32.to_le_bytes());
    let rows6 = parse_windows_tcp6_table_bytes(&tcp6);
    assert_eq!(rows6.len(), 1);
    assert!(rows6[0].is_ipv6);
    assert_eq!(rows6[0].remote_port, 443);

    let mut udp4 = Vec::new();
    udp4.extend_from_slice(&1u32.to_le_bytes());
    udp4.extend_from_slice(&[0, 0, 0, 0]);
    udp4.extend_from_slice(&u32::from(5353u16.to_be()).to_le_bytes());
    udp4.extend_from_slice(&4242u32.to_le_bytes());
    let urows = parse_windows_udp_table_bytes(&udp4, false);
    assert_eq!(urows.len(), 1);
    assert_eq!(urows[0].local_port, 5353);

    let mut pid_names = HashMap::new();
    pid_names.insert(4242, "cargo.exe".to_string());
    let summaries = summarize_windows_socket_rows(&rows4, &urows, &pid_names);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].tcp_established, 1);
    assert_eq!(summaries[0].udp_sockets, 1);
    assert!(
        summaries[0]
            .remote_endpoints
            .contains(&"93.184.216.34:443".to_string())
    );

    // 3. TCP_ESTATS_DATA_ROD_v0: DataBytesOut@0, DataSegsOut@8, DataBytesIn@16.
    let mut estats = vec![0u8; 24];
    estats[0..8].copy_from_slice(&123_456u64.to_le_bytes());
    estats[16..24].copy_from_slice(&987_654u64.to_le_bytes());
    assert_eq!(
        parse_windows_tcp_estats_data_rod(&estats),
        Some((987_654, 123_456))
    );

    // 4. ETW TCP/IPv4 Data Received (event_id=11) & IPv6 Data Sent (event_id=26).
    let mut etw4 = vec![0u8; 20];
    etw4[0..4].copy_from_slice(&4242u32.to_le_bytes());
    etw4[4..8].copy_from_slice(&4096u32.to_le_bytes());
    etw4[8..12].copy_from_slice(&[1, 1, 1, 1]);
    etw4[16..18].copy_from_slice(&443u16.to_be_bytes());
    let ev4 = parse_windows_etw_network_event(11, 0, "cargo.exe", &etw4).expect("etw v4");
    assert_eq!(ev4.rx_bytes, 4096);
    assert_eq!(ev4.tx_bytes, 0);
    assert_eq!(ev4.remote_host.as_deref(), Some("1.1.1.1"));
    assert_eq!(ev4.remote_port, Some(443));

    // 5. PDH GPU Engine Counter parser & vendor normalization.
    let inst = "pid_4242_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D";
    let parsed_pdh = parse_pdh_gpu_engine_instance(inst).expect("pdh instance");
    assert_eq!(parsed_pdh.pid, 4242);
    assert_eq!(parsed_pdh.eng_type, "3D");
    let agg = aggregate_pdh_gpu_utilization(&[
        (inst, 42.5),
        (
            "pid_999_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D",
            15.0,
        ),
    ]);
    assert!((agg.total_busy_percent - 57.5).abs() < 0.1);
    assert_eq!(agg.per_pid_usage[0].pid, 4242);
    assert_eq!(normalize_gpu_vendor_id(0x10DE), "NVIDIA");
    assert_eq!(normalize_gpu_vendor_id(0x1002), "AMD");
    assert_eq!(normalize_gpu_vendor_id(0x8086), "Intel");

    // 6. Windows BootSessionId filter: stale boot (BootSessionId=11) excluded when latest is 12.
    let win_xml = r#"<Events>
<Event>
  <System>
    <EventID>100</EventID>
    <TimeCreated SystemTime="2026-02-01T08:00:00.000Z"/>
  </System>
  <EventData>
    <Data Name="BootSessionId">12</Data>
    <Data Name="BootTime">18500</Data>
    <Data Name="MainPathBootTime">11000</Data>
    <Data Name="BootPostBootTime">7500</Data>
  </EventData>
</Event>
<Event>
  <System>
    <EventID>101</EventID>
    <TimeCreated SystemTime="2026-02-01T08:00:05.000Z"/>
  </System>
  <EventData>
    <Data Name="BootSessionId">12</Data>
    <Data Name="Name">svchost.exe</Data>
    <Data Name="TotalTime">1200</Data>
  </EventData>
</Event>
<Event>
  <System>
    <EventID>100</EventID>
    <TimeCreated SystemTime="2026-01-20T06:00:00.000Z"/>
  </System>
  <EventData>
    <Data Name="BootSessionId">11</Data>
    <Data Name="BootTime">99000</Data>
    <Data Name="MainPathBootTime">70000</Data>
    <Data Name="BootPostBootTime">29000</Data>
  </EventData>
</Event>
<Event>
  <System>
    <EventID>101</EventID>
    <TimeCreated SystemTime="2026-01-20T06:00:10.000Z"/>
  </System>
  <EventData>
    <Data Name="BootSessionId">11</Data>
    <Data Name="Name">stale_driver.sys</Data>
    <Data Name="TotalTime">45000</Data>
  </EventData>
</Event>
</Events>"#;
    let boot = parse_windows_boot_events_xml(win_xml);
    assert_eq!(boot.total_boot_ms, 18_500);
    assert!(
        boot.slowest_services
            .iter()
            .any(|s| s.name == "svchost.exe")
    );
    assert!(
        !boot
            .slowest_services
            .iter()
            .any(|s| s.name == "stale_driver.sys"),
        "stale BootSessionId=11 event must be filtered out"
    );
}

// ===========================================================================
// 2. macOS libproc + nettop Enrichment, IOAccelerator, IOReport, kern.boottime
// ===========================================================================

#[test]
fn macos_libproc_nettop_ioaccelerator_ioreport_and_boottime_parsers() {
    // 1. nettop CSV + libproc endpoint enrichment.
    let nettop_csv = "time,process,interface,state,bytes_in,bytes_out\n12:00:00,curl.4201,en0,Established,3000,1500\n";
    let nettop_rows = parse_macos_nettop_csv(nettop_csv);
    assert_eq!(nettop_rows.len(), 1);
    assert_eq!(nettop_rows[0].0, 4201);

    let mut endpoints_by_pid = HashMap::new();
    endpoints_by_pid.insert(
        4201,
        vec![
            MacOsProcSocketEndpoint {
                pid: 4201,
                protocol: SocketProtocol::Tcp,
                is_ipv6: false,
                local_port: 51234,
                remote_host: Some("104.16.132.229".to_string()),
                remote_port: Some(443),
                state: SocketState::Established,
            },
            MacOsProcSocketEndpoint {
                pid: 4201,
                protocol: SocketProtocol::Tcp,
                is_ipv6: false,
                local_port: 51235,
                remote_host: Some("1.1.1.1".to_string()),
                remote_port: Some(443),
                state: SocketState::Established,
            },
        ],
    );
    let mut pid_names = HashMap::new();
    pid_names.insert(4201, "curl".to_string());

    let sock_summaries = build_macos_socket_summaries_from_endpoints(&endpoints_by_pid, &pid_names);
    assert_eq!(sock_summaries.len(), 1);
    assert_eq!(sock_summaries[0].tcp_established, 2);
    assert_eq!(sock_summaries[0].remote_endpoints.len(), 2);

    let enriched = enrich_nettop_rows_with_endpoints(&nettop_rows, &endpoints_by_pid, &pid_names);
    assert_eq!(enriched.len(), 2);
    let total_rx: u64 = enriched.iter().map(|s| s.rx_bytes).sum();
    let total_tx: u64 = enriched.iter().map(|s| s.tx_bytes).sum();
    assert_eq!(total_rx, 3000);
    assert_eq!(total_tx, 1500);
    assert!(enriched.iter().all(|s| s.remote_host.is_some()));

    // 2. IOAccelerator ioreg parser.
    let ioreg_gpu = r#"
+-o AGXAcceleratorG14G  <class AGXAcceleratorG14G, id 0x100000400, registered, matched, active, busy 0>
    {
      "model" = "Apple M2 Pro GPU"
      "PerformanceStatistics" = {"Device Utilization %"=34,"In use system memory"=536870912,"Alloc system memory"=2147483648}
    }
"#;
    let gpus = parse_macos_ioaccelerator_ioreg(ioreg_gpu);
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].vendor, "Apple M2 Pro GPU");
    assert_eq!(gpus[0].busy_percent, Some(34.0));
    assert_eq!(gpus[0].vram_used_bytes, Some(536_870_912));
    assert_eq!(gpus[0].vram_total_bytes, Some(2_147_483_648));

    // 3. IOReport channels parser (GPU + ANE residency & Energy Model Watts).
    let iorep = parse_macos_ioreport_channels(
        &[
            ("GPU Stats", "GPUPH Active", 650, 1000),
            ("ANE Stats", "ANE Active", 200, 1000),
            ("Energy Model", "GPU Energy", 5_000_000, 0),
            ("Energy Model", "ANE Energy", 1_500_000, 0),
            ("Energy Model", "PCPU Energy", 4_000_000, 0),
        ],
        1.0,
    );
    assert_eq!(iorep.gpu_busy_percent, Some(65.0));
    assert_eq!(iorep.ane_busy_percent, Some(20.0));
    assert_eq!(iorep.gpu_power_watts, Some(5.0));
    assert_eq!(iorep.ane_power_watts, Some(1.5));
    assert_eq!(iorep.cpu_power_watts, Some(4.0));

    // 4. macOS kern.boottime filter: prior boot log lines before sec=1700000000 are dropped.
    let launchd_log = "\
2023-11-14 22:10:00.000 launchd[1]: com.stale.priorboot took 9999ms\n\
2023-11-14 22:13:21.500 kernel: kernel took 1450ms\n\
2023-11-14 22:13:23.000 launchd[1]: userspace took 2100ms\n\
2023-11-14 22:13:24.200 loginwindow[120]: loginwindow took 950ms\n\
";
    let mac_boot = parse_macos_boot_profile("{ sec = 1700000000, usec = 0 }", launchd_log);
    assert_eq!(mac_boot.kernel_ms, Some(1450));
    assert_eq!(mac_boot.userspace_ms, Some(2100));
    assert!(
        mac_boot
            .phases
            .iter()
            .any(|p| p.kind == BootPhaseKind::Graphical && p.duration_ms == 950)
    );
    assert!(
        !mac_boot
            .slowest_services
            .iter()
            .any(|s| s.name.contains("stale"))
    );
}

// ===========================================================================
// 3. Linux SATA/USB smartctl & TimerCommandRunner / SentinelStatus::active
// ===========================================================================

#[test]
fn linux_sata_smartctl_and_timer_sentinel_active_state_queries() {
    // 1. Linux SATA / `-d sat` USB smartctl JSON parsing.
    let sat_json = r#"{
        "model_name": "Crucial MX500 2TB",
        "smart_status": { "passed": false },
        "ata_smart_attributes": {
            "table": [
                { "id": 5, "name": "Reallocated_Sector_Ct", "value": 98, "raw": { "value": 12, "string": "12" } },
                { "id": 9, "name": "Power_On_Hours", "value": 92, "raw": { "value": 9800, "string": "9800" } },
                { "id": 194, "name": "Temperature_Celsius", "value": 58, "raw": { "value": 42, "string": "42" } },
                { "id": 197, "name": "Current_Pending_Sector", "value": 99, "raw": { "value": 2, "string": "2" } },
                { "id": 231, "name": "SSD_Life_Left", "value": 88, "raw": { "value": 88, "string": "88" } }
            ]
        }
    }"#;
    let health = parse_smartctl_json("/dev/sda", sat_json).expect("sata smartctl");
    assert_eq!(health.healthy, Some(false));
    assert_eq!(health.power_on_hours, Some(9800));
    assert_eq!(health.temperature_celsius, Some(42.0));
    assert_eq!(health.wear_percent_used, Some(12));

    let pred = parse_smartctl_predictive_json("/dev/sda", sat_json).expect("sata predictive");
    assert_eq!(pred.grade, SmartHealthGrade::Failing);
    assert!(pred.recommend_image_first);

    // 2. TimerCommandRunner + SentinelStatus::active across Linux systemd, macOS launchd, Windows schtasks.
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut profile = PlatformProfile::detect();
    profile.os = OsKind::Linux(LinuxDistro::Arch);

    let exe = PathBuf::from("/usr/bin/broomie");
    let inactive_runner = ScriptedTimerRunner::new(&[
        (
            "systemctl --user is-active broomie-radar.timer",
            Ok("inactive"),
        ),
        (
            "systemctl --user show broomie-radar.timer --property=LastTriggerUSec,NextElapseUSecRealtime",
            Ok("LastTriggerUSec=n/a\nNextElapseUSecRealtime=n/a"),
        ),
    ]);
    // Install timer unit file on Linux.
    let _ = install_radar_timer(15, &profile, &paths, &exe, &inactive_runner).unwrap();
    let st_inactive = radar_timer_status_with_runner(&profile, &paths, &inactive_runner);
    assert!(st_inactive.installed);
    assert_eq!(st_inactive.active, Some(false));

    let active_runner = ScriptedTimerRunner::new(&[
        (
            "systemctl --user is-active broomie-radar.timer",
            Ok("active"),
        ),
        (
            "systemctl --user show broomie-radar.timer --property=LastTriggerUSec,NextElapseUSecRealtime",
            Ok(
                "LastTriggerUSec=2026-02-01 10:00:00 UTC\nNextElapseUSecRealtime=2026-02-01 10:15:00 UTC",
            ),
        ),
    ]);
    let st_active = radar_timer_status_with_runner(&profile, &paths, &active_runner);
    assert!(st_active.installed);
    assert_eq!(st_active.active, Some(true));
    assert_eq!(
        st_active.last_run_at.as_deref(),
        Some("2026-02-01 10:00:00 UTC")
    );
    assert_eq!(
        st_active.next_run_at.as_deref(),
        Some("2026-02-01 10:15:00 UTC")
    );

    // Windows schtasks active query.
    profile.os = OsKind::Windows {
        build: "26100".to_string(),
    };
    let win_runner = ScriptedTimerRunner::new(&[(
        "schtasks /Query /TN BroomieJunkRadar /FO LIST /V",
        Ok(
            "TaskName: \\BroomieJunkRadar\nStatus: Ready\nLast Run Time: 2/1/2026 10:00:00 AM\nNext Run Time: 2/1/2026 10:15:00 AM\n",
        ),
    )]);
    let win_st = radar_timer_status_with_runner(&profile, &paths, &win_runner);
    assert!(win_st.installed);
    assert_eq!(win_st.active, Some(true));

    // Sentinel service active-state query on current host OS.
    let sentinel_runner = ScriptedTimerRunner::new(&[
        (
            "systemctl --user is-active broomie-sentinel.service",
            Ok("active"),
        ),
        (
            "schtasks /Query /TN BroomieSentinel /FO LIST /V",
            Ok("Status: Ready\n"),
        ),
    ]);
    let _ = install_sentinel_service(&paths, &exe, &sentinel_runner).unwrap();
    let sent_st = sentinel_service_status_with_runner(&paths, &sentinel_runner);
    assert!(sent_st.service_installed);
    assert!(
        !sentinel_runner.calls().is_empty(),
        "sentinel_service_status_with_runner must query scheduler active state"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(sent_st.active, Some(true));
}
