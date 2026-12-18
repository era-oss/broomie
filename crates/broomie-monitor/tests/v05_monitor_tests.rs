use std::time::{Duration, Instant};

use broomie_monitor::{
    BandwidthCaptureMode, BandwidthRawSample, BandwidthSampler, BootPhaseKind,
    parse_linux_cap_eff_has_net_raw, parse_linux_fdinfo_drm, parse_linux_psi_file,
    parse_linux_ss_tcp_info, parse_macos_boot_profile, parse_macos_ioreg_apple_silicon,
    parse_macos_memory_pressure, parse_macos_nettop_csv, parse_systemd_analyze_blame,
    parse_systemd_analyze_critical_chain, parse_systemd_analyze_summary, parse_systemd_duration_ms,
    parse_windows_boot_events_xml, parse_windows_net_tcp_json, profile_boot_time,
    sample_deep_sensors, sample_process_bandwidth,
};
use broomie_platform::{MockProcessBackend, SysProcessBackend};

#[test]
fn parses_linux_ss_tcp_info_ipv4_ipv6_and_acked_fallback() {
    let raw = "\
State      Recv-Q Send-Q Local Address:Port               Peer Address:PortProcess
ESTAB      0      0      192.168.1.10:54321              93.184.216.34:443 users:((\"curl\",pid=1234,fd=5))
\t cubic wscale:7,7 rtt:11.2/3.4 mss:1448 bytes_sent:2048 bytes_acked:1900 bytes_received:56789 segs_out:15
ESTAB      0      0      [2001:db8::1]:44444             [2001:db8::2%eth0]:8443 users:((\"node\",pid=4321,fd=12),(\"node\",pid=4322,fd=12))
\t bbr bytes_acked:1024 bytes_received:8192
";

    let rows = parse_linux_ss_tcp_info(raw);
    assert_eq!(rows.len(), 2);

    assert_eq!(rows[0].state, "ESTAB");
    assert_eq!(rows[0].local_addr, "192.168.1.10");
    assert_eq!(rows[0].local_port, 54321);
    assert_eq!(rows[0].remote_addr, "93.184.216.34");
    assert_eq!(rows[0].remote_port, 443);
    assert_eq!(rows[0].pid, Some(1234));
    assert_eq!(rows[0].process_name.as_deref(), Some("curl"));
    assert_eq!(rows[0].rx_bytes, 56_789);
    assert_eq!(rows[0].tx_bytes, 2_048);

    assert_eq!(rows[1].local_addr, "2001:db8::1");
    assert_eq!(rows[1].local_port, 44444);
    assert_eq!(rows[1].remote_addr, "2001:db8::2");
    assert_eq!(rows[1].remote_port, 8443);
    assert_eq!(rows[1].pid, Some(4321));
    assert_eq!(rows[1].process_name.as_deref(), Some("node"));
    assert_eq!(rows[1].rx_bytes, 8_192);
    assert_eq!(rows[1].tx_bytes, 1_024);
}

#[test]
fn parses_linux_cap_eff_net_raw_bit_13() {
    let without_cap = "Name:\tbroomie\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
    assert!(!parse_linux_cap_eff_has_net_raw(without_cap));

    // Bit 13 == 0x2000.
    let with_cap = "Name:\tbroomie\nCapEff:\t0000000000002000\n";
    assert!(parse_linux_cap_eff_has_net_raw(with_cap));

    let full_root_cap = "CapEff:\t0x000001ffffffffff\n";
    assert!(parse_linux_cap_eff_has_net_raw(full_root_cap));

    let other_cap = "CapEff:\t0000000000001000\n";
    assert!(!parse_linux_cap_eff_has_net_raw(other_cap));
}

#[test]
fn parses_macos_nettop_csv_formats() {
    let raw = "\
time,,interface,state,bytes_in,bytes_out,
,bytes_in,bytes_out,
curl.1234,56789,1234,
12:00:01.123456,com.apple.WebKit.Networking.999,,,102400,20480,
node.4567,8000,4000
";
    let parsed = parse_macos_nettop_csv(raw);
    assert_eq!(
        parsed,
        vec![
            (1234, "curl".to_string(), 56_789, 1_234),
            (
                999,
                "com.apple.WebKit.Networking".to_string(),
                102_400,
                20_480
            ),
            (4567, "node".to_string(), 8_000, 4_000),
        ]
    );
}

#[test]
fn parses_windows_net_tcp_json_array_and_single_object() {
    let array_json = r#"[
        {
            "OwningProcess": 2222,
            "RemoteAddress": "140.82.121.4",
            "RemotePort": 443,
            "BytesReceived": 65536,
            "BytesSent": 4096
        },
        {
            "pid": 3333,
            "remote_host": "1.1.1.1",
            "remote_port": 853,
            "rx_bytes": 1024,
            "tx_bytes": 512
        }
    ]"#;
    let rows = parse_windows_net_tcp_json(array_json);
    assert_eq!(
        rows,
        vec![
            (2222, "140.82.121.4".to_string(), 443, 65_536, 4_096),
            (3333, "1.1.1.1".to_string(), 853, 1_024, 512),
        ]
    );

    let single_obj = r#"{
        "OwningProcess": 777,
        "RemoteAddress": "8.8.8.8",
        "RemotePort": 443
    }"#;
    let single_rows = parse_windows_net_tcp_json(single_obj);
    assert_eq!(single_rows, vec![(777, "8.8.8.8".to_string(), 443, 0, 0)]);

    assert!(parse_windows_net_tcp_json("not json").is_empty());
}

#[test]
fn bandwidth_sampler_computes_accurate_delta_rates_and_handles_resets() {
    let mut sampler = BandwidthSampler::new();
    let t0 = Instant::now();

    let tick0 = vec![
        BandwidthRawSample {
            pid: 100,
            process_name: "curl".to_string(),
            remote_host: Some("93.184.216.34".to_string()),
            remote_port: Some(443),
            rx_bytes: 1_000,
            tx_bytes: 500,
            active_sockets: 1,
        },
        BandwidthRawSample {
            pid: 200,
            process_name: "cargo".to_string(),
            remote_host: Some("1.1.1.1".to_string()),
            remote_port: Some(443),
            rx_bytes: 2_000,
            tx_bytes: 1_000,
            active_sockets: 1,
        },
    ];

    let snap0 =
        sampler.sample_with_observations(t0, BandwidthCaptureMode::KernelZeroDriver, None, &tick0);
    assert_eq!(snap0.total_rx_bytes_per_sec, 0);
    assert_eq!(snap0.total_tx_bytes_per_sec, 0);
    assert_eq!(snap0.processes.len(), 2);

    // 2 seconds later: pid 100 gained +4000 rx / +1000 tx => 2000 rx/s, 500 tx/s
    // pid 200 gained +2000 rx / +600 tx => 1000 rx/s, 300 tx/s
    let tick1 = vec![
        BandwidthRawSample {
            pid: 100,
            process_name: "curl".to_string(),
            remote_host: Some("93.184.216.34".to_string()),
            remote_port: Some(443),
            rx_bytes: 5_000,
            tx_bytes: 1_500,
            active_sockets: 1,
        },
        BandwidthRawSample {
            pid: 200,
            process_name: "cargo".to_string(),
            remote_host: Some("1.1.1.1".to_string()),
            remote_port: Some(443),
            rx_bytes: 4_000,
            tx_bytes: 1_600,
            active_sockets: 1,
        },
    ];

    let snap1 = sampler.sample_with_observations(
        t0 + Duration::from_secs(2),
        BandwidthCaptureMode::KernelZeroDriver,
        None,
        &tick1,
    );
    assert_eq!(snap1.total_rx_bytes_per_sec, 3_000);
    assert_eq!(snap1.total_tx_bytes_per_sec, 800);
    assert_eq!(snap1.processes[0].pid, 100);
    assert_eq!(snap1.processes[0].rx_bytes_per_sec, 2_000);
    assert_eq!(snap1.processes[0].tx_bytes_per_sec, 500);
    assert_eq!(snap1.processes[0].top_hosts[0].remote_host, "93.184.216.34");
    assert_eq!(snap1.processes[0].top_hosts[0].rx_bytes_per_sec, 2_000);
    assert_eq!(snap1.top_remote_hosts.len(), 2);
    assert_eq!(snap1.top_remote_hosts[0].remote_host, "93.184.216.34");
    assert_eq!(snap1.top_remote_hosts[0].rx_bytes_per_sec, 2_000);

    // 2 seconds later: pid 100 counter resets downward (socket closed) -> saturating_sub => 0 rate.
    let tick2 = vec![BandwidthRawSample {
        pid: 100,
        process_name: "curl".to_string(),
        remote_host: Some("93.184.216.34".to_string()),
        remote_port: Some(443),
        rx_bytes: 100,
        tx_bytes: 50,
        active_sockets: 1,
    }];
    let snap2 = sampler.sample_with_observations(
        t0 + Duration::from_secs(4),
        BandwidthCaptureMode::KernelZeroDriver,
        None,
        &tick2,
    );
    assert_eq!(snap2.total_rx_bytes_per_sec, 0);
    assert_eq!(snap2.total_tx_bytes_per_sec, 0);
    assert_eq!(snap2.processes[0].rx_bytes_total, 100);
}

#[test]
fn parses_linux_psi_cpu_io_and_memory() {
    let cpu_raw = "some avg10=1.25 avg60=0.80 avg300=0.35 total=9876543\n";
    let cpu_psi = parse_linux_psi_file(cpu_raw);
    let Some(cpu_some) = cpu_psi.some else {
        panic!("expected some line in cpu PSI");
    };
    assert!((cpu_some.avg10 - 1.25).abs() < 1e-4);
    assert!((cpu_some.avg60 - 0.80).abs() < 1e-4);
    assert!((cpu_some.avg300 - 0.35).abs() < 1e-4);
    assert_eq!(cpu_some.total_us, 9_876_543);
    assert!(cpu_psi.full.is_none());

    let io_raw = "\
some avg10=4.50 avg60=2.10 avg300=1.05 total=555000
full avg10=1.75 avg60=0.90 avg300=0.40 total=222000
";
    let io_psi = parse_linux_psi_file(io_raw);
    assert!(io_psi.some.is_some());
    let Some(io_full) = io_psi.full else {
        panic!("expected full line in io PSI");
    };
    assert!((io_full.avg10 - 1.75).abs() < 1e-4);
    assert_eq!(io_full.total_us, 222_000);
}

#[test]
fn parses_linux_fdinfo_drm_and_ignores_non_drm() {
    let drm_raw = "\
pos:\t0
flags:\t02100002
drm-driver:\tamdgpu
drm-client-id:\t42
drm-engine-gfx:\t12000000 ns
drm-engine-compute:\t45000000 ns
drm-memory-vram:\t512 MiB
drm-resident-vram:\t256 MiB
drm-memory-gtt:\t64 MiB
";
    let Some(parsed) = parse_linux_fdinfo_drm(drm_raw) else {
        panic!("expected DRM fdinfo to parse");
    };
    assert_eq!(parsed.driver, "amdgpu");
    assert_eq!(parsed.engine, "compute");
    assert_eq!(parsed.busy_ns, 57_000_000);
    assert_eq!(parsed.vram_bytes, 256 * 1024 * 1024);
    assert_eq!(parsed.gtt_bytes, 64 * 1024 * 1024);

    let intel_raw = "\
drm-driver:\ti915
drm-engine-render:\t500 us
drm-memory-vram0:\t1 GiB
drm-memory-gtt:\t1024 KiB
";
    let Some(intel) = parse_linux_fdinfo_drm(intel_raw) else {
        panic!("expected i915 DRM fdinfo to parse");
    };
    assert_eq!(intel.driver, "i915");
    assert_eq!(intel.engine, "render");
    assert_eq!(intel.busy_ns, 500_000);
    assert_eq!(intel.vram_bytes, 1024 * 1024 * 1024);
    assert_eq!(intel.gtt_bytes, 1024 * 1024);

    assert!(parse_linux_fdinfo_drm("pos:\t0\nflags:\t0100000\n").is_none());
}

#[test]
fn parses_macos_memory_pressure_and_ioreg_apple_silicon() {
    let mp_raw = "\
The system has 34359738368 (2097152 pages with a page size of 16384).
System-wide memory free percentage: 64%
";
    let (level, free_pct) = parse_macos_memory_pressure(mp_raw);
    assert_eq!(level.as_deref(), Some("normal"));
    assert_eq!(free_pct, Some(64.0));

    let mp_warn = "System-wide memory free percentage: 22%\nMemory pressure level: warn\n";
    let (warn_level, warn_pct) = parse_macos_memory_pressure(mp_warn);
    assert_eq!(warn_level.as_deref(), Some("warn"));
    assert_eq!(warn_pct, Some(22.0));

    let ioreg_raw = r#"
+-o AppleARMIODevice  <class AppleARMIODevice, id 0x100000100>
    {
      "CPU Power" = 5.25
      "GPU Power" = 1.80
      "ANE Power" = 0.40
      "Package Power" = 7.45
      "cpu-temp" = 49.5
      "gpu-temp" = 43.0
    }
+-o IONVMeBlockStorageDevice  <class IONVMeBlockStorageDevice, id 0x100000200>
    +-o IONVMeSMART  <class IONVMeSMART>
      {
        "Temperature" = 310
        "Percentage Used" = 4
      }
"#;
    let sensors = parse_macos_ioreg_apple_silicon(ioreg_raw, Some("Apple M3 Pro"), Some(mp_raw));
    assert_eq!(sensors.soc_model.as_deref(), Some("Apple M3 Pro"));
    assert_eq!(sensors.cpu_power_watts, Some(5.25));
    assert_eq!(sensors.gpu_power_watts, Some(1.80));
    assert_eq!(sensors.ane_power_watts, Some(0.40));
    assert_eq!(sensors.package_power_watts, Some(7.45));
    assert_eq!(sensors.cpu_temp_celsius, Some(49.5));
    assert_eq!(sensors.gpu_temp_celsius, Some(43.0));
    assert_eq!(sensors.memory_pressure_level.as_deref(), Some("normal"));
    assert_eq!(sensors.memory_free_percent, Some(64.0));
    // 310 K - 273.15 = 36.85 C
    let Some(nvme_c) = sensors.nvme_temp_celsius else {
        panic!("expected NVMe temp");
    };
    assert!((nvme_c - 36.85).abs() < 0.05);
    assert_eq!(sensors.nvme_percentage_used, Some(4));
    assert_eq!(sensors.thermal_zones.len(), 2);
}

#[test]
fn parses_systemd_durations_summary_blame_and_critical_chain() {
    assert_eq!(parse_systemd_duration_ms("1min 2.345s"), Some(62_345));
    assert_eq!(parse_systemd_duration_ms("12.345s"), Some(12_345));
    assert_eq!(parse_systemd_duration_ms("842ms"), Some(842));
    assert_eq!(parse_systemd_duration_ms("450us"), Some(0));
    assert_eq!(parse_systemd_duration_ms("1500us"), Some(2));
    assert_eq!(parse_systemd_duration_ms("invalid"), None);

    let summary_raw = "\
Startup finished in 3.200s (firmware) + 1.100s (loader) + 2.500s (kernel) + 1.800s (initrd) + 8.400s (userspace) = 17.000s
graphical.target reached after 8.350s in userspace.
";
    let Some(report) = parse_systemd_analyze_summary(summary_raw) else {
        panic!("expected systemd-analyze summary to parse");
    };
    assert_eq!(report.platform, "linux");
    assert_eq!(report.total_boot_ms, 17_000);
    assert_eq!(report.firmware_ms, Some(3_200));
    assert_eq!(report.loader_ms, Some(1_100));
    assert_eq!(report.kernel_ms, Some(2_500));
    assert_eq!(report.userspace_ms, Some(8_400));
    assert_eq!(report.phases.len(), 5);
    assert_eq!(report.phases[0].kind, BootPhaseKind::Firmware);
    assert_eq!(report.phases[0].start_ms, 0);
    assert_eq!(report.phases[1].start_ms, 3_200);
    assert_eq!(report.phases[2].start_ms, 4_300);
    assert_eq!(report.phases[3].kind, BootPhaseKind::Initrd);
    assert_eq!(report.phases[3].start_ms, 6_800);
    assert_eq!(report.phases[4].kind, BootPhaseKind::Userspace);
    assert_eq!(report.phases[4].start_ms, 8_600);
    assert_eq!(report.phases[4].duration_ms, 8_400);

    let blame_raw = "\
         842ms systemd-udev-settle.service
1min 2.345s heavy-db.service
      4.512s NetworkManager-wait-online.service
";
    let blame = parse_systemd_analyze_blame(blame_raw, 2);
    assert_eq!(blame.len(), 2);
    assert_eq!(blame[0].name, "heavy-db.service");
    assert_eq!(blame[0].duration_ms, 62_345);
    assert_eq!(blame[1].name, "NetworkManager-wait-online.service");
    assert_eq!(blame[1].duration_ms, 4_512);

    let chain_raw = "\
The time when unit became active or started is printed after the \"@\" character.
The time the unit took to start is printed after the \"+\" character.

graphical.target @8.350s
└─multi-user.target @8.349s
  └─NetworkManager-wait-online.service @3.800s +4.512s
";
    let chain = parse_systemd_analyze_critical_chain(chain_raw);
    assert_eq!(
        chain,
        vec![
            "graphical.target @8.350s".to_string(),
            "multi-user.target @8.349s".to_string(),
            "NetworkManager-wait-online.service @3.800s +4.512s".to_string(),
        ]
    );
}

#[test]
fn parses_macos_boot_profile_and_windows_boot_events_xml() {
    let boottime = "{ sec = 1733200000, usec = 123456 } Tue Dec  3 04:26:40 2026";
    let launchd_log = "\
firmware: 1.500s
bootloader: 900ms
kernel: 2.200s
userspace: 4.100s
com.apple.Spotlight.mds took 620ms
com.apple.WindowServer took 1.150s
";
    let mac_report = parse_macos_boot_profile(boottime, launchd_log);
    assert_eq!(mac_report.platform, "macos");
    assert_eq!(mac_report.firmware_ms, Some(1_500));
    assert_eq!(mac_report.loader_ms, Some(900));
    assert_eq!(mac_report.kernel_ms, Some(2_200));
    assert_eq!(mac_report.userspace_ms, Some(4_100));
    assert_eq!(mac_report.total_boot_ms, 8_700);
    assert_eq!(mac_report.phases.len(), 4);
    assert_eq!(mac_report.phases[3].start_ms, 4_600);
    assert_eq!(mac_report.slowest_services.len(), 2);
    assert_eq!(
        mac_report.slowest_services[0].name,
        "com.apple.WindowServer"
    );
    assert_eq!(mac_report.slowest_services[0].duration_ms, 1_150);

    let win_xml = r#"
<Events>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <EventID>100</EventID>
    </System>
    <EventData>
      <Data Name='BootTime'>24500</Data>
      <Data Name='MainPathBootTime'>14200</Data>
      <Data Name='BootPostBootTime'>10300</Data>
      <Data Name='BootKernelInitDuration'>2100</Data>
      <Data Name='BootDriverInitDuration'>1800</Data>
    </EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>101</EventID>
    </System>
    <EventData>
      <Data Name="FriendlyName">Microsoft OneDrive</Data>
      <Data Name="TotalTime">3200</Data>
      <Data Name="DegradationTime">1800</Data>
    </EventData>
  </Event>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <EventID>103</EventID>
    </System>
    <EventData>
      <Data Name='ServiceFriendlyName'>Windows Search</Data>
      <Data Name='ServiceTotalTime'>4500</Data>
      <Data Name='ServiceDegradationTime'>2100</Data>
    </EventData>
  </Event>
</Events>
"#;
    let win_report = parse_windows_boot_events_xml(win_xml);
    assert_eq!(win_report.platform, "windows");
    assert_eq!(win_report.total_boot_ms, 24_500);
    assert_eq!(win_report.kernel_ms, Some(2_100));
    assert_eq!(win_report.phases.len(), 4);
    assert_eq!(win_report.phases[0].name, "kernel-init");
    assert_eq!(win_report.phases[0].start_ms, 0);
    assert_eq!(win_report.phases[1].name, "driver-init");
    assert_eq!(win_report.phases[1].start_ms, 2_100);
    assert_eq!(win_report.phases[2].name, "session-userspace");
    assert_eq!(win_report.phases[2].start_ms, 3_900);
    assert_eq!(win_report.phases[2].duration_ms, 10_300);
    assert_eq!(win_report.phases[3].name, "post-boot");
    assert_eq!(win_report.phases[3].start_ms, 14_200);
    assert_eq!(win_report.phases[3].duration_ms, 10_300);

    assert_eq!(win_report.slowest_services.len(), 2);
    assert_eq!(win_report.slowest_services[0].name, "Windows Search");
    assert_eq!(win_report.slowest_services[0].duration_ms, 4_500);
    assert_eq!(win_report.slowest_services[1].name, "Microsoft OneDrive");
    assert_eq!(win_report.slowest_services[1].duration_ms, 3_200);
}

#[test]
fn live_bounded_smoke_probes_complete_quickly() {
    let is_ci = std::env::var_os("CI").is_some();
    let empty_inspector = MockProcessBackend::new(vec![], 1);
    let empty_start = Instant::now();
    let empty_bw = sample_process_bandwidth(&empty_inspector, true);
    assert!(empty_bw.processes.is_empty());
    assert!(empty_bw.top_remote_hosts.is_empty());
    assert!(empty_start.elapsed() < Duration::from_secs(5));

    let sys_inspector = SysProcessBackend::new();
    let bw_start = Instant::now();
    let bw = sample_process_bandwidth(&sys_inspector, true);
    assert!(bw_start.elapsed() < Duration::from_secs(if is_ci { 12 } else { 4 }));
    #[cfg(target_os = "linux")]
    {
        // Unless test runner has CAP_NET_RAW, fallback_note explains zero-driver fallback.
        if bw.capture_mode == BandwidthCaptureMode::KernelZeroDriver {
            assert!(bw.fallback_note.is_some());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bw;

    let sensors_start = Instant::now();
    let sensors = sample_deep_sensors(&sys_inspector);
    assert!(!sensors.platform.is_empty());
    assert!(sensors_start.elapsed() < Duration::from_secs(if is_ci { 12 } else { 4 }));

    let boot_start = Instant::now();
    let boot = profile_boot_time();
    assert!(!boot.platform.is_empty());
    assert!(boot_start.elapsed() < Duration::from_secs(if is_ci { 15 } else { 6 }));
}
