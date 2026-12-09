use broomie_monitor::resources::{
    EnergyImpactTier, ProcessEnergyInput, ResourceMonitor, ResourceSampleCadence,
    compute_process_energy_impacts, compute_process_energy_score,
};
use broomie_monitor::sensors::{
    AppleSiliconSensors, aggregate_pdh_gpu_utilization, build_macos_ane_npu_telemetry,
    build_windows_npu_from_pdh, normalize_gpu_vendor_id, parse_linux_accel_npu_sysfs,
    parse_linux_fdinfo_drm, parse_linux_proc_status_ctxt_switches, parse_linux_psi_file,
    parse_macos_ioaccelerator_ioreg, parse_macos_ioreg_apple_silicon,
    parse_macos_ioreport_channels, parse_macos_memory_pressure, parse_pdh_gpu_engine_instance,
    sample_deep_sensors,
};
use broomie_platform::process::mock::MockProcessBackend;

#[test]
fn sensors_linux_psi_drm_fdinfo_and_ctxt_switches_parsers() {
    let psi = parse_linux_psi_file(
        "some avg10=1.25 avg60=2.50 avg300=0.75 total=123456\nfull avg10=0.50 avg60=0.20 avg300=0.05 total=9876\n",
    );
    assert!(psi.some.is_some());
    assert!(psi.full.is_some());
    if let Some(some) = psi.some {
        assert!((some.avg10 - 1.25).abs() < 0.01);
        assert_eq!(some.total_us, 123_456);
    }

    let empty_psi = parse_linux_psi_file("corrupt line without values");
    assert!(empty_psi.some.is_none());
    assert!(empty_psi.full.is_none());

    let fdinfo = parse_linux_fdinfo_drm(
        "drm-driver:\tamdgpu\ndrm-engine-gfx:\t4200000 ns\ndrm-resident-vram:\t1048576 KiB\ndrm-resident-gtt:\t524288 KiB\n",
    );
    assert!(fdinfo.is_some());
    if let Some(parsed) = fdinfo {
        assert_eq!(parsed.driver, "amdgpu");
        assert_eq!(parsed.busy_ns, 4_200_000);
        assert_eq!(parsed.vram_bytes, 1024 * 1024 * 1024);
        assert_eq!(parsed.gtt_bytes, 512 * 1024 * 1024);
    }
    assert!(parse_linux_fdinfo_drm("drm-engine-gfx:\t100 ns\n").is_none());

    assert_eq!(
        parse_linux_proc_status_ctxt_switches(
            "Name:\tworker\nvoluntary_ctxt_switches:\t120\nnonvoluntary_ctxt_switches:\t30\n"
        ),
        Some(150)
    );
    assert_eq!(
        parse_linux_proc_status_ctxt_switches("Name:\tworker\n"),
        None
    );
}

#[test]
fn sensors_macos_and_windows_pdh_parsers_and_npu_builders() {
    let (lvl_crit, pct_crit) =
        parse_macos_memory_pressure("System-wide memory free percentage: 9.5%\nLevel: CRITICAL\n");
    assert_eq!(lvl_crit.as_deref(), Some("critical"));
    assert!(pct_crit.is_some_and(|v| (v - 9.5).abs() < 0.05));

    let (lvl_inferred, pct_warn) =
        parse_macos_memory_pressure("System-wide memory free percentage: 28%\n");
    assert_eq!(lvl_inferred.as_deref(), Some("warn"));
    assert!(pct_warn.is_some_and(|v| (v - 28.0).abs() < 0.05));

    let ioreg_sample = "\
+-o AppleNVMeController <class AppleNVMeController>
  \"Temperature\" = 313
  \"Percentage Used\" = 4
+-o ApplePMGR <class ApplePMGR>
  \"CPU Power (mW)\" = 4500
  \"GPU Power (mW)\" = 2200
  \"ANE Power (mW)\" = 300
  \"CPU Die Temp\" = 54.5
  \"GPU Temp\" = 48.0
";
    let apple = parse_macos_ioreg_apple_silicon(
        ioreg_sample,
        Some("Apple M3 Pro"),
        Some("System-wide memory free percentage: 72%\nNormal"),
    );
    assert_eq!(apple.soc_model.as_deref(), Some("Apple M3 Pro"));
    assert_eq!(apple.memory_pressure_level.as_deref(), Some("normal"));
    assert_eq!(apple.nvme_percentage_used, Some(4));
    assert!(
        apple
            .nvme_temp_celsius
            .is_some_and(|c| (c - 39.85).abs() < 1.0)
    );
    assert!(apple.cpu_power_watts.is_some_and(|w| (w - 4.5).abs() < 0.1));

    let gpus = parse_macos_ioaccelerator_ioreg(
        "+-o AGXAcceleratorG15 <class AGXAcceleratorG15>\n  \"model\" = \"Apple M3 Pro\"\n  \"PerformanceStatistics\" = {\"Device Utilization %\" = 34, \"In use system memory\" = 8388608, \"Alloc system memory\" = 16777216}\n",
    );
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].vendor, "Apple M3 Pro");
    assert!(gpus[0].busy_percent.is_some_and(|b| (b - 34.0).abs() < 0.1));

    let ioreport = parse_macos_ioreport_channels(
        &[
            ("GPU Stats", "GPUPH", 30, 100),
            ("ANE Stats", "ANE_ACTIVE", 45, 100),
            ("Energy Model", "PCPU", 2_000_000, 0),
            ("Energy Model", "GPU Energy", 1_500_000, 0),
            ("Energy Model", "ANE Energy", 500_000, 0),
        ],
        1.0,
    );
    assert!(
        ioreport
            .gpu_busy_percent
            .is_some_and(|g| (g - 30.0).abs() < 0.1)
    );
    assert!(
        ioreport
            .ane_busy_percent
            .is_some_and(|a| (a - 45.0).abs() < 0.1)
    );
    assert!(
        ioreport
            .cpu_power_watts
            .is_some_and(|w| (w - 2.0).abs() < 0.05)
    );

    let parsed_pdh = parse_pdh_gpu_engine_instance(
        "pid_4242_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D",
    );
    assert!(parsed_pdh.is_some());
    assert!(parse_pdh_gpu_engine_instance("bad_instance").is_none());

    let pdh_summary = aggregate_pdh_gpu_utilization(&[
        (
            "pid_4242_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D",
            42.5,
        ),
        (
            "pid_777_luid_0x00000000_0x00010A42_phys_0_eng_2_engtype_NPU",
            18.0,
        ),
        ("invalid_neg", -5.0),
        ("invalid_nan", f64::NAN),
    ]);
    assert!(pdh_summary.total_busy_percent >= 42.0);
    assert!(
        pdh_summary
            .npu_busy_percent
            .is_some_and(|n| (n - 18.0).abs() < 0.5)
    );
    assert!(!pdh_summary.per_pid_usage.is_empty());

    assert_eq!(normalize_gpu_vendor_id(0x10DE), "NVIDIA");
    assert_eq!(normalize_gpu_vendor_id(0x1002), "AMD");
    assert_eq!(normalize_gpu_vendor_id(0x8086), "Intel");
    assert_eq!(normalize_gpu_vendor_id(0x1414), "Microsoft");
    assert_eq!(normalize_gpu_vendor_id(0x106B), "Apple");
    assert_eq!(normalize_gpu_vendor_id(0xFFFF), "Unknown");

    let linux_npu = parse_linux_accel_npu_sysfs(
        "accel0",
        Some("amdxdna"),
        Some("0x1022"),
        Some("0x1502"),
        Some("65.5"),
        Some(3_500_000),
        Some(64 * 1024 * 1024),
    );
    assert!(linux_npu.available);
    assert_eq!(linux_npu.vendor.as_deref(), Some("AMD"));
    assert!(
        linux_npu
            .utilization_percent
            .is_some_and(|u| (u - 65.5).abs() < 0.1)
    );
    assert!(
        linux_npu
            .power_watts
            .is_some_and(|w| (w - 3.5).abs() < 0.05)
    );

    let apple_npu = build_macos_ane_npu_telemetry(
        &AppleSiliconSensors {
            soc_model: Some("Apple M3 Pro".to_string()),
            ane_power_watts: Some(0.45),
            ..Default::default()
        },
        Some(22.0),
    );
    assert!(apple_npu.available);
    assert_eq!(apple_npu.vendor.as_deref(), Some("Apple"));

    let intel_mac_npu = build_macos_ane_npu_telemetry(&AppleSiliconSensors::default(), None);
    assert!(!intel_mac_npu.available);

    let win_npu = build_windows_npu_from_pdh(Some(&pdh_summary));
    assert!(win_npu.available);
    assert!(!build_windows_npu_from_pdh(None).available);

    let snapshot = sample_deep_sensors(&MockProcessBackend::default());
    // Ensure snapshot populates host platform safely without panicking on any OS.
    assert!(!snapshot.platform.is_empty());
}

#[test]
fn resource_monitor_and_energy_impact_scoring() -> Result<(), Box<dyn std::error::Error>> {
    // Non-finite inputs must sanitize safely to 0.0 without NaN propagation.
    let (nan_score, nan_tier) =
        compute_process_energy_score(f32::NAN, f64::INFINITY, -100.0, Some(f32::NAN));
    assert!((nan_score - 0.0).abs() < f32::EPSILON);
    assert_eq!(nan_tier, EnergyImpactTier::Low);

    let ranked = compute_process_energy_impacts(
        &[
            ProcessEnergyInput {
                pid: 10,
                name: "idle-helper".to_string(),
                cpu_percent: 0.2,
                wakeups_per_sec: 1.0,
                disk_io_bytes_per_sec: 0.0,
                gpu_busy_percent: None,
            },
            ProcessEnergyInput {
                pid: 20,
                name: "heavy-compiler".to_string(),
                cpu_percent: 180.0,
                wakeups_per_sec: 5000.0,
                disk_io_bytes_per_sec: 50.0 * 1024.0 * 1024.0,
                gpu_busy_percent: Some(40.0),
            },
        ],
        5,
    );
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].pid, 20);
    assert_eq!(ranked[0].impact_tier, EnergyImpactTier::VeryHigh);
    assert!(ranked[0].power_score >= ranked[1].power_score);

    let mut monitor = ResourceMonitor::new_with_options(
        ResourceSampleCadence {
            disk_refresh_ticks: 2,
            component_refresh_ticks: 2,
            gpu_refresh_ticks: 2,
            wakeup_refresh_ticks: 2,
        },
        false,
    )?;
    let s1 = monitor.sample();
    let s2 = monitor.sample();
    let s3 = monitor.force_refresh();

    assert!(s1.mem_total_bytes > 0);
    assert!(s2.cpu_total_percent.is_finite());
    assert!(s3.cpu_total_percent.is_finite());
    assert!(s1.cpu_total_percent >= 0.0);

    Ok(())
}
