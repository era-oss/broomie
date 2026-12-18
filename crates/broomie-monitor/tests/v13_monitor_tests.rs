use std::path::PathBuf;

use broomie_monitor::{
    ALLOWED_TRIGGER_HOOK_PRESETS, AppleSiliconSensors, DeepSensorsSnapshot, DiskStats,
    HardwareHealthSnapshot, NpuTelemetry, ProBalancePolicy, ProBalanceTracker,
    ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessGpuUsage, ResourceSnapshot,
    TriggerActionKind, TriggerComparator, TriggerEvaluationContext, TriggerEvaluator,
    TriggerMetric, ValidatedTriggerHook, aggregate_pdh_gpu_utilization,
    aggregate_processes_with_classifier, build_macos_ane_npu_telemetry, build_windows_npu_from_pdh,
    default_public_ip_trigger_rule, evaluate_probalance_candidates_at, parse_linux_accel_npu_sysfs,
    run_probalance_pass, sample_deep_sensors, validate_trigger_hook_target,
};
use broomie_platform::{
    MockProcessBackend, ProcessGroupKey, ProcessInfo, ProcessStatus, classify_windows_app_group,
    parse_linux_cgroup_v2, parse_macos_bundle_group,
};
use broomie_storage::TriggerRuleRecord;
use chrono::{Duration, Utc};

fn mk_proc(pid: u32, name: &str, exe: Option<&str>, cpu: f32, mem: u64) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: exe.map(PathBuf::from),
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent: cpu,
        memory_bytes: mem,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 120,
        listening_ports: Vec::new(),
    }
}

#[test]
fn trigger_engine_covers_all_variants_sustained_windows_cooldown_and_safe_hooks() {
    assert_eq!(TriggerMetric::ALL.len(), 12);
    assert_eq!(TriggerActionKind::ALL.len(), 6);

    for m in TriggerMetric::ALL {
        assert_eq!(TriggerMetric::from_str_id(m.as_str()), Some(m));
    }
    for a in TriggerActionKind::ALL {
        assert_eq!(TriggerActionKind::from_str_id(a.as_str()), Some(a));
    }

    // PublicIpChanged defaults disabled & never fires unless opt-in is true.
    let t0 = Utc::now();
    let mut ip_rule = default_public_ip_trigger_rule(t0.timestamp_millis());
    assert!(!ip_rule.enabled);

    let mut eval = TriggerEvaluator::new();
    let no_opt_ctx = TriggerEvaluationContext {
        now: t0,
        public_ip: Some("198.51.100.1".to_string()),
        public_ip_opt_in: false,
        ..Default::default()
    };
    assert!(eval.evaluate(&[ip_rule.clone()], &no_opt_ctx).is_empty());

    // Even when rule is enabled, opt_in=false blocks evaluation.
    ip_rule.enabled = true;
    assert!(eval.evaluate(&[ip_rule.clone()], &no_opt_ctx).is_empty());

    // Build context from ResourceSnapshot & HardwareHealthSnapshot.
    let res = ResourceSnapshot {
        captured_at: t0,
        cpu_total_percent: 91.5,
        cpu_per_core: vec![91.5],
        load_avg: [4.0, 3.0, 2.0],
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        mem_used_bytes: 15 * 1024 * 1024 * 1024,
        mem_available_bytes: 1024 * 1024 * 1024,
        swap_total_bytes: 4 * 1024 * 1024 * 1024,
        swap_used_bytes: 3 * 1024 * 1024 * 1024,
        net_rx_bytes_per_sec: 0.0,
        net_tx_bytes_per_sec: 0.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p1".to_string(),
            mount_point: PathBuf::from("/"),
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 4 * 1024 * 1024 * 1024,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
        }],
        top_processes: Vec::new(),
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(88.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    };
    let hw = HardwareHealthSnapshot {
        battery: None,
        smart_disks: Vec::new(),
        bluetooth_batteries: Vec::new(),
    };
    let snap_ctx = TriggerEvaluationContext::from_snapshots(&res, Some(&hw), &[], t0);
    assert!(snap_ctx.ram_percent.expect("ram pct") > 90.0);
    assert!((snap_ctx.min_disk_free_gib.expect("disk gib") - 4.0).abs() < 0.01);
    assert!(!snap_ctx.public_ip_opt_in);

    let disk_rule = TriggerRuleRecord {
        id: "low-disk".to_string(),
        name: "Low Disk".to_string(),
        enabled: true,
        metric: TriggerMetric::DiskFreeGib.as_str().to_string(),
        comparator: TriggerComparator::Lt.as_str().to_string(),
        threshold_value: 10.0,
        sustained_secs: 60,
        action_kind: TriggerActionKind::DryRunCleanPreview.as_str().to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: 0,
        updated_at_ms: 0,
    };

    // Single sample starts window without firing.
    assert!(
        eval.evaluate(std::slice::from_ref(&disk_rule), &snap_ctx)
            .is_empty()
    );

    // After 60s sustained -> fires DryRunCleanPreview.
    let mut snap_ctx_later = snap_ctx.clone();
    snap_ctx_later.now = t0 + Duration::seconds(65);
    let fired = eval.evaluate(std::slice::from_ref(&disk_rule), &snap_ctx_later);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].action_kind, TriggerActionKind::DryRunCleanPreview);

    // Cooldown suppresses repeat firing at +120s.
    snap_ctx_later.now = t0 + Duration::seconds(120);
    assert!(eval.evaluate(&[disk_rule], &snap_ctx_later).is_empty());

    // Hook validation strictly rejects shells and allows presets / canonical non-shell binaries.
    for preset in ALLOWED_TRIGGER_HOOK_PRESETS {
        assert_eq!(
            validate_trigger_hook_target(preset).expect("allowlisted preset"),
            ValidatedTriggerHook::AllowlistedPreset((*preset).to_string())
        );
    }
    assert!(validate_trigger_hook_target("sh -c 'echo hi'").is_err());
    assert!(validate_trigger_hook_target("cmd /C calc").is_err());
    assert!(validate_trigger_hook_target("/bin/bash -c id").is_err());
    assert!(validate_trigger_hook_target("bin/relative").is_err());

    #[cfg(unix)]
    {
        if std::path::Path::new("/usr/bin/true").is_file() {
            let valid = validate_trigger_hook_target("/usr/bin/true").expect("non-shell binary");
            assert!(matches!(
                valid,
                ValidatedTriggerHook::CanonicalExecutable { .. }
            ));
        }
    }
}

#[test]
fn npu_telemetry_probes_all_platforms_and_handles_absent_gracefully() {
    let amd = parse_linux_accel_npu_sysfs(
        "accel0",
        Some("amdxdna"),
        Some("0x1022"),
        Some("0x1502"),
        Some("37.5"),
        Some(4_500_000),
        Some(64 * 1024 * 1024),
    );
    assert!(amd.available);
    assert_eq!(amd.vendor.as_deref(), Some("AMD"));
    assert_eq!(amd.driver.as_deref(), Some("amdxdna"));
    assert_eq!(amd.utilization_percent, Some(37.5));
    assert_eq!(amd.power_watts, Some(4.5));

    let mac = build_macos_ane_npu_telemetry(
        &AppleSiliconSensors {
            soc_model: Some("Apple M3 Max".to_string()),
            ane_power_watts: Some(1.8),
            ..Default::default()
        },
        Some(22.0),
    );
    assert!(mac.available);
    assert_eq!(mac.vendor.as_deref(), Some("Apple"));
    assert_eq!(mac.utilization_percent, Some(22.0));
    assert_eq!(mac.power_watts, Some(1.8));

    let pdh = aggregate_pdh_gpu_utilization(&[(
        "pid_777_luid_0x00000000_0x00010000_phys_0_eng_0_engtype_NPU",
        41.0,
    )]);
    let win_npu = build_windows_npu_from_pdh(Some(&pdh));
    assert!(win_npu.available);
    assert_eq!(win_npu.utilization_percent, Some(41.0));

    let absent_win = build_windows_npu_from_pdh(None);
    assert!(!absent_win.available);
    assert!(absent_win.note.is_some());

    // Backward-compatible serde deserialization when `npu` field is missing from older JSON.
    let legacy_json = r#"{
        "captured_at": "2026-01-01T00:00:00Z",
        "platform": "linux",
        "apple_silicon": null,
        "linux_psi": null,
        "gpus": [],
        "process_gpu_usage": [],
        "notes": []
    }"#;
    let decoded: DeepSensorsSnapshot =
        serde_json::from_str(legacy_json).expect("deserialize snapshot without npu");
    assert_eq!(decoded.npu, None);

    // Live smoke check returns `npu: Some(...)` without panicking.
    let mock = MockProcessBackend::new(vec![mk_proc(1, "init", None, 0.0, 1024)], 999);
    let live = sample_deep_sensors(&mock);
    let live_npu: NpuTelemetry = live.npu.expect("live npu telemetry populated");
    if !live_npu.available {
        assert!(live_npu.note.is_some());
    }
}

#[test]
fn app_aggregation_rolls_up_cross_os_groups_and_joins_resources() {
    let procs = vec![
        mk_proc(
            10,
            "snap-code",
            Some("/snap/code/1/usr/share/code/code"),
            14.0,
            200_000,
        ),
        mk_proc(
            11,
            "snap-helper",
            Some("/snap/code/1/usr/share/code/code"),
            6.0,
            100_000,
        ),
        mk_proc(
            20,
            "Safari",
            Some("/Applications/Safari.app/Contents/MacOS/Safari"),
            8.0,
            150_000,
        ),
        mk_proc(30, "notepad.exe", None, 2.0, 50_000),
        mk_proc(40, "svchost.exe", None, 1.0, 25_000),
    ];

    let bw = ProcessBandwidthSnapshot {
        captured_at: Utc::now(),
        capture_mode: broomie_monitor::BandwidthCaptureMode::KernelZeroDriver,
        fallback_note: None,
        total_rx_bytes_per_sec: 1200,
        total_tx_bytes_per_sec: 400,
        processes: vec![ProcessBandwidthEntry {
            pid: 10,
            process_name: "snap-code".to_string(),
            rx_bytes_total: 1000,
            tx_bytes_total: 500,
            rx_bytes_per_sec: 1200,
            tx_bytes_per_sec: 400,
            active_sockets: 1,
            top_hosts: Vec::new(),
        }],
        top_remote_hosts: Vec::new(),
    };

    let gpu = DeepSensorsSnapshot {
        captured_at: Utc::now(),
        platform: "linux".to_string(),
        apple_silicon: None,
        linux_psi: None,
        gpus: Vec::new(),
        process_gpu_usage: vec![ProcessGpuUsage {
            pid: 11,
            process_name: "snap-helper".to_string(),
            driver: "i915".to_string(),
            engine: "render".to_string(),
            busy_ns: 100,
            vram_bytes: 64 * 1024 * 1024,
            gtt_bytes: 0,
        }],
        npu: None,
        notes: Vec::new(),
        fans: Vec::new(),
        thermal_throttle: broomie_monitor::ThermalThrottleState::Unknown,
        fanless_hint: false,
    };

    let classifier = |p: &ProcessInfo| -> ProcessGroupKey {
        match p.pid {
            10 | 11 => parse_linux_cgroup_v2(
                "0::/user.slice/snap.code.code-10.scope",
                &p.name,
                p.exe.as_deref(),
            ),
            20 => {
                parse_macos_bundle_group(p.exe.as_deref(), Some("com.apple.Safari"), Some("Safari"))
                    .expect("safari bundle")
            }
            30 => classify_windows_app_group(
                Some("Microsoft.WindowsNotepad_8wekyb3d8bbwe!App"),
                p.exe.as_deref(),
                &p.name,
            ),
            _ => classify_windows_app_group(None, p.exe.as_deref(), &p.name),
        }
    };

    let apps_only =
        aggregate_processes_with_classifier(&procs, Some(&bw), Some(&gpu), false, classifier);
    assert_eq!(apps_only.len(), 3);
    assert_eq!(apps_only[0].group_id, "snap:code");
    assert_eq!(apps_only[0].pids, vec![10, 11]);
    assert!((apps_only[0].total_cpu_percent - 20.0).abs() < 0.01);
    assert_eq!(apps_only[0].total_vram_bytes, 64 * 1024 * 1024);
    assert_eq!(apps_only[0].total_net_rx_bytes_per_sec, 1200);

    let all_groups =
        aggregate_processes_with_classifier(&procs, Some(&bw), Some(&gpu), true, classifier);
    assert_eq!(all_groups.len(), 4);
    assert!(
        all_groups
            .iter()
            .any(|g| g.group_id == "win-exe:svchost" && g.is_background_service)
    );
}

#[test]
fn probalance_enforces_safety_exemptions_clamped_nice_and_dry_run_pass() {
    let policy = ProBalancePolicy {
        enabled: true,
        cpu_hog_percent_threshold: 40.0,
        sustained_secs: 15,
        target_nice: -5, // must clamp to >= 5
        require_foreground_pressure: false,
        exempt_process_names: vec!["jackd".to_string(), "my-editor".to_string()],
        ..ProBalancePolicy::default()
    };
    assert_eq!(policy.clamped_target_nice(), 5);

    let procs = vec![
        mk_proc(1, "systemd", None, 95.0, 1000),
        mk_proc(400_050, "pipewire", None, 95.0, 1000),
        mk_proc(400_051, "sway", None, 95.0, 1000),
        mk_proc(400_052, "coreaudiod", None, 95.0, 1000),
        mk_proc(400_053, "my-editor", None, 95.0, 1000),
        mk_proc(400_054, "foreground-game", None, 95.0, 1000),
        mk_proc(400_900, "heavy-compiler", None, 75.0, 1000),
    ];

    let protected = vec![0, 1, 400_999];
    let mut tracker = ProBalanceTracker::new();
    let t0 = Utc::now();

    assert!(
        evaluate_probalance_candidates_at(
            &procs,
            Some(400_054),
            &protected,
            &policy,
            &mut tracker,
            t0
        )
        .is_empty()
    );

    let cands = evaluate_probalance_candidates_at(
        &procs,
        Some(400_054),
        &protected,
        &policy,
        &mut tracker,
        t0 + Duration::seconds(20),
    );
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].pid, 400_900);
    assert_eq!(cands[0].target_nice, 5);

    // Dry-run pass reports outcome without signaling OS processes.
    let mut tracker2 = ProBalanceTracker::new();
    let _ = evaluate_probalance_candidates_at(
        &procs,
        Some(400_054),
        &protected,
        &policy,
        &mut tracker2,
        Utc::now() - Duration::seconds(30),
    );
    let report = run_probalance_pass(
        &procs,
        Some(400_054),
        &protected,
        &policy,
        &mut tracker2,
        true,
    );
    assert!(report.dry_run);
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.outcomes.len(), 1);
    assert!(!report.outcomes[0].applied);
}
