use std::path::PathBuf;

use broomie_monitor::{
    AgentRole, AgentSignatures, AgentState, BatteryHealth, ClassifierThresholds, DiskStats,
    LowDiskAlert, SmartCareDeferReason, SmartCareSchedulePolicy, evaluate_smart_care_context,
    evaluate_smart_care_context_pure, is_in_quiet_hours, scan_agent_tree,
};
use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus, StandardPaths};
use tempfile::TempDir;

fn make_proc(pid: u32, ppid: Option<u32>, pgid: Option<u32>, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid,
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: Some(PathBuf::from("/tmp")),
        status: ProcessStatus::Sleeping,
        cpu_percent: 1.0,
        memory_bytes: 64 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 1_700_000_000,
        run_time_secs: 30,
        listening_ports: Vec::new(),
    }
}

fn make_disk(mount: &str, total_bytes: u64, available_bytes: u64) -> DiskStats {
    DiskStats {
        name: "nvme0n1p1".to_string(),
        mount_point: PathBuf::from(mount),
        total_bytes,
        available_bytes,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    }
}

#[test]
fn quiet_hours_handles_overnight_wrap_and_same_day_windows() {
    // Overnight wrap: 22..7
    for hour in [22, 23, 0, 1, 6] {
        assert!(
            is_in_quiet_hours(hour, 22, 7),
            "hour {hour} should be in 22..7"
        );
    }
    for hour in [7, 8, 12, 18, 21] {
        assert!(
            !is_in_quiet_hours(hour, 22, 7),
            "hour {hour} should not be in 22..7"
        );
    }

    // Same-day window: 13..15
    assert!(is_in_quiet_hours(13, 13, 15));
    assert!(is_in_quiet_hours(14, 13, 15));
    assert!(!is_in_quiet_hours(12, 13, 15));
    assert!(!is_in_quiet_hours(15, 13, 15));

    // Empty window when start == end
    assert!(!is_in_quiet_hours(10, 10, 10));
}

#[test]
fn smart_care_context_guard_evaluates_deferrals_low_disk_and_all_clear() {
    let default_policy = SmartCareSchedulePolicy::default();
    assert!(!default_policy.enabled);
    assert_eq!(default_policy.interval_hours, 24);
    assert!(default_policy.defer_on_battery);
    assert_eq!(default_policy.quiet_hours_start, Some(22));
    assert_eq!(default_policy.quiet_hours_end, Some(7));
    assert!(default_policy.defer_when_agents_active);
    assert_eq!(default_policy.low_disk_alert_free_percent, 10);

    let deserialized_default: SmartCareSchedulePolicy =
        serde_json::from_str("{}").expect("serde default policy");
    assert_eq!(deserialized_default, default_policy);

    let policy = SmartCareSchedulePolicy {
        enabled: true,
        ..Default::default()
    };

    // 1. All-clear case: AC power (charging), noon, no active agents, healthy disk
    let charging_battery = BatteryHealth {
        present: true,
        percent: Some(85.0),
        charging: true,
        cycle_count: Some(42),
        max_capacity_percent: Some(96.0),
        detail: "AC connected".to_string(),
        ..Default::default()
    };
    let healthy_disks = vec![make_disk("/", 1_000_000_000_000, 450_000_000_000)];
    let all_clear =
        evaluate_smart_care_context_pure(&policy, Some(&charging_battery), &[], &healthy_disks, 12);
    assert!(all_clear.should_run);
    assert!(all_clear.defer_reasons.is_empty());
    assert!(all_clear.low_disk_alerts.is_empty());

    // 2. Battery deferral when discharging
    let on_battery = BatteryHealth {
        present: true,
        percent: Some(54.5),
        charging: false,
        cycle_count: Some(42),
        max_capacity_percent: Some(96.0),
        detail: "Discharging".to_string(),
        ..Default::default()
    };
    let bat_eval =
        evaluate_smart_care_context_pure(&policy, Some(&on_battery), &[], &healthy_disks, 12);
    assert!(!bat_eval.should_run);
    assert_eq!(
        bat_eval.defer_reasons,
        vec![SmartCareDeferReason::OnBattery {
            percent: Some(54.5)
        }]
    );

    // 3. Quiet hours deferral (overnight 23:00 inside 22..7)
    let quiet_eval = evaluate_smart_care_context_pure(&policy, None, &[], &healthy_disks, 23);
    assert!(!quiet_eval.should_run);
    assert_eq!(
        quiet_eval.defer_reasons,
        vec![SmartCareDeferReason::QuietHours {
            current_hour: 23,
            start_hour: 22,
            end_hour: 7,
        }]
    );

    // 4. Active coding agents deferral (deduplicates harness list while counting total instances)
    let active_agents = vec![
        "claude".to_string(),
        "claude".to_string(),
        "droid".to_string(),
    ];
    let agent_eval =
        evaluate_smart_care_context_pure(&policy, None, &active_agents, &healthy_disks, 14);
    assert!(!agent_eval.should_run);
    assert_eq!(
        agent_eval.defer_reasons,
        vec![SmartCareDeferReason::ActiveCodingAgents {
            count: 3,
            harnesses: vec!["claude".to_string(), "droid".to_string()],
        }]
    );

    // 5. Low disk alert triggering (even when run is deferred!)
    let mixed_disks = vec![
        make_disk("/", 1_000_000_000, 50_000_000), // 5.0% free -> alert
        make_disk("/data", 1_000_000_000, 500_000_000), // 50.0% free -> ok
        make_disk("/zero", 0, 0),                  // skipped safely
    ];
    let low_disk_eval =
        evaluate_smart_care_context_pure(&policy, Some(&on_battery), &[], &mixed_disks, 12);
    assert!(!low_disk_eval.should_run);
    assert_eq!(low_disk_eval.low_disk_alerts.len(), 1);
    let alert: &LowDiskAlert = &low_disk_eval.low_disk_alerts[0];
    assert_eq!(alert.mount_point, "/");
    assert_eq!(alert.total_bytes, 1_000_000_000);
    assert_eq!(alert.available_bytes, 50_000_000);
    assert!((alert.free_percent - 5.0).abs() < 0.01);
    assert_eq!(alert.threshold_percent, 10);
}

#[test]
fn expanded_signatures_toml_loads_over_35_harnesses_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let sigs = AgentSignatures::load(&paths).expect("load expanded signatures");

    assert!(
        sigs.harnesses().len() >= 35,
        "expected >= 35 harnesses, found {}",
        sigs.harnesses().len()
    );
    assert!(
        sigs.path_markers().len() >= 30,
        "expected dynamic path_markers compiled from signatures.toml, found {}",
        sigs.path_markers().len()
    );
}

#[test]
fn detects_new_harnesses_windsurf_os_ls_acp_and_agent_daemons() {
    let sigs = AgentSignatures::default();

    // New CLI harnesses
    for (proc_name, cmd, expected_id) in [
        ("droid", vec!["droid"], "droid"),
        (
            "node",
            vec!["node", "/usr/lib/node_modules/@factory/cli/index.js"],
            "droid",
        ),
        ("kiro", vec!["kiro"], "kiro"),
        ("kiro-cli", vec!["kiro-cli", "chat"], "kiro"),
        ("qchat", vec!["qchat"], "kiro"),
        ("crush", vec!["crush"], "crush"),
        ("pi-coding-agent", vec!["pi-coding-agent"], "pi"),
        ("mistral-vibe", vec!["mistral-vibe"], "vibe"),
        ("qwen-code", vec!["qwen-code"], "qwen"),
        ("auggie", vec!["auggie"], "auggie"),
        ("kilocode", vec!["kilocode"], "kilo"),
        ("devin-cli", vec!["devin-cli"], "devin"),
        ("forgecode", vec!["forgecode"], "forgecode"),
        ("letta-code", vec!["letta-code"], "letta"),
        ("continue-cli", vec!["continue-cli"], "continue"),
        ("zed", vec!["zed"], "zed"),
        ("Trae CN", vec!["Trae CN"], "trae"),
        ("Void", vec!["Void"], "void"),
        ("junie", vec!["junie"], "junie"),
        ("warp-terminal", vec!["warp-terminal"], "warp"),
        ("claude-desktop", vec!["claude-desktop"], "claude-desktop"),
        ("Conductor", vec!["Conductor"], "conductor"),
        ("superset", vec!["superset"], "superset"),
        ("claude-squad", vec!["claude-squad"], "claude-squad"),
        ("vibe-kanban", vec!["vibe-kanban"], "vibe-kanban"),
        ("gastown", vec!["gastown"], "gastown"),
        ("openhands", vec!["openhands"], "openhands"),
        ("openclaw", vec!["openclaw"], "openclaw"),
    ] {
        let mut proc = make_proc(500, Some(200), Some(500), proc_name);
        proc.cmd = cmd.into_iter().map(String::from).collect();
        assert_eq!(
            sigs.match_process(&proc),
            Some((expected_id.to_string(), AgentRole::Harness)),
            "expected harness `{expected_id}` for `{proc_name}`"
        );
    }

    // Windsurf multi-OS language servers
    for ls_name in [
        "language_server_macos_arm",
        "language_server_macos_x64",
        "language_server_linux_x64",
        "language_server_linux_arm",
        "language_server_windows_x64.exe",
    ] {
        let proc = make_proc(510, Some(200), Some(510), ls_name);
        assert_eq!(
            sigs.match_process(&proc),
            Some(("windsurf".to_string(), AgentRole::Harness)),
            "expected windsurf harness for `{ls_name}`"
        );
    }

    // ACP Adapters
    let claude_acp = make_proc(520, Some(200), Some(520), "claude-code-acp");
    assert_eq!(
        sigs.match_process(&claude_acp),
        Some(("claude".to_string(), AgentRole::AcpAdapter))
    );
    let codex_acp = make_proc(521, Some(200), Some(521), "codex-acp");
    assert_eq!(
        sigs.match_process(&codex_acp),
        Some(("codex".to_string(), AgentRole::AcpAdapter))
    );
    let vibe_acp = make_proc(522, Some(200), Some(522), "vibe-acp");
    assert_eq!(
        sigs.match_process(&vibe_acp),
        Some(("vibe".to_string(), AgentRole::AcpAdapter))
    );

    // Dedicated SandboxRuntime roles
    let openhands_rt = make_proc(530, Some(200), Some(530), "openhands-runtime");
    assert_eq!(
        sigs.match_process(&openhands_rt),
        Some(("openhands".to_string(), AgentRole::SandboxRuntime))
    );
    let cowork_vm = make_proc(531, Some(200), Some(531), "cowork_vm_node");
    assert_eq!(
        sigs.match_process(&cowork_vm),
        Some(("claude-desktop".to_string(), AgentRole::SandboxRuntime))
    );
    let srt = make_proc(532, Some(200), Some(532), "srt");
    assert_eq!(
        sigs.match_process(&srt),
        Some(("claude".to_string(), AgentRole::SandboxRuntime))
    );

    // AgentDaemon processes under PID 1 / launchd / systemd --user must remain Active (NOT OrphanedHelper)
    let mut systemd_user = make_proc(270, Some(1), Some(270), "systemd");
    systemd_user.cmd = vec!["systemd".into(), "--user".into()];
    let launchd = make_proc(280, None, Some(280), "launchd");

    let openclaw_gw = make_proc(600, Some(1), Some(600), "openclaw-gateway");
    let goosed_daemon = make_proc(601, Some(280), Some(601), "goosed");
    let plandex_daemon = make_proc(602, Some(270), Some(602), "plandex-server");

    // Detached LSP inside `.droid/` directory must still be caught via dynamic path_markers!
    let mut droid_orphan_lsp = make_proc(603, Some(270), Some(603), "rust-analyzer");
    droid_orphan_lsp.cwd = Some(PathBuf::from("/home/dev/proj/.droid/worktree"));

    let backend = MockProcessBackend::new(
        vec![
            make_proc(1, None, Some(1), "systemd"),
            systemd_user,
            launchd,
            make_proc(300, Some(1), Some(300), "broomie"),
            openclaw_gw,
            goosed_daemon,
            plandex_daemon,
            droid_orphan_lsp,
        ],
        300,
    );
    let snapshot =
        scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default()).expect("scan tree");

    for (pid, expected_harness) in [(600, "openclaw"), (601, "goose"), (602, "plandex")] {
        let node = snapshot
            .roots
            .iter()
            .find(|n| n.pid == pid)
            .expect("daemon root");
        assert_eq!(node.role, AgentRole::AgentDaemon);
        assert_eq!(node.harness_id, expected_harness);
        assert_eq!(
            node.state,
            AgentState::Active,
            "healthy AgentDaemon PID {pid} must not be marked OrphanedHelper"
        );
    }

    let orphan_lsp = snapshot
        .roots
        .iter()
        .find(|n| n.pid == 603)
        .expect("droid orphan lsp");
    assert_eq!(orphan_lsp.state, AgentState::OrphanedHelper);
}

#[test]
fn detects_duplicate_mcp_server_storm_at_three_or_more_instances() {
    let sigs = AgentSignatures::default();

    let claude = make_proc(400, Some(200), Some(400), "claude");
    let droid = make_proc(401, Some(200), Some(401), "droid");

    let mut pw1 = make_proc(501, Some(400), Some(400), "playwright-mcp");
    pw1.memory_bytes = 200 * 1024 * 1024;
    let mut pw2 = make_proc(502, Some(401), Some(401), "playwright-mcp");
    pw2.memory_bytes = 250 * 1024 * 1024;
    let mut pw3 = make_proc(503, Some(1), Some(503), "playwright-mcp");
    pw3.memory_bytes = 300 * 1024 * 1024;

    // Only 2 chrome-devtools-mcp instances -> below threshold of 3, must NOT alert
    let mut cd1 = make_proc(510, Some(400), Some(400), "chrome-devtools-mcp");
    cd1.memory_bytes = 128 * 1024 * 1024;
    let mut cd2 = make_proc(511, Some(401), Some(401), "chrome-devtools-mcp");
    cd2.memory_bytes = 128 * 1024 * 1024;

    let backend = MockProcessBackend::new(
        vec![
            make_proc(1, None, Some(1), "systemd"),
            make_proc(200, Some(1), Some(200), "zsh"),
            make_proc(300, Some(200), Some(300), "broomie"),
            claude,
            droid,
            pw1,
            pw2,
            pw3,
            cd1,
            cd2,
        ],
        300,
    );

    let snapshot =
        scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default()).expect("scan tree");

    assert_eq!(snapshot.duplicate_mcp_alerts.len(), 1);
    let storm = &snapshot.duplicate_mcp_alerts[0];
    assert_eq!(storm.server_signature, "playwright-mcp");
    assert_eq!(storm.pids, vec![501, 502, 503]);
    assert_eq!(storm.total_rss_bytes, 750 * 1024 * 1024);
    assert_eq!(
        storm.harnesses,
        vec![
            "claude".to_string(),
            "droid".to_string(),
            "mcp.server".to_string()
        ]
    );
}

#[test]
fn evaluate_smart_care_context_live_defers_on_active_harness_and_ignores_daemon_only() {
    let policy = SmartCareSchedulePolicy {
        enabled: true,
        defer_on_battery: false,
        quiet_hours_start: None,
        quiet_hours_end: None,
        defer_when_agents_active: true,
        low_disk_alert_free_percent: 0,
        ..Default::default()
    };

    // Only AgentDaemon running -> should_run is true (not blocked by background daemon)
    let daemon_backend = MockProcessBackend::new(
        vec![
            make_proc(1, None, Some(1), "systemd"),
            make_proc(300, Some(1), Some(300), "broomie"),
            make_proc(600, Some(1), Some(600), "openclaw-gateway"),
        ],
        300,
    );
    let daemon_eval = evaluate_smart_care_context(&policy, &daemon_backend);
    assert!(daemon_eval.should_run);
    assert!(daemon_eval.defer_reasons.is_empty());

    // Active coding agent harness running -> should_run is false with ActiveCodingAgents
    let active_backend = MockProcessBackend::new(
        vec![
            make_proc(1, None, Some(1), "systemd"),
            make_proc(300, Some(1), Some(300), "broomie"),
            make_proc(700, Some(1), Some(700), "claude"),
        ],
        300,
    );
    let active_eval = evaluate_smart_care_context(&policy, &active_backend);
    assert!(!active_eval.should_run);
    assert_eq!(
        active_eval.defer_reasons,
        vec![SmartCareDeferReason::ActiveCodingAgents {
            count: 1,
            harnesses: vec!["claude".to_string()],
        }]
    );
}
