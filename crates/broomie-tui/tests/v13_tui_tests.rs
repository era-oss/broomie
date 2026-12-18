#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{
    AppSource, InstalledApp, OrphanedAppEntry, RemnantConfidence, RemnantKind,
    UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
    UpgradeSemverBucket,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{
    AggregatedAppGroup, AlertSeverity, DeepSensorsSnapshot, NetworkAnomalyAlert,
    NetworkAnomalyKind, NetworkTimelineReport, NpuTelemetry, ProBalancePassReport,
    ProcessSocketSummary, ResourceSnapshot, TopProcessEntry,
};
use broomie_core::platform::{AppGroupSource, FileLockHolder, FileLockReport, PickedWindowTarget};
use broomie_core::storage::{AppSleepStateRecord, QuarantineEntryRecord, TriggerRuleRecord};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, DeletionMode, ExplainerKind, Language, MockCoreBackend,
    PlainEnglishExplanation, QuitBlockingReport,
};
use broomie_tui::{
    Action, AppState, ConfirmAction, MonitorSubView, OrphanConfidenceFilter, RecoverySubView,
    TabId, ToolsSubView, TuiEffect, map_key_event, render_app, take_post_event_commands,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn alt_key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::ALT)
}

fn buffer_text(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn draw_to_string(state: &mut AppState, w: u16, h: u16) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    let frame_buf = terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must succeed")
        .buffer
        .clone();
    buffer_text(&frame_buf)
}

fn new_mock_state() -> (MockCoreBackend, AppState) {
    let mock = MockCoreBackend::new();
    let state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    (mock, state)
}

fn sample_resources_with_procs(
    cpu: f32,
    rx: f64,
    tx: f64,
    procs: Vec<TopProcessEntry>,
) -> ResourceSnapshot {
    ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: cpu,
        cpu_per_core: vec![cpu, (cpu * 0.7).min(100.0), (cpu * 1.1).min(100.0), 25.0],
        load_avg: [1.2, 0.9, 0.7],
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        mem_used_bytes: ((cpu as u64).clamp(20, 90) * 16 * 1024 * 1024 * 1024) / 100,
        mem_available_bytes: 8 * 1024 * 1024 * 1024,
        swap_total_bytes: 4 * 1024 * 1024 * 1024,
        swap_used_bytes: 512 * 1024 * 1024,
        cpu_temp_celsius: Some(54.0),
        gpu_temp_celsius: Some(48.0),
        gpu_usage_percent: Some(22.0),
        net_rx_bytes_per_sec: rx,
        net_tx_bytes_per_sec: tx,
        net_total_rx_bytes: 120_000_000,
        net_total_tx_bytes: 40_000_000,
        disks: Vec::new(),
        top_processes: procs,
        process_energy: Vec::new(),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

#[test]
fn v13_monitor_braille_graphs_render_unicode_braille_cells() {
    let (_mock, mut state) = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Monitor));

    for i in 0..12u64 {
        let cpu = 15.0 + (i as f32) * 6.0;
        let rx = 10_000.0 + (i as f64) * 25_000.0;
        let tx = 5_000.0 + (i as f64) * 12_000.0;
        state.apply_event(CoreEvent::ResourceTick(Box::new(
            sample_resources_with_procs(
                cpu,
                rx,
                tx,
                vec![TopProcessEntry {
                    pid: 100 + i as u32,
                    name: format!("worker-{i}"),
                    cpu_percent: cpu / 2.0,
                    mem_bytes: 128 * 1024 * 1024,
                    disk_write_bytes_per_sec: 1024.0,
                    energy_impact_score: None,
                    ..Default::default()
                }],
            ),
        )));
    }

    for (w, h) in [(140, 40), (80, 24)] {
        let txt = draw_to_string(&mut state, w, h);
        let braille_count = txt
            .chars()
            .filter(|ch| ('\u{2800}'..='\u{28FF}').contains(ch))
            .count();
        let active_dot_count = txt
            .chars()
            .filter(|ch| ('\u{2801}'..='\u{28FF}').contains(ch))
            .count();
        assert!(
            braille_count > 10 && active_dot_count > 4,
            "expected Unicode Braille graphs (U+2800..U+28FF) at {w}x{h}, got braille={braille_count}, active={active_dot_count}:\n{txt}"
        );
    }
}

#[test]
fn v13_monitor_presets_p_plus_digits_and_alt_digits_preserve_global_tabs() {
    let (_mock, mut state) = new_mock_state();

    // Global '8' selects Monitor tab, and '1'..'0' stay global tab keys when preset mode is OFF.
    let act_8 = map_key_event(key(KeyCode::Char('8')), &state);
    assert_eq!(act_8, Action::SelectTab(TabId::Monitor));
    state.apply_action(act_8);
    assert_eq!(state.active_tab, TabId::Monitor);
    assert!(!state.monitor_preset_mode);
    assert_eq!(
        map_key_event(key(KeyCode::Char('2')), &state),
        Action::SelectTab(TabId::Cleaner)
    );

    // Pressing 'p' on Monitor enters preset mode without breaking global navigation once cancelled/applied.
    let act_p = map_key_event(key(KeyCode::Char('p')), &state);
    assert_eq!(act_p, Action::ToggleMonitorPresetMode);
    state.apply_action(act_p);
    assert!(state.monitor_preset_mode);

    let txt_en = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_en.contains("PRESET MODE"),
        "expected Monitor preset mode banner:\n{txt_en}"
    );

    // Pressing '3' while in preset mode dispatches MonitorPreset(3) and exits preset mode.
    let act_3 = map_key_event(key(KeyCode::Char('3')), &state);
    assert_eq!(act_3, Action::MonitorPreset(3));
    let eff = state.apply_action(act_3);
    assert!(!state.monitor_preset_mode);
    assert_eq!(state.active_monitor_preset, 3);
    assert!(state.monitor_app_groups_mode);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
            include_background_services: false
        })
    )));

    // After applying preset 3, digits revert to global SelectTab!
    assert_eq!(
        map_key_event(key(KeyCode::Char('2')), &state),
        Action::SelectTab(TabId::Cleaner)
    );

    // Esc cancels preset mode cleanly.
    state.apply_action(Action::ToggleMonitorPresetMode);
    assert!(state.monitor_preset_mode);
    state.apply_action(map_key_event(key(KeyCode::Esc), &state));
    assert!(!state.monitor_preset_mode);
    assert_eq!(
        map_key_event(key(KeyCode::Char('1')), &state),
        Action::SelectTab(TabId::Dashboard)
    );

    // Alt+0..9 work directly on Monitor without toggling 'p' first.
    let act_alt_8 = map_key_event(alt_key(KeyCode::Char('8')), &state);
    assert_eq!(act_alt_8, Action::MonitorPreset(8));
    state.apply_action(act_alt_8);
    assert_eq!(state.monitor_subview, MonitorSubView::Network);

    let act_alt_9 = map_key_event(alt_key(KeyCode::Char('9')), &state);
    assert_eq!(act_alt_9, Action::MonitorPreset(9));
    state.apply_action(act_alt_9);
    assert_eq!(state.monitor_subview, MonitorSubView::Automation);
}

#[test]
fn v13_monitor_port_filter_app_groups_npu_network_intel_and_triggers_render_en_vi() {
    let (_mock, mut state) = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Monitor));

    state.apply_event(CoreEvent::ResourceTick(Box::new(
        sample_resources_with_procs(
            38.0,
            15_000.0,
            7_000.0,
            vec![
                TopProcessEntry {
                    pid: 101,
                    name: "nginx".to_string(),
                    cpu_percent: 12.0,
                    mem_bytes: 64 * 1024 * 1024,
                    disk_write_bytes_per_sec: 0.0,
                    energy_impact_score: None,
                    ..Default::default()
                },
                TopProcessEntry {
                    pid: 202,
                    name: "postgres".to_string(),
                    cpu_percent: 20.0,
                    mem_bytes: 256 * 1024 * 1024,
                    disk_write_bytes_per_sec: 2048.0,
                    energy_impact_score: None,
                    ..Default::default()
                },
            ],
        ),
    )));
    state.apply_event(CoreEvent::ProcessNetworkReady(vec![
        ProcessSocketSummary {
            pid: 101,
            process_name: "nginx".to_string(),
            tcp_established: 2,
            tcp_listen: 2,
            udp_sockets: 0,
            local_ports: vec![443],
            remote_endpoints: vec!["1.1.1.1:443".to_string()],
            enriched_remotes: Vec::new(),
        },
        ProcessSocketSummary {
            pid: 202,
            process_name: "postgres".to_string(),
            tcp_established: 1,
            tcp_listen: 1,
            udp_sockets: 0,
            local_ports: vec![5432],
            remote_endpoints: vec!["127.0.0.1:5432".to_string()],
            enriched_remotes: Vec::new(),
        },
    ]));

    // ':port' filter narrows top processes to PID listening on :443.
    let open_port = map_key_event(key(KeyCode::Char(':')), &state);
    assert_eq!(open_port, Action::OpenPortFilter);
    state.search_input = tui_input::Input::from(":443");
    let filtered = state.filtered_top_processes();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].pid, 101);
    state.search_input.reset();

    // Aggregated App Groups + Background Services.
    state.apply_event(CoreEvent::AggregatedAppsReady(vec![
        AggregatedAppGroup {
            group_id: "desktop:firefox".to_string(),
            display_name: "Firefox".to_string(),
            source: AppGroupSource::Flatpak,
            is_background_service: false,
            pids: vec![1001, 1002],
            process_count: 2,
            total_cpu_percent: 18.4,
            total_memory_bytes: 600 * 1024 * 1024,
            total_vram_bytes: 0,
            total_net_rx_bytes_per_sec: 4096,
            total_net_tx_bytes_per_sec: 1024,
        },
        AggregatedAppGroup {
            group_id: "systemd:dockerd".to_string(),
            display_name: "dockerd.service".to_string(),
            source: AppGroupSource::SystemdCgroup,
            is_background_service: true,
            pids: vec![888],
            process_count: 1,
            total_cpu_percent: 3.1,
            total_memory_bytes: 120 * 1024 * 1024,
            total_vram_bytes: 0,
            total_net_rx_bytes_per_sec: 0,
            total_net_tx_bytes_per_sec: 0,
        },
    ]));
    state.monitor_app_groups_mode = true;
    state.monitor_include_bg_services = true;
    let txt_apps = draw_to_string(&mut state, 140, 40);
    assert!(txt_apps.contains("Firefox") && txt_apps.contains("dockerd.service"));
    state.monitor_app_groups_mode = false;

    // NPU Telemetry in Sensors subview.
    state.apply_event(CoreEvent::DeepSensorsReady(Box::new(DeepSensorsSnapshot {
        captured_at: Utc::now(),
        platform: "linux".to_string(),
        apple_silicon: None,
        linux_psi: None,
        gpus: Vec::new(),
        process_gpu_usage: Vec::new(),
        npu: Some(NpuTelemetry {
            available: true,
            vendor: Some("AMD".to_string()),
            model: Some("Ryzen AI XDNA2".to_string()),
            driver: Some("amdxdna".to_string()),
            utilization_percent: Some(42.5),
            power_watts: Some(11.4),
            memory_used_bytes: Some(256 * 1024 * 1024),
            note: None,
        }),
        notes: Vec::new(),
        fans: Vec::new(),
        thermal_throttle: broomie_core::monitor::ThermalThrottleState::Unknown,
        fanless_hint: false,
    })));
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    let txt_npu = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_npu.contains("Ryzen AI XDNA2") && txt_npu.contains("42.5%"),
        "expected NPU telemetry in Sensors subview:\n{txt_npu}"
    );

    // NetworkIntel + TriggersLocks render cleanly in both EN and VI.
    state.apply_event(CoreEvent::NetworkTimelineReady(Box::new(
        NetworkTimelineReport {
            generated_at: Utc::now(),
            since_hours: 24,
            bucket_secs: 300,
            total_rx_bytes: 5_000_000,
            total_tx_bytes: 1_200_000,
            buckets: Vec::new(),
            top_apps: Vec::new(),
            top_asns: Vec::new(),
            top_countries: Vec::new(),
            record_count: 0,
        },
    )));
    state.apply_event(CoreEvent::NetworkAnomaliesReady(vec![
        NetworkAnomalyAlert {
            id: "anom-1".to_string(),
            kind: NetworkAnomalyKind::FirstSeenBinaryOutbound,
            severity: AlertSeverity::Warning,
            detected_at: Utc::now(),
            title: "First-seen binary /tmp/probe".to_string(),
            detail: "198.51.100.1:443".to_string(),
            suppressed_by_silent_mode: false,
            binary_path: Some(PathBuf::from("/tmp/probe")),
            ssid: None,
            bssid: None,
            mac_addr: None,
            remote_endpoint: Some("198.51.100.1:443".to_string()),
        },
    ]));
    state.apply_event(CoreEvent::TriggerRulesReady(vec![TriggerRuleRecord {
        id: "t-1".to_string(),
        name: "High CPU".to_string(),
        enabled: true,
        metric: "cpu_percent".to_string(),
        comparator: "gt".to_string(),
        threshold_value: 90.0,
        sustained_secs: 15,
        action_kind: "os_notification".to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: 0,
        updated_at_ms: 0,
    }]));
    state.apply_event(CoreEvent::ProBalancePassReady(Box::new(
        ProBalancePassReport {
            evaluated_at: Utc::now(),
            enabled: true,
            dry_run: true,
            candidates: Vec::new(),
            outcomes: Vec::new(),
            skipped_protected_count: 0,
        },
    )));

    state.config.ui_mode = broomie_core::UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Network));
        let net_txt = draw_to_string(&mut state, 140, 40);
        assert!(net_txt.contains("198.51.100.1:443"));

        state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Automation));
        let trig_txt = draw_to_string(&mut state, 140, 40);
        assert!(trig_txt.contains("High CPU"));
    }
}

#[test]
fn v13_auto_locksmith_retry_modal_closes_blocking_and_retries_command() {
    let (_mock, mut state) = new_mock_state();
    let item = CleanItem {
        id: "clean-1".to_string(),
        cleaner_id: "logs".to_string(),
        label: "Locked Log".to_string(),
        path: PathBuf::from("/tmp/locked.log"),
        allowed_root: Some(PathBuf::from("/tmp")),
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let original_cmd = CoreCommand::CleanItems {
        items: vec![item],
        mode: DeletionMode::Trash,
        allow_active: false,
    };
    state.pending_locksmith_command = Some(original_cmd);

    state.apply_event(CoreEvent::FileLocksDetectedForFailure {
        failed_operation: "clean".to_string(),
        target_paths: vec![PathBuf::from("/tmp/locked.log")],
        lock_report: Box::new(FileLockReport {
            target_paths: vec![PathBuf::from("/tmp/locked.log")],
            holders: vec![FileLockHolder {
                pid: 4242,
                process_name: "sqlite3".to_string(),
                exe: None,
                matched_path: PathBuf::from("/tmp/locked.log"),
                fd_or_handle: "fd:4".to_string(),
                access_mode: "write".to_string(),
                is_elevated_target: false,
            }],
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        }),
    });

    let modal = state
        .confirm_modal
        .as_ref()
        .expect("locksmith modal must open");
    assert!(modal.title.contains("4242"), "modal title: {}", modal.title);
    assert!(matches!(
        modal.action,
        ConfirmAction::QuitBlockingAndRetry { .. }
    ));

    let txt = draw_to_string(&mut state, 140, 40);
    assert!(txt.contains("4242") && txt.contains("Close Blocking & Retry"));

    let effects = state.apply_action(Action::Confirm);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::QuitBlockingProcesses { targets, force: false })
        if targets.len() == 1 && targets[0].pid == 4242
    )));
    assert!(state.locksmith_retry_in_progress);

    state.apply_event(CoreEvent::QuitBlockingProcessesCompleted(
        QuitBlockingReport {
            terminated_pids: vec![4242],
            still_running: Vec::new(),
            skipped_protected: Vec::new(),
            failed: Vec::new(),
        },
    ));
    let post = take_post_event_commands(&mut state);
    assert!(
        post.iter()
            .any(|c| matches!(c, CoreCommand::CleanItems { .. })),
        "expected retried CleanItems command after blocking PID quit"
    );
}

#[test]
fn v13_remnant_definite_app_sleep_outdated_semver_and_quarantine_vault() {
    let (_mock, mut state) = new_mock_state();

    // 1. RemnantConfidence::Definite sorting + filter + BCU 4-tier counts
    state.apply_action(Action::SelectTab(TabId::Apps));
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Orphans));
    state.apply_event(CoreEvent::OrphanedAppDataReady(vec![
        OrphanedAppEntry {
            id: "o-low".to_string(),
            app_guess: "LowApp".to_string(),
            path: PathBuf::from("/tmp/low"),
            size_bytes: 1024,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::Low,
            reason: "weak".to_string(),
            selected_by_default: false,
        },
        OrphanedAppEntry {
            id: "o-def".to_string(),
            app_guess: "DefApp".to_string(),
            path: PathBuf::from("/tmp/def"),
            size_bytes: 2048,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::Definite,
            reason: "install-trace exact match".to_string(),
            selected_by_default: true,
        },
    ]));
    state.orphan_confidence_filter = OrphanConfidenceFilter::Definite;
    let def_only = state.filtered_orphaned_app_data();
    assert_eq!(def_only.len(), 1);
    assert_eq!(def_only[0].confidence, RemnantConfidence::Definite);

    let txt_orphans = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_orphans.contains("Definite") && txt_orphans.contains("DefApp"),
        "expected Definite badge and DefApp in Orphans:\n{txt_orphans}"
    );

    // 2. App Sleep + Batch Queue + Hunter Mode in Tools -> Apps
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Apps));
    state.apply_event(CoreEvent::UninstallerReady {
        apps: vec![InstalledApp {
            name: "Slack".to_string(),
            identifier: "com.tinyspeck.slackmacgap".to_string(),
            version: Some("4.39.0".to_string()),
            source: AppSource::Flatpak,
            install_path: Some(PathBuf::from("/app/slack")),
            estimated_size_bytes: Some(150_000_000),
            installed_at: None,
            icon_path: None,
        }],
        remnants: Vec::new(),
    });
    state.apply_action(Action::BatchQueueAddFocused);
    assert_eq!(state.batch_uninstall_queue.len(), 1);
    let batch_eff = state.apply_action(Action::RunBatchUninstallQueue { dry_run: true });
    assert!(batch_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RunBatchSilentUninstall { dry_run: true, .. })
    )));
    state.apply_event(CoreEvent::WindowTargetPicked(Box::new(Some(
        PickedWindowTarget {
            pid: 9090,
            process_name: "slack".to_string(),
            window_title: Some("Slack".to_string()),
            exe: Some(PathBuf::from("/usr/bin/slack")),
            app_identifier: Some("com.tinyspeck.slackmacgap".to_string()),
            source: "x11".to_string(),
        },
    ))));
    state.apply_action(Action::SleepSelectedApp);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::SleepApp { .. })
    ));
    let sleep_eff = state.apply_action(Action::Confirm);
    assert!(sleep_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SleepApp { dry_run: false, .. })
    )));
    state.apply_event(CoreEvent::AppSleepStatesReady(vec![AppSleepStateRecord {
        app_id: "com.tinyspeck.slackmacgap".to_string(),
        display_name: "Slack".to_string(),
        platform: "linux".to_string(),
        state: "sleeping".to_string(),
        suspended_pids_json: "[9090]".to_string(),
        disabled_units_json: "[]".to_string(),
        estimated_ram_bytes: 256 * 1024 * 1024,
        slept_at_ms: 1000,
        woken_at_ms: None,
    }]));

    // 3. Outdated Patch/Minor/Major SemVer bucket rendering
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Upgrades));
    state.apply_event(CoreEvent::UniversalUpgradePlanReady(Box::new(
        UpgradePlan {
            generated_at: Utc::now(),
            policy: UpgradePolicy::default(),
            checked_managers: vec!["brew".to_string()],
            items: vec![
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".to_string(),
                        name: "ripgrep".to_string(),
                        current_version: "14.1.0".to_string(),
                        latest_version: "14.1.1".to_string(),
                        update_command: "brew upgrade ripgrep".to_string(),
                        argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                        released_at: None,
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: UpgradeSemverBucket::Patch,
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".to_string(),
                        name: "node".to_string(),
                        current_version: "20.1.0".to_string(),
                        latest_version: "22.0.0".to_string(),
                        update_command: "brew upgrade node".to_string(),
                        argv: vec!["brew".into(), "upgrade".into(), "node".into()],
                        released_at: None,
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: UpgradeSemverBucket::Major,
                    },
                    decision: UpgradeDecision::Ready,
                },
            ],
            ready_count: 2,
            skipped_pinned_count: 0,
            skipped_cooldown_count: 0,
            skipped_version_count: 0,
            manual_only_count: 0,
        },
    )));
    let txt_up = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_up.contains("Patch Updates") && txt_up.contains("Major Updates"),
        "expected Patch Updates & Major Updates SemVer badges:\n{txt_up}"
    );

    // 4. Cleaner Undo shortcut + Plain-English Explainer + --emit-script
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.apply_event(CoreEvent::EntityExplained(Box::new(
        PlainEnglishExplanation {
            kind: ExplainerKind::Cleaner,
            identifier: "browser_cache".to_string(),
            title: "Browser Cache".to_string(),
            summary: "Temporary web assets safe to clear.".to_string(),
            category: "Browser".to_string(),
            safe_to_disable_or_clean: true,
            safety_notes: "Active logins remain intact.".to_string(),
            source: "embedded".to_string(),
            used_network: false,
            ai_note: None,
            trust: Default::default(),
        },
    )));
    state.last_emitted_script_path = Some(PathBuf::from("/tmp/broomie-cleanup.sh"));
    let txt_cleaner = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_cleaner.contains("Browser Cache") && txt_cleaner.contains("/tmp/broomie-cleanup.sh"),
        "expected explainer and emit-script path in Cleaner:\n{txt_cleaner}"
    );

    let undo_eff = state.apply_action(Action::OpenCleanerUndo);
    assert_eq!(state.active_tab, TabId::Recovery);
    assert_eq!(state.recovery_subview, RecoverySubView::TrashUndo);
    assert!(undo_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)
    )));

    // 5. Quarantine Vault in Recovery (List / Decrypt+Restore / Purge via ConfirmModal) in EN & VI
    state.apply_action(Action::OpenQuarantineVault);
    assert_eq!(state.recovery_subview, RecoverySubView::Quarantine);
    state.apply_event(CoreEvent::QuarantineEntriesReady(vec![
        QuarantineEntryRecord {
            id: "q-001".to_string(),
            original_path: "/home/user/Downloads/adware.bin".to_string(),
            quarantine_path: "/home/user/.local/share/broomie/quarantine/q-001.bqv".to_string(),
            blake3_hex: "0123456789abcdef0123456789abcdef".to_string(),
            size_bytes: 16384,
            unix_mode: 0o600,
            reason: "PUP signature".to_string(),
            rule_id: "pup.demo".to_string(),
            severity: "high".to_string(),
            cipher_suite: "chacha20-poly1305".to_string(),
            nonce_hex: "00112233445566778899aabb".to_string(),
            quarantined_at_ms: 1700000000000,
            restored_at_ms: None,
            status: "quarantined".to_string(),
        },
    ]));

    for (lang, expected_title) in [
        (Language::En, "Encrypted Quarantine Vault"),
        (Language::Vi, "Kho Cách ly Mã hóa"),
    ] {
        state.language = lang;
        let q_txt = draw_to_string(&mut state, 140, 40);
        assert!(
            q_txt.contains(expected_title) && q_txt.contains("adware.bin"),
            "expected Quarantine Vault UI in {lang:?}:\n{q_txt}"
        );
    }

    // Decrypt+Restore ConfirmModal via Enter / Action::TriggerClean
    state.apply_action(Action::TriggerClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RestoreQuarantinedFile { entry_id, .. }) if entry_id == "q-001"
    ));
    let restore_eff = state.apply_action(Action::Confirm);
    assert!(restore_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RestoreQuarantinedFile { entry_id, .. }) if entry_id == "q-001"
    )));

    // Purge ConfirmModal
    state.apply_action(Action::QuarantinePurgeSelected);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::PurgeQuarantinedFile { entry_id }) if entry_id == "q-001"
    ));
    let purge_eff = state.apply_action(Action::Confirm);
    assert!(purge_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::PurgeQuarantinedFile { entry_id }) if entry_id == "q-001"
    )));
}

#[test]
fn v13_quarantine_file_prompt_gates_behind_confirm_modal_before_dispatch() {
    let (_mock, mut state) = new_mock_state();
    state.apply_action(Action::OpenQuarantineVault);
    state.apply_action(Action::PromptQuarantineFile);
    assert!(state.prompt_modal.is_some());

    for ch in "/tmp/suspect.bin".chars() {
        state.apply_action(Action::InputEvent(key(KeyCode::Char(ch))));
    }
    let prompt_eff = state.apply_action(Action::Confirm);
    assert!(
        prompt_eff.is_empty(),
        "PromptAction::QuarantineFilePath must not dispatch CoreCommand::QuarantineFile without ConfirmModal"
    );
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("ConfirmModal must open for QuarantineFilePath");
    assert!(matches!(
        &modal.action,
        ConfirmAction::QuarantineFile { path, .. } if path == &PathBuf::from("/tmp/suspect.bin")
    ));

    let txt = draw_to_string(&mut state, 140, 40);
    assert!(
        txt.contains("/tmp/suspect.bin") && txt.contains("Quarantine File"),
        "expected quarantine confirm modal UI:\n{txt}"
    );

    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::QuarantineFile { path, .. })
        if path == &PathBuf::from("/tmp/suspect.bin")
    )));
}
