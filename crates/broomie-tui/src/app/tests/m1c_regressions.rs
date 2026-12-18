use std::ffi::OsStr;
use std::path::PathBuf;

use broomie_core::analyzer::{
    AppRemnant, AppSource, InstalledApp, McpBaselineStatus, McpSecurityReport, McpServerDiscovered,
    RemnantKind, StartupBackend, StartupEntry,
};
use broomie_core::monitor::{
    AgentUsageReport, AlertSeverity, BootPhaseKind, BootPhaseSpan, BootProfileReport,
    HarnessUsageSummary, McpAlertSeverity, McpFirewallAlert, McpFirewallReport, McpViolationKind,
    NetworkAnomalyAlert, NetworkAnomalyKind, NetworkTimelineBucket, NetworkTimelineReport,
    ProBalancePassReport, ProBalanceRestraintOutcome, RollingQuotaWindow, UsageTokenTotals,
};
use broomie_core::platform::{
    ElevationPlan, ElevationTool, FileLockHolder, FileLockReport, HelperProbeStatus,
    WindowsPrivilegeProbeStatus,
};
use broomie_core::storage::{AppSleepStateRecord, TriggerRuleRecord};
use broomie_core::ui_model::{
    CargoSweepOption, CleanupSortBy, CloudSortBy, DevSortBy, OrphanSortBy, UninstallLeftoverChoice,
    UninstallReviewState,
};
use broomie_core::{
    AgentFlightSessionSummary, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    Language, MockCoreBackend, ScanProfile, SignedCleanupProposal, UiMode,
    clean_item_from_hygiene_path,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use crate::action::{Action, map_key_event};
use crate::app::permissions::{
    PermissionEntry, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionsSnapshot,
};
use crate::app::render_app;
use crate::app::state::{
    AgentsSubView, AppState, BusyOp, CleanupSortOsTracesLabelExt, CommandPaletteState,
    ConfirmAction, ConfirmModal, ElevationModal, MonitorSubView, TabId, ToolsSubView, TuiEffect,
    UiModelLabelExt,
};
use crate::theme::{ThemePalette, is_no_color_from};

fn test_state(lang: Language) -> AppState {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    state.language = lang;
    state
}

fn draw_buffer(state: &mut AppState, width: u16, height: u16) -> ratatui::buffer::Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(err) => panic!("TestBackend terminal init failed: {err}"),
    };
    match terminal.draw(|frame| render_app(frame, state)) {
        Ok(completed) => completed.buffer.clone(),
        Err(err) => panic!("render_app failed: {err}"),
    }
}

fn buffer_text(buf: &ratatui::buffer::Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn m1c_permissions_probe_dispatches_core_command_and_applies_event_snapshot() {
    let mut state = test_state(Language::En);
    state.active_tab = TabId::Optimize;
    let effects = state.apply_action(Action::SelectToolsSubView(ToolsSubView::Permissions));
    assert!(
        effects.iter().any(|eff| matches!(
            eff,
            TuiEffect::DispatchCore(CoreCommand::ProbeSystemPermissions)
        )),
        "expected CoreCommand::ProbeSystemPermissions dispatch on entering Permissions subview"
    );

    let snap = SystemPermissionsSnapshot {
        is_macos: false,
        is_windows: false,
        is_linux: true,
        entries: vec![PermissionEntry {
            id: PermissionId::AdminElevation,
            requirement: PermissionRequirement::Optional,
            status: PermissionStatus::Granted,
            detail: "passwordless sudo ready".to_string(),
            settings_url: None,
            can_grant: false,
        }],
        checked_at_label: Some("now".to_string()),
        last_action_note: None,
        folders_probed: true,
        macos_signature: None,
        stale_tcc_likely: false,
        helper_status: HelperProbeStatus::default(),
        windows_privileges: WindowsPrivilegeProbeStatus::default(),
    };
    state.apply_event(CoreEvent::SystemPermissionsProbed(snap));
    assert_eq!(state.system_permissions.entries.len(), 1);
    assert!(state.passwordless_elevation_active);
    assert!(state.system_permissions.folders_probed);
}

#[test]
fn m1c_ui_model_shared_types_and_label_extensions() {
    assert_eq!(CleanupSortBy::Size.label(Language::En), "Size");
    assert_eq!(
        CleanupSortBy::Category.label_for_os_traces(Language::En),
        "Kind"
    );
    assert_eq!(CloudSortBy::Provider.label(Language::En), "Provider");
    assert_eq!(DevSortBy::Size.label(Language::En), "Size");
    assert_eq!(OrphanSortBy::Confidence.label(Language::En), "Confidence");
    assert!(!CargoSweepOption::default().label(Language::En).is_empty());
}

#[test]
fn m1c_no_color_env_flag_and_palette_emit_reset_cells_only() {
    let no_args: [&OsStr; 0] = [];
    let flag_args = [OsStr::new("--no-color")];
    assert!(is_no_color_from(Some(OsStr::new("1")), no_args));
    assert!(is_no_color_from(Some(OsStr::new("true")), no_args));
    assert!(!is_no_color_from(Some(OsStr::new("")), no_args));
    assert!(is_no_color_from(None, flag_args));
    assert!(!is_no_color_from(None, no_args));

    let mono = ThemePalette::no_color_palette(test_state(Language::En).theme_kind);
    assert!(mono.no_color);
    assert!(mono.base_style().fg.is_none_or(|c| c == Color::Reset));
    assert!(mono.base_style().bg.is_none_or(|c| c == Color::Reset));

    let mock = MockCoreBackend::new();
    let mut state =
        AppState::new(mock.profile(), mock.config(), mock.paths(), None).with_no_color(true);
    let buf = draw_buffer(&mut state, 100, 30);
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            assert_eq!(
                cell.fg,
                Color::Reset,
                "cell ({x},{y}) emitted non-Reset fg {:?}",
                cell.fg
            );
            assert_eq!(
                cell.bg,
                Color::Reset,
                "cell ({x},{y}) emitted non-Reset bg {:?}",
                cell.bg
            );
        }
    }
}

#[test]
fn m1c_left_rail_displays_preset_and_probalance_indicators() {
    let mut state = test_state(Language::En);
    state.monitor_preset_mode = false;
    state.active_monitor_preset = 3;
    state.config.probalance_policy.enabled = true;
    state.last_probalance_report = Some(ProBalancePassReport {
        evaluated_at: Utc::now(),
        enabled: true,
        dry_run: false,
        candidates: Vec::new(),
        outcomes: vec![ProBalanceRestraintOutcome {
            pid: 42,
            process_name: "busy".to_string(),
            applied: true,
            applied_nice: Some(10),
            soft_ecore_hint: false,
            dry_run: false,
            note: "throttled".to_string(),
        }],
        skipped_protected_count: 0,
    });
    let text = buffer_text(&draw_buffer(&mut state, 120, 36));
    assert!(
        text.contains("[p]#3"),
        "left rail should show [p]#3 preset badge:\n{text}"
    );
    assert!(
        text.contains("PB:1") || text.contains("ProBalance:1"),
        "left rail should show ProBalance restrained count badge:\n{text}"
    );

    state.monitor_preset_mode = true;
    state.config.probalance_policy.enabled = false;
    state.last_probalance_report = None;
    let text2 = buffer_text(&draw_buffer(&mut state, 120, 36));
    assert!(
        text2.contains("[p]0-9*"),
        "left rail should show [p]0-9* when preset mode active:\n{text2}"
    );
    assert!(
        text2.contains("PB:OFF"),
        "left rail should show PB:OFF badge:\n{text2}"
    );
}

#[test]
fn m1c_modal_mouse_clicks_palette_help_confirm_uninstall_and_elevation() {
    // 1. HelpOverlay close button + backdrop click
    let mut state = test_state(Language::En);
    state.show_help = true;
    let _ = draw_buffer(&mut state, 120, 36);
    assert!(state.modal_popup_area.width > 0);
    assert!(!state.modal_action_areas.is_empty());
    state.apply_action(Action::MouseClick(0, 0));
    assert!(
        !state.show_help,
        "backdrop click should dismiss HelpOverlay"
    );

    state.show_help = true;
    let _ = draw_buffer(&mut state, 120, 36);
    let close_rect = state
        .modal_action_areas
        .iter()
        .find(|(a, _)| matches!(a, Action::ToggleHelp))
        .map(|(_, r)| *r)
        .unwrap_or_else(|| panic!("expected ToggleHelp close rect in modal_action_areas"));
    state.apply_action(Action::MouseClick(close_rect.x, close_rect.y));
    assert!(
        !state.show_help,
        "close button click should dismiss HelpOverlay"
    );

    // 2. CommandPalette list click executes row + backdrop click closes
    state.apply_action(Action::OpenCommandPalette);
    let _ = draw_buffer(&mut state, 120, 36);
    assert!(state.modal_list_area.width > 0);
    state.apply_action(Action::MouseClick(0, 0));
    assert!(
        state.command_palette.is_none(),
        "outside click should dismiss CommandPalette"
    );

    state.apply_action(Action::OpenCommandPalette);
    let _ = draw_buffer(&mut state, 120, 36);
    let first_row = (state.modal_list_area.x, state.modal_list_area.y);
    state.apply_action(Action::MouseClick(first_row.0, first_row.1));
    assert!(
        state.command_palette.is_none(),
        "clicking a CommandPalette row should confirm and close palette"
    );

    // 3. UninstallReview inside ConfirmModal: checkbox row toggles selection, Cancel closes, backdrop blocked
    let app = InstalledApp {
        name: "SampleApp".to_string(),
        identifier: "com.example.sample".to_string(),
        version: Some("1.0.0".to_string()),
        install_path: Some(PathBuf::from("/Applications/SampleApp.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    state.uninstall_review = Some(UninstallReviewState {
        app: app.clone(),
        is_system_app: false,
        system_app_reason: None,
        official_warning: None,
        scanning: false,
        scan_error: None,
        selected_idx: 0,
        scroll_offset: 0,
        leftovers: vec![UninstallLeftoverChoice {
            remnant: AppRemnant {
                app_name: "SampleApp".to_string(),
                path: PathBuf::from("/tmp/sample-remnant"),
                size_bytes: 512,
                kind: RemnantKind::Cache,
            },
            selected: true,
            is_personal_data: false,
        }],
    });
    state.confirm_modal = Some(ConfirmModal {
        title: "Uninstall SampleApp".to_string(),
        message: "Review leftovers".to_string(),
        action: ConfirmAction::UninstallApp {
            identifier: app.identifier,
            remnants_only: false,
        },
    });
    let _ = draw_buffer(&mut state, 120, 36);
    assert!(state.modal_list_area.height > 0);
    state.apply_action(Action::MouseClick(0, 0));
    assert!(
        state.confirm_modal.is_some(),
        "outside click must NOT dismiss ConfirmModal"
    );
    let list_x = state.modal_list_area.x;
    let list_y = state.modal_list_area.y;
    state.apply_action(Action::MouseClick(list_x, list_y));
    let checked_after = state
        .uninstall_review
        .as_ref()
        .map(|r| r.leftovers[0].selected);
    assert_eq!(
        checked_after,
        Some(false),
        "clicking leftover row should toggle its checkbox"
    );
    let cancel_rect = state
        .modal_action_areas
        .iter()
        .find(|(a, _)| matches!(a, Action::Cancel))
        .map(|(_, r)| *r)
        .unwrap_or_else(|| panic!("expected Cancel button rect in ConfirmModal"));
    state.apply_action(Action::MouseClick(cancel_rect.x, cancel_rect.y));
    assert!(
        state.confirm_modal.is_none(),
        "clicking Cancel button should dismiss ConfirmModal"
    );

    // 4. ElevationModal: outside click blocked, Cancel button closes
    let item = clean_item_from_hygiene_path(&PathBuf::from("/var/log/test.log"), false);
    state.elevation_modal = Some(ElevationModal::for_single(
        item,
        ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec!["rm".to_string(), "/var/log/test.log".to_string()],
            description: "Remove protected log".to_string(),
            requires_tty: false,
            target_program: "rm".to_string(),
            target_args: vec!["/var/log/test.log".to_string()],
            supports_password_stdin: true,
        },
        true,
    ));
    let _ = draw_buffer(&mut state, 120, 36);
    state.apply_action(Action::MouseClick(0, 0));
    assert!(
        state.elevation_modal.is_some(),
        "outside click must NOT dismiss ElevationModal"
    );
    let elev_cancel = state
        .modal_action_areas
        .iter()
        .find(|(a, _)| matches!(a, Action::Cancel))
        .map(|(_, r)| *r)
        .unwrap_or_else(|| panic!("expected Cancel rect in ElevationModal"));
    state.apply_action(Action::MouseClick(elev_cancel.x, elev_cancel.y));
    assert!(
        state.elevation_modal.is_none(),
        "Cancel click should close ElevationModal"
    );
}

#[test]
fn m1c_decoupled_tools_and_flight_firewall_cursors_and_hit_areas() {
    let mut state = test_state(Language::En);
    state.config.ui_mode = UiMode::Power;
    state.active_tab = TabId::Apps;
    state.installed_apps = (0..5)
        .map(|i| InstalledApp {
            name: format!("App {i}"),
            identifier: format!("id.{i}"),
            version: None,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        })
        .collect();
    state.startup_entries = (0..5)
        .map(|i| StartupEntry {
            id: format!("svc.{i}"),
            name: format!("Service {i}"),
            command: "/bin/true".to_string(),
            enabled: true,
            backend: StartupBackend::SystemdUser,
            source_path: None,
        })
        .collect();

    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Apps));
    state.apply_action(Action::MoveDown);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.tools_apps_selected, 2);
    assert_eq!(state.tools_selected, 2);

    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Startup));
    assert_eq!(state.tools_startup_selected, 0);
    assert_eq!(state.tools_selected, 0);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.tools_startup_selected, 1);

    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Apps));
    assert_eq!(
        state.tools_apps_selected, 2,
        "Apps cursor must be preserved independently of Startup"
    );
    assert_eq!(state.tools_selected, 2);

    // Agents::FlightRecorder vs MCP Firewall focus + hit rect
    state.active_tab = TabId::Agents;
    state.agents_subview = AgentsSubView::FlightRecorder;
    state.flight_sessions = (0..4)
        .map(|i| AgentFlightSessionSummary {
            session_id: format!("sess-{i}"),
            pid: 100 + i,
            harness_id: "claude".to_string(),
            autonomy_flags: Vec::new(),
            cwd: None,
            started_at: Utc::now(),
            ended_at: None,
            status: "running".to_string(),
            checkpoint_file_count: 1,
            checkpoint_total_bytes: 100,
            total_tokens: 50,
            estimated_usd: 0.01,
            disk_written_bytes: 0,
            outbound_sockets: 0,
            files_mutated: 0,
            summary: format!("session-{i}"),
        })
        .collect();
    state.mcp_firewall = Some(McpFirewallReport {
        captured_at: Utc::now(),
        inspected_mcp_count: 1,
        telemetry_mode: "proc_fallback".to_string(),
        alerts: (0..3)
            .map(|i| McpFirewallAlert {
                alert_id: format!("fw-{i}"),
                server_name: format!("srv-{i}"),
                mcp_pid: 200 + i,
                offending_pid: 200 + i,
                harness_id: "claude".to_string(),
                violation_kind: McpViolationKind::SensitiveCredentialRead,
                severity: McpAlertSeverity::High,
                target: "/etc/passwd".to_string(),
                detail: "test".to_string(),
                remediation_hint: "isolate".to_string(),
                telemetry_source: "proc_fd".to_string(),
                detected_at: Utc::now(),
            })
            .collect(),
    });
    let _ = draw_buffer(&mut state, 120, 36);
    assert!(state.flight_firewall_body_area.width > 0);
    assert!(state.flight_firewall_body_area.height > 0);

    state.apply_action(Action::MouseClick(
        state.flight_firewall_body_area.x,
        state.flight_firewall_body_area.y + 1,
    ));
    assert!(state.flight_firewall_focused);
    assert_eq!(state.firewall_selected, 1);
    assert_eq!(state.flight_selected, 0);

    state.apply_action(Action::ToggleFocusPane);
    assert!(!state.flight_firewall_focused);
}

#[test]
fn m1c_monitor_network_intel_triggers_locks_and_boot_scroll() {
    let mut state = test_state(Language::En);
    state.config.ui_mode = UiMode::Power;
    state.active_tab = TabId::Monitor;

    // 1. Network (Bandwidth + NetworkIntel) two-pane decoupling
    state.monitor_subview = MonitorSubView::Network;
    state.network_timeline = Some(NetworkTimelineReport {
        generated_at: Utc::now(),
        since_hours: 24,
        bucket_secs: 300,
        total_rx_bytes: 2048,
        total_tx_bytes: 1024,
        buckets: (0..5)
            .map(|i| NetworkTimelineBucket {
                bucket_start: Utc::now(),
                bucket_secs: 300,
                rx_bytes: 512,
                tx_bytes: 256,
                total_bytes: 768 + i,
                flow_count: 2,
            })
            .collect(),
        top_apps: Vec::new(),
        top_asns: Vec::new(),
        top_countries: Vec::new(),
        record_count: 5,
    });
    state.network_anomalies = (0..4)
        .map(|i| NetworkAnomalyAlert {
            id: format!("anom-{i}"),
            kind: NetworkAnomalyKind::FirstSeenBinaryOutbound,
            severity: AlertSeverity::Warning,
            detected_at: Utc::now(),
            title: format!("Anomaly {i}"),
            detail: "outbound".to_string(),
            suppressed_by_silent_mode: false,
            binary_path: None,
            remote_endpoint: None,
            ssid: None,
            bssid: None,
            mac_addr: None,
        })
        .collect();
    let _ = draw_buffer(&mut state, 120, 40);
    assert!(state.network_anomaly_body_area.width > 0);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.network_timeline_scrub_idx, 1);
    assert_eq!(state.network_anomaly_selected, 0);

    state.apply_action(Action::ToggleFocusPane);
    assert!(state.network_anomaly_focused);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.network_anomaly_selected, 1);

    // 2. Automation 3-pane cycling
    state.monitor_subview = MonitorSubView::Automation;
    state.trigger_rules = (0..3)
        .map(|i| TriggerRuleRecord {
            id: format!("rule-{i}"),
            name: format!("Rule {i}"),
            enabled: true,
            metric: "cpu_percent".to_string(),
            comparator: "gt".to_string(),
            threshold_value: 80.0,
            sustained_secs: 30,
            action_kind: "os_notification".to_string(),
            action_target: None,
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .collect();
    state.app_sleep_states = (0..3)
        .map(|i| AppSleepStateRecord {
            app_id: format!("sleep-{i}"),
            display_name: format!("SleepApp {i}"),
            platform: "linux".to_string(),
            state: "sleeping".to_string(),
            suspended_pids_json: "[]".to_string(),
            disabled_units_json: "[]".to_string(),
            estimated_ram_bytes: 1024,
            slept_at_ms: 0,
            woken_at_ms: None,
        })
        .collect();
    state.file_lock_report = Some(FileLockReport {
        target_paths: vec![PathBuf::from("/tmp/locked")],
        holders: (0..3)
            .map(|i| FileLockHolder {
                pid: 500 + i,
                process_name: format!("proc-{i}"),
                exe: None,
                matched_path: PathBuf::from("/tmp/locked"),
                fd_or_handle: format!("fd:{i}"),
                access_mode: "read".to_string(),
                is_elevated_target: false,
            })
            .collect(),
        used_helper: false,
        partial_permission_warning: None,
        notes: Vec::new(),
    });
    let _ = draw_buffer(&mut state, 120, 42);
    assert!(state.sleep_body_area.width > 0);
    assert!(state.locks_body_area.width > 0);

    state.apply_action(Action::MoveDown);
    assert_eq!(state.trigger_rule_selected, 1);
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.triggers_locks_focus, 1);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.app_sleep_selected, 1);
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.triggers_locks_focus, 2);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.file_lock_selected, 1);

    // Mouse clicks in TriggersLocks switch focus pane cleanly
    state.apply_action(Action::MouseClick(
        state.sleep_body_area.x,
        state.sleep_body_area.y + 2,
    ));
    assert_eq!(state.triggers_locks_focus, 1);
    assert_eq!(state.app_sleep_selected, 2);

    // 3. Automation Boot profiler inspector_max_scroll + MoveDown
    state.trigger_rules.clear();
    state.app_sleep_states.clear();
    state.file_lock_report = None;
    state.triggers_locks_focus = 0;
    state.monitor_subview = MonitorSubView::Automation;
    state.boot_profile = Some(BootProfileReport {
        platform: "linux".to_string(),
        total_boot_ms: 12000,
        firmware_ms: Some(1500),
        loader_ms: Some(1000),
        kernel_ms: Some(2500),
        userspace_ms: Some(7000),
        phases: vec![BootPhaseSpan {
            name: "systemd".to_string(),
            kind: BootPhaseKind::Userspace,
            start_ms: 5000,
            duration_ms: 7000,
            is_critical_path: true,
            detail: None,
        }],
        slowest_services: (0..30)
            .map(|i| BootPhaseSpan {
                name: format!("unit-{i}.service"),
                kind: BootPhaseKind::Service,
                start_ms: 5000,
                duration_ms: 500,
                is_critical_path: false,
                detail: None,
            })
            .collect(),
        critical_chain: vec!["multi-user.target".to_string()],
        notes: Vec::new(),
    });
    let _ = draw_buffer(&mut state, 100, 16);
    assert!(
        state.inspector_max_scroll.is_some_and(|m| m > 0),
        "Boot view must compute real non-zero inspector_max_scroll when overflowing"
    );
    state.apply_action(Action::MoveDown);
    assert!(state.inspector_scroll > 0);
}

#[test]
fn m1c_agents_viewport_windowing_renders_distant_selected_rows() {
    let mut state = test_state(Language::En);
    state.config.ui_mode = UiMode::Power;
    state.active_tab = TabId::Agents;

    // Populate distant MCP security findings, usage harnesses, proposals
    state.agents_subview = AgentsSubView::McpSecurity;
    state.mcp_security = Some(McpSecurityReport {
        discovered_configs: vec![PathBuf::from("/tmp/mcp.json")],
        servers: (0..180)
            .map(|i| McpServerDiscovered {
                server_id: format!("srv-{i}"),
                config_path: PathBuf::from("/tmp/mcp.json"),
                server_name: format!("server-{i}"),
                harness_source: "claude".to_string(),
                transport: "stdio".to_string(),
                command: Some("npx".to_string()),
                args: Vec::new(),
                url: None,
                env_keys: Vec::new(),
                plaintext_secret_keys: Vec::new(),
                capabilities: Vec::new(),
                entrypoint_cmd: "npx".to_string(),
                entrypoint_blake3: "00".to_string(),
                lockfile_blake3: None,
                schema_blake3: None,
                tools_count: 1,
                resources_count: 0,
                prompts_count: 0,
                canonical_manifest: None,
                baseline_status: McpBaselineStatus::Unpinned,
            })
            .collect(),
        findings: Vec::new(),
        toxic_flows: Vec::new(),
        scanned_skill_files: 0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
    });
    state.mcp_sec_selected = 150;
    let mcp_text = buffer_text(&draw_buffer(&mut state, 120, 26));
    assert!(
        mcp_text.contains("server-150"),
        "MCP viewport window should show row 150:\n{mcp_text}"
    );

    state.agents_subview = AgentsSubView::UsageCost;
    state.agent_usage = Some(AgentUsageReport {
        generated_at: Utc::now(),
        totals: UsageTokenTotals::default(),
        rolling_window: RollingQuotaWindow::default(),
        by_harness: (0..160)
            .map(|i| HarnessUsageSummary {
                harness_id: format!("harness-{i}"),
                file_count: 1,
                last_activity_at: None,
                totals: UsageTokenTotals::default(),
            })
            .collect(),
        by_project: Vec::new(),
        by_day: Vec::new(),
        mcp_bloat_alerts: Vec::new(),
        mcp_context_tax: Vec::new(),
        unpriced_model_count: 0,
        files_scanned: 0,
        files_cache_hit: 0,
        statusline_compact: String::new(),
    });
    state.agent_usage_selected = 140;
    let usage_text = buffer_text(&draw_buffer(&mut state, 120, 26));
    assert!(
        usage_text.contains("harness-140"),
        "Usage viewport window should show row 140:\n{usage_text}"
    );

    state.agents_subview = AgentsSubView::Proposals;
    state.signed_proposals = (0..160)
        .map(|i| SignedCleanupProposal {
            version: 1,
            proposal_hash: format!("hash-{i}"),
            uri: format!("broomie://p/{i}"),
            created_at: Utc::now(),
            expires_at: Utc::now(),
            source_tool: "tui".to_string(),
            summary: format!("proposal-summary-{i}"),
            deletion_mode: DeletionMode::Trash,
            plan: CleanupPlan {
                version: 1,
                created_at: Utc::now(),
                profile: ScanProfile::Quick,
                deletion_mode: DeletionMode::Trash,
                items: Vec::new(),
                total_bytes: 0,
                selected_bytes: 0,
                plan_sha256: "00".to_string(),
            },
            signature_mac_hex: "00".to_string(),
            signature_kind: "hmac".to_string(),
            signing_hint: None,
        })
        .collect();
    state.proposal_selected = 145;
    let prop_text = buffer_text(&draw_buffer(&mut state, 120, 26));
    assert!(
        prop_text.contains("proposal-summary-145"),
        "Proposals viewport window should show row 145:\n{prop_text}"
    );
}

#[test]
fn m1c_recovery_filter_limit_busy_power_mode_and_palette_sort_size_uniqueness() {
    let mut state = test_state(Language::En);

    // 1. RecoveryCycleRecoverabilityFilter drops hardcoded 200 cap + calls start_busy
    state.recovery_scan_session_id = Some("sess-1".to_string());
    let effs = state.apply_action(Action::RecoveryCycleRecoverabilityFilter);
    assert!(state.busy_ops.contains(&BusyOp::RecoverySessionLoad));
    assert!(effs.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::LoadRecoverySession { limit, .. })
            if *limit == usize::MAX
    )));

    // 2. ToggleProBalance & ToggleNetworkSilentMode call start_busy
    state.busy_ops.clear();
    let pb_effs = state.apply_action(Action::ToggleProBalance);
    assert!(state.busy_ops.contains(&BusyOp::ProBalance));
    assert!(!pb_effs.is_empty());

    state.busy_ops.clear();
    let silent_effs = state.apply_action(Action::ToggleNetworkSilentMode);
    assert!(state.busy_ops.contains(&BusyOp::NetworkAnomalies));
    assert!(!silent_effs.is_empty());

    // 3. No spurious UiMode::Power on OpenPermissionsFromDisk or AuditPrivacyPermissions
    state.config.ui_mode = UiMode::Standard;
    state.apply_action(Action::OpenPermissionsFromDisk);
    assert_eq!(state.ui_mode(), UiMode::Standard);
    assert_eq!(state.active_tab, TabId::Optimize);
    assert_eq!(state.tools_subview, ToolsSubView::Permissions);

    state.config.ui_mode = UiMode::Standard;
    state.apply_action(Action::AuditPrivacyPermissions);
    assert_eq!(state.ui_mode(), UiMode::Standard);
    assert_eq!(state.active_tab, TabId::Optimize);
    assert_eq!(state.tools_subview, ToolsSubView::Privacy);

    // 4. Unique "cleaner.sort_size" command palette entry
    let palette = CommandPaletteState::for_language(Language::En);
    let sort_size_matches: Vec<_> = palette
        .commands
        .iter()
        .filter(|c| c.id == "cleaner.sort_size")
        .collect();
    assert_eq!(sort_size_matches.len(), 1);
    assert_eq!(
        sort_size_matches[0].action,
        Action::SetCleanerItemsSort(CleanupSortBy::Size)
    );

    // 5. F9 keybinding and [L/F9] help overlay consistency
    state.busy_ops.clear();
    state.active_tasks.clear();
    let f9 = KeyEvent::new(KeyCode::F(9), KeyModifiers::NONE);
    assert_eq!(map_key_event(f9, &state), Action::ToggleLogsJobsOverlay);
    state.start_busy(BusyOp::CleanerScan, None);
    assert_eq!(map_key_event(f9, &state), Action::OpenJobsOverlay);
    state.busy_ops.clear();
    state.active_tasks.clear();
    state.show_help = true;
    let help_text = buffer_text(&draw_buffer(&mut state, 120, 40));
    assert!(
        help_text.contains("L/F9:"),
        "help overlay should advertise L/F9: Logs & Jobs / Active Jobs:\n{help_text}"
    );
}
