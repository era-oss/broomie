#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use broomie_core::analyzer::space_lens::DiskColorMode;
use broomie_core::analyzer::upgrade::UpgradeDecision;
use broomie_core::analyzer::{AppSource, ConfigReference, InstalledApp};
use broomie_core::monitor::network::BandwidthCaptureMode;
use broomie_core::monitor::sensors::AppleSiliconSensors;
use broomie_core::monitor::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot, ReapAction};
use broomie_core::recovery::{
    DdrescuePhase, DdrescueProgress, DestinationCheck, EncryptionStatus, HeatmapBin,
    LostPartitionStatus, PartitionDiscoverySource, PartitionScheme, Recoverability,
    RecoveryCandidate, RecoveryScanProgress, RecoveryTier, ScanMode, ValidationLevel,
};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, DeletionMode, DiagnosticLevel, Language, MockCoreBackend,
    ScanProfile, ThemeKind, verify_cleanup_plan,
};
use broomie_tui::{
    Action, AgentsSubView, AppSortBy, AppState, CleanerSubView, ConfirmAction, ConfirmModal,
    DevSubView, DiskSubView, ElevationModal, LARGE_FILE_THRESHOLDS_MB, LogFilter,
    LogsJobsOverlayTab, MonitorSubView, RadarSubView, RecoverySubView, StatusLevel, TabId,
    TerminalGuard, TerminalOps, ToolsSubView, TuiEffect, TuiError, map_key_event, map_mouse_event,
    render_app, suspend_for_elevation_with_runner,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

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

async fn dispatch_into_state(
    backend: &Arc<dyn CoreBackend>,
    state: &mut AppState,
    cmd: CoreCommand,
) {
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    backend.execute(cmd, tx, cancel).await.unwrap();
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }
}

async fn populated_mock_state() -> (Arc<dyn CoreBackend>, AppState) {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    )
    .with_no_color(false);
    let cmds = vec![
        CoreCommand::DetectPlatform,
        CoreCommand::SampleResources,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
        CoreCommand::ScanAgents,
        CoreCommand::ScanDisk {
            root: backend.paths().home,
            max_depth: Some(3),
        },
        CoreCommand::FindLargeOld {
            root: backend.paths().home,
            filter: broomie_core::analyzer::LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: Some(30),
                top: 10,
                include_cloud_placeholders: false,
            },
        },
        CoreCommand::FindDuplicates {
            root: backend.paths().home,
            min_size_bytes: 1024,
            include_empty_broken: true,
        },
        CoreCommand::GenerateJunkReport { since_hours: 24 },
        CoreCommand::ListAuditLogs { limit: 20 },
        CoreCommand::FindAppRemnants { app_filter: None },
        CoreCommand::ListStartup,
    ];
    for cmd in cmds {
        dispatch_into_state(&backend, &mut state, cmd).await;
    }
    (backend, state)
}

fn draw_to_string(state: &mut AppState, width: u16, height: u16) -> (Buffer, String) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| render_app(frame, state)).unwrap();
    let buf = terminal.backend().buffer().clone();
    let txt = buffer_text(&buf);
    (buf, txt)
}

#[tokio::test]
async fn render_all_eight_tabs_and_subviews_without_panics() {
    let (_backend, mut state) = populated_mock_state().await;

    // 1. Dashboard + Footer Telemetry & Hybrid Rail
    state.active_tab = TabId::Dashboard;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("broomie"));
    assert!(txt.contains("Dashboard"));
    assert!(txt.contains("CPU"));
    assert!(txt.contains("23.5%"));
    assert!(txt.contains("Agents !2"));

    // 2. Cleaner
    state.active_tab = TabId::Cleaner;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Thumbnail Cache"));
    assert!(txt.contains("Firefox Cache2"));
    assert!(txt.contains("systemd Journal Logs"));

    // 3. Dev Caches
    state.active_tab = TabId::DevCaches;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Cargo Registry Cache"));
    assert!(txt.contains("Stale"));
    assert!(txt.contains("Recent"));

    // 4. Disk (all 3 subviews)
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("target/"));
    state.disk_subview = DiskSubView::LargeOld;
    state.dismiss_toasts();
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("archlinux.iso"));
    state.disk_subview = DiskSubView::Duplicates;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("a1b2c3d4e5"));
    assert!(txt.contains("Empty Dirs: 1"));

    // 5. Monitor
    state.dismiss_toasts();
    state.active_tab = TabId::Monitor;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("23.5%"));
    assert!(txt.contains("rust-analyzer"));
    assert!(txt.contains("52.4°C"));

    // 6. Agents
    state.active_tab = TabId::Agents;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("claude"));
    assert!(txt.contains("mcp-server-fs"));
    assert!(txt.contains("chromium-headless"));
    assert!(txt.contains("[Runaway]"));

    // 7/8. Junk Radar (all 4 subviews)
    state.active_tab = TabId::JunkRadar;
    state.radar_subview = RadarSubView::Writers;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("cargo"));
    state.radar_subview = RadarSubView::Growth;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains(".cache"));
    state.radar_subview = RadarSubView::Audit;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("system.common"));
    state.radar_subview = RadarSubView::Sentinel;
    let (_buf, _txt) = draw_to_string(&mut state, 130, 38);

    // 5/0. Apps & Uninstaller and Settings
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Visual Studio Code"));
    assert!(txt.contains("old-editor"));
    state.tools_subview = ToolsSubView::Startup;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Syncthing User Service"));
    state.active_tab = TabId::Settings;
    state.settings_expanded_groups = [true; 4];
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Adaptive"));
    assert!(txt.contains("14 days"));

    // [L] Logs & Jobs Overlay
    dispatch_into_state(
        &_backend,
        &mut state,
        CoreCommand::ListDiagnosticLogs { limit: 200 },
    )
    .await;
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Errors ("));
    assert!(txt.contains("Warnings ("));
    assert!(txt.contains("broomie_core::safety"));
    state.show_logs_jobs_overlay = false;
}

#[tokio::test]
async fn render_all_modals_and_overlays() {
    let (_backend, mut state) = populated_mock_state().await;

    // Help Overlay
    state.show_help = true;
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("broomie Keyboard & Mouse Guide"));
    state.show_help = false;

    // Command Palette
    state.apply_action(Action::OpenCommandPalette);
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("Command Palette"));
    assert!(txt.contains("Run Smart Cleaner Scan"));
    state.command_palette = None;

    // ConfirmModal
    state.confirm_modal = Some(ConfirmModal {
        title: "Confirm Action".to_string(),
        message: "Move 2 selected item(s) to Trash?".to_string(),
        action: ConfirmAction::CleanSelected,
    });
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("Confirm Action"));
    assert!(txt.contains("Move 2 selected item(s) to Trash?"));
    state.confirm_modal = None;

    // ElevationModal (Password mode + Options mode)
    let locked_item = state
        .scan_summary
        .as_ref()
        .unwrap()
        .items
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap()
        .clone();
    let plan = locked_item.requires_elevation.clone().unwrap();
    state.elevation_modal = Some(ElevationModal::for_single(locked_item, plan, true));
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("Elevation Required"));
    assert!(txt.contains("Admin Password"));
    assert!(txt.contains("journalctl"));
    state.elevation_modal.as_mut().unwrap().entering_password = false;
    let (_buf, txt_opts) = draw_to_string(&mut state, 120, 38);
    assert!(txt_opts.contains("[e] Elevate & Run"));
    assert!(txt_opts.contains("[y] Copy Command"));
}

#[tokio::test]
async fn render_i18n_en_and_vi_and_all_seven_themes() {
    use ratatui::style::Color;

    let (_backend, mut state) = populated_mock_state().await;

    // EN -> VI toggle
    state.language = Language::En;
    let (_buf, en_txt) = draw_to_string(&mut state, 130, 38);
    assert!(en_txt.contains("Dashboard"));
    assert!(en_txt.contains("Cleaner"));

    state.apply_action(Action::CycleLanguage);
    assert_eq!(state.language, Language::Vi);
    assert!(state.config_dirty);
    let (_buf, vi_txt) = draw_to_string(&mut state, 130, 38);
    assert!(vi_txt.contains("Tổng quan"));
    assert!(vi_txt.contains("Dọn rác"));
    assert!(vi_txt.contains("Giám sát"));
    assert!(vi_txt.contains("Hệ thống"));

    // All 7 themes (Adaptive uses terminal-native Reset surfaces; others use opaque surfaces)
    for theme in [
        ThemeKind::Adaptive,
        ThemeKind::Catppuccin,
        ThemeKind::TokyoNight,
        ThemeKind::Gruvbox,
        ThemeKind::Dracula,
        ThemeKind::Nord,
        ThemeKind::HighContrast,
    ] {
        state.theme_kind = theme;
        let (buf, txt) = draw_to_string(&mut state, 120, 36);
        let palette = state.palette();
        if theme == ThemeKind::Adaptive {
            assert_eq!(palette.surface, Color::Reset);
            assert_eq!(palette.surface_elevated, Color::Reset);
            assert_eq!(palette.surface_fg(), Color::Reset);
        } else {
            assert_ne!(
                palette.surface,
                Color::Reset,
                "surface must be opaque for {:?}",
                theme
            );
            assert_ne!(
                palette.surface_elevated,
                Color::Reset,
                "surface_elevated must be opaque for {:?}",
                theme
            );
        }
        assert_eq!(buf[(0, 0)].bg, palette.accent);
        assert_eq!(buf[(119, 0)].bg, palette.bg);
        assert!(txt.contains(broomie_tui::theme_name(theme)));
    }
}

#[tokio::test]
async fn key_and_mouse_actions_drive_state_and_headless_clipboard_fallback() {
    let (_backend, mut state) = populated_mock_state().await;

    // Number keys 1..8 select tabs
    let key2 = KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE);
    assert_eq!(
        map_key_event(key2, &state),
        Action::SelectTab(TabId::Cleaner)
    );
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert_eq!(state.active_tab, TabId::Cleaner);

    // j/k move selection on Cleaner (default sort is Size Descending -> journalctl 512 MiB is index 0)
    assert_eq!(state.cleaner_selected, 0);
    let journal_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.id == "system.linux:journalctl")
        .expect("journalctl present");
    assert_eq!(journal_idx, 0);
    let journal_id = state.cleaner_items()[journal_idx].id.clone();
    let key_j = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_j, &state), Action::MoveDown);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.cleaner_selected, 1);
    state.apply_action(Action::MoveUp);
    assert_eq!(state.cleaner_selected, 0);

    // Space toggles selection for batch cleaning, while `e` opens ElevationModal directly!
    let key_space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_space, &state), Action::ToggleSelect);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(&journal_id));
    assert!(state.elevation_modal.is_none());
    state.apply_action(Action::ToggleSelect);
    assert!(!state.selected_item_ids.contains(&journal_id));

    let key_e = KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_e, &state), Action::OpenElevationModal);
    state.apply_action(Action::OpenElevationModal);
    assert!(state.elevation_modal.is_some());

    // Pressing `Tab` switches to Options mode, then `y` triggers CopyElevationCmd
    let key_tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
    assert_eq!(map_key_event(key_tab, &state), Action::ToggleElevationMode);
    state.apply_action(Action::ToggleElevationMode);
    let key_y = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_y, &state), Action::CopyElevationCmd);
    let effects = state.apply_action(Action::CopyElevationCmd);
    assert!(matches!(effects.as_slice(), [TuiEffect::CopyClipboard(_)]));
    if let TuiEffect::CopyClipboard(cmd) = &effects[0] {
        state.copy_elevation_cmd_with(cmd, |_| Err(TuiError::Clipboard("headless".to_string())));
        let banner = state.status_banner.as_ref().unwrap();
        assert_eq!(banner.level, StatusLevel::Warning);
        assert!(banner.message.contains("journalctl"));
    }

    // Close modal with Esc
    let key_esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
    state.apply_action(map_key_event(key_esc, &state));
    assert!(state.elevation_modal.is_none());

    // `?` toggles Help Overlay
    let key_qmark = KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_qmark, &state), Action::ToggleHelp);
    state.apply_action(Action::ToggleHelp);
    assert!(state.show_help);
    state.apply_action(Action::ToggleHelp);
    assert!(!state.show_help);

    // `Ctrl+P` opens Command Palette, typing filters, Enter runs
    let key_ctrl_p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL);
    assert_eq!(
        map_key_event(key_ctrl_p, &state),
        Action::OpenCommandPalette
    );
    state.apply_action(Action::OpenCommandPalette);
    assert!(state.command_palette.is_some());
    for ch in ['D', 'e', 'v'] {
        let k = KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE);
        let act = map_key_event(k, &state);
        state.apply_action(act);
    }
    let palette_hits = state.filtered_palette_commands();
    assert!(!palette_hits.is_empty());
    assert_eq!(palette_hits[0].id, "tab.dev");
    assert!(palette_hits.iter().any(|c| c.id == "dev.sort_cycle"));
    let key_enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
    state.apply_action(map_key_event(key_enter, &state));
    assert_eq!(state.active_tab, TabId::DevCaches);

    // `SelectSafe` (`a`) on DevCaches selects stale items and leaves recent unselected
    state.selected_item_ids.clear();
    let key_a = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_a, &state), Action::SelectSafe);
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_item_ids.contains("dev.project:stale_rust"));
    assert!(!state.selected_item_ids.contains("dev.project:recent_node"));

    // Tab bar mouse click switches tabs
    let _ = draw_to_string(&mut state, 130, 38);
    let agents_rect = state
        .tab_bar_areas
        .iter()
        .find(|(id, _)| *id == TabId::Agents)
        .unwrap()
        .1;
    let mouse_click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: agents_rect.x + 1,
        row: agents_rect.y,
        modifiers: KeyModifiers::NONE,
    };
    state.apply_action(map_mouse_event(mouse_click));
    assert_eq!(state.active_tab, TabId::Agents);

    // Agents keys: `k` -> MoveUp (safe navigation!), `x` -> ReapSelected, `X` -> ForceTreeKill, `z` -> ReapParent, `R` -> ReapAllOrphans
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
            &state
        ),
        Action::MoveUp
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &state
        ),
        Action::ReapSelected
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ForceTreeKill
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE),
            &state
        ),
        Action::ReapParent
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ReapAllOrphans
    );

    // ReapParent on synthetic TrueZombie sets ReapZombieParent confirm modal
    state.agents = Some(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots: vec![AgentNode {
            pid: 9001,
            ppid: Some(9000),
            pgid: Some(9000),
            harness_id: "claude".to_string(),
            name: "zombie-child".to_string(),
            role: AgentRole::Helper,
            state: AgentState::TrueZombie,
            reason: "Defunct child".to_string(),
            cwd: Some(PathBuf::from("/tmp")),
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 0.0,
            memory_bytes: 0,
            age_secs: 30,
            start_time_secs: 1_700_000_000,
            children: Vec::new(),
        }],
        total_agents: 1,
        active_count: 0,
        zombie_count: 1,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    });
    state.agent_selected = 0;
    state.apply_action(Action::ReapParent);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ReapAgent(ReapAction::ReapZombieParent {
            zombie_pid: 9001,
            parent_pid: 9000,
            ..
        }))
    ));
}

#[derive(Default)]
struct MockTerminalOps {
    enter_calls: Arc<AtomicUsize>,
    leave_calls: Arc<AtomicUsize>,
    currently_entered: Arc<AtomicBool>,
}

impl TerminalOps for MockTerminalOps {
    fn enter(&mut self) -> Result<(), TuiError> {
        self.enter_calls.fetch_add(1, Ordering::SeqCst);
        self.currently_entered.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn leave(&mut self) -> Result<(), TuiError> {
        self.leave_calls.fetch_add(1, Ordering::SeqCst);
        self.currently_entered.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn terminal_guard_drop_and_suspend_for_elevation_restore_cleanly() {
    let enter_calls = Arc::new(AtomicUsize::new(0));
    let leave_calls = Arc::new(AtomicUsize::new(0));
    let currently_entered = Arc::new(AtomicBool::new(false));

    let ops = MockTerminalOps {
        enter_calls: enter_calls.clone(),
        leave_calls: leave_calls.clone(),
        currently_entered: currently_entered.clone(),
    };

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;

    let locked_item = state
        .scan_summary
        .as_ref()
        .unwrap()
        .items
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap()
        .clone();
    let plan = locked_item.requires_elevation.clone().unwrap();

    {
        let mut guard = TerminalGuard::enter_with(ops, false).unwrap();
        assert!(guard.is_active());
        assert!(currently_entered.load(Ordering::SeqCst));
        assert_eq!(enter_calls.load(Ordering::SeqCst), 1);

        let was_suspended_during_run = Arc::new(AtomicBool::new(false));
        let flag_clone = was_suspended_during_run.clone();
        let entered_clone = currently_entered.clone();

        let msg = suspend_for_elevation_with_runner(
            &mut guard,
            &backend,
            &locked_item,
            &plan,
            move |_p| {
                // Terminal MUST be restored (not raw/alt-screen) while elevated command runs
                flag_clone.store(!entered_clone.load(Ordering::SeqCst), Ordering::SeqCst);
                Ok(true)
            },
        )
        .await
        .unwrap();

        assert!(was_suspended_during_run.load(Ordering::SeqCst));
        assert!(msg.contains("succeeded"));
        // Resumed afterward
        assert!(guard.is_active());
        assert!(currently_entered.load(Ordering::SeqCst));
        assert_eq!(enter_calls.load(Ordering::SeqCst), 2);
        assert_eq!(leave_calls.load(Ordering::SeqCst), 1);
    }

    // Drop restored terminal cleanly
    assert!(!currently_entered.load(Ordering::SeqCst));
    assert_eq!(leave_calls.load(Ordering::SeqCst), 2);

    // Verify elevated audit record was dispatched and persisted in MockCoreBackend
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ListAuditLogs { limit: 10 },
    )
    .await;
    assert!(
        state
            .audit_logs
            .iter()
            .any(|r| r.deletion_mode == "Elevated" && r.outcome == "Deleted")
    );
}

#[tokio::test]
async fn disk_drilldown_clean_confirm_and_tools_settings_effects() {
    let (_backend, mut state) = populated_mock_state().await;

    // Disk tree drill-down (`EnterItem`) and `GoBack`
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 0;
    state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["target".to_string()]);
    state.apply_action(Action::GoBack);
    assert!(state.disk_breadcrumb.is_empty());

    // Cleaner confirm -> pre-clean blocker inspection -> CleanItems effect
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_some());
    let effects = state.apply_action(Action::Confirm);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { .. })
    )));
    state.apply_event(CoreEvent::ActiveCleanBlockers(
        broomie_core::ActiveCleanBlockersReport::default(),
    ));
    assert!(matches!(
        state.locksmith_retry_command.take(),
        Some(CoreCommand::CleanItems { .. })
    ));

    // Settings cycle + SaveConfig
    state.apply_action(Action::SelectTab(TabId::Settings));
    state.expand_and_select_setting(0); // Theme
    state.apply_action(Action::ToggleSelect);
    assert_eq!(state.theme_kind, ThemeKind::Catppuccin);
    state.expand_and_select_setting(2); // Idle days
    state.apply_action(Action::EnterItem);
    assert_eq!(state.config.idle_days, 30);
    let save_effects = state.apply_action(Action::SaveConfig);
    assert!(
        save_effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SaveConfig(_))))
    );

    // MouseScroll moves selection
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.cleaner_selected = 0;
    state.apply_action(Action::MouseScroll(1));
    assert_eq!(state.cleaner_selected, 1);
    state.apply_action(Action::MouseScroll(-1));
    assert_eq!(state.cleaner_selected, 0);
}

#[tokio::test]
async fn agents_child_filter_keeps_tree_inspector_and_reap_synchronized() {
    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Agents));

    // Open search with `/` and filter by child MCP server name `mcp-server-fs`
    let slash = KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE);
    state.apply_action(map_key_event(slash, &state));
    for ch in "mcp-server-fs".chars() {
        let k = KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE);
        let act = map_key_event(k, &state);
        state.apply_action(act);
    }
    let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
    state.apply_action(map_key_event(enter, &state));

    // Both parent `claude` (3110) and matching child `mcp-server-fs` (3188) are visible
    let flat = state.flattened_agents();
    assert_eq!(flat.len(), 2);
    assert_eq!(flat[0].1.pid, 3110);
    assert_eq!(flat[1].1.pid, 3188);

    // Move selection down to index 1 (`mcp-server-fs`)
    state.apply_action(Action::MoveDown);
    assert_eq!(state.agent_selected, 1);
    assert_eq!(
        state.selected_agent_tree_path(),
        Some((vec![3110, 3188], false))
    );

    // Render and confirm tree highlight + inspector pane both show `mcp-server-fs` (PID 3188) without `{:?}` leaks
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert_eq!(state.agent_tree_state.selected(), &[3110, 3188]);
    assert!(txt.contains("mcp-server-fs"));
    assert!(txt.contains("3188"));
    assert!(txt.contains("3901"));
    assert!(!txt.contains("[3901]"));
    assert!(!txt.contains("chromium-headless"));

    // Pressing `x` targets PID 3188 (`mcp-server-fs`), while `k` moves selection up safely
    let x_key = KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE);
    state.apply_action(map_key_event(x_key, &state));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ReapAgent(ReapAction::GracefulKill {
            pid: 3188
        }))
    ));
}

#[tokio::test]
async fn tui_docker_full_and_granular_selection_are_mutually_exclusive() {
    use broomie_core::cleaners::dev::docker::{
        DOCKER_BUILDER_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID, DOCKER_SYSTEM_PRUNE_ID,
        DOCKER_VOLUME_PRUNE_ID, DockerDfBreakdown, build_docker_items,
    };
    use broomie_core::{ScanProfile, ScanSummary};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile().clone(),
        backend.config().clone(),
        backend.paths(),
        Some(TabId::DevCaches),
    );
    let items = build_docker_items(&DockerDfBreakdown {
        images_bytes: 2_000_000_000,
        containers_bytes: 100_000_000,
        volumes_bytes: 500_000_000,
        build_cache_bytes: 800_000_000,
        other_bytes: 0,
    });
    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Dev,
        items,
        total_bytes: 3_400_000_000,
        selected_bytes: 0,
        duration_ms: 10,
    });
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::Docker;

    let idx_of = |st: &AppState, id: &str| {
        st.docker_items()
            .iter()
            .position(|i| i.id == id)
            .expect("docker item present")
    };

    // Select Full Prune and Unused Volumes -> both coexist
    state.docker_selected = idx_of(&state, DOCKER_SYSTEM_PRUNE_ID);
    state.apply_action(Action::ToggleSelect);
    state.docker_selected = idx_of(&state, DOCKER_VOLUME_PRUNE_ID);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));

    // Select granular BuildKit Cache -> automatically unselects Full Prune, keeps Volumes
    state.docker_selected = idx_of(&state, DOCKER_BUILDER_PRUNE_ID);
    state.apply_action(Action::ToggleSelect);
    assert!(!state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));

    // Also select Unused Images -> both granular items coexist
    state.docker_selected = idx_of(&state, DOCKER_IMAGE_PRUNE_ID);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_IMAGE_PRUNE_ID));

    // Re-selecting Full Prune -> clears BuildKit & Unused Images, keeps Volumes
    state.docker_selected = idx_of(&state, DOCKER_SYSTEM_PRUNE_ID);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(DOCKER_IMAGE_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));
}

#[tokio::test]
async fn dev_scan_preserves_cleaner_items_and_clean_completed_prunes_items() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );

    // 1. Cleaner Deep scan populates both Cleaner & Dev items
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;
    let initial_cleaner_ids: Vec<String> =
        state.cleaner_items().iter().map(|i| i.id.clone()).collect();
    assert!(!initial_cleaner_ids.is_empty());

    // 2. Switching to DevCaches and running a Dev-only scan MUST preserve Cleaner items & selections
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;
    let after_cleaner_ids: Vec<String> =
        state.cleaner_items().iter().map(|i| i.id.clone()).collect();
    assert_eq!(initial_cleaner_ids, after_cleaner_ids);

    // 3. CleanCompleted (non-DryRun) removes cleaned items from scan_summary & selected_item_ids
    let target = state.cleaner_items()[0].clone();
    let prev_total = state.scan_summary.as_ref().unwrap().total_bytes;
    state.apply_event(broomie_core::CoreEvent::CleanCompleted(
        broomie_core::CleanSummary {
            session_id: "test-sess".to_string(),
            mode: broomie_core::DeletionMode::Trash,
            freed_bytes: target.size_bytes,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![broomie_core::CleanItemOutcome {
                item_id: target.id.clone(),
                path: target.path.clone(),
                size_bytes: target.size_bytes,
                outcome: "Trashed".to_string(),
                error: None,
            }],
        },
    ));
    assert!(!state.selected_item_ids.contains(&target.id));
    assert!(!state.cleaner_items().iter().any(|i| i.id == target.id));
    assert_eq!(
        state.scan_summary.as_ref().unwrap().total_bytes,
        prev_total - target.size_bytes
    );
}

#[tokio::test]
async fn select_safe_scoped_respects_docker_full_prune_and_dev_elevation_modal() {
    use broomie_core::cleaners::dev::docker::{
        DOCKER_BUILDER_PRUNE_ID, DOCKER_SYSTEM_PRUNE_ID, DockerDfBreakdown, build_docker_items,
    };
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{ElevationPlan, ElevationTool};
    use broomie_core::{ScanProfile, ScanSummary};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile().clone(),
        backend.config().clone(),
        backend.paths(),
        Some(TabId::DevCaches),
    );
    let mut items = build_docker_items(&DockerDfBreakdown {
        images_bytes: 1_000_000,
        containers_bytes: 100_000,
        volumes_bytes: 200_000,
        build_cache_bytes: 300_000,
        other_bytes: 0,
    });
    // Add a Safe Cleaner item and an elevation-locked Dev item
    items.push(CleanItem {
        id: "sys.tmp".to_string(),
        cleaner_id: "system.common".to_string(),
        label: "Temp".to_string(),
        path: PathBuf::from("/tmp/broomie-test"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    });
    items.push(CleanItem {
        id: "dev.locked".to_string(),
        cleaner_id: "dev.rust".to_string(),
        label: "Locked Dev Item".to_string(),
        path: PathBuf::from("/var/lib/locked-dev"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Caution,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: Some(ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec![
                "rm".to_string(),
                "-rf".to_string(),
                "/var/lib/locked-dev".to_string(),
            ],
            description: "Clean locked dev cache".to_string(),
            requires_tty: true,
            target_program: "rm".to_string(),
            target_args: vec!["-rf".to_string(), "/var/lib/locked-dev".to_string()],
            supports_password_stdin: true,
        }),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    });

    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Deep,
        items,
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 5,
    });

    // Select Docker Full Prune manually, then press `a` (SelectSafe):
    // 1) Must NOT select `sys.tmp` (belongs to Cleaner tab, not DevCaches)
    // 2) Must NOT override `DOCKER_SYSTEM_PRUNE_ID` with `DOCKER_BUILDER_PRUNE_ID`
    state.dev_subview = DevSubView::Docker;
    state.docker_selected = state
        .docker_items()
        .iter()
        .position(|i| i.id == DOCKER_SYSTEM_PRUNE_ID)
        .unwrap();
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(!state.selected_item_ids.contains("sys.tmp"));

    // Pressing Space on elevation-locked DevCaches item toggles selection; pressing `e` opens ElevationModal
    state.dev_subview = DevSubView::Caches;
    let locked_idx = state
        .dev_items()
        .iter()
        .position(|i| i.id == "dev.locked")
        .unwrap();
    state.dev_selected = locked_idx;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains("dev.locked"));
    assert!(state.elevation_modal.is_none());
    state.apply_action(Action::OpenElevationModal);
    assert!(state.elevation_modal.is_some());
    state.elevation_modal = None;

    // TriggerClean (`c`) on Monitor tab is rejected cleanly without touching Cleaner items
    state.selected_item_ids.insert("sys.tmp".to_string());
    state.active_tab = TabId::Monitor;
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_none());
}

#[tokio::test]
async fn concurrent_busy_ops_clamped_shrink_mouse_scroll_and_80_col_tabs() {
    let (_backend, mut state) = populated_mock_state().await;

    // 1. Concurrent busy ops: AgentTick must not clear is_busy while CleanerScan is still running
    state.active_tab = TabId::Cleaner;
    let _ = state.apply_action(Action::TriggerScan);
    assert!(state.is_busy);
    let snap = state.agents.clone().unwrap();
    state.apply_event(broomie_core::CoreEvent::AgentTick(snap));
    assert!(
        state.is_busy,
        "AgentTick must not clear is_busy while CleanerScan is active"
    );
    let summary = state.scan_summary.clone().unwrap();
    state.apply_event(broomie_core::CoreEvent::ScanCompleted(summary));
    assert!(!state.is_busy);

    // 2. Shrinking Agents list keeps action target synced to visually clamped last row
    state.active_tab = TabId::Agents;
    state.agent_selected = 99;
    let flat_len = state.flattened_agents().len();
    assert!(flat_len > 0);
    let last_pid = state.flattened_agents()[flat_len - 1].1.pid;
    state.apply_action(Action::ReapSelected);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ReapAgent(ReapAction::GracefulKill { pid })) if *pid == last_pid
    ));
    state.confirm_modal = None;

    // 3. 80-col terminal renders all 14 clickable tabs within bounds
    let (_buf, _txt) = draw_to_string(&mut state, 80, 24);
    assert_eq!(state.tab_bar_areas.len(), 14);
    assert!(
        state.tab_bar_areas.iter().all(|(_, r)| r.x + r.width <= 80),
        "all 14 tabs must fit within 80 columns"
    );

    // 4. Scrolled list hit-testing & modal click isolation
    state.active_tab = TabId::Cleaner;
    // Populate > 10 cleaner items so list scrolls at height 14
    let mut many = Vec::new();
    for i in 0..15 {
        let mut item = state.cleaner_items()[0].clone();
        item.id = format!("cleaner.item.{i}");
        item.label = format!("Item {i}");
        many.push(item);
    }
    state.scan_summary.as_mut().unwrap().items = many;
    state.cleaner_selected = 14;
    let (_buf, _) = draw_to_string(&mut state, 100, 14);
    let offset = state.cleaner_list_state.offset();
    assert!(offset > 0, "list must scroll when last item is selected");
    let body = state.list_body_area;
    state.apply_action(Action::MouseClick(body.x + 1, body.y));
    let expected_item = state.cleaner_row_map[offset].unwrap();
    assert_eq!(
        state.cleaner_selected, expected_item,
        "clicking top visible row after scroll must select mapped item at `offset`, not 0"
    );

    // Clicking inside right-hand inspector pane must not alter selection
    let before_sel = state.cleaner_selected;
    state.apply_action(Action::MouseClick(body.x + body.width + 5, body.y));
    assert_eq!(state.cleaner_selected, before_sel);

    // Modal open blocks background tab clicks
    state.show_help = true;
    let tools_rect = state
        .tab_bar_areas
        .iter()
        .find(|(id, _)| *id == TabId::Apps)
        .unwrap()
        .1;
    state.apply_action(Action::MouseClick(tools_rect.x, tools_rect.y));
    assert_eq!(state.active_tab, TabId::Cleaner);
    state.show_help = false;

    // 5. JunkRadar timer keybindings `i` and `u` dispatch CoreCommands
    state.apply_action(Action::SelectTab(TabId::JunkRadar));
    let install_act = map_key_event(
        KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(install_act, Action::InstallRadarTimer);
    let effects = state.apply_action(install_act);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InstallRadarTimer { .. })
    )));
    let uninstall_act = map_key_event(
        KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(uninstall_act, Action::UninstallRadarTimer);
    let effects = state.apply_action(uninstall_act);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::UninstallRadarTimer)))
    );

    // 6. Search filter applies to Apps & Uninstaller (Apps) too
    state.apply_action(Action::SelectTab(TabId::Apps));
    state.tools_subview = ToolsSubView::Apps;
    state.apply_action(Action::OpenSearch);
    for ch in "vscode".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    assert!(state.filtered_installed_apps().iter().all(|a| {
        a.name.to_ascii_lowercase().contains("vscode")
            || a.identifier.to_ascii_lowercase().contains("vscode")
    }));
}

#[tokio::test]
async fn elevation_password_masking_and_shortcut_isolation() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let journal_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.requires_elevation.is_some())
        .unwrap();
    state.cleaner_selected = journal_idx;
    state.apply_action(Action::OpenElevationModal);

    let modal = state.elevation_modal.as_ref().unwrap();
    assert!(modal.password_supported);
    assert!(modal.entering_password);

    // Every shortcut char ('e', 'y', 'q', '?', '1') must enter the password buffer instead of firing shortcuts
    let typed = "eyq?1!abc";
    for ch in typed.chars() {
        let key = KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE);
        let action = map_key_event(key, &state);
        assert!(matches!(action, Action::InputEvent(_)));
        let effects = state.apply_action(action);
        assert!(effects.is_empty());
    }

    assert!(!state.show_help);
    assert_eq!(state.active_tab, TabId::Cleaner);
    let modal = state.elevation_modal.as_ref().unwrap();
    assert_eq!(modal.password.as_str(), typed);

    // Debug output must never leak the plaintext password
    let dbg = format!("{modal:?}");
    assert!(!dbg.contains(typed));
    assert!(dbg.contains("[REDACTED]"));

    // Render and verify bullet masking + zero plaintext leak
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("•••••••••"));
    assert!(!txt.contains(typed));

    // Backspace pops last char
    let bs = KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE);
    state.apply_action(map_key_event(bs, &state));
    assert_eq!(
        state.elevation_modal.as_ref().unwrap().password.as_str(),
        "eyq?1!ab"
    );

    // Ctrl+U clears the password buffer
    let ctrl_u = KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL);
    state.apply_action(map_key_event(ctrl_u, &state));
    assert!(state.elevation_modal.as_ref().unwrap().password.is_empty());

    // Esc closes modal cleanly
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        &state,
    ));
    assert!(state.elevation_modal.is_none());
}

#[tokio::test]
async fn elevation_wrong_and_right_password_mixed_batch_flow() {
    use broomie_core::BroomieError;
    use broomie_core::platform::ElevationCredential;

    let backend: Arc<dyn CoreBackend> =
        Arc::new(MockCoreBackend::new().with_elevation_password("secret"));
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;

    // Clear default selections and verify `a` (SelectSafe) never selects elevated items
    state.selected_item_ids.clear();
    state.apply_action(Action::SelectSafe);
    let locked_id = state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap()
        .id
        .clone();
    let normal_id = state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_none())
        .unwrap()
        .id
        .clone();
    assert!(!state.selected_item_ids.contains(&locked_id));

    // Explicitly select both the normal item and the elevated item with Space
    state.selected_item_ids.clear();
    let normal_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.id == normal_id)
        .unwrap();
    let locked_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.id == locked_id)
        .unwrap();
    state.cleaner_selected = normal_idx;
    state.apply_action(Action::ToggleSelect);
    state.cleaner_selected = locked_idx;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(&normal_id));
    assert!(state.selected_item_ids.contains(&locked_id));

    // Render Cleaner list and verify both `[✓] ` and `[✓]󰌾` + `[e] Admin` appear
    let (_buf, cleaner_txt) = draw_to_string(&mut state, 145, 36);
    assert!(cleaner_txt.contains("[✓]󰌾"));
    assert!(cleaner_txt.contains("[e] Admin"));

    // TriggerClean -> ConfirmModal notes elevated count in EN & VI
    state.apply_action(Action::TriggerClean);
    let confirm = state.confirm_modal.as_ref().unwrap();
    assert!(confirm.message.contains("1 item requires admin elevation"));

    state.language = Language::Vi;
    state.confirm_modal = None;
    state.apply_action(Action::TriggerClean);
    assert!(
        state
            .confirm_modal
            .as_ref()
            .unwrap()
            .message
            .contains("1 mục cần quyền quản trị")
    );
    state.language = Language::En;

    // Confirm resolves async live check -> opens ElevationModal when sudo -n is inactive
    let effects = state.apply_action(Action::Confirm);
    let modal = match effects.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(modal) => *modal,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let after_resolve = state.apply_elevation_confirm_resolution(modal, false);
    assert!(after_resolve.is_empty());
    assert!(state.confirm_modal.is_none());
    let modal = state.elevation_modal.as_ref().unwrap();
    assert_eq!(modal.items.len(), 2);
    assert_eq!(modal.elevated_items.len(), 1);
    assert!(modal.password_supported);
    assert!(modal.entering_password);

    // Type wrong password & press Enter
    for ch in "wrong".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let effects = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &state,
    ));
    assert!(state.is_busy);
    assert!(state.elevation_modal.as_ref().unwrap().submitting);
    assert!(state.elevation_modal.as_ref().unwrap().password.is_empty());

    // While submitting, normal keys are ignored while Ctrl+C still quits
    assert_eq!(
        map_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &state),
        Action::Noop
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &state
        ),
        Action::Quit
    );

    let cmd = match effects.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    assert!(matches!(
        &cmd,
        CoreCommand::CleanItemsElevated {
            credential: ElevationCredential::Password(_),
            items,
            ..
        } if items.len() == 2
    ));

    // Execute wrong password against MockCoreBackend -> ElevationAuthFailed
    let (tx, mut rx) = mpsc::channel(32);
    let err = backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, BroomieError::ElevationAuthFailed(_)));
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }

    assert!(!state.is_busy);
    let modal = state.elevation_modal.as_ref().unwrap();
    assert!(!modal.submitting);
    assert_eq!(modal.attempts, 1);
    assert!(modal.error_message.is_some());
    assert!(modal.entering_password);
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Warning
    );

    // Render and confirm inline red error & attempt count show up
    let (_buf, err_txt) = draw_to_string(&mut state, 120, 38);
    assert!(err_txt.contains("Authentication failed"));
    assert!(err_txt.contains("#1"));

    // Now type the right password "secret" and submit
    for ch in "secret".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let effects = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &state,
    ));
    let cmd = match effects.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    dispatch_into_state(&backend, &mut state, cmd).await;

    // Modal closed, both normal & elevated items pruned, success banner set
    assert!(state.elevation_modal.is_none());
    assert!(!state.is_busy);
    assert!(!state.selected_item_ids.contains(&normal_id));
    assert!(!state.selected_item_ids.contains(&locked_id));
    assert!(!state.cleaner_items().iter().any(|i| i.id == normal_id));
    assert!(!state.cleaner_items().iter().any(|i| i.id == locked_id));
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Success
    );
}

#[tokio::test]
async fn elevation_options_mode_tab_copy_native_and_windows_uac() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{
        ElevationCredential, ElevationPlan, ElevationTool, OsKind, PrivilegeLevel,
    };

    // 1. Tab switches to Options mode -> `y` copies joined commands, `e` runs native elevation
    let (backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let locked_item = (*state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap())
    .clone();
    let mut second_locked = locked_item.clone();
    second_locked.id = "sys.second_locked".to_string();
    second_locked.label = "Second Locked".to_string();
    state.elevation_modal = Some(
        ElevationModal::for_batch(
            vec![locked_item.clone(), second_locked],
            broomie_core::DeletionMode::Trash,
            true,
        )
        .with_allow_permanent_for_elevated(true),
    );

    // Switch Password -> Options via Tab
    let tab_act = map_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &state);
    assert_eq!(tab_act, Action::ToggleElevationMode);
    state.apply_action(tab_act);
    assert!(!state.elevation_modal.as_ref().unwrap().entering_password);

    // `y` copies joined `&&` command
    let y_act = map_key_event(
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(y_act, Action::CopyElevationCmd);
    let copy_effects = state.apply_action(y_act);
    match &copy_effects[0] {
        TuiEffect::CopyClipboard(cmd) => assert!(cmd.contains(" && ")),
        other => panic!("expected CopyClipboard, got {other:?}"),
    }

    // `e` on multi-item batch dispatches CleanItemsElevated with NativePrompt
    let e_act = map_key_event(
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(e_act, Action::ExecuteElevation);
    let exec_effects = state.apply_action(e_act);
    let cmd = match exec_effects.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    assert!(matches!(
        &cmd,
        CoreCommand::CleanItemsElevated {
            credential: ElevationCredential::NativePrompt,
            ..
        }
    ));
    dispatch_into_state(&backend, &mut state, cmd).await;
    assert!(state.elevation_modal.is_none());

    // Single-item TTY sudo plan in Options mode keeps TuiEffect::RunElevated
    let mut sudo_profile = backend.profile();
    sudo_profile.privilege = PrivilegeLevel::User;
    sudo_profile.elevation_tools = vec![ElevationTool::Sudo];
    let sudo_plan =
        ElevationPlan::for_command(&sudo_profile, "journalctl", &["--vacuum-time=7d"], "Vacuum")
            .unwrap();
    assert!(sudo_plan.requires_tty);
    state.elevation_modal = Some(ElevationModal::for_single(
        locked_item.clone(),
        sudo_plan,
        true,
    ));
    state.apply_action(Action::ToggleElevationMode);
    let tty_effects = state.apply_action(Action::ExecuteElevation);
    assert!(matches!(
        tty_effects.as_slice(),
        [TuiEffect::RunElevated { .. }]
    ));

    // 2. Windows UAC / `password_supported == false` opens in Options mode without password box
    let mut win_profile = backend.profile();
    win_profile.os = OsKind::Windows {
        build: "22631".to_string(),
    };
    win_profile.privilege = PrivilegeLevel::User;
    win_profile.elevation_tools = vec![ElevationTool::WindowsUac];
    assert!(!win_profile.supports_password_elevation());
    let win_plan =
        ElevationPlan::for_command(&win_profile, "cleanmgr", &[], "Disk cleanup").unwrap();
    let win_item = CleanItem {
        id: "win.cleanmgr".to_string(),
        cleaner_id: "system.windows".to_string(),
        label: "Windows Disk Cleanup".to_string(),
        path: PathBuf::from("C:\\Windows\\Temp"),
        allowed_root: None,
        size_bytes: 2048,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "cleanmgr".to_string(),
            args: Vec::new(),
        },
        selected_by_default: false,
        requires_elevation: Some(win_plan),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let mut win_state = AppState::new(
        win_profile,
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    win_state.scan_summary = Some(broomie_core::ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![win_item],
        total_bytes: 2048,
        selected_bytes: 0,
        duration_ms: 1,
    });
    win_state.apply_action(Action::OpenElevationModal);
    let win_modal = win_state.elevation_modal.as_ref().unwrap();
    assert!(!win_modal.password_supported);
    assert!(!win_modal.entering_password);
    // `p` and `Tab` do not switch into password mode when unsupported
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &win_state
        ),
        Action::Noop
    );
    assert_eq!(
        map_key_event(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &win_state),
        Action::Noop
    );

    let (_buf, win_txt) = draw_to_string(&mut win_state, 120, 38);
    assert!(!win_txt.contains("Admin Password"));
    assert!(win_txt.contains("Native OS elevation prompt"));
    assert!(win_txt.contains("[e] Elevate & Run"));

    // 3. Password mode Ctrl+Y and Ctrl+E shortcuts, plus CoreEvent::Error unblocking submitting
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let plan3 = locked_item.requires_elevation.clone().unwrap();
    state.elevation_modal = Some(ElevationModal::for_single(locked_item, plan3, true));
    assert!(state.elevation_modal.is_some());
    let ctrl_y = map_key_event(
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL),
        &state,
    );
    assert_eq!(ctrl_y, Action::CopyElevationCmd);
    let ctrl_e = map_key_event(
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::CONTROL),
        &state,
    );
    assert_eq!(ctrl_e, Action::ExecuteElevation);
    let native_effects = state.apply_action(ctrl_e);
    assert!(matches!(
        native_effects.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::CleanItemsElevated {
            credential: ElevationCredential::NativePrompt,
            ..
        })]
    ));
    assert!(state.elevation_modal.as_ref().unwrap().submitting);
    state.apply_event(broomie_core::CoreEvent::Error(
        "pkexec dismissed".to_string(),
    ));
    let modal = state.elevation_modal.as_ref().unwrap();
    assert!(!modal.submitting);
    assert_eq!(modal.error_message.as_deref(), Some("pkexec dismissed"));

    // Mouse clicks and wheel events cannot bypass an open elevation_modal.
    let saved_tab = state.active_tab;
    let saved_sel = state.cleaner_selected;
    state.apply_action(Action::MouseClick(1, 1));
    state.apply_action(Action::MouseScroll(1));
    assert_eq!(state.active_tab, saved_tab);
    assert_eq!(state.cleaner_selected, saved_sel);
    assert!(state.elevation_modal.is_some());
}

#[tokio::test]
async fn logs_tab_navigation_badge_filtering_search_copy_and_clear() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin, global_diagnostics};

    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Dashboard;

    // Key 'L' opens Logs & Jobs overlay, and command palette includes Logs/Clear/Dismiss entries
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleLogsJobsOverlay
    );
    state.apply_action(Action::OpenCommandPalette);
    let palette_labels: Vec<&str> = state
        .filtered_palette_commands()
        .iter()
        .map(|c| c.label)
        .collect();
    assert!(palette_labels.contains(&"Open Logs & Jobs Overlay ([L])"));
    assert!(palette_labels.contains(&"Clear Error Logs"));
    assert!(palette_labels.contains(&"Dismiss Toasts"));
    state.command_palette = None;

    // Push Info, Warn, and Error while on Dashboard -> only Error increments unread_error_count
    state.push_diagnostic(
        DiagnosticEntry {
            id: 101,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Info,
            source: "broomie_tui::init".to_string(),
            message: "startup info".to_string(),
            detail: None,
            origin: broomie_core::DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        true,
    );
    state.push_diagnostic(
        DiagnosticEntry {
            id: 102,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "broomie_cleaners::brew".to_string(),
            message: "brew not found".to_string(),
            detail: None,
            origin: broomie_core::DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        true,
    );
    state.push_diagnostic(
        DiagnosticEntry {
            id: 103,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_core::safety".to_string(),
            message: "permission denied on /var/log/test".to_string(),
            detail: Some("errno=EACCES".to_string()),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        true,
    );
    assert_eq!(state.unread_error_count, 1);

    // 80-col header renders red bold unread badge `L●1` / `L:Logs●1`
    let (buf, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt80.contains("L:Logs●1") || txt80.contains("L●1"),
        "80x24 header must show unread error badge:\n{txt80}"
    );
    let badge_x = (0u16..80)
        .find(|&x| {
            buf[(x, 1)].symbol() == "L"
                && buf[(x, 1)].fg == state.palette().danger
                && buf[(x, 1)]
                    .modifier
                    .contains(ratatui::style::Modifier::BOLD)
        })
        .expect("red bold L error badge on tab row");
    assert_eq!(buf[(badge_x, 1)].fg, state.palette().danger);

    // Opening Logs & Jobs overlay resets unread_error_count and dispatches ListDiagnosticLogs { limit: 200 }
    let effects = state.apply_action(Action::ToggleLogsJobsOverlay);
    assert!(state.show_logs_jobs_overlay);
    assert_eq!(state.unread_error_count, 0);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs { limit: 200 })
    )));

    // Historical logs merge without wiping live entries and without emitting historical toasts
    let toasts_before = state.toasts.len();
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ListDiagnosticLogs { limit: 200 },
    )
    .await;
    assert_eq!(state.toasts.len(), toasts_before);
    assert!(
        state
            .diagnostic_logs
            .iter()
            .any(|e| e.message == "permission denied on /var/log/test")
    );
    assert!(
        state
            .diagnostic_logs
            .iter()
            .any(|e| e.source == "broomie_cleaners::dev::docker")
    );

    // Filter cycling via `f` and `h`/`l`
    assert_eq!(state.log_filter, LogFilter::All);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
            &state
        ),
        Action::CycleLogFilter
    );
    state.apply_action(Action::CycleLogFilter);
    assert_eq!(state.log_filter, LogFilter::Errors);
    assert!(
        state
            .filtered_diagnostic_logs()
            .iter()
            .all(|e| e.level == DiagnosticLevel::Error)
    );
    state.apply_action(Action::MoveRight);
    assert_eq!(state.log_filter, LogFilter::Warnings);
    assert!(
        state
            .filtered_diagnostic_logs()
            .iter()
            .all(|e| e.level == DiagnosticLevel::Warn)
    );
    state.apply_action(Action::MoveLeft);
    assert_eq!(state.log_filter, LogFilter::Errors);
    state.apply_action(Action::CycleLogFilter); // Warnings
    state.apply_action(Action::CycleLogFilter); // All
    assert_eq!(state.log_filter, LogFilter::All);

    // Search `/` filters diagnostic logs
    state.apply_action(Action::OpenSearch);
    for ch in "errno=EACCES".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    state.apply_action(Action::Confirm);
    let filtered = state.filtered_diagnostic_logs();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].message, "permission denied on /var/log/test");

    // `y` on Logs copies Markdown bug report + pushes Success toast
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &state
        ),
        Action::CopyBugReport
    );
    state.dismiss_toasts();
    let copy_effects = state.apply_action(Action::CopyBugReport);
    match copy_effects.as_slice() {
        [TuiEffect::CopyClipboard(report)] => {
            assert!(report.contains("## Broomie Diagnostic Report"));
            assert!(report.contains("permission denied on /var/log/test"));
            assert!(report.contains("errno=EACCES"));
        }
        other => panic!("expected CopyClipboard, got {other:?}"),
    }
    assert!(state.toasts.iter().any(|t| t.level == StatusLevel::Success));

    // Clear search and verify `r` reloads file logs
    state.apply_action(Action::Cancel);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
            &state
        ),
        Action::TriggerScan
    );
    let reload_effects = state.apply_action(Action::TriggerScan);
    assert!(reload_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs { limit: 200 })
    )));

    // `x` clears TUI logs only (does not mutate global_diagnostics())
    let global_before = global_diagnostics().latest_id();
    let _sentinel = global_diagnostics().record(
        DiagnosticLevel::Info,
        "broomie_tui::test",
        "isolation-sentinel",
        None,
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &state
        ),
        Action::ClearDiagnosticLogs
    );
    state.apply_action(Action::ClearDiagnosticLogs);
    assert!(state.diagnostic_logs.is_empty());
    assert_eq!(state.unread_error_count, 0);
    assert!(global_diagnostics().latest_id() > global_before);
    assert!(
        global_diagnostics()
            .snapshot()
            .iter()
            .any(|e| e.message == "isolation-sentinel")
    );
}

#[tokio::test]
async fn floating_toasts_dedup_ttl_dismiss_modal_isolation_and_auto_capture() {
    use std::time::{Duration, Instant};

    use broomie_core::monitor::ReapReport;
    use broomie_core::{CleanItemOutcome, CleanSummary, CoreEvent, DeletionMode, DiagnosticLevel};

    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Dashboard;
    state.dismiss_toasts();

    // 1. Deduplication increments repeat_count and renders `(x2)` + Error hint
    state.push_toast(StatusLevel::Error, "core", "I/O timeout");
    state.push_toast(StatusLevel::Error, "core", "I/O timeout");
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].repeat_count, 2);

    let (_buf, txt) = draw_to_string(&mut state, 120, 36);
    assert!(txt.contains("I/O timeout"));
    assert!(txt.contains("(x2)"));
    assert!(txt.contains("Press [L] for Logs"));
    assert_eq!(state.toast_areas.len(), 1);

    // 2. Clicking inside toast area dismisses the toast
    let toast_rect = state.toast_areas[0].1;
    state.apply_action(Action::MouseClick(toast_rect.x + 1, toast_rect.y + 1));
    assert!(state.toasts.is_empty());

    // 3. Queue caps at 5, renders top 3, and hides when a modal is open
    for i in 1..=6 {
        state.push_toast(StatusLevel::Info, "test", format!("Toast message #{i}"));
    }
    assert_eq!(state.toasts.len(), 5);
    let (_buf, txt) = draw_to_string(&mut state, 120, 36);
    assert_eq!(state.toast_areas.len(), 3);
    assert!(txt.contains("Toast message #6"));
    assert!(txt.contains("Toast message #4"));
    assert!(!txt.contains("Toast message #2"));

    state.confirm_modal = Some(ConfirmModal {
        title: "Confirm Action".to_string(),
        message: "Modal active".to_string(),
        action: ConfirmAction::CleanSelected,
    });
    let (_buf, modal_txt) = draw_to_string(&mut state, 120, 36);
    assert!(state.toast_areas.is_empty());
    assert!(!modal_txt.contains("Toast message #6"));
    state.confirm_modal = None;

    // 4. `d` dismisses toasts; TTL expiration removes expired toasts
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
            &state
        ),
        Action::DismissToasts
    );
    state.apply_action(Action::DismissToasts);
    assert!(state.toasts.is_empty());

    state.push_toast(StatusLevel::Info, "ttl", "short info");
    assert!(!state.prune_expired_toasts(Instant::now()));
    assert!(state.prune_expired_toasts(Instant::now() + Duration::from_secs(10)));
    assert!(state.toasts.is_empty());

    // 5. Automatic diagnostic + toast capture in apply_event & set_banner
    state.apply_event(CoreEvent::Error("backend crashed".to_string()));
    assert_eq!(state.diagnostic_logs[0].level, DiagnosticLevel::Error);
    assert_eq!(state.diagnostic_logs[0].source, "core");
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert_eq!(state.unread_error_count, 1);

    state.apply_event(CoreEvent::ElevationAuthFailed(
        "wrong sudo password".to_string(),
    ));
    assert_eq!(state.diagnostic_logs[0].level, DiagnosticLevel::Warn);
    assert_eq!(state.diagnostic_logs[0].source, "elevation");
    assert_eq!(state.toasts[0].level, StatusLevel::Warning);

    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "s1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 0,
        failed_count: 1,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "sys.broken".to_string(),
            path: PathBuf::from("/tmp/broken"),
            size_bytes: 128,
            outcome: "Failed".to_string(),
            error: Some("EPERM".to_string()),
        }],
    }));
    assert_eq!(state.diagnostic_logs[0].source, "sys.broken");
    assert_eq!(
        state.diagnostic_logs[0].detail.as_deref(),
        Some("/tmp/broken")
    );
    assert_eq!(state.toasts[0].level, StatusLevel::Error);

    state.apply_event(CoreEvent::AgentsReaped(ReapReport {
        dry_run: false,
        attempted_pids: vec![4242],
        reaped_pids: vec![],
        skipped_protected_pids: vec![],
        failed: vec![(4242, "Operation not permitted".to_string())],
    }));
    assert_eq!(state.diagnostic_logs[0].source, "agent:4242");
    assert_eq!(state.toasts[0].level, StatusLevel::Error);

    state.dismiss_toasts();
    state.set_banner(StatusLevel::Warning, "Disk almost full");
    assert_eq!(
        state.status_banner.as_ref().unwrap().message,
        "Disk almost full"
    );
    assert_eq!(state.toasts[0].level, StatusLevel::Warning);
    assert_eq!(state.toasts[0].message, "Disk almost full");
}

#[tokio::test]
async fn disk_large_old_thresholds_selection_and_trash_deletion() {
    use broomie_core::analyzer::LargeFileEntry;
    use broomie_core::{CleanItemOutcome, CleanSummary, CoreEvent, DeletionMode};

    let (backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::LargeOld;

    let iso_path = state.paths.home.join("iso/archlinux.iso");
    let vm_path = state.paths.home.join("vms/ubuntu.qcow2");
    state.large_files = vec![
        LargeFileEntry {
            path: iso_path.clone(),
            size_bytes: 1_200 * 1024 * 1024,
            allocated_bytes: 1_200 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 92,
            modified_at: Utc::now(),
        },
        LargeFileEntry {
            path: vm_path.clone(),
            size_bytes: 600 * 1024 * 1024,
            allocated_bytes: 600 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 40,
            modified_at: Utc::now(),
        },
    ];
    state.disk_selected = 0;

    // 1. Threshold defaults to 50 MiB and `m` cycles 50 -> 100 -> 500 -> 1024 -> 50 MiB
    assert_eq!(state.large_threshold_idx, 0);
    assert_eq!(LARGE_FILE_THRESHOLDS_MB, [50, 100, 500, 1024]);
    let (_buf, txt) = draw_to_string(&mut state, 120, 36);
    assert!(txt.contains(">= 50 MiB [m]"));
    assert!(txt.contains("[Space] Select"));
    assert!(txt.contains("[c] Trash"));
    assert!(txt.contains("[m] Threshold"));
    assert!(txt.contains("[ ]"));

    for expected_mb in [100u64, 500, 1024, 50] {
        let act = map_key_event(
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
            &state,
        );
        assert_eq!(act, Action::CycleLargeThreshold);
        let effects = state.apply_action(act);
        match effects.as_slice() {
            [TuiEffect::DispatchCore(CoreCommand::FindLargeOld { filter, .. })] => {
                assert_eq!(filter.min_size_bytes, expected_mb * 1024 * 1024);
                assert_eq!(filter.top, 500);
                state.finish_busy_with_outcome(broomie_tui::BusyOp::DiskLargeOld, false, false);
            }
            other => panic!("expected FindLargeOld, got {other:?}"),
        }
    }

    // 2. `c` with empty selection shows warning and opens no modal
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_none());
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Warning
    );

    // 3. `Space` toggles checkbox selection and renders `[✓]`
    state.disk_selected = 0;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_large_paths.contains(&iso_path));
    assert!(!state.selected_large_paths.contains(&vm_path));
    let (_buf, checked_txt) = draw_to_string(&mut state, 120, 36);
    assert!(checked_txt.contains("[✓]"));

    // 4. `c` opens ConfirmModal with risk preflight, Confirm dispatches CleanCollectorBasket with DeletionMode::Trash
    let trigger_effects = state.apply_action(Action::TriggerClean);
    assert!(matches!(
        trigger_effects.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::InspectCollectorBasketRisks { items })] if items.len() == 1 && items[0].path == iso_path
    ));
    {
        let modal = state.confirm_modal.as_ref().unwrap();
        assert!(matches!(
            modal.action,
            ConfirmAction::CleanLargeFiles { .. }
        ));
        assert!(modal.message.contains("1 selected large file"));
    }
    for eff in trigger_effects {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }

    let effects = state.apply_action(Action::Confirm);
    match effects.as_slice() {
        [
            TuiEffect::DispatchCore(CoreCommand::CleanCollectorBasket {
                items,
                mode: DeletionMode::Trash,
                ..
            }),
        ] => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].path, iso_path);
            assert_eq!(items[0].size_bytes, 1_200 * 1024 * 1024);
            assert!(!items[0].is_dir);
        }
        other => panic!("expected CleanCollectorBasket Trash, got {other:?}"),
    }

    // 5. CleanCompleted prunes trashed file from large_files & selected_large_paths
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "large-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1_200 * 1024 * 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: format!("disk.large:{}", iso_path.display()),
            path: iso_path.clone(),
            size_bytes: 1_200 * 1024 * 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(!state.large_files.iter().any(|f| f.path == iso_path));
    assert!(state.large_files.iter().any(|f| f.path == vm_path));
    assert!(!state.selected_large_paths.contains(&iso_path));
}

#[tokio::test]
async fn phase_a_hybrid_rail_keycap_bar_icon_set_focus_and_keybinding_fixes() {
    use broomie_core::{CoreEvent, DiagnosticEntry, DiagnosticLevel, IconSet};
    use broomie_tui::{FocusPane, LayoutTier, ProcessSort, fractional_bar, glyphs};

    let (backend, mut state) = populated_mock_state().await;

    // 1. JunkRadar `t` cycles Theme everywhere; `n` captures Snapshot
    state.apply_action(Action::SelectTab(TabId::JunkRadar));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
            &state
        ),
        Action::CycleTheme
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            &state
        ),
        Action::TakeSnapshot
    );
    state.apply_action(Action::CycleTheme);
    assert_eq!(state.theme_kind, ThemeKind::Catppuccin);
    assert!(state.config_dirty);
    let save_effects = state.apply_action(Action::SaveConfig);
    if let Some(TuiEffect::DispatchCore(cmd)) = save_effects.into_iter().next() {
        dispatch_into_state(&backend, &mut state, cmd).await;
    }
    assert!(!state.config_dirty);

    // 2. IconSet cycling (`I`), fractional_bar widths, and glyph sets
    assert_eq!(state.icon_set, IconSet::NerdFont);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('I'), KeyModifiers::SHIFT),
            &state
        ),
        Action::CycleIconSet
    );
    state.apply_action(Action::CycleIconSet);
    assert_eq!(state.icon_set, IconSet::UnicodeSafe);
    state.apply_action(Action::CycleIconSet);
    assert_eq!(state.icon_set, IconSet::Ascii);
    assert_eq!(fractional_bar(0.5, 10, IconSet::Ascii), "#####-----");
    assert_eq!(
        fractional_bar(0.5, 10, IconSet::NerdFont).chars().count(),
        10
    );
    assert_eq!(
        fractional_bar(0.75, 8, IconSet::UnicodeSafe)
            .chars()
            .count(),
        8
    );
    assert_eq!(glyphs(IconSet::Ascii).rail_bar, "|");
    state.apply_action(Action::CycleIconSet);
    assert_eq!(state.icon_set, IconSet::NerdFont);

    // 3. `w` toggles FocusPane::Master <-> Inspector and scrolls inspector_scroll
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert_eq!(state.focus_pane, FocusPane::Master);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
            &state
        ),
        Action::ToggleFocusPane
    );
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    let before_sel = state.cleaner_selected;
    state.apply_action(Action::MoveDown);
    assert_eq!(state.cleaner_selected, before_sel);
    assert_eq!(state.inspector_scroll, 1);
    state.apply_action(Action::MoveUp);
    assert_eq!(state.inspector_scroll, 0);
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Master);

    // 4. `o` on Monitor cycles ProcessSort
    state.apply_action(Action::SelectTab(TabId::Monitor));
    assert_eq!(state.process_sort, ProcessSort::Cpu);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
            &state
        ),
        Action::SortProcesses
    );
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::Ram);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::DiskWrite);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::EnergyImpact);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::Network);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::Pid);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::Name);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, ProcessSort::Cpu);

    // 5. Hybrid Rail (>= 120) vs Compact Top Header (< 120), EN & VI at 80x24 with badges & KeycapBar
    state.push_diagnostic(
        DiagnosticEntry {
            id: 777,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "test".to_string(),
            message: "err".to_string(),
            detail: None,
            origin: broomie_core::DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        false,
    );
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let (_buf130, txt130) = draw_to_string(&mut state, 130, 38);
    assert_eq!(state.last_layout_tier, LayoutTier::Wide);
    assert_eq!(state.tab_bar_areas.len(), 14);
    assert!(txt130.contains("▌"));
    assert!(txt130.contains("!2"));
    assert!(txt130.contains("●1"));
    assert!(txt130.contains("[?] Help"));

    // Click rail tab item (Apps)
    let tools_rail_rect = state
        .tab_bar_areas
        .iter()
        .find(|(t, _)| *t == TabId::Apps)
        .unwrap()
        .1;
    assert!(tools_rail_rect.width < 22);
    state.apply_action(Action::MouseClick(tools_rail_rect.x + 1, tools_rail_rect.y));
    assert_eq!(state.active_tab, TabId::Apps);

    // Compact 80x24 in EN and VI: all 14 tabs fit, Agents !2 + L●1 + Recov + Set + [?] Help visible
    state.language = Language::En;
    state.active_tab = TabId::Cleaner;
    let (_buf80_en, txt80_en) = draw_to_string(&mut state, 80, 24);
    assert_eq!(state.last_layout_tier, LayoutTier::Compact);
    assert_eq!(state.tab_bar_areas.len(), 14);
    assert!(state.tab_bar_areas.iter().all(|(_, r)| r.x + r.width <= 80));
    assert!(txt80_en.contains("9:Ag!2") || txt80_en.contains("9:Agent!2"));
    assert!(txt80_en.contains("L:Logs●1") || txt80_en.contains("L●1"));
    assert!(txt80_en.contains("0:Se") || txt80_en.contains("0:Set"));
    assert!(txt80_en.contains("7:Re") || txt80_en.contains("7:Recov"));
    assert!(txt80_en.contains("[?] Help"));

    state.language = Language::Vi;
    let (_buf80_vi, txt80_vi) = draw_to_string(&mut state, 80, 24);
    assert_eq!(state.tab_bar_areas.len(), 14);
    assert!(state.tab_bar_areas.iter().all(|(_, r)| r.x + r.width <= 80));
    assert!(txt80_vi.contains("1:Tổ"));
    assert!(txt80_vi.contains("9:Ag!2") || txt80_vi.contains("9:Agent!2"));
    assert!(txt80_vi.contains("L:Nhật●1") || txt80_vi.contains("L●1"));
    assert!(txt80_vi.contains("0:Cà"));
    assert!(txt80_vi.contains("7:Kh"));
    assert!(txt80_vi.contains("[?] Trợ giúp"));

    // ConfigUpdated clears config_dirty
    state.config_dirty = true;
    state.apply_event(CoreEvent::ConfigUpdated(Box::new(state.config.clone())));
    assert!(!state.config_dirty);
}

#[tokio::test]
async fn phase_b_dashboard_interactive_quick_actions_and_no_debug_leaks() {
    use broomie_core::{CleanSummary, DeletionMode};

    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Dashboard;
    state.last_clean_summary = Some(CleanSummary {
        session_id: "dash-test".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 512 * 1024 * 1024,
        succeeded_count: 3,
        failed_count: 0,
        skipped_count: 0,
        outcomes: Vec::new(),
    });

    // Render at 80x24: Toolchains and Last Clean must not be clipped; no {:?} debug leaks
    let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("Toolchains:"));
    assert!(txt80.contains("Last Clean"));
    assert!(txt80.contains("Trash"));
    assert!(!txt80.contains("Linux("));
    assert!(!txt80.contains("DryRun"));
    assert!(!txt80.contains("FileDelete"));

    // Render at 130x38 & 160x45: multi-disk percentage + category breakdown visible
    let (_buf130, txt130) = draw_to_string(&mut state, 130, 38);
    assert!(txt130.contains('%'));
    assert!(txt130.contains("System"));
    assert!(txt130.contains("Browser"));
    assert!(txt130.contains("Dev Toolchain"));
    assert!(txt130.contains("AI Agent"));
    assert!(!txt130.contains("Linux("));
    assert_eq!(state.dashboard_action_areas.len(), 5);

    // Quick Action 0 (Enter) -> Smart Care 1-Click Scan (when report is None)
    assert_eq!(state.dashboard_action_selected, 0);
    let effects0 = state.apply_action(Action::EnterItem);
    assert!(matches!(
        effects0.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
    ));

    // j moves to 1 (Enter) -> Quick Scan
    state.apply_action(Action::MoveDown);
    assert_eq!(state.dashboard_action_selected, 1);
    let effects1 = state.apply_action(Action::EnterItem);
    assert!(matches!(
        effects1.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
            profile: ScanProfile::Quick,
            ..
        })]
    ));
    state.finish_busy_with_outcome(broomie_tui::BusyOp::CleanerScan, false, false);

    // j moves to 2 (Enter) -> Dev Scan
    state.apply_action(Action::MoveDown);
    assert_eq!(state.dashboard_action_selected, 2);
    let effects2 = state.apply_action(Action::EnterItem);
    assert!(matches!(
        effects2.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            ..
        })]
    ));

    // j moves to 3 (Enter) -> switch to TabId::Disk + scan
    state.apply_action(Action::MoveDown);
    assert_eq!(state.dashboard_action_selected, 3);
    let effects3 = state.apply_action(Action::EnterItem);
    assert_eq!(state.active_tab, TabId::Disk);
    assert!(
        effects3
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanDisk { .. })))
    );

    // Return to Dashboard, mouse click Quick Action 4 -> switch to TabId::Agents + scan
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let _ = draw_to_string(&mut state, 130, 38);
    let action4_rect = state
        .dashboard_action_areas
        .iter()
        .find(|(idx, _)| *idx == 4)
        .unwrap()
        .1;
    let effects4 = state.apply_action(Action::MouseClick(action4_rect.x + 1, action4_rect.y));
    assert_eq!(state.dashboard_action_selected, 4);
    assert_eq!(state.active_tab, TabId::Agents);
    assert!(
        effects4
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanAgents)))
    );
}

#[tokio::test]
async fn phase_b_cleaner_grouping_subtotals_search_and_responsive_inspector() {
    use broomie_tui::FocusPane;

    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Cleaner));

    // Wide render: default Size ↓ shows largest first + Sort pill, Selected in title, no {:?} debug strings
    let (_buf130_size, txt130_size) = draw_to_string(&mut state, 130, 38);
    assert!(txt130_size.contains("Sort: Size"));
    assert!(txt130_size.contains("Selected:"));
    assert!(txt130_size.contains("CLI command (journalctl)"));
    assert!(!txt130_size.contains("FileDelete"));
    assert!(!txt130_size.contains("CliCommand"));

    // Switching to Category sort groups by category headers with subtotals; clicking header row does not select
    state.apply_action(Action::SetCleanerItemsSort(
        broomie_tui::CleanupSortBy::Category,
    ));
    let (_buf130, txt130) = draw_to_string(&mut state, 130, 38);
    assert!(txt130.contains("System —"));
    assert!(txt130.contains("Browser —"));

    // Selecting row 1 in System (48 MiB FileDelete item) renders "Move to Trash / Delete" instead of debug text
    state.cleaner_selected = 1;
    let (_buf130_file, txt130_file) = draw_to_string(&mut state, 130, 38);
    assert!(txt130_file.contains("Move to Trash / Delete"));

    // Clicking row 0 (category header) must not select anything; clicking row 1 selects item 0
    let body = state.list_body_area;
    state.apply_action(Action::MouseClick(body.x + 1, body.y));
    assert_eq!(state.cleaner_selected, 1);
    state.apply_action(Action::MouseClick(body.x + 1, body.y + 1));
    assert_eq!(state.cleaner_selected, 0);
    state.apply_action(Action::SortCleanupBySize);

    // Inline search bar renders with (matched/total)
    state.apply_action(Action::OpenSearch);
    for ch in "firefox".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let (_buf_s, txt_s) = draw_to_string(&mut state, 130, 38);
    assert!(txt_s.contains("/firefox"));
    let expected_badge = format!(
        "({}/{})",
        state.cleaner_items().len(),
        state.cleaner_total_count()
    );
    assert_eq!(state.cleaner_items().len(), 2);
    assert!(txt_s.contains(&expected_badge));
    state.apply_action(Action::Cancel);
    state.apply_action(Action::Cancel);

    // Compact 80x24: master list only, `w` switches to scrollable Inspector, `Esc` returns
    let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(!txt80.contains("Item Inspector & Safety Preview"));
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    let (_buf80_insp, txt80_insp) = draw_to_string(&mut state, 80, 24);
    assert!(txt80_insp.contains("Item Inspector & Safety Preview"));
    assert!(txt80_insp.contains("[w/Esc] Back to List"));
    // At 80x24 the Cleaner inspector fits completely, so clamping keeps inspector_scroll at 0
    state.apply_action(Action::MoveDown);
    assert_eq!(state.inspector_scroll, 0);
    // At a short viewport where lines overflow, MoveDown advances inspector_scroll by 1
    draw_to_string(&mut state, 80, 10);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.inspector_scroll, 1);
    state.apply_action(Action::Cancel);
    assert_eq!(state.focus_pane, FocusPane::Master);
}

#[tokio::test]
async fn phase_b_dev_caches_grouping_and_wide_inspector() {
    use broomie_tui::FocusPane;

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::DevCaches));

    // At 142x38 (>= 136 cols): Inspector auto-opens alongside Size-sorted Dev list
    let (_buf142, txt142) = draw_to_string(&mut state, 142, 38);
    assert!(txt142.contains("Sort: Size"));
    assert!(txt142.contains("Rust target/ (stale-app)"));
    assert!(txt142.contains("Cargo Registry Cache"));
    assert!(txt142.contains("Developer Cleanup Inspector"));
    assert!(txt142.contains("Selected:"));
    assert!(!txt142.contains("DevGlobal"));
    assert!(!txt142.contains("DevProject"));

    // At 80x24 (< 136 cols): Inspector hidden until `w` toggles it
    let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(!txt80.contains("Developer Cleanup Inspector"));
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    let (_buf80_insp, txt80_insp) = draw_to_string(&mut state, 80, 24);
    assert!(txt80_insp.contains("Developer Cleanup Inspector"));
}

#[tokio::test]
async fn phase_b_disk_tree_parent_row_and_duplicates_hygiene_safety_invariant() {
    use broomie_core::analyzer::{DuplicateGroup, DuplicateReport, HygieneScanReport};
    use broomie_core::cleaners::CleanMethod;
    use broomie_core::{CleanItemOutcome, CleanSummary, CoreEvent, DeletionMode};
    use broomie_tui::FocusPane;

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Disk));

    // 1. Disk Tree: drill down -> `..` parent row appears, child shows `% of parent`, Enter on `..` pops breadcrumb
    state.dismiss_toasts();
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 0;
    state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["target".to_string()]);
    let (_buf_tree0, txt_tree0) = draw_to_string(&mut state, 142, 38);
    assert!(txt_tree0.contains(".. (Parent Directory)"));
    assert!(!txt_tree0.contains("[#"));
    if state.disk_tree_selectable_len() > 1 {
        state.apply_action(Action::MoveDown);
        let (_buf_tree1, txt_tree1) = draw_to_string(&mut state, 142, 38);
        assert!(txt_tree1.contains("% of parent"));
    }
    state.disk_selected = 0;
    state.apply_action(Action::EnterItem);
    assert!(state.disk_breadcrumb.is_empty());

    // 2. Duplicates & Hygiene interactive upgrade + strict safety invariant
    state.disk_subview = DiskSubView::Duplicates;
    let home = state.paths.home.clone();
    let copy1 = home.join("dup/copy1.bin");
    let copy2 = home.join("dup/copy2.bin");
    let hash = "a1b2c3d4e5f60708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".to_string();
    state.duplicates = Some(DuplicateReport {
        scanned_files: 120,
        groups: vec![DuplicateGroup {
            hash_hex: hash.clone(),
            file_size: 4 * 1024 * 1024,
            paths: vec![copy1.clone(), copy2.clone()],
            wasted_bytes: 4 * 1024 * 1024,
        }],
        total_wasted_bytes: 4 * 1024 * 1024,
    });
    let mut empty_dirs = Vec::new();
    for i in 0..6 {
        empty_dirs.push(home.join(format!("empty-{i}")));
    }
    let broken_link = home.join("broken-link");
    state.hygiene = Some(HygieneScanReport {
        empty_dirs: empty_dirs.clone(),
        broken_symlinks: vec![broken_link.clone()],
    });
    state.disk_selected = 0;

    // Collapsed initially; Enter expands the duplicate group
    assert!(!state.expanded_dupe_groups.contains(&hash));
    state.apply_action(Action::EnterItem);
    assert!(state.expanded_dupe_groups.contains(&hash));
    assert_eq!(state.flattened_dupe_rows().len(), 3); // 1 header + 2 copies

    // Render and confirm ALL 6 empty dirs + 1 broken symlink appear (no .take(5) cap!)
    let (_buf_dup, txt_dup) = draw_to_string(&mut state, 140, 38);
    assert!(txt_dup.contains("▾ [a1b2c3d4e5]"));
    assert!(txt_dup.contains("[Keep]"));
    assert!(txt_dup.contains("empty-5"));
    assert!(txt_dup.contains("broken-link"));

    // Select copy1 (index 1) -> allowed
    state.apply_action(Action::MoveDown);
    assert_eq!(state.disk_selected, 1);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_dupe_paths.contains(&copy1));

    // Attempt to select copy2 (index 2, last remaining unselected copy!) -> REFUSED with Warning Toast
    state.apply_action(Action::MoveDown);
    assert_eq!(state.disk_selected, 2);
    state.apply_action(Action::ToggleSelect);
    assert!(
        !state.selected_dupe_paths.contains(&copy2),
        "must refuse selecting last remaining copy in duplicate group"
    );
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Warning
    );
    assert!(
        state
            .status_banner
            .as_ref()
            .unwrap()
            .message
            .contains("Must keep at least 1 copy")
    );
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Must keep at least 1 copy"))
    );

    // Focus Hygiene right pane via `w`, navigate down to empty-1, and select it
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.hygiene_selected, 1);
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_hygiene_paths.contains(&empty_dirs[1]));

    // TriggerClean (`c`) -> ConfirmModal -> Confirm -> CleanItems Trash
    state.apply_action(Action::TriggerClean);
    let modal = state.confirm_modal.as_ref().unwrap();
    assert_eq!(modal.action, ConfirmAction::CleanDuplicatesAndHygiene);
    let effects = state.apply_action(Action::Confirm);
    match effects.as_slice() {
        [
            TuiEffect::DispatchCore(CoreCommand::CleanItems {
                items,
                mode: DeletionMode::Trash,
                allow_active: false,
            }),
        ] => {
            assert_eq!(items.len(), 2);
            assert!(items.iter().all(|i| i.method == CleanMethod::FileDelete));
            assert!(items.iter().any(|i| i.path == copy1));
            assert!(items.iter().any(|i| i.path == empty_dirs[1]));
        }
        other => panic!("expected CleanItems Trash, got {other:?}"),
    }

    // CleanCompleted prunes deleted dupe copy (dropping group < 2 copies) & deleted hygiene path
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "dupe-hyg-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 4 * 1024 * 1024,
        succeeded_count: 2,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![
            CleanItemOutcome {
                item_id: format!("duplicate:a1b2c3d4e5f6:{}", copy1.display()),
                path: copy1.clone(),
                size_bytes: 4 * 1024 * 1024,
                outcome: "Trashed".to_string(),
                error: None,
            },
            CleanItemOutcome {
                item_id: format!("hygiene:{}", empty_dirs[1].display()),
                path: empty_dirs[1].clone(),
                size_bytes: 0,
                outcome: "Trashed".to_string(),
                error: None,
            },
        ],
    }));

    assert!(state.selected_dupe_paths.is_empty());
    assert!(state.selected_hygiene_paths.is_empty());
    assert!(state.duplicates.as_ref().unwrap().groups.is_empty());
    assert_eq!(state.duplicates.as_ref().unwrap().total_wasted_bytes, 0);
    assert!(
        !state
            .hygiene
            .as_ref()
            .unwrap()
            .empty_dirs
            .contains(&empty_dirs[1])
    );
}

#[tokio::test]
async fn phase_c_monitor_80x24_processes_sort_and_scroll() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Monitor));

    // Populate 16 CPU cores and multiple processes to test multi-column meter grid + process scrolling
    {
        let res = state.resources.as_mut().unwrap();
        res.cpu_per_core = (0..16).map(|i| (i as f32) * 6.0).collect();
        res.top_processes = vec![
            broomie_core::monitor::TopProcessEntry {
                pid: 420,
                name: "alpha-low-cpu".to_string(),
                cpu_percent: 5.0,
                mem_bytes: 900 * 1024 * 1024,
                disk_write_bytes_per_sec: 1024.0,
                energy_impact_score: None,
                ..Default::default()
            },
            broomie_core::monitor::TopProcessEntry {
                pid: 105,
                name: "beta-high-cpu".to_string(),
                cpu_percent: 88.5,
                mem_bytes: 120 * 1024 * 1024,
                disk_write_bytes_per_sec: 4096.0,
                energy_impact_score: None,
                ..Default::default()
            },
            broomie_core::monitor::TopProcessEntry {
                pid: 250,
                name: "gamma-mid-cpu".to_string(),
                cpu_percent: 42.0,
                mem_bytes: 400 * 1024 * 1024,
                disk_write_bytes_per_sec: 2048.0,
                energy_impact_score: None,
                ..Default::default()
            },
        ];
    }

    // On 80x24, Top Processes must be visible with CPU ▼ sort indicator and beta-high-cpu first
    let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("Top Processes"));
    assert!(txt80.contains("CPU ▼"));
    assert!(txt80.contains("beta-high-cpu"));
    assert!(txt80.contains("alpha-low-cpu"));
    assert!(txt80.contains("gamma-mid-cpu"));
    assert!(txt80.contains("Disk Space & I/O"));
    assert_eq!(state.filtered_top_processes()[0].pid, 105);

    // j/k and MouseScroll move monitor_selected
    state.apply_action(Action::MoveDown);
    assert_eq!(state.monitor_selected, 1);
    state.apply_action(Action::MouseScroll(1));
    assert_eq!(state.monitor_selected, 2);
    state.apply_action(Action::MoveUp);
    assert_eq!(state.monitor_selected, 1);

    // `o` cycles Cpu -> Memory (RAM ▼) -> Pid (PID ▲) -> Cpu
    let sort_act = map_key_event(
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(sort_act, Action::SortProcesses);
    state.apply_action(sort_act);
    assert_eq!(state.process_sort, broomie_tui::ProcessSort::Ram);
    assert_eq!(state.filtered_top_processes()[0].pid, 420);
    let (_buf_ram, txt_ram) = draw_to_string(&mut state, 80, 24);
    assert!(txt_ram.contains("RAM ▼"));

    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, broomie_tui::ProcessSort::DiskWrite);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, broomie_tui::ProcessSort::EnergyImpact);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, broomie_tui::ProcessSort::Network);
    state.apply_action(Action::SortProcesses);
    assert_eq!(state.process_sort, broomie_tui::ProcessSort::Pid);
    assert_eq!(state.filtered_top_processes()[0].pid, 105);
    let (_buf_pid, txt_pid) = draw_to_string(&mut state, 80, 24);
    assert!(txt_pid.contains("PID ▲"));
}

#[tokio::test]
async fn phase_c_agents_preserve_collapsed_state_and_zero_debug_leaks() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Agents));

    // Render and verify zero `{:?}` leaks (no `[3901]`, no `McpServer`, no `HeadlessBrowser`)
    state.apply_action(Action::MoveDown); // select mcp-server-fs (PID 3188)
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(!txt.contains("[3901]"));
    assert!(!txt.contains("McpServer"));
    assert!(!txt.contains("HeadlessBrowser"));
    assert!(txt.contains("MCP Server"));
    assert!(txt.contains("3901"));

    // Select root `claude` (3110) and collapse it via `h` (`MoveLeft`)
    state.apply_action(Action::MoveUp);
    assert_eq!(state.agent_selected, 0);
    state.apply_action(Action::MoveLeft);
    assert!(!state.agent_tree_state.opened().contains(&vec![3110]));
    // Children of collapsed 3110 are hidden from flattened navigation
    assert!(state.flattened_agents().iter().all(|(_, n)| n.pid != 3188));

    // Subsequent AgentTick with the same tree + a new parent node preserves 3110 collapsed
    // while auto-expanding the newly seen parent PID 5000.
    let mut snap = state.agents.clone().unwrap();
    snap.roots.push(AgentNode {
        pid: 5000,
        ppid: Some(1),
        pgid: Some(5000),
        harness_id: "codex".to_string(),
        name: "codex".to_string(),
        role: AgentRole::Harness,
        state: AgentState::Active,
        reason: "Running".to_string(),
        cwd: None,
        git_branch: None,
        is_git_worktree: false,
        listening_ports: Vec::new(),
        cpu_percent: 2.0,
        memory_bytes: 64 * 1024 * 1024,
        age_secs: 10,
        start_time_secs: 1_700_000_000,
        children: vec![AgentNode {
            pid: 5001,
            ppid: Some(5000),
            pgid: Some(5000),
            harness_id: "codex".to_string(),
            name: "codex-helper".to_string(),
            role: AgentRole::Helper,
            state: AgentState::OrphanedHelper,
            reason: "Helper".to_string(),
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 0.5,
            memory_bytes: 16 * 1024 * 1024,
            age_secs: 5,
            start_time_secs: 1_700_000_005,
            children: Vec::new(),
        }],
    });
    state.apply_event(broomie_core::CoreEvent::AgentTick(snap));
    assert!(
        !state.agent_tree_state.opened().contains(&vec![3110]),
        "collapsed node must stay collapsed across AgentTick"
    );
    assert!(
        state.agent_tree_state.opened().contains(&vec![5000]),
        "newly seen parent node must auto-expand on AgentTick"
    );
}

#[tokio::test]
async fn phase_c_junk_radar_timer_badge_growth_audit_and_keys() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::JunkRadar));
    state.radar_timer = Some(broomie_core::monitor::TimerStatus {
        installed: true,
        backend: "systemd-user".to_string(),
        unit_path: None,
        interval_minutes: Some(60),
        detail: "active".to_string(),
        active: Some(true),
        ..Default::default()
    });

    // At 80x24 (<115 cols), compact `Timer: ON` badge fits cleanly without clipping
    let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("Timer: ON"));
    assert!(txt80.contains("Disk Writers"));

    // `n` dispatches TakeJunkSnapshot and `t` cycles Theme (never colliding)
    let n_act = map_key_event(
        KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(n_act, Action::TakeSnapshot);
    let effects = state.apply_action(n_act);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::TakeJunkSnapshot)))
    );

    let t_act = map_key_event(
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(t_act, Action::CycleTheme);
    state.apply_action(t_act);
    assert_eq!(state.theme_kind, ThemeKind::Catppuccin);

    // Growth empty state includes `[n]` hint; Audit renders wide inspector
    state.radar_subview = RadarSubView::Audit;
    let (_buf_wide, txt_wide) = draw_to_string(&mut state, 140, 38);
    assert!(txt_wide.contains("Radar Detail Inspector"));
    assert!(txt_wide.contains("Trashed"));

    state.junk_report = None;
    state.radar_subview = RadarSubView::Growth;
    let (_buf_empty, txt_empty) = draw_to_string(&mut state, 100, 30);
    assert!(txt_empty.contains("[n]"));
}

#[tokio::test]
async fn phase_c_tools_apps_correlation_and_settings_icon_set_dirty() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Apps));
    state.tools_subview = ToolsSubView::Apps;

    // Add a remnant correlated to `Slack` (`com.slack.Slack`) and verify correlation + zero {:?}
    state.app_remnants.push(broomie_core::analyzer::AppRemnant {
        app_name: "Slack".to_string(),
        path: PathBuf::from("/home/mock-user/.config/Slack"),
        size_bytes: 32 * 1024 * 1024,
        kind: broomie_core::analyzer::RemnantKind::Config,
    });
    state.tools_selected = 1; // Slack
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Matched Remnants for Selected App"));
    assert!(txt.contains("/home/mock-user/.config/Slack"));
    assert!(txt.contains("32.0 MiB"));
    assert!(txt.contains("[Config]"));
    assert!(txt.contains("pacman"));
    assert!(!txt.contains("Pacman"));
    assert!(!txt.contains("SystemdUser"));
    state.tools_subview = ToolsSubView::Startup;
    let (_buf_st, txt_st) = draw_to_string(&mut state, 130, 38);
    assert!(txt_st.contains("systemd --user"));
    assert!(!txt_st.contains("SystemdUser"));
    assert!(!txt_st.contains("XdgAutostart"));

    // Settings: cycle IconSet at ID 3 -> sets config_dirty & renders Unsaved badge
    state.active_tab = TabId::Settings;
    state.config_dirty = false;
    state.settings_expanded_groups = [true; 4];
    state.expand_and_select_setting(3); // Icon Set
    let before_icon = state.icon_set;
    state.apply_action(Action::EnterItem);
    assert_ne!(state.icon_set, before_icon);
    assert_eq!(state.config.icon_set, state.icon_set);
    assert!(state.config_dirty);
    let (_buf_set, txt_set) = draw_to_string(&mut state, 130, 38);
    assert!(txt_set.contains("Unsaved changes"));
    assert!(txt_set.contains("Runaway Agent CPU Threshold"));
}

#[tokio::test]
async fn phase_c_logs_detail_scroll_and_zero_debug_leaks() {
    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::ToggleLogsJobsOverlay);
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ListDiagnosticLogs { limit: 200 },
    )
    .await;

    // Add a long multi-line detail entry to verify scrolling
    state.push_diagnostic(
        broomie_core::DiagnosticEntry {
            id: 999,
            timestamp: Utc::now(),
            level: broomie_core::DiagnosticLevel::Error,
            source: "broomie_tui::scroll_test".to_string(),
            message: "Long stack detail".to_string(),
            detail: Some(
                (1..=25)
                    .map(|i| format!("detail-line-{i:02}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            origin: broomie_core::DiagnosticOrigin::Live,
            ..broomie_core::DiagnosticEntry::default()
        },
        false,
    );
    state.logs_selected = 0;

    let (_buf_top, txt_top) = draw_to_string(&mut state, 120, 24);
    assert!(!txt_top.contains("Linux("));
    assert!(!txt_top.contains("(User)"));
    assert!(txt_top.contains("detail-line-01"));

    // Focus Detail pane with `w` and scroll down with `j`
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, broomie_tui::FocusPane::Inspector);
    for _ in 0..16 {
        state.apply_action(Action::MoveDown);
    }
    assert_eq!(state.inspector_scroll, 16);
    let (_buf_scrolled, txt_scrolled) = draw_to_string(&mut state, 120, 24);
    assert!(txt_scrolled.contains("detail-line-12"));
}

#[tokio::test]
async fn phase_c_bottom_right_toasts_and_modal_backdrop_scrim_rounded() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Dashboard;

    // Push toast and render at 80x24: must anchor bottom-right immediately above 2-row footer (y <= 22)
    state.push_toast(StatusLevel::Error, "core", "Disk scan warning");
    let (_buf_toast, txt_toast) = draw_to_string(&mut state, 80, 24);
    assert_eq!(state.toast_areas.len(), 1);
    let rect = state.toast_areas[0].1;
    assert_eq!(
        rect.y + rect.height,
        22,
        "toast must sit right above 2-row footer on 80x24"
    );
    assert!(rect.width <= 36, "toast width must be <=36 on <100 cols");
    assert!(rect.x + rect.width <= 80);
    assert!(txt_toast.contains("Press [L] for Logs"));

    // ConfirmModal applies backdrop scrim (Modifier::DIM + palette.scrim bg) and Rounded borders (`╭`)
    state.confirm_modal = Some(ConfirmModal {
        title: "Confirm Action".to_string(),
        message: "Clean selected?".to_string(),
        action: ConfirmAction::CleanSelected,
    });
    let (buf_modal, txt_modal) = draw_to_string(&mut state, 80, 24);
    let palette = state.palette();
    // Top-left cell (0,0) is outside modal popup -> must have backdrop scrim applied
    assert!(
        buf_modal[(0, 0)]
            .modifier
            .contains(ratatui::style::Modifier::DIM)
    );
    assert_eq!(buf_modal[(0, 0)].bg, palette.scrim);
    assert!(txt_modal.contains('╭'));
    assert!(txt_modal.contains("Confirm (Enter)"));
    assert!(txt_modal.contains("Cancel (Esc)"));
    state.confirm_modal = None;

    // ElevationModal fits cleanly on 80x24 without clipping password or footer hints
    let locked_item = state
        .scan_summary
        .as_ref()
        .unwrap()
        .items
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap()
        .clone();
    let plan = locked_item.requires_elevation.clone().unwrap();
    state.elevation_modal = Some(ElevationModal::for_single(locked_item, plan, true));
    let (_buf_elev, txt_elev) = draw_to_string(&mut state, 80, 24);
    assert!(txt_elev.contains("Elevation Required"));
    assert!(txt_elev.contains("Admin Password"));
    assert!(txt_elev.contains("[Enter] Unlock"));
    state.elevation_modal = None;

    // Help overlay displays scroll range `(Lines X–Y / Z)` and Active Tab section
    state.show_help = true;
    let (_buf_help, txt_help) = draw_to_string(&mut state, 100, 26);
    assert!(txt_help.contains("Lines 1–"));
    assert!(txt_help.contains("Active Tab: Dashboard"));
}

#[tokio::test]
async fn hidden_space_insights_dispatch_and_disk_tree_rendering() {
    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Dashboard;
    state.disk_subview = DiskSubView::Tree;

    // Entering TabId::Disk dispatches ListHiddenSpaceInsights
    let entry_effects = state.apply_action(Action::SelectTab(TabId::Disk));
    assert!(
        entry_effects.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::ListHiddenSpaceInsights)
        )),
        "Entering Disk tab must dispatch ListHiddenSpaceInsights"
    );

    // TriggerScan (`s`/`r`) on TabId::Disk also dispatches ListHiddenSpaceInsights
    let scan_effects = state.apply_action(Action::TriggerScan);
    assert!(
        scan_effects.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::ListHiddenSpaceInsights)
        )),
        "TriggerScan on Disk tab must dispatch ListHiddenSpaceInsights"
    );

    // Apply ListHiddenSpaceInsights via MockCoreBackend -> HiddenSpaceInsightsReady populates state
    dispatch_into_state(&backend, &mut state, CoreCommand::ListHiddenSpaceInsights).await;
    assert_eq!(state.hidden_space_insights.len(), 2);

    // Wide screen (150x42) renders Hidden Space Insights inside the right Disk Tree Inspector
    state.language = Language::En;
    let (_buf_wide, txt_wide) = draw_to_string(&mut state, 150, 42);
    assert!(
        txt_wide.contains("Hidden Space Insights"),
        "Wide Disk Tree Inspector must show Hidden Space Insights:\n{txt_wide}"
    );
    assert!(txt_wide.contains("Old Downloads (90d+)"));
    assert!(txt_wide.contains("1.42 GiB"));
    assert!(txt_wide.contains("Files in Downloads untouched"));
    assert!(txt_wide.contains("Docker Data"));
    assert!(txt_wide.contains("3.12 GiB"));
    assert!(!txt_wide.contains("HiddenSpaceInsight"));
    assert!(!txt_wide.contains("Linux("));

    // Narrow screen (80x24) shows compact 1-line summary in Master view
    state.focus_pane = broomie_tui::FocusPane::Master;
    let (_buf_narrow, txt_narrow) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt_narrow.contains("Hidden Space Insights"),
        "Narrow Disk Tree must show compact 1-line Hidden Space Insights summary:\n{txt_narrow}"
    );

    // `w`-focused Inspector (95x35) shows full Hidden Space Insights & hint in Vietnamese too
    state.language = Language::Vi;
    state.focus_pane = broomie_tui::FocusPane::Inspector;
    let (_buf_vi, txt_vi) = draw_to_string(&mut state, 95, 35);
    let flat_vi = txt_vi
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '│' || c.is_whitespace()))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat_vi.contains("Phát hiện dung lượng ẩn"),
        "Vietnamese Disk Tree Inspector must show localized title:\n{txt_vi}"
    );
    assert!(flat_vi.contains("Old Downloads (90d+)"));
    assert!(flat_vi.contains("docker system prune"));
}

#[tokio::test]
async fn uninstall_config_refs_and_official_warning_rendering() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.diagnostic_logs.clear();
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;

    // 1. UninstallConfigRefsReady without official_warning stores refs and pushes Info toast with file:line
    state.apply_event(CoreEvent::UninstallConfigRefsReady {
        app_identifier: "com.microsoft.VSCode".to_string(),
        refs: vec![ConfigReference {
            file: PathBuf::from("/home/tester/.zshrc"),
            line: 14,
            matched_token: "vscode".to_string(),
        }],
        official_warning: None,
    });
    let stored = state
        .last_uninstall_refs
        .as_ref()
        .expect("last_uninstall_refs must be stored");
    assert_eq!(stored.0, "com.microsoft.VSCode");
    assert_eq!(stored.1.len(), 1);
    assert!(stored.2.is_none());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == StatusLevel::Info && t.message.contains(".zshrc:14")),
        "Info toast must mention leftover config reference file:line: {:?}",
        state.toasts
    );

    // Wide 8: Tools -> Apps renders "Config References Found" with `file:line  [token]` and zero raw secrets
    let (_buf_refs, txt_refs) = draw_to_string(&mut state, 145, 42);
    assert!(
        txt_refs.contains("Config References Found"),
        "Tools Apps Inspector must render Config References Found:\n{txt_refs}"
    );
    assert!(txt_refs.contains("/home/tester/.zshrc:14"));
    assert!(txt_refs.contains("[vscode]"));
    assert!(!txt_refs.contains("ConfigReference"));

    // 2. UninstallConfigRefsReady with official_warning pushes Warning toast + Diagnostic Warn entry
    state.apply_event(CoreEvent::UninstallConfigRefsReady {
        app_identifier: "com.crowdstrike.falcon.App".to_string(),
        refs: Vec::new(),
        official_warning: Some("Use CrowdStrike official vendor uninstaller.".to_string()),
    });
    assert!(
        state.toasts.iter().any(|t| {
            t.level == StatusLevel::Warning
                && t.message
                    .contains("CrowdStrike official vendor uninstaller")
        }),
        "Warning toast must be pushed for official_warning"
    );
    assert!(
        state.diagnostic_logs.iter().any(|d| {
            d.level == DiagnosticLevel::Warn
                && d.source == "com.crowdstrike.falcon.App"
                && d.message
                    .contains("CrowdStrike official vendor uninstaller")
        }),
        "Diagnostic warning must be recorded for official_warning"
    );

    // 3. Selecting an EDR/MDM app renders Warning callout banner in Inspector AND in ConfirmModal
    state.installed_apps.insert(
        0,
        InstalledApp {
            name: "CrowdStrike Falcon".to_string(),
            identifier: "com.crowdstrike.falcon.App".to_string(),
            version: Some("7.10".to_string()),
            install_path: Some(PathBuf::from("/Applications/Falcon.app")),
            estimated_size_bytes: Some(180 * 1024 * 1024),
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        },
    );
    state.tools_selected = 0;

    let (_buf_edr, txt_edr) = draw_to_string(&mut state, 145, 42);
    assert!(
        txt_edr.contains("Vendor Official Uninstaller Recommended"),
        "Inspector must show Vendor Official Uninstaller Recommended banner:\n{txt_edr}"
    );
    assert!(txt_edr.contains("official uninstaller"));

    // Pressing Enter opens ConfirmModal whose message advises using the vendor's official uninstaller
    state.apply_action(Action::EnterItem);
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("ConfirmModal should open for selected app");
    assert!(
        modal.message.contains("official uninstaller"),
        "ConfirmModal message must include official uninstaller warning: {}",
        modal.message
    );
    let (_buf_modal, txt_modal) = draw_to_string(&mut state, 145, 42);
    assert!(txt_modal.contains("official uninstaller"));
    state.confirm_modal = None;

    // 4. Vietnamese localization renders clean localized headers without Debug leaks
    state.language = Language::Vi;
    state.last_uninstall_refs = Some((
        "com.crowdstrike.falcon.App".to_string(),
        vec![ConfigReference {
            file: PathBuf::from("/home/tester/.bashrc"),
            line: 7,
            matched_token: "falcon".to_string(),
        }],
        None,
    ));
    let (_buf_vi, txt_vi) = draw_to_string(&mut state, 145, 42);
    assert!(txt_vi.contains("Khuyến nghị dùng trình gỡ cài đặt chính thức"));
    assert!(txt_vi.contains("Liên kết cấu hình được tìm thấy"));
    assert!(txt_vi.contains("/home/tester/.bashrc:7"));
    assert!(txt_vi.contains("[falcon]"));
}

#[tokio::test]
async fn m1_dashboard_smart_care_scan_confirm_apply_and_hygiene_toasts() {
    use broomie_core::monitor::{HealthGrade, SystemHealthScore};
    use broomie_core::{
        CleanItemOutcome, CleanSummary, DeletionMode, SmartCareApplyResult, SmartCareReport,
    };

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Dashboard;
    state.dashboard_action_selected = 0;

    // 1. Pressing Enter on Smart Care 1-Click when smart_care_report is None -> RunSmartCareScan
    assert!(state.smart_care_report.is_none());
    let scan_effects = state.apply_action(Action::EnterItem);
    assert!(state.is_busy);
    assert!(matches!(
        scan_effects.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
    ));
    for effect in scan_effects {
        if let TuiEffect::DispatchCore(cmd) = effect {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.is_busy);

    let initial_report = state
        .smart_care_report
        .clone()
        .expect("SmartCareReady must populate smart_care_report");
    let safe_count = initial_report.safe_clean_items.len();
    let skipped_count = initial_report.skipped_non_safe_count;
    assert!(safe_count > 0, "mock SmartCareReport must have safe items");
    assert!(
        skipped_count > 0,
        "mock SmartCareReport must keep non-safe/elevated items"
    );

    // Dashboard renders compact Smart Care summary cleanly at 80x24, 120x35, 160x45 (EN + VI)
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (120, 35), (160, 45)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            assert!(
                txt.contains("Smart Care"),
                "Dashboard must render Smart Care summary at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(!txt.contains("SmartCareReport"));
            assert!(!txt.contains("HealthGrade::"));
            assert!(!txt.contains("Linux("));
        }
    }
    state.language = Language::En;

    // 2. Pressing Enter on Smart Care with safe items opens ConfirmModal(ApplySmartCareSafe)
    let open_modal_effects = state.apply_action(Action::EnterItem);
    assert!(open_modal_effects.is_empty());
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("ConfirmModal must open when smart_care_report has safe items");
    assert_eq!(modal.action, ConfirmAction::ApplySmartCareSafe);
    assert!(modal.message.contains(&safe_count.to_string()));
    assert!(modal.message.contains(&skipped_count.to_string()));
    assert!(modal.message.contains("Trash"));

    // Confirm modal renders cleanly without panic
    let (_buf_m, txt_m) = draw_to_string(&mut state, 80, 24);
    assert!(txt_m.contains("Smart Care"));

    // 3. Confirming modal dispatches CoreCommand::ApplySmartCareSafe { items, dry_run: false }
    let apply_effects = state.apply_action(Action::Confirm);
    assert!(state.confirm_modal.is_none());
    assert!(state.is_busy);
    match apply_effects.as_slice() {
        [
            TuiEffect::DispatchCore(CoreCommand::ApplySmartCareSafe {
                items,
                dry_run: false,
            }),
        ] => {
            assert_eq!(items.len(), safe_count);
        }
        other => panic!("Expected ApplySmartCareSafe dry_run=false, got {other:?}"),
    }

    // Execute via MockCoreBackend and verify SmartCareApplied clears safe items and pushes toast
    for effect in apply_effects {
        if let TuiEffect::DispatchCore(cmd) = effect {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.is_busy);
    assert!(state.last_smart_care_result.is_some());
    let updated_report = state.smart_care_report.as_ref().unwrap();
    assert!(
        updated_report.safe_clean_items.is_empty(),
        "Applied safe items must be cleared from smart_care_report"
    );
    assert_eq!(updated_report.safe_reclaimable_bytes, 0);
    assert!(
        state.toasts.iter().any(|t| {
            t.level == StatusLevel::Success
                && t.source == "smart_care"
                && t.message.contains("Health")
                && t.message.contains("->")
        }),
        "SmartCareApplied must push Success toast with Pre -> Post Health Score: {:?}",
        state.toasts
    );

    // 4. Verify explicit Pre -> Post Health Score improvement + freed bytes in SmartCareApplied toast
    state.dismiss_toasts();
    state.smart_care_report = Some(SmartCareReport {
        pre_health: Some(SystemHealthScore {
            score: 72,
            grade: HealthGrade::Fair,
            factors: Vec::new(),
            warnings: Vec::new(),
            backup_readiness: None,
        }),
        safe_clean_items: initial_report.safe_clean_items.clone(),
        safe_reclaimable_bytes: 4 * 1024 * 1024,
        skipped_non_safe_count: 2,
        optimizations: initial_report.optimizations.clone(),
        agent_anomalies: 0,
        hygiene_count: 0,
        duration_ms: 10,
    });
    let first_safe = &initial_report.safe_clean_items[0];
    state.apply_event(CoreEvent::SmartCareApplied(Box::new(
        SmartCareApplyResult {
            clean_summary: CleanSummary {
                session_id: "sc-test".to_string(),
                mode: DeletionMode::Trash,
                freed_bytes: 4 * 1024 * 1024,
                succeeded_count: initial_report.safe_clean_items.len(),
                failed_count: 0,
                skipped_count: 2,
                outcomes: vec![CleanItemOutcome {
                    item_id: first_safe.id.clone(),
                    path: first_safe.path.clone(),
                    size_bytes: first_safe.size_bytes,
                    outcome: "Trashed".to_string(),
                    error: None,
                }],
            },
            skipped_non_safe_or_elevated: 2,
            post_health: Some(SystemHealthScore {
                score: 89,
                grade: HealthGrade::Healthy,
                factors: Vec::new(),
                warnings: Vec::new(),
                backup_readiness: None,
            }),
            dry_run: false,
        },
    )));
    let sc_toast = state
        .toasts
        .iter()
        .find(|t| t.source == "smart_care" && t.level == StatusLevel::Success)
        .expect("Success toast must be pushed on SmartCareApplied");
    assert!(sc_toast.message.contains("72/100 -> 89/100"));
    assert!(sc_toast.message.contains("4.0 MiB"));

    // Dashboard renders both report and last_smart_care_result cleanly across all viewports (EN + VI)
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (120, 35), (160, 45)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            assert!(
                txt.contains("72->89") || txt.contains("89/100"),
                "Dashboard must surface Smart Care health result at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(!txt.contains("SmartCareApplyResult"));
            assert!(!txt.contains("HealthGrade::"));
        }
    }

    // 5. CoreEvent::HygieneProfileCompleted pushes Success toast
    state.dismiss_toasts();
    state.language = Language::En;
    state.apply_event(CoreEvent::HygieneProfileCompleted {
        profile_name: "daily-safe".to_string(),
        summary: CleanSummary {
            session_id: "hyg-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 2 * 1024 * 1024,
            succeeded_count: 3,
            failed_count: 0,
            skipped_count: 0,
            outcomes: Vec::new(),
        },
    });
    assert!(
        state.toasts.iter().any(|t| {
            t.level == StatusLevel::Success
                && t.source == "hygiene"
                && t.message.contains("daily-safe")
                && t.message.contains("2.0 MiB")
        }),
        "HygieneProfileCompleted must push Success toast: {:?}",
        state.toasts
    );
}

#[tokio::test]
async fn m2_monitor_hardware_network_and_tools_orphans_outdated_wiring() {
    use broomie_core::analyzer::{
        OrphanedAppEntry, OutdatedPackage, OutdatedReport, RemnantConfidence, RemnantKind,
    };
    use broomie_core::monitor::{
        BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot, HealthGrade, ProcessSocketSummary,
    };

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // 1. Entering TabId::Monitor on Overview dispatches SampleHardwareHealth (and NOT SampleProcessNetwork lazily);
    // selecting Network subview or refreshing (`s`/`r`) dispatches SampleProcessNetwork { top: 10 }.
    let enter_mon = state.apply_action(Action::SelectTab(TabId::Monitor));
    assert!(enter_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth)
    )));
    assert!(!enter_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { .. })
    )));
    let enter_net = state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Network));
    assert!(enter_net.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 })
    )));
    let refresh_mon = state.apply_action(Action::TriggerScan);
    assert!(refresh_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth)
    )));
    assert!(refresh_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 })
    )));

    for eff in enter_mon.into_iter().chain(enter_net) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Overview));
    assert!(state.hardware_health.is_some());
    assert!(!state.process_network.is_empty());

    // Healthy hardware score stays healthy
    let healthy_score = state
        .system_health_score()
        .expect("system_health_score must be Some when resources are present");
    assert!(healthy_score.score > 44);

    // Monitor renders Battery, SMART, and Top Networked Processes cleanly at Medium & Wide in EN & VI,
    // and preserves Top Processes visibility at 80x24 without debug leaks.
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
        assert!(txt80.contains("rust-analyzer") || txt80.contains("claude"));

        for (w, h) in [(100, 30), (120, 35), (160, 45)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            assert!(
                txt.contains("86%") && txt.contains("94%"),
                "Monitor must surface battery health at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(
                txt.contains("/dev/nvme0n1") && txt.contains("3%"),
                "Monitor must surface NVMe SMART summary at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(
                txt.contains("4100") && txt.contains("firefox"),
                "Monitor must surface networked processes at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(!txt.contains(":[3000"));
            assert!(!txt.contains("HardwareHealthSnapshot"));
            assert!(!txt.contains("ProcessSocketSummary"));
            assert!(!txt.contains("HealthGrade::"));
        }
    }
    state.language = Language::En;

    // 2. Failing SMART disk caps system_health_score() <= 44 (HealthGrade::Critical)
    state.apply_event(CoreEvent::HardwareHealthReady(HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(85.0),
            charging: false,
            cycle_count: Some(120),
            max_capacity_percent: Some(92.0),
            detail: "85% (92% cap, 120 cyc)".to_string(),
            ..Default::default()
        }),
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0".to_string(),
            model: Some("Test NVMe".to_string()),
            wear_percent_used: Some(96),
            temperature_celsius: Some(61.0),
            power_on_hours: Some(5000),
            data_units_written_tb: Some(400.0),
            healthy: Some(false),
            detail: "SMART FAILED".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    }));
    let failing_score = state
        .system_health_score()
        .expect("system_health_score must be Some");
    assert!(
        failing_score.score <= 44,
        "SMART failure must cap system_health_score <= 44, got {}",
        failing_score.score
    );
    assert_eq!(failing_score.grade, HealthGrade::Critical);
    assert!(
        failing_score
            .warnings
            .iter()
            .any(|w| w.contains("/dev/nvme0")),
        "expected SMART warning in {:?}",
        failing_score.warnings
    );

    state.apply_event(CoreEvent::ProcessNetworkReady(vec![ProcessSocketSummary {
        pid: 7777,
        process_name: "curl".to_string(),
        tcp_established: 3,
        tcp_listen: 1,
        udp_sockets: 0,
        local_ports: vec![8080],
        remote_endpoints: vec!["93.184.216.34:443".to_string()],
        enriched_remotes: Vec::new(),
    }]));
    let (_buf_fail, txt_fail) = draw_to_string(&mut state, 120, 35);
    assert!(txt_fail.contains("7777") && txt_fail.contains("curl"));
    assert!(txt_fail.contains("3 est / 1 listen"));
    assert!(txt_fail.contains("Failing"));
    assert!(!txt_fail.contains("HealthGrade::"));

    // 3. Entering TabId::Apps & refreshing (`s`/`r`) dispatch ScanOrphanedAppData & ScanOutdatedPackages
    let enter_tools = state.apply_action(Action::SelectTab(TabId::Apps));
    assert!(
        enter_tools
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData)))
    );
    assert!(enter_tools.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages)
    )));
    for eff in enter_tools {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.is_busy);
    assert_eq!(state.orphaned_app_data.len(), 2);
    assert_eq!(state.outdated_report.as_ref().unwrap().packages.len(), 2);

    let refresh_tools = state.apply_action(Action::TriggerScan);
    assert!(
        refresh_tools
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData)))
    );
    assert!(refresh_tools.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages)
    )));
    for eff in refresh_tools {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }

    // Ensure [Low] confidence is also covered cleanly alongside [High] and [Med]
    state.apply_event(CoreEvent::OrphanedAppDataReady(vec![
        OrphanedAppEntry {
            id: "o1".to_string(),
            app_guess: "RetiredApp".to_string(),
            path: PathBuf::from("/home/tester/.local/share/com.example.retired"),
            size_bytes: 128 * 1024 * 1024,
            kind: RemnantKind::Data,
            confidence: RemnantConfidence::High,
            reason: "Reverse-DNS bundle".to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "o2".to_string(),
            app_guess: "LegacyNotes".to_string(),
            path: PathBuf::from("/home/tester/.config/legacy-notes"),
            size_bytes: 24 * 1024 * 1024,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::Medium,
            reason: "Standalone folder".to_string(),
            selected_by_default: false,
        },
        OrphanedAppEntry {
            id: "o3".to_string(),
            app_guess: "OldHelper".to_string(),
            path: PathBuf::from("/home/tester/.cache/old-helper"),
            size_bytes: 2 * 1024 * 1024,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::Low,
            reason: "Cache heuristic".to_string(),
            selected_by_default: false,
        },
    ]));
    state.apply_event(CoreEvent::OutdatedPackagesReady(OutdatedReport {
        packages: vec![
            OutdatedPackage {
                manager: "brew".to_string(),
                name: "ripgrep".to_string(),
                current_version: "14.1.0".to_string(),
                latest_version: "14.1.1".to_string(),
                update_command: "brew upgrade ripgrep".to_string(),
            },
            OutdatedPackage {
                manager: "pacman".to_string(),
                name: "neovim".to_string(),
                current_version: "0.10.2-1".to_string(),
                latest_version: "0.10.4-1".to_string(),
                update_command: "pacman -Syu neovim".to_string(),
            },
        ],
        checked_managers: vec!["brew".to_string(), "pacman".to_string()],
        duration_ms: 42,
    }));

    state.tools_subview = ToolsSubView::Apps;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let (_buf, txt) = draw_to_string(&mut state, 145, 42);
        match lang {
            Language::En => {
                assert!(
                    txt.contains("Orphaned App Data"),
                    "missing EN header:\n{txt}"
                );
                assert!(txt.contains("[High]") && txt.contains("[Med]") && txt.contains("[Low]"));
                assert!(txt.contains("Outdated Packages (2 updates)"));
            }
            Language::Vi => {
                assert!(
                    txt.contains("Dữ liệu ứng dụng mồ côi"),
                    "missing VI header:\n{txt}"
                );
                assert!(txt.contains("[Cao]") && txt.contains("[TB]") && txt.contains("[Thấp]"));
                assert!(txt.contains("Gói cần cập nhật (2 bản cập nhật)"));
            }
            _ => unreachable!(),
        }
        assert!(txt.contains("RetiredApp"));
        assert!(txt.contains("ripgrep") && txt.contains("14.1.0 -> 14.1.1"));
        assert!(!txt.contains("OrphanedAppEntry"));
        assert!(!txt.contains("OutdatedReport"));
        assert!(!txt.contains("RemnantConfidence::"));
        assert!(!txt.contains("RemnantKind::"));
    }
}

#[tokio::test]
async fn m3_disk_tree_dust_nested_bar_mode_toggle_and_scroll() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;

    assert!(!state.disk_bar_mode);
    let act_b = map_key_event(
        KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_b, Action::ToggleDiskBarMode);

    // KeycapBar advertises `b Bars/Tree` cleanly at 80x24
    let (_buf80_tree, txt80_tree) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt80_tree.contains("[b] Bars/Tree"),
        "KeycapBar at 80x24 must show `[b] Bars/Tree`:\n{txt80_tree}"
    );

    // Toggle into dust-style nested proportional bar mode
    state.apply_action(act_b);
    assert!(state.disk_bar_mode);
    assert!(state.disk_tree_selectable_len() >= 2);

    for (w, h) in [(80, 24), (120, 36)] {
        let (_buf, txt) = draw_to_string(&mut state, w, h);
        assert!(
            txt.contains('█') || txt.contains('▓') || txt.contains('░'),
            "dust bar mode must render proportional bar glyphs at {w}x{h}:\n{txt}"
        );
        assert!(txt.contains("100.0%"), "must show root percentage:\n{txt}");
        assert!(txt.contains("target"), "must show child directory:\n{txt}");
        assert!(!txt.contains("NestedBarRow"));
    }

    // `j`/`k` scrolling works smoothly in bar mode
    assert_eq!(state.disk_selected, 0);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.disk_selected, 1);
    let (_buf_scrolled, txt_scrolled) = draw_to_string(&mut state, 140, 38);
    assert!(txt_scrolled.contains("% of parent"));
    state.apply_action(Action::MoveUp);
    assert_eq!(state.disk_selected, 0);

    // VI translation also fits cleanly
    state.language = Language::Vi;
    let (_buf_vi, txt_vi) = draw_to_string(&mut state, 80, 24);
    assert!(txt_vi.contains("[b] Thanh/Cây"));
    state.language = Language::En;

    // Toggle back to normal Tree table mode
    state.apply_action(Action::ToggleDiskBarMode);
    assert!(!state.disk_bar_mode);
}

#[tokio::test]
async fn m3_disk_media_duplicates_keep_guard_and_trash() {
    use broomie_core::analyzer::{MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind};
    use broomie_core::cleaners::CleanMethod;
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;

    assert!(!state.media_dupe_mode);
    let act_m = map_key_event(
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_m, Action::ToggleMediaDupeMode);

    // First switch into media mode triggers FindMediaDuplicates automatically
    let effects = state.apply_action(act_m);
    assert!(state.media_dupe_mode);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
            max_hamming_distance: 6,
            include_video: false,
            ..
        })
    )));
    for eff in effects {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.media_duplicates.is_some());

    // `r` / `s` re-scans media duplicates and broken files
    let refresh_effects = state.apply_action(Action::TriggerScan);
    assert!(refresh_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
            max_hamming_distance: 6,
            include_video: false,
            ..
        })
    )));
    assert!(refresh_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
            check_bad_extensions: true,
            ..
        })
    )));

    // Populate a rich report with Image + Audio groups and verify rendering + keep-guard
    let home = state.paths.home.clone();
    let img_keep = home.join("Pictures/shot_master.png");
    let img_dup = home.join("Pictures/shot_compressed.jpg");
    let aud_keep = home.join("Music/track.flac");
    let aud_dup1 = home.join("Music/track_320.mp3");
    let aud_dup2 = home.join("Music/track_128.mp3");

    state.apply_event(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
        scanned_images: 18,
        scanned_audio: 9,
        scanned_video: 0,
        cache_hits: 14,
        video_skipped_no_ffmpeg: false,
        groups: vec![
            MediaDuplicateGroup {
                kind: MediaKind::Image,
                group_key: "dhash:1122334455667788".to_string(),
                max_hamming_distance: 2,
                items: vec![
                    MediaItem {
                        path: img_keep.clone(),
                        kind: MediaKind::Image,
                        size_bytes: 5_200_000,
                        width: Some(3840),
                        height: Some(2160),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: true,
                        dhash: Some(0x1122_3344_5566_7788),
                        audio_key: None,
                        is_recommended_keep: true,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                    MediaItem {
                        path: img_dup.clone(),
                        kind: MediaKind::Image,
                        size_bytes: 900_000,
                        width: Some(1920),
                        height: Some(1080),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(0x1122_3344_5566_7789),
                        audio_key: None,
                        is_recommended_keep: false,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                ],
                wasted_bytes: 900_000,
            },
            MediaDuplicateGroup {
                kind: MediaKind::Audio,
                group_key: "artist|track".to_string(),
                max_hamming_distance: 0,
                items: vec![
                    MediaItem {
                        path: aud_keep.clone(),
                        kind: MediaKind::Audio,
                        size_bytes: 28_000_000,
                        width: None,
                        height: None,
                        bitrate: Some(960),
                        duration_ms: Some(185_000),
                        is_lossless: true,
                        dhash: None,
                        audio_key: Some("artist|track".to_string()),
                        is_recommended_keep: true,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                    MediaItem {
                        path: aud_dup1.clone(),
                        kind: MediaKind::Audio,
                        size_bytes: 7_400_000,
                        width: None,
                        height: None,
                        bitrate: Some(320),
                        duration_ms: Some(185_000),
                        is_lossless: false,
                        dhash: None,
                        audio_key: Some("artist|track".to_string()),
                        is_recommended_keep: false,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                    MediaItem {
                        path: aud_dup2.clone(),
                        kind: MediaKind::Audio,
                        size_bytes: 3_100_000,
                        width: None,
                        height: None,
                        bitrate: Some(128),
                        duration_ms: Some(185_000),
                        is_lossless: false,
                        dhash: None,
                        audio_key: Some("artist|track".to_string()),
                        is_recommended_keep: false,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                ],
                wasted_bytes: 10_500_000,
            },
        ],
        total_wasted_bytes: 11_400_000,
    }));

    let (_buf, txt) = draw_to_string(&mut state, 140, 38);
    assert!(txt.contains("[IMG]"), "expected [IMG] tag:\n{txt}");
    assert!(txt.contains("[AUD]"), "expected [AUD] tag:\n{txt}");
    assert!(txt.contains("d≤2"), "expected Hamming distance:\n{txt}");
    assert!(
        txt.contains("Cache: 14 hits"),
        "expected cache hits:\n{txt}"
    );
    assert!(txt.contains("[Keep]"), "expected [Keep] badge:\n{txt}");
    assert!(txt.contains("3840x2160"));
    assert!(txt.contains("lossless"));
    assert!(txt.contains("320kbps"));
    assert!(!txt.contains("MediaKind::"));

    // Cursor row 0 = IMG header, row 1 = img_keep ([Keep]), row 2 = img_dup
    state.media_cursor = 1;
    state.apply_action(Action::ToggleSelect);
    assert!(
        !state.media_selected.contains(&img_keep),
        "must refuse selecting [Keep] copy"
    );
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Warning
    );
    assert!(!state.toasts.is_empty());

    // Select non-keep copy (row 2)
    state.apply_action(Action::MoveDown);
    assert_eq!(state.media_cursor, 2);
    state.apply_action(Action::ToggleSelect);
    assert!(state.media_selected.contains(&img_dup));

    // Select both non-keep audio duplicates (rows 5 & 6) -> allowed while aud_keep stays kept!
    state.media_cursor = 5;
    state.apply_action(Action::ToggleSelect);
    state.media_cursor = 6;
    state.apply_action(Action::ToggleSelect);
    assert!(state.media_selected.contains(&aud_dup1));
    assert!(state.media_selected.contains(&aud_dup2));
    assert_eq!(state.media_selected.len(), 3);

    // `d` remains global DismissToasts even in media dupe Master mode; `c` opens ConfirmModal for Trash
    let act_d = map_key_event(
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_d, Action::DismissToasts);

    let act_c = map_key_event(
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_c, Action::TriggerClean);
    let (_buf_media, txt_media) = draw_to_string(&mut state, 120, 35);
    assert!(txt_media.contains("[c] Trash"));
    state.apply_action(act_c);
    let modal = state.confirm_modal.as_ref().unwrap();
    assert_eq!(modal.action, ConfirmAction::CleanDuplicatesAndHygiene);

    let clean_effects = state.apply_action(Action::Confirm);
    match clean_effects.as_slice() {
        [
            TuiEffect::DispatchCore(CoreCommand::CleanItems {
                items,
                mode: DeletionMode::Trash,
                allow_active: false,
            }),
        ] => {
            assert_eq!(items.len(), 3);
            assert!(items.iter().all(|i| i.method == CleanMethod::FileDelete));
            assert!(items.iter().any(|i| i.path == img_dup));
            assert!(!items.iter().any(|i| i.path == img_keep));
        }
        other => panic!("expected CleanItems Trash, got {other:?}"),
    }

    // CleanCompleted prunes trashed copy from media_duplicates and media_selected
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "media-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 900_000,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: format!("duplicate:dhash:1122334455667788:{}", img_dup.display()),
            path: img_dup.clone(),
            size_bytes: 900_000,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(!state.media_selected.contains(&img_dup));
    assert_eq!(state.media_duplicates.as_ref().unwrap().groups.len(), 1);
}

#[tokio::test]
async fn m3_disk_hygiene_broken_files_and_bad_extensions() {
    use broomie_core::analyzer::{BadExtensionEntry, BrokenFileEntry, BrokenFilesReport};
    use broomie_tui::FocusPane;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;

    // Entering Hygiene pane via `w` when broken_files is unloaded dispatches ScanBrokenFiles
    let focus_eff = state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    assert!(focus_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
            check_bad_extensions: true,
            ..
        })
    )));
    for eff in focus_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.broken_files.is_some());

    let home = state.paths.home.clone();
    state.apply_event(CoreEvent::BrokenFilesReady(BrokenFilesReport {
        scanned_files: 88,
        broken_files: vec![BrokenFileEntry {
            path: home.join("Docs/corrupt.pdf"),
            format: "pdf".to_string(),
            reason: "missing PDF %%EOF trailer".to_string(),
            size_bytes: 8_192,
        }],
        bad_extensions: vec![BadExtensionEntry {
            path: home.join("Pics/actually_png.jpg"),
            current_extension: "jpg".to_string(),
            detected_extension: "png".to_string(),
            detected_mime: "image/png".to_string(),
            size_bytes: 24_576,
        }],
    }));

    // Compact 80x24 Inspector focus + Wide 140x38 split both render cleanly
    for (w, h) in [(80, 24), (140, 38)] {
        let (_buf, txt) = draw_to_string(&mut state, w, h);
        assert!(
            txt.contains("Broken Files: 1"),
            "missing count at {w}x{h}:\n{txt}"
        );
        assert!(
            txt.contains("Bad Extensions: 1"),
            "missing bad ext count:\n{txt}"
        );
        assert!(txt.contains("[Corrupt]"), "missing [Corrupt] tag:\n{txt}");
        assert!(txt.contains("[PDF]"), "missing [PDF] tag:\n{txt}");
        assert!(txt.contains("missing PDF %%EOF trailer"));
        assert!(txt.contains("[BadExt]"), "missing [BadExt] tag:\n{txt}");
        assert!(txt.contains("jpg -> png (image/png)"));
        assert!(!txt.contains("BrokenFilesReport"));
    }
}

#[tokio::test]
async fn m3_tools_sentinel_status_and_events_wiring() {
    use broomie_core::monitor::SentinelStatus;
    use broomie_core::storage::SentinelEventRecord;
    use broomie_tui::FocusPane;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // Entering TabId::Settings & refreshing (`s`/`r`) dispatch SentinelStatus & ListSentinelEvents
    let enter_eff = state.apply_action(Action::SelectTab(TabId::Settings));
    assert!(
        enter_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SentinelStatus)))
    );
    assert!(enter_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 })
    )));

    for eff in enter_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.sentinel_status.is_some());

    let refresh_eff = state.apply_action(Action::TriggerScan);
    assert!(
        refresh_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SentinelStatus)))
    );
    assert!(refresh_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 })
    )));
    for eff in refresh_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }

    // Populate Sentinel status and recent uninstalled-app events
    state.apply_event(CoreEvent::SentinelStatusReady(SentinelStatus {
        watch_paths: vec![
            PathBuf::from("/home/tester/.local/share/applications"),
            PathBuf::from("/home/tester/.local/share/Trash"),
        ],
        service_installed: true,
        backend: "systemd-user".to_string(),
        unit_path: Some(PathBuf::from(
            "/home/tester/.config/systemd/user/broomie-sentinel.service",
        )),
        detail: "Sentinel active".to_string(),
        active: Some(true),
    }));
    state.apply_event(CoreEvent::SentinelEventsReady(vec![SentinelEventRecord {
        id: Some(1),
        captured_at: Utc::now(),
        app_name: "Slack".to_string(),
        trigger_path: "/home/tester/.local/share/applications/slack.desktop".to_string(),
        event_kind: "app_removed".to_string(),
        remnant_count: 3,
        remnant_bytes: 42 * 1024 * 1024,
        detail_json: "{}".to_string(),
        acknowledged: false,
    }]));

    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;
    state.focus_pane = FocusPane::Inspector;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.inspector_scroll = 0;
        let (_buf_wide, txt_wide) = draw_to_string(&mut state, 145, 42);
        let (_buf_compact_top, _) = draw_to_string(&mut state, 80, 24);
        for _ in 0..14 {
            state.apply_action(Action::MoveDown);
        }
        let (_buf_compact, txt_compact) = draw_to_string(&mut state, 80, 24);
        for (label, txt) in [("145x42", txt_wide), ("80x24", txt_compact)] {
            match lang {
                Language::En => {
                    assert!(
                        txt.contains("Sentinel Watcher"),
                        "missing EN Sentinel title at {label}:\n{txt}"
                    );
                    assert!(txt.contains("Read-only detector: never auto-deletes"));
                    assert!(txt.contains("Installed (Opt-in)"));
                    assert!(txt.contains("2 watched paths"));
                }
                Language::Vi => {
                    assert!(
                        txt.contains("Giám sát Sentinel"),
                        "missing VI Sentinel title at {label}:\n{txt}"
                    );
                    assert!(txt.contains("Phát hiện chỉ đọc: không bao giờ tự xóa"));
                    assert!(txt.contains("Đã bật (Tùy chọn)"));
                    assert!(txt.contains("2 đường dẫn theo dõi"));
                }
                _ => unreachable!(),
            }
            assert!(txt.contains("systemd-user"));
            assert!(txt.contains("Slack"));
            assert!(txt.contains("3 "));
            assert!(txt.contains("42.0 MiB"));
            assert!(!txt.contains("SentinelStatus"));
            assert!(!txt.contains("SentinelEventRecord"));
        }
    }
}

#[tokio::test]
async fn inspector_focus_gating_and_compact_monitor_hw_net_toggle() {
    use broomie_core::monitor::{
        BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot, ProcessSocketSummary,
    };
    use broomie_tui::FocusPane;

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_event(CoreEvent::HardwareHealthReady(HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(88.0),
            charging: false,
            cycle_count: Some(120),
            max_capacity_percent: Some(93.0),
            detail: "88% discharging".to_string(),
            ..Default::default()
        }),
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0n1".to_string(),
            model: Some("Samsung 990 PRO".to_string()),
            wear_percent_used: Some(4),
            temperature_celsius: Some(39.0),
            power_on_hours: Some(500),
            data_units_written_tb: Some(12.4),
            healthy: Some(true),
            detail: "Passed".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    }));
    state.apply_event(CoreEvent::ProcessNetworkReady(vec![ProcessSocketSummary {
        pid: 4242,
        process_name: "cargo-net".to_string(),
        tcp_established: 3,
        tcp_listen: 1,
        udp_sockets: 2,
        local_ports: vec![8080],
        remote_endpoints: vec!["127.0.0.1:443".to_string()],
        enriched_remotes: Vec::new(),
    }]));

    // 1. Views without an inspector keep focus_pane == Master and never freeze j/k
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    assert!(!state.active_view_has_inspector());
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Master);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.dashboard_action_selected, 1);

    state.apply_action(Action::SelectTab(TabId::Apps));
    state.tools_subview = ToolsSubView::Startup;
    assert!(!state.active_view_has_inspector());
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Master);

    state.active_tab = TabId::Settings;
    assert!(!state.active_view_has_inspector());
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Master);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.settings_selected, 1);

    // 2. Monitor at Wide (>=100) has no toggleable inspector, so `w` stays Master and j/k scrolls procs
    state.apply_action(Action::SelectTab(TabId::Monitor));
    draw_to_string(&mut state, 120, 35);
    assert!(!state.active_view_has_inspector());
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Master);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.monitor_selected, 1);

    // 3. Monitor at 80x24 Compact advertises [w] HW/Net and toggles Battery/SMART/NetProcs detail view
    let (_buf80, txt80_master) = draw_to_string(&mut state, 80, 24);
    assert!(state.active_view_has_inspector());
    assert!(
        txt80_master.contains("[w] HW/Net"),
        "80x24 Monitor KeycapBar must advertise [w] HW/Net:\n{txt80_master}"
    );
    state.apply_action(Action::ToggleFocusPane);
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    let (_buf80_hw, txt80_hw) = draw_to_string(&mut state, 80, 24);
    assert!(txt80_hw.contains("88%"));
    assert!(txt80_hw.contains("/dev/nvme0n1"));
    assert!(txt80_hw.contains("Samsung 990 PRO"));
    assert!(txt80_hw.contains("cargo-net"));
    assert!(txt80_hw.contains("[w] Procs"));

    // Resizing from Compact to Wide while in Monitor Inspector auto-resets to Master so j/k never freezes
    draw_to_string(&mut state, 120, 35);
    assert_eq!(state.focus_pane, FocusPane::Master);
}

#[tokio::test]
async fn hygiene_row_map_click_and_readonly_space_toast() {
    use broomie_core::analyzer::{
        BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, DuplicateReport, HygieneScanReport,
    };
    use broomie_tui::FocusPane;

    let (_backend, mut state) = populated_mock_state().await;
    let home = state.paths.home.clone();
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;
    state.apply_event(CoreEvent::DuplicatesReady {
        duplicates: DuplicateReport {
            groups: Vec::new(),
            total_wasted_bytes: 0,
            scanned_files: 10,
        },
        hygiene: HygieneScanReport {
            empty_dirs: vec![home.join("empty_a")],
            broken_symlinks: vec![home.join("broken_b")],
        },
    });
    state.apply_event(CoreEvent::BrokenFilesReady(BrokenFilesReport {
        scanned_files: 20,
        broken_files: vec![BrokenFileEntry {
            path: home.join("corrupt.pdf"),
            format: "pdf".to_string(),
            reason: "missing %%EOF".to_string(),
            size_bytes: 1024,
        }],
        bad_extensions: vec![BadExtensionEntry {
            path: home.join("photo.png"),
            current_extension: "png".to_string(),
            detected_extension: "jpg".to_string(),
            detected_mime: "image/jpeg".to_string(),
            size_bytes: 2048,
        }],
    }));

    draw_to_string(&mut state, 140, 40);
    // 1-line empty dir (0), 1-line broken symlink (1), 2-line broken file (2,2), 2-line bad ext (3,3)
    assert_eq!(state.hygiene_row_map, vec![0, 1, 2, 2, 3, 3]);
    assert_eq!(state.hygiene_display_len(), 4);

    // Click on 2nd visual line of BrokenFileEntry (visual row 3 -> logical index 2)
    let click_col = state.hygiene_body_area.x + 2;
    let click_row_broken_second = state.hygiene_body_area.y + 3;
    state.apply_action(Action::MouseClick(click_col, click_row_broken_second));
    assert_eq!(state.focus_pane, FocusPane::Inspector);
    assert_eq!(state.hygiene_selected, 2);

    // Pressing Space on read-only BrokenFileEntry shows clear EN status/toast
    state.dismiss_toasts();
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_hygiene_paths.is_empty());
    assert!(state.toasts.iter().any(|t| {
        t.message
            .contains("Broken/mismatched files are read-only preview")
    }));

    // Click on BadExtensionEntry (visual row 4 -> logical index 3) and test VI toast
    let click_row_bad_ext = state.hygiene_body_area.y + 4;
    state.apply_action(Action::MouseClick(click_col, click_row_bad_ext));
    assert_eq!(state.hygiene_selected, 3);
    state.language = Language::Vi;
    state.dismiss_toasts();
    state.apply_action(Action::ToggleSelect);
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("chỉ xem trước"))
    );
}

#[tokio::test]
async fn clean_completed_prunes_smart_care_and_sentinel_toggle_and_scroll_clamp() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::{
        CleanItemOutcome, CleanSummary, DeletionMode, OptimizationReport, SmartCareReport,
    };

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // 1. CleanCompleted prunes smart_care_report.safe_clean_items & recomputes safe_reclaimable_bytes
    state.apply_event(CoreEvent::SmartCareReady(Box::new(SmartCareReport {
        pre_health: None,
        safe_clean_items: vec![
            CleanItem {
                id: "safe.a".to_string(),
                cleaner_id: "test".to_string(),
                label: "Safe A".to_string(),
                path: state.paths.home.join("a"),
                allowed_root: None,
                size_bytes: 1_000,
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
            },
            CleanItem {
                id: "safe.b".to_string(),
                cleaner_id: "test".to_string(),
                label: "Safe B".to_string(),
                path: state.paths.home.join("b"),
                allowed_root: None,
                size_bytes: 2_500,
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
            },
        ],
        safe_reclaimable_bytes: 3_500,
        skipped_non_safe_count: 1,
        optimizations: OptimizationReport {
            recommendations: Vec::new(),
            scanned_rules: 0,
            duration_ms: 0,
        },
        agent_anomalies: 0,
        hygiene_count: 0,
        duration_ms: 5,
    })));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "s-prune".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1_000,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "safe.a".to_string(),
            path: state.paths.home.join("a"),
            size_bytes: 1_000,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    let sc = state.smart_care_report.as_ref().unwrap();
    assert_eq!(sc.safe_clean_items.len(), 1);
    assert_eq!(sc.safe_clean_items[0].id, "safe.b");
    assert_eq!(sc.safe_reclaimable_bytes, 2_500);

    // 2. Sentinel install/uninstall toggle via `W` in Settings & Command Palette
    let enter_effects = state.apply_action(Action::SelectTab(TabId::Settings));
    for eff in enter_effects {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let was_installed = state.sentinel_status.as_ref().unwrap().service_installed;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('W'), KeyModifiers::NONE),
            &state
        ),
        Action::ToggleSentinelService
    );
    state.dismiss_toasts();
    let eff_toggle = state.apply_action(Action::ToggleSentinelService);
    assert!(eff_toggle.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InstallSentinelService)
            | TuiEffect::DispatchCore(CoreCommand::UninstallSentinelService)
    )));
    for eff in eff_toggle {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert_ne!(
        state.sentinel_status.as_ref().unwrap().service_installed,
        was_installed
    );
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Read-only detector: never auto-deletes"))
    );

    // 3. Help scroll and Inspector scroll clamp against rendered max_scroll
    state.apply_action(Action::ToggleHelp);
    draw_to_string(&mut state, 80, 24);
    let max_help = state.help_max_scroll.expect("help_max_scroll recorded");
    for _ in 0..100 {
        state.apply_action(Action::MoveDown);
    }
    assert_eq!(state.help_scroll, max_help);
    state.apply_action(Action::MoveUp);
    assert_eq!(state.help_scroll, max_help.saturating_sub(1));
    state.apply_action(Action::ToggleHelp);

    state.apply_action(Action::ToggleLogsJobsOverlay);
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.diagnostic_logs = vec![broomie_core::DiagnosticEntry {
        id: 1,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Info,
        source: "clamp".to_string(),
        message: "scroll clamp test".to_string(),
        detail: Some(
            (1..=30)
                .map(|i| format!("line-{i:02}"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        origin: broomie_core::DiagnosticOrigin::Live,
        ..broomie_core::DiagnosticEntry::default()
    }];
    state.apply_action(Action::ToggleFocusPane);
    draw_to_string(&mut state, 120, 24);
    let max_insp = state
        .inspector_max_scroll
        .expect("inspector_max_scroll recorded");
    assert!(max_insp > 0);
    for _ in 0..100 {
        state.apply_action(Action::MoveDown);
    }
    assert_eq!(state.inspector_scroll, max_insp);
    state.apply_action(Action::MoveUp);
    assert_eq!(state.inspector_scroll, max_insp.saturating_sub(1));
}

#[tokio::test]
async fn tools_settings_start_with_system_render_and_toggle() {
    use broomie_core::AutoStartMode;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // Entering TabId::Settings and refreshing (`s`/`r`) dispatch GetAutoStartStatus
    let enter_eff = state.apply_action(Action::SelectTab(TabId::Settings));
    assert!(
        enter_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus)))
    );
    for eff in enter_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let refresh_eff = state.apply_action(Action::TriggerScan);
    assert!(
        refresh_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus)))
    );
    for eff in refresh_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let initial_status = state
        .auto_start_status
        .as_ref()
        .expect("auto_start_status populated on entering Tools");
    assert!(!initial_status.enabled);
    assert_eq!(initial_status.mode, AutoStartMode::Gui);

    state.expand_and_select_setting(8); // Start with System

    // Verify EN & VI rendering across compact (80x24) and wide (130x38) viewports
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (130, 38)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            match lang {
                Language::En => {
                    assert!(
                        txt.contains("Start with System"),
                        "missing EN label at {w}x{h}:\n{txt}"
                    );
                    assert!(
                        txt.contains("Disabled"),
                        "missing EN Disabled badge at {w}x{h}:\n{txt}"
                    );
                }
                Language::Vi => {
                    assert!(
                        txt.contains("Khởi động cùng hệ thống"),
                        "missing VI label at {w}x{h}:\n{txt}"
                    );
                    assert!(
                        txt.contains("Đang tắt"),
                        "missing VI Đang tắt badge at {w}x{h}:\n{txt}"
                    );
                }
                _ => unreachable!(),
            }
            assert!(
                txt.contains("Linux XDG Autostart"),
                "missing backend label at {w}x{h}:\n{txt}"
            );
            assert!(txt.contains("GUI"), "missing GUI mode at {w}x{h}:\n{txt}");
            assert!(
                txt.contains("broomie.desktop"),
                "missing backing location at {w}x{h}:\n{txt}"
            );
            assert!(!txt.contains("LinuxXdgAutostart"));
            assert!(!txt.contains("AutoStartMode"));
        }
    }

    // Pressing Enter in Settings toggles Start with System ON (defaulting to AutoStartMode::Daemon) and emits toast
    state.language = Language::En;
    state.dismiss_toasts();
    let toggle_on_eff = state.apply_action(Action::EnterItem);
    assert!(toggle_on_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: true,
            mode: AutoStartMode::Daemon
        })
    )));
    for eff in toggle_on_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.auto_start_status.as_ref().unwrap().enabled);
    assert_eq!(
        state.auto_start_status.as_ref().unwrap().mode,
        AutoStartMode::Daemon
    );
    assert!(state.config.start_with_system);
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Start with System: Enabled")
                && t.message.contains("Daemon (Background)"))
    );

    let (_buf_en_on, txt_en_on) = draw_to_string(&mut state, 80, 24);
    assert!(txt_en_on.contains("Enabled"));
    assert!(txt_en_on.contains("Daemon (Background)"));

    // Command Palette "Toggle Start with System" dispatches SetAutoStart { enabled: false, .. }
    state.language = Language::Vi;
    state.dismiss_toasts();
    state.apply_action(Action::OpenCommandPalette);
    for ch in "Khởi động cùng hệ thống".chars() {
        state.apply_action(Action::InputEvent(KeyEvent::new(
            KeyCode::Char(ch),
            KeyModifiers::NONE,
        )));
    }
    let palette_eff = state.apply_action(Action::Confirm);
    assert!(palette_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: false,
            mode: AutoStartMode::Daemon
        })
    )));
    for eff in palette_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.auto_start_status.as_ref().unwrap().enabled);
    assert!(!state.config.start_with_system);
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Khởi động cùng hệ thống: Đang tắt")
                && t.message.contains("Daemon (Chạy nền)"))
    );
}

#[tokio::test]
async fn runtime_mode_badge_renders_daemon_and_standalone_across_viewports() {
    use broomie_core::{BackendMode, BackendRuntimeInfo};

    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Settings;

    // 1. Standalone mode in EN & VI at 80x24 and 130x38
    state.runtime_info = BackendRuntimeInfo {
        mode: BackendMode::Standalone,
        build_id: "test-build".to_string(),
    };
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (130, 38)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            let expected = match lang {
                Language::En => "Standalone",
                Language::Vi => "Độc lập",
                _ => unreachable!(),
            };
            assert!(
                txt.contains(expected),
                "missing Standalone badge `{expected}` at {w}x{h}:\n{txt}"
            );
            assert!(!txt.contains("BackendMode::"));
            assert!(!txt.contains("BackendRuntimeInfo"));
        }
    }

    // 2. Daemon mode with 0 active jobs
    state.runtime_info = BackendRuntimeInfo {
        mode: BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 90,
            active_jobs: 0,
            persistent: false,
            socket_path: "/tmp/broomie-d2.sock".to_string(),
        },
        build_id: "test-build".to_string(),
    };
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (130, 38)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            assert!(
                txt.contains("Daemon #4242"),
                "missing Daemon #4242 badge at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(
                txt.contains("/tmp/broomie-d2.sock"),
                "missing daemon socket path in Settings footer at {w}x{h} {lang:?}:\n{txt}"
            );
            assert!(!txt.contains("0 jobs"));
            assert!(!txt.contains("0 tác vụ"));
            assert!(!txt.contains("BackendMode::"));
            assert!(!txt.contains("BackendRuntimeInfo"));
            assert!(!txt.contains("Daemon {"));
        }
    }

    // 3. Daemon mode with active_jobs > 0 across 80x24 and 130x38 in EN & VI
    state.runtime_info = BackendRuntimeInfo {
        mode: BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 120,
            active_jobs: 3,
            persistent: true,
            socket_path: "/tmp/broomie-d2.sock".to_string(),
        },
        build_id: "test-build".to_string(),
    };
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (130, 38)] {
            let (_buf, txt) = draw_to_string(&mut state, w, h);
            assert!(
                txt.contains("Daemon #4242"),
                "missing Daemon #4242 at {w}x{h} {lang:?}:\n{txt}"
            );
            let expected_jobs = match lang {
                Language::En => "• 3 jobs",
                Language::Vi => "• 3 tác vụ",
                _ => unreachable!(),
            };
            assert!(
                txt.contains(expected_jobs),
                "missing `{expected_jobs}` at {w}x{h} {lang:?}:\n{txt}"
            );
        }
    }
}

#[tokio::test]
async fn tools_settings_daemon_auto_start_and_idle_timeout_cycle_and_save() {
    use broomie_core::AutoStartMode;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Settings;

    // When auto_start_status is None, ToggleAutoStart defaults to AutoStartMode::Daemon
    assert!(state.auto_start_status.is_none());
    let eff_none = state.apply_action(Action::ToggleAutoStart);
    assert!(eff_none.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: true,
            mode: AutoStartMode::Daemon,
        })
    )));
    state.apply_event(CoreEvent::AutoStartStatusReady(
        broomie_core::AutoStartStatus {
            enabled: false,
            backend: broomie_core::AutoStartBackend::LinuxXdgAutostart,
            mode: AutoStartMode::Daemon,
            location: "/tmp/broomie.desktop".to_string(),
            command: None,
            detail: "ok".to_string(),
        },
    ));

    // Setting 9: Daemon Mode (Auto-Start) toggles On <-> Off via Enter / Space
    assert!(state.config.daemon_auto_start);
    state.expand_and_select_setting(9);
    let (_b0, txt_on) = draw_to_string(&mut state, 80, 24);
    assert!(txt_on.contains("Daemon Mode (Auto-Start)"));
    assert!(txt_on.contains("On"));

    state.apply_action(Action::EnterItem);
    assert!(!state.config.daemon_auto_start);
    assert!(state.config_dirty);
    state.language = Language::Vi;
    let (_b1, txt_vi_off) = draw_to_string(&mut state, 80, 24);
    assert!(txt_vi_off.contains("Chế độ Daemon (Tự bật)"));
    assert!(txt_vi_off.contains("Tắt"));

    state.apply_action(Action::ToggleSelect);
    assert!(state.config.daemon_auto_start);

    // Setting 10: Daemon Idle Timeout cycles 300 -> 900 -> 0 (Persistent) -> 60 -> 300
    state.language = Language::En;
    state.expand_and_select_setting(10);
    assert_eq!(state.config.daemon_idle_timeout_secs, 300);

    state.apply_action(Action::EnterItem);
    assert_eq!(state.config.daemon_idle_timeout_secs, 900);
    let (_b2, txt_900) = draw_to_string(&mut state, 80, 24);
    assert!(txt_900.contains("900s"));

    state.apply_action(Action::ToggleSelect);
    assert_eq!(state.config.daemon_idle_timeout_secs, 0);
    let (_b3, txt_pers_en) = draw_to_string(&mut state, 80, 24);
    assert!(txt_pers_en.contains("0s (Persistent)"));
    state.language = Language::Vi;
    let (_b4, txt_pers_vi) = draw_to_string(&mut state, 80, 24);
    assert!(txt_pers_vi.contains("0s (Thường trực)"));

    state.language = Language::En;
    state.apply_action(Action::EnterItem);
    assert_eq!(state.config.daemon_idle_timeout_secs, 60);
    let (_b5, txt_60) = draw_to_string(&mut state, 80, 24);
    assert!(txt_60.contains("60s"));

    state.apply_action(Action::EnterItem);
    assert_eq!(state.config.daemon_idle_timeout_secs, 300);

    // Toggle daemon_auto_start off and cycle timeout to 900, then SaveConfig
    state.expand_and_select_setting(9);
    state.apply_action(Action::EnterItem);
    state.expand_and_select_setting(10);
    state.apply_action(Action::EnterItem);
    assert!(!state.config.daemon_auto_start);
    assert_eq!(state.config.daemon_idle_timeout_secs, 900);

    let save_eff = state.apply_action(Action::SaveConfig);
    assert!(save_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SaveConfig(cfg))
            if !cfg.daemon_auto_start && cfg.daemon_idle_timeout_secs == 900
    )));
    for eff in save_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.config_dirty);
}

#[tokio::test]
async fn update_tab_navigation_cache_toast_minihud_badge_and_apply_confirm() {
    use broomie_core::{DEFAULT_UPDATE_REPO, UpdateApplyResult, UpdateCheckResult, UpdatePackage};
    use chrono::{Duration as ChronoDuration, Utc};

    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Dashboard;

    // 1. Key '0' selects TabId::Settings, and Tab/Shift+Tab cycle cleanly across all 13 tabs
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('0'), KeyModifiers::NONE),
            &state
        ),
        Action::SelectTab(TabId::Settings)
    );
    assert_eq!(TabId::Apps.next(), TabId::Optimize);
    assert_eq!(TabId::About.next(), TabId::Dashboard);
    assert_eq!(TabId::Recovery.next(), TabId::Monitor);
    assert_eq!(TabId::Dashboard.prev(), TabId::About);

    // Command Palette contains Update tab jump entry
    state.apply_action(Action::OpenCommandPalette);
    let palette_labels: Vec<&str> = state
        .filtered_palette_commands()
        .iter()
        .map(|c| c.label)
        .collect();
    assert!(palette_labels.contains(&"Go to Update"));
    state.command_palette = None;

    // 2. Receiving UpdateCheckReady with update_available emits non-spammy Info toast once
    let now = Utc::now();
    let sample_check = UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.9.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.9.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256".to_string(),
        ),
        notes_excerpt: Some("Line 1: 12h update cache\nLine 2: SHA-256 verification".to_string()),
        checked_at: Some(now),
        from_cache: false,
        next_check_at: Some(now + ChronoDuration::hours(12)),
        assets: Vec::new(),
        ..Default::default()
    };
    state.dismiss_toasts();
    assert!(!state.update_notified);
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(sample_check.clone())));
    assert!(state.update_notified);
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Info);
    assert!(state.toasts[0].message.contains("0.9.0"));

    // Second identical check must NOT emit a duplicate toast
    state.dismiss_toasts();
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(sample_check.clone())));
    assert!(state.toasts.is_empty());

    // Mini-HUD / Top Chrome shows `⬆ v0.9.0` at both 80x24 and 130x38
    let (_b80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt80.contains("⬆ v0.9.0"),
        "80x24 must show update pill:\n{txt80}"
    );
    let (_b130, txt130) = draw_to_string(&mut state, 130, 38);
    assert!(
        txt130.contains("⬆ v0.9.0"),
        "130x38 must show update pill:\n{txt130}"
    );

    // 3. Entering Update dispatches CoreCommand::CheckUpdate { force: false }
    let enter_effects = state.apply_action(Action::SelectTab(TabId::Update));
    assert_eq!(state.active_tab, TabId::Update);
    assert!(enter_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
            repo,
            target_package: UpdatePackage::Cli,
            force: false,
            ..
        }) if repo == DEFAULT_UPDATE_REPO
    )));
    state.finish_busy_with_outcome(broomie_tui::BusyOp::UpdateCheck, false, false);

    // Manual re-check with [r] forces a live GitHub check (bypasses 12h cache)
    let recheck_act = map_key_event(
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(recheck_act, Action::TriggerScan);
    let recheck_eff = state.apply_action(recheck_act);
    assert!(recheck_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CheckUpdate { force: true, .. })
    )));
    let mut cached_res = sample_check.clone();
    cached_res.from_cache = true;
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(cached_res)));
    assert!(state.update_cooldown_notice);
    assert!(
        state
            .status_banner
            .as_ref()
            .is_some_and(|b| b.message.contains("12 hours"))
    );

    // 4. [y] copies release URL
    let copy_act = map_key_event(
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(copy_act, Action::CopyReleaseUrl);
    let copy_eff = state.apply_action(copy_act);
    assert!(copy_eff.iter().any(|e| matches!(
        e,
        TuiEffect::CopyClipboard(url) if url == "https://github.com/era-oss/broomie/releases/tag/v0.9.0"
    )));

    // 5. [u] / [Enter] opens ConfirmModal -> Confirm dispatches ApplyUpdate -> UpdateApplied clears badge
    let apply_act = map_key_event(
        KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(apply_act, Action::ApplyUpdate);
    state.apply_action(apply_act);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyUpdate)
    ));
    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(state.confirm_modal.is_none());
    assert!(confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::PrepareAndApplyNormalUpdate {
            repo,
            target_package: UpdatePackage::Cli,
        } if repo == DEFAULT_UPDATE_REPO
    )));

    state.apply_event(CoreEvent::UpdateApplied(UpdateApplyResult {
        previous_version: "0.1.1".to_string(),
        new_version: "0.9.0".to_string(),
        binary_path: backend.paths().home.join(".local/bin/broomie"),
        sha256_verified: "ab".repeat(32),
        backup_path: None,
        method: broomie_core::UpdateMethod::BinarySwap,
        restart_required: true,
        relaunch_path: None,
        pending_installer: None,
        ..Default::default()
    }));
    assert!(state.last_update_apply.is_some());
    assert!(
        !state
            .update_check
            .as_ref()
            .is_some_and(|c| c.update_available)
    );
    let (_b_after, txt_after) = draw_to_string(&mut state, 80, 24);
    assert!(!txt_after.contains("⬆ v0.9.0 [0]"));
    assert!(txt_after.contains("Software Updates"));
}

#[tokio::test]
async fn recovery_tab_subviews_events_rendering_and_safety_modals() {
    let (backend, mut state) = populated_mock_state().await;

    // 1. 'R' opens Recovery from non-Agents tabs, while 'R' on Agents keeps ReapAllOrphans
    state.active_tab = TabId::Dashboard;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &state
        ),
        Action::SelectTab(TabId::Recovery)
    );
    state.active_tab = TabId::Agents;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ReapAllOrphans
    );

    // 2. Entering Recovery tab dispatches ScanTrashAndAuditUndo
    state.active_tab = TabId::Dashboard;
    let entry_effects = state.apply_action(Action::SelectTab(TabId::Recovery));
    assert_eq!(state.active_tab, TabId::Recovery);
    assert_eq!(state.recovery_subview, RecoverySubView::TrashUndo);
    assert!(entry_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)
    )));
    for eff in entry_effects {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.recovery_undo_sessions.is_empty());
    assert!(!state.recovery_trash_items.is_empty());

    // Render Trash & Undo subview
    let (_buf, txt_trash) = draw_to_string(&mut state, 140, 40);
    assert!(txt_trash.contains("Trash & Undo"));
    assert!(txt_trash.contains("report-draft.pdf"));
    assert!(txt_trash.contains("mock-clean-session-1"));

    // Multi-select Trash item with Space and trigger restore modal with 'c'
    state.apply_action(Action::ToggleSelect);
    assert_eq!(state.recovery_selected_trash_ids.len(), 1);
    state.apply_action(Action::TriggerClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryRestoreTrash { item_ids, .. }) if item_ids.len() == 1
    ));
    state.confirm_modal = None;

    // 1-Click Undo action opens RecoveryUndoSession confirm modal
    state.apply_action(Action::RecoveryUndo);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryUndoSession { session_id, .. }) if session_id == "mock-clean-session-1"
    ));
    state.confirm_modal = None;

    // Pressing 'E' on TrashUndo opens Empty Trash danger confirm modal, dispatches EmptyTrash,
    // reloads Trash & metrics, and disables Empty Trash when empty or read-only.
    let key_empty = map_key_event(
        KeyEvent::new(KeyCode::Char('E'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(key_empty, Action::RecoveryEmptyTrash);
    state.apply_action(key_empty);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryEmptyTrash)
    ));
    let modal_msg = state
        .confirm_modal
        .as_ref()
        .map(|m| m.message.clone())
        .unwrap_or_default();
    assert!(modal_msg.contains("1 item"));
    assert!(modal_msg.contains("cannot be undone"));
    assert!(modal_msg.contains("outside Broomie"));
    // Render danger confirm modal without panics/clipping and verify unchecked [Space] gate.
    let (_m_buf, m_txt) = draw_to_string(&mut state, 120, 36);
    assert!(m_txt.contains("Empty Trash Permanently"));
    assert!(m_txt.contains("[ ] [Space]"));

    let blocked_eff = state.apply_action(Action::Confirm);
    assert!(blocked_eff.is_empty());
    assert!(state.confirm_modal.is_some());

    let space_act = map_key_event(
        KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(space_act, Action::ToggleSelect);
    state.apply_action(space_act);
    assert!(state.empty_trash_confirm.acknowledged);

    let empty_eff = state.apply_action(Action::Confirm);
    assert!(empty_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::EmptyTrash { dry_run: false })
    )));
    for eff in empty_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.recovery_trash_items.is_empty());
    assert!(state.recovery_undo_sessions.is_empty());
    let post_cmds = broomie_tui::take_post_event_commands(&mut state);
    assert!(
        post_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::ScanTrashAndAuditUndo))
    );
    assert!(
        post_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::SampleResources))
    );
    for cmd in post_cmds {
        dispatch_into_state(&backend, &mut state, cmd).await;
    }
    assert!(state.recovery_trash_items.is_empty());

    // Pressing 'E' again when Trash is empty does NOT open confirm modal.
    state.apply_action(Action::RecoveryEmptyTrash);
    assert!(state.confirm_modal.is_none());

    // Command Palette includes Empty OS Trash
    state.apply_action(Action::OpenCommandPalette);
    for ch in ['e', 'm', 'p', 't', 'y'] {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    assert!(
        state
            .filtered_palette_commands()
            .iter()
            .any(|c| c.id == "recovery.empty_trash")
    );
    state.command_palette = None;

    // Cleaner post-clean Trash notice + shortcut 'E' + Read-only refusal
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('E'), KeyModifiers::NONE),
            &state
        ),
        Action::RecoveryEmptyTrash
    );
    state.apply_event(CoreEvent::CleanCompleted(broomie_core::CleanSummary {
        session_id: "clean-trash-notice".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 2 * 1024 * 1024,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: Vec::new(),
    }));
    assert_eq!(state.post_clean_trash_pending_bytes, 2 * 1024 * 1024);
    let (_cl_buf, cl_txt) = draw_to_string(&mut state, 140, 36);
    assert!(cl_txt.contains("Empty Trash"));

    state.backend_read_only = true;
    state.apply_action(Action::RecoveryEmptyTrash);
    assert!(state.confirm_modal.is_none());
    state.backend_read_only = false;
    state.active_tab = TabId::Recovery;

    // Restore mock item expectations before remaining subview tests? (note: snapshots use Trash only above)
    state.recovery_subview = RecoverySubView::TrashUndo;

    // 3. Switch sub-views via '[' and ']' (Standard: TrashUndo -> Vault -> Snapshots)
    let next_sub = map_key_event(
        KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(next_sub, Action::MoveRight);
    let _vault_eff = state.apply_action(next_sub.clone());
    assert_eq!(state.recovery_subview, RecoverySubView::Vault);
    let snap_eff = state.apply_action(next_sub);
    assert_eq!(state.recovery_subview, RecoverySubView::Snapshots);
    for eff in snap_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.recovery_snapshots.is_empty());

    // Browse snapshot root on Enter
    let browse_eff = state.apply_action(Action::EnterItem);
    for eff in browse_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.recovery_snapshot_browsing.is_some());
    assert!(!state.recovery_snapshot_entries.is_empty());
    let (_buf, txt_snap) = draw_to_string(&mut state, 140, 40);
    assert!(txt_snap.contains("notes.txt"));

    // Switch to Deep Scan via ']' (Power: Snapshots -> Quarantine -> DeepScan)
    state.config.ui_mode = broomie_core::UiMode::Power;
    let _q_eff = state.apply_action(Action::MoveRight);
    assert_eq!(state.recovery_subview, RecoverySubView::Quarantine);
    let ds_eff = state.apply_action(Action::MoveRight);
    assert_eq!(state.recovery_subview, RecoverySubView::DeepScan);
    for eff in ds_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.recovery_drives.is_empty());

    // Toggle ScanMode UnusedOnly <-> FullRaw
    assert_eq!(state.recovery_scan_mode, ScanMode::UnusedOnly);
    state.apply_action(Action::RecoveryToggleScanMode);
    assert_eq!(state.recovery_scan_mode, ScanMode::FullRaw);
    state.apply_action(Action::RecoveryToggleScanMode);
    assert_eq!(state.recovery_scan_mode, ScanMode::UnusedOnly);

    // Run Deep Scan on mock drive and render candidate table + preview
    let scan_eff = state.apply_action(Action::TriggerScan);
    for eff in scan_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.recovery_candidates.is_empty());
    let preview_eff = state.apply_action(Action::RecoveryPreview);
    for eff in preview_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.recovery_preview.is_some());

    // Inject all 5 Recoverability states + SSD/Locked/System drive warnings and verify rendering
    state
        .recovery_drives
        .push(broomie_core::recovery::DriveEntry {
            id: "nvme0n1p2".to_string(),
            name: "Locked System SSD".to_string(),
            device_path: PathBuf::from("/dev/nvme0n1p2"),
            mount_points: vec![PathBuf::from("/")],
            total_bytes: 512 * 1024 * 1024,
            sector_size: 512,
            filesystem: Some("ext4".to_string()),
            removable: false,
            is_ssd: Some(true),
            is_system_volume: true,
            encryption: EncryptionStatus::Luks { version: 2 },
            scheme: PartitionScheme::Gpt,
        });
    state.recovery_drive_selected = state.recovery_drives.len() - 1;
    state.recovery_candidates.push(RecoveryCandidate {
        id: 999,
        tier: RecoveryTier::RawCarving,
        kind: "PNG".to_string(),
        category: broomie_core::recovery::MediaCategory::Image,
        extension: "png".to_string(),
        original_name: Some("trim_check.png".to_string()),
        virtual_path: None,
        offset: 4096,
        extents: Vec::new(),
        size_bytes: 2048,
        validation: ValidationLevel::Unverified,
        recoverability: Recoverability::TrimSuspected,
        timestamps: Default::default(),
        resident_data: None,
    });
    state.apply_event(CoreEvent::RecoveryScanProgress {
        session_id: "mock-recovery-session-1".to_string(),
        progress: RecoveryScanProgress {
            phase: "carving".to_string(),
            bytes_scanned: 1024,
            total_bytes: 2048,
            candidates_found: 2,
            bad_sector_ranges: 0,
        },
    });
    let (_buf, txt_deep) = draw_to_string(&mut state, 140, 40);
    assert!(txt_deep.contains("TRIM Suspected"));
    assert!(txt_deep.contains("SSD with TRIM detected"));

    // 4. Safety confirmation modal for DestinationCheck
    // SameDrive must be hard-blocked (no ConfirmModal, Error banner)
    state.open_recovery_export_confirm(DestinationCheck::SameDrive {
        reason: "same physical disk".to_string(),
    });
    assert!(state.confirm_modal.is_none());
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.level),
        Some(StatusLevel::Error)
    );

    // Unknown must open explicit confirmation modal with allow_unknown_destination=true
    state.open_recovery_export_confirm(DestinationCheck::Unknown {
        reason: "virtual loop device".to_string(),
    });
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryExport {
            allow_unknown_destination: true,
            ..
        })
    ));
    state.confirm_modal = None;

    // Separate opens normal export confirmation modal with allow_unknown_destination=false
    state.open_recovery_export_confirm(DestinationCheck::Separate);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryExport {
            allow_unknown_destination: false,
            ..
        })
    ));
    state.confirm_modal = None;

    // 5. Switch to Sessions & Imaging via ']' and back via '['
    let sess_eff = state.apply_action(Action::MoveRight);
    assert_eq!(state.recovery_subview, RecoverySubView::SessionsImaging);
    for eff in sess_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.recovery_sessions.is_empty());
    let (_buf, txt_sess) = draw_to_string(&mut state, 140, 40);
    assert!(txt_sess.contains("Saved Recovery Sessions"));

    let prev_sub = map_key_event(
        KeyEvent::new(KeyCode::Char('['), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(prev_sub, Action::MoveLeft);
    state.apply_action(prev_sub);
    assert_eq!(state.recovery_subview, RecoverySubView::DeepScan);
}

#[tokio::test]
async fn elevation_routing_suspends_tty_for_optimize_and_multi_item_clean_batch() {
    use broomie_core::OptimizationAction;
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{
        ElevationCredential, ElevationPlan, ElevationTool, PrivilegeLevel,
    };

    let (backend, mut state) = populated_mock_state().await;
    let mut sudo_profile = backend.profile();
    sudo_profile.privilege = PrivilegeLevel::User;
    sudo_profile.elevation_tools = vec![ElevationTool::Sudo];

    let sudo_plan =
        ElevationPlan::for_command(&sudo_profile, "fstrim", &["-av"], "Run fstrim").unwrap();
    assert!(sudo_plan.requires_tty);

    // 1. Optimize with requires_tty=true MUST route through TuiEffect::RunElevatedCore (suspended TTY)
    let mut opt_rec = fetch_elevated_opt_rec(&backend).await;
    if let OptimizationAction::Command {
        ref mut requires_elevation,
        ..
    } = opt_rec.action
    {
        *requires_elevation = Some(sudo_plan.clone());
    }
    state.elevation_modal = Some(ElevationModal::for_optimization(
        opt_rec.clone(),
        sudo_plan.clone(),
        true,
    ));
    state.apply_action(Action::ToggleElevationMode);
    let opt_tty_eff = state.apply_action(Action::ExecuteElevation);
    assert!(
        matches!(
            opt_tty_eff.as_slice(),
            [TuiEffect::RunElevatedCore(CoreCommand::ApplyOptimization {
                credential: ElevationCredential::NativePrompt,
                ..
            })]
        ),
        "Optimize with requires_tty=true must suspend TTY via RunElevatedCore, got {opt_tty_eff:?}"
    );

    // 2. Optimize with requires_tty=false (e.g. pkexec) continues to dispatch via DispatchCore
    let mut pkexec_profile = backend.profile();
    pkexec_profile.privilege = PrivilegeLevel::User;
    pkexec_profile.elevation_tools = vec![ElevationTool::Pkexec];
    let pkexec_plan =
        ElevationPlan::for_command(&pkexec_profile, "fstrim", &["-av"], "Run fstrim").unwrap();
    assert!(!pkexec_plan.requires_tty);
    if let OptimizationAction::Command {
        ref mut requires_elevation,
        ..
    } = opt_rec.action
    {
        *requires_elevation = Some(pkexec_plan.clone());
    }
    state.elevation_modal = Some(ElevationModal::for_optimization(
        opt_rec,
        pkexec_plan.clone(),
        true,
    ));
    state.apply_action(Action::ToggleElevationMode);
    let opt_non_tty_eff = state.apply_action(Action::ExecuteElevation);
    assert!(matches!(
        opt_non_tty_eff.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            credential: ElevationCredential::NativePrompt,
            ..
        })]
    ));

    // 3. Multi-item CleanBatch with requires_tty=true MUST route through RunElevatedCore (suspended TTY)
    let normal_item = CleanItem {
        id: "sys.normal".to_string(),
        cleaner_id: "system.common".to_string(),
        label: "Normal Item".to_string(),
        path: PathBuf::from("/tmp/normal"),
        allowed_root: None,
        size_bytes: 1024,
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
    let locked_sudo_item = CleanItem {
        id: "sys.sudo_locked".to_string(),
        cleaner_id: "system.journal".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: Some(
            ElevationPlan::for_command(&sudo_profile, "journalctl", &["--vacuum-time=7d"], "Vac")
                .unwrap(),
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    state.elevation_modal = Some(ElevationModal::for_batch(
        vec![normal_item, locked_sudo_item],
        broomie_core::DeletionMode::Trash,
        true,
    ));
    state.apply_action(Action::ToggleElevationMode);
    let batch_tty_eff = state.apply_action(Action::ExecuteElevation);
    assert!(
        matches!(
            batch_tty_eff.as_slice(),
            [TuiEffect::RunElevatedCore(
                CoreCommand::CleanItemsElevated {
                    credential: ElevationCredential::NativePrompt,
                    ..
                }
            )]
        ),
        "Multi-item CleanBatch with requires_tty=true must suspend TTY via RunElevatedCore, got {batch_tty_eff:?}"
    );
}

#[tokio::test]
async fn core_error_resets_is_busy_pending_flags_and_recovery_progress() {
    use broomie_core::CoreEvent;
    use broomie_core::recovery::{DiskImageProgress, RecoveryScanProgress};

    let (_backend, mut state) = populated_mock_state().await;
    state.is_busy = true;
    state.busy_label = Some("Scanning...".to_string());
    state.recovery_pending_export = true;
    state.recovery_scan_progress = Some(RecoveryScanProgress {
        phase: "carving".to_string(),
        bytes_scanned: 512,
        total_bytes: 1024,
        candidates_found: 1,
        bad_sector_ranges: 0,
    });
    state.recovery_image_progress = Some(DiskImageProgress {
        bytes_done: 512,
        total_bytes: 1024,
        bytes_unreadable: 0,
        current_offset: 512,
    });

    state.apply_event(CoreEvent::Error("backend failure".to_string()));

    assert!(!state.is_busy);
    assert!(state.busy_label.is_none());
    assert!(!state.recovery_pending_export);
    assert!(state.recovery_scan_progress.is_none());
    assert!(state.recovery_image_progress.is_none());
}

async fn fetch_elevated_opt_rec(
    backend: &Arc<dyn CoreBackend>,
) -> broomie_core::OptimizationRecommendation {
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(CoreCommand::ScanOptimizations, tx, CancellationToken::new())
        .await
        .unwrap();
    while let Some(evt) = rx.recv().await {
        if let broomie_core::CoreEvent::OptimizationsReady(report) = evt {
            return report
                .recommendations
                .into_iter()
                .find(|r| {
                    matches!(
                        r.action,
                        broomie_core::OptimizationAction::Command {
                            requires_elevation: Some(_),
                            ..
                        }
                    )
                })
                .unwrap();
        }
    }
    panic!("expected elevated optimization recommendation in MockCoreBackend");
}

#[tokio::test]
async fn recovery_candidate_upsert_o1_dedup_and_single_copy_completed() {
    use broomie_core::CoreEvent;
    use broomie_core::recovery::{
        Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryScanSummary,
        RecoverySourceKind, RecoveryTier, RecoveryTimestamps, ScanMode, ValidationLevel,
    };

    let (_backend, mut state) = populated_mock_state().await;
    state.clear_recovery_candidates();

    let make = |id: u64, name: &str| RecoveryCandidate {
        id,
        tier: RecoveryTier::RawCarving,
        category: MediaCategory::Image,
        kind: "png".to_string(),
        extension: "png".to_string(),
        original_name: Some(name.to_string()),
        virtual_path: Some(format!("/{name}")),
        offset: id * 512,
        extents: vec![Extent {
            offset: id * 512,
            length: 256,
        }],
        size_bytes: 256,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };

    state.apply_event(CoreEvent::RecoveryCandidateFound {
        session_id: "tui-s1".to_string(),
        candidate: Box::new(make(1, "img1.png")),
    });
    state.apply_event(CoreEvent::RecoveryCandidateFound {
        session_id: "tui-s1".to_string(),
        candidate: Box::new(make(2, "img2.png")),
    });
    state.apply_event(CoreEvent::RecoveryCandidateFound {
        session_id: "tui-s1".to_string(),
        candidate: Box::new(make(1, "img1_updated.png")),
    });

    assert_eq!(state.recovery_candidates.len(), 2);
    assert_eq!(
        state.recovery_candidates[0].original_name.as_deref(),
        Some("img1_updated.png")
    );

    state.apply_event(CoreEvent::RecoveryScanCompleted {
        session_id: "tui-s1".to_string(),
        summary: Box::new(RecoveryScanSummary {
            source_path: PathBuf::from("/dev/loop2"),
            source_kind: RecoverySourceKind::Volume,
            filesystem: "ext4".to_string(),
            mode: ScanMode::UnusedOnly,
            total_bytes: 4096,
            bytes_scanned: 4096,
            candidates: vec![make(1, "img1_final.png"), make(2, "img2_final.png")],
            virtual_tree: None,
            bad_ranges: Vec::new(),
            warnings: Vec::new(),
            cancelled: false,
        }),
        virtual_tree: Vec::new(),
    });

    assert_eq!(state.recovery_candidates.len(), 2);
    assert!(
        state
            .recovery_scan_summary
            .as_ref()
            .is_some_and(|s| s.candidates.is_empty()),
        "RecoveryScanCompleted must move candidates without keeping a duplicate copy"
    );
}

#[tokio::test]
async fn dirty_flagged_clamp_selections_skips_clean_and_background_ticks() {
    use broomie_core::CoreEvent;

    let (_backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Dashboard;
    state.selection_dirty = false;
    let runs_before = state.selection_clamp_runs;

    // Clean state: clamp_selections() must be an immediate no-op
    state.clamp_selections();
    assert_eq!(state.selection_clamp_runs, runs_before);

    // 2s ResourceTick while on Dashboard marks dirty without clamping all 11 tabs
    let res_snap = state.resources.clone().unwrap();
    state.monitor_selected = 999;
    state.apply_event(CoreEvent::ResourceTick(Box::new(res_snap)));
    assert!(state.selection_dirty);
    assert_eq!(state.selection_clamp_runs, runs_before);

    // Switching to Monitor flushes dirty clamp once and clears selection_dirty
    state.apply_action(Action::SelectTab(TabId::Monitor));
    assert!(!state.selection_dirty);
    assert_eq!(state.selection_clamp_runs, runs_before + 1);
    let proc_len = state.filtered_top_processes().len();
    assert!(state.monitor_selected < proc_len.max(1));
}

#[tokio::test]
async fn idle_tui_poll_interval_drops_when_idle() {
    use broomie_tui::app::{StatusLevel, tui_ui_tick_interval};
    use std::time::Duration;

    let (_backend, mut state) = populated_mock_state().await;
    state.is_busy = false;
    state.dismiss_toasts();
    assert!(
        tui_ui_tick_interval(&state) >= Duration::from_millis(500),
        "idle poll interval must relax to >=500ms"
    );

    state.is_busy = true;
    assert_eq!(tui_ui_tick_interval(&state), Duration::from_millis(150));

    state.is_busy = false;
    state.push_toast(StatusLevel::Info, "test", "hello");
    assert_eq!(tui_ui_tick_interval(&state), Duration::from_millis(750));
}

#[tokio::test]
async fn v0_3_0_recovery_smart_gate_and_predictive_smart_monitor() {
    use broomie_core::monitor::{
        SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartTrendDelta,
    };
    use broomie_core::recovery::{DriveEntry, EncryptionStatus, PartitionScheme};

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // 1. allow_failing_drive defaults to false
    assert!(!state.recovery_allow_failing_drive);
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_drives = vec![DriveEntry {
        id: "sda".to_string(),
        name: "Failing Drive".to_string(),
        device_path: PathBuf::from("/dev/sda"),
        mount_points: vec![PathBuf::from("/mnt/data")],
        total_bytes: 512 * 1024 * 1024,
        sector_size: 512,
        filesystem: Some("ext4".to_string()),
        removable: false,
        is_ssd: Some(false),
        is_system_volume: false,
        encryption: EncryptionStatus::Unencrypted,
        scheme: PartitionScheme::Gpt,
    }];
    state.recovery_drive_selected = 0;

    let scan_eff = state.apply_action(Action::TriggerScan);
    assert!(scan_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
            allow_failing_drive: false,
            ..
        })
    )));

    // 2. S.M.A.R.T. failing-drive gate error opens ConfirmModal & stores inspectable reason
    state.apply_event(CoreEvent::Error(
        "S.M.A.R.T. safety gate blocked direct recovery scan on failing drive `/dev/sda` (ATA ID 5 Reallocated_Sector_Ct = 42). Create a sector-by-sector .img disk image first (CreateDiskImage), or re-run with explicit override (`allow_failing_drive = true`).".to_string(),
    ));
    assert!(state.recovery_blocked_drive_reason.is_some());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryOverrideFailingDrive { source_path }) if source_path == &PathBuf::from("/dev/sda")
    ));

    // Cancel keeps allow_failing_drive=false and surfaces block explanation + image-first CTA
    state.apply_action(Action::Cancel);
    assert!(!state.recovery_allow_failing_drive);
    let (_buf_blocked, txt_blocked) = draw_to_string(&mut state, 145, 40);
    assert!(txt_blocked.contains("Deep scan blocked: S.M.A.R.T. indicates this drive is failing"));
    assert!(txt_blocked.contains("Create Disk Image First"));
    assert!(txt_blocked.contains("Proceed Anyway (Unsafe Override)"));

    // Explicit override toggle (`F`) opens ConfirmModal and confirming dispatches allow_failing_drive=true
    let toggle_act = map_key_event(
        KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(toggle_act, Action::RecoveryToggleAllowFailingDrive);
    state.apply_action(toggle_act);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryOverrideFailingDrive { .. })
    ));
    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(state.recovery_allow_failing_drive);
    assert!(confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
            allow_failing_drive: true,
            ..
        })
    )));
    // Toggling F again disables override without a modal
    state.apply_action(Action::RecoveryToggleAllowFailingDrive);
    assert!(!state.recovery_allow_failing_drive);

    // 3. Monitor entry stays lazy on Overview; selecting Hardware subview or refreshing dispatches SamplePredictiveSmart.
    let enter_mon = state.apply_action(Action::SelectTab(TabId::Monitor));
    assert!(!enter_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart)
    )));
    let enter_hw = state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    assert!(enter_hw.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart)
    )));
    let refresh_mon = state.apply_action(Action::TriggerScan);
    assert!(refresh_mon.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart)
    )));
    for eff in enter_mon.into_iter().chain(enter_hw) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Overview));
    assert_eq!(state.predictive_smart_reports.len(), 2);

    // Inject Healthy, Warning, and Failing predictive reports with Backblaze sector counts
    state.apply_event(CoreEvent::PredictiveSmartReady {
        reports: vec![
            SmartPredictiveReport {
                device_id: "/dev/sdb".to_string(),
                model: "Seagate IronWolf".to_string(),
                protocol: SmartProtocol::Sata,
                grade: SmartHealthGrade::Failing,
                temperature_c: Some(54),
                wear_percent: None,
                power_on_hours: None,
                data_units_written_tb: None,
                reallocated_sectors: Some(12),
                reported_uncorrect: Some(4),
                command_timeouts: Some(2),
                pending_sectors: Some(5),
                uncorrectable_sectors: Some(3),
                nvme_critical_warning: None,
                nvme_available_spare: None,
                nvme_media_errors: None,
                reasons: vec!["ATA ID 198 Offline_Uncorrectable = 3".to_string()],
                recommend_image_first: true,
            },
            SmartPredictiveReport {
                device_id: "/dev/sda".to_string(),
                model: "WD Red".to_string(),
                protocol: SmartProtocol::Sata,
                grade: SmartHealthGrade::Warning,
                temperature_c: Some(40),
                wear_percent: None,
                power_on_hours: None,
                data_units_written_tb: None,
                reallocated_sectors: Some(2),
                reported_uncorrect: Some(0),
                command_timeouts: Some(0),
                pending_sectors: Some(0),
                uncorrectable_sectors: Some(0),
                nvme_critical_warning: None,
                nvme_available_spare: None,
                nvme_media_errors: None,
                reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 2".to_string()],
                recommend_image_first: false,
            },
            SmartPredictiveReport {
                device_id: "/dev/nvme0n1".to_string(),
                model: "Samsung 990".to_string(),
                protocol: SmartProtocol::Nvme,
                grade: SmartHealthGrade::Healthy,
                temperature_c: Some(38),
                wear_percent: Some(3),
                power_on_hours: None,
                data_units_written_tb: None,
                reallocated_sectors: None,
                reported_uncorrect: None,
                command_timeouts: None,
                pending_sectors: None,
                uncorrectable_sectors: None,
                nvme_critical_warning: Some(0),
                nvme_available_spare: Some(100),
                nvme_media_errors: Some(0),
                reasons: Vec::new(),
                recommend_image_first: false,
            },
        ],
        trends: vec![
            SmartTrendDelta {
                reallocated_delta: 4,
                pending_delta: 2,
                uncorrectable_delta: 1,
                nvme_media_errors_delta: 0,
                worsening: true,
                summary: "Worsening: reallocated +4, pending +2".to_string(),
            },
            SmartTrendDelta {
                reallocated_delta: 0,
                pending_delta: 0,
                uncorrectable_delta: 0,
                nvme_media_errors_delta: 0,
                worsening: false,
                summary: "Stable".to_string(),
            },
            SmartTrendDelta {
                reallocated_delta: 0,
                pending_delta: 0,
                uncorrectable_delta: 0,
                nvme_media_errors_delta: 0,
                worsening: false,
                summary: "Stable".to_string(),
            },
        ],
    });

    // Wide Monitor + Compact w-focus Inspector in EN and VI
    state.language = Language::En;
    let (_buf_wide, txt_wide) = draw_to_string(&mut state, 140, 40);
    assert!(txt_wide.contains("Failing"));
    assert!(txt_wide.contains("Create Disk Image First"));
    assert!(txt_wide.contains("Realloc:12"));

    state.focus_pane = broomie_tui::FocusPane::Inspector;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.inspector_scroll = 0;
        let (_buf_cmp, txt_cmp) = draw_to_string(&mut state, 80, 24);
        let (_buf_cmp2, mut txt_scroll) = draw_to_string(&mut state, 80, 36);
        txt_scroll.push_str(&txt_cmp);
        assert!(txt_scroll.contains("Realloc:12") && txt_scroll.contains("Pend:5"));
        assert!(txt_scroll.contains("OffUncorr:3"));
        match lang {
            Language::En => {
                assert!(txt_scroll.contains("Predictive S.M.A.R.T. Disk Health"));
                assert!(txt_scroll.contains("Failing"));
                assert!(txt_scroll.contains("Warning"));
                assert!(txt_scroll.contains("Healthy"));
                assert!(txt_scroll.contains("Create Disk Image First"));
            }
            Language::Vi => {
                assert!(txt_scroll.contains("Dự báo sức khỏe ổ đĩa S.M.A.R.T."));
                assert!(txt_scroll.contains("Sắp hỏng"));
                assert!(txt_scroll.contains("Cảnh báo"));
                assert!(txt_scroll.contains("Tốt"));
                assert!(txt_scroll.contains("Tạo ảnh đĩa trước"));
            }
            _ => unreachable!(),
        }
        assert!(!txt_scroll.contains("SmartPredictiveReport"));
        assert!(!txt_scroll.contains("SmartHealthGrade::"));
    }
}

#[tokio::test]
async fn v0_3_0_zero_loss_dedupe_reflink_hardlink_flow() {
    use broomie_core::analyzer::DedupeAction;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Duplicates;
    state.media_dupe_mode = false;
    state.disk_selected = 0;

    // 1. Reflink keybinding (`f`) opens ConfirmModal without shared-inode warning
    let reflink_act = map_key_event(
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(reflink_act, Action::DedupeZeroLossReflink);
    let pre_eff = state.apply_action(reflink_act);
    assert!(pre_eff.is_empty());
    let modal_ref = state.confirm_modal.as_ref().expect("Reflink ConfirmModal");
    assert!(matches!(
        modal_ref.action,
        ConfirmAction::DeduplicateZeroLoss {
            action: DedupeAction::Reflink,
            ..
        }
    ));
    let eff_ref = state.apply_action(Action::Confirm);
    assert!(eff_ref.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DeduplicateGroupZeroLoss {
            action: DedupeAction::Reflink,
            dry_run: false,
            ..
        })
    )));
    for eff in eff_ref {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_zero_loss_dedupe.is_some());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Reclaimed via Zero-Loss Deduplication"))
    );

    // 2. Hardlink keybinding (`H`) opens ConfirmModal with explicit shared-inode warning
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::FindDuplicates {
            root: backend.paths().home,
            min_size_bytes: 1024,
            include_empty_broken: true,
        },
    )
    .await;
    state.dismiss_toasts();
    state.disk_selected = 0;
    let hardlink_act = map_key_event(
        KeyEvent::new(KeyCode::Char('H'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(hardlink_act, Action::DedupeZeroLossHardlink);
    state.apply_action(hardlink_act);
    let modal_hl = state.confirm_modal.as_ref().expect("Hardlink ConfirmModal");
    assert!(modal_hl.message.contains("share the same inode"));
    assert!(matches!(
        modal_hl.action,
        ConfirmAction::DeduplicateZeroLoss {
            action: DedupeAction::Hardlink,
            ..
        }
    ));
    let eff_hl = state.apply_action(Action::Confirm);
    for eff in eff_hl {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert_eq!(
        state.last_zero_loss_dedupe.as_ref().map(|r| r.action),
        Some(DedupeAction::Hardlink)
    );
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Reclaimed via Zero-Loss Deduplication"))
    );
}

#[tokio::test]
async fn v0_3_0_cloud_storage_summary_and_dehydrate_flow() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // Entering Cleaner dispatches ScanCloudStorage
    let enter_eff = state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert!(
        enter_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage)))
    );
    for eff in enter_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.cloud_storage.is_some());

    // Render Cleaner & Disk with Cloud Storage summary badge
    let (_buf_cln, txt_cln) = draw_to_string(&mut state, 145, 40);
    assert!(txt_cln.contains("Cloud Storage & Local Cache"));
    assert!(txt_cln.contains("820 placeholders"));

    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    let (_buf_dsk, txt_dsk) = draw_to_string(&mut state, 145, 40);
    assert!(txt_dsk.contains("Cloud Storage & Local Cache"));
    assert!(txt_dsk.contains("820 placeholders"));

    // Dehydrate CleanMethod::CloudDehydrate item via Cleaner confirm & clean flow
    state.active_tab = TabId::Cleaner;
    let cloud_item = CleanItem {
        id: "system.cloud_dehydrate:video.mov".to_string(),
        cleaner_id: "system.cloud_dehydrate".to_string(),
        label: "iCloud Drive: video.mov".to_string(),
        path: backend.paths().home.join("Dropbox/video.mov"),
        allowed_root: Some(backend.paths().home.join("Dropbox")),
        size_bytes: 50 * 1024 * 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CloudDehydrate,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    state
        .scan_summary
        .as_mut()
        .unwrap()
        .items
        .push(cloud_item.clone());
    state.selected_item_ids.clear();
    state.selected_item_ids.insert(cloud_item.id.clone());

    state.apply_action(Action::TriggerClean);
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("Dehydrate ConfirmModal");
    assert_eq!(modal.title, "Dehydrate Local Files");
    assert!(modal.message.contains("Dehydrate 1 local cloud file"));
    let eff = state.apply_action(Action::Confirm);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { items })
            if items.len() == 1 && matches!(items[0].method, CleanMethod::CloudDehydrate)
    )));
    state.apply_event(CoreEvent::ActiveCleanBlockers(
        broomie_core::ActiveCleanBlockersReport::default(),
    ));
    assert!(matches!(
        state.locksmith_retry_command.take(),
        Some(CoreCommand::CleanItems { items, .. })
            if items.len() == 1 && matches!(items[0].method, CleanMethod::CloudDehydrate)
    ));
    state.apply_event(CoreEvent::CleanCompleted(broomie_core::CleanSummary {
        session_id: "s-cloud".to_string(),
        mode: broomie_core::DeletionMode::Trash,
        freed_bytes: 50 * 1024 * 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![broomie_core::CleanItemOutcome {
            item_id: cloud_item.id.clone(),
            path: cloud_item.path.clone(),
            size_bytes: cloud_item.size_bytes,
            outcome: "Dehydrated".to_string(),
            error: None,
        }],
    }));
    assert!(!state.selected_item_ids.contains(&cloud_item.id));
}

#[tokio::test]
async fn v0_3_0_disk_snapshots_temporal_diff_and_ncdu_export() {
    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;

    // `n` saves snapshot, `D` diffs snapshots, `E` exports ncdu JSON
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            &state
        ),
        Action::SaveDiskSnapshot
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('D'), KeyModifiers::SHIFT),
            &state
        ),
        Action::DiffDiskSnapshots
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('E'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ExportDiskSnapshotNcdu
    );

    for _ in 0..2 {
        let eff = state.apply_action(Action::SaveDiskSnapshot);
        for e in eff {
            if let TuiEffect::DispatchCore(cmd) = e {
                dispatch_into_state(&backend, &mut state, cmd).await;
            }
        }
    }
    assert_eq!(state.disk_snapshots.len(), 2);

    let list_eff = state.apply_action(Action::ListDiskSnapshots);
    for e in list_eff {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.disk_snapshots.len() >= 2);

    // Inject a rich DiskSnapshotDiff with both grew and shrunk deltas and verify rendering
    let diff_eff = state.apply_action(Action::DiffDiskSnapshots);
    for e in diff_eff {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    state.apply_event(CoreEvent::DiskSnapshotDiffReady(Box::new(
        broomie_core::analyzer::DiskSnapshotDiff {
            before_total_bytes: 100 * 1024 * 1024,
            after_total_bytes: 140 * 1024 * 1024,
            net_delta_bytes: 40 * 1024 * 1024,
            top_grew: vec![broomie_core::analyzer::DiskPathDelta {
                relative_path: "target/debug".to_string(),
                path: PathBuf::from("/home/tester/target/debug"),
                before_bytes: 10 * 1024 * 1024,
                after_bytes: 60 * 1024 * 1024,
                delta_bytes: 50 * 1024 * 1024,
                is_dir: true,
            }],
            top_shrunk: vec![broomie_core::analyzer::DiskPathDelta {
                relative_path: "Downloads/old.iso".to_string(),
                path: PathBuf::from("/home/tester/Downloads/old.iso"),
                before_bytes: 20 * 1024 * 1024,
                after_bytes: 10 * 1024 * 1024,
                delta_bytes: -10 * 1024 * 1024,
                is_dir: false,
            }],
            added_paths: Vec::new(),
            removed_paths: Vec::new(),
        },
    )));

    let exp_eff = state.apply_action(Action::ExportDiskSnapshotNcdu);
    for e in exp_eff {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_disk_snapshot_export.is_some());

    // Dismiss the 3 floating toasts pushed by Save/Diff/Export so they do not occlude
    // the bottom-right rows of the inspector pane (especially on Windows with longer temp paths).
    state.dismiss_toasts();
    state.focus_pane = broomie_tui::FocusPane::Inspector;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.inspector_scroll = 0;
        let (_buf_top, mut txt) = draw_to_string(&mut state, 150, 42);
        for _ in 0..8 {
            let prev = state.inspector_scroll;
            for _ in 0..8 {
                state.apply_action(Action::MoveDown);
            }
            let (_buf_page, page_txt) = draw_to_string(&mut state, 150, 42);
            txt.push_str(&page_txt);
            if state.inspector_scroll == prev {
                break;
            }
        }
        assert!(txt.contains("target/debug"));
        assert!(txt.contains("Downloads/old.iso"));
        match lang {
            Language::En => {
                assert!(txt.contains("Saved Disk Snapshots"));
                assert!(txt.contains("Compare Snapshots"));
                assert!(txt.contains("Grew"));
                assert!(txt.contains("Shrunk"));
            }
            Language::Vi => {
                assert!(txt.contains("Các mốc ổ đĩa đã lưu"));
                assert!(txt.contains("So sánh mốc dung lượng"));
                assert!(txt.contains("Tăng"));
                assert!(txt.contains("Giảm"));
            }
            _ => unreachable!(),
        }
    }

    // DiskSnapshotDeleted removes snapshot from list
    let del_id = state.disk_snapshots[0].id.clone();
    state.apply_event(CoreEvent::DiskSnapshotDeleted {
        id: del_id.clone(),
        deleted: true,
    });
    assert!(!state.disk_snapshots.iter().any(|s| s.id == del_id));
}

#[tokio::test]
async fn v0_3_0_tools_factory_reset_forced_uninstall_and_sentinel_leftovers() {
    use broomie_core::storage::SentinelEventRecord;

    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;
    state.tools_selected = state
        .filtered_installed_apps()
        .iter()
        .position(|a| a.install_path.is_some())
        .unwrap_or(0);

    // 1. AppFactoryReset (`f`) -> ScanAppFactoryReset -> ConfirmModal -> CleanItems Trash
    let reset_act = map_key_event(
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(reset_act, Action::AppFactoryReset);
    let eff_scan = state.apply_action(reset_act);
    assert!(eff_scan.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanAppFactoryReset { .. })
    )));
    for e in eff_scan {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanFactoryResetItems { items, .. }) if !items.is_empty()
    ));
    let eff_clean = state.apply_action(Action::Confirm);
    assert!(eff_clean.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems {
            mode: broomie_core::DeletionMode::Trash,
            ..
        })
    )));

    // 2. ForcedUninstall (`x`) -> ScanForcedUninstall -> ConfirmModal -> CleanItems Trash
    let forced_act = map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(forced_act, Action::ForcedUninstall);
    let eff_forced = state.apply_action(forced_act);
    assert!(eff_forced.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanForcedUninstall { .. })
    )));
    for e in eff_forced {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanForcedUninstallItems { items, .. }) if !items.is_empty()
    ));
    let eff_forced_clean = state.apply_action(Action::Confirm);
    assert!(eff_forced_clean.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems {
            mode: broomie_core::DeletionMode::Trash,
            ..
        })
    )));

    // 3. Junk Radar -> Sentinel (`CleanSentinelLeftovers` -> BuildSentinelLeftoverItems -> ConfirmModal -> CleanItems Trash)
    state.apply_action(Action::SelectTab(TabId::JunkRadar));
    state.radar_subview = RadarSubView::Sentinel;
    state.radar_selected = 0;
    // Populate deterministic sentinel event from MockCoreBackend (or explicit event)
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ListSentinelEvents { limit: 10 },
    )
    .await;
    if state.sentinel_events.is_empty() {
        state.apply_event(CoreEvent::SentinelEventsReady(vec![SentinelEventRecord {
            id: Some(1),
            captured_at: Utc::now(),
            app_name: "Slack".to_string(),
            trigger_path: "/home/tester/.local/share/applications/slack.desktop".to_string(),
            event_kind: "app_removed".to_string(),
            remnant_count: 2,
            remnant_bytes: 16 * 1024 * 1024,
            detail_json: r#"{"remnants":[{"path":"/home/tester/.config/Slack","size_bytes":16777216,"kind":"Config"}]}"#.to_string(),
            acknowledged: false,
        }]));
    }
    let sentinel_act = map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(sentinel_act, Action::CleanSentinelLeftovers);
    let eff_build = state.apply_action(sentinel_act);
    assert!(eff_build.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::BuildSentinelLeftoverItems { .. })
    )));
    for e in eff_build {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanSentinelLeftovers { items, .. }) if !items.is_empty()
    ));
    let eff_sent_clean = state.apply_action(Action::Confirm);
    assert!(eff_sent_clean.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems {
            mode: broomie_core::DeletionMode::Trash,
            ..
        })
    )));

    // Render Sentinel subview in EN and VI without debug leaks
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let (_buf, txt) = draw_to_string(&mut state, 145, 40);
        assert!(!txt.contains("SentinelStatus"));
        assert!(!txt.contains("SentinelEventRecord"));
        match lang {
            Language::En => assert!(txt.contains("Clean Leftover Files")),
            Language::Vi => assert!(txt.contains("Dọn dẹp tệp còn sót lại")),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn v0_3_0_browser_domain_storage_and_extensions_rendering() {
    let (backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    let enter_cln = state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert!(enter_cln.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage)
    )));
    for e in enter_cln {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.browser_domains.is_empty());

    let enter_tools = state.apply_action(Action::SelectTab(TabId::Apps));
    assert!(enter_tools.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions)
    )));
    for e in enter_tools {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(!state.browser_extensions.is_empty());

    // Render Cleaner Inspector (Domain Storage) & Tools Inspector (Extensions + Domain Storage) in EN & VI
    state.active_tab = TabId::Cleaner;
    state.focus_pane = broomie_tui::FocusPane::Inspector;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.inspector_scroll = 0;
        let (_buf_top, txt_top) = draw_to_string(&mut state, 145, 42);
        for _ in 0..10 {
            state.apply_action(Action::MoveDown);
        }
        let (_buf_bot, mut txt) = draw_to_string(&mut state, 145, 42);
        txt.push_str(&txt_top);
        assert!(txt.contains("github.com"));
        assert!(txt.contains("tracker.example.com"));
        match lang {
            Language::En => {
                assert!(txt.contains("Domain Storage Inspector"));
                assert!(txt.contains("Login Cookie Allowlist"));
            }
            Language::Vi => {
                assert!(txt.contains("Kiểm tra lưu trữ theo tên miền"));
                assert!(txt.contains("Danh sách giữ lại cookie đăng nhập"));
            }
            _ => unreachable!(),
        }
        assert!(!txt.contains("DomainStorageEntry"));
    }

    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;
    state.focus_pane = broomie_tui::FocusPane::Inspector;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.inspector_scroll = 0;
        let (_buf_top, txt_top) = draw_to_string(&mut state, 145, 42);
        for _ in 0..20 {
            state.apply_action(Action::MoveDown);
        }
        let (_buf_bot, mut txt) = draw_to_string(&mut state, 145, 42);
        txt.push_str(&txt_top);
        assert!(txt.contains("uBlock Origin"));
        assert!(txt.contains("webRequest"));
        match lang {
            Language::En => {
                assert!(txt.contains("Browser Extensions"));
                assert!(txt.contains("High-Risk Permissions"));
            }
            Language::Vi => {
                assert!(txt.contains("Tiện ích trình duyệt"));
                assert!(txt.contains("Quyền rủi ro cao"));
            }
            _ => unreachable!(),
        }
        assert!(!txt.contains("BrowserExtensionInfo"));
    }
}

#[tokio::test]
async fn v0_4_0_dev_caches_ai_models_agent_storage_git_hygiene_and_dev_infra() {
    let (backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    assert_eq!(state.dev_subview, DevSubView::Caches);

    // 0. Cycle to Docker & Containers -> auto-dispatches ScanDevInfra
    let eff_docker = state.apply_action(Action::MoveRight);
    assert_eq!(state.dev_subview, DevSubView::Docker);
    assert!(
        eff_docker
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)))
    );
    for e in eff_docker {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf_d, docker_txt) = draw_to_string(&mut state, 145, 42);
    assert!(docker_txt.contains("Docker & Containers"));

    // 1. Cycle to AiModels -> auto-dispatches ScanAiModels
    let eff_ai = state.apply_action(Action::MoveRight);
    assert_eq!(state.dev_subview, DevSubView::AiModels);
    assert!(
        eff_ai
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanAiModels)))
    );
    for e in eff_ai {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf, ai_txt) = draw_to_string(&mut state, 145, 42);
    assert!(ai_txt.contains("Local AI & LLM Models"));
    assert!(ai_txt.contains("Deduplicate via CoW Reflink"));
    assert!(ai_txt.contains("llama3.2:3b"));

    // Press `f` on duplicate cluster -> ConfirmModal -> DeduplicateGroupZeroLoss(Reflink)
    let dedupe_eff = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
        &state,
    ));
    assert!(dedupe_eff.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DedupeAiModelsReflink { .. })
    ));
    let confirmed_dedupe = state.apply_action(Action::Confirm);
    assert!(confirmed_dedupe.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DeduplicateGroupZeroLoss {
            action: broomie_core::analyzer::DedupeAction::Reflink,
            dry_run: false,
            ..
        })
    )));

    // 2. Cycle to AgentStorage -> dispatches ScanAgentStorage, toggle, clean confirm
    let eff_ag = state.apply_action(Action::MoveRight);
    assert_eq!(state.dev_subview, DevSubView::AgentStorage);
    for e in eff_ag {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf, ag_txt) = draw_to_string(&mut state, 145, 42);
    assert!(ag_txt.contains("Coding Agent Data & Storage"));
    assert!(ag_txt.contains("Cursor"));
    assert!(ag_txt.contains("Claude Code"));
    // Provide a concrete stale transcript `.jsonl` path inside `.claude/projects/<project>/`
    // matching `ProtectedTargetException::ClaudeStaleTranscript` safety enforcement.
    if let Some(report) = &mut state.agent_storage {
        for entry in &mut report.entries {
            if entry.id == "agent.claude:transcripts" {
                entry.path = state
                    .paths
                    .home
                    .join(".claude/projects/sample-proj/stale-session.jsonl");
            }
        }
    }
    state.apply_action(Action::SelectSafe);
    state.apply_action(Action::TriggerClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanAgentStorage { .. })
    ));
    state.apply_action(Action::Cancel);

    // 3. Cycle to GitHygiene -> dispatches ScanGitHygiene, dirty guard & orphan clean
    let eff_git = state.apply_action(Action::MoveRight);
    assert_eq!(state.dev_subview, DevSubView::GitHygiene);
    for e in eff_git {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf, git_txt) = draw_to_string(&mut state, 145, 42);
    assert!(git_txt.contains("Git Worktrees & Repository Hygiene"));
    assert!(git_txt.contains("agent-wt-1"));
    assert!(git_txt.contains("[DIRTY]"));
    // Row 0 is orphaned prunable worktree -> opens CleanGitWorktrees modal
    state.apply_action(Action::TriggerClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanGitWorktrees { .. })
    ));
    state.apply_action(Action::Cancel);
    // Row 1 is dirty repo -> blocked by dirty guard
    state.apply_action(Action::MoveDown);
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_none());
    assert!(
        state
            .status_banner
            .as_ref()
            .unwrap()
            .message
            .contains("dirty worktree")
    );

    // 4. Cycle to DevInfra -> dispatches ScanDevInfra & renders Xcode/Android/CAS/Docker/VM
    let eff_inf = state.apply_action(Action::MoveRight);
    assert_eq!(state.dev_subview, DevSubView::DevInfra);
    for e in eff_inf {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf, inf_txt) = draw_to_string(&mut state, 145, 42);
    assert!(inf_txt.contains("Xcode DerivedData"));
    assert!(inf_txt.contains("Gradle Build & Dependency Caches"));
    assert!(inf_txt.contains("pnpm Content-Addressable Store"));
    assert!(inf_txt.contains("Docker Desktop VM Disk"));
}

#[tokio::test]
async fn v0_4_0_tools_persistence_toggle_vt_secrets_and_privacy() {
    let mock = MockCoreBackend::new();
    let mut cfg = mock.config();
    cfg.virustotal_api_key = None;
    let backend: Arc<dyn CoreBackend> = Arc::new(mock);
    let backend_no_vt = backend.clone();
    let mut state = AppState::new(
        backend_no_vt.profile(),
        backend_no_vt.config(),
        backend_no_vt.paths(),
        Some(TabId::Apps),
    );
    state.config.ui_mode = broomie_core::UiMode::Power;
    assert!(state.persistence_hide_verified_os);

    // Enter Persistence subview -> dispatches AuditPersistence { hide_verified_os: true }
    state.tools_subview = ToolsSubView::Extensions;
    let eff_p = state.apply_action(Action::MoveRight);
    assert_eq!(state.tools_subview, ToolsSubView::Persistence);
    assert!(eff_p.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
            hide_verified_os: true
        })
    )));
    for e in eff_p {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_no_vt, &mut state, cmd).await;
        }
    }
    let (_buf, p_hidden_txt) = draw_to_string(&mut state, 145, 42);
    assert!(p_hidden_txt.contains("custom-helper"));
    assert!(!p_hidden_txt.contains("ssh-agent.service"));

    // Toggle `v` -> hide_verified_os becomes false -> ssh-agent.service appears
    let toggle_action = map_key_event(
        KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(toggle_action, Action::TogglePersistenceHideVerifiedOs);
    let eff_toggle = state.apply_action(toggle_action);
    assert!(!state.persistence_hide_verified_os);
    for e in eff_toggle {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_no_vt, &mut state, cmd).await;
        }
    }
    let (_buf, p_all_txt) = draw_to_string(&mut state, 145, 42);
    assert!(p_all_txt.contains("ssh-agent.service"));
    assert!(p_all_txt.contains("custom-helper"));

    // VT lookup (`V`) without virustotal_api_key must NOT dispatch
    let vt_action = map_key_event(
        KeyEvent::new(KeyCode::Char('V'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(vt_action, Action::LookupVirusTotalHash);
    let eff_vt_blocked = state.apply_action(vt_action.clone());
    assert!(eff_vt_blocked.is_empty());

    // With opt-in key configured -> dispatches LookupVirusTotalHash and renders verdict
    cfg.virustotal_api_key = Some("vt-key-present".to_string());
    let backend_vt = backend;
    dispatch_into_state(
        &backend_vt,
        &mut state,
        CoreCommand::SaveConfig(Box::new(cfg.clone())),
    )
    .await;
    cfg.ui_mode = broomie_core::UiMode::Power;
    state.config = cfg;
    let eff_vt = state.apply_action(vt_action);
    for e in eff_vt {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_vt, &mut state, cmd).await;
        }
    }
    let (_buf, vt_txt) = draw_to_string(&mut state, 145, 42);
    assert!(vt_txt.contains("harmless=12"));

    // Secrets subview on Optimize: strictly redacted display + FixSshKeyPermissions ConfirmModal
    let _opt_eff = state.apply_action(Action::SelectTab(TabId::Optimize));
    let eff_sec = state.apply_action(Action::MoveRight);
    assert_eq!(state.tools_subview, ToolsSubView::Secrets);
    for e in eff_sec {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_vt, &mut state, cmd).await;
        }
    }
    let (_buf, sec_txt) = draw_to_string(&mut state, 145, 42);
    assert!(sec_txt.contains("Secrets are never printed"));
    assert!(sec_txt.contains("ghp_"));
    assert!(sec_txt.contains("****"));

    // Pressing `f` opens ConfirmModal for SSH key permissions without immediate dispatch
    let eff_ssh = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
        &state,
    ));
    assert!(eff_ssh.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::FixSshKeyPermissions { .. })
    ));
    let eff_ssh_confirmed = state.apply_action(Action::Confirm);
    assert!(eff_ssh_confirmed.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::FixSshKeyPermissions { dry_run: false, .. })
    )));
    for e in eff_ssh_confirmed {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_vt, &mut state, cmd).await;
        }
    }
    assert!(state.last_ssh_perm_fix.is_some());

    // Privacy Permissions subview + File Metadata Inspect/Scrub
    let eff_priv = state.apply_action(Action::MoveRight);
    assert_eq!(state.tools_subview, ToolsSubView::Privacy);
    for e in eff_priv {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend_vt, &mut state, cmd).await;
        }
    }
    dispatch_into_state(
        &backend_vt,
        &mut state,
        CoreCommand::InspectFileMetadata {
            path: backend_vt.paths().home.join("photo.jpg"),
        },
    )
    .await;
    let (_buf, priv_txt) = draw_to_string(&mut state, 145, 42);
    assert!(priv_txt.contains("Privacy Permissions Audit"));
    assert!(priv_txt.contains("GPS & Author Tags Detected"));

    let eff_scrub = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    ));
    assert!(eff_scrub.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ScrubFileMetadata { .. })
    ));
    let eff_scrub_confirmed = state.apply_action(Action::Confirm);
    assert!(eff_scrub_confirmed.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScrubFileMetadata { dry_run: false, .. })
    )));
}

#[tokio::test]
async fn v0_4_0_cleaner_os_traces_cleanup_plan_and_shred_nist_note() {
    let (backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert_eq!(state.cleaner_subview, CleanerSubView::Items);

    // 1. Generate verified CleanupPlan via `p`
    let plan_action = map_key_event(
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(plan_action, Action::GenerateCleanupPlan);
    let eff_plan = state.apply_action(plan_action);
    for e in eff_plan {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let plan = state
        .last_cleanup_plan
        .as_ref()
        .expect("CleanupPlan must be stored");
    assert!(verify_cleanup_plan(plan, None).is_ok());

    state.focus_pane = broomie_tui::FocusPane::Inspector;
    let (_buf, plan_txt) = draw_to_string(&mut state, 145, 42);
    assert!(plan_txt.contains("Maintenance Plan Preview"));
    assert!(plan_txt.contains("Plan Integrity Verified (SHA-256)"));

    // 2. Toggle Shred Mode via `m` -> probes volume sanitization + displays NIST SP 800-88 note
    state.focus_pane = broomie_tui::FocusPane::Master;
    let shred_action = map_key_event(
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(shred_action, Action::ToggleShredMode);
    let eff_shred = state.apply_action(shred_action);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Shred);
    assert!(eff_shred.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ProbeVolumeSanitization { .. })
    )));
    for e in eff_shred {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_volume_sanitization.is_some());
    let (_buf, shred_txt) = draw_to_string(&mut state, 145, 42);
    assert!(shred_txt.contains("on SSDs/APFS/CoW volumes, single-file shred"));

    // 3. Switch to OS Traces subview -> dispatches ScanOsTraces, protects audit-only shell history
    let eff_traces = state.apply_action(Action::MoveRight);
    assert_eq!(state.cleaner_subview, CleanerSubView::OsTraces);
    for e in eff_traces {
        if let TuiEffect::DispatchCore(cmd) = e {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_buf, traces_txt) = draw_to_string(&mut state, 145, 42);
    assert!(traces_txt.contains("recently-used.xbel"));
    assert!(traces_txt.contains(".zsh_history"));
    let tmp_trace = tempfile::NamedTempFile::new().unwrap();
    state.os_traces[0].path = tmp_trace.path().to_path_buf();
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_os_trace_ids.contains("os-trace:xbel"));
    assert!(!state.selected_os_trace_ids.contains("os-trace:zsh-history"));
    state.apply_action(Action::TriggerClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanOsTraces { .. })
    ));
}

#[tokio::test]
async fn v0_5_0_uninstall_ux_sort_inspector_and_live_page_window() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Apps),
    );
    state.tools_subview = ToolsSubView::Apps;

    let now = Utc::now();
    state.installed_apps = vec![
        InstalledApp {
            identifier: "app:zeta".to_string(),
            name: "Zeta Editor".to_string(),
            version: Some("1.0.0".to_string()),
            source: AppSource::Flatpak,
            install_path: Some(PathBuf::from("/var/lib/flatpak/app/zeta")),
            estimated_size_bytes: Some(50 * 1024 * 1024),
            installed_at: Some(now - chrono::Duration::days(120)),
            icon_path: None,
        },
        InstalledApp {
            identifier: "app:alpha".to_string(),
            name: "Alpha Tool".to_string(),
            version: Some("2.1.0".to_string()),
            source: AppSource::Brew,
            install_path: Some(PathBuf::from("/Applications/Alpha.app")),
            estimated_size_bytes: Some(200 * 1024 * 1024),
            installed_at: Some(now - chrono::Duration::days(5)),
            icon_path: None,
        },
        InstalledApp {
            identifier: "app:mid".to_string(),
            name: "Mid Suite".to_string(),
            version: None,
            source: AppSource::Other,
            install_path: None,
            estimated_size_bytes: Some(120 * 1024 * 1024),
            installed_at: None,
            icon_path: None,
        },
    ];
    for i in 0..25 {
        state.installed_apps.push(InstalledApp {
            identifier: format!("app:extra-{i:02}"),
            name: format!("Extra App {i:02}"),
            version: None,
            source: AppSource::Other,
            install_path: None,
            estimated_size_bytes: Some((10 + i as u64) * 1024 * 1024),
            installed_at: None,
            icon_path: None,
        });
    }

    // Add a matching remnant so Inspector computes App Size + Remnants Size = Total Footprint.
    state.app_remnants = vec![broomie_core::analyzer::AppRemnant {
        app_name: "Alpha Tool".to_string(),
        path: PathBuf::from("/tmp/alpha-cache"),
        kind: broomie_core::analyzer::RemnantKind::Cache,
        size_bytes: 25 * 1024 * 1024,
    }];

    // Default sort is Name ascending -> "Alpha Tool" is index 0.
    assert_eq!(state.apps_sort_by, AppSortBy::Name);
    assert!(!state.apps_sort_desc);
    assert_eq!(
        state
            .filtered_installed_apps()
            .first()
            .map(|a| a.name.as_str()),
        Some("Alpha Tool")
    );

    // Cycle sort: Name -> Size -> InstallDate -> Source -> Name.
    state.apply_action(Action::CycleAppsSort);
    assert_eq!(state.apps_sort_by, AppSortBy::Size);
    state.apply_action(Action::ToggleAppsSortDir);
    assert!(state.apps_sort_desc);
    assert_eq!(
        state
            .filtered_installed_apps()
            .first()
            .map(|a| a.name.as_str()),
        Some("Alpha Tool")
    );

    state.apply_action(Action::CycleAppsSort);
    assert_eq!(state.apps_sort_by, AppSortBy::InstallDate);
    assert_eq!(
        state
            .filtered_installed_apps()
            .first()
            .map(|a| a.name.as_str()),
        Some("Alpha Tool")
    );

    state.apply_action(Action::CycleAppsSort);
    assert_eq!(state.apps_sort_by, AppSortBy::Source);
    state.apply_action(Action::ToggleAppsSortDir);
    assert!(!state.apps_sort_desc);
    state.apply_action(Action::CycleAppsSort);
    assert_eq!(state.apps_sort_by, AppSortBy::Name);

    // Render and check header badge, Installed column, Rows window, and Inspector totals.
    let (_buf, tall_txt) = draw_to_string(&mut state, 140, 38);
    assert!(tall_txt.contains("Alpha Tool"));
    assert!(tall_txt.contains("Installed"));
    assert!(tall_txt.contains("[/] Search"));
    assert!(tall_txt.contains("Rows 1–28 of 28") || tall_txt.contains("Rows 1-28 of 28"));
    assert!(tall_txt.contains("App Size:"));
    assert!(tall_txt.contains("Remnants Size:"));
    assert!(tall_txt.contains("Total Footprint:"));
    assert!(tall_txt.contains("Installed Date:"));
    assert!(tall_txt.contains("200.0 MiB"));
    assert!(tall_txt.contains("25.0 MiB"));
    assert!(tall_txt.contains("225.0 MiB"));

    // Shorter terminal updates live list_body_area.height and PageDown jumps by that live window size.
    let (_buf_short, short_txt) = draw_to_string(&mut state, 120, 22);
    assert!(short_txt.contains("Rows 1–") || short_txt.contains("Rows 1-"));
    let expected_step = state.list_body_area.height as usize;
    assert!(expected_step > 0 && expected_step < 28);
    state.apply_action(Action::PageDown);
    assert_eq!(state.tools_selected, expected_step);
    state.apply_action(Action::PageUp);
    assert_eq!(state.tools_selected, 0);

    // Verify Vietnamese Inspector & sort labels render cleanly too.
    state.language = Language::Vi;
    let (_buf_vi, vi_txt) = draw_to_string(&mut state, 140, 38);
    assert!(vi_txt.contains("Kích thước ứng dụng:"));
    assert!(vi_txt.contains("Tổng dung lượng:"));
}

#[tokio::test]
async fn v0_5_0_f03_space_lens_breakdown_color_mode_and_collector_basket() {
    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;

    // Trigger Space Lens volume breakdown via hotkey action.
    let fx = state.apply_action(Action::InspectVolumeSpaceBreakdown);
    assert!(fx.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectVolumeSpaceBreakdown { .. })
    )));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: backend.paths().home,
            scanned_bytes: 500_000,
            cloud_apparent_bytes: 0,
        },
    )
    .await;
    assert!(state.volume_space_breakdown.is_some());

    // Cycle DiskColorMode via `c` hotkey (`ByType` -> `ByAge` -> `BySize` -> `ByType`).
    assert_eq!(state.disk_color_mode, DiskColorMode::ByType);
    let (_b1, type_txt) = draw_to_string(&mut state, 130, 36);
    assert!(type_txt.contains("Scanned Files:"));
    assert!(type_txt.contains("Color: Type"));
    let (_b1_tall, type_tall_txt) = draw_to_string(&mut state, 140, 56);
    assert!(type_tall_txt.contains("Volume & Hidden Space Breakdown"));

    state.apply_action(Action::CycleDiskColorMode);
    assert_eq!(state.disk_color_mode, DiskColorMode::ByAge);
    let (_b2, age_txt) = draw_to_string(&mut state, 130, 36);
    assert!(age_txt.contains("Age"));

    state.apply_action(Action::CycleDiskColorMode);
    assert_eq!(state.disk_color_mode, DiskColorMode::BySize);
    state.disk_bar_mode = true;
    let (_b3, bar_txt) = draw_to_string(&mut state, 130, 36);
    assert!(bar_txt.contains("Size"));

    // Stage focused node into CollectorBasket with `a`, inspect, confirm-clean with `B`, and prune.
    state.disk_bar_mode = false;
    state.disk_selected = 1; // child node under root
    state.apply_action(Action::BasketAddFocused);
    assert_eq!(state.collector_basket.items().len(), 1);
    let expected_path = state.collector_basket.items()[0].path.clone();

    let (_b4, staged_txt) = draw_to_string(&mut state, 140, 56);
    assert!(staged_txt.contains("Basket: 1 •"));
    assert!(staged_txt.contains("Collector Basket"));

    let fx_preflight = state.apply_action(Action::BasketConfirmClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanCollectorBasket { items }) if items.len() == 1
    ));
    assert!(fx_preflight.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectCollectorBasketRisks { items }) if items.len() == 1
    )));

    // Confirm while risk scan is in flight must stay blocked; unrelated CoreEvent::Error
    // must NOT clear `scanning` prematurely, and an incomplete/errored report stays blocked.
    state.apply_event(CoreEvent::Error("unrelated error".to_string()));
    assert!(
        state
            .basket_risk_review
            .as_ref()
            .is_some_and(|r| r.scanning && r.error.is_none())
    );
    assert!(state.apply_action(Action::Confirm).is_empty());
    assert!(state.confirm_modal.is_some());
    // Stale report for wrong path must be ignored.
    state.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
        broomie_core::BasketItemRiskReport {
            path: PathBuf::from("/tmp/unrelated-stale-item"),
            hard_blocked_reason: None,
            nested_git_samples: Vec::new(),
            nested_git_count: 0,
            nested_env_samples: Vec::new(),
            nested_env_count: 0,
            scan_truncated: false,
            is_cloud_placeholder: false,
            cloud_provider: None,
        },
    ]));
    assert!(
        state
            .basket_risk_review
            .as_ref()
            .is_some_and(|r| r.scanning && r.reports.is_empty())
    );

    state.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
        broomie_core::BasketItemRiskReport {
            path: expected_path.clone(),
            hard_blocked_reason: None,
            nested_git_samples: Vec::new(),
            nested_git_count: 0,
            nested_env_samples: Vec::new(),
            nested_env_count: 0,
            scan_truncated: false,
            is_cloud_placeholder: false,
            cloud_provider: None,
        },
    ]));
    let fx_confirm = state.apply_action(Action::Confirm);
    assert!(fx_confirm.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanCollectorBasket {
            mode: DeletionMode::Trash,
            allow_nested_project_markers: false,
            ..
        })
    )));

    // Simulate CleanCompleted pruning the cleaned path from the basket.
    state.apply_event(CoreEvent::CleanCompleted(broomie_core::CleanSummary {
        session_id: "test-basket-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![broomie_core::CleanItemOutcome {
            item_id: "basket:0".to_string(),
            path: expected_path,
            size_bytes: 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(state.collector_basket.items().is_empty());

    // Nested `.git`/`.env` risk report requires Spacebar checkbox acknowledgment before confirming.
    state.apply_action(Action::BasketAddFocused);
    let marker_path = state.collector_basket.items()[0].path.clone();
    state.apply_action(Action::BasketConfirmClean);
    state.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
        broomie_core::BasketItemRiskReport {
            path: marker_path.clone(),
            hard_blocked_reason: None,
            nested_git_samples: vec![marker_path.join(".git")],
            nested_git_count: 1,
            nested_env_samples: vec![marker_path.join(".env")],
            nested_env_count: 1,
            scan_truncated: false,
            is_cloud_placeholder: false,
            cloud_provider: None,
        },
    ]));
    let (_b_risk, risk_txt) = draw_to_string(&mut state, 140, 56);
    assert!(risk_txt.contains(".git") || risk_txt.contains("Warning"));
    assert!(state.apply_action(Action::Confirm).is_empty());
    assert!(state.confirm_modal.is_some());
    state.apply_action(Action::ToggleSelect);
    let fx_ack = state.apply_action(Action::Confirm);
    assert!(fx_ack.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanCollectorBasket {
            mode: DeletionMode::Trash,
            allow_nested_project_markers: true,
            ..
        })
    )));
    state.apply_action(Action::BasketClear);

    // Re-add then clear with `X`.
    state.apply_action(Action::BasketAddFocused);
    assert_eq!(state.collector_basket.items().len(), 1);
    state.apply_action(Action::BasketClear);
    assert!(state.collector_basket.items().is_empty());

    // Verify Vietnamese Space Lens labels.
    state.language = Language::Vi;
    let (_b_vi, vi_txt) = draw_to_string(&mut state, 140, 56);
    assert!(vi_txt.contains("Phân bổ dung lượng"));
}

#[tokio::test]
async fn v0_5_0_f11_universal_upgrade_and_machine_bundle() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Apps),
    );
    state.tools_subview = ToolsSubView::Upgrades;

    // Fetch upgrade plan from MockCoreBackend.
    let fx = state.apply_action(Action::PlanUniversalUpgrade);
    assert!(fx.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade { .. })
    )));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
    )
    .await;

    // Inject Pinned + Cooldown variants alongside Mock's Ready + ManualOnly so all badges render.
    let mut plan = state.universal_upgrade_plan.clone().unwrap();
    if plan.items.len() >= 2 {
        plan.items[1].decision = UpgradeDecision::SkippedCooldown {
            age_days: 1,
            required_days: 5,
        };
        let mut pinned_item = plan.items[0].clone();
        pinned_item.candidate.name = "openssl".to_string();
        pinned_item.decision = UpgradeDecision::SkippedPinned;
        plan.items.push(pinned_item);
        plan.skipped_cooldown_count = 1;
        plan.skipped_pinned_count = 1;
    }
    state.apply_event(CoreEvent::UniversalUpgradePlanReady(Box::new(plan)));

    let (_buf, en_txt) = draw_to_string(&mut state, 136, 36);
    assert!(en_txt.contains("Universal Package Upgrade"));
    assert!(en_txt.contains("Ready"));
    assert!(en_txt.contains("Cooldown"));
    assert!(en_txt.contains("Pinned"));
    assert!(en_txt.contains("Manual"));
    assert!(en_txt.contains("Supply-chain cooldown"));

    // Confirm modal for Apply Ready Upgrades (`Enter`), then execute.
    state.apply_action(Action::ApplyUniversalUpgrade);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyUniversalUpgrade)
    ));
    let fx_apply = state.apply_action(Action::Confirm);
    assert!(fx_apply.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ApplyUniversalUpgrade { dry_run: false, .. })
    )));
    if let Some(plan) = state.universal_upgrade_plan.clone() {
        dispatch_into_state(
            &backend,
            &mut state,
            CoreCommand::ApplyUniversalUpgrade {
                plan: Box::new(plan),
                dry_run: true,
            },
        )
        .await;
    }
    assert!(state.universal_upgrade_result.is_some());

    // Export Machine Bundle (`e`) and diff baseline.
    let fx_export = state.apply_action(Action::ExportMachineBundle);
    assert!(fx_export.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExportMachineBundle { out_path: None })
    )));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ExportMachineBundle { out_path: None },
    )
    .await;
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::DiffMachineBundles {
            baseline_path: backend.paths().home.join("baseline.json"),
        },
    )
    .await;
    assert!(state.machine_bundle.is_some());
    assert!(state.machine_bundle_diff.is_some());

    let (_buf2, after_txt) = draw_to_string(&mut state, 136, 36);
    assert!(after_txt.contains("Machine Bundle"));

    // Verify Vietnamese i18n keys.
    state.language = Language::Vi;
    let (_buf_vi, vi_txt) = draw_to_string(&mut state, 136, 36);
    assert!(vi_txt.contains("Nâng cấp gói phần mềm toàn diện"));
}

#[tokio::test]
async fn v0_5_0_f17_ddrescue_heatmap_and_lost_partitions() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Recovery),
    );
    state.recovery_subview = RecoverySubView::SessionsImaging;

    // 1. Trigger 4-phase ddrescue confirm modal (`D`) when a source drive is loaded.
    dispatch_into_state(&backend, &mut state, CoreCommand::ListRecoveryDrives).await;
    state.apply_action(Action::RecoveryCreateDdrescueImage);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CreateDdrescueImage { .. })
    ));
    state.apply_action(Action::Cancel);

    // 2. Render incremental DdrescueProgress (`Copy -> Trim -> Scrape -> Retry`) + completion heatmap.
    state.apply_event(CoreEvent::DdrescueProgress(DdrescueProgress {
        phase: DdrescuePhase::Trim,
        pass: 2,
        bytes_rescued: 8_000_000,
        bytes_non_tried: 500_000,
        bytes_non_trimmed: 750_000,
        bytes_non_scraped: 250_000,
        bytes_bad: 500_000,
        total_bytes: 10_000_000,
        current_offset: 8_250_000,
        thermal_paused: false,
        temperature_c: None,
    }));

    let tmp_dir = tempfile::tempdir().unwrap();
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::CreateDdrescueImage {
            source_path: backend.paths().home.join("disk.img"),
            image_path: tmp_dir.path().join("rescue.img"),
            mapfile_path: tmp_dir.path().join("rescue.mapfile"),
            options: broomie_core::recovery::DdrescueOptions::default(),
        },
    )
    .await;
    // Ensure all 5 GNU ddrescue symbols (`+`, `-`, `*`, `/`, `?`) appear in the heatmap.
    let mut summary = state.ddrescue_summary.clone().unwrap();
    summary.heatmap.bins = vec![
        HeatmapBin {
            index: 0,
            start_offset: 0,
            length: 1024,
            good_bytes: 1024,
            bad_bytes: 0,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 0,
            untried_bytes: 0,
        },
        HeatmapBin {
            index: 1,
            start_offset: 1024,
            length: 1024,
            good_bytes: 0,
            bad_bytes: 1024,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 0,
            untried_bytes: 0,
        },
        HeatmapBin {
            index: 2,
            start_offset: 2048,
            length: 1024,
            good_bytes: 0,
            bad_bytes: 0,
            non_trimmed_bytes: 1024,
            non_scraped_bytes: 0,
            untried_bytes: 0,
        },
        HeatmapBin {
            index: 3,
            start_offset: 3072,
            length: 1024,
            good_bytes: 0,
            bad_bytes: 0,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 1024,
            untried_bytes: 0,
        },
        HeatmapBin {
            index: 4,
            start_offset: 4096,
            length: 1024,
            good_bytes: 0,
            bad_bytes: 0,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 0,
            untried_bytes: 1024,
        },
    ];
    state.apply_event(CoreEvent::DdrescueCompleted(Box::new(summary)));

    let (_b_img, img_txt) = draw_to_string(&mut state, 130, 36);
    assert!(img_txt.contains("4-Phase ddrescue Disk Imager"));
    assert!(img_txt.contains("Phase 1: Copy"));
    assert!(img_txt.contains("Trim"));
    assert!(img_txt.contains("Scrape"));
    assert!(img_txt.contains("Retry"));
    assert!(img_txt.contains("Bad-Sector Heatmap"));
    assert!(img_txt.contains("+-*/?"));

    // 3. Lost Partition Search (`P` / Partitions subview) + strictly read-only virtual scan (`v`/`Enter`).
    state.recovery_subview = RecoverySubView::Partitions;
    let fx_search = state.apply_action(Action::RecoverySearchLostPartitions);
    assert!(fx_search.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SearchLostPartitions { .. })
    )));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::SearchLostPartitions {
            source_path: backend.paths().home.join("disk.img"),
        },
    )
    .await;

    let mut report = state.lost_partitions.clone().unwrap();
    if let Some(first) = report.partitions.first().cloned() {
        let mut recovered = first;
        recovered.index = 3;
        recovered.label = Some("BACKUP_GPT_VOL".to_string());
        recovered.status = LostPartitionStatus::BackupTableRecovered;
        recovered.scheme_source = PartitionDiscoverySource::BackupGpt;
        report.partitions.push(recovered);
    }
    state.apply_event(CoreEvent::LostPartitionsReady(Box::new(report)));

    let (_b_part, part_txt) = draw_to_string(&mut state, 132, 36);
    assert!(part_txt.contains("Strictly read-only:"));
    assert!(part_txt.contains("Existing"));
    assert!(part_txt.contains("Deleted / Lost"));
    assert!(part_txt.contains("Backup GPT"));
    assert!(part_txt.contains("LOST_USB"));

    let fx_scan = state.apply_action(Action::RecoveryScanSelectedPartition);
    assert!(fx_scan.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanLostPartition { .. })
    )));

    // Verify Vietnamese Lost Partition / ddrescue labels.
    state.language = Language::Vi;
    let (_b_vi, vi_txt) = draw_to_string(&mut state, 132, 36);
    assert!(vi_txt.contains("Tìm phân vùng bị mất"));
}

#[tokio::test]
async fn v0_5_0_f20_bandwidth_deep_sensors_and_boot_gantt() {
    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Monitor;

    // 1. Live Process Bandwidth view: KernelZeroDriver badge + PacketProbe badge + remote hosts.
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Network));
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(false),
        },
    )
    .await;
    let (_b_bw1, bw1_txt) = draw_to_string(&mut state, 120, 32);
    assert!(bw1_txt.contains("Per-Process & Host Network Bandwidth"));
    assert!(bw1_txt.contains("Zero-Driver Kernel Mode"));
    assert!(bw1_txt.contains("firefox"));
    assert!(bw1_txt.contains("151.101.1.69:443"));

    // Also test Unavailable badge rendering when socket stats are inaccessible.
    let mut bw_unavail = state.process_bandwidth.clone().unwrap();
    bw_unavail.capture_mode = BandwidthCaptureMode::Unavailable;
    state.apply_event(CoreEvent::ProcessBandwidthReady(Box::new(bw_unavail)));
    let (_b_bw2, bw2_txt) = draw_to_string(&mut state, 120, 32);
    assert!(bw2_txt.contains("Unavailable"));

    // 2. Deep Sensors view: Linux PSI + GPU/VRAM AND Apple Silicon rootless branch.
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    dispatch_into_state(&backend, &mut state, CoreCommand::SampleDeepSensors).await;
    let (_b_sen1, sen1_txt) = draw_to_string(&mut state, 120, 32);
    assert!(sen1_txt.contains("Deep Hardware Sensors & Pressure"));
    assert!(sen1_txt.contains("Linux Pressure Stall Information (PSI)"));
    assert!(sen1_txt.contains("avg10="));
    assert!(sen1_txt.contains("avg60="));
    assert!(sen1_txt.contains("avg300="));

    let mut mac_sensors = state.deep_sensors.clone().unwrap();
    mac_sensors.apple_silicon = Some(AppleSiliconSensors {
        soc_model: Some("Apple M3 Max".to_string()),
        cpu_power_watts: Some(12.4),
        gpu_power_watts: Some(8.2),
        ane_power_watts: Some(1.1),
        package_power_watts: Some(22.0),
        cpu_temp_celsius: Some(54.5),
        gpu_temp_celsius: Some(49.0),
        memory_pressure_level: Some("normal".to_string()),
        memory_free_percent: Some(61.5),
        nvme_temp_celsius: Some(38.0),
        nvme_percentage_used: Some(3),
        thermal_zones: Vec::new(),
    });
    state.apply_event(CoreEvent::DeepSensorsReady(Box::new(mac_sensors)));
    let (_b_sen2, sen2_txt) = draw_to_string(&mut state, 120, 32);
    assert!(sen2_txt.contains("Apple M3 Max"));
    assert!(sen2_txt.contains("Apple Silicon Rootless Sensors"));

    // 3. Boot-Time Gantt Profiler at compact 80x24 terminal.
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Automation));
    dispatch_into_state(&backend, &mut state, CoreCommand::ProfileBootTime).await;
    let (_b_boot, boot_txt) = draw_to_string(&mut state, 80, 24);
    assert!(boot_txt.contains("Boot-Time Gantt"));
    assert!(boot_txt.contains("Firmware"));
    assert!(boot_txt.contains("Userspace"));
    assert!(boot_txt.contains("NetworkManager-wait-online"));

    // 4. Overview stays compact & healthy at 80x24 too.
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Overview));
    let (_b_ov, ov_txt) = draw_to_string(&mut state, 80, 24);
    assert!(ov_txt.contains("CPU"));

    // 5. Command Palette contains v0.5.0 actions with EN & VI labels.
    state.apply_action(Action::OpenCommandPalette);
    let palette = state.filtered_palette_commands();
    assert!(
        palette
            .iter()
            .any(|c| c.label.contains("Volume & Hidden Space Breakdown"))
    );
    assert!(
        palette
            .iter()
            .any(|c| c.label.contains("Universal Package Upgrade"))
    );
    assert!(palette.iter().any(|c| c.label.contains("Lost Partition")));
    assert!(palette.iter().any(|c| c.label.contains("Boot-Time Gantt")));
}

#[tokio::test]
async fn v0_6_0_f12_install_trace_workflow_and_i18n() {
    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;

    // 1. Capture baseline via 'b'
    let cap_action = map_key_event(
        KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(cap_action, Action::CaptureInstallBaseline);
    let cap_eff = state.apply_action(cap_action);
    for eff in cap_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.install_baseline.is_some());

    // 2. Diff & save via 'D'
    let diff_action = map_key_event(
        KeyEvent::new(KeyCode::Char('D'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(diff_action, Action::DiffInstallTrace);
    let diff_eff = state.apply_action(diff_action);
    for eff in diff_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_install_diff.is_some());
    assert!(!state.install_traces.is_empty());

    let (_b_en, txt_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_en.contains("Install Trace Snapshots"));
    assert!(txt_en.contains("Capture Pre-Install Snapshot"));
    assert!(txt_en.contains("Diff Post-Install Changes"));
    assert!(txt_en.contains("Saved Install Traces"));
    assert!(txt_en.contains("Clean Traced Remnants"));

    state.language = Language::Vi;
    let (_b_vi, txt_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_vi.contains("Theo dõi cài đặt (Install Trace)"));
    assert!(txt_vi.contains("Bản theo dõi cài đặt đã lưu"));
    state.language = Language::En;

    // 3. Delete selected trace with ConfirmModal via 'X'
    let del_action = map_key_event(
        KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(del_action, Action::DeleteSelectedInstallTrace);
    state.apply_action(del_action);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DeleteInstallTrace { .. })
    ));
    let confirm_eff = state.apply_action(Action::Confirm);
    for eff in confirm_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.install_traces.is_empty());
}

#[tokio::test]
async fn v0_6_0_f18_f19_vault_mp4_repair_and_carver_formats() {
    let (backend, mut state) = populated_mock_state().await;

    // 1. F18 Recovery Vault subview + CoW Reflink vs Full Copy badges
    let open_fx = state.apply_action(Action::OpenRecoveryVault);
    assert_eq!(state.active_tab, TabId::Recovery);
    assert_eq!(state.recovery_subview, RecoverySubView::Vault);
    for eff in open_fx {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ProtectFileInVault {
            path: backend.paths().home.join("Documents/important.txt"),
            watched_root: None,
        },
    )
    .await;
    state
        .vault_entries
        .push(broomie_core::storage::VaultEntryRecord {
            id: "vault-copy-1".to_string(),
            original_path: "/tmp/fallback-copy.bin".to_string(),
            vault_path: "/tmp/vault/fallback-copy.bin".to_string(),
            size_bytes: 4096,
            blake3_hex: "a".repeat(64),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::days(7),
            watched_root: "/tmp".to_string(),
            used_cow_clone: false,
        });
    let (_b_v_en, txt_v_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_v_en.contains("Opt-In CoW Recovery Vault"));
    assert!(txt_v_en.contains("CoW Reflink"));
    assert!(txt_v_en.contains("Full Copy"));
    assert!(txt_v_en.contains("Restore from Vault"));
    assert!(txt_v_en.contains("Prune Expired Vault Entries"));

    state.language = Language::Vi;
    let (_b_v_vi, txt_v_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_v_vi.contains("Kho bảo vệ khôi phục CoW (Tùy chọn)"));
    assert!(txt_v_vi.contains("Bản sao đầy đủ"));
    state.language = Language::En;

    // Restore via ConfirmModal
    state.vault_selected = 0;
    state.apply_action(Action::RecoveryVaultRestore);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RestoreVaultEntry { .. })
    ));
    for eff in state.apply_action(Action::Confirm) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_vault_restore.is_some());

    // Prune expired via 'x' + ConfirmModal
    let prune_act = map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(prune_act, Action::RecoveryVaultPrune);
    state.apply_action(prune_act);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::PruneVaultExpired)
    ));
    for eff in state.apply_action(Action::Confirm) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_vault_prune.is_some());

    // 2. F19: 79 Carver Formats badge + MP4 moov Repair
    state.recovery_subview = RecoverySubView::DeepScan;
    let rep_act = map_key_event(
        KeyEvent::new(KeyCode::Char('M'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(rep_act, Action::RecoveryRepairMp4);
    state.apply_action(rep_act);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RepairMp4WithReference { .. })
    ));
    for eff in state.apply_action(Action::Confirm) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    assert!(state.last_mp4_repair.is_some());

    let (_b_ds, txt_ds) = draw_to_string(&mut state, 140, 40);
    assert!(txt_ds.contains("79 Carver Formats"));
    assert!(txt_ds.contains("MP4 / MOV Header Repair"));
    assert!(txt_ds.contains("180v/240a"));

    state.language = Language::Vi;
    let (_b_ds_vi, txt_ds_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_ds_vi.contains("79 Định dạng khôi phục thô"));
    assert!(txt_ds_vi.contains("Sửa Header MP4 / MOV"));
}

#[tokio::test]
async fn v0_6_0_f21_f22b_analytics_context_rules_and_pkg_lens() {
    use broomie_core::cleaners::CleanerMlImportReport;
    use broomie_core::monitor::{LowDiskAlert, SmartCareContextEvaluation, SmartCareDeferReason};

    let (backend, mut state) = populated_mock_state().await;

    // 1. F21 Dashboard Analytics + Context-Aware Smart Care
    state.active_tab = TabId::Dashboard;
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
    )
    .await;
    state.apply_event(CoreEvent::SmartCareContextReady(Box::new(
        SmartCareContextEvaluation {
            should_run: false,
            defer_reasons: vec![
                SmartCareDeferReason::OnBattery {
                    percent: Some(38.0),
                },
                SmartCareDeferReason::QuietHours {
                    current_hour: 23,
                    start_hour: 22,
                    end_hour: 7,
                },
                SmartCareDeferReason::ActiveCodingAgents {
                    count: 2,
                    harnesses: vec!["claude".to_string(), "codex".to_string()],
                },
            ],
            low_disk_alerts: vec![LowDiskAlert {
                mount_point: "/".to_string(),
                total_bytes: 500 * 1024 * 1024 * 1024,
                available_bytes: 30 * 1024 * 1024 * 1024,
                free_percent: 6.0,
                threshold_percent: 10,
            }],
            evaluated_at: Utc::now(),
        },
    )));
    let (_b_d_en, txt_d_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_d_en.contains("Space-Reclaimed Analytics"));
    assert!(txt_d_en.contains("Total Space Reclaimed"));
    assert!(txt_d_en.contains("Low Disk Space Alert"));
    assert!(txt_d_en.contains("Scheduled Smart Care Deferred"));
    assert!(txt_d_en.contains("running on battery power"));

    state.language = Language::Vi;
    let (_b_d_vi, txt_d_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_d_vi.contains("Thống kê dung lượng đã thu hồi"));
    assert!(txt_d_vi.contains("Cảnh báo dung lượng ổ đĩa thấp"));
    assert!(txt_d_vi.contains("Đã hoãn lịch chạy Smart Care"));
    state.language = Language::En;

    // 2. F22b Package-Aware Linux Lens in Disk
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    let pkg_act = map_key_event(
        KeyEvent::new(KeyCode::Char('P'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(pkg_act, Action::InspectPackageDiskOwnership);
    for eff in state.apply_action(pkg_act) {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let (_b_pkg_en, txt_pkg_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_pkg_en.contains("System Package File Lens"));
    assert!(txt_pkg_en.contains("Owned by Package"));
    assert!(txt_pkg_en.contains("Unpackaged / Orphaned"));
    assert!(txt_pkg_en.contains("llvm-libs"));

    state.language = Language::Vi;
    let (_b_pkg_vi, txt_pkg_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_pkg_vi.contains("Phân loại tệp theo Gói hệ thống"));
    assert!(txt_pkg_vi.contains("Thuộc gói cài đặt"));
    assert!(txt_pkg_vi.contains("Không thuộc gói / Mồ côi"));
    state.language = Language::En;

    // 3. F22b CleanerML & Community Rule Pack linter summary in Settings
    state.active_tab = TabId::Settings;
    state.apply_event(CoreEvent::CleanerMlImported(Box::new(
        CleanerMlImportReport {
            source_label: "bleachbit-custom.xml".to_string(),
            imported_rules: Vec::new(),
            warnings: vec!["wide glob".to_string()],
            rejected_entries: vec!["forbidden /etc/*".to_string()],
        },
    )));
    state.apply_event(CoreEvent::CommunityRuleInstalled {
        path: backend.paths().broomie_user_rules_dir().join("custom.toml"),
        rule_id: "community.custom".to_string(),
        warnings: vec!["high blast radius".to_string()],
        dry_run: true,
    });
    let (_b_set_en, txt_set_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_set_en.contains("Community Rule Packs"));
    assert!(txt_set_en.contains("Import CleanerML Rule Pack"));
    assert!(txt_set_en.contains("Rule Rejected by Safety Linter"));
}

#[tokio::test]
async fn v0_6_0_coding_agent_expansion_and_command_palette() {
    use broomie_core::analyzer::{
        PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
        SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    };
    use broomie_core::cleaners::{
        AiModelEntry, AiModelInventory, AiModelRuntime, GitHygieneReport, GitWorktreeInfo,
    };
    use broomie_core::monitor::DuplicateMcpAlert;
    use broomie_core::platform::{BinaryTrustInfo, TrustStatus};

    let (backend, mut state) = populated_mock_state().await;

    // 1. Agents: DuplicateMcpAlert storm banner + 3 new AgentRoles
    state.active_tab = TabId::Agents;
    let make_child = |pid: u32, name: &str, role: AgentRole| AgentNode {
        pid,
        ppid: Some(100),
        pgid: Some(100),
        harness_id: "claude".to_string(),
        name: name.to_string(),
        role,
        state: AgentState::Active,
        reason: "Running".to_string(),
        cwd: Some(PathBuf::from("/tmp")),
        git_branch: None,
        is_git_worktree: false,
        listening_ports: Vec::new(),
        cpu_percent: 1.0,
        memory_bytes: 10 * 1024 * 1024,
        age_secs: 60,
        start_time_secs: 1_700_000_000,
        children: Vec::new(),
    };
    state.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots: vec![AgentNode {
            pid: 100,
            ppid: Some(1),
            pgid: Some(100),
            harness_id: "claude".to_string(),
            name: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            reason: "Active".to_string(),
            cwd: Some(PathBuf::from("/tmp")),
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 2.0,
            memory_bytes: 64 * 1024 * 1024,
            age_secs: 120,
            start_time_secs: 1_700_000_000,
            children: vec![
                make_child(101, "acp-bridge", AgentRole::AcpAdapter),
                make_child(102, "nsjail", AgentRole::SandboxRuntime),
                make_child(103, "agentd", AgentRole::AgentDaemon),
            ],
        }],
        total_agents: 4,
        active_count: 4,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: vec![DuplicateMcpAlert {
            server_signature: "playwright-mcp".to_string(),
            pids: vec![201, 202, 203],
            total_rss_bytes: 384 * 1024 * 1024,
            harnesses: vec!["claude".to_string(), "codex".to_string()],
        }],
    }));
    let (_b_ag_en, txt_ag_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_ag_en.contains("Duplicate MCP Server Storm"));
    assert!(txt_ag_en.contains("playwright-mcp x3"));
    assert!(txt_ag_en.contains("ACP Adapter"));
    assert!(txt_ag_en.contains("Sandbox Runtime"));
    assert!(txt_ag_en.contains("Agent Daemon"));

    state.language = Language::Vi;
    let (_b_ag_vi, txt_ag_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_ag_vi.contains("Bão tiến trình MCP Server trùng lặp"));
    assert!(txt_ag_vi.contains("Bộ chuyển đổi ACP"));
    assert!(txt_ag_vi.contains("Môi trường Sandbox"));
    assert!(txt_ag_vi.contains("Daemon Agent"));
    state.language = Language::En;

    // 2. Apps -> Persistence (AgentHook) + Secrets (4 new SecretFindingKinds)
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Persistence;
    state.persistence_audit = Some(PersistenceAuditReport {
        entries: vec![PersistenceEntry {
            id: "hook-1".to_string(),
            name: "pre-tool-use.sh".to_string(),
            category: PersistenceCategory::AgentHook,
            scope: PersistenceScope::User,
            enabled: true,
            executable_path: Some(PathBuf::from("/home/u/.claude/hooks/pre-tool-use.sh")),
            definition_path: Some(PathBuf::from("/home/u/.claude/settings.json")),
            command_line: Some("/home/u/.claude/hooks/pre-tool-use.sh".to_string()),
            trust: BinaryTrustInfo {
                status: TrustStatus::Unsigned,
                publisher: None,
                authority: None,
                sha256: None,
                detail: "Unsigned user hook script".to_string(),
            },
            risk_notes: vec!["Runs on every tool call".to_string()],
        }],
        total_count: 1,
        verified_os_count: 0,
        verified_third_party_count: 0,
        unsigned_count: 1,
        invalid_sig_count: 0,
        missing_binary_count: 0,
    });
    let (_b_per, txt_per) = draw_to_string(&mut state, 140, 40);
    assert!(txt_per.contains("Agent Hook"));

    state.tools_subview = ToolsSubView::Secrets;
    let mk_secret = |id: &str, kind: SecretFindingKind| SecretHygieneFinding {
        id: id.to_string(),
        kind,
        severity: SecretSeverity::High,
        path: backend.paths().home.join(".claude/settings.json"),
        line_number: Some(12),
        rule_id: id.to_string(),
        redacted_preview: "sk-****abcd".to_string(),
        remediation: "Move token to OS keychain".to_string(),
        can_fix_permissions: false,
    };
    state.secret_hygiene = Some(SecretHygieneReport {
        findings: vec![
            mk_secret("mcp_sec", SecretFindingKind::AgentMcpPlaintextSecret),
            mk_secret("auth_perm", SecretFindingKind::WeakAgentAuthPermissions),
            mk_secret("yolo", SecretFindingKind::AgentDangerousAutoApprove),
            mk_secret("untrusted", SecretFindingKind::UntrustedAgentMcpOrHook),
        ],
        scanned_files: 4,
        high_count: 4,
        medium_count: 0,
        low_count: 0,
    });
    let expected_en = [
        "Plaintext Secret in MCP Config",
        "Overly Permissive Agent Auth File",
        "Unattended Auto-Approve (YOLO) Flag",
        "Untrusted Agent Hook Script",
    ];
    let expected_vi = [
        "Lộ khóa bí mật dạng rõ trong cấu hình MCP",
        "Quyền truy cập tệp xác thực Agent quá rộng",
        "Cờ tự động phê duyệt không giám sát (YOLO)",
        "Tệp hook Agent chưa được tin cậy",
    ];
    for (idx, (en_lbl, vi_lbl)) in expected_en.iter().zip(expected_vi.iter()).enumerate() {
        state.secret_selected = idx;
        state.language = Language::En;
        let (_b_sec_en, txt_sec_en) = draw_to_string(&mut state, 140, 40);
        assert!(
            txt_sec_en.contains(en_lbl),
            "EN secret finding #{idx} missing `{en_lbl}`:\n{txt_sec_en}"
        );
        state.language = Language::Vi;
        let (_b_sec_vi, txt_sec_vi) = draw_to_string(&mut state, 140, 40);
        assert!(
            txt_sec_vi.contains(vi_lbl),
            "VI secret finding #{idx} missing `{vi_lbl}`:\n{txt_sec_vi}"
        );
    }
    state.language = Language::En;

    // 3. Tools -> Dev (is_stale_agent_worktree + 4 new AiModelRuntimes)
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::GitHygiene;
    state.git_hygiene = Some(GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/repo"),
            worktree_name: "agent-wt-1".to_string(),
            worktree_path: PathBuf::from("/tmp/repo/.claude/worktrees/wt-1"),
            gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/wt-1"),
            is_orphaned: false,
            is_prunable: false,
            is_stale_agent_worktree: true,
            size_bytes: 16 * 1024 * 1024,
            branch: Some("agent/fix".to_string()),
            ..Default::default()
        }],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    });
    let (_b_git, txt_git) = draw_to_string(&mut state, 140, 40);
    assert!(txt_git.contains("[Agent Stale]"));

    state.dev_subview = DevSubView::AiModels;
    let mk_model = |name: &str, runtime: AiModelRuntime| AiModelEntry {
        id: name.to_string(),
        runtime,
        model_name: name.to_string(),
        quant: None,
        size_bytes: 1024 * 1024,
        last_used: None,
        path: PathBuf::from(format!("/tmp/models/{name}")),
        blob_paths: Vec::new(),
        sha256: None,
        is_orphan: false,
    };
    state.ai_models = Some(AiModelInventory {
        models: vec![
            mk_model("bge-small", AiModelRuntime::FastEmbed),
            mk_model("all-minilm", AiModelRuntime::Chroma),
            mk_model("tabnine-local", AiModelRuntime::Tabnine),
            mk_model("orca-mini", AiModelRuntime::Gpt4All),
        ],
        orphan_blobs: Vec::new(),
        duplicate_clusters: Vec::new(),
        total_bytes: 4 * 1024 * 1024,
        orphan_bytes: 0,
        duplicate_reclaimable_bytes: 0,
    });
    let (_b_ai, txt_ai) = draw_to_string(&mut state, 140, 40);
    assert!(txt_ai.contains("FastEmbed"));
    assert!(txt_ai.contains("Chroma"));
    assert!(txt_ai.contains("Tabnine"));
    assert!(txt_ai.contains("GPT4All"));

    // 4. Command Palette contains all v0.6.0 entries
    state.apply_action(Action::OpenCommandPalette);
    let palette = state.filtered_palette_commands();
    for needle in [
        "Space-Reclaimed Analytics",
        "Smart Care Context",
        "Opt-In CoW Recovery Vault",
        "Install Trace Snapshots",
        "System Package File Lens",
        "MP4 / MOV Header Repair",
    ] {
        assert!(
            palette.iter().any(|c| c.label.contains(needle)),
            "Command palette missing v0.6.0 entry `{needle}`"
        );
    }
}

#[tokio::test]
async fn batch3_cleaner_user_cache_domain_privacy_cloud_and_safe_fixes() {
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, RiskLevel,
    };
    use broomie_core::{CleanSummary, ScanSummary};
    use broomie_tui::{CleanerCategoryFilter, DomainFilterMode, is_user_cache_clean_item};

    let (backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;

    // 1. UserCache classifier recognizes unowned `~/.cache/*` / `~/Library/Caches/*` user cache items
    let user_cache_item = CleanItem {
        id: "user.cache.spotify".to_string(),
        cleaner_id: "user.cache.generic".to_string(),
        label: "Spotify Cache".to_string(),
        path: state.paths.home.join(".cache/spotify"),
        allowed_root: None,
        size_bytes: 64 * 1024 * 1024,
        file_count: 42,
        category: CleanerCategory::App,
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
    assert!(is_user_cache_clean_item(&user_cache_item));
    if let Some(summary) = &mut state.scan_summary {
        summary.items.push(user_cache_item);
    }

    // Cycle category filter until UserCache and confirm Spotify Cache renders cleanly
    for _ in 0..8 {
        if state.cleaner_category_filter == CleanerCategoryFilter::UserCache {
            break;
        }
        state.apply_action(Action::CycleCleanerCategoryFilter);
    }
    assert_eq!(
        state.cleaner_category_filter,
        CleanerCategoryFilter::UserCache
    );
    let (_b_uc, txt_uc) = draw_to_string(&mut state, 140, 36);
    assert!(txt_uc.contains("Spotify Cache"));
    assert!(txt_uc.contains("User Cache"));

    // Reset filter to All
    while state.cleaner_category_filter != CleanerCategoryFilter::All {
        state.apply_action(Action::CycleCleanerCategoryFilter);
    }

    // 2. CleanSafeItems never-silent behavior: read-only guard, unscanned auto-scan, empty & reclaimed bytes
    state.backend_read_only = true;
    state.dismiss_toasts();
    let eff_ro = state.apply_action(Action::CleanSafeItems);
    assert!(eff_ro.is_empty());
    assert!(state.status_banner.is_some());
    assert!(!state.toasts.is_empty());

    state.backend_read_only = false;
    state.scan_summary = None;
    let eff_autoscan = state.apply_action(Action::CleanSafeItems);
    assert!(
        eff_autoscan
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCleaners { .. })))
    );

    // Arrival of empty scan result emits clear non-silent warning/info feedback
    state.dismiss_toasts();
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: Vec::new(),
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 5,
    }));
    assert!(state.confirm_modal.is_none());
    assert!(!state.toasts.is_empty());

    // Live safe item arrival opens ConfirmExplicitItems and reports freed_bytes
    state.scan_summary = None;
    let eff_autoscan2 = state.apply_action(Action::CleanSafeItems);
    assert!(
        eff_autoscan2
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCleaners { .. })))
    );
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "sys.safe.cache".to_string(),
            cleaner_id: "user.cache.generic".to_string(),
            label: "Safe App Cache".to_string(),
            path: state.paths.home.join(".cache/safe-app"),
            allowed_root: None,
            size_bytes: 12 * 1024 * 1024,
            file_count: 3,
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 12 * 1024 * 1024,
        selected_bytes: 12 * 1024 * 1024,
        duration_ms: 5,
    }));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanExplicitItems { .. })
    ));
    state.confirm_modal = None;
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "safe-run".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 12 * 1024 * 1024,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: Vec::new(),
    }));
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("12.0 MiB") || t.message.contains("12 MiB"))
    );

    // 3. Domain Privacy & Cloud Storage peer subviews inside Cleaner
    state.cleaner_subview = CleanerSubView::DomainPrivacy;
    state.apply_event(CoreEvent::BrowserDomainStorageReady(vec![
        DomainStorageEntry {
            domain: "tracker.example.com".to_string(),
            browsers: vec!["Chrome".to_string()],
            cookie_count: 18,
            history_count: 2,
            local_storage_bytes: 2 * 1024 * 1024,
            indexed_db_bytes: 1024 * 1024,
            service_worker_bytes: 0,
            total_bytes: 3 * 1024 * 1024,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "github.com".to_string(),
            browsers: vec!["Firefox".to_string()],
            cookie_count: 4,
            history_count: 10,
            local_storage_bytes: 512 * 1024,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 512 * 1024,
            is_allowlisted: true,
            is_suggested_login: true,
            has_long_lived_auth_cookie: false,
        },
    ]));
    assert_eq!(state.domain_filter_mode, DomainFilterMode::All);
    let (_b_dom, txt_dom) = draw_to_string(&mut state, 140, 36);
    assert!(txt_dom.contains("tracker.example.com"));
    assert!(txt_dom.contains("github.com"));

    // Toggle allowlist adds/removes domain and dispatches SaveConfig + InspectBrowserDomainStorage
    state.domain_selected = 0;
    let eff_allow = state.apply_action(Action::ToggleDomainAllowlist);
    assert!(
        eff_allow
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SaveConfig(_))))
    );
    assert!(eff_allow.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage)
    )));
    state.apply_action(Action::CycleDomainFilterMode);
    assert_eq!(state.domain_filter_mode, DomainFilterMode::Protected);

    // CloudStorage peer subview
    dispatch_into_state(&backend, &mut state, CoreCommand::ScanCloudStorage).await;
    state.cleaner_subview = CleanerSubView::CloudStorage;
    let (_b_cld, txt_cld) = draw_to_string(&mut state, 140, 36);
    assert!(txt_cld.contains("iCloud") || txt_cld.contains("Dropbox"));
}

#[tokio::test]
async fn batch3_dev_cleanup_naming_ecosystems_and_git_hygiene_worktree_delete() {
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, GitHygieneReport, GitWorktreeInfo, RiskLevel,
    };
    use broomie_tui::{DevEcosystem, classify_dev_ecosystem};

    let (_backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::Caches;

    // 1. Naming parity EN ("Developer Cleanup") & VI ("Dọn dẹp Developer")
    state.language = Language::En;
    let (_b_en, txt_en) = draw_to_string(&mut state, 140, 36);
    assert!(txt_en.contains("Developer Cleanup"));
    state.language = Language::Vi;
    let (_b_vi, txt_vi) = draw_to_string(&mut state, 140, 36);
    assert!(txt_vi.contains("Dọn dẹp Developer"));
    assert!(!txt_vi.contains("Cache Dev"));
    state.language = Language::En;

    // 2. Ecosystem classification + filter cycling
    if let Some(summary) = &mut state.scan_summary {
        summary.items.push(CleanItem {
            id: "dev.uv.cache".to_string(),
            cleaner_id: "dev.uv".to_string(),
            label: "uv package cache".to_string(),
            path: state.paths.home.join(".cache/uv"),
            allowed_root: None,
            size_bytes: 96 * 1024 * 1024,
            file_count: 10,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        });
    }
    assert_eq!(
        classify_dev_ecosystem(&CleanItem {
            id: "dev.uv.cache".to_string(),
            cleaner_id: "dev.uv".to_string(),
            label: "uv".to_string(),
            path: PathBuf::from("/tmp/uv"),
            allowed_root: None,
            size_bytes: 1,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }),
        DevEcosystem::Python
    );
    for _ in 0..16 {
        if state.dev_ecosystem_filter == Some(DevEcosystem::Python) {
            break;
        }
        state.apply_action(Action::CycleDevEcosystemFilter);
    }
    if state.dev_ecosystem_filter == Some(DevEcosystem::Python) {
        let (_b_py, txt_py) = draw_to_string(&mut state, 140, 36);
        assert!(txt_py.contains("uv package cache"));
        assert!(txt_py.contains("[Py]"));
        assert!(txt_py.contains("Python"));
    }

    // 3. Git Hygiene worktree selection, primary protection, dirty confirmation
    state.dev_subview = DevSubView::GitHygiene;
    let primary_wt = GitWorktreeInfo {
        repo_root: PathBuf::from("/tmp/repo"),
        worktree_name: "main".to_string(),
        worktree_path: PathBuf::from("/tmp/repo"),
        gitdir_admin_path: PathBuf::from("/tmp/repo/.git"),
        is_orphaned: false,
        is_prunable: false,
        is_stale_agent_worktree: false,
        size_bytes: 1024,
        branch: Some("main".to_string()),
        is_primary: true,
        is_locked: false,
        is_dirty: false,
        ..Default::default()
    };
    let dirty_wt = GitWorktreeInfo {
        repo_root: PathBuf::from("/tmp/repo"),
        worktree_name: "dirty-wt".to_string(),
        worktree_path: PathBuf::from("/tmp/repo/.wt/dirty"),
        gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/dirty"),
        is_orphaned: false,
        is_prunable: false,
        is_stale_agent_worktree: true,
        size_bytes: 8 * 1024 * 1024,
        branch: Some("feat/wip".to_string()),
        is_primary: false,
        is_locked: false,
        is_dirty: true,
        ..Default::default()
    };
    let primary_id = primary_wt.clean_item_id();
    let dirty_id = dirty_wt.clean_item_id();
    state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![primary_wt, dirty_wt],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    })));

    // Primary worktree cannot be selected with Space
    let primary_row = state
        .git_hygiene_rows()
        .iter()
        .position(|r| matches!(r, broomie_tui::GitHygieneRow::Worktree(0)))
        .expect("primary worktree row");
    state.git_hygiene_selected = primary_row;
    state.apply_action(Action::ToggleSelect);
    assert!(!state.selected_worktree_ids.contains(&primary_id));

    // Dirty worktree CAN be selected manually and triggers dirty confirmation modal before clean
    let dirty_row = state
        .git_hygiene_rows()
        .iter()
        .position(|r| matches!(r, broomie_tui::GitHygieneRow::Worktree(1)))
        .expect("dirty worktree row");
    state.git_hygiene_selected = dirty_row;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_worktree_ids.contains(&dirty_id));
    state.apply_action(Action::TriggerClean);
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("dirty worktree must require confirmation");
    assert!(matches!(
        modal.action,
        ConfirmAction::CleanGitWorktrees { .. }
    ));
    assert!(modal.message.contains("uncommitted") || modal.message.contains("dirty"));
    let fx_clean = state.apply_action(Action::Confirm);
    assert!(fx_clean.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems { items, .. })
            if items.iter().any(|i| i.id == dirty_id)
    )));
}

#[tokio::test]
async fn batch3_disk_badges_basket_insights_logs_upgrades_recovery_agents() {
    use broomie_core::analyzer::{DiskTreeNode, LargeFileEntry, OutdatedPackage, OutdatedReport};
    use broomie_core::recovery::{
        DriveEntry, DriveInspection, DrivePermissionNotice, EncryptionStatus, PartitionScheme,
    };
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    let (backend, mut state) = populated_mock_state().await;

    // 1. Disk LargeOld visual category badges + Basket + Insights subview
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::LargeOld;
    state.apply_event(CoreEvent::LargeOldReady(vec![
        LargeFileEntry {
            path: PathBuf::from("/tmp/demo.mp4"),
            size_bytes: 600 * 1024 * 1024,
            allocated_bytes: 600 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 90,
            modified_at: Utc::now(),
        },
        LargeFileEntry {
            path: PathBuf::from("/tmp/weights.safetensors"),
            size_bytes: 1_500 * 1024 * 1024,
            allocated_bytes: 1_500 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 120,
            modified_at: Utc::now(),
        },
    ]));
    let (_b_lo, txt_lo) = draw_to_string(&mut state, 145, 36);
    assert!(txt_lo.contains("[Video]"));
    assert!(txt_lo.contains("[Model/Data]"));

    // Space Lens staged indicator + Collector Basket subview
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: state.paths.home.clone(),
        size_bytes: 2048,
        apparent_bytes: 2048,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "staged-dir".to_string(),
            path: state.paths.home.join("staged-dir"),
            size_bytes: 2048,
            apparent_bytes: 2048,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));
    state
        .collector_basket
        .add(state.paths.home.join("staged-dir"), 2048, true);
    state.disk_subview = DiskSubView::Tree;
    let (_b_tree, txt_tree) = draw_to_string(&mut state, 145, 36);
    assert!(txt_tree.contains("[✓]"));

    state.disk_subview = DiskSubView::Basket;
    let (_b_bas, txt_bas) = draw_to_string(&mut state, 145, 36);
    assert!(txt_bas.contains("staged-dir"));

    state.disk_subview = DiskSubView::Insights;
    dispatch_into_state(&backend, &mut state, CoreCommand::ListHiddenSpaceInsights).await;
    let (_b_ins, txt_ins) = draw_to_string(&mut state, 145, 36);
    assert!(txt_ins.contains("Old Downloads"));

    // 2. Error Logs origin badges (`Current` / `History`)
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.apply_event(CoreEvent::DiagnosticLogsReady(vec![
        DiagnosticEntry {
            id: 1,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "core.live".to_string(),
            message: "Live boom".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        DiagnosticEntry {
            id: 2,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "core.hist".to_string(),
            message: "Old boom".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..DiagnosticEntry::default()
        },
    ]));
    let (_b_log, txt_log) = draw_to_string(&mut state, 145, 36);
    assert!(txt_log.contains("Current"));
    assert!(txt_log.contains("History"));

    // 3. Apps SemVer diff badges (`[Patch]`, `[Minor]`, `[Major]`)
    state.show_logs_jobs_overlay = false;
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Upgrades;
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
    )
    .await;
    if let Some(plan) = &mut state.universal_upgrade_plan {
        if let Some(first) = plan.items.first_mut() {
            first.candidate.current_version = "1.2.3".to_string();
            first.candidate.latest_version = "1.2.4".to_string();
        }
        if plan.items.len() >= 2 {
            plan.items[1].candidate.current_version = "1.2.3".to_string();
            plan.items[1].candidate.latest_version = "2.0.0".to_string();
        }
    }
    state.apply_event(CoreEvent::OutdatedPackagesReady(OutdatedReport {
        packages: vec![OutdatedPackage {
            manager: "brew".to_string(),
            name: "ripgrep".to_string(),
            current_version: "14.0.0".to_string(),
            latest_version: "14.1.0".to_string(),
            update_command: "brew upgrade ripgrep".to_string(),
        }],
        checked_managers: vec!["brew".to_string()],
        duration_ms: 5,
    }));
    let (_b_upg, txt_upg) = draw_to_string(&mut state, 145, 36);
    assert!(txt_upg.contains("[Patch]"));
    assert!(txt_upg.contains("[Major]"));

    state.tools_subview = ToolsSubView::Apps;
    let (_b_app, txt_app) = draw_to_string(&mut state, 145, 36);
    assert!(txt_app.contains("[Minor]"));

    // 4. Recovery 4-Tier Safety Ladder + DrivePermissionNotice
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::DeepScan;
    state.apply_event(CoreEvent::DriveInspectionReady(Box::new(DriveInspection {
        drive: DriveEntry {
            id: "disk0".to_string(),
            name: "disk0".to_string(),
            device_path: PathBuf::from("/dev/disk0"),
            mount_points: vec![PathBuf::from("/")],
            total_bytes: 512 * 1024 * 1024 * 1024,
            sector_size: 4096,
            filesystem: Some("APFS".to_string()),
            removable: false,
            is_ssd: Some(true),
            is_system_volume: true,
            encryption: EncryptionStatus::FileVault,
            scheme: PartitionScheme::Gpt,
        },
        partitions: Vec::new(),
        header_hex: None,
        warnings: Vec::new(),
        free_bytes_estimate: None,
        permission_notice: Some(DrivePermissionNotice {
            path: PathBuf::from("/dev/disk0"),
            hint: "Use sudo or scan a .img".to_string(),
            requires_elevation: true,
            access_denied_reason: Some("permission denied".to_string()),
        }),
    })));
    let (_b_rec_en, txt_rec_en) = draw_to_string(&mut state, 145, 36);
    assert!(txt_rec_en.contains("Trash & Undo") && txt_rec_en.contains("Vault"));
    assert!(txt_rec_en.contains("/dev/disk0"));

    // 5. Agents Supported Coding Agents (50) summary & Monitor LIVE badge + VI spot check
    state.active_tab = TabId::Agents;
    let (_b_ag, txt_ag) = draw_to_string(&mut state, 145, 36);
    assert!(txt_ag.contains("50 supported"));

    state.active_tab = TabId::Monitor;
    let (_b_mon, txt_mon) = draw_to_string(&mut state, 145, 36);
    assert!(txt_mon.contains("LIVE"));

    // VI check on 80x24 ensures Recovery, Dev Cleanup, Agents, Monitor localize cleanly
    state.language = Language::Vi;
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::TrashUndo;
    let (_b_rec_vi, txt_rec_vi) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt_rec_vi.contains("Thùng rác")
            && txt_rec_vi.contains("Kho CoW")
            && txt_rec_vi.contains("Bản chụp"),
        "expected VI compact Recovery subviews at 80x24:\n{txt_rec_vi}"
    );
    state.active_tab = TabId::Agents;
    let (_b_ag_vi, txt_ag_vi) = draw_to_string(&mut state, 80, 24);
    assert!(txt_ag_vi.contains("50 hỗ trợ"));
    state.active_tab = TabId::Monitor;
    let (_b_mon_vi, txt_mon_vi) = draw_to_string(&mut state, 80, 24);
    assert!(txt_mon_vi.contains("TRỰC TIẾP"));
}

#[test]
fn pass1_vietnamese_renders_without_english_leaks() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};
    use broomie_core::cleaners::{GitHygieneReport, GitWorktreeInfo};
    use broomie_tui::FocusPane;

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::DevCaches),
    );
    state.language = Language::Vi;

    // 1. GitHygiene VI labels
    state.dev_subview = DevSubView::GitHygiene;
    state.git_hygiene = Some(GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/repo"),
            worktree_name: "wt-vi".to_string(),
            worktree_path: PathBuf::from("/tmp/repo/.claude/worktrees/wt-vi"),
            gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/wt-vi"),
            is_stale_agent_worktree: true,
            is_dirty: true,
            dirty_count: 2,
            untracked_count: 1,
            size_bytes: 1024,
            branch: Some("agent/vi".to_string()),
            ..Default::default()
        }],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    });
    let (_b_git, txt_git) = draw_to_string(&mut state, 145, 36);
    assert!(txt_git.contains("[Worktree Agent cũ]"));
    assert!(txt_git.contains("2 đã sửa, 1 chưa theo dõi"));

    // 2. Agents Catalog inspector VI
    state.active_tab = TabId::Agents;
    state.agents_catalog_open = true;
    let (_b_ag, txt_ag) = draw_to_string(&mut state, 145, 36);
    assert!(txt_ag.contains("Đang chạy:"));
    assert!(txt_ag.contains("Mục lưu trữ:"));
    assert!(txt_ag.contains("Khả năng:"));

    // 3. Cleaner -> External Volume inspector VI
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::External;
    state.focus_pane = FocusPane::Inspector;
    let (_b_ext, txt_ext) = draw_to_string(&mut state, 145, 36);
    assert!(txt_ext.contains("Ổ đĩa ngoài"));
    assert!(txt_ext.contains("Thư mục gốc:"));
    assert!(txt_ext.contains("Tổng đã quét:"));
    assert!(txt_ext.contains("Chọn đường dẫn"));

    // 4. Uninstall Review modal VI (system app locked + localized toggle labels)
    state.focus_pane = FocusPane::Master;
    let safari = InstalledApp {
        name: "Safari".to_string(),
        identifier: "com.apple.Safari".to_string(),
        version: Some("18.0".to_string()),
        install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let personal_remnant = AppRemnant {
        app_name: "Safari".to_string(),
        path: state.paths.home.join("Documents/SafariBookmarks"),
        size_bytes: 512,
        kind: RemnantKind::Data,
    };
    state.open_uninstall_review(safari, &[personal_remnant]);
    let (_b_mod, txt_mod) = draw_to_string(&mut state, 145, 36);
    assert!(
        txt_mod.contains("Giữ dữ liệu cá nhân: TẮT"),
        "expected TẮT in:\n{txt_mod}"
    );
    assert!(
        txt_mod.contains("[DỮ LIỆU]"),
        "expected [DỮ LIỆU] in:\n{txt_mod}"
    );
    assert!(
        txt_mod.contains("[Space] Chọn/Bỏ"),
        "expected Chọn/Bỏ in:\n{txt_mod}"
    );
    assert!(
        txt_mod.contains("đã khóa — hệ thống"),
        "expected locked text in:\n{txt_mod}"
    );

    state.apply_action(Action::ToggleUninstallKeepData);
    let (_b_mod_on, txt_mod_on) = draw_to_string(&mut state, 145, 36);
    assert!(
        txt_mod_on.contains("Giữ dữ liệu cá nhân: BẬT"),
        "expected BẬT in:\n{txt_mod_on}"
    );
}

#[tokio::test]
async fn logs_copy_single_and_all_filtered_with_mock_clipboard_en_and_vi() {
    use std::sync::Mutex;

    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
    use broomie_tui::ClipboardWriter;

    struct CaptureClipboard {
        writes: Mutex<Vec<String>>,
        fail_with: Option<String>,
    }

    impl CaptureClipboard {
        fn ok() -> Self {
            Self {
                writes: Mutex::new(Vec::new()),
                fail_with: None,
            }
        }

        fn failing(msg: &str) -> Self {
            Self {
                writes: Mutex::new(Vec::new()),
                fail_with: Some(msg.to_string()),
            }
        }

        fn last(&self) -> Option<String> {
            self.writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last()
                .cloned()
        }

        fn count(&self) -> usize {
            self.writes.lock().unwrap_or_else(|e| e.into_inner()).len()
        }
    }

    impl ClipboardWriter for CaptureClipboard {
        fn write_text(&self, text: &str) -> Result<(), TuiError> {
            if let Some(err) = &self.fail_with {
                return Err(TuiError::Clipboard(err.clone()));
            }
            self.writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(text.to_string());
            Ok(())
        }
    }

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::ToggleLogsJobsOverlay);
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.diagnostic_logs = vec![
        DiagnosticEntry {
            id: 101,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_core::smart_care".to_string(),
            message: "Failed cleaning /Users/alice/.cache/demo".to_string(),
            detail: Some("Authorization: Bearer tok_secret\nerrno=EPERM".to_string()),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        DiagnosticEntry {
            id: 102,
            timestamp: Utc::now() - chrono::Duration::seconds(30),
            level: DiagnosticLevel::Warn,
            source: "broomie_cleaners::brew".to_string(),
            message: "Brew cache locked in /home/bob/Library".to_string(),
            detail: Some("ghp_1234567890abcdef".to_string()),
            origin: DiagnosticOrigin::PersistedFile,
            ..DiagnosticEntry::default()
        },
        DiagnosticEntry {
            id: 103,
            timestamp: Utc::now() - chrono::Duration::seconds(60),
            level: DiagnosticLevel::Error,
            source: "broomie_analyzer::disk".to_string(),
            message: "Skipped unreadable folder".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..DiagnosticEntry::default()
        },
    ];

    // Keybindings: `y` -> CopyBugReport, `Y` -> CopyAllBugReports (no collision with `c`/`x`/`f`/`o`)
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &state
        ),
        Action::CopyBugReport
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT),
            &state
        ),
        Action::CopyAllBugReports
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &state
        ),
        Action::ClearDiagnosticLogs
    );

    // 1. Populated list: copy selected (`y`) with mocked clipboard in EN
    let mock_ok = CaptureClipboard::ok();
    state.dismiss_toasts();
    assert!(state.copy_selected_diagnostic_report_with(&mock_ok).is_ok());
    let Some(single_payload) = mock_ok.last() else {
        panic!("expected single report payload");
    };
    assert!(single_payload.starts_with("## Broomie Diagnostic Report\n"));
    assert!(single_payload.contains("- **Session**: Current session"));
    assert!(single_payload.contains("/Users/<user>/.cache/demo"));
    assert!(!single_payload.contains("alice"));
    assert!(!single_payload.contains("tok_secret"));
    assert!(single_payload.contains("[REDACTED SECRET LINE]"));
    assert!(single_payload.contains("errno=EPERM"));
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert!(state.toasts[0].message.contains("Copied diagnostic report"));

    // 2. Populated list: copy all visible (`Y`) -> includes all 3 entries with redaction
    state.dismiss_toasts();
    assert!(state.copy_all_diagnostic_reports_with(&mock_ok).is_ok());
    let Some(all_payload) = mock_ok.last() else {
        panic!("expected all-logs report payload");
    };
    assert!(all_payload.starts_with("## Broomie Diagnostic Report (3 entries)\n"));
    assert!(all_payload.contains("broomie_core::smart_care"));
    assert!(all_payload.contains("broomie_cleaners::brew"));
    assert!(all_payload.contains("broomie_analyzer::disk"));
    assert!(!all_payload.contains("bob"));
    assert!(!all_payload.contains("ghp_1234567890abcdef"));
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert!(state.toasts[0].message.contains("Copied 3 diagnostic logs"));

    // 3. Filtered list (Errors only + Vietnamese toast)
    state.language = Language::Vi;
    state.apply_action(Action::CycleLogFilter); // All -> Errors
    assert_eq!(state.log_filter, LogFilter::Errors);
    state.dismiss_toasts();
    assert!(state.copy_all_diagnostic_reports_with(&mock_ok).is_ok());
    let Some(err_only_payload) = mock_ok.last() else {
        panic!("expected filtered errors report");
    };
    assert!(err_only_payload.starts_with("## Broomie Diagnostic Report (2 entries)\n"));
    assert!(err_only_payload.contains("broomie_core::smart_care"));
    assert!(err_only_payload.contains("broomie_analyzer::disk"));
    assert!(!err_only_payload.contains("broomie_cleaners::brew"));
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert!(
        state.toasts[0]
            .message
            .contains("Đã sao chép 2 mục nhật ký")
    );

    // 4. Failing clipboard shows informative error toast (EN & VI) without false success
    let mock_fail = CaptureClipboard::failing("headless SSH session");
    state.language = Language::En;
    state.dismiss_toasts();
    assert!(
        state
            .copy_selected_diagnostic_report_with(&mock_fail)
            .is_err()
    );
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert!(state.toasts[0].message.contains("headless SSH session"));

    state.language = Language::Vi;
    state.dismiss_toasts();
    assert!(state.copy_all_diagnostic_reports_with(&mock_fail).is_err());
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert!(state.toasts[0].message.contains("headless SSH session"));

    // 5. Empty list (`ClearDiagnosticLogs` -> `y` and `Y`) does NOT invoke clipboard & pushes Error toast
    let writes_before = mock_ok.count();
    state.apply_action(Action::ClearDiagnosticLogs);
    assert!(state.diagnostic_logs.is_empty());

    state.language = Language::En;
    state.dismiss_toasts();
    let eff_empty_y = state.apply_action(Action::CopyBugReport);
    assert!(eff_empty_y.is_empty());
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert!(
        state.toasts[0]
            .message
            .contains("No diagnostic log entry selected")
    );
    assert!(
        state
            .copy_selected_diagnostic_report_with(&mock_ok)
            .is_err()
    );

    state.dismiss_toasts();
    let eff_empty_all = state.apply_action(Action::CopyAllBugReports);
    assert!(eff_empty_all.is_empty());
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert!(
        state.toasts[0]
            .message
            .contains("No visible diagnostic logs")
    );
    assert!(state.copy_all_diagnostic_reports_with(&mock_ok).is_err());

    state.language = Language::Vi;
    state.dismiss_toasts();
    assert!(state.copy_all_diagnostic_reports_with(&mock_ok).is_err());
    assert_eq!(state.toasts[0].level, StatusLevel::Error);
    assert!(
        state.toasts[0]
            .message
            .contains("Không có nhật ký nào đang hiển thị")
    );
    assert_eq!(mock_ok.count(), writes_before);
}

#[tokio::test]
async fn logs_action_bar_footer_and_help_overlay_render_cleanly_without_overflow() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    let tmp = tempfile::tempdir().expect("tempdir");
    let (_backend, mut state) = populated_mock_state().await;
    state.paths = broomie_core::platform::StandardPaths::for_home(tmp.path().join("home"));
    state.dismiss_toasts();
    state.apply_action(Action::ToggleLogsJobsOverlay);
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.diagnostic_logs = vec![DiagnosticEntry {
        id: 77,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Error,
        source: "broomie_tui::ui".to_string(),
        message: "Sample diagnostic failure".to_string(),
        detail: Some("detail=ok".to_string()),
        origin: DiagnosticOrigin::Live,
        ..DiagnosticEntry::default()
    }];

    let synthetic_saved =
        PathBuf::from("/tmp/broomie-logs/reports/diagnostic-report-20261206-000000.md");

    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in [(80, 24), (100, 30), (145, 36)] {
            state.last_saved_diagnostic_report_path = Some(synthetic_saved.clone());
            state.show_help = false;
            state.focus_pane = broomie_tui::FocusPane::Master;
            let (_buf, txt) = draw_to_string(&mut state, w, h);

            // Action bar and footer advertise [y], [Y], [e], and [?] Help without truncation.
            assert!(
                txt.contains("[y]") && txt.contains("[Y]") && txt.contains("[e]"),
                "missing [y]/[Y]/[e] in Logs {lang:?} {w}x{h}:\n{txt}"
            );
            assert!(
                txt.contains("diagnostic-report-20261206-000000.md"),
                "expected last_saved_diagnostic_report_path in Logs {lang:?} {w}x{h}:\n{txt}"
            );
            assert!(
                txt.contains("[?]"),
                "missing [?] Help in footer {lang:?} {w}x{h}:\n{txt}"
            );
            assert!(
                state
                    .logs_action_areas
                    .iter()
                    .any(|(act, _)| *act == Action::CopyBugReport),
                "expected clickable CopyBugReport pill"
            );
            assert!(
                state
                    .logs_action_areas
                    .iter()
                    .any(|(act, _)| *act == Action::CopyAllBugReports),
                "expected clickable CopyAllBugReports pill"
            );
            assert!(
                state
                    .logs_action_areas
                    .iter()
                    .any(|(act, _)| *act == Action::SaveDiagnosticReport),
                "expected clickable SaveDiagnosticReport pill"
            );

            // Verify clicking the `[Y]` action bar pill dispatches CopyAllBugReports.
            if let Some((_, rect)) = state
                .logs_action_areas
                .iter()
                .find(|(act, _)| *act == Action::CopyAllBugReports)
                .cloned()
            {
                let click_fx = state.apply_action(Action::MouseClick(rect.x, rect.y));
                assert!(matches!(
                    click_fx.as_slice(),
                    [TuiEffect::CopyClipboard(payload)] if payload.contains("## Broomie Diagnostic Report (1 entry)")
                ));
                state.dismiss_toasts();
            }

            // Inspector focus keeps [y] and [Y] visible in footer keycaps too.
            state.focus_pane = broomie_tui::FocusPane::Inspector;
            let (_buf_insp, txt_insp) = draw_to_string(&mut state, w, h);
            assert!(
                txt_insp.contains("[y]") && txt_insp.contains("[Y]"),
                "missing [y]/[Y] in Inspector footer {lang:?} {w}x{h}:\n{txt_insp}"
            );
            state.focus_pane = broomie_tui::FocusPane::Master;

            // Help overlay renders [y] and [Y] in Active Tab at top, and [y/Y] in Logs & Toasts when scrolled.
            state.show_help = true;
            state.help_scroll = 0;
            let (_buf_help, txt_help) = draw_to_string(&mut state, w, h);
            assert!(
                txt_help.contains("[y]") && txt_help.contains("[Y]"),
                "expected [y] and [Y] in Help overlay Active Tab {lang:?} {w}x{h}:\n{txt_help}"
            );
            let max_help_scroll = state.help_max_scroll.unwrap_or(0);
            state.help_scroll = max_help_scroll;
            let (_buf_help_bot, txt_help_bot) = draw_to_string(&mut state, w, h);
            assert!(
                txt_help_bot.contains("[y/Y]"),
                "expected [y/Y] in scrolled Help overlay {lang:?} {w}x{h}:\n{txt_help_bot}"
            );
            state.help_scroll = 0;
            state.show_help = false;
        }
    }
}

#[test]
fn tui_update_detects_background_work_and_offers_force_update_en_vi() {
    use broomie_core::{
        BackendMode, BackgroundJobInfo, BackgroundJobState, DEFAULT_UPDATE_REPO, DaemonStatusInfo,
        UpdateCheckResult, UpdatePackage,
    };

    let backend = Arc::new(MockCoreBackend::new());
    let release = UpdateCheckResult {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: None,
        sha256_url: None,
        notes_excerpt: Some("Force update test release".to_string()),
        checked_at: Some(Utc::now()),
        next_check_at: Some(Utc::now() + chrono::Duration::hours(12)),
        from_cache: false,
        assets: Vec::new(),
        ..Default::default()
    };

    for lang in [Language::En, Language::Vi] {
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            backend.paths(),
            Some(TabId::Cleaner),
        );
        state.language = lang;

        // 1. Simulate an active in-app background scan + active running daemon job.
        let _ = state.apply_action(Action::TriggerScan);
        assert!(state.is_busy);
        state.daemon_status_info = Some(DaemonStatusInfo {
            pid: 4242,
            binary_version: "0.8.0".to_string(),
            build_id: "test-build".to_string(),
            protocol_version: 1,
            uptime_secs: 90,
            persistent: true,
            idle_timeout_secs: None,
            connected_clients: 1,
            active_commands: 1,
            active_jobs: 1,
            total_jobs: 1,
            sentinel_embedded: false,
            socket_path: "/tmp/broomie.sock".to_string(),
            warm_telemetry_ready: true,
        });
        state.daemon_background_jobs = vec![BackgroundJobInfo {
            job_id: "job-7".to_string(),
            label: "Smart Care scan".to_string(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 2,
            error: None,
            dedup_key: None,
        }];
        state.runtime_info.mode = BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 90,
            active_jobs: 1,
            persistent: true,
            socket_path: "/tmp/broomie.sock".to_string(),
        };

        let bg = state.active_background_work_for_update();
        assert_eq!(
            bg.len(),
            2,
            "expected local + daemon work summaries: {bg:?}"
        );
        assert!(state.has_active_background_for_update());

        let enter_eff = state.apply_action(Action::SelectTab(TabId::Update));
        assert!(state.showing_update_view());
        assert!(
            enter_eff
                .iter()
                .any(|e| matches!(e, TuiEffect::SilentRefreshDaemonJobs))
        );
        state.apply_event(CoreEvent::UpdateCheckReady(Box::new(release.clone())));

        let (_buf_tab, txt_tab) = draw_to_string(&mut state, 120, 36);
        assert!(
            txt_tab.contains("Smart") && txt_tab.contains("Care scan") && txt_tab.contains("[F]"),
            "Update tab must surface background job and [F] Force Update ({lang:?}):\n{txt_tab}"
        );

        // 2. Pressing 'u' opens ApplyUpdate modal showing active work & [f] Force Update.
        let apply_act = map_key_event(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            &state,
        );
        assert_eq!(apply_act, Action::ApplyUpdate);
        state.apply_action(apply_act);
        assert!(matches!(
            state.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::ApplyUpdate)
        ));
        let (_buf_modal, txt_modal) = draw_to_string(&mut state, 120, 36);
        assert!(
            txt_modal.contains("[f]")
                && txt_modal.contains("Smart")
                && txt_modal.contains("Care scan"),
            "Confirm modal must show [f] Force Update and active job ({lang:?}):\n{txt_modal}"
        );

        // Normal [y] / Confirm must pause cleanly while background work is active.
        let blocked_eff = state.apply_action(Action::Confirm);
        assert!(blocked_eff.is_empty());
        assert!(state.confirm_modal.is_some());
        assert!(matches!(
            state.status_banner.as_ref().map(|b| b.level),
            Some(StatusLevel::Warning)
        ));

        // Pressing 'f' inside Confirm modal confirms Force Update & emits PrepareAndApplyForceUpdate.
        let force_act = map_key_event(
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
            &state,
        );
        assert_eq!(force_act, Action::ConfirmForceUpdate);
        let force_eff = state.apply_action(force_act);
        assert!(state.confirm_modal.is_none());
        // Local non-update busy op must be cleared, leaving only the pending daemon stop for runtime.
        assert_eq!(state.active_background_work_for_update().len(), 1);
        assert!(force_eff.iter().any(|e| matches!(
            e,
            TuiEffect::PrepareAndApplyForceUpdate {
                repo,
                target_package: UpdatePackage::Cli,
            } if repo == DEFAULT_UPDATE_REPO
        )));

        // 3. Direct [F] key on Update tab opens ForceApplyUpdate confirmation, [y] executes it.
        state.apply_action(Action::SelectTab(TabId::Update));
        let direct_act = map_key_event(
            KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
            &state,
        );
        assert_eq!(direct_act, Action::ForceUpdate);
        state.apply_action(direct_act);
        assert!(matches!(
            state.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::ForceApplyUpdate)
        ));
        let direct_eff = state.apply_action(Action::Confirm);
        assert!(direct_eff.iter().any(|e| matches!(
            e,
            TuiEffect::PrepareAndApplyForceUpdate {
                repo,
                target_package: UpdatePackage::Cli,
            } if repo == DEFAULT_UPDATE_REPO
        )));

        // 4. Runtime DaemonBusy error redirects cleanly to ForceApplyUpdate confirm modal
        //    with Warning banner + single Warning toast (not clobbered by raw Error).
        state.confirm_modal = None;
        state.dismiss_toasts();
        let unread_before = state.unread_error_count;
        state.apply_event(CoreEvent::Error(
            broomie_core::BroomieError::DaemonBusy {
                active_jobs: 2,
                active_mutating_tasks: 0,
            }
            .to_string(),
        ));
        assert!(matches!(
            state.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::ForceApplyUpdate)
        ));
        let redirect_banner = state
            .status_banner
            .as_ref()
            .expect("warning redirect banner must be set");
        assert_eq!(redirect_banner.level, StatusLevel::Warning);
        assert_eq!(
            redirect_banner.message,
            broomie_tui::tr(lang, "update.daemon_busy_redirect")
        );
        assert_eq!(
            state.toasts.len(),
            1,
            "DaemonBusy redirect must emit only 1 warning toast, got: {:?}",
            state.toasts
        );
        assert_eq!(state.toasts[0].level, StatusLevel::Warning);
        assert_eq!(state.toasts[0].message, redirect_banner.message);
        assert_eq!(state.unread_error_count, unread_before);

        // 5. Compact 80x24 Update view with active background work never clips action pills.
        state.confirm_modal = None;
        state.apply_action(Action::SelectTab(TabId::Update));
        let _ = state.apply_action(Action::TriggerScan);
        let (_buf_80, txt_80) = draw_to_string(&mut state, 80, 24);
        assert!(
            txt_80.contains("[Enter/u]")
                && txt_80.contains("[F]")
                && txt_80.contains("[r]")
                && txt_80.contains("[y]"),
            "Compact 80x24 Update banner clipped action pills ({lang:?}):\n{txt_80}"
        );
    }
}

#[test]
fn tui_force_update_checks_first_when_update_check_missing() {
    use broomie_core::UpdateCheckResult;

    let backend = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Update),
    );
    state.update_check = None;

    let effects = state.apply_action(Action::ForceUpdate);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::CheckUpdate { .. })))
    );
    assert!(state.confirm_modal.is_none());

    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.1".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.1".to_string(),
        asset_name: Some("broomie.tar.xz".to_string()),
        asset_url: None,
        sha256_url: None,
        notes_excerpt: None,
        checked_at: Some(Utc::now()),
        next_check_at: Some(Utc::now() + chrono::Duration::hours(12)),
        from_cache: false,
        assets: Vec::new(),
        ..Default::default()
    })));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ForceApplyUpdate)
    ));
}

#[tokio::test]
async fn tui_ctrl_c_variants_always_quit_and_footer_shows_quit_hint() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // 1. Ctrl+c, Ctrl+C (CapsLock/Shift), and raw ETX (\x03) quit across normal & modal states.
    for key in [
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        KeyEvent::new(KeyCode::Char('C'), KeyModifiers::CONTROL),
        KeyEvent::new(
            KeyCode::Char('C'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ),
        KeyEvent::new(KeyCode::Char('\x03'), KeyModifiers::NONE),
    ] {
        assert_eq!(map_key_event(key, &state), Action::Quit);
        state.show_help = true;
        assert_eq!(map_key_event(key, &state), Action::Quit);
        state.show_help = false;
        state.search_active = true;
        assert_eq!(map_key_event(key, &state), Action::Quit);
        state.search_active = false;
        state.apply_action(Action::OpenCommandPalette);
        assert_eq!(map_key_event(key, &state), Action::Quit);
        state.apply_action(Action::Cancel);
    }

    // 2. Footer always surfaces both Help ([?]) and Quit ([q]) in EN and VI at 80x24 & 120x36.
    state.language = Language::En;
    let (_b80_en, txt80_en) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt80_en.contains("[?] Help") && txt80_en.contains("[q] Quit"),
        "expected [?] Help and [q] Quit in EN 80x24 footer:\n{txt80_en}"
    );
    state.language = Language::Vi;
    let (_b80_vi, txt80_vi) = draw_to_string(&mut state, 80, 24);
    assert!(
        txt80_vi.contains("[?] Trợ giúp") && txt80_vi.contains("[q] Thoát"),
        "expected [?] Trợ giúp and [q] Thoát in VI 80x24 footer:\n{txt80_vi}"
    );
}

#[tokio::test]
async fn cleanup_sort_across_cleaner_dev_and_orphans_with_selection_and_inspector_stability() {
    use broomie_core::analyzer::{OrphanedAppEntry, RemnantConfidence, RemnantKind};
    use broomie_core::cleaners::privacy::{OsTraceEntry, OsTraceKind};
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, RiskLevel,
    };
    use broomie_tui::{CleanupSortBy, CloudSortBy, DevSortBy, DomainSortBy, OrphanSortBy};

    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();

    // 1. Standard Cleanup (Items): defaults to Size ↓ (largest first), preserves selection & inspector on sort
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.cleaner_subview = CleanerSubView::Items;
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Size);
    assert!(state.cleaner_sort_desc);
    let initial_ids: Vec<&str> = state
        .cleaner_items()
        .iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        initial_ids,
        vec![
            "system.linux:journalctl",         // 512 MiB
            "browser.firefox:cache2",          // 195 MiB
            "app.vscode:cached_data",          // 110 MiB
            "system.common:thumbnails",        // 48 MiB
            "privacy.browser:firefox_cookies", // 4 MiB
        ]
    );

    // Highlight Firefox Cache2 (index 1) and toggle checkbox on Thumbnail Cache
    state.cleaner_selected = 1;
    state.selected_item_ids.clear();
    state
        .selected_item_ids
        .insert("system.common:thumbnails".to_string());
    let inspected_id = "browser.firefox:cache2";

    // Press `O` -> Size ↑ (smallest first), Firefox Cache2 moves to index 3, cursor + Inspector follow it!
    let act_upper_o = map_key_event(
        KeyEvent::new(KeyCode::Char('O'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(act_upper_o, Action::ToggleCleanupSortDir);
    state.apply_action(act_upper_o);
    assert!(!state.cleaner_sort_desc);
    assert_eq!(
        state.cleaner_items()[0].id,
        "privacy.browser:firefox_cookies"
    );
    assert_eq!(
        state.cleaner_items()[state.cleaner_selected].id,
        inspected_id
    );
    assert!(state.selected_item_ids.contains("system.common:thumbnails"));
    let (_b_insp, txt_insp) = draw_to_string(&mut state, 140, 36);
    assert!(txt_insp.contains("browser.firefox:cache2"));
    assert!(txt_insp.contains("Sort: Size"));

    // Press `o` -> Name ↑, then Risk ↑, then Category ↑, then back to Size ↓
    let act_o = map_key_event(
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_o, Action::CycleCleanupSort);
    state.apply_action(act_o.clone());
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Name);
    assert!(!state.cleaner_sort_desc);
    assert_eq!(state.cleaner_items()[0].label, "Firefox Cache2");
    assert_eq!(
        state.cleaner_items()[state.cleaner_selected].id,
        inspected_id
    );

    state.apply_action(act_o.clone());
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Risk);
    assert_eq!(state.cleaner_items()[0].risk, RiskLevel::Safe);
    assert_eq!(
        state.cleaner_items()[state.cleaner_selected].id,
        inspected_id
    );

    state.apply_action(act_o.clone());
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Category);
    assert_eq!(state.cleaner_items()[0].category, CleanerCategory::System);
    assert_eq!(
        state.cleaner_items()[state.cleaner_selected].id,
        inspected_id
    );

    state.apply_action(act_o);
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Size);
    assert!(state.cleaner_sort_desc);
    assert_eq!(
        state.cleaner_items()[state.cleaner_selected].id,
        inspected_id
    );

    // Mouse click on Sort pill & Dir pill in Cleaner bar works!
    let (_b_clk, _txt_clk) = draw_to_string(&mut state, 80, 24);
    let cycle_rect = state
        .view_action_areas
        .iter()
        .find(|(a, _)| *a == Action::CycleCleanupSort)
        .expect("clickable cleaner sort pill")
        .1;
    assert!(cycle_rect.x + cycle_rect.width <= 80);
    state.apply_action(Action::MouseClick(cycle_rect.x, cycle_rect.y));
    assert_eq!(state.cleaner_sort_by, CleanupSortBy::Name);

    let dir_rect = state
        .view_action_areas
        .iter()
        .find(|(a, _)| *a == Action::ToggleCleanupSortDir)
        .expect("clickable cleaner dir pill")
        .1;
    assert!(dir_rect.x + dir_rect.width <= 80);
    state.apply_action(Action::MouseClick(dir_rect.x, dir_rect.y));
    assert!(state.cleaner_sort_desc);
    state.apply_action(Action::SortCleanupBySize);

    // 2. Domain Privacy: Size ↓ (default), Domain, Browser, Cookies + selection/inspector stability
    state.cleaner_subview = CleanerSubView::DomainPrivacy;
    state.browser_domains = vec![
        DomainStorageEntry {
            domain: "z-small.example".to_string(),
            browsers: vec!["Safari".to_string()],
            cookie_count: 50,
            history_count: 1,
            local_storage_bytes: 100,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 100,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "a-huge.example".to_string(),
            browsers: vec!["Firefox".to_string()],
            cookie_count: 5,
            history_count: 2,
            local_storage_bytes: 5_000_000,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 5_000_000,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "m-mid.example".to_string(),
            browsers: vec!["Chrome".to_string()],
            cookie_count: 20,
            history_count: 3,
            local_storage_bytes: 50_000,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 50_000,
            is_allowlisted: true,
            is_suggested_login: true,
            has_long_lived_auth_cookie: false,
        },
    ];
    assert_eq!(state.domain_sort_by, DomainSortBy::Size);
    assert_eq!(state.filtered_browser_domains()[0].domain, "a-huge.example");
    state.domain_selected = 2; // z-small.example
    state
        .selected_domain_names
        .insert("m-mid.example".to_string());

    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.domain_sort_by, DomainSortBy::Domain);
    assert_eq!(state.filtered_browser_domains()[0].domain, "a-huge.example");
    assert_eq!(
        state.filtered_browser_domains()[state.domain_selected].domain,
        "z-small.example"
    );

    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.domain_sort_by, DomainSortBy::Browser);
    assert_eq!(state.filtered_browser_domains()[0].domain, "m-mid.example"); // Chrome
    assert_eq!(
        state.filtered_browser_domains()[state.domain_selected].domain,
        "z-small.example"
    );

    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.domain_sort_by, DomainSortBy::Cookies);
    assert_eq!(
        state.filtered_browser_domains()[0].domain,
        "z-small.example"
    ); // 50 cookies
    assert!(state.selected_domain_names.contains("m-mid.example"));

    // 3. Cloud Storage: Size ↓ (default), Name, Provider, Status
    state.cleaner_subview = CleanerSubView::CloudStorage;
    if let Some(summary) = &mut state.scan_summary {
        summary.items.extend([
            CleanItem {
                id: "cloud:onedrive".to_string(),
                cleaner_id: "system.cloud_dehydrate".to_string(),
                label: "OneDrive local copy: deck.pptx".to_string(),
                path: state.paths.home.join("OneDrive/deck.pptx"),
                allowed_root: None,
                size_bytes: 200 * 1024 * 1024,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CloudDehydrate,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "cloud:dropbox_cache".to_string(),
                cleaner_id: "system.cloud_dehydrate".to_string(),
                label: "Dropbox internal cache".to_string(),
                path: state.paths.home.join("Dropbox/.dropbox.cache"),
                allowed_root: None,
                size_bytes: 50 * 1024 * 1024,
                file_count: 12,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ]);
    }
    assert_eq!(state.cloud_sort_by, CloudSortBy::Size);
    assert_eq!(state.cloud_clean_items()[0].id, "cloud:onedrive");
    state.cloud_selected = 0; // cloud:onedrive
    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.cloud_sort_by, CloudSortBy::Name);
    assert_eq!(state.cloud_clean_items()[0].id, "cloud:dropbox_cache");
    assert_eq!(
        state.cloud_clean_items()[state.cloud_selected].id,
        "cloud:onedrive"
    );
    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.cloud_sort_by, CloudSortBy::Provider);
    assert_eq!(state.cloud_clean_items()[0].id, "cloud:dropbox_cache"); // Dropbox < OneDrive
    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.cloud_sort_by, CloudSortBy::Status);
    assert_eq!(state.cloud_clean_items()[0].id, "cloud:onedrive"); // CloudDehydrate before FileDelete

    // 4. OS Traces + External Volume (`o` remains PromptExternalVolumeScan on External, `v`/`O` sort!)
    state.cleaner_subview = CleanerSubView::OsTraces;
    state.os_traces = vec![
        OsTraceEntry {
            id: "tr.small".to_string(),
            kind: OsTraceKind::RecentFilesXbel,
            name: "Alpha Trace".to_string(),
            path: PathBuf::from("/tmp/alpha.xbel"),
            size_bytes: 100,
            safe_to_clean: true,
            note: String::new(),
        },
        OsTraceEntry {
            id: "tr.big".to_string(),
            kind: OsTraceKind::ShellHistoryAuditNote,
            name: "Zeta History".to_string(),
            path: PathBuf::from("/tmp/zeta_hist"),
            size_bytes: 9000,
            safe_to_clean: false,
            note: String::new(),
        },
    ];
    assert_eq!(state.filtered_os_traces()[0].id, "tr.big");
    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.filtered_os_traces()[0].id, "tr.small");

    state.cleaner_subview = CleanerSubView::External;
    state.external_volume_items = vec![
        CleanItem {
            id: "ext.small".to_string(),
            cleaner_id: "external.junk".to_string(),
            label: "Alpha Ext".to_string(),
            path: PathBuf::from("/mnt/usb/alpha"),
            allowed_root: None,
            size_bytes: 512,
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
        },
        CleanItem {
            id: "ext.big".to_string(),
            cleaner_id: "external.junk".to_string(),
            label: "Zeta Ext".to_string(),
            path: PathBuf::from("/mnt/usb/zeta"),
            allowed_root: None,
            size_bytes: 4096,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
    ];
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
            &state
        ),
        Action::PromptExternalVolumeScan
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &state
        ),
        Action::CycleCleanupSort
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('O'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleCleanupSortDir
    );
    assert_eq!(state.filtered_external_volume_items()[0].id, "ext.big");
    state.apply_action(Action::CycleCleanupSort);
    assert_eq!(state.filtered_external_volume_items()[0].id, "ext.small");

    // 5. Developer Cleanup (`DevCaches`): Size ↓ (default), Name, Risk, Ecosystem + selection & inspector stability
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    state.dev_subview = DevSubView::Caches;
    assert_eq!(state.dev_sort_by, DevSortBy::Size);
    assert!(state.dev_sort_desc);
    assert_eq!(state.dev_items()[0].id, "dev.project:stale_rust"); // 1.4 GiB > 620 MiB
    state.dev_selected = 1; // dev.rust:cargo_cache
    state.apply_action(Action::CycleDevSort);
    assert_eq!(state.dev_sort_by, DevSortBy::Name);
    assert_eq!(state.dev_items()[0].id, "dev.rust:cargo_cache");
    assert_eq!(
        state.dev_items()[state.dev_selected].id,
        "dev.rust:cargo_cache"
    );
    state.apply_action(Action::ToggleDevSortDir);
    assert!(state.dev_sort_desc);
    assert_eq!(state.dev_items()[0].id, "dev.project:stale_rust");
    assert_eq!(
        state.dev_items()[state.dev_selected].id,
        "dev.rust:cargo_cache"
    );

    // 6. Orphaned App Data (`Apps -> Orphans`): Size ↓ (default), Confidence, Name, Kind
    state.apply_action(Action::SelectTab(TabId::Apps));
    state.tools_subview = ToolsSubView::Orphans;
    state.orphaned_app_data = vec![
        OrphanedAppEntry {
            id: "orph.med_huge".to_string(),
            app_guess: "ZetaApp".to_string(),
            path: PathBuf::from("/tmp/zeta"),
            size_bytes: 900 * 1024 * 1024,
            kind: RemnantKind::Log,
            confidence: RemnantConfidence::Medium,
            reason: "Old log dir".to_string(),
            selected_by_default: false,
        },
        OrphanedAppEntry {
            id: "orph.high_small".to_string(),
            app_guess: "AlphaApp".to_string(),
            path: PathBuf::from("/tmp/alpha"),
            size_bytes: 10 * 1024 * 1024,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: "No bundle".to_string(),
            selected_by_default: true,
        },
    ];
    assert_eq!(state.orphan_sort_by, OrphanSortBy::Size);
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "orph.med_huge");
    state.orphan_selected = 1; // orph.high_small
    state
        .selected_orphan_ids
        .insert("orph.med_huge".to_string());

    let act_orph_o = map_key_event(
        KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_orph_o, Action::CycleOrphanSort);
    state.apply_action(act_orph_o);
    assert_eq!(state.orphan_sort_by, OrphanSortBy::Confidence);
    assert!(state.orphan_sort_desc);
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "orph.high_small");
    assert_eq!(
        state.filtered_orphaned_app_data()[state.orphan_selected].id,
        "orph.high_small"
    );
    assert!(state.selected_orphan_ids.contains("orph.med_huge"));

    state.apply_action(Action::ToggleOrphanSortDir);
    assert!(!state.orphan_sort_desc);
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "orph.med_huge");
    assert_eq!(
        state.filtered_orphaned_app_data()[state.orphan_selected].id,
        "orph.high_small"
    );

    // 7. Command Palette, Help Overlay, Mini-HUD Footer, and 80x24 EN & VI Rendering
    state.apply_action(Action::OpenCommandPalette);
    let palette_labels: Vec<&str> = state
        .filtered_palette_commands()
        .iter()
        .map(|c| c.label)
        .collect();
    assert!(
        palette_labels
            .iter()
            .any(|l| l.contains("Cleaner: Sort by Size"))
    );
    assert!(
        palette_labels
            .iter()
            .any(|l| l.contains("Developer Cleanup: Cycle Sort"))
    );
    assert!(
        palette_labels
            .iter()
            .any(|l| l.contains("Orphaned App Data: Cycle Sort"))
    );
    state.apply_action(Action::Cancel);

    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let expected_sort_word = match lang {
            Language::En => "Sort:",
            Language::Vi => "Sắp xếp:",
            _ => unreachable!(),
        };
        let expected_footer = match lang {
            Language::En => "[o/O] Sort",
            Language::Vi => "[o/O] Sắp xếp",
            _ => unreachable!(),
        };

        state.active_tab = TabId::Cleaner;
        for sub in [
            CleanerSubView::Items,
            CleanerSubView::OsTraces,
            CleanerSubView::DomainPrivacy,
            CleanerSubView::CloudStorage,
            CleanerSubView::External,
        ] {
            state.cleaner_subview = sub;
            let (_buf, txt) = draw_to_string(&mut state, 80, 24);
            assert!(
                txt.contains(expected_sort_word),
                "80x24 Cleaner::{sub:?} ({lang:?}) missing `{expected_sort_word}`:\n{txt}"
            );
            if sub == CleanerSubView::External {
                let ext_footer = match lang {
                    Language::En => "[v/O] Sort",
                    Language::Vi => "[v/O] Sắp xếp",
                    _ => unreachable!(),
                };
                assert!(
                    txt.contains(ext_footer),
                    "80x24 External ({lang:?}) missing `{ext_footer}`:\n{txt}"
                );
            } else {
                assert!(
                    txt.contains(expected_footer),
                    "80x24 Cleaner::{sub:?} ({lang:?}) missing `{expected_footer}`:\n{txt}"
                );
            }
            assert!(
                state
                    .view_action_areas
                    .iter()
                    .all(|(_, r)| r.x + r.width <= 80 && r.y < 24),
                "80x24 Cleaner::{sub:?} ({lang:?}) clickable area out of bounds"
            );
        }

        state.active_tab = TabId::DevCaches;
        state.dev_subview = DevSubView::Caches;
        let (_buf_d, txt_d) = draw_to_string(&mut state, 80, 24);
        assert!(txt_d.contains(expected_sort_word));
        assert!(txt_d.contains(expected_footer));

        state.active_tab = TabId::Apps;
        state.tools_subview = ToolsSubView::Orphans;
        let (_buf_o, txt_o) = draw_to_string(&mut state, 80, 24);
        assert!(txt_o.contains(expected_sort_word));
        assert!(txt_o.contains(expected_footer));

        // Help overlay includes sort shortcuts
        state.show_help = true;
        let (_buf_h, txt_h) = draw_to_string(&mut state, 80, 24);
        assert!(txt_h.contains("[o/O]"));
        state.show_help = false;
    }
}

#[tokio::test]
async fn dev_deletion_mode_defaults_permanent_while_git_worktrees_stay_trash() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Trash);
    assert_eq!(state.dev_deletion_mode, DeletionMode::Permanent);
    assert_eq!(state.git_worktree_deletion_mode, DeletionMode::Trash);
    assert_eq!(state.active_deletion_mode(), DeletionMode::Trash);

    // Switching to DevCaches defaults Caches / Docker / AI Models / Agent Storage to Permanent
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    state.dev_subview = DevSubView::Caches;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);
    state.dev_subview = DevSubView::Docker;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);
    state.dev_subview = DevSubView::AiModels;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);
    state.dev_subview = DevSubView::AgentStorage;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);

    // Git Worktrees strictly default to Trash
    state.dev_subview = DevSubView::GitHygiene;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Trash);

    // Switching away and back preserves DevCaches mode without resetting
    state.dev_subview = DevSubView::Caches;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert_eq!(state.active_deletion_mode(), DeletionMode::Trash);
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);

    // Confirm modal for DevCaches uses Permanent Delete without scary personal-data warning
    let dev_item = broomie_core::cleaners::CleanItem {
        id: "dev.cargo".to_string(),
        cleaner_id: "dev.rust".to_string(),
        label: "Cargo Registry Cache".to_string(),
        path: backend.paths().home.join(".cargo/registry/cache"),
        allowed_root: Some(backend.paths().home.join(".cargo")),
        category: broomie_core::cleaners::CleanerCategory::DevGlobal,
        size_bytes: 2 * 1024 * 1024 * 1024,
        file_count: 500,
        risk: broomie_core::cleaners::RiskLevel::Safe,
        method: broomie_core::cleaners::CleanMethod::FileDelete,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
        selected_by_default: true,
    };
    state.scan_summary = Some(broomie_core::ScanSummary {
        profile: ScanProfile::Dev,
        total_bytes: dev_item.size_bytes,
        selected_bytes: dev_item.size_bytes,
        items: vec![dev_item],
        duration_ms: 5,
    });
    state.selected_item_ids.insert("dev.cargo".to_string());

    state.apply_action(Action::TriggerClean);
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("DevCaches TriggerClean opens confirm modal");
    assert!(modal.message.contains("Permanently delete"));
    assert!(modal.message.contains("regenerable dev caches"));
    assert!(
        !modal
            .message
            .contains(broomie_i18n::tr(Language::En, "delete_mode.danger_warning"))
    );

    let eff = state.apply_action(Action::Confirm);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { .. })
    )));
    state.apply_event(CoreEvent::ActiveCleanBlockers(
        broomie_core::ActiveCleanBlockersReport::default(),
    ));
    assert!(matches!(
        state.locksmith_retry_command.take(),
        Some(CoreCommand::CleanItems {
            mode: DeletionMode::Permanent,
            ..
        })
    ));

    // CycleDeletionMode skips Trash on Caches / Docker / AiModels / AgentStorage while preserving Trash on GitHygiene.
    state.config.ui_mode = broomie_core::UiMode::Standard;
    for subview in [
        DevSubView::Caches,
        DevSubView::Docker,
        DevSubView::AiModels,
        DevSubView::AgentStorage,
    ] {
        state.dev_subview = subview;
        state.dev_deletion_mode = DeletionMode::Permanent;
        assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);
        state.apply_action(Action::CycleDeletionMode);
        assert_eq!(
            state.dev_deletion_mode,
            DeletionMode::DryRun,
            "CycleDeletionMode in Standard on {subview:?} must go Permanent -> DryRun (skip Trash)"
        );
        state.apply_action(Action::CycleDeletionMode);
        assert_eq!(
            state.dev_deletion_mode,
            DeletionMode::Permanent,
            "CycleDeletionMode in Standard on {subview:?} must go DryRun -> Permanent (skip Trash)"
        );
    }
    state.dev_subview = DevSubView::GitHygiene;
    assert_eq!(state.git_worktree_deletion_mode, DeletionMode::Trash);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.git_worktree_deletion_mode, DeletionMode::Permanent);
}

#[tokio::test]
async fn scheduled_dev_cache_sweep_renders_and_dispatches_across_en_vi() {
    let (_backend, mut state) = populated_mock_state().await;
    state.dismiss_toasts();
    state.apply_action(Action::SelectTab(TabId::Schedules));

    // Advance selection to dev-cache-sweep and seed active timer metadata
    for _ in 0..3 {
        state.apply_action(Action::CycleHygieneProfile);
    }
    state.apply_event(CoreEvent::HygieneTimerUpdated {
        profile_name: "dev-cache-sweep".to_string(),
        status: broomie_core::monitor::TimerStatus {
            installed: true,
            backend: "systemd-user".to_string(),
            unit_path: Some(PathBuf::from("/tmp/broomie-hygiene-dev-cache-sweep.timer")),
            interval_minutes: Some(72 * 60),
            detail: "installed".to_string(),
            active: Some(true),
            last_run_at: Some("2026-12-05T10:00:00Z".to_string()),
            next_run_at: Some("2026-12-08T10:00:00Z".to_string()),
            ..Default::default()
        },
    });

    // Render inspector clearly at both 80x24 (focused inspector) and 120x40 in EN & VI
    state.optimizations = None;
    state.language = Language::En;
    state.focus_pane = broomie_tui::FocusPane::Inspector;
    let (_b80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("Dev Cache Sweep"));
    assert!(txt80.contains("Permanent Delete"));

    state.focus_pane = broomie_tui::FocusPane::Master;
    let (_b120, txt120) = draw_to_string(&mut state, 120, 40);
    assert!(txt120.contains("Dev Cache Sweep"));
    assert!(txt120.contains("mise prune -y"));
    assert!(txt120.contains("go clean -cache"));
    assert!(txt120.contains("Only items marked Safe are auto-cleaned"));
    assert!(txt120.contains("Safe Junk Categories"));
    assert!(txt120.contains("2026-12-05 10:00 UTC"));
    assert!(txt120.contains("2026-12-08 10:00 UTC"));
    assert!(
        txt120.contains("Timer ON (systemd-user)"),
        "Schedules must render the substituted timer backend, never a raw {{0}}:\n{txt120}"
    );
    assert!(!txt120.contains("{0}"));

    state.language = Language::Vi;
    let (_b_vi, txt_vi) = draw_to_string(&mut state, 120, 40);
    assert!(txt_vi.contains("Dọn Cache Dev Định Kỳ"));
    assert!(txt_vi.contains("Xóa vĩnh viễn"));
    assert!(txt_vi.contains("Mỗi 3 ngày (72g)"));
    assert!(txt_vi.contains("Hẹn giờ BẬT (systemd-user)"));
    assert!(!txt_vi.contains("{0}"));

    // Palette contains dev-cache-sweep commands
    state.language = Language::En;
    state.apply_action(Action::OpenCommandPalette);
    let palette = state.filtered_palette_commands();
    assert!(palette.iter().any(|c| c.id == "hygiene.dev_sweep_toggle"));
    assert!(palette.iter().any(|c| c.id == "hygiene.dev_sweep_run"));
    assert!(palette.iter().any(|c| c.id == "hygiene.dev_sweep_dry"));
}

#[tokio::test]
async fn tui_elevation_auto_skip_toctou_fallback_and_native_preference_routing() {
    use broomie_core::platform::{ElevationCredential, ElevationTool, OsKind, PrivilegeLevel};
    use broomie_core::{ElevationPreference, TouchIdStatus};

    let mock_backend = Arc::new(
        MockCoreBackend::new()
            .with_elevation_password("secret")
            .with_passwordless_elevation(true),
    );
    let backend: Arc<dyn CoreBackend> = mock_backend.clone();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
    )
    .await;

    let locked_id = state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .expect("elevated fixture item")
        .id
        .clone();
    state.selected_item_ids.clear();
    state.selected_item_ids.insert(locked_id.clone());

    // 1. Always show ConfirmModal first, even when sudo -n is active; probe updates badge cleanly.
    let trigger_eff = state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_some());
    assert!(state.elevation_modal.is_none());
    let probe_gen = trigger_eff
        .iter()
        .find_map(|e| match e {
            TuiEffect::ProbePasswordlessElevation { probe_gen } => Some(*probe_gen),
            _ => None,
        })
        .expect("ProbePasswordlessElevation emitted");
    state.apply_passwordless_probe_result(probe_gen, backend.has_passwordless_elevation());
    assert!(state.passwordless_elevation_active);

    let (_buf_en, txt_en) = draw_to_string(&mut state, 120, 38);
    assert!(txt_en.contains("Active sudo session detected"));
    state.language = Language::Vi;
    let (_buf_vi, txt_vi) = draw_to_string(&mut state, 120, 38);
    assert!(txt_vi.contains("Phát hiện phiên sudo đang mở"));
    state.language = Language::En;

    // 2. Confirm + active sudo -n auto-skips ElevationModal and executes with empty Password
    let confirm_eff = state.apply_action(Action::Confirm);
    let modal = match confirm_eff.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(m) => *m,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let resolved_eff =
        state.apply_elevation_confirm_resolution(modal, backend.has_passwordless_elevation());
    assert!(state.elevation_modal.is_none());
    assert!(state.pending_passwordless_fallback.is_some());
    let cmd = match resolved_eff.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    assert!(matches!(
        &cmd,
        CoreCommand::CleanItemsElevated {
            credential: ElevationCredential::Password(p),
            ..
        } if p.is_empty()
    ));
    dispatch_into_state(&backend, &mut state, cmd).await;
    assert!(state.pending_passwordless_fallback.is_none());
    assert!(state.elevation_modal.is_none());
    assert_eq!(
        state.status_banner.as_ref().unwrap().level,
        StatusLevel::Success
    );

    // 3. TOCTOU expiration fallback: if sudo -n expires between preflight & execution,
    //    ElevationAuthFailed cleanly opens ElevationModal for password entry!
    dispatch_into_state(&backend, &mut state, CoreCommand::ScanOptimizations).await;
    state.apply_action(Action::SelectTab(TabId::Optimize));
    state.tools_subview = ToolsSubView::Optimize;
    let elev_opt_idx = state
        .filtered_optimizations()
        .iter()
        .position(|r| {
            matches!(
                r.action,
                broomie_core::OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            )
        })
        .expect("elevated optimization rule");
    state.tools_selected = elev_opt_idx;
    state.apply_action(Action::EnterItem);
    assert!(state.confirm_modal.is_some());
    let confirm_opt_eff = state.apply_action(Action::Confirm);
    let opt_modal = match confirm_opt_eff.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(m) => *m,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let dispatch_opt_eff = state.apply_elevation_confirm_resolution(opt_modal, true);
    let opt_cmd = match dispatch_opt_eff.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    // Simulate sudo -n ticket expiring right before execution!
    mock_backend.set_passwordless_elevation(false);
    let (tx, mut rx) = mpsc::channel(16);
    let auth_err = backend
        .execute(opt_cmd, tx, CancellationToken::new())
        .await
        .expect_err("expired sudo -n must return ElevationAuthFailed");
    assert!(matches!(
        auth_err,
        broomie_core::BroomieError::ElevationAuthFailed(_)
    ));
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }
    assert!(state.pending_passwordless_fallback.is_none());
    let fallback_modal = state
        .elevation_modal
        .as_ref()
        .expect("TOCTOU fallback must open ElevationModal");
    assert!(fallback_modal.entering_password);
    assert_eq!(fallback_modal.attempts, 1);
    assert!(
        fallback_modal
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("expired"))
    );
    state.elevation_modal = None;

    // 4. NativePrompt preference routing:
    //    (a) Linux Polkit (`pkexec`): dispatches NativePrompt directly without ElevationModal
    state.config.elevation_preference = ElevationPreference::NativePrompt;
    state.apply_action(Action::EnterItem);
    let native_eff = state.apply_action(Action::Confirm);
    assert!(state.elevation_modal.is_none());
    assert!(matches!(
        native_eff.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            credential: ElevationCredential::NativePrompt,
            ..
        })]
    ));

    //    (b) macOS with Touch ID (`pam_tid.so`) enabled routes via suspended TTY `sudo`
    let mut mac_profile = backend.profile();
    mac_profile.os = OsKind::MacOs {
        version: "15.0".to_string(),
    };
    mac_profile.privilege = PrivilegeLevel::User;
    mac_profile.elevation_tools = vec![ElevationTool::Osascript, ElevationTool::Sudo];
    let mut mac_cfg = backend.config();
    mac_cfg.elevation_preference = ElevationPreference::NativePrompt;
    let mut mac_state = AppState::new(mac_profile, mac_cfg, backend.paths(), Some(TabId::Optimize));
    mac_state.tools_subview = ToolsSubView::Optimize;
    mac_state.touchid_status = Some(TouchIdStatus {
        supported_os: true,
        enabled: true,
        legacy_sudo_has_tid: false,
        sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
    });
    dispatch_into_state(&backend, &mut mac_state, CoreCommand::ScanOptimizations).await;
    if let Some(mac_elev_idx) = mac_state.filtered_optimizations().iter().position(|r| {
        matches!(
            r.action,
            broomie_core::OptimizationAction::Command {
                requires_elevation: Some(_),
                ..
            }
        )
    }) {
        mac_state.tools_selected = mac_elev_idx;
        mac_state.apply_action(Action::EnterItem);
        let mac_eff = mac_state.apply_action(Action::Confirm);
        assert!(matches!(
            mac_eff.as_slice(),
            [TuiEffect::RunElevatedCore(CoreCommand::ApplyOptimization {
                credential: ElevationCredential::NativePrompt,
                ..
            })]
        ));
    }

    //    (c) Render Settings ID 33 in EN & VI
    state.active_tab = TabId::Settings;
    state.expand_and_select_setting(33);
    state.language = Language::En;
    let (_b_set_en, txt_set_en) = draw_to_string(&mut state, 120, 42);
    assert!(txt_set_en.contains("Elevation Prompt"));
    assert!(txt_set_en.contains("Native OS Prompt"));
    state.language = Language::Vi;
    let (_b_set_vi, txt_set_vi) = draw_to_string(&mut state, 120, 42);
    assert!(txt_set_vi.contains("Cách xác thực quản trị"));
    assert!(txt_set_vi.contains("Hộp thoại hệ thống"));
}

#[tokio::test]
async fn tui_btrfs_volume_breakdown_and_optimize_dry_run_cross_platform() {
    use broomie_core::analyzer::VolumeSpaceBreakdown;
    use broomie_core::analyzer::btrfs::{
        BtrfsMetadataAllocation, BtrfsMountEntry, BtrfsVolumeAudit, SnapperConfigSummary,
    };
    use broomie_core::platform::{
        ElevationPlan, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel,
    };
    use broomie_core::{
        OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationReport,
        OptimizationRisk, OptimizationSeverity, OptimizationSummary,
    };

    let (_backend, mut state) = populated_mock_state().await;
    let gib = 1024_u64 * 1024 * 1024;
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    state.volume_space_breakdown = Some(VolumeSpaceBreakdown {
        mount_point: PathBuf::from("/"),
        filesystem: "btrfs".to_string(),
        total_bytes: 500 * gib,
        used_bytes: 200 * gib,
        available_bytes: 300 * gib,
        scanned_bytes: 150 * gib,
        purgeable_bytes: 0,
        apfs_local_snapshots_bytes: 0,
        apfs_snapshots: Vec::new(),
        container_other_volumes_bytes: 0,
        unreadable_or_hidden_bytes: 0,
        cloud_placeholder_apparent_bytes: 0,
        btrfs_audit: Some(BtrfsVolumeAudit {
            mounts: vec![BtrfsMountEntry {
                device: "/dev/mapper/root".to_string(),
                mount_point: PathBuf::from("/"),
                subvol: Some("/@".to_string()),
                options: "rw,compress=zstd:3".to_string(),
            }],
            metadata: Some(BtrfsMetadataAllocation {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mount_point: PathBuf::from("/"),
                profile_label: "DUP".to_string(),
                is_dup: true,
                dup_multiplier: 2,
                bytes_used: 18 * gib,
                total_bytes: 28 * gib,
                disk_used: 36 * gib,
                disk_total: 56 * gib,
                sparse_bytes: 10 * gib,
                physical_sparse_bytes: 20 * gib,
                data_bytes_used: None,
                data_total_bytes: None,
                exclusive_operation: Some("none".to_string()),
            }),
            snapper_configs: vec![SnapperConfigSummary {
                name: "root".to_string(),
                subvolume: PathBuf::from("/"),
                fstype: "btrfs".to_string(),
                number_limit: Some("5".to_string()),
                timeline_create: true,
            }],
            snapper_snapshots: Vec::new(),
            btrfs_subvolumes: Vec::new(),
            accessible_snapshot_count: None,
            root_required_for_snapshots: true,
            cli_hints: vec!["sudo snapper -c root list".to_string()],
            qgroups: Vec::new(),
        }),
        reconciliation: None,
        notes: Vec::new(),
        ..Default::default()
    });

    state.language = Language::En;
    let (_b_disk, txt_disk) = draw_to_string(&mut state, 200, 120);
    assert!(txt_disk.contains("Btrfs & Snapper Audit"));
    assert!(txt_disk.contains("Btrfs Metadata Chunks"));
    assert!(txt_disk.contains("Physical Metadata Impact"));
    assert!(txt_disk.contains("sudo snapper -c root list"));

    // Tools -> Optimize inspector + [D] dry-run + Enter confirmation modal (EN + VI)
    let linux_prof = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        privilege: PrivilegeLevel::User,
        ..state.profile.clone()
    };
    let btrfs_rec = OptimizationRecommendation {
        id: "opt.storage.btrfs_metadata_balance".to_string(),
        title: "Light Btrfs Metadata Balance (-musage=50 /)".to_string(),
        category: OptimizationCategory::Filesystem,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Sparse Btrfs metadata chunks".to_string(),
            evidence: vec!["18.0 GiB used / 28.0 GiB allocated".to_string()],
            why_it_matters: "Prevent false ENOSPC".to_string(),
            expected_outcome: "Runs btrfs balance start -musage=50 /".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            requires_elevation: ElevationPlan::for_command(
                &linux_prof,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "Run safe light Btrfs metadata balance",
            ),
        },
        reversible: false,
    };
    let pac_rec = OptimizationRecommendation {
        id: "opt.system.paccache_keep1".to_string(),
        title: "Prune Installed Pacman Cache Keeping Latest 1".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Old package archives cached".to_string(),
            evidence: vec!["124 candidates (2.15 GiB)".to_string()],
            why_it_matters: "Save disk space safely".to_string(),
            expected_outcome: "Runs paccache -rk1".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "paccache".to_string(),
            args: vec!["-rk1".to_string()],
            requires_elevation: ElevationPlan::for_command(
                &linux_prof,
                "paccache",
                &["-rk1"],
                "Prune pacman cache",
            ),
        },
        reversible: false,
    };

    state.active_tab = TabId::Optimize;
    state.tools_subview = ToolsSubView::Optimize;
    state.optimizations = Some(OptimizationReport {
        recommendations: vec![btrfs_rec, pac_rec],
        scanned_rules: 2,
        duration_ms: 1,
    });
    state.tools_selected = 0;

    state.language = Language::En;
    let (_b_opt_en, txt_opt_en) = draw_to_string(&mut state, 200, 90);
    assert!(txt_opt_en.contains("musage=50"));
    assert!(txt_opt_en.contains("[D]"));

    state.language = Language::Vi;
    let (_b_opt_vi, txt_opt_vi) = draw_to_string(&mut state, 200, 90);
    assert!(txt_opt_vi.contains("metadata"));

    // Pressing 'D' triggers DryRunSelectedOptimization without confirm modal or elevation
    let dry_fx = state.apply_action(Action::DryRunSelectedOptimization);
    assert!(state.confirm_modal.is_none());
    assert!(matches!(
        dry_fx.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            dry_run: true,
            ..
        })]
    ));

    // Pressing Enter opens ConfirmModal showing exact command + EN/VI safety notes
    state.language = Language::En;
    state.apply_action(Action::EnterItem);
    let modal = state.confirm_modal.as_ref().expect("confirm modal opened");
    assert!(modal.message.contains("btrfs balance start -musage=50 /"));
    assert!(modal.message.contains("Manual-only"));
}

#[tokio::test]
async fn tui_session_elevation_password_caching_lifecycle_and_invalidation() {
    use std::sync::Mutex;

    use broomie_core::platform::{ElevationCredential, ElevationPlan, PlatformProfile};
    use broomie_core::{
        BroomieConfig, BroomieError, ElevationPreference, OptimizationAction, OptimizationCategory,
        OptimizationRecommendation, OptimizationReport, OptimizationRisk, OptimizationSeverity,
        OptimizationSummary,
    };

    struct DynamicPasswordBackend {
        inner: MockCoreBackend,
        expected_password: Arc<Mutex<String>>,
    }

    impl CoreBackend for DynamicPasswordBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let expected = self
                .expected_password
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let invalid_msg = match &cmd {
                CoreCommand::CleanItemsElevated {
                    credential: ElevationCredential::Password(p),
                    ..
                }
                | CoreCommand::ApplyOptimization {
                    credential: ElevationCredential::Password(p),
                    ..
                }
                | CoreCommand::SetTouchId {
                    credential: ElevationCredential::Password(p),
                    ..
                }
                | CoreCommand::SlimUniversalApps {
                    credential: ElevationCredential::Password(p),
                    ..
                } if p.expose() != expected => Some("sudo: incorrect password attempt".to_string()),
                _ => None,
            };
            if let Some(msg) = invalid_msg {
                return Box::pin(async move {
                    events
                        .send(CoreEvent::ElevationAuthFailed(msg.clone()))
                        .await
                        .expect("send elevation auth failed event");
                    Err(BroomieError::ElevationAuthFailed(msg))
                });
            }
            self.inner.execute(cmd, events, cancel)
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> broomie_core::platform::StandardPaths {
            self.inner.paths()
        }

        fn has_passwordless_elevation(&self) -> bool {
            self.inner.has_passwordless_elevation()
        }
    }

    let expected_pw = Arc::new(Mutex::new("secret".to_string()));
    let mock = MockCoreBackend::new().with_passwordless_elevation(false);
    let backend: Arc<dyn CoreBackend> = Arc::new(DynamicPasswordBackend {
        inner: mock,
        expected_password: Arc::clone(&expected_pw),
    });

    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Optimize),
    );
    state.tools_subview = ToolsSubView::Optimize;
    state.config.elevation_preference = ElevationPreference::Auto;

    let plan = ElevationPlan::for_command(
        &backend.profile(),
        "sysctl",
        &["-w", "vm.swappiness=10"],
        "Tune kernel swappiness",
    )
    .expect("elevation plan");
    let rec = OptimizationRecommendation {
        id: "opt.test.elevated_tune".to_string(),
        title: "Tune VM Swappiness".to_string(),
        category: OptimizationCategory::Memory,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Moderate,
        summary: OptimizationSummary {
            root_cause: "High swappiness".to_string(),
            evidence: vec!["vm.swappiness=60".to_string()],
            why_it_matters: "Reduces unnecessary swap thrashing".to_string(),
            expected_outcome: "Sets vm.swappiness=10".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "sysctl".to_string(),
            args: vec!["-w".to_string(), "vm.swappiness=10".to_string()],
            requires_elevation: Some(plan),
        },
        reversible: true,
    };
    state.optimizations = Some(OptimizationReport {
        recommendations: vec![rec],
        scanned_rules: 1,
        duration_ms: 1,
    });
    state.tools_selected = 0;

    // 1. Fresh AppState starts with empty session cache.
    assert!(!state.has_cached_session_elevation_password());

    // 2. Confirm elevated action -> sudo -n inactive -> opens ElevationModal.
    state.apply_action(Action::EnterItem);
    assert!(state.confirm_modal.is_some());
    let eff1 = state.apply_action(Action::Confirm);
    let modal1 = match eff1.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(m) => *m,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let resolve1 = state.apply_elevation_confirm_resolution(modal1, false);
    assert!(resolve1.is_empty());
    assert!(state.elevation_modal.is_some());

    // 3. Wrong password must NEVER cache.
    for ch in "wrongpass".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let wrong_eff = state.apply_action(Action::SubmitElevationPassword);
    let wrong_cmd = match wrong_eff.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    let (tx, mut rx) = mpsc::channel(16);
    let err = backend
        .execute(wrong_cmd, tx, CancellationToken::new())
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, BroomieError::ElevationAuthFailed(_)));
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }
    assert!(state.elevation_modal.is_some());
    assert!(!state.has_cached_session_elevation_password());

    // 4. Correct password succeeds and caches in memory; Debug never leaks secret.
    for ch in "secret".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let right_eff = state.apply_action(Action::SubmitElevationPassword);
    let right_cmd = match right_eff.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    dispatch_into_state(&backend, &mut state, right_cmd).await;
    assert!(state.elevation_modal.is_none());
    assert!(state.has_cached_session_elevation_password());

    // 5. Second elevated action: ConfirmModal is STILL mandatory first and shows EN/VI badge!
    state.apply_action(Action::EnterItem);
    assert!(state.confirm_modal.is_some());
    let (_b_en, badge_en) = draw_to_string(&mut state, 120, 38);
    assert!(badge_en.contains("cached for this session"));
    state.language = Language::Vi;
    let (_b_vi, badge_vi) = draw_to_string(&mut state, 120, 38);
    assert!(badge_vi.contains("lưu mật khẩu quản trị trong RAM"));
    state.language = Language::En;

    // Confirming skips ElevationModal and dispatches directly with cached ElevationPassword!
    let eff2 = state.apply_action(Action::Confirm);
    let modal2 = match eff2.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(m) => *m,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let resolve2 = state.apply_elevation_confirm_resolution(modal2, false);
    assert!(state.elevation_modal.is_none());
    assert!(state.pending_cached_elevation_fallback.is_some());
    let cached_cmd = match resolve2.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected direct DispatchCore with cached password, got {other:?}"),
    };
    let dbg_cmd = format!("{cached_cmd:?}");
    assert!(!dbg_cmd.contains("secret"));
    assert!(matches!(
        &cached_cmd,
        CoreCommand::ApplyOptimization {
            credential: ElevationCredential::Password(p),
            ..
        } if p.expose() == "secret"
    ));
    dispatch_into_state(&backend, &mut state, cached_cmd).await;
    assert!(state.pending_cached_elevation_fallback.is_none());
    assert!(state.has_cached_session_elevation_password());

    // 6. Auto-invalidation if OS password changes mid-session -> opens ElevationModal cleanly.
    *expected_pw.lock().unwrap_or_else(|e| e.into_inner()) = "rotated-secret".to_string();
    state.apply_action(Action::EnterItem);
    let eff3 = state.apply_action(Action::Confirm);
    let modal3 = match eff3.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(m) => *m,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    let resolve3 = state.apply_elevation_confirm_resolution(modal3, false);
    let stale_cmd = match resolve3.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    let (tx3, mut rx3) = mpsc::channel(16);
    let stale_err = backend
        .execute(stale_cmd, tx3, CancellationToken::new())
        .await
        .expect_err("stale cached password must fail");
    assert!(matches!(stale_err, BroomieError::ElevationAuthFailed(_)));
    while let Ok(evt) = rx3.try_recv() {
        state.apply_event(evt);
    }
    assert!(!state.has_cached_session_elevation_password());
    assert!(state.pending_cached_elevation_fallback.is_none());
    let fallback_modal = state
        .elevation_modal
        .as_ref()
        .expect("ElevationModal reopened cleanly after cached auth failure");
    assert_eq!(fallback_modal.attempts, 1);
    assert!(
        fallback_modal
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("no longer valid"))
    );

    // Re-enter rotated password -> succeeds and caches new password.
    for ch in "rotated-secret".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let rot_eff = state.apply_action(Action::SubmitElevationPassword);
    let rot_cmd = match rot_eff.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    dispatch_into_state(&backend, &mut state, rot_cmd).await;
    assert!(state.has_cached_session_elevation_password());

    // 7. NativePrompt preference still respects NativePrompt even while cached.
    state.config.elevation_preference = ElevationPreference::NativePrompt;
    state.apply_action(Action::EnterItem);
    let nat_eff = state.apply_action(Action::Confirm);
    assert!(matches!(
        nat_eff.as_slice(),
        [TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            credential: ElevationCredential::NativePrompt,
            ..
        })]
    ));
    state.config.elevation_preference = ElevationPreference::Auto;

    // 8. Manual Lock / Clear via Settings (`K` / row 34) and Permissions (`x`) clears cache.
    state.active_tab = TabId::Settings;
    let lock_key = map_key_event(
        KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(lock_key, Action::ClearSessionElevationPassword);
    state.apply_action(lock_key);
    assert!(!state.has_cached_session_elevation_password());
    assert!(
        state
            .status_banner
            .as_ref()
            .is_some_and(|b| b.message.contains("Cleared cached administrator password"))
    );

    // Fresh AppState starts empty (`None`), simulating restart.
    let fresh = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    assert!(!fresh.has_cached_session_elevation_password());
}

#[tokio::test]
async fn tui_update_available_popup_queue_actions_and_external_pkg() {
    use broomie_core::{UpdateCheckResult, UpdateInstallTarget};

    let backend = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    )
    .with_no_color(false);
    state.update_install_target = UpdateInstallTarget::StandaloneBinary {
        exe: PathBuf::from("/usr/local/bin/broomie"),
    };

    let mk_release = |ver: &str, notes: &str| {
        Box::new(UpdateCheckResult {
            current_version: "0.1.1".to_string(),
            latest_version: ver.to_string(),
            update_available: true,
            release_url: format!("https://github.com/era-oss/broomie/releases/tag/v{ver}"),
            asset_name: Some("broomie-x86_64-unknown-linux-gnu.tar.xz".to_string()),
            asset_url: Some("https://example.test/broomie.tar.xz".to_string()),
            sha256_url: Some("https://example.test/SHA256SUMS".to_string()),
            notes_excerpt: Some(notes.to_string()),
            ..UpdateCheckResult::default()
        })
    };

    // 1. UpdateCheckReady opens UpdateAvailablePrompt on Dashboard and renders release notes.
    state.apply_event(CoreEvent::UpdateCheckReady(mk_release(
        "0.2.5",
        "### Changes\n- TUI queued popup\n- Btrfs speedups",
    )));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::UpdateAvailablePrompt)
    ));
    let mut terminal = Terminal::new(TestBackend::new(100, 34)).unwrap();
    terminal
        .draw(|frame| render_app(frame, &mut state))
        .expect("render UpdateAvailablePrompt");
    let rendered = buffer_text(terminal.backend().buffer());
    assert!(rendered.contains("0.2.5"));
    assert!(rendered.contains("TUI queued popup"));

    // 2. Pressing 'l' maps to RemindLaterUpdate and suppresses 0.2.5 until 0.2.6 arrives.
    let later_action = map_key_event(
        KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(later_action, Action::RemindLaterUpdate);
    state.apply_action(later_action);
    assert!(state.confirm_modal.is_none());
    assert_eq!(state.dismissed_update_version.as_deref(), Some("0.2.5"));

    state.apply_event(CoreEvent::UpdateCheckReady(mk_release("0.2.5", "same")));
    assert!(state.confirm_modal.is_none());

    // 3. If another ConfirmModal is open, 0.2.6 queues and flushes when the blocking modal closes.
    state.confirm_modal = Some(ConfirmModal {
        title: "Dummy".to_string(),
        message: "Busy confirmation".to_string(),
        action: ConfirmAction::ApplySmartCareSafe,
    });
    state.apply_event(CoreEvent::UpdateCheckReady(mk_release(
        "0.2.6",
        "queued notes",
    )));
    assert!(state.update_modal_pending);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplySmartCareSafe)
    ));
    state.apply_action(Action::Cancel);
    assert!(!state.update_modal_pending);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::UpdateAvailablePrompt)
    ));

    // 4. Pressing 's' skips 0.2.6 and persists via SaveConfig; 0.2.7 overrides skip.
    let skip_action = map_key_event(
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(skip_action, Action::SkipUpdateVersion);
    let skip_effects = state.apply_action(skip_action);
    assert!(state.confirm_modal.is_none());
    assert_eq!(
        state.config.skipped_update_version.as_deref(),
        Some("0.2.6")
    );
    assert!(skip_effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SaveConfig(cfg))
            if cfg.skipped_update_version.as_deref() == Some("0.2.6")
    )));

    state.apply_event(CoreEvent::UpdateCheckReady(mk_release("0.2.6", "skipped")));
    assert!(state.confirm_modal.is_none());

    state.apply_event(CoreEvent::UpdateCheckReady(mk_release(
        "0.2.7",
        "0.2.7 notes",
    )));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::UpdateAvailablePrompt)
    ));

    // 5. Pressing '0' switches to Update and closes the modal.
    let open_notes = map_key_event(
        KeyEvent::new(KeyCode::Char('0'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(open_notes, Action::OpenUpdateNotesFromModal);
    state.apply_action(open_notes);
    assert_eq!(state.active_tab, TabId::Update);
    assert!(state.confirm_modal.is_none());

    // 6. On Dashboard, Enter on ExternalPackageManager copies upgrade command instead of ApplyUpdate.
    state.active_tab = TabId::Dashboard;
    state.update_install_target = UpdateInstallTarget::ExternalPackageManager {
        manager: "pacman".to_string(),
        package: "broomie".to_string(),
        upgrade_command: "sudo pacman -Syu broomie".to_string(),
    };
    state.apply_event(CoreEvent::UpdateCheckReady(mk_release(
        "0.2.8",
        "pkg update",
    )));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::UpdateAvailablePrompt)
    ));
    let confirm_action = map_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &state);
    let effs = state.apply_action(confirm_action);
    assert!(state.confirm_modal.is_none());
    assert!(effs.iter().any(|e| matches!(
        e,
        TuiEffect::CopyClipboard(cmd) if cmd == "sudo pacman -Syu broomie"
    )));
    assert!(
        !effs
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ApplyUpdate { .. })))
    );
}

#[tokio::test]
async fn dashboard_analyze_disk_and_space_breakdown_reset_dupes_subview_to_tree() {
    let (_backend, mut state) = populated_mock_state().await;

    // 1. Entering Disk -> Duplicates sets DiskSubView::Duplicates; triggering InspectVolumeSpaceBreakdown
    // switches to TabId::Disk and resets DiskSubView::Duplicates -> DiskSubView::Tree.
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;
    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Duplicates);

    let breakdown_eff = state.apply_action(Action::InspectVolumeSpaceBreakdown);
    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Tree);
    assert!(breakdown_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectVolumeSpaceBreakdown { .. })
    )));

    // 2. Sibling Action::InspectPackageDiskOwnership also resets Duplicates -> Tree cleanly.
    state.disk_subview = DiskSubView::Duplicates;
    assert_eq!(state.disk_subview, DiskSubView::Duplicates);
    state.apply_action(Action::InspectPackageDiskOwnership);
    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Tree);

    // 3. Dashboard Quick Action 3 ("Analyze Disk") switches to TabId::Disk and resets Duplicates -> Tree.
    state.disk_subview = DiskSubView::Duplicates;
    assert_eq!(state.disk_subview, DiskSubView::Duplicates);
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    state.dashboard_action_selected = 3;
    let analyze_eff = state.apply_action(Action::EnterItem);
    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Tree);
    assert!(
        analyze_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanDisk { .. })))
    );
}

#[tokio::test]
async fn tui_v11_space_lens_bar_legend_basis_provenance_and_up_rehighlight() {
    use broomie_core::analyzer::{
        DiskSizeBasis, DiskTreeCloudStats, DiskTreeNode, DiskTreeScanExtras, NodeProvenanceFlags,
        VolumeSpaceBreakdown, reconcile_volume_space,
    };
    use broomie_core::cleaners::CleanMethod;

    let (_backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;
    let root_path = PathBuf::from("/tmp/v11_root");
    let dir_a = DiskTreeNode {
        name: "alpha".to_string(),
        path: root_path.join("alpha"),
        size_bytes: 5_000,
        apparent_bytes: 5_000,
        is_dir: true,
        file_count: 1,
        dir_count: 0,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "inner.bin".to_string(),
            path: root_path.join("alpha/inner.bin"),
            size_bytes: 5_000,
            apparent_bytes: 5_000,
            is_dir: false,
            file_count: 1,
            dir_count: 0,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    let dir_b = DiskTreeNode {
        name: "beta".to_string(),
        path: root_path.join("beta"),
        size_bytes: 1_000,
        apparent_bytes: 40_000,
        is_dir: true,
        file_count: 1,
        dir_count: 0,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "disk.vhdx".to_string(),
            path: root_path.join("beta/disk.vhdx"),
            size_bytes: 1_000,
            apparent_bytes: 40_000,
            is_dir: false,
            file_count: 1,
            dir_count: 0,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    let tree = DiskTreeNode {
        name: "v11_root".to_string(),
        path: root_path.clone(),
        size_bytes: 6_000,
        apparent_bytes: 45_000,
        is_dir: true,
        file_count: 2,
        dir_count: 2,
        modified_at: None,
        children: vec![dir_a, dir_b],
    };

    let mut provenance_by_path = std::collections::BTreeMap::new();
    provenance_by_path.insert(root_path.join("alpha"), NodeProvenanceFlags::SKIPPED_MOUNT);
    provenance_by_path.insert(
        root_path.join("beta"),
        NodeProvenanceFlags::FIRMLINK_TWIN | NodeProvenanceFlags::PERMISSION_DENIED,
    );
    let mut extras = DiskTreeScanExtras {
        cloud_stats: DiskTreeCloudStats::default(),
        permission_denied_count: 1,
        unreadable_paths: vec![root_path.join("beta")],
        provenance_by_path,
        ..DiskTreeScanExtras::default()
    };
    extras.populate_precompacted_indices(&tree, 50);

    state.disk_root = root_path.clone();
    state.apply_event(CoreEvent::DiskTreeReady(tree));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));
    state.apply_action(Action::SelectTab(TabId::Disk));

    // Provenance badges render in table mode
    let (_buf, txt_table) = draw_to_string(&mut state, 140, 38);
    assert!(
        txt_table.contains("[Mnt]"),
        "expected [Mnt] badge:\n{txt_table}"
    );
    assert!(
        txt_table.contains("[Firm]"),
        "expected [Firm] badge:\n{txt_table}"
    );
    assert!(
        txt_table.contains("[Perm]"),
        "expected [Perm] badge:\n{txt_table}"
    );

    // Drill into "beta" (index 1), then go Back -> "beta" is re-highlighted!
    state.disk_selected = 1;
    state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["beta".to_string()]);
    // In "beta", [Sparse] badge renders on disk.vhdx
    let (_buf, txt_beta) = draw_to_string(&mut state, 140, 38);
    assert!(
        txt_beta.contains("[Sparse]"),
        "expected [Sparse] badge:\n{txt_beta}"
    );

    // Bar mode inside "beta" renders `..` parent row and `[c]` color legend
    state.apply_action(Action::ToggleDiskBarMode);
    assert!(state.disk_bar_mode);
    let (_buf, txt_bar) = draw_to_string(&mut state, 140, 38);
    assert!(
        txt_bar.contains(".."),
        "expected `..` parent row in bar_mode:\n{txt_bar}"
    );
    assert!(
        txt_bar.contains("[c]"),
        "expected `[c]` color legend in bar_mode:\n{txt_bar}"
    );

    // GoBack from bar_mode re-highlights "beta" (index 1 in root under Allocated basis)
    state.apply_action(Action::GoBack);
    assert!(state.disk_breadcrumb.is_empty());
    let rows = state.disk_nested_bar_rows(12);
    assert_eq!(rows[state.disk_selected].name, "beta");

    // Toggle DiskSizeBasis -> Apparent promotes "beta" (40_000) above "alpha" (5_000)
    state.apply_action(Action::ToggleDiskBarMode);
    state.apply_action(Action::ToggleDiskSizeBasis);
    assert_eq!(state.disk_size_basis, DiskSizeBasis::Apparent);
    let children_apparent = state.filtered_disk_children();
    assert_eq!(children_apparent[0].name, "beta");

    // Cycle SpaceLensViewMode -> MillerColumns -> FlatFiles
    state.apply_action(Action::CycleSpaceLensViewMode);
    assert_eq!(
        state.disk_view_mode,
        broomie_tui::SpaceLensViewMode::MillerColumns
    );
    let (_buf, txt_miller) = draw_to_string(&mut state, 140, 38);
    assert!(txt_miller.contains("alpha") && txt_miller.contains("beta"));

    state.apply_action(Action::CycleSpaceLensViewMode);
    assert_eq!(
        state.disk_view_mode,
        broomie_tui::SpaceLensViewMode::FlatFiles
    );
    let (_buf, txt_flat) = draw_to_string(&mut state, 140, 38);
    assert!(
        txt_flat.contains("disk.vhdx"),
        "expected flat file entry:\n{txt_flat}"
    );

    // HiddenSpaceReconciliation renders in Insights/Breakdown
    state.disk_subview = broomie_tui::DiskSubView::Insights;
    state.inspector_scroll = 0;
    state.volume_space_breakdown = Some(VolumeSpaceBreakdown {
        mount_point: PathBuf::from("/"),
        filesystem: "ext4".to_string(),
        total_bytes: 200_000,
        used_bytes: 100_000,
        available_bytes: 100_000,
        scanned_bytes: 60_000,
        purgeable_bytes: 10_000,
        apfs_local_snapshots_bytes: 5_000,
        apfs_snapshots: Vec::new(),
        container_other_volumes_bytes: 20_000,
        unreadable_or_hidden_bytes: 5_000,
        cloud_placeholder_apparent_bytes: 0,
        btrfs_audit: None,
        reconciliation: Some(reconcile_volume_space(
            100_000, 60_000, 80_000, 20_000, 10_000, 5_000, 1, 5_000, 0,
        )),
        notes: Vec::new(),
        ..Default::default()
    });
    let (_buf, txt_rec) = draw_to_string(&mut state, 160, 42);
    assert!(
        txt_rec.contains("100.0%"),
        "expected reconciliation percentage in inspector:\n{txt_rec}"
    );

    // CleanMethod::NativeRecycleBin formats without panic or raw enum debug
    let recycle_lbl = broomie_tui::components::widgets::format_method_label(
        &CleanMethod::NativeRecycleBin,
        Language::En,
    );
    assert!(!recycle_lbl.is_empty());
}

#[tokio::test]
async fn tui_v11_media_dupes_badges_pagination_select_similars_and_extent_dedupe() {
    use broomie_core::analyzer::{
        DedupeAction, DuplicateGroup, DuplicateReport, HygieneScanReport, MediaDuplicateGroup,
        MediaDuplicateReport, MediaItem, MediaKind, SmartSelectStrategy,
    };

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;

    // Exact dupes: ExtentDedupe action key [z] opens DeduplicateZeroLoss confirmation
    state.duplicates = Some(DuplicateReport {
        scanned_files: 2,
        groups: vec![DuplicateGroup {
            hash_hex: "abcdef123456".to_string(),
            file_size: 8192,
            paths: vec![PathBuf::from("/tmp/a.bin"), PathBuf::from("/tmp/b.bin")],
            wasted_bytes: 8192,
        }],
        total_wasted_bytes: 8192,
    });
    state.hygiene = Some(HygieneScanReport::default());
    state.apply_action(Action::DedupeZeroLossExtent);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DeduplicateZeroLoss {
            action: DedupeAction::ExtentDedupe,
            ..
        })
    ));
    state.confirm_modal = None;

    // Media Dupes 2.0: 25 groups -> 2 pages, zero auto-select, diff badges, explicit Select Similars
    let mut groups = Vec::new();
    for i in 0..25usize {
        groups.push(MediaDuplicateGroup {
            kind: MediaKind::Image,
            group_key: format!("dhash:{i:016x}"),
            max_hamming_distance: 2,
            items: vec![
                MediaItem {
                    path: PathBuf::from(format!("/tmp/Pictures/keep_{i}.png")),
                    kind: MediaKind::Image,
                    size_bytes: 4_000_000,
                    width: Some(3840),
                    height: Some(2160),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: true,
                    dhash: Some(i as u64),
                    audio_key: None,
                    is_recommended_keep: true,
                    exif_taken_at: None,
                    acoustic_fp: None,
                },
                MediaItem {
                    path: PathBuf::from(format!("/tmp/Downloads/dup_{i}.jpg")),
                    kind: MediaKind::Image,
                    size_bytes: 800_000,
                    width: Some(1280),
                    height: Some(720),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: false,
                    dhash: Some(i as u64 ^ 1),
                    audio_key: None,
                    is_recommended_keep: false,
                    exif_taken_at: None,
                    acoustic_fp: None,
                },
            ],
            wasted_bytes: 800_000,
        });
    }

    state.media_dupe_mode = true;
    state.apply_event(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
        scanned_images: 50,
        scanned_audio: 0,
        scanned_video: 0,
        cache_hits: 0,
        video_skipped_no_ffmpeg: false,
        groups,
        total_wasted_bytes: 25 * 800_000,
    }));

    // Zero auto-select invariant for perceptual similars
    assert!(
        state.media_selected.is_empty(),
        "perceptual media mode must never auto-select items on scan"
    );

    // Pagination: 25 groups -> 2 pages
    assert_eq!(state.media_total_pages(), 2);
    assert_eq!(state.paged_media_duplicate_groups().len(), 20);
    state.apply_action(Action::MediaNextPage);
    assert_eq!(state.media_page, 1);
    assert_eq!(state.paged_media_duplicate_groups().len(), 5);
    state.apply_action(Action::MediaPrevPage);
    assert_eq!(state.media_page, 0);

    // Difference badges render on screen
    let (_buf, txt_media) = draw_to_string(&mut state, 160, 42);
    assert!(
        txt_media.contains("1/2"),
        "expected pagination page indicator 1/2:\n{txt_media}"
    );
    assert!(
        txt_media.contains("RAW/Lossless") || txt_media.contains("MP"),
        "expected media diff badges:\n{txt_media}"
    );

    // Cycle strategy and invoke explicit Select Similars
    state.apply_action(Action::CycleMediaSelectStrategy);
    assert_eq!(
        state.media_select_strategy,
        SmartSelectStrategy::SmallestSize
    );
    state.apply_action(Action::SelectMediaSimilars);
    assert_eq!(state.media_selected.len(), 25);
    assert!(
        !state
            .media_selected
            .contains(&PathBuf::from("/tmp/Pictures/keep_0.png"))
    );
    assert!(
        state
            .media_selected
            .contains(&PathBuf::from("/tmp/Downloads/dup_0.jpg"))
    );
}

#[tokio::test]
async fn tui_v13_monitor_preset_mode_and_recovery_quarantine_subview_order() {
    let (_backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;

    // Monitor preset mode toggles via 'p', applies 0-9 preset, and leaves global tab keys intact.
    state.apply_action(Action::SelectTab(TabId::Monitor));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE),
            &state
        ),
        Action::SelectTab(TabId::Recovery)
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('8'), KeyModifiers::NONE),
            &state
        ),
        Action::SelectTab(TabId::Monitor)
    );
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
        &state,
    ));
    assert!(state.monitor_preset_mode);
    let act_8 = map_key_event(
        KeyEvent::new(KeyCode::Char('8'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(act_8, Action::MonitorPreset(8));
    state.apply_action(act_8);
    assert!(!state.monitor_preset_mode);
    assert_eq!(state.monitor_subview, MonitorSubView::Network);

    // Recovery subview cycling includes Quarantine Vault cleanly after Standard subviews.
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::Snapshots;
    let next_act = map_key_event(
        KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE),
        &state,
    );
    state.apply_action(next_act);
    assert_eq!(state.recovery_subview, RecoverySubView::Quarantine);
}

#[tokio::test]
async fn flat_files_cloud_placeholder_badges_cloud_not_sparse() {
    use broomie_core::analyzer::{FileVisualCategory, FlatFileEntry, NodeProvenanceFlags};

    let (_backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;
    state.disk_view_mode = broomie_tui::SpaceLensViewMode::FlatFiles;

    let cloud_path = state.paths.home.join("CloudStorage/iCloud/movie.mov");
    let mut extras = broomie_core::analyzer::DiskTreeScanExtras {
        precompacted_allocated_flat: vec![FlatFileEntry {
            name: "movie.mov".to_string(),
            path: cloud_path.clone(),
            size_bytes: 0,
            apparent_bytes: 4_294_967_296,
            extension: "mov".to_string(),
            category: FileVisualCategory::Media,
            modified_at: None,
        }],
        ..Default::default()
    };
    extras
        .provenance_by_path
        .insert(cloud_path, NodeProvenanceFlags::CLOUD_PLACEHOLDER);
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));
    state.disk_selected = 0;

    let (_buf, txt) = draw_to_string(&mut state, 145, 38);
    assert!(
        txt.contains("[Cloud]"),
        "Flat Files cloud placeholder must render [Cloud]:\n{txt}"
    );
    assert!(
        !txt.contains("[Sparse]"),
        "Flat Files cloud placeholder must NEVER render [Sparse]:\n{txt}"
    );
    assert!(
        txt.contains("0 B local") || txt.contains("0 B cục bộ"),
        "Inspector must indicate Cloud-only 0 B local:\n{txt}"
    );
}

#[tokio::test]
async fn large_old_single_model_no_basket_staging_and_explicit_cloud_clean() {
    use broomie_core::analyzer::LargeFileEntry;
    use broomie_core::{CleanItemOutcome, CleanSummary, DiagnosticOrigin};

    let (backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::LargeOld;

    let iso_path = state.paths.home.join("Downloads/ubuntu.iso");
    let cloud_path = state.paths.home.join("iCloud/film.mov");
    state.large_files = vec![
        LargeFileEntry {
            path: iso_path.clone(),
            size_bytes: 900 * 1024 * 1024,
            allocated_bytes: 900 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 45,
            modified_at: Utc::now(),
        },
        LargeFileEntry {
            path: cloud_path.clone(),
            size_bytes: 2_000 * 1024 * 1024,
            allocated_bytes: 0,
            is_cloud_placeholder: true,
            cloud_provider: Some("iCloud".to_string()),
            age_days: 90,
            modified_at: Utc::now(),
        },
    ];

    // 1. Toggle `C` includes/excludes cloud placeholders and dispatches FindLargeOld.
    assert!(!state.large_include_cloud_placeholders);
    assert_eq!(state.filtered_large_files().len(), 1);
    let c_act = map_key_event(
        KeyEvent::new(KeyCode::Char('C'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(c_act, Action::ToggleLargeIncludeCloud);
    let c_eff = state.apply_action(c_act);
    assert!(state.large_include_cloud_placeholders);
    assert!(c_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::FindLargeOld { filter, .. })
            if filter.include_cloud_placeholders && filter.top == 500
    )));
    assert_eq!(state.filtered_large_files().len(), 2);

    // 2. `a` in LargeOld selects visible safe files directly (NEVER BasketAddFocused).
    let a_act = map_key_event(
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(a_act, Action::SelectSafe);
    state.apply_action(a_act);
    assert!(state.collector_basket.items().is_empty());
    assert!(state.selected_large_paths.contains(&iso_path));

    // 3. `f` cycles LargeFileCategory filter and `O` cycles sort.
    let f_act = map_key_event(
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(f_act, Action::CycleLargeCategoryFilter);
    state.apply_action(f_act);
    assert!(state.large_category_filter.is_some());
    while state.large_category_filter.is_some() {
        state.apply_action(Action::CycleLargeCategoryFilter);
    }
    let o_act = map_key_event(
        KeyEvent::new(KeyCode::Char('O'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(o_act, Action::CycleLargeSort);
    state.apply_action(o_act);

    // 4. Select cloud file too, Confirm opens cloud callout and cleans via CleanCollectorBasket
    //    without mutating Disk Tree's collector_basket!
    state.selected_large_paths.insert(cloud_path.clone());
    let preflight = state.apply_action(Action::TriggerClean);
    let modal_msg = state.confirm_modal.as_ref().unwrap().message.clone();
    assert!(modal_msg.contains("1 cloud-only") || modal_msg.contains("900"));
    for eff in preflight {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&backend, &mut state, cmd).await;
        }
    }
    let clean_eff = state.apply_action(Action::Confirm);
    assert!(clean_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanCollectorBasket { items, .. })
            if items.len() == 2
    )));
    assert!(state.collector_basket.items().is_empty());

    // 5. Benign skipped cloud outcome records at DiagnosticLevel::Info (never Error badge/toast).
    state.diagnostic_logs.clear();
    state.unread_error_count = 0;
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "cloud-skip".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 1,
        outcomes: vec![CleanItemOutcome {
            item_id: "basket:1".to_string(),
            path: cloud_path.clone(),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("Cloud-only dataless placeholder skipped (0 local bytes)".to_string()),
        }],
    }));
    assert!(state.diagnostic_logs.iter().any(|e| {
        e.origin == DiagnosticOrigin::Live
            && e.level == DiagnosticLevel::Info
            && e.message
                .contains("Cloud-only dataless placeholder skipped")
    }));
    assert_eq!(state.unread_error_count, 0);
}

#[tokio::test]
async fn ui_mode_toggle_persists_expands_subviews_and_bounces_on_standard() {
    let (_backend, mut state) = populated_mock_state().await;
    assert_eq!(state.config.ui_mode, broomie_core::UiMode::Standard);
    assert_eq!(broomie_tui::TabId::ALL.len(), 14);

    // 1. Standard mode hides Power subviews (`Recovery 3`, `Monitor 4`, `Agents 2`, `DevCaches 3`).
    assert_eq!(
        RecoverySubView::ALL
            .iter()
            .filter(|v| v.visible_in(state.config.ui_mode))
            .count(),
        3
    );
    assert_eq!(
        MonitorSubView::ALL
            .iter()
            .filter(|v| v.visible_in(state.config.ui_mode))
            .count(),
        4
    );
    assert_eq!(
        AgentsSubView::ALL
            .iter()
            .filter(|v| v.visible_in(state.config.ui_mode))
            .count(),
        2
    );
    assert_eq!(
        DevSubView::ALL
            .iter()
            .filter(|v| v.visible_in(state.config.ui_mode))
            .count(),
        4
    );

    let (_b_std, txt_std_wide) = draw_to_string(&mut state, 140, 36);
    assert!(txt_std_wide.contains("[STD]"));

    // 2. Press F8 (or Alt+M) -> Power Mode, persists SaveConfig, shows `[PWR]` at 80x24 & 140x36.
    let f8_act = map_key_event(KeyEvent::new(KeyCode::F(8), KeyModifiers::NONE), &state);
    assert_eq!(f8_act, Action::ToggleUiMode);
    let eff_pwr = state.apply_action(f8_act);
    assert_eq!(state.config.ui_mode, broomie_core::UiMode::Power);
    assert!(eff_pwr.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SaveConfig(cfg))
            if cfg.ui_mode == broomie_core::UiMode::Power
    )));
    assert_eq!(
        RecoverySubView::ALL
            .iter()
            .filter(|v| v.visible_in(state.config.ui_mode))
            .count(),
        7
    );
    let (_b80, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("PWR"));
    let (_b140, txt140) = draw_to_string(&mut state, 140, 36);
    assert!(txt140.contains("[PWR]"));

    // 3. Move to Power-only subview (`DeepScan`) and `Shred` mode, then Alt+M -> Standard bounces cleanly.
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::DeepScan;
    state.cleaner_deletion_mode = DeletionMode::Shred;
    let alt_m = map_key_event(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::ALT), &state);
    assert_eq!(alt_m, Action::ToggleUiMode);
    state.apply_action(alt_m);
    assert_eq!(state.config.ui_mode, broomie_core::UiMode::Standard);
    assert_eq!(state.recovery_subview, RecoverySubView::TrashUndo);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Trash);

    // 4. Command Palette jumping to a Power target auto-promotes Standard -> Power.
    state.apply_action(Action::SelectAgentsSubView(AgentsSubView::FlightRecorder));
    assert_eq!(state.config.ui_mode, broomie_core::UiMode::Power);
    assert_eq!(state.agents_subview, AgentsSubView::FlightRecorder);
}

#[tokio::test]
async fn update_direct_apply_no_double_modal_skip_key_and_restart_pill() {
    use broomie_core::{UpdateApplyResult, UpdateCheckResult, UpdateInstallTarget};

    let (_backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Update;

    // 1. UpdateAvailablePrompt with 0 background tasks applies directly (no double modal).
    state.update_check = Some(UpdateCheckResult {
        current_version: "1.0.0".to_string(),
        latest_version: "1.2.3".to_string(),
        update_available: true,
        release_url: "https://github.com/example/broomie/releases/tag/v1.2.3".to_string(),
        asset_name: Some("broomie-linux-x86_64.tar.gz".to_string()),
        ..Default::default()
    });
    state.confirm_modal = Some(ConfirmModal {
        title: "Update Available".to_string(),
        message: "v1.2.3".to_string(),
        action: ConfirmAction::UpdateAvailablePrompt,
    });
    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(
        state.confirm_modal.is_none(),
        "0 background jobs must NOT open second confirmation modal"
    );
    assert!(
        confirm_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::PrepareAndApplyNormalUpdate { .. }))
    );

    // 2. External package manager suppresses SHA-256 verification line; `x` skips version.
    state.update_install_target = UpdateInstallTarget::ExternalPackageManager {
        manager: "Homebrew".to_string(),
        package: "broomie".to_string(),
        upgrade_command: "brew upgrade broomie".to_string(),
    };
    let (_b_ext, txt_ext) = draw_to_string(&mut state, 140, 38);
    assert!(!txt_ext.contains("Self-Update"));
    assert!(!txt_ext.contains("Tự cập nhật"));

    let skip_act = map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(skip_act, Action::SkipUpdateVersion);
    let skip_eff = state.apply_action(skip_act);
    assert_eq!(
        state.config.skipped_update_version.as_deref(),
        Some("1.2.3")
    );
    assert!(skip_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SaveConfig(cfg))
            if cfg.skipped_update_version.as_deref() == Some("1.2.3")
    )));

    // 3. Applied update renders persistent Restart pill across tabs + TCC re-grant hint on Update view.
    state.apply_event(CoreEvent::UpdateApplied(UpdateApplyResult {
        previous_version: "1.0.0".to_string(),
        new_version: "1.2.3".to_string(),
        binary_path: PathBuf::from("/usr/local/bin/broomie"),
        sha256_verified: "abc123".to_string(),
        backup_path: None,
        restart_required: true,
        tcc_regrant_hint: Some("Re-add /Applications/Broomie.app in Full Disk Access".to_string()),
        ..Default::default()
    }));
    let (_b_upd, txt_upd) = draw_to_string(&mut state, 140, 38);
    assert!(txt_upd.contains("Restart v1.2.3"));
    assert!(txt_upd.contains("Re-add /Applications/Broomie.app"));

    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let (_b_dash_80, txt_dash_80) = draw_to_string(&mut state, 80, 24);
    assert!(txt_dash_80.contains("Restart v1.2.3"));
}

#[tokio::test]
async fn running_apps_blocker_modal_and_5s_trash_undo_shortcut() {
    use broomie_core::process_quit::{
        ActiveCleanBlockersReport, BlockingProcessGroup, BlockingProcessInstance,
        BlockingProcessKind,
    };
    use broomie_core::recovery::AuditUndoSession;

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));

    // 1. Trigger Clean + Confirm -> InspectActiveCleanBlockers -> ActiveCleanBlockers opens modal
    state.apply_action(Action::TriggerClean);
    let _ = state.apply_action(Action::Confirm);
    let group = BlockingProcessGroup {
        group_key: "chrome".to_string(),
        display_name: "Google Chrome".to_string(),
        kind: BlockingProcessKind::GuiApp,
        terminable: true,
        non_terminable_reason: None,
        processes: vec![BlockingProcessInstance {
            pid: 9912,
            name: "chrome".to_string(),
            start_time_secs: 100,
            bundle_name: Some("Google Chrome".to_string()),
            exe_path: None,
        }],
        affected_item_ids: vec![state.scan_summary.as_ref().unwrap().items[0].id.clone()],
        affected_item_labels: vec!["Chrome Cache".to_string()],
        total_affected_bytes: 64 * 1024 * 1024,
    };
    state.apply_event(CoreEvent::ActiveCleanBlockers(ActiveCleanBlockersReport {
        groups: vec![group],
        affected_item_ids: vec![state.scan_summary.as_ref().unwrap().items[0].id.clone()],
        probe_error: None,
    }));
    assert!(state.running_apps_modal.is_some());
    let (_b_mod, txt_mod) = draw_to_string(&mut state, 120, 36);
    assert!(txt_mod.contains("Google Chrome"));

    // Skip running (`s`), Force (`f`), Quit & Clean (`q`), Cancel (`Esc`)
    let q_act = map_key_event(
        KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(q_act, Action::BlockerQuitAndClean);
    let quit_eff = state.apply_action(q_act);
    assert!(state.running_apps_modal.is_none());
    assert!(quit_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::QuitBlockingProcesses { targets, .. })
            if targets.len() == 1 && targets[0].pid == 9912
    )));

    // 2. CleanCompleted(Trash) starts 5s live Trash Undo footer bar & `Ctrl+Z` / `Alt+U` restores!
    let item_path = state.paths.home.join(".cache/demo.tmp");
    state.apply_event(CoreEvent::CleanCompleted(broomie_core::CleanSummary {
        session_id: "sess-undo-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 12 * 1024 * 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![broomie_core::CleanItemOutcome {
            item_id: "browser.chrome:cache".to_string(),
            path: item_path.clone(),
            size_bytes: 12 * 1024 * 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    state.apply_event(CoreEvent::TrashUndoReady {
        items: Vec::new(),
        sessions: vec![AuditUndoSession {
            session_id: "sess-undo-1".to_string(),
            cleaner_ids: vec!["browser.chrome".to_string()],
            timestamp: Utc::now(),
            matched_items: vec![broomie_core::recovery::TrashItem {
                id: "trash-id-1".to_string(),
                name: "demo.tmp".to_string(),
                trash_path: state.paths.home.join(".Trash/demo.tmp"),
                metadata_path: None,
                original_path: Some(item_path),
                deleted_at: Some(Utc::now()),
                size_bytes: 12 * 1024 * 1024,
                is_dir: false,
                source_trash_dir: state.paths.home.join(".Trash"),
            }],
            unmatched_paths: Vec::new(),
            total_bytes: 12 * 1024 * 1024,
        }],
        permission_notices: Vec::new(),
    });
    assert!(state.active_undo_banner.is_some());
    let (_b_undo, txt_undo) = draw_to_string(&mut state, 140, 36);
    assert!(txt_undo.contains("Ctrl+Z"));

    let cz = map_key_event(
        KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL),
        &state,
    );
    assert_eq!(cz, Action::QuickUndoLastTrash);
    let undo_eff = state.apply_action(cz);
    assert!(state.active_undo_banner.is_none());
    assert!(undo_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems { item_ids, .. })
            if item_ids == &vec!["trash-id-1".to_string()]
    )));
}

#[tokio::test]
async fn space_lens_volume_switcher_age_mime_hooks_btrfs_ncdu2_and_recovery_virtual_tree() {
    use broomie_core::CustomDiskActionHook;
    use broomie_core::recovery::VirtualTreeNode;

    let (backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.config.custom_disk_hooks.push(CustomDiskActionHook {
        id: "hook-1".to_string(),
        label: "du-summary".to_string(),
        command_template: "du -sh {path}".to_string(),
        dry_run_supported: false,
    });

    // 1. Disk Tree: `[K]` volume switcher, `[Y]` RO mounts, `[H]` custom hook, `[Z]` Btrfs compsize, `[G]` FDA jump.
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT),
            &state
        ),
        Action::CycleMountedVolume
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleDiskReadonlyMounts
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('H'), KeyModifiers::SHIFT),
            &state
        ),
        Action::RunCustomDiskHook
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Z'), KeyModifiers::SHIFT),
            &state
        ),
        Action::InspectBtrfsCompsize
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT),
            &state
        ),
        Action::OpenPermissionsFromDisk
    );

    let z_eff = state.apply_action(Action::InspectBtrfsCompsize);
    assert!(z_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectBtrfsCompsize { .. })
    )));
    let h_eff = state.apply_action(Action::RunCustomDiskHook);
    assert!(h_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RunCustomDiskHook { .. })
    )));

    // Insights `[J]` ncdu2 export
    state.disk_subview = DiskSubView::Insights;
    let j_act = map_key_event(
        KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(j_act, Action::ExportDiskSnapshotNcdu2);
    let j_eff = state.apply_action(j_act);
    assert!(j_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExportDiskSnapshotNcdu2 { .. })
    )));

    // 2. Recovery Deep Scan `[v]` Virtual Tree toggle + Enter expand/collapse + Space select.
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::DeepScan;
    let rec_cand = RecoveryCandidate {
        id: 42,
        tier: RecoveryTier::FilesystemMetadata,
        kind: "txt".to_string(),
        category: broomie_core::recovery::MediaCategory::Document,
        extension: "txt".to_string(),
        original_name: Some("notes.txt".to_string()),
        virtual_path: Some("Documents/notes.txt".to_string()),
        offset: 0,
        extents: Vec::new(),
        size_bytes: 4096,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: broomie_core::recovery::RecoveryTimestamps {
            created: None,
            modified: None,
            accessed: None,
            mft_changed: None,
        },
        resident_data: None,
    };
    state.apply_event(CoreEvent::RecoveryScanCompleted {
        session_id: "rec-tree-1".to_string(),
        summary: Box::new(broomie_core::recovery::RecoveryScanSummary {
            source_path: state.paths.home.clone(),
            source_kind: broomie_core::recovery::RecoverySourceKind::Volume,
            filesystem: "ext4".to_string(),
            mode: ScanMode::UnusedOnly,
            total_bytes: 1_000_000,
            bytes_scanned: 1_000_000,
            candidates: vec![rec_cand],
            virtual_tree: None,
            bad_ranges: Vec::new(),
            warnings: Vec::new(),
            cancelled: false,
        }),
        virtual_tree: vec![VirtualTreeNode {
            name: "Documents".to_string(),
            virtual_path: "/Documents".to_string(),
            is_dir: true,
            candidate_id: None,
            size_bytes: 4096,
            children: vec![VirtualTreeNode {
                name: "notes.txt".to_string(),
                virtual_path: "/Documents/notes.txt".to_string(),
                is_dir: false,
                candidate_id: Some(42),
                size_bytes: 4096,
                children: Vec::new(),
            }],
        }],
    });
    let v_act = map_key_event(
        KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(v_act, Action::RecoveryToggleTreeView);
    state.apply_action(v_act);
    assert!(state.recovery_view_tree_mode);
    let (_b_rtree, txt_rtree) = draw_to_string(&mut state, 140, 38);
    assert!(txt_rtree.contains("Documents"));
    assert!(txt_rtree.contains("notes.txt"));

    // Select child candidate (`Space`) and collapse/expand root (`Enter`)
    state.recovery_candidate_selected = 1;
    state.apply_action(Action::ToggleSelect);
    assert!(state.recovery_selected_candidate_ids.contains(&42));
    state.recovery_candidate_selected = 0;
    state.apply_action(Action::EnterItem);
    assert_eq!(state.recovery_virtual_tree_rows().len(), 1);
    state.apply_action(Action::EnterItem);
    assert_eq!(state.recovery_virtual_tree_rows().len(), 2);

    // 3. Winapp2 dry-run -> Confirm -> `dry_run: false` apply.
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let w2_tmp = tempfile::NamedTempFile::new().unwrap();
    let w2_path = w2_tmp.path().to_path_buf();
    state.pending_winapp2_import_path = Some(w2_path.clone());
    state.apply_event(CoreEvent::Winapp2ImportReady(Box::new(
        broomie_core::cleaners::Winapp2ImportReport {
            source_label: "winapp2.ini".to_string(),
            sha256: "deadbeef1234".to_string(),
            imported_rules: vec![broomie_core::cleaners::RuleDefinition {
                id: "w2.demo".to_string(),
                name: "Demo".to_string(),
                description: "Demo rule".to_string(),
                category: broomie_core::cleaners::CleanerCategory::Browser,
                risk: broomie_core::cleaners::RiskLevel::Safe,
                os: Vec::new(),
                process_names: Vec::new(),
                disabled: false,
                targets: Vec::new(),
                detect_files: Vec::new(),
                detect_os: None,
                detect_registry: Vec::new(),
            }],
            skipped_regkeys_count: 0,
            trimmed_not_installed_count: 0,
            warnings: Vec::new(),
            rejected_entries: Vec::new(),
        },
    )));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyWinapp2Import { .. })
    ));
    let apply_w2 = state.apply_action(Action::Confirm);
    assert!(apply_w2.iter().any(|e| matches!(
        e,
        TuiEffect::ImportWinapp2File {
            path,
            dry_run: false,
            ..
        } if path == &w2_path
    )));
    drop(backend);
}

#[tokio::test]
async fn wave3_datasets_git_opt_wsl_sanitize_media_elf_secret_adv_bundle_verify_and_triggers() {
    use broomie_core::analyzer::{MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind};
    use broomie_core::monitor::{
        TriggerActionKind, TriggerAlertEvent, TriggerComparator, TriggerMetric,
    };

    let (_backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = broomie_core::UiMode::Power;

    // 1. Settings 47 coverage + DatasetPacks auto-dispatch
    assert_eq!(broomie_tui::app::SETTINGS_COUNT, 48);
    let set_eff = state.apply_action(Action::SelectTab(TabId::Settings));
    assert!(
        set_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses)))
    );

    // 2. macOS Permissions `[b]` signing stabilization + update TCC hint
    state.active_tab = TabId::Optimize;
    state.tools_subview = ToolsSubView::Permissions;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE),
            &state
        ),
        Action::StabilizeMacosSigning
    );

    // 3. Privacy `[F]`/`[V]` + Secrets `[V]` + Upgrades `[V]`
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Privacy));
    let fs_act = map_key_event(
        KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(fs_act, Action::ScanFilenameSanitize);
    assert!(state.apply_action(fs_act).iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanFilenameSanitize { .. })
    )));
    let elf_act = map_key_event(
        KeyEvent::new(KeyCode::Char('V'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(elf_act, Action::ScanCorruptedVideosAndElf);
    assert!(state.apply_action(elf_act).iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanCorruptedVideosAndElf { .. })
    )));

    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Secrets));
    state.finish_busy_with_outcome(broomie_tui::BusyOp::SecretHygiene, false, false);
    let sec_act = map_key_event(
        KeyEvent::new(KeyCode::Char('V'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(sec_act, Action::AuditSecretHygieneAdvanced);
    assert!(state.apply_action(sec_act).iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::AuditSecretHygieneAdvanced { .. })
    )));

    state.apply_action(Action::SelectTab(TabId::Apps));
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Upgrades));
    let bun_act = map_key_event(
        KeyEvent::new(KeyCode::Char('V'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(bun_act, Action::PromptVerifyMachineBundle);
    state.apply_action(bun_act);
    assert!(state.prompt_modal.is_some());
    state.apply_action(Action::Cancel);

    // 4. DevCaches: GitHygiene `[g]` OptimizeGitRepos + DevInfra `[K]` CompactWslVhdx
    state.apply_action(Action::SelectTab(TabId::DevCaches));
    state.dev_subview = DevSubView::GitHygiene;
    state.git_hygiene = Some(broomie_core::cleaners::GitHygieneReport {
        worktrees: Vec::new(),
        repos: vec![broomie_core::cleaners::GitRepoBloatInfo {
            repo_root: PathBuf::from("/tmp/repo-a"),
            git_dir_bytes: 50_000_000,
            objects_bytes: 40_000_000,
            lfs_bytes: 0,
            loose_objects_estimate: 200,
            is_dirty: false,
            untracked_count: 0,
            stash_count: 0,
            branch: Some("main".to_string()),
            recommendations: Vec::new(),
            pack_bytes: 30_000_000,
            pack_count: 3,
            garbage_bytes: 10_000_000,
            has_commit_graph: false,
            has_active_lock: false,
            has_orphaned_worktrees: false,
            active_git_pids: Vec::new(),
        }],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 50_000_000,
    });
    let g_act = map_key_event(
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(g_act, Action::OptimizeGitRepos);
    state.apply_action(g_act);
    let g_eff = state.apply_action(Action::Confirm);
    assert!(g_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::OptimizeGitRepos { dry_run: false, .. })
    )));

    state.dev_subview = DevSubView::DevInfra;
    let k_act = map_key_event(
        KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(k_act, Action::CompactWslVhdx);
    state.apply_action(k_act);
    let k_eff = state.apply_action(Action::Confirm);
    assert!(k_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CompactWslVhdx { .. })
    )));

    // 5. Monitor `trigger_alerts` rendering in `Automation`
    state.apply_action(Action::SelectTab(TabId::Monitor));
    state.monitor_subview = MonitorSubView::Automation;
    state.trigger_alerts.push(TriggerAlertEvent {
        id: "alert-1".to_string(),
        rule_id: "rule-1".to_string(),
        rule_name: "High CPU Burst".to_string(),
        metric: TriggerMetric::CpuPercent,
        comparator: TriggerComparator::Gt,
        observed_value: 97.5,
        threshold_value: 90.0,
        action_kind: TriggerActionKind::OsNotification,
        action_target: None,
        triggered_at: Utc::now(),
        title: "High CPU Burst".to_string(),
        detail: "CPU spiked above 90%".to_string(),
    });
    let (_b_mon, txt_mon) = draw_to_string(&mut state, 140, 38);
    assert!(txt_mon.contains("High CPU Burst"));

    // 6. Media Dupes `[K]` SelectAllMediaNonKeep + `[Acoustic]` badge
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;
    state.media_dupe_mode = true;
    state.media_duplicates = Some(MediaDuplicateReport {
        scanned_images: 0,
        scanned_audio: 2,
        scanned_video: 0,
        cache_hits: 0,
        video_skipped_no_ffmpeg: false,
        groups: vec![MediaDuplicateGroup {
            kind: MediaKind::Audio,
            group_key: "grp-1".to_string(),
            max_hamming_distance: 0,
            wasted_bytes: 5_000_000,
            items: vec![
                MediaItem {
                    path: PathBuf::from("/tmp/music/keep.flac"),
                    size_bytes: 10_000_000,
                    kind: MediaKind::Audio,
                    width: None,
                    height: None,
                    bitrate: Some(900),
                    duration_ms: Some(180_000),
                    is_lossless: true,
                    dhash: None,
                    audio_key: Some("artist|song".to_string()),
                    acoustic_fp: Some(123456),
                    is_recommended_keep: true,
                    exif_taken_at: None,
                },
                MediaItem {
                    path: PathBuf::from("/tmp/music/dup.mp3"),
                    size_bytes: 5_000_000,
                    kind: MediaKind::Audio,
                    width: None,
                    height: None,
                    bitrate: Some(192),
                    duration_ms: Some(180_000),
                    is_lossless: false,
                    dhash: None,
                    audio_key: Some("artist|song".to_string()),
                    acoustic_fp: Some(123457),
                    is_recommended_keep: false,
                    exif_taken_at: None,
                },
            ],
        }],
        total_wasted_bytes: 5_000_000,
    });
    let (_b_med, txt_med) = draw_to_string(&mut state, 145, 38);
    assert!(txt_med.contains("Acoustic"));
    let k_med = map_key_event(
        KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(k_med, Action::SelectAllMediaNonKeep);
    state.apply_action(k_med);
    assert!(
        state
            .media_selected
            .contains(&PathBuf::from("/tmp/music/dup.mp3"))
    );
    assert!(
        !state
            .media_selected
            .contains(&PathBuf::from("/tmp/music/keep.flac"))
    );
}

#[tokio::test]
async fn tui_bottom_progress_bar_idle_zero_rows_and_active_one_row_no_overlap() {
    use broomie_core::{CoreEvent, IconSet};
    use ratatui::layout::Rect;
    use unicode_width::UnicodeWidthStr;

    let (_backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Cleaner;

    for (w, h) in [(80u16, 24u16), (100, 30), (120, 35), (160, 45)] {
        for lang in [Language::En, Language::Vi] {
            for icon_set in [IconSet::UnicodeSafe, IconSet::Ascii] {
                state.language = lang;
                state.icon_set = icon_set;
                state.active_tasks.clear();
                state.is_busy = false;
                state.busy_label = None;
                state.last_completed_job = None;
                state.dismiss_toasts();
                state.active_undo_banner = None;

                // 1. Idle: 0 rows allocated (`bottom_progress_area == Rect::default()`)
                let (_buf_idle, _txt_idle) = draw_to_string(&mut state, w, h);
                assert_eq!(
                    state.bottom_progress_area,
                    Rect::default(),
                    "idle bottom bar must allocate 0 rows at {w}x{h}"
                );
                assert!(!state.has_visible_bottom_progress());

                // 2. Active determinate (42%) + active_undo_banner + floating toast:
                state.apply_event(CoreEvent::CleanProgress {
                    completed: 42,
                    total: 100,
                    freed_bytes: 128 * 1024 * 1024,
                });
                state.active_undo_banner = Some(broomie_tui::TrashUndoBanner {
                    session_id: "undo-1".to_string(),
                    item_ids: vec!["a".to_string()],
                    count: 3,
                    freed_bytes: 4096,
                    expires_at: std::time::Instant::now() + std::time::Duration::from_secs(10),
                });
                state.push_toast(StatusLevel::Info, "cleaner", "Saved cache");

                let (_buf_det, txt_det) = draw_to_string(&mut state, w, h);
                assert_eq!(state.bottom_progress_area.height, 1);
                assert_eq!(state.bottom_progress_area.y, h - 3);
                assert!(txt_det.contains("42%"));
                assert!(txt_det.contains("Undo") || txt_det.contains("Hoàn tác"));
                assert!(!state.toast_areas.is_empty());
                for (_, toast_rect) in &state.toast_areas {
                    assert!(
                        toast_rect.y + toast_rect.height <= state.bottom_progress_area.y,
                        "toast {toast_rect:?} must sit strictly above bottom bar {:?} at {w}x{h}",
                        state.bottom_progress_area
                    );
                }
                for line in txt_det.lines() {
                    assert!(
                        line.width() <= w as usize,
                        "line overflow at {w}x{h}: {line:?}"
                    );
                }

                // 3. Active indeterminate (ScanProgress):
                state.active_tasks.clear();
                state.apply_event(CoreEvent::ScanProgress {
                    module_id: "browser_cache".to_string(),
                    scanned_files: 412,
                    found_bytes: 64 * 1024 * 1024,
                });
                let (_buf_indet, txt_indet) = draw_to_string(&mut state, w, h);
                assert_eq!(state.bottom_progress_area.height, 1);
                assert_eq!(state.bottom_progress_area.y, h - 3);
                assert!(
                    txt_indet.contains(if matches!(icon_set, IconSet::Ascii) {
                        "==="
                    } else {
                        "═══"
                    }),
                    "expected pulse track for {icon_set:?} at {w}x{h}"
                );
            }
        }
    }
}

#[tokio::test]
async fn tui_multi_job_priority_f9_jobs_overlay_and_esc_cancel() {
    use broomie_core::CoreEvent;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::time::Instant;

    let (_backend, mut state) = populated_mock_state().await;
    state.active_tab = TabId::Cleaner;
    state.language = Language::En;

    // Seed CleanerScan (Tier 2 on Cleaner tab) and Clean (Tier 1 critical mutation)
    state.upsert_active_task(
        broomie_tui::BusyOp::CleanerScan,
        broomie_tui::TaskKind::CleanerScan,
        Some("Cleaner Scan".to_string()),
        Some("browser_cache".to_string()),
        None,
    );
    state.apply_event(CoreEvent::CleanProgress {
        completed: 3,
        total: 10,
        freed_bytes: 1024,
    });

    // Primary snapshot must select Tier 1 Clean with 30% progress and active_count == 2
    let snap = state
        .bottom_progress_snapshot()
        .expect("bottom progress snapshot expected");
    assert_eq!(snap.priority, 100);
    assert_eq!(snap.active_count, 2);
    assert!(matches!(
        snap.source,
        broomie_tui::TuiBottomJobSource::LocalTuiOp(
            broomie_tui::BusyOp::Clean,
            broomie_tui::TaskKind::Clean
        )
    ));

    let (_buf, txt) = draw_to_string(&mut state, 120, 35);
    assert!(txt.contains("30%"));
    assert!(txt.contains("+1"));
    assert!(txt.contains("F9"));

    // Clicking bottom_progress_area opens Logs & Jobs overlay directly on Jobs tab listing both tasks
    let area = state.bottom_progress_area;
    assert_eq!(area.height, 1);
    let _ = state.apply_action(Action::MouseClick(area.x + 2, area.y));
    assert!(state.show_logs_jobs_overlay);
    assert_eq!(state.logs_jobs_tab, LogsJobsOverlayTab::Jobs);

    let (_overlay_buf, overlay_txt) = draw_to_string(&mut state, 120, 35);
    assert!(overlay_txt.contains("Cleaner Scan"));
    assert!(overlay_txt.contains("Jobs (2)") || overlay_txt.contains("(2)"));

    // Close overlay, then Esc cancels the primary cancellable task via TuiEffect::CancelActiveTask
    state.apply_action(Action::ToggleLogsJobsOverlay);
    assert!(!state.show_logs_jobs_overlay);
    let esc_act = map_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &state);
    let eff = state.apply_action(esc_act);
    assert!(
        eff.iter()
            .any(|e| matches!(e, TuiEffect::CancelActiveTask(broomie_tui::TaskKind::Clean))),
        "expected CancelActiveTask(Clean), got {eff:?}"
    );

    // Verify F9 with active tasks maps to OpenJobsOverlay when closed
    assert_eq!(
        map_key_event(KeyEvent::new(KeyCode::F(9), KeyModifiers::NONE), &state),
        Action::OpenJobsOverlay
    );

    // Verify completion notice auto-collapses once expired
    state.finish_busy_with_outcome(broomie_tui::BusyOp::CleanerScan, false, false);
    state.finish_busy_with_outcome(broomie_tui::BusyOp::Clean, false, false);
    state.last_completed_job = Some(broomie_tui::CompletedTuiJobNotice {
        label: "Clean".to_string(),
        duration_secs: 2,
        cancelled: false,
        failed: false,
        expires_at: Instant::now() + std::time::Duration::from_millis(2500),
    });
    assert!(state.has_visible_bottom_progress());
    assert!(state.prune_expired_completed_job(Instant::now() + std::time::Duration::from_secs(3)));
    assert!(!state.has_visible_bottom_progress());
}

#[tokio::test]
async fn tui_mixed_trash_and_coredump_elevated_confirm_consent_and_diagnostics() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{ElevationCredential, ElevationPlan, ElevationTool};
    use broomie_core::{
        CleanItemOutcome, CleanSummary, DiagnosticCategory, ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE,
    };

    let (backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.cleaner_deletion_mode = DeletionMode::Trash;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Trash);

    // Inject a synthetic `system.linux:coredump` elevated item matching the Linux diagnostic report.
    let coredump_id = "system.linux:coredump".to_string();
    let coredump_size = 64 * 1024 * 1024;
    let coredump_args = vec![
        "/var/lib/systemd/coredump".to_string(),
        "-mindepth".to_string(),
        "1".to_string(),
        "-delete".to_string(),
    ];
    let coredump_item = CleanItem {
        id: coredump_id.clone(),
        cleaner_id: "system.linux".to_string(),
        category: CleanerCategory::System,
        label: "systemd Coredumps".to_string(),
        path: PathBuf::from("/var/lib/systemd/coredump"),
        allowed_root: None,
        size_bytes: coredump_size,
        file_count: 4,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "find".to_string(),
            args: coredump_args.clone(),
        },
        selected_by_default: false,
        requires_elevation: Some(ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec![
                "find".to_string(),
                "/var/lib/systemd/coredump".to_string(),
                "-mindepth".to_string(),
                "1".to_string(),
                "-delete".to_string(),
            ],
            description: "Clear systemd coredump files".to_string(),
            requires_tty: false,
            target_program: "find".to_string(),
            target_args: coredump_args,
            supports_password_stdin: true,
        }),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    if let Some(summary) = &mut state.scan_summary {
        summary.items.push(coredump_item);
    }

    // `SelectSafe` must never bundle `system.linux:coredump` silently.
    state.selected_item_ids.clear();
    state.apply_action(Action::SelectSafe);
    assert!(!state.selected_item_ids.contains(&coredump_id));

    // Explicitly select one non-elevated user item + `system.linux:coredump`.
    state.selected_item_ids.clear();
    let normal_item = (*state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_none())
        .unwrap())
    .clone();
    let normal_size = normal_item.size_bytes;
    state.selected_item_ids.insert(normal_item.id.clone());
    state.selected_item_ids.insert(coredump_id.clone());

    // Confirm modal in EN & VI explains permanent elevated deletion + user Trash preservation.
    state.language = Language::En;
    state.apply_action(Action::TriggerClean);
    assert!(state.pending_confirm_elevated_permanent);
    let confirm_en = state.confirm_modal.as_ref().expect("EN confirm modal");
    assert!(confirm_en.message.contains("cannot be moved to Trash"));
    assert!(confirm_en.message.contains("will still move to Trash"));
    assert!(
        confirm_en
            .message
            .contains("1 item requires admin elevation")
    );
    let (_buf, confirm_render_en) = draw_to_string(&mut state, 130, 38);
    assert!(confirm_render_en.contains("Permanent Elevated Removal"));

    state.confirm_modal = None;
    state.language = Language::Vi;
    state.apply_action(Action::TriggerClean);
    let confirm_vi = state.confirm_modal.as_ref().expect("VI confirm modal");
    assert!(
        confirm_vi
            .message
            .contains("không thể chuyển vào Thùng rác")
    );
    assert!(confirm_vi.message.contains("vẫn được chuyển vào Thùng rác"));
    assert!(confirm_vi.message.contains("1 mục cần quyền quản trị"));
    state.language = Language::En;

    // Confirm -> resolve non-cached sudo -> ElevationModal carries explicit consent in Trash mode.
    let effects = state.apply_action(Action::Confirm);
    assert!(!state.pending_confirm_elevated_permanent);
    let modal = match effects.into_iter().next().unwrap() {
        TuiEffect::ResolveElevationAfterConfirm(modal) => *modal,
        other => panic!("expected ResolveElevationAfterConfirm, got {other:?}"),
    };
    assert!(modal.allow_permanent_for_elevated);
    assert_eq!(modal.mode, DeletionMode::Trash);

    let after = state.apply_elevation_confirm_resolution(modal, false);
    assert!(after.is_empty());
    let elev_modal = state.elevation_modal.as_ref().expect("elevation modal");
    assert!(elev_modal.allow_permanent_for_elevated);
    let (_buf, elev_txt) = draw_to_string(&mut state, 130, 38);
    assert!(elev_txt.contains("Permanent") || elev_txt.contains("cannot be moved to Trash"));

    // Submit valid password -> CoreCommand::CleanItemsElevated preserves Trash mode + consent flag.
    for ch in "secret".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let effects = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &state,
    ));
    let cmd = match effects.into_iter().next().unwrap() {
        TuiEffect::DispatchCore(cmd) => cmd,
        other => panic!("expected DispatchCore, got {other:?}"),
    };
    assert!(matches!(
        &cmd,
        CoreCommand::CleanItemsElevated {
            mode: DeletionMode::Trash,
            allow_permanent_for_elevated: true,
            credential: ElevationCredential::Password(_),
            items,
            ..
        } if items.len() == 2
    ));

    dispatch_into_state(&backend, &mut state, cmd).await;
    let summary = state
        .last_clean_summary
        .as_ref()
        .expect("last clean summary");
    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.failed_count, 0);
    // Trash undo banner / pending trash bytes only track the actually-trashed user item.
    assert_eq!(state.post_clean_trash_pending_bytes, normal_size);
    let undo_banner = state.active_undo_banner.as_ref().expect("undo banner");
    assert_eq!(undo_banner.count, 1);
    assert_eq!(undo_banner.freed_bytes, normal_size);
    assert_ne!(undo_banner.freed_bytes, normal_size + coredump_size);

    // Quick `[e]` elevation modal for a remaining elevated item in Trash mode also sets explicit consent.
    let remaining_locked_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.requires_elevation.is_some())
        .expect("another elevated item remains");
    state.cleaner_selected = remaining_locked_idx;
    state.apply_action(Action::OpenElevationModal);
    let single_elev = state
        .elevation_modal
        .as_ref()
        .expect("single elevation modal");
    assert_eq!(single_elev.mode, DeletionMode::Trash);
    assert!(single_elev.allow_permanent_for_elevated);
    state.apply_action(Action::Cancel);

    // Feeding an unconsented Trash refusal failure records Elevation diagnostic with ELEVATED_TRASH_UNSUPPORTED.
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "diag-test".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 0,
        failed_count: 1,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: coredump_id.clone(),
            path: PathBuf::from("/var/lib/systemd/coredump"),
            size_bytes: coredump_size,
            outcome: "Failed".to_string(),
            error: Some(
                "Refused elevated destructive command in Trash mode; re-run with Permanent or Shred deletion mode"
                    .to_string(),
            ),
        }],
    }));
    let diag = state
        .diagnostic_logs
        .iter()
        .find(|d| d.source == coredump_id && d.level == DiagnosticLevel::Error)
        .expect("diagnostic entry for refused elevated trash");
    assert_eq!(diag.category, DiagnosticCategory::Elevation);
    assert_eq!(
        diag.error_code.as_deref(),
        Some(ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE)
    );
}

#[tokio::test]
async fn tui_elevation_modal_compact_pane_always_shows_permanent_trash_warning_with_error() {
    fn modal_inner_text(buf: &Buffer) -> String {
        let mut out = Vec::new();
        let mut x_range: Option<(u16, u16)> = None;
        for y in 0..buf.area.height {
            let row: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            if let Some((lx, rx)) = x_range {
                let slice: String = ((lx + 1)..rx).map(|x| buf[(x, y)].symbol()).collect();
                if row.chars().nth(lx as usize) == Some('╰') {
                    break;
                }
                let trimmed = slice.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            } else if let Some(byte_start) = row.find("╭ Elevation Required") {
                let lx = row[..byte_start].chars().count() as u16;
                let rx = (lx + 1..buf.area.width)
                    .find(|&x| buf[(x, y)].symbol() == "╮")
                    .expect("modal top-right corner");
                x_range = Some((lx, rx));
            }
        }
        assert!(x_range.is_some(), "Elevation Required modal not found");
        out.join(" ")
    }

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.cleaner_deletion_mode = DeletionMode::Trash;
    assert_eq!(state.active_deletion_mode(), DeletionMode::Trash);

    let locked_idx = state
        .cleaner_items()
        .iter()
        .position(|i| i.requires_elevation.is_some())
        .expect("elevated item in mock scan");
    state.cleaner_selected = locked_idx;
    state.apply_action(Action::OpenElevationModal);
    {
        let modal = state
            .elevation_modal
            .as_mut()
            .expect("quick [e] elevation modal");
        assert_eq!(modal.mode, DeletionMode::Trash);
        assert!(modal.allow_permanent_for_elevated);
        modal.attempts = 1;
        modal.error_message = Some("wrong sudo password".to_string());
    }

    for (w, h) in [(80, 24), (80, 22), (80, 16)] {
        let (buf, _raw) = draw_to_string(&mut state, w, h);
        let norm = modal_inner_text(&buf);
        assert!(
            norm.contains("cannot be moved to Trash and will be permanently removed"),
            "quick [e] modal at {w}x{h} hid permanent-removal warning: {norm}"
        );
        assert!(
            norm.contains("wrong sudo password"),
            "quick [e] modal at {w}x{h} hid auth error: {norm}"
        );
    }

    // Batch Trash ElevationModal with both user and elevated items also shows mixed warning on 80x22 / 80x24.
    let normal_item = (*state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_none())
        .unwrap())
    .clone();
    let locked_item = (*state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .unwrap())
    .clone();
    let mut batch_modal =
        ElevationModal::for_batch(vec![normal_item, locked_item], DeletionMode::Trash, true)
            .with_allow_permanent_for_elevated(true);
    batch_modal.attempts = 1;
    batch_modal.error_message = Some("wrong sudo password".to_string());
    state.elevation_modal = Some(batch_modal);

    for (w, h) in [(80, 24), (80, 22)] {
        let (buf, _raw) = draw_to_string(&mut state, w, h);
        let norm = modal_inner_text(&buf);
        assert!(
            norm.contains("cannot be moved to Trash and will be permanently removed"),
            "batch modal at {w}x{h} hid permanent-removal warning: {norm}"
        );
        assert!(
            norm.contains("will still move to Trash"),
            "batch modal at {w}x{h} hid user-trash preservation detail: {norm}"
        );
        assert!(
            norm.contains("wrong sudo password"),
            "batch modal at {w}x{h} hid auth error: {norm}"
        );
    }
}

#[tokio::test]
async fn tui_cloud_dehydrate_plus_elevated_trash_confirm_uses_user_trash_count() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.cleaner_deletion_mode = DeletionMode::Trash;

    let cloud_id = "cloud.onedrive:stale_doc".to_string();
    let cloud_item = CleanItem {
        id: cloud_id.clone(),
        cleaner_id: "cloud.onedrive".to_string(),
        category: CleanerCategory::System,
        label: "Cloud Stub Candidate".to_string(),
        path: PathBuf::from("/tmp/onedrive-stub.bin"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        risk: RiskLevel::Safe,
        method: CleanMethod::CloudDehydrate,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    if let Some(summary) = &mut state.scan_summary {
        summary.items.push(cloud_item);
    }

    let normal_id = state
        .cleaner_items()
        .iter()
        .find(|i| {
            i.requires_elevation.is_none() && !matches!(i.method, CleanMethod::CloudDehydrate)
        })
        .expect("normal item")
        .id
        .clone();
    let elev_id = state
        .cleaner_items()
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .expect("elevated item")
        .id
        .clone();

    state.selected_item_ids.clear();
    state.selected_item_ids.insert(normal_id);
    state.selected_item_ids.insert(elev_id);
    state.selected_item_ids.insert(cloud_id);

    state.language = Language::En;
    state.apply_action(Action::TriggerClean);
    let en_msg = state
        .confirm_modal
        .as_ref()
        .expect("EN confirm modal")
        .message
        .clone();
    assert!(
        en_msg.contains("1 to Trash, 1 Cloud Dehydrate"),
        "expected user trash count 1 (not non_cloud_count 2): {en_msg}"
    );
    assert!(
        en_msg.contains("1 user item will still move to Trash"),
        "expected matching warning below: {en_msg}"
    );

    state.confirm_modal = None;
    state.language = Language::Vi;
    state.apply_action(Action::TriggerClean);
    let vi_msg = state
        .confirm_modal
        .as_ref()
        .expect("VI confirm modal")
        .message
        .clone();
    assert!(
        vi_msg.contains("1 vào Thùng rác, 1 giải phóng đám mây"),
        "expected VI user trash count 1: {vi_msg}"
    );
    assert!(
        vi_msg.contains("1 mục người dùng vẫn được chuyển vào Thùng rác"),
        "expected VI matching warning below: {vi_msg}"
    );
}

#[tokio::test]
async fn mouse_click_and_scroll_respect_modals_and_pane_hit_testing() {
    use broomie_core::ActiveCleanBlockersReport;
    use broomie_core::analyzer::{DuplicateGroup, DuplicateReport, HygieneScanReport};
    use broomie_tui::{
        CommandPaletteState, FocusPane, PromptAction, PromptModal, RunningAppsBlockerModal,
    };

    let (_backend, mut state) = populated_mock_state().await;
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let (_buf, _txt) = draw_to_string(&mut state, 142, 38);
    assert!(state.list_body_area.height > 0);
    assert!(state.inspector_area.height > 0);
    assert!(state.cleaner_items().len() >= 2);
    let body = state.list_body_area;
    let insp = state.inspector_area;

    // 1. RunningAppsBlockerModal blocks both MouseClick and MouseScroll/MouseScrollAt
    state.cleaner_selected = 0;
    state.running_apps_modal = Some(RunningAppsBlockerModal {
        report: ActiveCleanBlockersReport {
            groups: Vec::new(),
            affected_item_ids: Vec::new(),
            probe_error: None,
        },
        pending_items: Vec::new(),
        mode: DeletionMode::Trash,
        selected_group: 0,
    });
    let click_tab_bar = state.tab_bar_areas[1].1;
    state.apply_action(Action::MouseClick(click_tab_bar.x, click_tab_bar.y));
    assert_eq!(
        state.active_tab,
        TabId::Cleaner,
        "MouseClick must be blocked while running_apps_modal is open"
    );
    state.apply_action(Action::MouseScroll(1));
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: body.x + 1,
        row: body.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(state.cleaner_selected, 0);
    state.running_apps_modal = None;

    // 2. CommandPalette and PromptModal block MouseScroll/MouseScrollAt
    state.command_palette = Some(CommandPaletteState::default());
    state.apply_action(Action::MouseScroll(1));
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: body.x + 1,
        row: body.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(state.cleaner_selected, 0);
    assert_eq!(state.command_palette.as_ref().unwrap().selected, 0);
    state.command_palette = None;

    state.prompt_modal = Some(PromptModal::new(
        "Title",
        "Hint",
        "",
        false,
        PromptAction::VerifyMachineBundlePath,
    ));
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: body.x + 1,
        row: body.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(state.cleaner_selected, 0);
    state.prompt_modal = None;

    // 3. Pane hit-testing: Inspector vs Master vs outside panes
    state.inspector_max_scroll = Some(10);
    state.inspector_scroll = 0;
    state.focus_pane = FocusPane::Master;
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: insp.x + 1,
        row: insp.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(
        state.inspector_scroll, 1,
        "scrolling over inspector_area must scroll inspector"
    );
    assert_eq!(state.cleaner_selected, 0);

    // Master list hit-testing still works even when keyboard focus is on Inspector
    state.focus_pane = FocusPane::Inspector;
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: body.x + 1,
        row: body.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(
        state.cleaner_selected, 1,
        "scrolling over list_body_area must move master selection even when Inspector is focused"
    );

    // Stray scroll on header/tab bar outside scrollable panes is ignored
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 0,
        row: 0,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(state.cleaner_selected, 1);

    // 4. Hygiene pane hit-testing in Disk -> Duplicates
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;
    let home = state.paths.home.clone();
    state.duplicates = Some(DuplicateReport {
        scanned_files: 10,
        groups: vec![
            DuplicateGroup {
                hash_hex: "11".repeat(32),
                file_size: 1024,
                paths: vec![home.join("d/a1"), home.join("d/a2")],
                wasted_bytes: 1024,
            },
            DuplicateGroup {
                hash_hex: "22".repeat(32),
                file_size: 2048,
                paths: vec![home.join("d/b1"), home.join("d/b2")],
                wasted_bytes: 2048,
            },
        ],
        total_wasted_bytes: 3072,
    });
    state.hygiene = Some(HygieneScanReport {
        empty_dirs: vec![home.join("empty1"), home.join("empty2")],
        broken_symlinks: vec![home.join("broken1")],
    });
    let (_buf_dup, _txt_dup) = draw_to_string(&mut state, 142, 42);
    assert!(state.hygiene_body_area.height > 0);
    assert!(state.hygiene_display_len() >= 2);
    state.hygiene_selected = 0;
    state.disk_selected = 0;
    let hy_area = state.hygiene_body_area;
    state.apply_action(map_mouse_event(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: hy_area.x + 1,
        row: hy_area.y + 1,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(state.hygiene_selected, 1);
    assert_eq!(state.disk_selected, 0);
}

#[tokio::test]
async fn wave3_empty_trash_shortcuts_preflight_checkbox_dry_run_and_footer_pill() {
    let (_backend, mut state) = populated_mock_state().await;
    let shift_x = KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT);
    let key_e_upper = KeyEvent::new(KeyCode::Char('E'), KeyModifiers::SHIFT);
    let alt_e = KeyEvent::new(KeyCode::Char('e'), KeyModifiers::ALT);

    // 1. Shortcuts across Trash-capable tabs vs non-conflicting existing X/E bindings & Permanent-only omission.
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;
    assert_eq!(
        map_key_event(key_e_upper, &state),
        Action::RecoveryEmptyTrash
    );
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);

    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    assert_eq!(
        map_key_event(key_e_upper, &state),
        Action::ExportDiskSnapshotNcdu
    );
    assert_eq!(map_key_event(shift_x, &state), Action::ExportViewSvg);
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);

    for sub in [DiskSubView::LargeOld, DiskSubView::Duplicates] {
        state.disk_subview = sub;
        assert_eq!(
            map_key_event(key_e_upper, &state),
            Action::ExportDiskSnapshotNcdu
        );
        assert_eq!(map_key_event(shift_x, &state), Action::RecoveryEmptyTrash);
        assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);
    }

    state.disk_subview = DiskSubView::Basket;
    assert_eq!(map_key_event(shift_x, &state), Action::BasketClear);
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);

    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Orphans;
    assert_eq!(map_key_event(shift_x, &state), Action::RecoveryEmptyTrash);
    state.tools_subview = ToolsSubView::Apps;
    state.install_traces.clear();
    assert_eq!(map_key_event(shift_x, &state), Action::RecoveryEmptyTrash);
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);

    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::GitHygiene;
    assert_eq!(map_key_event(shift_x, &state), Action::RecoveryEmptyTrash);
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);
    for perm in [
        DevSubView::Caches,
        DevSubView::Docker,
        DevSubView::AiModels,
        DevSubView::AgentStorage,
    ] {
        state.dev_subview = perm;
        assert_eq!(
            map_key_event(shift_x, &state),
            Action::ExportCleanReportMarkdown
        );
    }

    state.active_tab = TabId::JunkRadar;
    state.radar_subview = RadarSubView::Sentinel;
    assert_eq!(map_key_event(shift_x, &state), Action::RecoveryEmptyTrash);
    state.radar_subview = RadarSubView::Audit;
    assert_eq!(
        map_key_event(shift_x, &state),
        Action::RollbackAuditSnapshot
    );
    assert_eq!(map_key_event(alt_e, &state), Action::RecoveryEmptyTrash);

    // 2. Footer pill renders `[E] Trash <size>` / `[X] Trash <size>` cleanly at 80x24 without clipping,
    //    and is omitted on Permanent-only DevCaches subviews.
    state.post_clean_trash_pending_bytes = 2 * 1024 * 1024;
    state.status_banner = None;
    state.active_undo_banner = None;
    state.selected_item_ids.clear();
    state.selected_large_paths.clear();
    state.selected_orphan_ids.clear();
    state.selected_worktree_ids.clear();

    for (tab, dev_sub, disk_sub, tools_sub, expected_pill) in [
        (
            TabId::Cleaner,
            DevSubView::Caches,
            DiskSubView::Tree,
            ToolsSubView::Apps,
            "[E] Trash",
        ),
        (
            TabId::Disk,
            DevSubView::Caches,
            DiskSubView::LargeOld,
            ToolsSubView::Apps,
            "[X] Trash",
        ),
        (
            TabId::Apps,
            DevSubView::Caches,
            DiskSubView::Tree,
            ToolsSubView::Orphans,
            "[X] Trash",
        ),
        (
            TabId::DevCaches,
            DevSubView::GitHygiene,
            DiskSubView::Tree,
            ToolsSubView::Apps,
            "[X] Trash",
        ),
        (
            TabId::JunkRadar,
            DevSubView::Caches,
            DiskSubView::Tree,
            ToolsSubView::Apps,
            "[X] Trash",
        ),
    ] {
        state.active_tab = tab;
        state.dev_subview = dev_sub;
        state.disk_subview = disk_sub;
        state.tools_subview = tools_sub;
        state.radar_subview = RadarSubView::Sentinel;
        let (_buf80, txt80) = draw_to_string(&mut state, 80, 24);
        assert!(
            txt80.contains(expected_pill),
            "80x24 footer on {tab:?}/{dev_sub:?}/{disk_sub:?}/{tools_sub:?} missing {expected_pill}:\n{txt80}"
        );
    }

    // JunkRadar::Audit keeps [X] for RollbackAuditSnapshot and renders [Alt+E] Trash <size>
    state.active_tab = TabId::JunkRadar;
    state.radar_subview = RadarSubView::Audit;
    let (_buf_aud, txt_aud) = draw_to_string(&mut state, 80, 24);
    assert!(txt_aud.contains("[Alt+E] Trash"));

    for perm_sub in [
        DevSubView::Caches,
        DevSubView::Docker,
        DevSubView::AiModels,
        DevSubView::AgentStorage,
    ] {
        state.active_tab = TabId::DevCaches;
        state.dev_subview = perm_sub;
        let (_buf_ai, txt_ai) = draw_to_string(&mut state, 80, 24);
        assert!(!txt_ai.contains("Trash 2M"));
        assert!(!txt_ai.contains("[X] Trash"));
        assert!(!txt_ai.contains("[E] Trash"));
    }

    // 3. Pre-flight scan when `!recovery_trash_scanned`, live update, `[Space]` ack, read-only block, and DryRun preview.
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::LargeOld;
    state.recovery_trash_scanned = false;
    state.recovery_trash_items.clear();
    state.confirm_modal = None;
    let eff = state.apply_action(Action::RecoveryEmptyTrash);
    assert!(state.empty_trash_confirm.scanning);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)
    )));
    let modal_msg = state
        .confirm_modal
        .as_ref()
        .map(|m| m.message.clone())
        .unwrap_or_default();
    assert!(!modal_msg.contains("0 items"));
    assert!(state.apply_action(Action::Confirm).is_empty());

    // Live refresh upon TrashUndoReady
    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: Vec::new(),
        items: vec![broomie_core::recovery::TrashItem {
            id: "ext-1".to_string(),
            name: "finder.log".to_string(),
            trash_path: PathBuf::from("/tmp/mock-trash/files/finder.log"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/tmp/finder.log")),
            deleted_at: None,
            size_bytes: 4096,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/mock-trash"),
        }],
        permission_notices: Vec::new(),
    });
    assert!(!state.empty_trash_confirm.scanning);
    let refreshed_msg = state
        .confirm_modal
        .as_ref()
        .map(|m| m.message.clone())
        .unwrap_or_default();
    assert!(refreshed_msg.contains("1 item"));
    assert!(refreshed_msg.contains("outside Broomie"));

    // DryRun preview executes EmptyTrash { dry_run: true } without checkbox ack.
    state.confirm_modal = None;
    state.cleaner_deletion_mode = DeletionMode::DryRun;
    state.apply_action(Action::RecoveryEmptyTrash);
    assert!(state.empty_trash_confirm.dry_run);
    let dry_eff = state.apply_action(Action::Confirm);
    assert!(dry_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::EmptyTrash { dry_run: true })
    )));

    // Read-only blocks RecoveryEmptyTrash
    state.confirm_modal = None;
    state.backend_read_only = true;
    state.apply_action(Action::RecoveryEmptyTrash);
    assert!(state.confirm_modal.is_none());
}

#[tokio::test]
async fn docker_subview_3tiers_select_all_filter_and_5s_volume_danger_modal() {
    use broomie_core::cleaners::dev::docker::{
        DOCKER_BUILDER_PRUNE_ID, DOCKER_DANGLING_IMAGE_PRUNE_ID, DOCKER_NETWORK_PRUNE_ID,
        DOCKER_SYSTEM_PRUNE_ID, DOCKER_VOLUME_PRUNE_ID, make_docker_context_item_id,
    };
    use broomie_core::cleaners::dev::vm_compact::{
        VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskKind, VmDiskRuntime,
    };
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, ContainerInventory, ContainerRuntimeKind,
        ContainerVolumeInfo, RiskLevel,
    };
    use broomie_core::{DevInfraInventory, ScanSummary};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.dismiss_toasts();
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::Docker;

    let kiri_builder = make_docker_context_item_id(Some("kiri"), "builder_prune");
    let kiri_net = make_docker_context_item_id(Some("kiri"), "network_prune");
    let kiri_vol = make_docker_context_item_id(Some("kiri"), "volume_prune");

    let mk_cmd = |id: &str, label: &str, risk: RiskLevel, bytes: u64, args: &[&str]| CleanItem {
        id: id.to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: label.to_string(),
        path: PathBuf::from("/var/run/docker.sock"),
        allowed_root: None,
        size_bytes: bytes,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk,
        method: CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![
            mk_cmd(
                DOCKER_DANGLING_IMAGE_PRUNE_ID,
                "[OrbStack] Docker: Dangling Images",
                RiskLevel::Safe,
                150_000_000,
                &["image", "prune", "-f"],
            ),
            mk_cmd(
                DOCKER_NETWORK_PRUNE_ID,
                "[OrbStack] Docker: Unused Networks",
                RiskLevel::Moderate,
                40_000_000,
                &["network", "prune", "-f"],
            ),
            mk_cmd(
                DOCKER_SYSTEM_PRUNE_ID,
                "[OrbStack] Docker: Full System Prune (excludes volumes)",
                RiskLevel::Caution,
                500_000_000,
                &["system", "prune", "-a", "-f"],
            ),
            mk_cmd(
                DOCKER_VOLUME_PRUNE_ID,
                "[OrbStack] Docker: Unused Volumes (CRITICAL: permanent data loss)",
                RiskLevel::Caution,
                900_000_000,
                &["volume", "prune", "-f"],
            ),
            mk_cmd(
                &kiri_builder,
                "[Kiri] Docker: BuildKit Cache",
                RiskLevel::Safe,
                200_000_000,
                &["--context", "kiri", "builder", "prune", "-f"],
            ),
            mk_cmd(
                &kiri_net,
                "[Kiri] Docker: Unused Networks",
                RiskLevel::Moderate,
                10_000_000,
                &["--context", "kiri", "network", "prune", "-f"],
            ),
            mk_cmd(
                &kiri_vol,
                "[Kiri] Docker: Unused Volumes (CRITICAL: permanent data loss)",
                RiskLevel::Caution,
                1_200_000_000,
                &["--context", "kiri", "volume", "prune", "-f"],
            ),
            mk_cmd(
                DOCKER_BUILDER_PRUNE_ID,
                "[OrbStack] Docker: BuildKit Cache",
                RiskLevel::Safe,
                120_000_000,
                &["builder", "prune", "-f"],
            ),
            CleanItem {
                id: "dev.rust:cargo".to_string(),
                cleaner_id: "dev.rust".to_string(),
                label: "Cargo Cache".to_string(),
                path: backend.paths().home.join(".cargo"),
                allowed_root: None,
                size_bytes: 50_000_000,
                file_count: 10,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ],
        total_bytes: 3_170_000_000,
        selected_bytes: 0,
        duration_ms: 5,
    });

    // dev_items excludes dev.docker, docker_items holds only dev.docker
    assert_eq!(state.dev_items().len(), 1);
    assert_eq!(state.dev_items()[0].id, "dev.rust:cargo");
    assert_eq!(state.docker_items().len(), 8);

    // Populate unused volumes + Kiri VM disk summary
    state.dev_infra = Some(DevInfraInventory {
        containers: ContainerInventory {
            runtime: Some(ContainerRuntimeKind::Docker),
            runtime_label: Some("OrbStack".to_string()),
            volumes: vec![
                ContainerVolumeInfo {
                    name: "agent-sandbox-state".to_string(),
                    driver: "local".to_string(),
                    links: 0,
                    dangling: true,
                    size_bytes: 900_000_000,
                    runtime_label: Some("Kiri".to_string()),
                },
                ContainerVolumeInfo {
                    name: "pgdata-prod".to_string(),
                    driver: "local".to_string(),
                    links: 1,
                    dangling: false,
                    size_bytes: 2_000_000_000,
                    runtime_label: Some("OrbStack".to_string()),
                },
            ],
            ..ContainerInventory::default()
        },
        vm_disks: VmDiskInventory {
            disks: vec![VmDiskEntry {
                id: "kiri-1".to_string(),
                runtime: VmDiskRuntime::Kiri,
                legacy_kind: Some(VmDiskKind::KiriDisk),
                label: "Kiri VM Disk".to_string(),
                path: backend.paths().home.join(".kiri/disk.img"),
                physical_bytes: 2_000_000_000,
                apparent_bytes: 6_000_000_000,
                reclaimable_estimate_bytes: 1_000_000_000,
                sparse_vhd_enabled: None,
                compaction_plan: VmCompactionPlan {
                    tool: "kiri".to_string(),
                    commands: vec!["kiri stop".to_string()],
                    note: "Compact Kiri disk".to_string(),
                    requires_shutdown: true,
                },
            }],
            total_physical_bytes: 2_000_000_000,
            total_apparent_bytes: 6_000_000_000,
            ..VmDiskInventory::default()
        },
        ..DevInfraInventory::default()
    });

    // Mode toggle `[T]` only cycles DryRun <-> Permanent on Docker (never Trash or Shred, even in Power mode)
    state.apply_action(Action::ToggleShredMode);
    assert_ne!(state.active_deletion_mode(), DeletionMode::Shred);
    state.dev_deletion_mode = DeletionMode::Permanent;
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.active_deletion_mode(), DeletionMode::DryRun);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.active_deletion_mode(), DeletionMode::Permanent);

    // `[a]` selects ONLY Tier 1 Safe
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(
        state
            .selected_item_ids
            .contains(DOCKER_DANGLING_IMAGE_PRUNE_ID)
    );
    assert!(state.selected_item_ids.contains(&kiri_builder));
    assert!(!state.selected_item_ids.contains(DOCKER_NETWORK_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(&kiri_vol));

    // `[A]` selects Tier 1 + Tier 2, NEVER Tier 3 Volumes
    state.selected_item_ids.clear();
    state.apply_action(Action::SelectAllDockerSafeModerate);
    assert!(state.selected_item_ids.contains(DOCKER_NETWORK_PRUNE_ID));
    assert!(state.selected_item_ids.contains(&kiri_net));
    assert!(!state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(&kiri_vol));

    // Filter `[f]` cycles through runtimes (`Kiri` -> `OrbStack` -> All)
    let rts = state.docker_runtime_labels();
    assert_eq!(rts, vec!["Kiri".to_string(), "OrbStack".to_string()]);
    state.apply_action(Action::CycleDockerRuntimeFilter);
    assert_eq!(state.docker_runtime_filter.as_deref(), Some("Kiri"));
    assert_eq!(state.docker_items().len(), 3);
    state.apply_action(Action::CycleDockerRuntimeFilter);
    assert_eq!(state.docker_runtime_filter.as_deref(), Some("OrbStack"));
    state.apply_action(Action::CycleDockerRuntimeFilter);
    assert!(state.docker_runtime_filter.is_none());

    // Non-volume prune still opens confirmation modal with runtime + CLI command + bypass note
    state.selected_item_ids.clear();
    state
        .selected_item_ids
        .insert(DOCKER_NETWORK_PRUNE_ID.to_string());
    state.apply_action(Action::TriggerClean);
    let net_modal = state.confirm_modal.take().expect("non-volume modal");
    assert!(net_modal.message.contains("OrbStack"));
    assert!(net_modal.message.contains("docker network prune -f"));
    assert!(state.docker_volume_confirm.is_none());

    // Render subview at 145x42 -> 3 tiers + unused volumes + VM disk summary visible
    let (_buf_w, txt_w) = draw_to_string(&mut state, 145, 42);
    assert!(txt_w.contains("Tier 1"));
    assert!(txt_w.contains("Tier 2"));
    assert!(txt_w.contains("Tier 3"));
    assert!(txt_w.contains("agent-sandbox-state"));
    assert!(txt_w.contains("Agent Sandbox"));
    assert!(txt_w.contains("Container VM Backing Disks"));

    // Select Tier 3 Volume -> opens Danger modal with unused volumes + [Space] checkbox + 5s countdown
    state.selected_item_ids.clear();
    state.selected_item_ids.insert(kiri_vol.clone());
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_some());
    assert!(state.docker_volume_confirm.is_some());

    // Draw at 80x24 -> Danger modal must fit cleanly with zero clipping
    let (_buf_m, txt_m) = draw_to_string(&mut state, 80, 24);
    assert!(txt_m.contains("agent-sandbox-state"));
    assert!(txt_m.contains("[ ] [Space]"));
    assert!(txt_m.contains("Wait "));

    // Pressing Enter before checkbox & 5s countdown must NOT close or execute
    let blocked1 = state.apply_action(Action::Confirm);
    assert!(blocked1.is_empty());
    assert!(state.confirm_modal.is_some());

    // Toggle [Space] -> ticks countdown check next
    state.apply_action(Action::ToggleSelect);
    assert!(state.docker_volume_confirm.as_ref().unwrap().acknowledged);
    let blocked2 = state.apply_action(Action::Confirm);
    assert!(blocked2.is_empty());
    assert!(state.confirm_modal.is_some());

    // Simulate elapsed 5s countdown -> `[Enter]` now executes
    state.docker_volume_confirm.as_mut().unwrap().started_at =
        std::time::Instant::now() - std::time::Duration::from_secs(6);
    let (_buf_r, txt_r) = draw_to_string(&mut state, 80, 24);
    assert!(txt_r.contains("[Enter/y]"));
    let ready_eff = state.apply_action(Action::Confirm);
    assert!(state.confirm_modal.is_none());
    assert!(ready_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectActiveCleanBlockers { .. })
    )));
    assert!(state.pending_blocker_clean.is_some());
    state.pending_blocker_clean = None;
    state.is_busy = false;

    // When volume inventory is unavailable, volume confirm MUST enforce unverified warning + checkbox + 5s countdown!
    state.dev_infra = None;
    state.selected_item_ids.clear();
    state.selected_item_ids.insert(kiri_vol.clone());
    state.apply_action(Action::TriggerClean);
    assert!(state.docker_volume_confirm.is_some());
    let (_buf_u, txt_u) = draw_to_string(&mut state, 80, 24);
    assert!(txt_u.contains("[ ] [Space]"));
    assert!(txt_u.contains("could not be queried"));
}

#[tokio::test]
async fn docker_phase2_apple_container_nerdctl_finch_filter_and_volume_modal() {
    use broomie_core::cleaners::dev::docker::{
        APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID, APPLE_CONTAINER_PRUNE_ID,
        APPLE_CONTAINER_VOLUME_PRUNE_ID, DockerDfBreakdown, FINCH_BUILDER_PRUNE_ID,
        FINCH_SYSTEM_PRUNE_ID, FINCH_VOLUME_PRUNE_ID, NERDCTL_NETWORK_PRUNE_ID,
        NERDCTL_VOLUME_PRUNE_ID, build_apple_container_items_with_volumes,
        build_finch_items_with_volumes, build_nerdctl_items_with_volumes,
        build_nerdctl_network_prune_item,
    };
    use broomie_core::cleaners::dev::vm_compact::{
        VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskKind, VmDiskRuntime,
    };
    use broomie_core::cleaners::{ContainerInventory, ContainerRuntimeKind, ContainerVolumeInfo};
    use broomie_core::{DevInfraInventory, ScanSummary};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.dismiss_toasts();
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::Docker;

    let apple_vols = vec![ContainerVolumeInfo {
        name: "apple-sandbox-state".to_string(),
        driver: "local".to_string(),
        size_bytes: 180_000_000,
        links: 0,
        dangling: true,
        runtime_label: Some("Apple container".to_string()),
    }];
    let bd = DockerDfBreakdown {
        images_bytes: 220_000_000,
        containers_bytes: 90_000_000,
        volumes_bytes: 180_000_000,
        build_cache_bytes: 60_000_000,
        other_bytes: 0,
    };
    let mut items = build_apple_container_items_with_volumes(
        PathBuf::from("/tmp/apple-container"),
        &bd,
        25_000_000,
        &apple_vols,
        true,
    );
    items.extend(build_nerdctl_items_with_volumes(
        PathBuf::from("/var/lib/containerd"),
        &bd,
        20_000_000,
        &[],
        true,
    ));
    if let Some(net) =
        build_nerdctl_network_prune_item(PathBuf::from("/var/lib/containerd"), &["cni-old".into()])
    {
        items.push(net);
    }
    items.extend(build_finch_items_with_volumes(
        PathBuf::from("/tmp/.finch"),
        &bd,
        30_000_000,
        &[],
        true,
    ));

    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Dev,
        items,
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 4,
    });
    state.dev_infra = Some(DevInfraInventory {
        containers: ContainerInventory {
            runtime: Some(ContainerRuntimeKind::AppleContainer),
            runtime_label: Some("Apple container".to_string()),
            volumes: apple_vols,
            ..ContainerInventory::default()
        },
        vm_disks: VmDiskInventory {
            disks: vec![VmDiskEntry {
                id: "finch-disk-1".to_string(),
                runtime: VmDiskRuntime::Finch,
                legacy_kind: Some(VmDiskKind::FinchDisk),
                label: "Finch VM Disk (finch)".to_string(),
                path: backend.paths().home.join(".finch/lima/finch/diffdisk"),
                apparent_bytes: 10_000_000_000,
                physical_bytes: 3_000_000_000,
                reclaimable_estimate_bytes: 900_000_000,
                sparse_vhd_enabled: None,
                compaction_plan: VmCompactionPlan {
                    tool: "finch / qemu-img".to_string(),
                    commands: vec!["finch vm stop".to_string()],
                    requires_shutdown: true,
                    note: "Finch compaction".to_string(),
                },
            }],
            total_physical_bytes: 3_000_000_000,
            total_apparent_bytes: 10_000_000_000,
            ..VmDiskInventory::default()
        },
        ..DevInfraInventory::default()
    });

    assert_eq!(
        state.docker_runtime_labels(),
        vec![
            "Apple container".to_string(),
            "Finch".to_string(),
            "nerdctl / containerd".to_string(),
        ]
    );

    // `a` selects ONLY Tier 1 Safe
    state.apply_action(Action::SelectSafe);
    assert!(
        state
            .selected_item_ids
            .contains(APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID)
    );
    assert!(state.selected_item_ids.contains(FINCH_BUILDER_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(APPLE_CONTAINER_PRUNE_ID));
    assert!(
        !state
            .selected_item_ids
            .contains(APPLE_CONTAINER_VOLUME_PRUNE_ID)
    );

    // `A` selects Tier 1 + Tier 2 across all 3 runtimes (respecting mutual exclusion), excluding Tier 3 Volumes
    state.selected_item_ids.clear();
    state.apply_action(Action::SelectAllDockerSafeModerate);
    assert!(state.selected_item_ids.contains(APPLE_CONTAINER_PRUNE_ID));
    assert!(
        state.selected_item_ids.contains(NERDCTL_NETWORK_PRUNE_ID)
            || state
                .selected_item_ids
                .contains("dev.docker:nerdctl_system_prune")
    );
    assert!(
        state.selected_item_ids.contains(FINCH_SYSTEM_PRUNE_ID)
            ^ state
                .selected_item_ids
                .contains("dev.docker:finch_container_prune")
    );
    assert!(
        !state
            .selected_item_ids
            .contains(APPLE_CONTAINER_VOLUME_PRUNE_ID)
    );
    assert!(!state.selected_item_ids.contains(NERDCTL_VOLUME_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(FINCH_VOLUME_PRUNE_ID));

    // Apple `container volume prune` triggers Danger modal + unused volume list + checkbox + 5s countdown
    state.selected_item_ids.clear();
    state
        .selected_item_ids
        .insert(APPLE_CONTAINER_VOLUME_PRUNE_ID.to_string());
    state.apply_action(Action::TriggerClean);
    let modal = state.confirm_modal.as_ref().expect("apple volume confirm");
    assert!(modal.message.contains("container volume prune"));
    assert!(state.docker_volume_confirm.is_some());

    let (_buf, txt80) = draw_to_string(&mut state, 80, 24);
    assert!(txt80.contains("apple-sandbox-state"));
    assert!(txt80.contains("[ ] [Space]"));
    assert!(txt80.contains("Wait "));
}

#[tokio::test]
async fn wave5b_tui_five_tab_monitor_tree_pause_cadence_inspector_fans_presets_and_export() {
    use broomie_core::monitor::{
        CoreClusterKind, DeepSensorsSnapshot, FanSensorReading, GpuDeviceTelemetry,
        MemoryComposition, ThermalThrottleState, TopProcessEntry,
    };
    use broomie_core::{MonitorExportFormat, UiMode};
    use broomie_tui::{
        ConfirmAction, MonitorPreset, MonitorRefreshCadence, MonitorTimeWindow, ProcessQuickFilter,
        ProcessViewMode, SortDirection,
    };
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    assert_eq!(TabId::ALL.len(), 14);
    assert_eq!(MonitorSubView::ALL.len(), 5);
    assert_eq!(MonitorSubView::visible_list(UiMode::Standard).len(), 4);
    assert_eq!(MonitorSubView::visible_list(UiMode::Power).len(), 5);

    let (backend, mut state) = populated_mock_state().await;
    state.config.ui_mode = UiMode::Power;
    state.apply_action(Action::SelectTab(TabId::Monitor));
    state.monitor_subview = MonitorSubView::Overview;

    // 1. Enrich resource tick for 900-sample ring buffer, P/E clusters, MemoryComposition, and KPI triggers
    let mut res = state.resources.clone().expect("populated resources");
    res.cpu_core_clusters = vec![
        CoreClusterKind::Performance,
        CoreClusterKind::Performance,
        CoreClusterKind::Efficiency,
        CoreClusterKind::Efficiency,
    ];
    res.swap_total_bytes = 8 * 1024 * 1024 * 1024;
    res.swap_used_bytes = 5 * 1024 * 1024 * 1024;
    res.cpu_temp_celsius = Some(89.0);
    res.memory_composition = Some(MemoryComposition {
        active_bytes: 6 * 1024 * 1024 * 1024,
        wired_bytes: 2 * 1024 * 1024 * 1024,
        compressed_bytes: 1024 * 1024 * 1024,
        cached_reclaimable_bytes: 2 * 1024 * 1024 * 1024,
        free_bytes: 5 * 1024 * 1024 * 1024,
        swap_used_bytes: 5 * 1024 * 1024 * 1024,
        swap_total_bytes: 8 * 1024 * 1024 * 1024,
        ..Default::default()
    });
    res.top_processes = vec![
        TopProcessEntry {
            pid: 1,
            name: "systemd".to_string(),
            cpu_percent: 0.3,
            mem_bytes: 16 * 1024 * 1024,
            disk_write_bytes_per_sec: 0.0,
            energy_impact_score: Some(0.1),
            ppid: None,
            disk_read_bytes_per_sec: 0.0,
            network_bytes_per_sec: None,
        },
        TopProcessEntry {
            pid: 420,
            name: "cargo".to_string(),
            cpu_percent: 48.0,
            mem_bytes: 2 * 1024 * 1024 * 1024,
            disk_write_bytes_per_sec: 8_000_000.0,
            energy_impact_score: Some(36.0),
            ppid: Some(1),
            disk_read_bytes_per_sec: 1_000_000.0,
            network_bytes_per_sec: Some(2048.0),
        },
        TopProcessEntry {
            pid: 105,
            name: "rustc".to_string(),
            cpu_percent: 42.0,
            mem_bytes: 1024 * 1024 * 1024,
            disk_write_bytes_per_sec: 2_000_000.0,
            energy_impact_score: Some(30.0),
            ppid: Some(420),
            disk_read_bytes_per_sec: 500_000.0,
            network_bytes_per_sec: None,
        },
    ];
    for _ in 0..5 {
        state.apply_event(CoreEvent::ResourceTick(Box::new(res.clone())));
    }

    let (_buf140, ov_txt) = draw_to_string(&mut state, 140, 40);
    assert!(
        ov_txt
            .chars()
            .any(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
        "Overview must render high-res Unicode Braille charts"
    );
    assert!(ov_txt.contains("P(2)") && ov_txt.contains("E(2)"));
    assert!(ov_txt.contains("Memory Composition"));
    assert!(ov_txt.contains("Swap") || ov_txt.contains("Temp"));

    // 2. Pause/Cadence/Window controls
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
        &state,
    ));
    assert!(state.monitor_paused);
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
        &state,
    ));
    assert!(!state.monitor_paused);

    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('C'), KeyModifiers::SHIFT),
        &state,
    ));
    assert_eq!(state.monitor_cadence, MonitorRefreshCadence::Sec2);
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('T'), KeyModifiers::SHIFT),
        &state,
    ));
    assert_eq!(state.monitor_window, MonitorTimeWindow::FiveMin);

    // 3. Processes sub-tab: Tree view + collapse/expand + Sort+Asc/Desc + QuickFilter + Inspector + Quit guard
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Processes));
    assert_eq!(state.monitor_subview, MonitorSubView::Processes);
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &state,
    ));
    assert_eq!(state.process_view_mode, ProcessViewMode::Tree);
    let (_bt, tree_txt) = draw_to_string(&mut state, 140, 40);
    assert!(tree_txt.contains("cargo") && tree_txt.contains("rustc"));

    state.monitor_selected = 1; // cargo (parent of rustc)
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &state,
    ));
    assert_eq!(state.process_tree_rows().len(), 2);

    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('O'), KeyModifiers::SHIFT),
        &state,
    ));
    assert_eq!(state.process_sort_dir, SortDirection::Asc);
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
        &state,
    ));
    assert_eq!(state.process_quick_filter, ProcessQuickFilter::HighCpu);

    // Clear filter so protected PID 1 is selectable
    while state.process_quick_filter != ProcessQuickFilter::All {
        state.apply_action(Action::CycleProcessQuickFilter);
    }
    while state.process_view_mode != ProcessViewMode::Flat {
        state.apply_action(Action::ToggleMonitorProcessTreeMode);
    }
    let systemd_idx = state
        .filtered_top_processes()
        .iter()
        .position(|p| p.pid == 1)
        .expect("PID 1 in flat list");
    state.monitor_selected = systemd_idx;
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    ));
    assert!(
        state.confirm_modal.is_none(),
        "protected PID 1 must never open Quit confirmation modal"
    );

    let cargo_idx = state
        .filtered_top_processes()
        .iter()
        .position(|p| p.pid == 420)
        .expect("PID 420 in flat list");
    state.monitor_selected = cargo_idx;
    let insp_eff = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE),
        &state,
    ));
    assert!(state.process_inspector_open);
    assert!(insp_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail { pid: 420 })
    )));
    let inspect_backend: std::sync::Arc<dyn broomie_core::CoreBackend> = std::sync::Arc::new(
        broomie_core::MockCoreBackend::new().with_mock_processes(vec![
            broomie_core::platform::ProcessInfo {
                pid: 420,
                ppid: Some(1),
                pgid: Some(420),
                name: "cargo".to_string(),
                cmd: vec!["cargo".to_string(), "test".to_string()],
                exe: Some(std::path::PathBuf::from("/usr/bin/cargo")),
                cwd: Some(std::path::PathBuf::from("/workspace")),
                status: broomie_core::platform::process::ProcessStatus::Running,
                cpu_percent: 48.0,
                memory_bytes: 2 * 1024 * 1024 * 1024,
                written_bytes: 8_000_000,
                start_time_secs: 100,
                run_time_secs: 42,
                listening_ports: vec![9090],
            },
        ]),
    );
    for eff in insp_eff {
        if let TuiEffect::DispatchCore(cmd) = eff {
            dispatch_into_state(&inspect_backend, &mut state, cmd).await;
        }
    }
    let _ = &backend;
    let (_bi, insp_txt) = draw_to_string(&mut state, 140, 40);
    assert!(insp_txt.contains("cargo (PID 420)"));

    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    ));
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::QuitMonitorProcess {
            pid: 420,
            force: false,
            ..
        })
    ));
    let quit_eff = state.apply_action(Action::Confirm);
    assert!(quit_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::QuitProcess {
            pid: 420,
            force: false
        })
    )));

    // 4. Hardware Fans, Throttle & Extended GPU rendering
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    state.apply_event(CoreEvent::DeepSensorsReady(Box::new(DeepSensorsSnapshot {
        captured_at: Utc::now(),
        platform: "linux".to_string(),
        apple_silicon: None,
        linux_psi: None,
        gpus: vec![GpuDeviceTelemetry {
            card: "card0".to_string(),
            vendor: "NVIDIA".to_string(),
            busy_percent: Some(55.0),
            vram_used_bytes: Some(3 * 1024 * 1024 * 1024),
            vram_total_bytes: Some(8 * 1024 * 1024 * 1024),
            temp_celsius: Some(67.0),
            fan_percent: Some(62),
            fan_rpm: Some(1980),
            core_clock_mhz: Some(2450),
            mem_clock_mhz: Some(7000),
            power_watts: Some(185.0),
        }],
        process_gpu_usage: Vec::new(),
        npu: None,
        notes: Vec::new(),
        fans: vec![FanSensorReading {
            label: "Exhaust Fan".to_string(),
            rpm: 2100,
            min_rpm: None,
            max_rpm: None,
            target_rpm: Some(2400),
            percent: Some(54.0),
        }],
        thermal_throttle: ThermalThrottleState::Serious,
        fanless_hint: false,
    })));
    let (_bh, hw_txt) = draw_to_string(&mut state, 140, 40);
    assert!(hw_txt.contains("Exhaust Fan") && hw_txt.contains("2100 RPM"));
    assert!(hw_txt.contains("Serious") || hw_txt.contains("Nghiêm trọng"));
    assert!(hw_txt.contains("185W") && hw_txt.contains("2450/7000MHz"));

    // 5. Named Preset + Snapshot Export (`[J]` JSON + `[Ctrl+E]` Markdown)
    state.apply_action(Action::ApplyNamedMonitorPreset(MonitorPreset::DevHeavy));
    assert_eq!(state.monitor_subview, MonitorSubView::Processes);
    assert_eq!(state.process_view_mode, ProcessViewMode::Tree);

    let json_eff = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT),
        &state,
    ));
    assert!(json_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExportMonitorSnapshot {
            format: MonitorExportFormat::Json,
            ..
        })
    )));
    let md_eff = state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::CONTROL),
        &state,
    ));
    assert!(md_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExportMonitorSnapshot {
            format: MonitorExportFormat::Markdown,
            ..
        })
    )));
}

#[test]
fn agent_storage_age_filter_presets_custom_prompt_sort_bulk_select_and_clean() {
    use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
    use broomie_tui::{AgentStorageAgeFilter, AgentStorageSortBy};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::DevCaches),
    );
    state.dev_subview = DevSubView::AgentStorage;

    let tmp_root = state.paths.home.join(".broomie_test_agent_age");
    state.agent_storage = Some(AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "ag:fresh".to_string(),
                agent_name: "Codex Fresh".to_string(),
                kind: AgentStorageKind::CodexLogs,
                path: tmp_root.join(".codex/log/fresh"),
                size_bytes: 500,
                item_count: 1,
                age_days: 3,
                safe_action_hint: "Trash logs".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:week".to_string(),
                agent_name: "Aider Week".to_string(),
                kind: AgentStorageKind::AiderCache,
                path: tmp_root.join(".cache/aider"),
                size_bytes: 1_000,
                item_count: 2,
                age_days: 10,
                safe_action_hint: "Trash cache".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:fifteen".to_string(),
                agent_name: "Cline Checkpoints".to_string(),
                kind: AgentStorageKind::ClineCheckpoints,
                path: tmp_root.join("cline/checkpoints/t1"),
                size_bytes: 2_000,
                item_count: 4,
                age_days: 15,
                safe_action_hint: "Trash checkpoints".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:running".to_string(),
                agent_name: "Roo Running".to_string(),
                kind: AgentStorageKind::RooCheckpoints,
                path: tmp_root.join("roo/checkpoints/t2"),
                size_bytes: 4_000,
                item_count: 5,
                age_days: 45,
                safe_action_hint: "Trash checkpoints".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: vec![4242],
                guard_process_names: vec!["roo".to_string()],
            },
            AgentStorageEntry {
                id: "ag:blocked_db".to_string(),
                agent_name: "Cursor State".to_string(),
                kind: AgentStorageKind::CursorStateDb,
                path: tmp_root.join("Cursor/state.vscdb"),
                size_bytes: 8_000,
                item_count: 1,
                age_days: 100,
                safe_action_hint: "Protected state DB".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:old_claude".to_string(),
                agent_name: "Claude Code".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: state
                    .paths
                    .home
                    .join(".claude/projects/proj-a/old-session.jsonl"),
                size_bytes: 3_000,
                item_count: 1,
                age_days: 95,
                safe_action_hint: "Trash stale transcript".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 18_500,
        advisories: Vec::new(),
    });

    // 1. Keybindings `f`, `F`, `A` map properly on AgentStorage.
    let key_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE);
    let key_shift_f = KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT);
    let key_shift_a = KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT);
    assert_eq!(
        map_key_event(key_f, &state),
        Action::CycleAgentStorageAgeFilter
    );
    assert_eq!(
        map_key_event(key_shift_f, &state),
        Action::PromptAgentStorageCustomAgeDays
    );
    assert_eq!(
        map_key_event(key_shift_a, &state),
        Action::SelectFilteredAgentStorage
    );

    // 2. Cycling `f` presets: All -> >7d -> >14d -> >30d -> >90d -> All, clamping cursor.
    state.agent_storage_selected = 5;
    assert_eq!(state.filtered_agent_storage_entries().len(), 6);

    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(state.agent_storage_age_filter, AgentStorageAgeFilter::Days7);
    assert_eq!(state.filtered_agent_storage_entries().len(), 5);
    assert!(state.agent_storage_selected < 5);

    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Days14
    );
    assert_eq!(state.filtered_agent_storage_entries().len(), 4);

    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Days30
    );
    assert_eq!(state.filtered_agent_storage_entries().len(), 3);

    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Days90
    );
    assert_eq!(state.filtered_agent_storage_entries().len(), 2);

    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(state.agent_storage_age_filter, AgentStorageAgeFilter::All);
    assert_eq!(state.filtered_agent_storage_entries().len(), 6);

    // 3. `o` / `O` Age sorting (Size -> Age desc -> Age asc).
    assert_eq!(state.agent_storage_sort_by, AgentStorageSortBy::Size);
    state.apply_action(Action::CycleDevSort);
    assert_eq!(state.agent_storage_sort_by, AgentStorageSortBy::Age);
    assert!(state.agent_storage_sort_desc);
    let by_age_desc: Vec<&str> = state
        .filtered_agent_storage_entries()
        .into_iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(
        by_age_desc,
        vec![
            "ag:blocked_db",
            "ag:old_claude",
            "ag:running",
            "ag:fifteen",
            "ag:week",
            "ag:fresh",
        ]
    );
    state.apply_action(Action::ToggleDevSortDir);
    assert!(!state.agent_storage_sort_desc);
    assert_eq!(state.filtered_agent_storage_entries()[0].id, "ag:fresh");

    // 4. Custom prompt `F`: invalid input warns; `15` -> `Custom(15)`; `0` -> `All`.
    state.apply_action(Action::PromptAgentStorageCustomAgeDays);
    assert!(state.prompt_modal.is_some());
    for ch in "abc".chars() {
        state.apply_action(Action::InputEvent(KeyEvent::new(
            KeyCode::Char(ch),
            KeyModifiers::NONE,
        )));
    }
    state.apply_action(Action::Confirm);
    assert_eq!(state.agent_storage_age_filter, AgentStorageAgeFilter::All);
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.level),
        Some(StatusLevel::Warning)
    );

    state.apply_action(Action::PromptAgentStorageCustomAgeDays);
    for ch in "15".chars() {
        state.apply_action(Action::InputEvent(KeyEvent::new(
            KeyCode::Char(ch),
            KeyModifiers::NONE,
        )));
    }
    state.apply_action(Action::Confirm);
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Custom(15)
    );
    let filtered_15: Vec<&str> = state
        .filtered_agent_storage_entries()
        .into_iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(filtered_15.len(), 4);
    assert!(!filtered_15.contains(&"ag:fresh"));
    assert!(!filtered_15.contains(&"ag:week"));

    // Render with Custom(15) active: shows pill `>15d`, filtered count `(4/6)`, and new key hints.
    let (_buf, txt) = draw_to_string(&mut state, 145, 42);
    assert!(
        txt.contains(">15d"),
        "expected >15d custom pill in TUI output:\n{txt}"
    );
    assert!(
        txt.contains("(4/6)"),
        "expected (4/6) filtered count in title:\n{txt}"
    );
    assert!(
        txt.contains("[F]") && txt.contains("[A]"),
        "expected [F] and [A] footer hints:\n{txt}"
    );

    // 5. `a` (`SelectSafe`) scopes to filtered entries when filter is active.
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_agent_storage_ids.contains("ag:old_claude"));
    assert!(!state.selected_agent_storage_ids.contains("ag:fresh"));
    assert!(!state.selected_agent_storage_ids.contains("ag:week"));
    state.selected_agent_storage_ids.clear();

    // 6. `A` selects all filtered cleanable entries (skips running `ag:running` and blocked `ag:blocked_db`).
    state.apply_action(Action::SelectFilteredAgentStorage);
    assert!(state.selected_agent_storage_ids.contains("ag:fifteen"));
    assert!(state.selected_agent_storage_ids.contains("ag:old_claude"));
    assert!(!state.selected_agent_storage_ids.contains("ag:running"));
    assert!(!state.selected_agent_storage_ids.contains("ag:blocked_db"));
    assert!(!state.selected_agent_storage_ids.contains("ag:fresh"));
    assert!(!state.selected_agent_storage_ids.contains("ag:week"));

    // Pressing `A` again deselects those filtered entries.
    state.apply_action(Action::SelectFilteredAgentStorage);
    assert!(state.selected_agent_storage_ids.is_empty());

    // 7. Re-select with `A` -> press `c` (`TriggerClean`) -> confirm cleans only selected old entries.
    state.apply_action(Action::SelectFilteredAgentStorage);
    state.apply_action(Action::TriggerClean);
    let Some(ConfirmModal {
        action: ConfirmAction::CleanAgentStorage { items },
        ..
    }) = state.confirm_modal.as_ref()
    else {
        panic!("expected CleanAgentStorage confirm modal");
    };
    let clean_ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(clean_ids.len(), 2);
    assert!(clean_ids.contains(&"ag:fifteen"));
    assert!(clean_ids.contains(&"ag:old_claude"));
    let effects = state.apply_action(Action::Confirm);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems { items, .. }) if items.len() == 2
    )));

    // 8. Entering `0` in `F` prompt resets filter to `All`.
    state.apply_action(Action::PromptAgentStorageCustomAgeDays);
    // Pre-filled with "15": clear via backspace twice then enter "0".
    state.apply_action(Action::InputEvent(KeyEvent::new(
        KeyCode::Backspace,
        KeyModifiers::NONE,
    )));
    state.apply_action(Action::InputEvent(KeyEvent::new(
        KeyCode::Backspace,
        KeyModifiers::NONE,
    )));
    state.apply_action(Action::InputEvent(KeyEvent::new(
        KeyCode::Char('0'),
        KeyModifiers::NONE,
    )));
    state.apply_action(Action::Confirm);
    assert_eq!(state.agent_storage_age_filter, AgentStorageAgeFilter::All);
}

#[test]
fn agent_storage_clean_ignores_hidden_off_filter_preselected_entries() {
    use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};
    use broomie_tui::AgentStorageAgeFilter;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::DevCaches),
    );
    state.dev_subview = DevSubView::AgentStorage;
    let tmp_root = state.paths.home.join(".broomie_test_agent_clean_scope");

    // AgentStorageReady pre-selects both <30d and >30d default entries, plus an older >90d
    // non-default entry.
    state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "ag:fresh_default".to_string(),
                agent_name: "Codex".to_string(),
                kind: AgentStorageKind::CodexLogs,
                path: tmp_root.join("Codex/logs/fresh.log"),
                size_bytes: 2_000,
                item_count: 1,
                age_days: 5,
                safe_action_hint: "Trash logs".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:old_default".to_string(),
                agent_name: "Claude Code".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: state
                    .paths
                    .home
                    .join(".claude/projects/proj-a/old-session.jsonl"),
                size_bytes: 4_000,
                item_count: 1,
                age_days: 45,
                safe_action_hint: "Trash stale transcript".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:very_old".to_string(),
                agent_name: "Cline".to_string(),
                kind: AgentStorageKind::ClineCheckpoints,
                path: tmp_root.join("Cline/checkpoints/old"),
                size_bytes: 1_000,
                item_count: 1,
                age_days: 120,
                safe_action_hint: "Trash checkpoints".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 7_000,
        advisories: Vec::new(),
    })));
    assert!(
        state
            .selected_agent_storage_ids
            .contains("ag:fresh_default")
    );
    assert!(state.selected_agent_storage_ids.contains("ag:old_default"));

    // 1. Filter to >30d: ag:fresh_default is hidden, ag:old_default is visible & selected.
    // Pressing [c] must queue ONLY ag:old_default and never the hidden <30d default entry.
    for _ in 0..3 {
        state.apply_action(Action::CycleAgentStorageAgeFilter);
    }
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Days30
    );
    state.apply_action(Action::TriggerClean);
    let Some(ConfirmModal {
        action: ConfirmAction::CleanAgentStorage { items },
        ..
    }) = state.confirm_modal.as_ref()
    else {
        panic!("expected CleanAgentStorage confirm modal");
    };
    let queued_ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(queued_ids, vec!["ag:old_default"]);

    // Confirming dispatches CleanItems ONLY for ag:old_default; ag:fresh_default stays untouched.
    let effects = state.apply_action(Action::Confirm);
    assert!(effects.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems { items, .. })
            if items.len() == 1 && items[0].id == "ag:old_default"
    )));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "test-agent-storage-scope".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 4_000,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "ag:old_default".to_string(),
            path: state
                .paths
                .home
                .join(".claude/projects/proj-a/old-session.jsonl"),
            size_bytes: 4_000,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(
        state
            .selected_agent_storage_ids
            .contains("ag:fresh_default")
    );
    assert!(!state.selected_agent_storage_ids.contains("ag:old_default"));
    assert!(
        state
            .agent_storage
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .any(|e| e.id == "ag:fresh_default")
    );

    // 2. Filter to >90d: 0 visible selected entries (even though ag:fresh_default is still
    // selected off-filter!). Pressing [c] must clean the focused >90d entry (ag:very_old),
    // NOT the hidden <30d entry.
    state.apply_action(Action::CycleAgentStorageAgeFilter);
    assert_eq!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Days90
    );
    assert_eq!(state.filtered_agent_storage_entries().len(), 1);
    assert_eq!(state.filtered_agent_storage_entries()[0].id, "ag:very_old");
    state.apply_action(Action::TriggerClean);
    let Some(ConfirmModal {
        action: ConfirmAction::CleanAgentStorage { items },
        ..
    }) = state.confirm_modal.as_ref()
    else {
        panic!("expected CleanAgentStorage confirm modal for focused >90d entry");
    };
    let focused_clean_ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(focused_clean_ids, vec!["ag:very_old"]);
}
