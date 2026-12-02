#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use broomie_core::monitor::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot, ReapAction};
use broomie_core::{CoreBackend, CoreCommand, Language, MockCoreBackend, ScanProfile, ThemeKind};
use broomie_tui::{
    Action, AppState, ConfirmAction, ConfirmModal, DiskSubView, ElevationModal, RadarSubView,
    StatusLevel, TabId, TerminalGuard, TerminalOps, ToolsSubView, TuiEffect, TuiError,
    map_key_event, map_mouse_event, render_app, suspend_for_elevation_with_runner,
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
    );
    let cmds = vec![
        CoreCommand::DetectPlatform,
        CoreCommand::SampleResources,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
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

    // 1. Dashboard + Mini-HUD
    state.active_tab = TabId::Dashboard;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("broomie"));
    assert!(txt.contains("Dashboard"));
    assert!(txt.contains("CPU:"));
    assert!(txt.contains("23.5%"));
    assert!(txt.contains("Orphans: 2"));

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
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("archlinux.iso"));
    state.disk_subview = DiskSubView::Duplicates;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("a1b2c3d4e5"));
    assert!(txt.contains("Empty Dirs: 1"));

    // 5. Monitor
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

    // 7. Junk Radar (all 3 subviews)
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

    // 8. Tools (all 3 subviews)
    state.active_tab = TabId::Tools;
    state.tools_subview = ToolsSubView::Apps;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Visual Studio Code"));
    assert!(txt.contains("old-editor"));
    state.tools_subview = ToolsSubView::Startup;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Syncthing User Service"));
    state.tools_subview = ToolsSubView::Settings;
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert!(txt.contains("Adaptive"));
    assert!(txt.contains("14 days"));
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

    // ElevationModal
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
    state.elevation_modal = Some(ElevationModal {
        item: locked_item,
        plan,
    });
    let (_buf, txt) = draw_to_string(&mut state, 120, 38);
    assert!(txt.contains("Elevation Required"));
    assert!(txt.contains("[e] Elevate & Run"));
    assert!(txt.contains("[y] Copy Command"));
    assert!(txt.contains("journalctl"));
}

#[tokio::test]
async fn render_i18n_en_and_vi_and_all_four_themes() {
    let (_backend, mut state) = populated_mock_state().await;

    // EN -> VI toggle
    state.language = Language::En;
    let (_buf, en_txt) = draw_to_string(&mut state, 130, 38);
    assert!(en_txt.contains("Dashboard"));
    assert!(en_txt.contains("Cleaner"));

    state.apply_action(Action::CycleLanguage);
    assert_eq!(state.language, Language::Vi);
    let (_buf, vi_txt) = draw_to_string(&mut state, 130, 38);
    assert!(vi_txt.contains("Tổng quan"));
    assert!(vi_txt.contains("Dọn rác"));
    assert!(vi_txt.contains("Giám sát"));
    assert!(vi_txt.contains("Công cụ"));

    // All 4 themes
    for theme in [
        ThemeKind::Adaptive,
        ThemeKind::Catppuccin,
        ThemeKind::TokyoNight,
        ThemeKind::Gruvbox,
    ] {
        state.theme_kind = theme;
        let (buf, txt) = draw_to_string(&mut state, 120, 36);
        let palette = state.palette();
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

    // j/k move selection on Cleaner
    assert_eq!(state.cleaner_selected, 0);
    let key_j = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_j, &state), Action::MoveDown);
    state.apply_action(Action::MoveDown);
    assert_eq!(state.cleaner_selected, 1);

    // Item 1 in MockCoreBackend cleaner_items is journalctl (requires_elevation = Some), so Space opens ElevationModal!
    let key_space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE);
    assert_eq!(map_key_event(key_space, &state), Action::ToggleSelect);
    state.apply_action(Action::ToggleSelect);
    assert!(state.elevation_modal.is_some());

    // Pressing `y` inside ElevationModal triggers CopyElevationCmd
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
    assert_eq!(state.filtered_palette_commands().len(), 1);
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

    // Agents keys: `k` -> ReapSelected, `K` -> ForceTreeKill, `z` -> ReapParent, `R` -> ReapAllOrphans
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
            &state
        ),
        Action::ReapSelected
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT),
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
            children: Vec::new(),
        }],
        total_agents: 1,
        active_count: 0,
        zombie_count: 1,
        orphan_count: 0,
        runaway_count: 0,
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

    // Cleaner confirm -> CleanItems effect
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    state.apply_action(Action::TriggerClean);
    assert!(state.confirm_modal.is_some());
    let effects = state.apply_action(Action::Confirm);
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::CleanItems { .. })))
    );

    // Tools Settings cycle + SaveConfig
    state.apply_action(Action::SelectTab(TabId::Tools));
    state.tools_subview = ToolsSubView::Settings;
    state.settings_selected = 0; // Theme
    state.apply_action(Action::ToggleSelect);
    assert_eq!(state.theme_kind, ThemeKind::Catppuccin);
    state.settings_selected = 2; // Idle days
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

    // Render and confirm tree highlight + inspector pane both show `mcp-server-fs` (PID 3188)
    let (_buf, txt) = draw_to_string(&mut state, 130, 38);
    assert_eq!(state.agent_tree_state.selected(), &[3110, 3188]);
    assert!(txt.contains("mcp-server-fs"));
    assert!(txt.contains("3188"));
    assert!(txt.contains("[3901]"));
    assert!(!txt.contains("chromium-headless"));

    // Pressing `k` targets PID 3188 (`mcp-server-fs`), NOT PID 3110
    let k_key = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE);
    state.apply_action(map_key_event(k_key, &state));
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

    // Select Full Prune (index 0) and Unused Volumes (index 4) -> both coexist
    state.dev_selected = 0;
    state.apply_action(Action::ToggleSelect);
    state.dev_selected = 4;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));

    // Select granular BuildKit Cache (index 1) -> automatically unselects Full Prune, keeps Volumes
    state.dev_selected = 1;
    state.apply_action(Action::ToggleSelect);
    assert!(!state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_VOLUME_PRUNE_ID));

    // Also select Unused Images (index 2) -> both granular items coexist
    state.dev_selected = 2;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(state.selected_item_ids.contains(DOCKER_IMAGE_PRUNE_ID));

    // Re-selecting Full Prune (index 0) -> clears BuildKit & Unused Images, keeps Volumes
    state.dev_selected = 0;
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
        notes: None,
    });
    items.push(CleanItem {
        id: "dev.locked".to_string(),
        cleaner_id: "dev.docker".to_string(),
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
        }),
        active_pids: Vec::new(),
        activity: None,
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
    state.dev_selected = 0;
    state.apply_action(Action::ToggleSelect);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    state.apply_action(Action::SelectSafe);
    assert!(state.selected_item_ids.contains(DOCKER_SYSTEM_PRUNE_ID));
    assert!(!state.selected_item_ids.contains(DOCKER_BUILDER_PRUNE_ID));
    assert!(!state.selected_item_ids.contains("sys.tmp"));

    // Pressing Space on elevation-locked DevCaches item opens ElevationModal
    let locked_idx = state
        .dev_items()
        .iter()
        .position(|i| i.id == "dev.locked")
        .unwrap();
    state.dev_selected = locked_idx;
    state.apply_action(Action::ToggleSelect);
    assert!(state.elevation_modal.is_some());
    assert!(!state.selected_item_ids.contains("dev.locked"));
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

    // 3. 80-col terminal renders all 8 clickable tabs within bounds
    let (_buf, _txt) = draw_to_string(&mut state, 80, 24);
    assert_eq!(state.tab_bar_areas.len(), 8);
    assert!(
        state.tab_bar_areas.iter().all(|(_, r)| r.x + r.width <= 80),
        "all 8 tabs must fit within 80 columns"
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
    assert_eq!(
        state.cleaner_selected, offset,
        "clicking top visible row after scroll must select `offset`, not 0"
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
        .find(|(id, _)| *id == TabId::Tools)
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

    // 6. Search filter applies to Tools (Apps) too
    state.apply_action(Action::SelectTab(TabId::Tools));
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
