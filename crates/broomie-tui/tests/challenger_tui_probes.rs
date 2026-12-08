#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use broomie_core::{CoreBackend, CoreCommand, Language, MockCoreBackend, ScanProfile};
use broomie_tui::{
    APPS_UPGRADES_SUBVIEWS, Action, AgentsSubView, AppState, CleanerSubView, ConfirmAction,
    ConfirmModal, DiskSubView, ElevationModal, MonitorSubView, RadarSubView, RecoverySubView,
    SYSTEM_SETTINGS_SUBVIEWS, StatusLevel, TabId, TerminalGuard, TerminalOps, TuiError,
    map_key_event, map_mouse_event, render_app, suspend_for_elevation_with_runner,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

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

async fn populated_state() -> (Arc<dyn CoreBackend>, AppState) {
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

fn draw_at_size(state: &mut AppState, width: u16, height: u16) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must not fail");
}

fn render_every_tab_subview_and_modal(state: &mut AppState, sizes: &[(u16, u16)]) {
    for &(w, h) in sizes {
        // All 8 tabs + subviews
        for tab in TabId::ALL {
            state.active_tab = tab;
            match tab {
                TabId::Disk => {
                    for sub in [
                        DiskSubView::Tree,
                        DiskSubView::LargeOld,
                        DiskSubView::Duplicates,
                        DiskSubView::Basket,
                        DiskSubView::Insights,
                    ] {
                        state.disk_subview = sub;
                        draw_at_size(state, w, h);
                    }
                }
                TabId::Cleaner => {
                    for sub in [
                        CleanerSubView::Items,
                        CleanerSubView::OsTraces,
                        CleanerSubView::DomainPrivacy,
                        CleanerSubView::CloudStorage,
                        CleanerSubView::External,
                    ] {
                        state.cleaner_subview = sub;
                        draw_at_size(state, w, h);
                    }
                }
                TabId::Agents => {
                    for sub_agent in [AgentsSubView::Agents, AgentsSubView::JunkRadar] {
                        state.agents_subview = sub_agent;
                        if sub_agent == AgentsSubView::JunkRadar {
                            for sub in [
                                RadarSubView::Writers,
                                RadarSubView::Growth,
                                RadarSubView::Audit,
                            ] {
                                state.radar_subview = sub;
                                draw_at_size(state, w, h);
                            }
                        } else {
                            draw_at_size(state, w, h);
                        }
                    }
                    state.agents_subview = AgentsSubView::Agents;
                }
                TabId::Monitor => {
                    for sub in [
                        MonitorSubView::Overview,
                        MonitorSubView::Bandwidth,
                        MonitorSubView::Sensors,
                        MonitorSubView::Boot,
                        MonitorSubView::JunkRadar,
                    ] {
                        state.monitor_subview = sub;
                        draw_at_size(state, w, h);
                    }
                    state.monitor_subview = MonitorSubView::Overview;
                }
                TabId::AppsUpgrades => {
                    for sub in APPS_UPGRADES_SUBVIEWS {
                        state.tools_subview = sub;
                        draw_at_size(state, w, h);
                    }
                }
                TabId::SystemSettings => {
                    for sub in SYSTEM_SETTINGS_SUBVIEWS {
                        state.tools_subview = sub;
                        draw_at_size(state, w, h);
                    }
                }
                TabId::Recovery => {
                    for sub in [
                        RecoverySubView::TrashUndo,
                        RecoverySubView::Snapshots,
                        RecoverySubView::DeepScan,
                        RecoverySubView::SessionsImaging,
                        RecoverySubView::Partitions,
                        RecoverySubView::Vault,
                    ] {
                        state.recovery_subview = sub;
                        draw_at_size(state, w, h);
                    }
                }
                _ => {
                    draw_at_size(state, w, h);
                }
            }
        }

        // All modals & overlays at this tiny size
        state.active_tab = TabId::Dashboard;
        state.show_help = true;
        draw_at_size(state, w, h);
        state.show_help = false;

        state.apply_action(Action::OpenCommandPalette);
        draw_at_size(state, w, h);
        state.command_palette = None;

        state.confirm_modal = Some(ConfirmModal {
            title: "Confirm Action".to_string(),
            message: "Move selected items to Trash?".to_string(),
            action: ConfirmAction::CleanSelected,
        });
        draw_at_size(state, w, h);
        state.confirm_modal = None;

        if let Some(summary) = &state.scan_summary
            && let Some(locked) = summary
                .items
                .iter()
                .find(|i| i.requires_elevation.is_some())
                .cloned()
            && let Some(plan) = locked.requires_elevation.clone()
        {
            let pwd_ok =
                state.profile.supports_password_elevation() && plan.sudo_stdin_command().is_some();
            state.elevation_modal = Some(ElevationModal::for_single(locked, plan, pwd_ok));
            draw_at_size(state, w, h);
            if let Some(modal) = &mut state.elevation_modal {
                modal.entering_password = false;
            }
            draw_at_size(state, w, h);
            state.elevation_modal = None;
        }
    }
}

#[tokio::test]
async fn tiny_terminal_sizes_zero_panics_across_all_tabs_and_modals() {
    let tiny_sizes = [(20, 6), (1, 1), (0, 0), (2, 2), (10, 3)];

    // 1. Empty AppState (no telemetry/scan data yet)
    let mock = MockCoreBackend::new();
    let mut empty_state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    render_every_tab_subview_and_modal(&mut empty_state, &tiny_sizes);

    // 2. Populated AppState (EN + VI + busy throbber + search active)
    let (_backend, mut state) = populated_state().await;
    render_every_tab_subview_and_modal(&mut state, &tiny_sizes);

    state.language = Language::Vi;
    state.is_busy = true;
    state.busy_label = Some("Scanning...".to_string());
    state.search_active = true;
    state.set_banner(StatusLevel::Warning, "Tiny screen stress banner");
    render_every_tab_subview_and_modal(&mut state, &tiny_sizes);
}

#[tokio::test]
async fn rapid_tab_and_action_cycling_and_out_of_bounds_mouse() {
    let (_backend, mut state) = populated_state().await;

    // Rapid tab cycling forward/backward
    let full_cycles = TabId::ALL.len() * 8;
    for _ in 0..full_cycles {
        state.apply_action(Action::NextTab);
    }
    assert_eq!(state.active_tab, TabId::Dashboard);
    for _ in 0..full_cycles {
        state.apply_action(Action::PrevTab);
    }
    assert_eq!(state.active_tab, TabId::Dashboard);

    // Rapid subview, selection, theme, language, and modal cycling across every tab
    for tab in TabId::ALL {
        state.apply_action(Action::SelectTab(tab));
        for _ in 0..10 {
            state.apply_action(Action::MoveRight);
            state.apply_action(Action::MoveDown);
            state.apply_action(Action::MoveDown);
        }
        for _ in 0..10 {
            state.apply_action(Action::MoveLeft);
            state.apply_action(Action::MoveUp);
        }
        state.apply_action(Action::CycleTheme);
        state.apply_action(Action::CycleLanguage);
        state.apply_action(Action::ToggleHelp);
        state.apply_action(Action::ToggleHelp);
        state.apply_action(Action::OpenCommandPalette);
        state.apply_action(Action::Cancel);
    }

    // Out-of-bounds mouse clicks and extreme scroll deltas must never panic or underflow
    let extreme_mouse_events = [
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 0,
            row: 0,
            modifiers: KeyModifiers::NONE,
        },
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: u16::MAX,
            row: u16::MAX,
            modifiers: KeyModifiers::NONE,
        },
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Right),
            column: 500,
            row: 500,
            modifiers: KeyModifiers::NONE,
        },
        MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: u16::MAX,
            row: u16::MAX,
            modifiers: KeyModifiers::NONE,
        },
        MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 0,
            row: 0,
            modifiers: KeyModifiers::NONE,
        },
    ];

    for tab in TabId::ALL {
        state.apply_action(Action::SelectTab(tab));
        draw_at_size(&mut state, 20, 6);
        for evt in extreme_mouse_events {
            state.apply_action(map_mouse_event(evt));
        }
        state.apply_action(Action::MouseScroll(i16::MIN));
        state.apply_action(Action::MouseScroll(i16::MAX));
        state.apply_action(Action::MouseScroll(0));
        // Also test key event release ignored cleanly
        let release = KeyEvent {
            code: KeyCode::Char('q'),
            modifiers: KeyModifiers::NONE,
            kind: crossterm::event::KeyEventKind::Release,
            state: crossterm::event::KeyEventState::NONE,
        };
        assert_eq!(map_key_event(release, &state), Action::Noop);
    }
}

#[derive(Default)]
struct CountingTerminalOps {
    enter_calls: Arc<AtomicUsize>,
    leave_calls: Arc<AtomicUsize>,
    currently_entered: Arc<AtomicBool>,
    fail_on_enter: bool,
}

impl TerminalOps for CountingTerminalOps {
    fn enter(&mut self) -> Result<(), TuiError> {
        if self.fail_on_enter {
            return Err(TuiError::Io(std::io::Error::other(
                "synthetic enter failure",
            )));
        }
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

#[test]
fn terminal_guard_restores_terminal_on_panic_and_handles_enter_error() {
    // 1. Error on enter propagates without leaving dangling state
    let fail_ops = CountingTerminalOps {
        fail_on_enter: true,
        ..Default::default()
    };
    assert!(TerminalGuard::enter_with(fail_ops, false).is_err());

    // 2. Panic while guard is active still triggers Drop -> ops.leave()
    let enter_calls = Arc::new(AtomicUsize::new(0));
    let leave_calls = Arc::new(AtomicUsize::new(0));
    let currently_entered = Arc::new(AtomicBool::new(false));

    let ops = CountingTerminalOps {
        enter_calls: enter_calls.clone(),
        leave_calls: leave_calls.clone(),
        currently_entered: currently_entered.clone(),
        fail_on_enter: false,
    };

    let panic_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let guard = TerminalGuard::enter_with(ops, false).expect("enter guard");
        assert!(guard.is_active());
        assert!(currently_entered.load(Ordering::SeqCst));
        panic!("simulated TUI render panic");
    }));

    assert!(panic_res.is_err());
    assert_eq!(enter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(leave_calls.load(Ordering::SeqCst), 1);
    assert!(
        !currently_entered.load(Ordering::SeqCst),
        "TerminalGuard Drop must restore terminal on panic"
    );
}

#[tokio::test]
async fn terminal_guard_restores_cleanly_even_when_elevation_runner_errors() {
    let enter_calls = Arc::new(AtomicUsize::new(0));
    let leave_calls = Arc::new(AtomicUsize::new(0));
    let currently_entered = Arc::new(AtomicBool::new(false));
    let ops = CountingTerminalOps {
        enter_calls: enter_calls.clone(),
        leave_calls: leave_calls.clone(),
        currently_entered: currently_entered.clone(),
        fail_on_enter: false,
    };

    let (backend, state) = populated_state().await;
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
        let mut guard = TerminalGuard::enter_with(ops, false).expect("enter");
        let msg =
            suspend_for_elevation_with_runner(&mut guard, &backend, &locked_item, &plan, |_| {
                Err("elevation binary missing".to_string())
            })
            .await
            .expect("elevation error should be caught into audit message");
        assert!(msg.contains("elevation binary missing"));
        assert!(guard.is_active());
        assert!(currently_entered.load(Ordering::SeqCst));
        assert_eq!(enter_calls.load(Ordering::SeqCst), 2);
        assert_eq!(leave_calls.load(Ordering::SeqCst), 1);
    }

    assert!(!currently_entered.load(Ordering::SeqCst));
    assert_eq!(leave_calls.load(Ordering::SeqCst), 2);
}
