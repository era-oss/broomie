#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;

use broomie_core::analyzer::DiskTreeNode;
use broomie_core::platform::StandardPaths;
use broomie_core::{CoreBackend, CoreCommand, MockCoreBackend};
use broomie_tui::app::{ToolsSubView, tui_ui_tick_interval};
use broomie_tui::export::{load_tui_prefs, reduced_motion_from_env_with};
use broomie_tui::{Action, AppState, DiskSubView, StatusLevel, TabId, map_key_event, render_app};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn shift_x() -> KeyEvent {
    KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT)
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
    let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("test terminal");
    let frame_buf = terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw succeeds")
        .buffer
        .clone();
    buffer_text(&frame_buf)
}

#[test]
fn tui_reduced_motion_toggle_persists_and_freezes_spinner_ticks() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let backend = MockCoreBackend::new();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut state = AppState::new(backend.profile(), backend.config(), paths.clone(), None);

    assert!(!state.reduced_motion);
    assert_eq!(
        reduced_motion_from_env_with(|k| (k == "BROOMIE_REDUCED_MOTION").then(|| "1".into())),
        Some(true)
    );
    assert_eq!(
        reduced_motion_from_env_with(|k| (k == "PREFERS_REDUCED_MOTION").then(|| "yes".into())),
        Some(true)
    );

    // Start a scan via public Action API so busy indicator is active.
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let _eff = state.apply_action(Action::TriggerScan);
    assert!(state.is_busy);
    assert_eq!(tui_ui_tick_interval(&state), Duration::from_millis(150));

    // Toggle setting #46 (Reduce Motion) inside SystemSettings -> Settings
    state.apply_action(Action::SelectTab(TabId::SystemSettings));
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Settings));
    state.expand_and_select_setting(46);
    let _eff = state.apply_action(Action::EnterItem);
    assert!(state.reduced_motion);
    assert!(state.effective_reduced_motion());
    assert!(load_tui_prefs(&paths.config_dir).reduced_motion);

    // Reloading state picks up persisted reduced_motion = true.
    let reloaded = AppState::new(backend.profile(), backend.config(), paths, None);
    assert!(reloaded.reduced_motion);

    // Even while busy, reduced_motion keeps tick interval at relaxed 750ms (no high-freq ticks).
    assert_eq!(tui_ui_tick_interval(&state), Duration::from_millis(750));

    // Rendering bottom progress bar emits identical static indicator across throbber steps.
    let frame_a = draw_to_string(&mut state, 120, 36);
    state.throbber_state.calc_next();
    let frame_b = draw_to_string(&mut state, 120, 36);
    assert_eq!(frame_a, frame_b);
    assert!(frame_a.contains("●"));
}

#[tokio::test]
async fn tui_x_shortcut_exports_svg_on_dashboard_monitor_and_space_lens_and_keeps_basket_clear() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let backend = MockCoreBackend::new();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut state = AppState::new(backend.profile(), backend.config(), paths.clone(), None);

    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(CoreCommand::SampleResources, tx, CancellationToken::new())
        .await
        .expect("sample resources");
    while let Ok(ev) = rx.try_recv() {
        state.apply_event(ev);
    }

    state.cpu_history = vec![18, 22, 25];
    state.mem_history = vec![48, 50, 51];
    state.disk_tree = Some(DiskTreeNode {
        name: "home".to_string(),
        path: PathBuf::from("/home/mock-user"),
        size_bytes: 2_000_000,
        apparent_bytes: 2_000_000,
        file_count: 12,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: vec![
            DiskTreeNode {
                name: "target".to_string(),
                path: PathBuf::from("/home/mock-user/target"),
                size_bytes: 1_400_000,
                apparent_bytes: 1_400_000,
                file_count: 8,
                dir_count: 1,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
            DiskTreeNode {
                name: "docs".to_string(),
                path: PathBuf::from("/home/mock-user/docs"),
                size_bytes: 600_000,
                apparent_bytes: 600_000,
                file_count: 4,
                dir_count: 0,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
        ],
    });

    // 1. Dashboard [X] -> ExportViewSvg
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    assert_eq!(map_key_event(shift_x(), &state), Action::ExportViewSvg);
    state.apply_action(Action::ExportViewSvg);
    let banner = state
        .status_banner
        .as_ref()
        .expect("status banner expected");
    assert_eq!(banner.level, StatusLevel::Success);
    assert!(banner.message.contains(".svg"));

    // 2. Monitor [X] -> ExportViewSvg
    state.apply_action(Action::SelectTab(TabId::Monitor));
    assert_eq!(map_key_event(shift_x(), &state), Action::ExportViewSvg);
    state.apply_action(Action::ExportViewSvg);
    let banner = state
        .status_banner
        .as_ref()
        .expect("status banner expected");
    assert_eq!(banner.level, StatusLevel::Success);
    assert!(banner.message.contains("monitor"));

    // 3. Disk -> Space Lens [X] -> ExportViewSvg
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;
    assert_eq!(map_key_event(shift_x(), &state), Action::ExportViewSvg);
    state.apply_action(Action::ExportViewSvg);
    let banner = state
        .status_banner
        .as_ref()
        .expect("status banner expected");
    assert_eq!(banner.level, StatusLevel::Success);
    assert!(banner.message.contains("space-lens"));

    // 4. Disk -> Basket [X] still maps to BasketClear
    state.disk_subview = DiskSubView::Basket;
    assert_eq!(map_key_event(shift_x(), &state), Action::BasketClear);

    // 5. Verify all 3 exported SVGs exist and contain valid <svg> XML
    let exports_dir = paths.data_dir.join("exports");
    let svgs: Vec<_> = std::fs::read_dir(&exports_dir)
        .expect("read exports dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("svg"))
        .collect();
    assert_eq!(svgs.len(), 3);
    for svg_path in svgs {
        let body = std::fs::read_to_string(&svg_path).expect("read svg");
        assert!(
            body.contains("<svg "),
            "missing <svg in {}",
            svg_path.display()
        );
        assert!(
            body.contains("</svg>"),
            "missing </svg> in {}",
            svg_path.display()
        );
    }
}
