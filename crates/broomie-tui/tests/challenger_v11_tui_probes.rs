#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{DiskColorMode, DiskSizeBasis, DiskTreeNode, DiskTreeScanExtras};
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend};
use broomie_tui::{
    Action, AppState, DiskSubView, SpaceLensViewMode, TabId, map_key_event, render_app,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn draw_text(state: &mut AppState, w: u16, h: u16) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must succeed");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..h {
        for x in 0..w {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_tui_tree() -> DiskTreeNode {
    let f1 = DiskTreeNode {
        name: "clip.mp4".to_string(),
        path: PathBuf::from("/tui_root/media/clip.mp4"),
        size_bytes: 50_000_000,
        apparent_bytes: 50_000_000,
        file_count: 1,
        dir_count: 0,
        is_dir: false,
        modified_at: None,
        children: Vec::new(),
    };
    let f2 = DiskTreeNode {
        name: "sparse.qcow2".to_string(),
        path: PathBuf::from("/tui_root/vms/sparse.qcow2"),
        size_bytes: 4_096,
        apparent_bytes: 200_000_000,
        file_count: 1,
        dir_count: 0,
        is_dir: false,
        modified_at: None,
        children: Vec::new(),
    };
    let vms = DiskTreeNode {
        name: "vms".to_string(),
        path: PathBuf::from("/tui_root/vms"),
        size_bytes: f2.size_bytes,
        apparent_bytes: f2.apparent_bytes,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: vec![f2],
    };
    let media = DiskTreeNode {
        name: "media".to_string(),
        path: PathBuf::from("/tui_root/media"),
        size_bytes: f1.size_bytes,
        apparent_bytes: f1.apparent_bytes,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: vec![f1],
    };
    DiskTreeNode {
        name: "tui_root".to_string(),
        path: PathBuf::from("/tui_root"),
        size_bytes: media.size_bytes + vms.size_bytes,
        apparent_bytes: media.apparent_bytes + vms.apparent_bytes,
        file_count: 2,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: vec![media, vms],
    }
}

#[test]
fn tui_disk_bar_mode_parent_row_color_legend_and_exited_child_rehighlight() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Disk),
    );
    let tree = sample_tui_tree();
    let mut extras = DiskTreeScanExtras::default();
    extras.populate_precompacted_indices(&tree, 100);
    state.apply_event(CoreEvent::DiskTreeReady(tree));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Tree);

    // 1. Toggle bar_mode (`b`) at root: legend shows `[c]`, no `..` row at root.
    let bar_act = map_key_event(key(KeyCode::Char('b')), &state);
    assert_eq!(bar_act, Action::ToggleDiskBarMode);
    state.apply_action(bar_act);
    assert!(state.disk_bar_mode);

    let root_screen = draw_text(&mut state, 140, 36);
    assert!(
        root_screen.contains("[c]"),
        "bar_mode must render [c] color legend:\n{root_screen}"
    );
    assert!(
        root_screen.contains("[Media]") && root_screen.contains("[Dir]"),
        "ByType legend missing:\n{root_screen}"
    );
    assert!(
        !root_screen.contains("Parent Directory"),
        "Root level must not show `.. Parent Directory` row"
    );

    // Cycle color modes (`c`) -> ByAge, BySize, ByType.
    state.apply_action(map_key_event(key(KeyCode::Char('c')), &state));
    assert_eq!(state.disk_color_mode, DiskColorMode::ByAge);
    let age_screen = draw_text(&mut state, 140, 36);
    assert!(age_screen.contains("[<30d]") && age_screen.contains("[>1y]"));

    state.apply_action(map_key_event(key(KeyCode::Char('c')), &state));
    assert_eq!(state.disk_color_mode, DiskColorMode::BySize);
    let size_screen = draw_text(&mut state, 140, 36);
    assert!(size_screen.contains("[>=50%]") && size_screen.contains("[<5%]"));

    state.apply_action(map_key_event(key(KeyCode::Char('c')), &state));
    assert_eq!(state.disk_color_mode, DiskColorMode::ByType);

    // 2. Drill into `vms` (row index 2 in bar_mode: 0=root, 1=media, 2=clip.mp4, 3=vms)
    //    or toggle bar_mode off, select `vms` (row 1), drill in, then re-enable bar_mode.
    state.apply_action(Action::ToggleDiskBarMode);
    assert!(!state.disk_bar_mode);
    state.disk_selected = 1; // `vms`
    state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["vms"]);

    // Enable bar_mode inside `vms`: row 0 MUST be `..` parent row!
    state.apply_action(Action::ToggleDiskBarMode);
    assert!(state.disk_bar_mode);
    let drilled_bar_screen = draw_text(&mut state, 140, 36);
    assert!(
        drilled_bar_screen.contains(".."),
        "bar_mode inside subdir must render `..` parent row:\n{drilled_bar_screen}"
    );

    // Pressing Enter on row 0 (`..`) in bar_mode pops breadcrumb AND re-highlights `vms`!
    state.disk_selected = 0;
    state.apply_action(Action::EnterItem);
    assert!(state.disk_breadcrumb.is_empty());
    let rows = state.disk_nested_bar_rows(12);
    let highlighted_row = &rows[state.disk_selected];
    assert_eq!(
        highlighted_row.name, "vms",
        "Exiting `vms` via `..` row in bar_mode must re-highlight `vms`, got row: {highlighted_row:?}"
    );

    // Also test GoBack (Backspace) from `vms` in regular Tree mode re-highlights `vms`.
    state.apply_action(Action::ToggleDiskBarMode);
    assert!(!state.disk_bar_mode);
    state.disk_selected = 1; // `vms`
    state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["vms"]);
    state.apply_action(map_key_event(key(KeyCode::Backspace), &state));
    assert!(state.disk_breadcrumb.is_empty());
    assert_eq!(state.disk_selected, 1, "Backspace must re-highlight `vms`");

    // 3. Cycle SpaceLensViewMode (`m`) and DiskSizeBasis (`u`) in EN and VI cleanly (Power mode).
    state.config.ui_mode = broomie_core::UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for _ in 0..3 {
            state.apply_action(map_key_event(key(KeyCode::Char('m')), &state));
            let _ = draw_text(&mut state, 140, 36);
        }
        assert_eq!(state.disk_view_mode, SpaceLensViewMode::Tree);

        state.apply_action(map_key_event(key(KeyCode::Char('u')), &state));
        assert_eq!(state.disk_size_basis, DiskSizeBasis::Apparent);
        let app_screen = draw_text(&mut state, 140, 36);
        assert!(!app_screen.trim().is_empty());
        state.apply_action(map_key_event(key(KeyCode::Char('u')), &state));
        assert_eq!(state.disk_size_basis, DiskSizeBasis::Allocated);
    }
}
