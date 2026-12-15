#![allow(clippy::unwrap_used, clippy::expect_used)]

use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
use broomie_tui::app::SETTINGS_COUNT;
use broomie_tui::theme::ThemePalette;
use broomie_tui::{
    Action, AgentsSubView, AppState, DiskSubView, LogsJobsOverlayTab, SettingsGroup, SettingsRow,
    TabId, map_key_event, render_app,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn draw(state: &mut AppState, w: u16, h: u16) {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must succeed");
}

#[test]
fn thirteen_tabs_monitor_preserved_dupes_absorbed_and_recovery_shortcuts() {
    assert_eq!(TabId::ALL.len(), 13);
    assert_eq!(TabId::Monitor.index(), 7);

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    assert_eq!(state.active_tab, TabId::Dashboard);

    // 1..=9, 0 map deterministically to the 10 primary shortcut-bound tabs.
    let expected_keys = [
        ('1', TabId::Dashboard),
        ('2', TabId::Cleaner),
        ('3', TabId::DevCaches),
        ('4', TabId::Disk),
        ('5', TabId::Apps),
        ('6', TabId::Optimize),
        ('7', TabId::Recovery),
        ('8', TabId::Monitor),
        ('9', TabId::Agents),
        ('0', TabId::Settings),
    ];
    for (ch, expected_tab) in expected_keys {
        let act = map_key_event(key(KeyCode::Char(ch)), &state);
        assert_eq!(
            act,
            Action::SelectTab(expected_tab),
            "key '{ch}' must select {expected_tab:?}"
        );
        state.apply_action(act);
        assert_eq!(state.active_tab, expected_tab);
    }

    // ',' (outside Recovery Imaging) and Alt+',' also open Settings directly.
    assert_eq!(
        map_key_event(key(KeyCode::Char(',')), &state),
        Action::SelectTab(TabId::Settings)
    );
    assert_eq!(
        map_key_event(KeyEvent::new(KeyCode::Char(','), KeyModifiers::ALT), &state),
        Action::SelectTab(TabId::Settings)
    );

    // Startup directly on TabId::Monitor works (used by `broomie monitor`).
    let mut mon_state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Monitor),
    );
    assert_eq!(mon_state.active_tab, TabId::Monitor);
    // Global '8' -> TabId::Monitor still works; 'p' enables Monitor 0-9 presets and Alt+0..9 work directly.
    assert_eq!(
        map_key_event(key(KeyCode::Char('1')), &mon_state),
        Action::SelectTab(TabId::Dashboard)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('p')), &mon_state),
        Action::ToggleMonitorPresetMode
    );
    mon_state.apply_action(Action::ToggleMonitorPresetMode);
    assert!(mon_state.monitor_preset_mode);
    assert_eq!(
        map_key_event(key(KeyCode::Char('5')), &mon_state),
        Action::MonitorPreset(5)
    );
    mon_state.apply_action(Action::MonitorPreset(5));
    assert!(!mon_state.monitor_preset_mode);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('0'), KeyModifiers::ALT),
            &mon_state
        ),
        Action::MonitorPreset(0)
    );

    // [4] Disk preserves active subview (including DiskSubView::Duplicates absorbed into Disk).
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Duplicates;
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    state.apply_action(map_key_event(key(KeyCode::Char('4')), &state));
    assert_eq!(state.active_tab, TabId::Disk);
    assert_eq!(state.disk_subview, DiskSubView::Duplicates);

    // [7] opens Recovery from any tab (including Agents); [R] opens Recovery from non-Agents tabs.
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    assert_eq!(
        map_key_event(key(KeyCode::Char('R')), &state),
        Action::SelectTab(TabId::Recovery)
    );
    state.apply_action(Action::SelectTab(TabId::Agents));
    state.agents_subview = AgentsSubView::Agents;
    assert_eq!(
        map_key_event(key(KeyCode::Char('R')), &state),
        Action::ReapAllOrphans
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('7')), &state),
        Action::SelectTab(TabId::Recovery)
    );
    state.apply_action(map_key_event(key(KeyCode::Char('7')), &state));
    assert_eq!(state.active_tab, TabId::Recovery);
}

#[test]
fn logs_and_jobs_overlay_toggles_switches_tabs_and_renders_cleanly() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    assert!(!state.show_logs_jobs_overlay);

    // [L] opens Logs & Jobs overlay.
    let open_act = map_key_event(key(KeyCode::Char('L')), &state);
    assert_eq!(open_act, Action::ToggleLogsJobsOverlay);
    state.apply_action(open_act);
    assert!(state.show_logs_jobs_overlay);
    assert_eq!(state.logs_jobs_tab, LogsJobsOverlayTab::Logs);
    draw(&mut state, 120, 40);

    // Tab switches between Logs and Jobs.
    let switch_act = map_key_event(key(KeyCode::Tab), &state);
    assert_eq!(switch_act, Action::SwitchLogsJobsOverlayTab);
    state.apply_action(switch_act);
    assert_eq!(state.logs_jobs_tab, LogsJobsOverlayTab::Jobs);
    draw(&mut state, 120, 40);

    // F(9) closes the overlay cleanly.
    let close_act = map_key_event(key(KeyCode::F(9)), &state);
    assert_eq!(close_act, Action::ToggleLogsJobsOverlay);
    state.apply_action(close_act);
    assert!(!state.show_logs_jobs_overlay);

    // F(9) also opens it from closed state, and Esc closes it.
    state.apply_action(map_key_event(key(KeyCode::F(9)), &state));
    assert!(state.show_logs_jobs_overlay);
    state.apply_action(map_key_event(key(KeyCode::Esc), &state));
    assert!(!state.show_logs_jobs_overlay);
}

#[test]
fn four_settings_groups_partition_all_38_settings_and_render_in_en_and_vi() {
    assert_eq!(SETTINGS_COUNT, 48);
    assert_eq!(SettingsGroup::ALL.len(), 4);

    let mut seen = Vec::new();
    for g in SettingsGroup::ALL {
        assert!(!g.setting_ids().is_empty());
        seen.extend_from_slice(g.setting_ids());
    }
    assert_eq!(seen.len(), SETTINGS_COUNT);
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, (0..SETTINGS_COUNT).collect::<Vec<_>>());

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Settings),
    );
    state.config.ui_mode = broomie_core::UiMode::Power;

    // Expand all 4 groups in Power mode and verify visible row count is 4 headers + 46 settings = 50.
    state.settings_expanded_groups = [true, true, true, true];
    let rows = state.visible_settings_rows();
    assert_eq!(rows.len(), 4 + SETTINGS_COUNT);
    assert!(matches!(rows[0], SettingsRow::GroupHeader(_)));

    // Render all 4 expanded groups in EN and VI without panics or out-of-bounds.
    draw(&mut state, 120, 48);
    state.language = Language::Vi;
    draw(&mut state, 120, 48);

    // Collapse from the end and verify selection clamps cleanly.
    state.settings_selected = rows.len() - 1;
    state.toggle_settings_group(SettingsGroup::DaemonElevationUpdates);
    assert!(state.settings_selected < state.visible_settings_rows().len());
}

#[test]
fn adaptive_theme_uses_terminal_reset_surface_for_light_terminal_contrast() {
    let p = ThemePalette::from_kind(ThemeKind::Adaptive);
    assert_eq!(p.bg, Color::Reset);
    assert_eq!(p.surface, Color::Reset);
    assert_eq!(p.surface_elevated, Color::Reset);
    assert_eq!(p.scrim, Color::Reset);
    assert_eq!(p.fg, Color::Reset);
    assert_eq!(p.surface_fg(), Color::Reset);
    assert_eq!(p.surface_style().fg, Some(Color::Reset));
    assert_eq!(p.surface_style().bg, Some(Color::Reset));
    assert_eq!(p.elevated_surface_style().fg, Some(Color::Reset));
    assert_eq!(p.elevated_surface_style().bg, Some(Color::Reset));
}
