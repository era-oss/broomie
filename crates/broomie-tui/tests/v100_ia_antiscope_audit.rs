use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use broomie_core::{CoreBackend, Language, MockCoreBackend};
use broomie_tui::app::SETTINGS_COUNT;
use broomie_tui::{
    APPS_SUBVIEWS, Action, AppState, LogsJobsOverlayTab, OPTIMIZE_SUBVIEWS, SettingsGroup,
    SettingsRow, SidebarGroup, TabId, map_key_event, render_app, tr,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn new_mock_state(lang: Language) -> AppState {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    state.language = lang;
    state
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
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(err) => panic!("failed to create TestBackend terminal: {err}"),
    };
    let frame_buf = match terminal.draw(|frame| render_app(frame, state)) {
        Ok(completed) => completed.buffer.clone(),
        Err(err) => panic!("render_app failed: {err}"),
    };
    buffer_text(&frame_buf)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => panic!("failed to read {}: {err}", dir.display()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => panic!("failed to read dir entry under {}: {err}", dir.display()),
        };
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn production_source_lines(path: &Path) -> Vec<(usize, String)> {
    if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
        return Vec::new();
    }
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    };
    let mut lines = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        lines.push((idx + 1, line.to_string()));
    }
    lines
}

fn code_without_line_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => &line[..idx],
        None => line,
    }
}

#[test]
fn v100_tui_5_group_13_tab_plus_overlay_and_settings_invariants() {
    assert_eq!(
        TabId::ALL.len(),
        14,
        "TUI must preserve 14 sidebar sections"
    );
    assert_eq!(
        SidebarGroup::ALL.len(),
        5,
        "TUI must preserve 5 sidebar groups"
    );

    let expected_tabs = [
        TabId::Dashboard,
        TabId::Cleaner,
        TabId::DevCaches,
        TabId::Disk,
        TabId::Schedules,
        TabId::Apps,
        TabId::Optimize,
        TabId::Recovery,
        TabId::Monitor,
        TabId::Agents,
        TabId::JunkRadar,
        TabId::Settings,
        TabId::Update,
        TabId::About,
    ];
    assert_eq!(TabId::ALL, expected_tabs);

    // Strictly separate Cleaner vs Recovery tabs (Cleaner at index 1 / key '2', Recovery at index 7 / key '7'/'R').
    assert_ne!(TabId::Cleaner, TabId::Recovery);
    assert_eq!(TabId::Cleaner.index(), 1);
    assert_eq!(TabId::Recovery.index(), 7);

    let mut state = new_mock_state(Language::En);
    assert_eq!(
        map_key_event(key(KeyCode::Char('2')), &state),
        Action::SelectTab(TabId::Cleaner)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('7')), &state),
        Action::SelectTab(TabId::Recovery)
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &state
        ),
        Action::SelectTab(TabId::Recovery)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('5')), &state),
        Action::SelectTab(TabId::Apps)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('6')), &state),
        Action::SelectTab(TabId::Optimize)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('0')), &state),
        Action::SelectTab(TabId::Settings)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char(',')), &state),
        Action::SelectTab(TabId::Settings)
    );

    // Verify all 13 section indices are contiguous 0..13 and next/prev cycle cleanly.
    for (expected_idx, &tab) in TabId::ALL.iter().enumerate() {
        assert_eq!(tab.index(), expected_idx);
        assert_eq!(tab.next().prev(), tab);
        assert_eq!(tab.prev().next(), tab);
        for lang in [Language::En, Language::Vi] {
            let label = tr(lang, tab.i18n_key());
            assert!(!label.trim().is_empty());
            assert_ne!(label, tab.i18n_key());
        }
    }
    for group in SidebarGroup::ALL {
        assert!(TabId::ALL.iter().any(|tab| tab.group() == Some(group)));
        for lang in [Language::En, Language::Vi] {
            let label = tr(lang, group.i18n_key());
            assert!(!label.trim().is_empty());
            assert_ne!(label, group.i18n_key());
        }
    }

    // Logs & Jobs must live in the dedicated overlay (not in TabId::ALL).
    assert!(!state.show_logs_jobs_overlay);
    assert_eq!(
        map_key_event(key(KeyCode::Char('L')), &state),
        Action::ToggleLogsJobsOverlay
    );
    assert_eq!(
        map_key_event(key(KeyCode::F(9)), &state),
        Action::ToggleLogsJobsOverlay
    );
    state.apply_action(Action::ToggleLogsJobsOverlay);
    assert!(state.show_logs_jobs_overlay);
    assert_eq!(state.logs_jobs_tab, LogsJobsOverlayTab::Logs);
    state.logs_jobs_tab = LogsJobsOverlayTab::Jobs;
    state.apply_action(Action::ToggleLogsJobsOverlay);
    assert!(!state.show_logs_jobs_overlay);

    // Subviews alignment between [5] Apps & Uninstaller (6) and [6] Optimize (4).
    assert_eq!(APPS_SUBVIEWS.len(), 6);
    assert_eq!(OPTIMIZE_SUBVIEWS.len(), 4);
    for sv in APPS_SUBVIEWS {
        assert!(
            !OPTIMIZE_SUBVIEWS.contains(&sv),
            "subview {sv:?} must not appear in both [5] Apps and [6] Optimize"
        );
    }

    // Settings count & group coverage invariants.
    assert_eq!(SETTINGS_COUNT, 48);
    assert_eq!(SettingsGroup::ALL.len(), 4);
    let mut covered_ids = BTreeSet::new();
    for group in SettingsGroup::ALL {
        for &id in group.setting_ids() {
            assert!(
                id < SETTINGS_COUNT,
                "setting id {id} out of range 0..{SETTINGS_COUNT}"
            );
            assert!(
                covered_ids.insert(id),
                "duplicate setting id {id} in {group:?}"
            );
        }
        for lang in [Language::En, Language::Vi] {
            let label = tr(lang, group.i18n_key());
            assert!(!label.trim().is_empty());
            assert_ne!(label, group.i18n_key());
        }
    }
    assert_eq!(
        covered_ids.len(),
        SETTINGS_COUNT,
        "SettingsGroup::ALL must cover every 0..SETTINGS_COUNT"
    );

    state.settings_expanded_groups = [true; 4];
    assert!(state.visible_settings_rows().len() < 4 + SETTINGS_COUNT);
    state.config.ui_mode = broomie_core::UiMode::Power;
    let rows = state.visible_settings_rows();
    assert_eq!(rows.len(), 4 + SETTINGS_COUNT);
    assert!(matches!(rows.first(), Some(SettingsRow::GroupHeader(_))));
}

#[test]
fn v100_tui_update_about_renders_1_3_and_all_13_tabs_plus_overlay_en_vi() {
    for lang in [Language::En, Language::Vi] {
        let mut state = new_mock_state(lang);
        state.apply_action(Action::SelectTab(TabId::Update));
        state.update_check = None;
        assert!(state.showing_update_view());

        let expected_version = env!("CARGO_PKG_VERSION");
        let expected_tag = format!("v{expected_version}");
        let rendered = draw_to_string(&mut state, 120, 36);
        assert!(
            rendered.contains(&expected_tag),
            "[{lang:?}] Update view must render `{expected_tag}`, got:\n{rendered}"
        );
        assert!(
            rendered.contains(expected_version),
            "[{lang:?}] Update view must render `{expected_version}`"
        );
        assert!(
            !rendered.contains("Unknown") && !rendered.contains("Không rõ"),
            "[{lang:?}] Update view must not render Unknown/Không rõ:\n{rendered}"
        );

        // Standalone About tab renders version & system info cleanly without Unknown leaks.
        state.apply_action(Action::SelectTab(TabId::About));
        let about_rendered = draw_to_string(&mut state, 120, 36);
        assert!(about_rendered.contains(&expected_tag));
        assert!(
            !about_rendered.contains("Unknown") && !about_rendered.contains("Không rõ"),
            "[{lang:?}] About view must not render Unknown/Không rõ:\n{about_rendered}"
        );

        // Render narrow terminal width as well without panic.
        let narrow = draw_to_string(&mut state, 80, 24);
        assert!(narrow.contains(&expected_tag));

        // Verify all 13 tabs + Logs/Jobs overlay render cleanly in both EN and VI.
        for tab in TabId::ALL {
            state.apply_action(Action::SelectTab(tab));
            let frame_text = draw_to_string(&mut state, 120, 36);
            assert!(!frame_text.trim().is_empty());
        }

        // Settings & Recovery must also avoid Unknown/Không rõ label leaks.
        for tab in [TabId::Settings, TabId::Recovery] {
            state.apply_action(Action::SelectTab(tab));
            let frame_text = draw_to_string(&mut state, 120, 36);
            assert!(
                !frame_text.contains("Unknown") && !frame_text.contains("Không rõ"),
                "[{lang:?}] {tab:?} leaked Unknown/Không rõ:\n{frame_text}"
            );
        }

        state.apply_action(Action::ToggleLogsJobsOverlay);
        assert!(state.show_logs_jobs_overlay);
        let overlay_text = draw_to_string(&mut state, 120, 36);
        assert!(!overlay_text.trim().is_empty());
    }
}

#[test]
fn v100_tui_antiscope_v1x_deferral_and_i18n_audit() {
    let tui_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = tui_manifest.join("src");
    let cargo_toml_path = tui_manifest.join("Cargo.toml");
    let cargo_toml = match fs::read_to_string(&cargo_toml_path) {
        Ok(t) => t,
        Err(err) => panic!("failed to read {}: {err}", cargo_toml_path.display()),
    };
    assert!(
        cargo_toml.contains("5-group / 13-section + overlay"),
        "broomie-tui/Cargo.toml description must reflect 5-group / 13-section + overlay IA"
    );

    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(files.len() >= 15);

    let forbidden_tokens = [
        "CompareView",
        "CompareGutter",
        "OAuthClient",
        "OAuthFlow",
        "googleapis.com/drive",
        "graph.microsoft.com",
        "dropboxapi.com",
        "RegistryCleaner",
        "clean_registry",
        "RamBooster",
        "boost_ram",
        "DriverUpdater",
        "update_drivers",
        "usbmuxd",
        "libimobiledevice",
        "libmtp",
        "MtpDevice",
        "PhoneManager",
        "KernelFirewall",
        "ChatbotSidebar",
        "AiChatbot",
        "WebUiServer",
    ];

    for path in files {
        let rel = path.strip_prefix(&tui_manifest).unwrap_or(&path);
        for (line_no, raw_line) in production_source_lines(&path) {
            let code = code_without_line_comment(&raw_line);
            for token in forbidden_tokens {
                assert!(
                    !code.contains(token),
                    "anti-scope / v1.x deferred token `{token}` found at {}:{line_no}: {raw_line}",
                    rel.display()
                );
            }
            let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(
                !compact.contains("Language::En=>") && !compact.contains("Language::Vi=>"),
                "inline Language::(En|Vi) => branch found at {}:{line_no}: {raw_line}",
                rel.display()
            );
        }
    }
}
