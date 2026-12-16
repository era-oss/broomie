#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{AppSource, InstalledApp};
use broomie_core::monitor::TopProcessEntry;
use broomie_core::storage::QuarantineEntryRecord;
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend};
use broomie_tui::{
    Action, AppState, ConfirmAction, MonitorSubView, RecoverySubView, TabId, ToolsSubView,
    TuiEffect, map_key_event, render_app,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn alt_key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::ALT)
}

fn new_state() -> AppState {
    let mock = MockCoreBackend::new();
    AppState::new(mock.profile(), mock.config(), mock.paths(), None)
}

fn draw_text(state: &mut AppState, w: u16, h: u16) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create terminal");
    let buf = terminal
        .draw(|f| render_app(f, state))
        .expect("draw")
        .buffer
        .clone();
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
fn challenger_tui_confirm_modal_gates_all_destructive_v13_flows() {
    let mut state = new_state();

    // 1. Quarantine Restore & Purge require ConfirmModal
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.apply_action(Action::OpenQuarantineVault);
    assert_eq!(state.recovery_subview, RecoverySubView::Quarantine);
    state.apply_event(CoreEvent::QuarantineEntriesReady(vec![
        QuarantineEntryRecord {
            id: "q-probe".into(),
            original_path: "/tmp/Downloads/pup.sh".into(),
            quarantine_path: "/tmp/q-probe.bqv".into(),
            blake3_hex: "0011223344556677".into(),
            size_bytes: 512,
            unix_mode: 0o600,
            reason: "PUP".into(),
            rule_id: "pup-1".into(),
            severity: "high".into(),
            cipher_suite: "chacha20-poly1305".into(),
            nonce_hex: "aabbcc".into(),
            quarantined_at_ms: 1_700_000_000_000,
            restored_at_ms: None,
            status: "quarantined".into(),
        },
    ]));

    let eff_restore_req = state.apply_action(Action::TriggerClean);
    assert!(
        eff_restore_req.is_empty(),
        "Quarantine Restore must NOT dispatch CoreCommand before ConfirmModal confirmation"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RestoreQuarantinedFile { entry_id, .. }) if entry_id == "q-probe"
    ));
    state.apply_action(Action::Cancel);
    assert!(state.confirm_modal.is_none());

    let eff_purge_req = state.apply_action(Action::QuarantinePurgeSelected);
    assert!(
        eff_purge_req.is_empty(),
        "Quarantine Purge must NOT dispatch CoreCommand before ConfirmModal confirmation"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::PurgeQuarantinedFile { entry_id }) if entry_id == "q-probe"
    ));
    state.apply_action(Action::Cancel);

    // 2. Wipe Free Space requires PromptModal -> ConfirmModal
    state.apply_action(Action::SelectTab(TabId::Cleaner));
    let eff_wipe_prompt = state.apply_action(Action::PromptWipeFreeSpace);
    assert!(eff_wipe_prompt.is_empty());
    assert!(state.prompt_modal.is_some());
    state.apply_action(Action::Confirm); // submit PromptModal -> opens ConfirmModal
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::WipeFreeSpace { .. })
    ));
    state.apply_action(Action::Cancel);

    // 3. Winapp2 Import in TUI opens PromptModal and runs dry_run=true preview only (never mutates unconfirmed)
    let eff_w2_prompt = state.apply_action(Action::PromptImportWinapp2Ini);
    assert!(eff_w2_prompt.is_empty());
    assert!(state.prompt_modal.is_some());
    if let Some(pm) = state.prompt_modal.as_mut() {
        pm.input = tui_input::Input::from("/tmp/nonexistent-winapp2.ini");
    }
    let eff_w2_exec = state.apply_action(Action::Confirm);
    assert!(
        eff_w2_exec
            .iter()
            .all(|e| matches!(e, TuiEffect::ImportWinapp2File { dry_run: true, .. }))
    );

    // 4. App Sleep requires ConfirmModal
    state.apply_action(Action::SelectTab(TabId::Monitor));
    state.apply_event(CoreEvent::ResourceTick(Box::new(
        broomie_core::monitor::ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 12.0,
            cpu_per_core: vec![12.0],
            load_avg: [0.5, 0.4, 0.3],
            mem_total_bytes: 8 * 1024 * 1024 * 1024,
            mem_used_bytes: 2 * 1024 * 1024 * 1024,
            mem_available_bytes: 6 * 1024 * 1024 * 1024,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            net_rx_bytes_per_sec: 100.0,
            net_tx_bytes_per_sec: 50.0,
            net_total_rx_bytes: 1000,
            net_total_tx_bytes: 500,
            disks: Vec::new(),
            top_processes: vec![TopProcessEntry {
                pid: 7777,
                name: "slack".into(),
                cpu_percent: 5.0,
                mem_bytes: 100_000_000,
                disk_write_bytes_per_sec: 0.0,
                energy_impact_score: None,
                ..Default::default()
            }],
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        },
    )));
    let eff_sleep = state.apply_action(Action::SleepSelectedApp);
    assert!(eff_sleep.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::SleepApp { pids, .. }) if pids == &vec![7777]
    ));
    state.apply_action(Action::Cancel);

    // 5. Batch Silent Uninstall Queue (live dry_run=false) requires ConfirmModal
    state.apply_action(Action::SelectTab(TabId::Apps));
    state.apply_action(Action::SelectToolsSubView(ToolsSubView::Apps));
    state.apply_event(CoreEvent::UninstallerReady {
        apps: vec![InstalledApp {
            name: "ProbeApp".into(),
            identifier: "com.probe.app".into(),
            version: Some("1.0".into()),
            source: AppSource::Flatpak,
            install_path: Some(PathBuf::from("/app/probe")),
            estimated_size_bytes: Some(1024),
            installed_at: None,
            icon_path: None,
        }],
        remnants: Vec::new(),
    });
    state.apply_action(Action::BatchQueueAddFocused);
    let eff_batch_live = state.apply_action(Action::RunBatchUninstallQueue { dry_run: false });
    assert!(eff_batch_live.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RunBatchSilentUninstall { dry_run: false, .. })
    ));
}

#[test]
fn challenger_tui_monitor_presets_esc_braille_and_en_vi_sanity() {
    let mut state = new_state();
    state.apply_action(Action::SelectTab(TabId::Monitor));

    // Outside Monitor, 'p' must NOT enter monitor preset mode
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    assert!(!state.monitor_preset_mode);
    state.apply_action(Action::SelectTab(TabId::Monitor));

    // Global '0'..'9' remain SelectTab when preset mode is false
    assert_eq!(
        map_key_event(key(KeyCode::Char('0')), &state),
        Action::SelectTab(TabId::Settings)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('1')), &state),
        Action::SelectTab(TabId::Dashboard)
    );

    // 'p' activates monitor_preset_mode -> '0'..'9' map to MonitorPreset(n)
    state.apply_action(map_key_event(key(KeyCode::Char('p')), &state));
    assert!(state.monitor_preset_mode);
    assert_eq!(
        map_key_event(key(KeyCode::Char('0')), &state),
        Action::MonitorPreset(0)
    );
    assert_eq!(
        map_key_event(key(KeyCode::Char('9')), &state),
        Action::MonitorPreset(9)
    );

    // Esc exits preset mode without selecting a preset and restores global digits
    state.apply_action(map_key_event(key(KeyCode::Esc), &state));
    assert!(!state.monitor_preset_mode);
    assert_eq!(
        map_key_event(key(KeyCode::Char('7')), &state),
        Action::SelectTab(TabId::Recovery)
    );

    // Alt+0..9 dispatch MonitorPreset directly
    for d in 0..=9u8 {
        let ch = char::from(b'0' + d);
        assert_eq!(
            map_key_event(alt_key(KeyCode::Char(ch)), &state),
            Action::MonitorPreset(d)
        );
    }

    // Feed resource ticks and verify Braille + EN/VI render sanity across Monitor subviews
    for i in 0..8 {
        state.apply_event(CoreEvent::ResourceTick(Box::new(
            broomie_core::monitor::ResourceSnapshot {
                captured_at: Utc::now(),
                cpu_total_percent: 20.0 + (i as f32) * 8.0,
                cpu_per_core: vec![30.0, 50.0],
                load_avg: [1.0, 0.8, 0.6],
                mem_total_bytes: 16 * 1024 * 1024 * 1024,
                mem_used_bytes: 8 * 1024 * 1024 * 1024,
                mem_available_bytes: 8 * 1024 * 1024 * 1024,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                cpu_temp_celsius: Some(55.0),
                gpu_temp_celsius: None,
                gpu_usage_percent: None,
                net_rx_bytes_per_sec: 120_000.0,
                net_tx_bytes_per_sec: 30_000.0,
                net_total_rx_bytes: 10_000_000,
                net_total_tx_bytes: 2_000_000,
                disks: Vec::new(),
                top_processes: Vec::new(),
                process_energy: Vec::new(),
                memory_composition: None,
                cpu_core_clusters: Vec::new(),
                hardware_spec: None,
            },
        )));
    }
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for sv in [
            MonitorSubView::Overview,
            MonitorSubView::Processes,
            MonitorSubView::Hardware,
            MonitorSubView::Network,
            MonitorSubView::Automation,
        ] {
            state.apply_action(Action::SelectMonitorSubView(sv));
            let rendered = draw_text(&mut state, 120, 36);
            assert!(!rendered.trim().is_empty());
            if sv == MonitorSubView::Overview {
                assert!(
                    rendered
                        .chars()
                        .any(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
                    "expected Braille graph in Monitor Overview ({lang:?})"
                );
            }
        }
    }
}
