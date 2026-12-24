#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::time::Instant;

use broomie_core::monitor::{ResourceSnapshot, TopProcessEntry};
use broomie_core::{CoreBackend, Language, MockCoreBackend};
use broomie_gui::GuiState;
use broomie_gui::app::tray_overlay::{
    FloatingMiniWidgetState, OverlayCommandBridge, ScreenCleanExitReason, ScreenCleanState,
    TrayOverlayAction, TrayOverlayFingerprint, TrayPopoverSnapshot, TrayPopoverState,
    floating_mini_widget_overlay_options, screen_clean_overlay_options, should_sync_overlay,
    tray_popover_overlay_options, view_floating_mini_widget, view_screen_clean, view_tray_popover,
};
use chrono::Utc;
use rune::{Env, KeyPolicy, OverlayInput, OverlayLevel, OverlayPlacement, Runtime};
use tokio::sync::mpsc;

fn rich_gui_state(lang: Language) -> GuiState {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.config.lang = lang;
    state.settings_draft.lang = lang;
    state.config.tray_popover_enabled = true;
    state.config.tray_floating_widget_enabled = true;
    state.resources = Some(ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 42.5,
        cpu_per_core: vec![38.0, 47.0, 39.5, 45.5],
        load_avg: [1.4, 1.2, 1.0],
        mem_total_bytes: 32 * 1024 * 1024 * 1024,
        mem_used_bytes: 16 * 1024 * 1024 * 1024,
        mem_available_bytes: 16 * 1024 * 1024 * 1024,
        swap_total_bytes: 4 * 1024 * 1024 * 1024,
        swap_used_bytes: 512 * 1024 * 1024,
        net_rx_bytes_per_sec: 1_250_000.0,
        net_tx_bytes_per_sec: 320_000.0,
        net_total_rx_bytes: 100_000_000,
        net_total_tx_bytes: 25_000_000,
        disks: Vec::new(),
        top_processes: vec![
            TopProcessEntry {
                pid: 4101,
                name: "rust-analyzer".to_string(),
                cpu_percent: 28.4,
                mem_bytes: 2_100_000_000,
                disk_write_bytes_per_sec: 0.0,
                energy_impact_score: None,
                ..Default::default()
            },
            TopProcessEntry {
                pid: 4102,
                name: "cargo".to_string(),
                cpu_percent: 14.1,
                mem_bytes: 950_000_000,
                disk_write_bytes_per_sec: 0.0,
                energy_impact_score: None,
                ..Default::default()
            },
        ],
        cpu_temp_celsius: Some(61.5),
        gpu_temp_celsius: Some(54.0),
        gpu_usage_percent: Some(12.0),
        process_energy: Vec::new(),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    });
    state.cpu_history.extend([25.0, 31.0, 37.0, 42.5]);
    state.mem_history.extend([48.0, 49.0, 50.0, 50.0]);
    state.net_rx_history.extend([200.0, 600.0, 950.0, 1220.0]);
    state
}

#[test]
fn overlay_options_match_v13_contracts() {
    let pop = tray_popover_overlay_options();
    assert!(pop.prewarm);
    assert_eq!(pop.keys, KeyPolicy::OnDemand);
    assert_eq!(pop.input, OverlayInput::All);
    assert_eq!(pop.level, OverlayLevel::AboveStatus);

    let flt = floating_mini_widget_overlay_options();
    assert!(matches!(flt.placement, Some(OverlayPlacement::Edge { .. })));
    assert_eq!(flt.keys, KeyPolicy::None);
    // Entire ContentSizing::Fit pill is clickable; OverlayInput::All avoids Rune's 120 Hz macOS pointer poll.
    assert_eq!(flt.input, OverlayInput::All);

    let sc = screen_clean_overlay_options();
    assert!(matches!(sc.placement, Some(OverlayPlacement::FullScreen)));
    assert_eq!(sc.keys, KeyPolicy::Exclusive);
    assert_eq!(sc.input, OverlayInput::All);
}

#[test]
fn tray_popover_cold_and_warm_render_under_80ms_en_and_vi() {
    // Prime process-wide font system once (mirrors `OverlayOptions { prewarm: true }` at startup).
    let prime_gui = rich_gui_state(Language::En);
    let mut prime_rt = Runtime::new(
        TrayPopoverState::from_gui(&prime_gui),
        view_tray_popover,
        (380.0, 520.0),
        Env::new(true, 1.0),
    );
    prime_rt.frame(0.0);

    for lang in [Language::En, Language::Vi] {
        let gui = rich_gui_state(lang);
        let mut pop_state = TrayPopoverState::from_gui(&gui);
        pop_state.visible = false;
        let mut rt = Runtime::new(
            pop_state,
            view_tray_popover,
            (380.0, 520.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);

        // Cold popover toggle-open -> first visible render (prewarmed overlay)
        let t_cold = Instant::now();
        rt.update(|s: &mut TrayPopoverState, _tx| {
            s.visible = true;
        });
        rt.frame(0.0);
        #[cfg(debug_assertions)]
        let budget_ms = 500.0;
        #[cfg(not(debug_assertions))]
        let budget_ms = 80.0;

        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        assert!(
            cold_ms < budget_ms,
            "[{lang:?}] cold tray popover render took {cold_ms:.2}ms (>= {budget_ms:.1}ms budget)"
        );

        let t_warm = Instant::now();
        rt.frame(0.016);
        let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
        assert!(
            warm_ms < budget_ms,
            "[{lang:?}] warm tray popover render took {warm_ms:.2}ms (>= {budget_ms:.1}ms budget)"
        );

        let els = rt.elements();
        assert!(
            els.iter()
                .any(|el| el.key.as_deref() == Some("tray-popover-card")),
            "[{lang:?}] missing tray-popover-card"
        );
        assert!(
            els.iter()
                .any(|el| el.key.as_deref() == Some("tray-popover-hog-0")),
            "[{lang:?}] missing top hog row"
        );
    }
}

#[test]
fn tray_overlay_fingerprint_skips_idle_updates() {
    let mut gui = rich_gui_state(Language::En);
    let mut last_fp: Option<TrayOverlayFingerprint> = None;

    let fp1 = TrayOverlayFingerprint::from_gui(&gui);
    assert!(should_sync_overlay(&mut last_fp, fp1));
    // Identical state -> skip sync (< 1% idle CPU).
    let fp2 = TrayOverlayFingerprint::from_gui(&gui);
    assert!(!should_sync_overlay(&mut last_fp, fp2));

    // Toggle popover open -> triggers sync.
    gui.tray_popover_open = true;
    let fp3 = TrayOverlayFingerprint::from_gui(&gui);
    assert!(should_sync_overlay(&mut last_fp, fp3));
    assert!(!should_sync_overlay(&mut last_fp, fp3));

    // Significant CPU delta -> triggers sync.
    if let Some(res) = gui.resources.as_mut() {
        res.cpu_total_percent = 87.0;
    }
    let fp4 = TrayOverlayFingerprint::from_gui(&gui);
    assert!(should_sync_overlay(&mut last_fp, fp4));
}

#[test]
fn floating_mini_widget_and_command_bridge_work() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let gui = rich_gui_state(Language::En);
    let mut flt = FloatingMiniWidgetState::from_gui(&gui)
        .with_bridge(OverlayCommandBridge::from_channel(tx.clone()));
    assert!(flt.visible);
    assert!(!flt.apply_snapshot(TrayPopoverSnapshot::from_gui(&gui), true));

    let mut rt = Runtime::new(
        flt,
        view_floating_mini_widget,
        (360.0, 56.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("tray-floating-mini-strip"))
    );

    let bridge = OverlayCommandBridge::from_channel(tx);
    bridge.send(TrayOverlayAction::SmartCareScan);
    bridge.send(TrayOverlayAction::SafeRenice {
        pid: 4101,
        nice: 10,
    });
    bridge.send(TrayOverlayAction::KillProcess(4101));
    bridge.send(TrayOverlayAction::StartScreenClean);

    let mut received = Vec::new();
    while let Ok(act) = rx.try_recv() {
        received.push(act);
    }
    assert_eq!(received.len(), 4);
}

#[test]
fn screen_clean_15s_countdown_double_esc_and_hold_esc() {
    // 1. Natural 15s countdown completion
    let mut sc = ScreenCleanState::default();
    sc.start(Language::En, broomie_core::ThemeKind::Adaptive);
    assert!(sc.active);
    assert_eq!(sc.tick(10.0), None);
    assert!(sc.active);
    assert_eq!(sc.tick(5.0), Some(ScreenCleanExitReason::Completed));
    assert!(!sc.active);

    // 2. Double-Esc within 450ms cancels early
    let mut sc_dbl = ScreenCleanState::default();
    sc_dbl.start(Language::Vi, broomie_core::ThemeKind::Adaptive);
    assert_eq!(sc_dbl.on_esc_press(1_000, false), None);
    assert!(sc_dbl.active);
    assert_eq!(
        sc_dbl.on_esc_press(1_300, false),
        Some(ScreenCleanExitReason::Cancelled)
    );
    assert!(!sc_dbl.active);

    // 3. Hold-Esc >= 1.2s cancels early
    let mut sc_hold = ScreenCleanState::default();
    sc_hold.start(Language::En, broomie_core::ThemeKind::Adaptive);
    assert_eq!(sc_hold.on_esc_press(2_000, false), None);
    assert_eq!(sc_hold.tick(0.8), None);
    assert!(sc_hold.active);
    assert_eq!(sc_hold.tick(0.5), Some(ScreenCleanExitReason::Cancelled));
    assert!(!sc_hold.active);

    // 4. Screen Clean view renders cleanly
    let mut sc_view = ScreenCleanState::default();
    sc_view.start(Language::Vi, broomie_core::ThemeKind::Adaptive);
    let mut rt = Runtime::new(
        sc_view,
        view_screen_clean,
        (1280.0, 800.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("screen-clean-card"))
    );
}

#[test]
fn tray_popover_actionable_cards_render_all_7_languages_and_handle_pubsub_push() {
    use broomie_core::{AgentBurnSnapshot, BurnThreshold, DaemonEvent};

    let all_langs = [
        Language::En,
        Language::Vi,
        Language::Ja,
        Language::ZhCn,
        Language::De,
        Language::Fr,
        Language::Es,
    ];

    for lang in all_langs {
        let mut gui = rich_gui_state(lang);
        // Apply Daemon Pub/Sub push events directly to GuiState.
        let burn_warn = AgentBurnSnapshot::from_window(3, 5, 182_400, 16.40, 3.2, 20.0);
        assert_eq!(burn_warn.threshold, BurnThreshold::Warn80);
        assert!(gui.apply_daemon_push_event(DaemonEvent::AgentBurnUpdate {
            burn: burn_warn.clone(),
        }));
        // Duplicate push is a no-op (idle CPU < 1%).
        assert!(!gui.apply_daemon_push_event(DaemonEvent::AgentBurnUpdate { burn: burn_warn }));

        assert!(
            gui.apply_daemon_push_event(DaemonEvent::SentinelAppTrashed {
                app_name: "Slack".to_string(),
                trigger_path: "/Applications/Slack.app".to_string(),
                remnant_count: 5,
                remnant_bytes: 24_500_000,
                captured_at_ms: 1_700_000_123_000,
            })
        );
        assert!(
            gui.apply_daemon_push_event(DaemonEvent::PendingSafeUpdates {
                count: 4,
                sample_names: vec!["ripgrep".to_string(), "fd".to_string(), "bat".to_string()],
            })
        );

        gui.ui_font_scale = 1.15;
        let pop_state = TrayPopoverState::from_gui(&gui);
        let mut rt = Runtime::new(
            pop_state,
            view_tray_popover,
            (380.0, 680.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let els = rt.elements();
        for required_key in [
            "tray-popover-ai-burn-card",
            "tray-popover-ai-agents-pill",
            "tray-popover-ai-burn-threshold",
            "tray-popover-ai-burn-gauge",
            "tray-popover-sentinel-remnant-pill",
            "tray-popover-sentinel-inspect-btn",
            "tray-popover-safe-updates-pill",
            "tray-popover-safe-updates-btn",
        ] {
            assert!(
                els.iter().any(|el| el.key.as_deref() == Some(required_key)),
                "[{lang:?}] missing required actionable popover element {required_key}"
            );
        }
        for el in els {
            if el.exiting || el.opacity <= 0.01 {
                continue;
            }
            let right = el.rect[0] + el.rect[2];
            assert!(
                el.rect[0] >= -1.0 && right <= 382.0,
                "[{lang:?}] horizontal overflow at ui_font_scale=1.15 for key={:?} text={:?}: rect={:?}",
                el.key,
                el.text,
                el.rect
            );
            if let Some(txt) = &el.text {
                assert!(
                    !txt.contains('{') && !txt.contains('}'),
                    "[{lang:?}] unresolved template placeholder in popover text: {txt}"
                );
            }
        }
    }

    // Verify 95% Critical threshold updates fingerprint and bridges all 4 new actions cleanly.
    let mut gui = rich_gui_state(Language::En);
    let mut last_fp = None;
    assert!(should_sync_overlay(
        &mut last_fp,
        TrayOverlayFingerprint::from_gui(&gui)
    ));
    let burn_crit = AgentBurnSnapshot::from_window(4, 5, 420_000, 19.60, 4.1, 20.0);
    assert_eq!(burn_crit.threshold, BurnThreshold::Critical95);
    assert!(gui.apply_daemon_push_event(DaemonEvent::AgentBurnUpdate { burn: burn_crit }));
    assert!(
        should_sync_overlay(&mut last_fp, TrayOverlayFingerprint::from_gui(&gui)),
        "burn update must invalidate overlay fingerprint"
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    let bridge = OverlayCommandBridge::from_channel(tx);
    bridge.send(TrayOverlayAction::OpenAgentsBurn);
    bridge.send(TrayOverlayAction::InspectSentinelRemnants(
        "Slack".to_string(),
    ));
    bridge.send(TrayOverlayAction::DismissSentinelPrompt);
    bridge.send(TrayOverlayAction::OpenAppsUpdates);
    let mut actions = Vec::new();
    while let Ok(a) = rx.try_recv() {
        actions.push(a);
    }
    assert_eq!(
        actions,
        vec![
            TrayOverlayAction::OpenAgentsBurn,
            TrayOverlayAction::InspectSentinelRemnants("Slack".to_string()),
            TrayOverlayAction::DismissSentinelPrompt,
            TrayOverlayAction::OpenAppsUpdates,
        ]
    );
}

#[test]
fn tray_popover_stats_tabs_render_all_7_languages_no_overflow() {
    use broomie_gui::app::menubar_popover_tabs::TrayPopoverTab;

    let all_langs = [
        Language::En,
        Language::Vi,
        Language::Ja,
        Language::ZhCn,
        Language::De,
        Language::Fr,
        Language::Es,
    ];

    for lang in all_langs {
        let mut gui = rich_gui_state(lang);
        gui.ui_font_scale = 1.15;
        for tab in TrayPopoverTab::ALL {
            let mut pop = TrayPopoverState::from_gui(&gui);
            pop.active_tab = *tab;
            let mut rt = Runtime::new(pop, view_tray_popover, (400.0, 680.0), Env::new(true, 1.0));
            rt.frame(0.0);
            let els = rt.elements();
            assert!(
                els.iter()
                    .any(|el| el.key.as_deref() == Some("tray-popover-tab-bar")),
                "[{lang:?} {tab:?}] missing tray-popover-tab-bar"
            );
            for el in els {
                if el.exiting || el.opacity <= 0.01 {
                    continue;
                }
                let right = el.rect[0] + el.rect[2];
                assert!(
                    el.rect[0] >= -1.0 && right <= 402.0,
                    "[{lang:?} {tab:?}] horizontal overflow at scale=1.15 for key={:?} text={:?}: rect={:?}",
                    el.key,
                    el.text,
                    el.rect
                );
                if let Some(txt) = &el.text {
                    assert!(
                        !txt.contains('{') && !txt.contains('}'),
                        "[{lang:?} {tab:?}] unresolved template placeholder in text: {txt}"
                    );
                }
            }
        }
    }
}
