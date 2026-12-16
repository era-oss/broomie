#![cfg(feature = "rune-ui")]

use std::sync::Arc;

use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
use broomie_gui::export::{SNAPSHOT_HEIGHT, SNAPSHOT_WIDTH, render_view_png, render_view_svg};
use broomie_gui::preview::{apply_scene_preset, audit_runtime_layout};
use broomie_gui::state::{
    FONT_SCALE_DEFAULT, FONT_SCALE_MAX, FONT_SCALE_MIN, FONT_SCALE_PRESETS, GuiAction, GuiSection,
    GuiState, GuiToastLevel, SettingsTab, SnapshotExportFormat, SnapshotViewKind, clamp_font_scale,
    load_gui_ui_prefs, reduced_motion_from_env_with, save_gui_ui_prefs, step_font_scale,
};
use broomie_gui::{BroomieTheme, GuiAdapter, view_gui};
use rune::{App, AppSpec, Env, Key, KeyEvent, Mods, Runtime};

fn primary_mods() -> Mods {
    #[cfg(target_os = "macos")]
    {
        Mods {
            logo: true,
            ..Mods::default()
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Mods {
            ctrl: true,
            ..Mods::default()
        }
    }
}

async fn rich_mock_state() -> GuiState {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    for &sec in &[
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::Disk,
        GuiSection::Monitor,
        GuiSection::Agents,
    ] {
        drop(adapter.refresh_section(&mut state, sec).await);
    }
    for _ in 0..4 {
        drop(
            adapter
                .refresh_section(&mut state, GuiSection::Monitor)
                .await,
        );
    }
    state
}

#[test]
fn font_scale_clamping_stepping_and_persistence_roundtrip() {
    assert_eq!(clamp_font_scale(0.5), FONT_SCALE_MIN);
    assert_eq!(clamp_font_scale(1.8), FONT_SCALE_MAX);
    assert_eq!(clamp_font_scale(f32::NAN), FONT_SCALE_DEFAULT);
    assert_eq!(clamp_font_scale(1.15), 1.15);

    let mut s = FONT_SCALE_DEFAULT;
    s = step_font_scale(s, 1);
    assert_eq!(s, 1.1);
    s = step_font_scale(s, 2);
    assert_eq!(s, 1.3);
    s = step_font_scale(s, 1);
    assert_eq!(s, 1.3);
    s = step_font_scale(s, -5);
    assert_eq!(s, 0.9);

    let tmp = tempfile::tempdir().expect("temp dir");
    let backend = MockCoreBackend::new();
    let mut gui = GuiState::new(backend.profile(), backend.config());
    gui.prefs_config_dir = Some(tmp.path().to_path_buf());
    gui.set_ui_font_scale(1.2);
    gui.set_ui_reduced_motion(true);

    let loaded = load_gui_ui_prefs(tmp.path());
    assert!((loaded.font_scale - 1.2).abs() < 0.001);
    assert!(loaded.reduced_motion);

    // Out-of-range persisted JSON is clamped safely on load.
    let mut bad = loaded;
    bad.font_scale = 2.5;
    save_gui_ui_prefs(tmp.path(), &bad).expect("save clamped");
    let reloaded = load_gui_ui_prefs(tmp.path());
    assert_eq!(reloaded.font_scale, FONT_SCALE_MAX);
}

#[test]
fn reduced_motion_env_detection_and_typography_scaling() {
    assert_eq!(
        reduced_motion_from_env_with(|k| (k == "BROOMIE_REDUCED_MOTION").then(|| "1".into())),
        Some(true)
    );
    assert_eq!(
        reduced_motion_from_env_with(|k| (k == "PREFERS_REDUCED_MOTION").then(|| "true".into())),
        Some(true)
    );
    assert_eq!(
        reduced_motion_from_env_with(|k| (k == "BROOMIE_REDUCED_MOTION").then(|| "0".into())),
        Some(false)
    );
    assert_eq!(reduced_motion_from_env_with(|_| None), None);

    let t10 = BroomieTheme::resolve_with_font_scale(ThemeKind::TokyoNight, true, 1.0);
    let t13 = BroomieTheme::resolve_with_font_scale(ThemeKind::TokyoNight, true, 1.3);
    let t09 = BroomieTheme::resolve_with_font_scale(ThemeKind::TokyoNight, true, 0.9);
    assert!(t13.kit.ty.ui.size > t10.kit.ty.ui.size);
    assert!(t09.kit.ty.ui.size < t10.kit.ty.ui.size);
    assert!(t13.ty_hero.size > t10.ty_hero.size);
}

#[test]
fn font_scale_keyboard_shortcuts_and_settings_controls_work_headless() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.prefs_config_dir = Some(tmp.path().to_path_buf());
    state.section = GuiSection::Settings;
    state.settings_tab = SettingsTab::Appearance;

    let mut rt = App::new(AppSpec::new(
        "test-font-scale-shortcuts",
        (1280.0, 1200.0),
        || unreachable!(),
        view_gui,
    ))
    .on_key_capture(|s: &mut GuiState, ev, tx| {
        if rune::Chord::parse("mod+=").is_ok_and(|c| c.matches_tx(ev, tx))
            || rune::Chord::parse("mod++").is_ok_and(|c| c.matches_tx(ev, tx))
        {
            s.step_ui_font_scale(1);
            return true;
        }
        if rune::Chord::parse("mod+-").is_ok_and(|c| c.matches_tx(ev, tx)) {
            s.step_ui_font_scale(-1);
            return true;
        }
        if rune::Chord::parse("mod+0").is_ok_and(|c| c.matches_tx(ev, tx)) {
            s.reset_ui_font_scale();
            return true;
        }
        false
    })
    .init(move || state)
    .headless_runtime((1280.0, 1200.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // Press Cmd/Ctrl + (=) twice -> 1.2x
    for _ in 0..2 {
        rt.key(KeyEvent {
            key: Key::Text("=".into()),
            mods: primary_mods(),
        });
        rt.frame(0.0);
    }
    assert!((rt.state.ui_font_scale - 1.2).abs() < 0.001);

    // Press Cmd/Ctrl - -> 1.1x
    rt.key(KeyEvent {
        key: Key::Text("-".into()),
        mods: primary_mods(),
    });
    rt.frame(0.0);
    assert!((rt.state.ui_font_scale - 1.1).abs() < 0.001);

    // Press Cmd/Ctrl 0 -> 1.0x
    rt.key(KeyEvent {
        key: Key::Text("0".into()),
        mods: primary_mods(),
    });
    rt.frame(0.0);
    assert!((rt.state.ui_font_scale - 1.0).abs() < 0.001);

    let click_key = |rt: &mut Runtime<GuiState>, key: &str| {
        let (x, y) = rt
            .find(key)
            .unwrap_or_else(|| panic!("expected widget key {key:?} in runtime"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    };

    // Accessibility controls exist in Settings -> Appearance
    assert!(rt.find("settings-accessibility").is_some());
    assert!(rt.find("settings-font-scale-picker").is_some());
    assert!(rt.find("settings-font-scale-dec-btn").is_some());
    assert!(rt.find("settings-font-scale-inc-btn").is_some());
    assert!(rt.find("settings-font-scale-reset-btn").is_some());
    assert!(rt.find("settings-reduced-motion-switch").is_some());

    // Click + button and toggle reduced motion switch
    click_key(&mut rt, "settings-font-scale-inc-btn");
    assert!((rt.state.ui_font_scale - 1.1).abs() < 0.001);

    click_key(&mut rt, "settings-reduced-motion-switch");
    assert!(rt.state.ui_reduced_motion);
    assert!(rt.state.effective_reduced_motion(false));

    let persisted = load_gui_ui_prefs(tmp.path());
    assert!((persisted.font_scale - 1.1).abs() < 0.001);
    assert!(persisted.reduced_motion);
}

#[tokio::test]
async fn scaled_typography_preserves_layout_invariants_across_key_views() {
    let base = rich_mock_state().await;
    for scale in [FONT_SCALE_PRESETS[0], FONT_SCALE_PRESETS[4]] {
        for scene_id in [
            "dashboard-dark",
            "monitor",
            "disk",
            "settings",
            "update",
            "about",
        ] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, scene_id);
            st.ui_font_scale = scale;
            st.ui_reduced_motion = true;
            let mut rt = Runtime::new(st, view_gui, (1240.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);
            let report = audit_runtime_layout(&rt, (1240.0, 820.0));
            assert!(
                report.overflow_elements.is_empty(),
                "scene {scene_id} at scale {scale} overflowed: {:#?}",
                report.overflow_elements
            );
        }
    }
}

#[tokio::test]
async fn snapshot_export_generates_valid_svg_and_png_and_wires_view_buttons() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut state = rich_mock_state().await;
    state.export_dir = Some(tmp.path().to_path_buf());
    state.config.lang = Language::En;
    state.settings_draft.lang = Language::En;

    for view in [
        SnapshotViewKind::Dashboard,
        SnapshotViewKind::Monitor,
        SnapshotViewKind::SpaceLens,
    ] {
        let svg = render_view_svg(&state, view, true);
        assert!(
            svg.starts_with("<?xml"),
            "SVG missing XML prolog for {view:?}"
        );
        assert!(svg.contains("<svg "), "SVG missing <svg for {view:?}");
        assert!(svg.contains("</svg>"), "SVG missing </svg> for {view:?}");

        let png = render_view_png(&state, view, true).expect("PNG render");
        assert!(
            png.starts_with(b"\x89PNG\r\n\x1a\n"),
            "PNG missing signature for {view:?}"
        );
        let decoded = image::load_from_memory(&png).expect("image crate must decode PNG");
        assert_eq!(
            (decoded.width(), decoded.height()),
            (SNAPSHOT_WIDTH, SNAPSHOT_HEIGHT)
        );
    }

    // Verify VI localization renders cleanly in SVG too
    state.config.lang = Language::Vi;
    state.settings_draft.lang = Language::Vi;
    let vi_svg = render_view_svg(&state, SnapshotViewKind::SpaceLens, false);
    assert!(vi_svg.contains("Space Lens"));

    // Click Export SVG & Export PNG buttons in headless Runtime on Dashboard, Monitor, Space Lens
    for (section, svg_btn, png_btn) in [
        (
            GuiSection::Dashboard,
            "dashboard-export-svg-btn",
            "dashboard-export-png-btn",
        ),
        (
            GuiSection::Monitor,
            "monitor-export-svg-btn",
            "monitor-export-png-btn",
        ),
        (
            GuiSection::Disk,
            "space-lens-export-svg-btn",
            "space-lens-export-png-btn",
        ),
    ] {
        let mut st = state.clone();
        st.section = section;
        let mut rt = Runtime::new(st, view_gui, (1240.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        if rt.find(svg_btn).is_none()
            && let Some((tx, ty)) = rt
                .find("disk-tools-trigger")
                .or_else(|| rt.find("monitor-export-menu-trigger"))
        {
            rt.pointer_down(tx, ty);
            rt.pointer_up(tx, ty);
            rt.frame(0.0);
        }
        let (sx, sy) = rt
            .find(svg_btn)
            .unwrap_or_else(|| panic!("missing {svg_btn} on {section:?}"));
        assert!(
            rt.find(png_btn).is_some(),
            "missing {png_btn} on {section:?}"
        );
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        assert!(
            rt.state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Success
                    && t.detail.as_deref().is_some_and(|p| p.ends_with(".svg"))),
            "expected SVG success toast on {section:?}"
        );
        if rt.find(png_btn).is_none()
            && let Some((tx, ty)) = rt
                .find("disk-tools-trigger")
                .or_else(|| rt.find("monitor-export-menu-trigger"))
        {
            rt.pointer_down(tx, ty);
            rt.pointer_up(tx, ty);
            rt.frame(0.0);
        }
        let (px, py) = rt
            .find(png_btn)
            .unwrap_or_else(|| panic!("missing {png_btn} on {section:?}"));
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(0.0);
        assert!(
            rt.state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Success
                    && t.detail.as_deref().is_some_and(|p| p.ends_with(".png"))),
            "expected PNG success toast on {section:?}"
        );
    }

    // Verify exported files exist on disk with valid headers
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .expect("read export dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    let svg_count = entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("svg"))
        .count();
    let png_count = entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("png"))
        .count();
    assert_eq!(svg_count, 3);
    assert_eq!(png_count, 3);

    // Ensure GuiAction::ExportViewSnapshot variant compiles and works directly.
    let _ = GuiAction::ExportViewSnapshot {
        view: SnapshotViewKind::Dashboard,
        format: SnapshotExportFormat::Svg,
    };
}

#[test]
fn settings_7_languages_and_policy_envelopes_card_with_a11y_labels() {
    use broomie_core::cleaners::RiskLevel;
    use broomie_core::{
        CoreEvent, PolicyEnvelopeEvalReport, PolicyEnvelopeListReport, PolicyEnvelopeStatus,
        PolicyEnvelopeSummary,
    };
    use chrono::Utc;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Settings;
    state.settings_tab = SettingsTab::Appearance;

    // Appearance tab renders all 7 language buttons with accessibility labels.
    let mut rt_app = Runtime::new(
        state.clone(),
        view_gui,
        (1240.0, 820.0),
        Env::new(true, 1.0),
    );
    rt_app.frame(0.0);
    assert!(rt_app.find("settings-language-picker").is_some());
    for lang in Language::ALL {
        let key = format!("settings-lang-{}", lang.code());
        assert!(rt_app.find(&key).is_some(), "missing {key}");
    }
    let tree_app = rt_app.accessibility_tree();
    let labels_app: Vec<String> = tree_app
        .nodes
        .iter()
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect();
    for lang in Language::ALL {
        assert!(
            labels_app.iter().any(|l| l == lang.display_name()),
            "missing a11y label for {}",
            lang.display_name()
        );
    }

    // Smart Care & Rules renders Policy Envelopes card with Inspect, Dry-Run, Revoke buttons.
    state.settings_tab = SettingsTab::SmartCareRules;
    let now = Utc::now();
    state.apply_event(CoreEvent::PolicyEnvelopesListed(Box::new(
        PolicyEnvelopeListReport {
            generated_at_utc: now,
            default_mode: "propose_and_notify".to_string(),
            active_autonomous_enabled: true,
            trusted_pubkey_hex: Some("abcd".to_string()),
            reclaimed_today_bytes: 512 * 1024 * 1024,
            envelopes: vec![PolicyEnvelopeSummary {
                envelope_id: "dev-caches".to_string(),
                enabled: true,
                status: PolicyEnvelopeStatus::Active,
                signature_valid: true,
                expired: false,
                revoked: false,
                risk_ceiling: RiskLevel::Safe,
                allowed_categories: vec!["dev_caches".to_string()],
                max_bytes_per_day: 2 * 1024 * 1024 * 1024,
                require_snapshot: false,
                reversible_only: true,
                created_at_utc: now,
                expires_at_utc: now,
                signer_public_key_hex: "abcd".to_string(),
                payload_blake3_hex: "ef01".to_string(),
                file_path: None,
                validation_errors: Vec::new(),
            }],
        },
    )));
    state.apply_event(CoreEvent::PolicyEnvelopeDryRunReady(Box::new(
        PolicyEnvelopeEvalReport {
            evaluated_at_utc: now,
            envelope_id: "dev-caches".to_string(),
            dry_run: true,
            envelope_status: PolicyEnvelopeStatus::Active,
            all_invariants_passed: true,
            invariant_failures: Vec::new(),
            daily_budget_bytes: 2 * 1024 * 1024 * 1024,
            reclaimed_today_before_bytes: 512 * 1024 * 1024,
            reclaimed_this_run_bytes: 0,
            remaining_budget_bytes: 1536 * 1024 * 1024,
            candidate_count: 3,
            eligible_count: 2,
            applied_count: 0,
            rejected_count: 1,
            snapshot_ref_json: None,
            audit_session_id: None,
            notification_sent: false,
            items: Vec::new(),
        },
    )));

    let mut rt_env = Runtime::new(state, view_gui, (1240.0, 820.0), Env::new(true, 1.0));
    rt_env.frame(0.0);
    assert!(rt_env.find("settings-policy-envelopes-card").is_some());
    assert!(rt_env.find("settings-envelope-inspect-btn").is_some());
    assert!(rt_env.find("settings-envelope-dryrun-dev-caches").is_some());
    assert!(rt_env.find("settings-envelope-revoke-dev-caches").is_some());
    assert!(rt_env.find("settings-envelope-dryrun-summary").is_some());

    let tree_env = rt_env.accessibility_tree();
    let labels_env: Vec<String> = tree_env
        .nodes
        .iter()
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect();
    assert!(labels_env.iter().any(|l| l.contains("Inspect / Refresh")));
    assert!(
        labels_env
            .iter()
            .any(|l| l.contains("Dry-Run Evaluate: dev-caches"))
    );
    assert!(labels_env.iter().any(|l| l.contains("Revoke: dev-caches")));
}
