//! Automated headless layout & visual-regression audit across all 14 Broomie GUI preview scenes
//! plus critical inner sub-tabs (Settings tabs, CoW Recovery Vault, Monitor Processes Table,
//! Disk Large & Old Files Table).
//!
//! Asserts on every scene:
//! - Single unified toolbar (`toolbar_count == 1`, `empty_toolbars == 0`)
//! - Zero horizontal overflows past the window bounds (`overflow_elements.is_empty()`)
//! - Zero raw debug/template text leaks (`debug_leak_texts.is_empty()`)
//! - Non-empty rendered widget tree (`total_elements >= 50`)

#![cfg(feature = "rune-ui")]

use std::sync::Arc;

use broomie_core::{CoreBackend, MockCoreBackend};
use broomie_gui::preview::{PREVIEW_SCENES, apply_scene_preset, audit_runtime_layout};
use broomie_gui::state::{DiskSubView, RecoverySubTab};
use broomie_gui::{GuiAdapter, GuiSection, MonitorSubView, SettingsTab, view_gui};
use rune::{Env, Runtime};

async fn build_rich_mock_state() -> broomie_gui::GuiState {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    for &section in &GuiSection::ALL {
        drop(adapter.refresh_section(&mut state, section).await);
    }
    for _ in 0..6 {
        drop(
            adapter
                .refresh_section(&mut state, GuiSection::Monitor)
                .await,
        );
    }
    state
}

fn assert_clean_layout(
    label: &str,
    state: broomie_gui::GuiState,
    viewport: (f32, f32),
    dark: bool,
) {
    let env = Env {
        system_dark: dark,
        scale: 1.0,
    };
    let mut rt = Runtime::new(state, view_gui, viewport, env);
    rt.frame(0.0);
    rt.frame(0.05);

    let report = audit_runtime_layout(&rt, viewport);
    assert!(
        report.total_elements >= 50,
        "[{label}] expected >= 50 elements, got {}",
        report.total_elements
    );
    assert_eq!(
        report.toolbar_count, 1,
        "[{label}] expected exactly 1 toolbar, got {}",
        report.toolbar_count
    );
    assert_eq!(
        report.empty_toolbars, 0,
        "[{label}] expected 0 empty toolbars, got {}",
        report.empty_toolbars
    );
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] horizontal overflow detected: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug text leak detected: {:#?}",
        report.debug_leak_texts
    );
}

#[tokio::test]
async fn all_14_preview_scenes_have_single_toolbar_and_zero_overflows() {
    let base = build_rich_mock_state().await;
    for scene in PREVIEW_SCENES {
        let mut st = base.clone();
        apply_scene_preset(&mut st, scene.id);
        assert_clean_layout(scene.id, st, scene.viewport, scene.dark);
    }
}

#[tokio::test]
async fn settings_all_5_tabs_and_key_subtabs_have_zero_overflows() {
    let base = build_rich_mock_state().await;

    for tab in SettingsTab::ALL {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "settings");
        st.settings_tab = tab;
        assert_clean_layout(&format!("settings-{tab:?}"), st, (1280.0, 820.0), true);
    }

    // Recovery dedicated CoW Vault tab
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "recovery");
        st.recovery.sub_tab = RecoverySubTab::Vault;
        assert_clean_layout("recovery-vault", st, (1280.0, 820.0), true);
    }

    // Monitor Processes & Bandwidth virtualized Table tab + all other Monitor tabs
    for sv in MonitorSubView::ALL {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "monitor");
        st.monitor_subview = sv;
        assert_clean_layout(&format!("monitor-{sv:?}"), st, (1280.0, 820.0), true);
    }

    // Disk Large & Old Files virtualized Table tab
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "disk");
        st.disk_subview = DiskSubView::LargeOld;
        assert_clean_layout("disk-large-old", st, (1280.0, 820.0), true);
    }
}

fn element_width(rt: &Runtime<broomie_gui::GuiState>, key: &str) -> f32 {
    rt.elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("expected element with key '{key}'"))
        .rect[2]
}

fn run_with_large_stack<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let builder = std::thread::Builder::new().stack_size(8 * 1024 * 1024);
    let Ok(handle) = builder.spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            panic!("build tokio runtime");
        };
        rt.block_on(f());
    }) else {
        panic!("spawn large-stack layout audit thread");
    };
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn settings_fills_available_width_across_viewports_and_hidpi_scale() {
    run_with_large_stack(|| async move {
        let base = build_rich_mock_state().await;

        let cases = [
            ("narrow-960", (960.0_f32, 620.0_f32), 1.0_f32),
            ("desktop-1280", (1280.0, 820.0), 1.0),
            ("macos-mbp16-2x", (1728.0, 1117.0), 2.0),
            ("wide-1920-2x", (1920.0, 1080.0), 2.0),
        ];

        for (case_name, viewport, scale) in cases {
            for tab in SettingsTab::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "settings");
                st.ui_mode = broomie_gui::GuiUiMode::Power;
                st.settings_tab = tab;

                let mut rt = Runtime::new(
                    st,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: true,
                        scale,
                    },
                );
                rt.frame(0.0);
                rt.frame(0.05);

                let report = audit_runtime_layout(&rt, viewport);
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{case_name}-{tab:?}] horizontal overflow detected: {:#?}",
                    report.overflow_elements
                );

                let scroll_w = element_width(&rt, "main-scroll");
                let settings_w = element_width(&rt, "view-settings");
                let tabs_w = element_width(&rt, "settings-tabs");
                // `main-scroll` applies `.px(20.0)` (40pt total horizontal padding).
                let expected_w = (scroll_w - 40.0).max(0.0);

                assert!(
                    (settings_w - expected_w).abs() <= 2.0,
                    "[{case_name}-{tab:?}] view-settings should fill available content width ({expected_w:.1}pt), got {settings_w:.1}pt (main-scroll={scroll_w:.1}pt)"
                );
                assert!(
                    (tabs_w - expected_w).abs() <= 2.0,
                    "[{case_name}-{tab:?}] settings-tabs should fill available content width ({expected_w:.1}pt), got {tabs_w:.1}pt"
                );

                let section_keys: &[&str] = match tab {
                    SettingsTab::Appearance => {
                        &["settings-appearance", "settings-appearance-prefs"]
                    }
                    SettingsTab::CleaningVault => &[
                        "settings-scanning",
                        "settings-protection-card",
                        "settings-vault-config",
                    ],
                    SettingsTab::SmartCareRules => &[
                        "settings-smart-care-policy",
                        "settings-agents-radar",
                        "settings-virustotal",
                        "settings-rules-linter-card",
                    ],
                    SettingsTab::DaemonStartup => &[
                        "settings-autostart-box",
                        "settings-context-menus-box",
                        "settings-daemon-tray",
                        "settings-daemon-control",
                    ],
                    SettingsTab::Permissions => &[
                        "settings-permissions-overview",
                        "settings-permissions-required",
                        "settings-permissions-optional",
                    ],
                    SettingsTab::Datasets => &["settings-datasets-card"],
                    SettingsTab::SystemHelper => &[
                        "settings-system-helper-card",
                        "settings-helper-capabilities-card",
                    ],
                };
                for key in section_keys {
                    let card_w = element_width(&rt, key);
                    assert!(
                        (card_w - expected_w).abs() <= 2.0,
                        "[{case_name}-{tab:?}] {key} should fill available content width ({expected_w:.1}pt), got {card_w:.1}pt"
                    );
                }
            }
        }

        // Verify Settings matches full-width sections like Cleaner on a wide macOS display.
        let wide_viewport = (1728.0_f32, 1117.0_f32);
        let mut cleaner_st = base.clone();
        apply_scene_preset(&mut cleaner_st, "cleaner");
        let mut cleaner_rt = Runtime::new(
            cleaner_st,
            view_gui,
            wide_viewport,
            Env {
                system_dark: true,
                scale: 2.0,
            },
        );
        cleaner_rt.frame(0.0);
        cleaner_rt.frame(0.05);
        let cleaner_w = element_width(&cleaner_rt, "view-cleaner");

        let mut settings_st = base.clone();
        apply_scene_preset(&mut settings_st, "settings");
        let mut settings_rt = Runtime::new(
            settings_st,
            view_gui,
            wide_viewport,
            Env {
                system_dark: true,
                scale: 2.0,
            },
        );
        settings_rt.frame(0.0);
        settings_rt.frame(0.05);
        let settings_w = element_width(&settings_rt, "view-settings");
        assert!(
            settings_w > 1200.0 && (settings_w - cleaner_w).abs() <= 2.0,
            "wide macOS view-settings ({settings_w:.1}pt) should match view-cleaner ({cleaner_w:.1}pt) instead of capping at half-width"
        );

        // Verify dirty/Vietnamese state and collapsed sidebar expand cleanly with zero overflow.
        for (name, viewport) in [
            ("narrow-vi-dirty", (960.0_f32, 620.0_f32)),
            ("wide-vi-collapsed", (1728.0_f32, 1117.0_f32)),
        ] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "settings");
            st.settings_dirty = true;
            st.settings_draft.lang = broomie_core::Language::Vi;
            st.widgets.sidebar_pane.set_open(false);
            let mut rt = Runtime::new(
                st,
                view_gui,
                viewport,
                Env {
                    system_dark: false,
                    scale: 2.0,
                },
            );
            rt.frame(0.0);
            rt.frame(0.05);
            rt.settle_all();
            rt.frame(0.0);
            let report = audit_runtime_layout(&rt, viewport);
            assert!(
                report.overflow_elements.is_empty(),
                "[{name}] horizontal overflow detected: {:#?}",
                report.overflow_elements
            );
            let scroll_w = element_width(&rt, "main-scroll");
            let settings_w = element_width(&rt, "view-settings");
            let expected_w = (scroll_w - 40.0).max(0.0);
            assert!(
                (settings_w - expected_w).abs() <= 2.0,
                "[{name}] expected {expected_w:.1}pt, got {settings_w:.1}pt"
            );
        }

        // Verify Settings -> Permissions tab renders cleanly in EN & VI on macOS profile across narrow and wide viewports.
        for (name, viewport, lang, dark) in [
            (
                "perm-narrow-en",
                (960.0_f32, 620.0_f32),
                broomie_core::Language::En,
                true,
            ),
            (
                "perm-narrow-vi",
                (960.0_f32, 620.0_f32),
                broomie_core::Language::Vi,
                false,
            ),
            (
                "perm-wide-vi",
                (1728.0_f32, 1117.0_f32),
                broomie_core::Language::Vi,
                true,
            ),
        ] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "settings");
            st.profile.os = broomie_core::platform::OsKind::MacOs {
                version: "27.2".to_string(),
            };
            st.sync_permissions_baseline();
            st.settings_tab = SettingsTab::Permissions;
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            st.permissions_snapshot.last_action_note = Some(
                "Prompted folder access and opened System Settings -> Full Disk Access."
                    .to_string(),
            );
            let mut rt = Runtime::new(
                st,
                view_gui,
                viewport,
                Env {
                    system_dark: dark,
                    scale: 2.0,
                },
            );
            rt.frame(0.0);
            rt.frame(0.05);
            let report = audit_runtime_layout(&rt, viewport);
            assert!(
                report.overflow_elements.is_empty(),
                "[{name}] horizontal overflow detected: {:#?}",
                report.overflow_elements
            );
            assert!(
                rt.find("settings-permissions-grant-all-btn").is_some(),
                "[{name}] missing Grant All button"
            );
            for id in broomie_gui::PermissionId::ALL {
                let key = format!("settings-perm-grant-{}", id.key_slug());
                assert!(rt.find(&key).is_some(), "[{name}] missing {key}");
            }
        }
    });
}

#[tokio::test]
async fn error_logs_full_width_and_detail_modal_have_zero_overflows() {
    let base = build_rich_mock_state().await;

    for (case_name, viewport, dark, scale) in [
        ("logs-narrow-960", (960.0_f32, 620.0_f32), true, 1.0_f32),
        ("logs-desktop-1280", (1280.0, 820.0), true, 1.0),
        ("logs-wide-1728-light", (1728.0, 1117.0), false, 2.0),
    ] {
        // 1. Full-width list without right-hand inspector pane
        let mut st = base.clone();
        apply_scene_preset(&mut st, "logs");
        st.log_detail_modal_open = false;
        let mut rt = Runtime::new(
            st,
            view_gui,
            viewport,
            Env {
                system_dark: dark,
                scale,
            },
        );
        rt.frame(0.0);
        rt.frame(0.05);

        let report = audit_runtime_layout(&rt, viewport);
        assert!(
            report.overflow_elements.is_empty(),
            "[{case_name}-list] horizontal overflow detected: {:#?}",
            report.overflow_elements
        );
        assert!(
            rt.find("right-inspector-pane").is_none(),
            "[{case_name}-list] logs should not open cramped side inspector"
        );
        let scroll_w = element_width(&rt, "main-scroll");
        let logs_w = element_width(&rt, "view-logs");
        let expected_w = (scroll_w - 40.0).max(0.0);
        assert!(
            (logs_w - expected_w).abs() <= 2.0,
            "[{case_name}-list] view-logs ({logs_w:.1}pt) should fill main-scroll ({expected_w:.1}pt)"
        );

        // 2. Open spacious Detail Modal with long detail payload
        let mut modal_st = base.clone();
        apply_scene_preset(&mut modal_st, "logs");
        if let Some(first) = modal_st.diagnostic_logs.first_mut() {
            first.detail = Some(
                "module=broomie_core::safety\nfeature=Cleaner -> CleanItems\npath=/Users/dev/Library/Caches/com.brave.Browser/org.sparkle-project.Sparkle/PersistentDownloads/BJfVLdLVK/Brave Browser 200.62/\nbackend=Daemon".to_string(),
            );
        }
        modal_st.open_log_detail_modal();
        let mut modal_rt = Runtime::new(
            modal_st,
            view_gui,
            viewport,
            Env {
                system_dark: dark,
                scale,
            },
        );
        modal_rt.frame(0.0);
        modal_rt.frame(0.05);
        modal_rt.settle_all();
        modal_rt.frame(0.0);

        let modal_report = audit_runtime_layout(&modal_rt, viewport);
        assert!(
            modal_report.overflow_elements.is_empty(),
            "[{case_name}-modal] horizontal overflow detected: {:#?}",
            modal_report.overflow_elements
        );
        let modal_w = element_width(&modal_rt, "log-detail-dialog");
        assert!(
            modal_w >= 700.0,
            "[{case_name}-modal] expected spacious modal width >= 700pt, got {modal_w:.1}pt"
        );
        assert!(modal_rt.find("log-detail-panel").is_some());
        assert!(modal_rt.find("log-bug-report-preview").is_some());
        assert!(modal_rt.find("log-copy-bug-report-btn").is_some());
        assert!(modal_rt.find("log-detail-close-btn").is_some());
    }
}

#[tokio::test]
async fn settings_permissions_tab_grant_all_individual_grant_and_refresh() {
    let mut state = build_rich_mock_state().await;
    apply_scene_preset(&mut state, "settings");
    state.profile.os = broomie_core::platform::OsKind::MacOs {
        version: "27.2".to_string(),
    };
    state.profile.privilege = broomie_core::platform::PrivilegeLevel::User;
    state.profile.elevation_tools = vec![
        broomie_core::platform::ElevationTool::Osascript,
        broomie_core::platform::ElevationTool::Sudo,
    ];
    state.sync_permissions_baseline();

    let mut rt = Runtime::new(
        state,
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 2.0,
        },
    );
    rt.frame(0.0);
    rt.frame(0.05);

    // Switch to Settings -> Permissions tab (`settings-tabs-tab-4`).
    let (tx, ty) = rt
        .find("settings-tabs-tab-4")
        .expect("Permissions tab button");
    rt.pointer_down(tx, ty);
    rt.pointer_up(tx, ty);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(rt.state.settings_tab, SettingsTab::Permissions);
    assert!(!rt.state.permissions_snapshot.folders_probed);

    // Individual Grant on User Folders updates status & folders_probed.
    let (fx, fy) = rt
        .find("settings-perm-grant-user-folders")
        .expect("User Folders Grant button");
    rt.pointer_down(fx, fy);
    rt.pointer_up(fx, fy);
    rt.frame(0.0);
    assert!(rt.state.permissions_snapshot.folders_probed);
    assert_eq!(
        rt.state
            .permissions_snapshot
            .entry(broomie_gui::PermissionId::UserFolders)
            .map(|e| e.status),
        Some(broomie_gui::PermissionStatus::Granted)
    );

    // Grant All updates status note cleanly.
    let (gx, gy) = rt
        .find("settings-permissions-grant-all-btn")
        .expect("Grant All button");
    rt.pointer_down(gx, gy);
    rt.pointer_up(gx, gy);
    rt.frame(0.0);
    assert!(
        rt.state
            .permissions_snapshot
            .last_action_note
            .as_deref()
            .is_some_and(|n| !n.is_empty())
    );
    assert!(rt.find("settings-permissions-action-note").is_some());

    let scroll_to_key = |rt: &mut Runtime<broomie_gui::GuiState>, key: &str| -> (f32, f32) {
        for _ in 0..10 {
            let Some((_, y)) = rt.find(key) else {
                break;
            };
            if (40.0..=760.0).contains(&y) {
                break;
            }
            if let Some((sx, sy)) = rt.find("main-scroll") {
                let delta = if y > 760.0 { -240.0 } else { 240.0 };
                rt.wheel(sx, sy, delta);
                rt.settle_all();
                rt.frame(0.0);
            } else {
                break;
            }
        }
        rt.find(key)
            .unwrap_or_else(|| panic!("missing key `{key}`"))
    };

    // Individual Grant on Touch ID opens Confirm Modal first (matching live dispatch),
    // and confirming opens Broomie's Touch ID elevation prompt.
    let (tidx, tidy) = scroll_to_key(&mut rt, "settings-perm-grant-touchid-sudo");
    rt.pointer_down(tidx, tidy);
    rt.pointer_up(tidx, tidy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(broomie_gui::GuiConfirmAction::SetTouchId {
            enabled: true,
            dry_run: false
        })
    ));
    let (cfx, cfy) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
    rt.pointer_down(cfx, cfy);
    rt.pointer_up(cfx, cfy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.elevation_prompt.as_ref().map(|p| &p.target),
        Some(broomie_gui::state::ElevationTarget::TouchId {
            enabled: true,
            dry_run: false
        })
    ));
    let (ecx, ecy) = rt.find("elevation-cancel").expect("elevation-cancel");
    rt.pointer_down(ecx, ecy);
    rt.pointer_up(ecx, ecy);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.state.elevation_prompt.is_none());

    // Refresh updates readiness note cleanly.
    let (rx, ry) = scroll_to_key(&mut rt, "settings-permissions-refresh-btn");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(
        rt.state
            .permissions_snapshot
            .last_action_note
            .as_deref()
            .is_some_and(|n| n.contains("Refreshed"))
    );
}

#[tokio::test]
async fn recovery_trash_permission_notice_renders_actionable_banner_without_overflow() {
    use std::path::PathBuf;

    use broomie_core::recovery::{AuditUndoSession, MACOS_TRASH_FDA_HINT, TrashPermissionNotice};

    let base = build_rich_mock_state().await;

    for (name, viewport, lang, dark) in [
        (
            "trash-fda-narrow-en",
            (960.0_f32, 620.0_f32),
            broomie_core::Language::En,
            true,
        ),
        (
            "trash-fda-desktop-vi",
            (1280.0_f32, 820.0_f32),
            broomie_core::Language::Vi,
            false,
        ),
    ] {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "recovery");
        st.recovery.sub_tab = RecoverySubTab::TrashUndo;
        st.profile.os = broomie_core::platform::OsKind::MacOs {
            version: "27.2".to_string(),
        };
        st.config.lang = lang;
        st.recovery.trash_items.clear();
        st.recovery.audit_undo_sessions = vec![AuditUndoSession {
            session_id: "sess-1".to_string(),
            cleaner_ids: vec!["system.downloads".to_string()],
            timestamp: chrono::Utc::now(),
            matched_items: Vec::new(),
            unmatched_paths: vec!["/Users/alice/Downloads/pkg.dmg".to_string()],
            total_bytes: 0,
        }];
        st.recovery.trash_permission_notices = vec![TrashPermissionNotice {
            path: PathBuf::from("/Users/alice/.Trash"),
            hint: MACOS_TRASH_FDA_HINT.to_string(),
        }];

        let mut rt = Runtime::new(
            st,
            view_gui,
            viewport,
            Env {
                system_dark: dark,
                scale: 2.0,
            },
        );
        rt.frame(0.0);
        rt.frame(0.05);

        let report = audit_runtime_layout(&rt, viewport);
        assert!(
            report.overflow_elements.is_empty(),
            "[{name}] horizontal overflow detected: {:#?}",
            report.overflow_elements
        );
        assert!(
            rt.find("recovery-trash-permission-banner").is_some(),
            "[{name}] missing permission banner"
        );
        assert!(
            rt.find("recovery-trash-grant-fda-btn").is_some(),
            "[{name}] missing Open Full Disk Access Settings button"
        );
        assert!(
            rt.find("recovery-trash-permission-refresh-btn").is_some(),
            "[{name}] missing Refresh button in permission banner"
        );
        assert!(
            rt.find("recovery-undo-session-0").is_some(),
            "[{name}] audit undo session should still render"
        );
        assert!(
            rt.find("recovery-trash-empty").is_some(),
            "[{name}] missing empty state"
        );
    }
}

#[tokio::test]
async fn cleaner_post_clean_banner_and_row_outcomes_render_without_overflow() {
    use std::path::PathBuf;

    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::{
        CleanItemOutcome, CleanSummary, CoreEvent, DeletionMode, ScanProfile, ScanSummary,
    };

    fn mk_item(id: &str, label: &str) -> CleanItem {
        CleanItem {
            id: id.to_string(),
            cleaner_id: "system.cache".to_string(),
            label: label.to_string(),
            path: PathBuf::from(format!("/tmp/{id}")),
            allowed_root: Some(PathBuf::from("/tmp")),
            size_bytes: 4096,
            file_count: 2,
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
        }
    }

    let base = build_rich_mock_state().await;

    for (name, viewport, lang, dark) in [
        (
            "cleaner-post-clean-narrow-en",
            (960.0_f32, 620.0_f32),
            broomie_core::Language::En,
            true,
        ),
        (
            "cleaner-post-clean-desktop-vi",
            (1280.0_f32, 820.0_f32),
            broomie_core::Language::Vi,
            false,
        ),
    ] {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "cleaner");
        st.config.lang = lang;
        st.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![
                mk_item("ok-1", "Cleaned Browser Cache"),
                mk_item("skip-1", "Safari Active Cache"),
                mk_item("fail-1", "Protected System Cache"),
            ],
            total_bytes: 12288,
            selected_bytes: 12288,
            duration_ms: 5,
        }));
        st.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "clean-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 4096,
            succeeded_count: 1,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "ok-1".to_string(),
                    path: PathBuf::from("/tmp/ok-1"),
                    size_bytes: 4096,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "skip-1".to_string(),
                    path: PathBuf::from("/tmp/skip-1"),
                    size_bytes: 4096,
                    outcome: "Skipped".to_string(),
                    error: Some("Locked by running Safari".to_string()),
                },
                CleanItemOutcome {
                    item_id: "fail-1".to_string(),
                    path: PathBuf::from("/tmp/fail-1"),
                    size_bytes: 4096,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
            ],
        }));

        let mut rt = Runtime::new(
            st,
            view_gui,
            viewport,
            Env {
                system_dark: dark,
                scale: 2.0,
            },
        );
        rt.frame(0.0);
        rt.frame(0.05);

        let report = audit_runtime_layout(&rt, viewport);
        assert!(
            report.overflow_elements.is_empty(),
            "[{name}] horizontal overflow detected: {:#?}",
            report.overflow_elements
        );
        assert!(
            rt.find("cleaner-post-clean-banner").is_some(),
            "[{name}] missing post-clean banner"
        );
        assert!(
            rt.find("cleaner-item-outcome-0").is_some(),
            "[{name}] missing outcome badge on remaining item 0"
        );
        assert!(
            rt.find("cleaner-item-outcome-1").is_some(),
            "[{name}] missing outcome badge on remaining item 1"
        );
        assert_eq!(rt.state.cleaner_items().len(), 2);

        let (dx, dy) = rt
            .find("cleaner-dismiss-clean-banner-btn")
            .expect("dismiss clean banner button");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert!(
            rt.find("cleaner-post-clean-banner").is_none(),
            "[{name}] post-clean banner should dismiss cleanly"
        );

        // Fresh scan clears stale row outcomes and banner.
        rt.update(|s, _tx| {
            s.apply_event(CoreEvent::ScanCompleted(ScanSummary {
                profile: ScanProfile::Quick,
                items: vec![mk_item("skip-1", "Safari Active Cache")],
                total_bytes: 4096,
                selected_bytes: 4096,
                duration_ms: 3,
            }));
        });
        rt.frame(0.0);
        assert!(rt.find("cleaner-post-clean-banner").is_none());
        assert!(rt.find("cleaner-item-outcome-0").is_none());
    }
}

#[tokio::test]
async fn self_update_progress_applied_and_confirm_states_have_zero_overflows_en_vi() {
    use broomie_core::{
        Language, UpdateApplyResult, UpdateCheckResult, UpdateMethod, UpdateProgress, UpdateStage,
    };
    use broomie_gui::state::build_apply_update_confirm_modal;
    use std::path::PathBuf;

    let base = build_rich_mock_state().await;
    let release = UpdateCheckResult {
        current_version: "0.6.0".to_string(),
        latest_version: "0.7.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.7.0".to_string(),
        asset_name: Some("broomie-gui-aarch64-apple-darwin.tar.xz".to_string()),
        notes_excerpt: Some(
            "## What's Changed\n\n\
             - **feat**: Self-update `Broomie.app` via verified DMG with atomic rollback ([#123](https://github.com/era-oss/broomie/pull/123))\n\
             - *fix*: Live progress bar for `aarch64-apple-darwin`, `.AppImage`, and `.msi` packages\n\n\
             > Unsigned builds can run the command below if Gatekeeper prompts:\n\n\
             ```sh\n\
             xattr -dr com.apple.quarantine /Applications/Broomie.app\n\
             ```\n\n\
             ---\n\n\
             1. Automatic **SHA-256** verification before touching disk\n\
             2. Clean relaunch into the upgraded version"
                .to_string(),
        ),
        ..Default::default()
    };

    for lang in [Language::En, Language::Vi] {
        for viewport in [(1280.0, 820.0), (960.0, 620.0)] {
            // Downloading progress card.
            let mut st = base.clone();
            apply_scene_preset(&mut st, "update");
            st.config.lang = lang;
            st.section = GuiSection::Update;
            st.update_method = UpdateMethod::MacAppBundle;
            st.update_check = Some(release.clone());
            st.update_applying = true;
            st.update_progress = Some(UpdateProgress {
                stage: UpdateStage::Downloading,
                downloaded_bytes: 12 * 1024 * 1024,
                total_bytes: Some(48 * 1024 * 1024),
                detail: "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg".to_string(),
            });
            assert_clean_layout(
                &format!("self-update-progress-{lang:?}-{}", viewport.0),
                st.clone(),
                viewport,
                true,
            );

            // Installed: success card with Restart Now.
            st.update_applying = false;
            st.update_progress = None;
            st.last_update_apply = Some(UpdateApplyResult {
                previous_version: "0.6.0".to_string(),
                new_version: "0.7.0".to_string(),
                binary_path: PathBuf::from("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
                sha256_verified: "ab".repeat(32),
                backup_path: None,
                method: UpdateMethod::MacAppBundle,
                restart_required: true,
                relaunch_path: Some(PathBuf::from("/Applications/Broomie.app")),
                pending_installer: None,
                ..Default::default()
            });
            assert_clean_layout(
                &format!("self-update-applied-{lang:?}-{}", viewport.0),
                st.clone(),
                viewport,
                false,
            );

            // Confirmation dialog.
            st.last_update_apply = None;
            st.confirm_modal = Some(build_apply_update_confirm_modal(
                lang,
                &release,
                UpdateMethod::MacAppBundle,
            ));
            assert_clean_layout(
                &format!("self-update-confirm-{lang:?}-{}", viewport.0),
                st,
                viewport,
                true,
            );
        }
    }
}

#[tokio::test]
async fn sidebar_storage_recovery_split_has_zero_overflows_and_fits_960x620() {
    use broomie_core::Language;

    let base = build_rich_mock_state().await;

    for (case_name, viewport, scale) in [
        ("narrow-960", (960.0_f32, 620.0_f32), 1.0_f32),
        ("desktop-1280", (1280.0, 820.0), 1.0),
        ("wide-1728-2x", (1728.0, 1117.0), 2.0),
    ] {
        for lang in [Language::En, Language::Vi] {
            for (scene_id, section) in [
                ("disk", GuiSection::Disk),
                ("recovery", GuiSection::Recovery),
                ("apps", GuiSection::AppsStartup),
                ("optimize", GuiSection::Optimize),
            ] {
                for sidebar_open in [true, false] {
                    let mut st = base.clone();
                    apply_scene_preset(&mut st, scene_id);
                    st.config.lang = lang;
                    st.settings_draft.lang = lang;
                    st.section = section;
                    st.widgets.sidebar_pane.set_open(sidebar_open);

                    let mut rt = Runtime::new(
                        st,
                        view_gui,
                        viewport,
                        Env {
                            system_dark: true,
                            scale,
                        },
                    );
                    rt.frame(0.0);
                    rt.frame(0.05);
                    rt.settle_all();
                    rt.frame(0.0);

                    let tag = format!(
                        "{case_name}-{lang:?}-{scene_id}-sidebar_{}",
                        if sidebar_open { "open" } else { "collapsed" }
                    );
                    let report = audit_runtime_layout(&rt, viewport);
                    assert_eq!(report.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                    assert_eq!(
                        report.empty_toolbars, 0,
                        "[{tag}] expected 0 empty toolbars"
                    );
                    assert!(
                        report.overflow_elements.is_empty(),
                        "[{tag}] horizontal overflow detected: {:#?}",
                        report.overflow_elements
                    );
                    assert!(
                        report.debug_leak_texts.is_empty(),
                        "[{tag}] debug leak texts: {:#?}",
                        report.debug_leak_texts
                    );
                    assert!(
                        rt.find("hub-section-tabs").is_none(),
                        "[{tag}] redundant hub-section-tabs must not render on {scene_id}"
                    );

                    if sidebar_open {
                        let els = rt.elements();
                        let scroll_rect = els
                            .iter()
                            .find(|e| e.key.as_deref() == Some("sidebar-scroll"))
                            .expect("sidebar-scroll")
                            .rect;
                        for &nav_section in &[
                            GuiSection::Dashboard,
                            GuiSection::Cleaner,
                            GuiSection::DevCaches,
                            GuiSection::Disk,
                            GuiSection::AppsStartup,
                            GuiSection::Optimize,
                            GuiSection::Recovery,
                            GuiSection::Monitor,
                            GuiSection::Agents,
                            GuiSection::JunkRadar,
                            GuiSection::Settings,
                            GuiSection::Update,
                            GuiSection::About,
                        ] {
                            let key = nav_section.nav_key();
                            let row = els
                                .iter()
                                .find(|e| e.key.as_deref() == Some(key))
                                .unwrap_or_else(|| panic!("[{tag}] missing {key}"));
                            assert!(
                                row.rect[0] >= scroll_rect[0] - 1.0
                                    && row.rect[0] + row.rect[2]
                                        <= scroll_rect[0] + scroll_rect[2] + 1.0,
                                "[{tag}] sidebar row {key} ({:?}) horizontally overflows sidebar-scroll ({:?})",
                                row.rect,
                                scroll_rect
                            );
                            if viewport.1 >= 800.0 {
                                assert!(
                                    row.rect[1] >= scroll_rect[1] - 1.0
                                        && row.rect[1] + row.rect[3]
                                            <= scroll_rect[1] + scroll_rect[3] + 1.0,
                                    "[{tag}] sidebar row {key} ({:?}) clipped or overflows sidebar-scroll ({:?})",
                                    row.rect,
                                    scroll_rect
                                );
                            }
                        }
                        for footer_key in ["sidebar-status-footer", "nav-logs", "runtime-mode-pill"]
                        {
                            let el = els
                                .iter()
                                .find(|e| e.key.as_deref() == Some(footer_key))
                                .unwrap_or_else(|| panic!("[{tag}] missing {footer_key}"));
                            assert!(
                                el.rect[1] >= 0.0 && el.rect[1] + el.rect[3] <= viewport.1 + 1.0,
                                "[{tag}] pinned footer {footer_key} ({:?}) clipped at viewport {:?}",
                                el.rect,
                                viewport
                            );
                            assert!(
                                el.rect[1] >= scroll_rect[1] + scroll_rect[3] - 1.0,
                                "[{tag}] pinned footer {footer_key} ({:?}) overlaps sidebar-scroll ({:?})",
                                el.rect,
                                scroll_rect
                            );
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn space_lens_staging_and_collector_basket_render_visibly_with_zero_overflows() {
    use broomie_core::{Language, ThemeKind};

    let base = build_rich_mock_state().await;
    let viewports = [
        ("narrow-960", (960.0_f32, 620.0_f32), 1.0_f32),
        ("desktop-1280", (1280.0, 820.0), 1.0),
        ("macos-mbp16-2x", (1728.0, 1117.0), 2.0),
    ];

    for (vp_name, viewport, scale) in viewports {
        for lang in [Language::En, Language::Vi] {
            for dark in [true, false] {
                for populated in [false, true] {
                    for subview in [DiskSubView::SpaceLens, DiskSubView::Basket] {
                        let mut st = base.clone();
                        apply_scene_preset(&mut st, "disk");
                        st.section = GuiSection::Disk;
                        st.disk_subview = subview;
                        st.config.lang = lang;
                        st.settings_draft.lang = lang;
                        st.config.theme = ThemeKind::Adaptive;
                        st.settings_draft.theme = ThemeKind::Adaptive;
                        if populated {
                            st.add_to_collector_basket(
                                std::path::PathBuf::from("/Users/test/Projects/HeavyBuild"),
                                2_400_000_000,
                                true,
                            );
                            st.add_to_collector_basket(
                                std::path::PathBuf::from("/Users/test/Downloads/archive.tar.gz"),
                                850_000_000,
                                false,
                            );
                        }

                        let mut rt = Runtime::new(
                            st,
                            view_gui,
                            viewport,
                            Env {
                                system_dark: dark,
                                scale,
                            },
                        );
                        rt.frame(0.0);
                        rt.frame(0.05);
                        rt.settle_all();
                        rt.frame(0.0);

                        let tag =
                            format!("{vp_name}-{lang:?}-dark_{dark}-pop_{populated}-{subview:?}");
                        let report = audit_runtime_layout(&rt, viewport);
                        assert_eq!(report.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                        assert!(
                            report.overflow_elements.is_empty(),
                            "[{tag}] horizontal overflow detected: {:#?}",
                            report.overflow_elements
                        );
                        assert!(
                            report.debug_leak_texts.is_empty(),
                            "[{tag}] debug leak texts: {:#?}",
                            report.debug_leak_texts
                        );
                        assert!(
                            rt.find("disk-collector-basket-card").is_some(),
                            "[{tag}] Collector Basket card must always render visibly"
                        );
                        let card_rect = rt
                            .elements()
                            .into_iter()
                            .find(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
                            .expect("disk-collector-basket-card")
                            .rect;
                        assert!(
                            card_rect[2] > 100.0 && card_rect[3] >= 36.0,
                            "[{tag}] Collector Basket card collapsed: {card_rect:?}"
                        );

                        if subview == DiskSubView::Basket {
                            if populated {
                                assert!(rt.find("disk-basket-tab-item-0").is_some());
                                assert!(rt.find("disk-basket-tab-item-1").is_some());
                            } else {
                                assert!(rt.find("disk-basket-tab-empty").is_some());
                                assert!(rt.find("disk-basket-goto-lens-btn").is_some());
                            }
                        } else if populated {
                            assert!(rt.find("disk-basket-item-0").is_some());
                            assert!(rt.find("disk-basket-item-1").is_some());
                        } else {
                            assert!(rt.find("disk-basket-empty").is_some());
                        }
                    }
                }
            }
        }
    }
}

fn element_rect(rt: &Runtime<broomie_gui::GuiState>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("expected element with key '{key}'"))
        .rect
}

#[test]
fn dashboard_fills_available_width_across_viewports_themes_langs_and_sidebar_states() {
    run_with_large_stack(|| async move {
        use broomie_core::{Language, ThemeKind};

        let mut base = build_rich_mock_state().await;
        // Also populate SmartCareReport so scanned hero state is tested too.
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        drop(adapter.run_smart_care_scan(&mut base).await);

        let viewports = [
            ("narrow-960", (960.0_f32, 620.0_f32), 1.0_f32),
            ("desktop-1280", (1280.0, 820.0), 1.0),
            ("laptop-1440-2x", (1440.0, 900.0), 2.0),
            ("macos-mbp16-2x", (1728.0, 1117.0), 2.0),
            ("wide-1920-2x", (1920.0, 1080.0), 2.0),
        ];

        for (vp_name, viewport, scale) in viewports {
            for lang in [Language::En, Language::Vi] {
                for dark in [true, false] {
                    for sidebar_open in [true, false] {
                        let mut st = base.clone();
                        apply_scene_preset(&mut st, "dashboard-dark");
                        st.config.lang = lang;
                        st.settings_draft.lang = lang;
                        st.config.theme = ThemeKind::Adaptive;
                        st.settings_draft.theme = ThemeKind::Adaptive;
                        st.widgets.sidebar_pane.set_open(sidebar_open);

                        let mut rt = Runtime::new(
                            st,
                            view_gui,
                            viewport,
                            Env {
                                system_dark: dark,
                                scale,
                            },
                        );
                        rt.frame(0.0);
                        rt.frame(0.05);
                        rt.settle_all();
                        rt.frame(0.0);

                        let tag = format!(
                            "{vp_name}-{lang:?}-dark_{dark}-sb_{}",
                            if sidebar_open { "open" } else { "collapsed" }
                        );
                        let report = audit_runtime_layout(&rt, viewport);
                        assert_eq!(report.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                        assert_eq!(
                            report.empty_toolbars, 0,
                            "[{tag}] expected 0 empty toolbars"
                        );
                        assert!(
                            report.overflow_elements.is_empty(),
                            "[{tag}] horizontal overflow detected: {:#?}",
                            report.overflow_elements
                        );
                        assert!(
                            report.debug_leak_texts.is_empty(),
                            "[{tag}] debug text leak detected: {:#?}",
                            report.debug_leak_texts
                        );
                        assert!(
                            rt.find("right-inspector-pane").is_none(),
                            "[{tag}] dashboard must not reserve an inspector pane"
                        );

                        let scroll_w = element_width(&rt, "main-scroll");
                        let expected_w = (scroll_w - 40.0).max(0.0);
                        let dash_w = element_width(&rt, "view-dashboard");
                        assert!(
                            (dash_w - expected_w).abs() <= 2.0,
                            "[{tag}] view-dashboard ({dash_w:.1}pt) should fill 100% of available content width ({expected_w:.1}pt, main-scroll={scroll_w:.1}pt)"
                        );

                        for row_key in [
                            "dashboard-hero-row",
                            "dashboard-metrics",
                            "dashboard-overview-row",
                            "dashboard-bottom-row",
                        ] {
                            let rw = element_width(&rt, row_key);
                            assert!(
                                (rw - expected_w).abs() <= 2.0,
                                "[{tag}] {row_key} ({rw:.1}pt) should fill {expected_w:.1}pt"
                            );
                        }

                        if expected_w >= 760.0 {
                            for (left_k, right_k) in [
                                ("dashboard-health-card", "dashboard-smart-care-card"),
                                ("dashboard-storage-card", "dashboard-actions-card"),
                                ("dashboard-analytics-card", "dashboard-live-sparkline"),
                            ] {
                                let lr = element_rect(&rt, left_k);
                                let rr = element_rect(&rt, right_k);
                                assert!(
                                    (lr[2] - rr[2]).abs() <= 2.0 && lr[2] >= expected_w * 0.45,
                                    "[{tag}] {left_k} ({:.1}pt) and {right_k} ({:.1}pt) should split {expected_w:.1}pt evenly",
                                    lr[2],
                                    rr[2]
                                );
                                assert!(
                                    (lr[3] - rr[3]).abs() <= 2.0,
                                    "[{tag}] {left_k} (h={:.1}pt) and {right_k} (h={:.1}pt) should align heights",
                                    lr[3],
                                    rr[3]
                                );
                            }

                            let kpi_widths: Vec<f32> = [
                                "metric-reclaimable",
                                "metric-health",
                                "metric-agents",
                                "metric-cpu-ram",
                            ]
                            .into_iter()
                            .map(|k| element_width(&rt, k))
                            .collect();
                            let min_w = kpi_widths.iter().copied().fold(f32::INFINITY, f32::min);
                            let max_w = kpi_widths.iter().copied().fold(0.0_f32, f32::max);
                            assert!(
                                max_w - min_w <= 2.0,
                                "[{tag}] 4 KPI cards should have equal widths, got {kpi_widths:?}"
                            );
                        } else {
                            // Narrow 960x620 with sidebar open: hero cards stack cleanly full-width and KPIs form a 2x2 grid.
                            for card_key in [
                                "dashboard-health-card",
                                "dashboard-smart-care-card",
                                "dashboard-storage-card",
                                "dashboard-actions-card",
                            ] {
                                let cw = element_width(&rt, card_key);
                                assert!(
                                    (cw - expected_w).abs() <= 2.0,
                                    "[{tag}] stacked {card_key} ({cw:.1}pt) should fill {expected_w:.1}pt"
                                );
                            }
                            let kpi_rects: Vec<[f32; 4]> = [
                                "metric-reclaimable",
                                "metric-health",
                                "metric-agents",
                                "metric-cpu-ram",
                            ]
                            .into_iter()
                            .map(|k| element_rect(&rt, k))
                            .collect();
                            assert!(
                                (kpi_rects[0][2] - kpi_rects[1][2]).abs() <= 2.0
                                    && (kpi_rects[2][2] - kpi_rects[3][2]).abs() <= 2.0
                                    && (kpi_rects[0][1] - kpi_rects[1][1]).abs() <= 1.0
                                    && (kpi_rects[2][1] - kpi_rects[3][1]).abs() <= 1.0,
                                "[{tag}] narrow KPI tiles should form a balanced 2x2 grid: {kpi_rects:?}"
                            );
                        }

                        for btn_key in [
                            "dashboard-smart-care-apply-btn",
                            "dashboard-smart-care-scan-btn",
                            "dashboard-smart-care-preview-btn",
                            "dashboard-clean-safe-btn",
                            "dashboard-quick-jump-cleaner",
                            "dashboard-quick-jump-dev",
                            "dashboard-quick-jump-disk",
                            "dashboard-quick-jump-monitor",
                            "dashboard-quick-jump-agents",
                            "dashboard-quick-jump-optimize",
                        ] {
                            assert!(rt.find(btn_key).is_some(), "[{tag}] missing {btn_key}");
                        }
                    }
                }
            }
        }

        // Verify exact width parity between view-dashboard, view-settings, and view-cleaner on wide macOS / desktop screens.
        for wide_vp in [(1728.0_f32, 1117.0_f32), (1920.0_f32, 1080.0_f32)] {
            let mut dash_st = base.clone();
            apply_scene_preset(&mut dash_st, "dashboard-dark");
            let mut dash_rt = Runtime::new(dash_st, view_gui, wide_vp, Env::new(true, 2.0));
            dash_rt.frame(0.0);
            dash_rt.frame(0.05);
            let dash_w = element_width(&dash_rt, "view-dashboard");

            let mut settings_st = base.clone();
            apply_scene_preset(&mut settings_st, "settings");
            let mut settings_rt = Runtime::new(settings_st, view_gui, wide_vp, Env::new(true, 2.0));
            settings_rt.frame(0.0);
            settings_rt.frame(0.05);
            let settings_w = element_width(&settings_rt, "view-settings");

            let mut cleaner_st = base.clone();
            apply_scene_preset(&mut cleaner_st, "cleaner");
            let mut cleaner_rt = Runtime::new(cleaner_st, view_gui, wide_vp, Env::new(true, 2.0));
            cleaner_rt.frame(0.0);
            cleaner_rt.frame(0.05);
            let cleaner_w = element_width(&cleaner_rt, "view-cleaner");

            assert!(
                dash_w > 1200.0
                    && (dash_w - settings_w).abs() <= 2.0
                    && (dash_w - cleaner_w).abs() <= 2.0,
                "wide viewport {wide_vp:?} view-dashboard ({dash_w:.1}pt) must match view-settings ({settings_w:.1}pt) and view-cleaner ({cleaner_w:.1}pt)"
            );
        }

        // Verify clicking a Quick Jump tile navigates directly to its target section.
        let mut nav_st = base;
        apply_scene_preset(&mut nav_st, "dashboard-dark");
        let mut nav_rt = Runtime::new(nav_st, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        nav_rt.frame(0.0);
        nav_rt.frame(0.05);
        let (jx, jy) = nav_rt
            .find("dashboard-quick-jump-disk")
            .expect("dashboard-quick-jump-disk");
        nav_rt.pointer_down(jx, jy);
        nav_rt.pointer_up(jx, jy);
        nav_rt.frame(0.0);
        assert_eq!(nav_rt.state.section, GuiSection::Disk);
    });
}

#[tokio::test]
async fn global_drop_overlay_and_unified_empty_state_zero_overflow_at_960x620() {
    use broomie_core::Language;
    use broomie_gui::state::CleanerSubView;

    let base = build_rich_mock_state().await;
    let vp = (960.0_f32, 620.0_f32);

    // 1. Global drag-drop overlay (`drag_drop_hover == true`) must cover 0..960 without overflowing right.
    for (tag, lang, dark) in [
        ("drop-hover-960-dark-en", Language::En, true),
        ("drop-hover-960-light-vi", Language::Vi, false),
    ] {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "apps");
        st.config.lang = lang;
        st.settings_draft.lang = lang;
        st.drag_drop_hover = true;

        let mut rt = Runtime::new(st, view_gui, vp, Env::new(dark, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);

        let report = audit_runtime_layout(&rt, vp);
        assert_eq!(report.toolbar_count, 1, "[{tag}] toolbar_count");
        assert!(
            report.overflow_elements.is_empty(),
            "[{tag}] horizontal overflow detected: {:#?}",
            report.overflow_elements
        );
        assert!(
            report.debug_leak_texts.is_empty(),
            "[{tag}] debug leak detected: {:#?}",
            report.debug_leak_texts
        );
        let overlay = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("global-drop-overlay"))
            .unwrap_or_else(|| panic!("[{tag}] missing global-drop-overlay"));
        assert!(
            overlay.rect[0].abs() <= 1.0 && (overlay.rect[2] - vp.0).abs() <= 2.0,
            "[{tag}] expected overlay at x=0 w={}, got rect={:?}",
            vp.0,
            overlay.rect
        );
    }

    // 2. Unified empty state with long `privacy_domains.empty_hint` must wrap with zero overflow at 960x620.
    for (tag, lang, dark) in [
        ("empty-state-960-en", Language::En, true),
        ("empty-state-960-vi", Language::Vi, false),
    ] {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "cleaner");
        st.cleaner_subview = CleanerSubView::DomainPrivacy;
        st.browser_domains.clear();
        st.config.lang = lang;
        st.settings_draft.lang = lang;
        assert_clean_layout(tag, st, vp, dark);
    }
}

#[tokio::test]
async fn self_update_confirm_modal_is_opaque_bounded_and_scrollable_across_themes_and_viewports() {
    use broomie_core::{Language, ThemeKind, UpdateCheckResult, UpdateMethod};
    use broomie_gui::state::{GuiAction, build_apply_update_confirm_modal};
    use broomie_gui::widgets::GuiHost;

    let base = build_rich_mock_state().await;
    let long_notes = "\
## What's Changed in v0.9.0

### Highlights
- **feat**: Native GPU UI 2.0 across Dashboard, Cleanup, Storage, Recovery, Apps, and Settings ([#241](https://github.com/era-oss/broomie/pull/241))
- **feat**: One-click verified self-update for `Broomie.app` DMG, Linux `.AppImage`, and Windows `.msi` with automatic SHA-256 verification and atomic rollback ([#248](https://github.com/era-oss/broomie/pull/248))
- **feat**: 40+ coding agent harnesses monitored in real time with runaway CPU/RAM detection and safe orphan cleanup ([#252](https://github.com/era-oss/broomie/pull/252))
- **feat**: CoW Vault soft-delete with instant undo and zero-loss reflink deduplication

### Bug Fixes
- *fix*: Preserve `snake_case_identifiers` and nested bullet lists inside Markdown release notes
- *fix*: Prevent macOS `/private/var` symlink drift when matching active Git worktrees
- *fix*: Eliminate `ClearLogs` race condition between live ring buffer and persisted SQLite history
- *fix*: Improve Windows tray icon lifecycle and MSI sibling CLI packaging

> **Note**: On unsigned macOS builds, run the command below if Gatekeeper prompts on first launch:

```sh
xattr -dr com.apple.quarantine /Applications/Broomie.app
```

---

### Upgrade Checklist
1. Automatic **SHA-256** verification before touching existing application files
2. Atomic swap with backup preservation in case rollback is needed
3. Clean relaunch into the newly installed version
4. Existing configuration, schedules, and CoW Vault history remain untouched";

    let release = UpdateCheckResult {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-gui-v0.9.0-aarch64-apple-darwin.dmg".to_string()),
        notes_excerpt: Some(long_notes.to_string()),
        ..Default::default()
    };

    let cases = [
        (
            "dark-1280",
            ThemeKind::Adaptive,
            true,
            (1280.0_f32, 820.0_f32),
            0.60_f32,
        ),
        (
            "light-1280",
            ThemeKind::StudioLight,
            false,
            (1280.0, 820.0),
            0.40,
        ),
        (
            "catppuccin-960",
            ThemeKind::Catppuccin,
            true,
            (960.0, 620.0),
            0.60,
        ),
        (
            "high-contrast-960",
            ThemeKind::HighContrast,
            true,
            (960.0, 620.0),
            0.70,
        ),
        (
            "tight-960x480",
            ThemeKind::Adaptive,
            true,
            (960.0, 480.0),
            0.60,
        ),
    ];

    for (tag, theme, dark, vp, min_scrim_alpha) in cases {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "update");
        st.config.theme = theme;
        st.settings_draft.theme = theme;
        st.config.lang = Language::En;
        st.section = GuiSection::Update;
        st.update_method = UpdateMethod::MacAppBundle;
        st.update_check = Some(release.clone());
        st.confirm_modal = Some(build_apply_update_confirm_modal(
            Language::En,
            &release,
            UpdateMethod::MacAppBundle,
        ));

        let mut rt = Runtime::new(st, view_gui, vp, Env::new(dark, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let report = audit_runtime_layout(&rt, vp);
        assert!(
            report.overflow_elements.is_empty(),
            "[{tag}] horizontal overflow detected: {:#?}",
            report.overflow_elements
        );

        let els = rt.elements();
        let scrim = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-scrim"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-scrim"));
        let dialog = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-dialog"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-dialog"));
        let changelog = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-update-changelog"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-update-changelog"));
        let scroll = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-update-changelog-scroll"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-update-changelog-scroll"));
        let md = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-update-changelog-md"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-update-changelog-md"));
        let cancel_btn = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-cancel-btn"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-cancel-btn"));
        let exec_btn = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-execute-btn"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-execute-btn"));

        // 1. Opaque modal surface & properly dimmed backdrop scrim.
        assert!(
            scrim.fill.a >= min_scrim_alpha,
            "[{tag}] scrim alpha {:.2} < {min_scrim_alpha:.2}",
            scrim.fill.a
        );
        assert!(
            (dialog.fill.a - 1.0).abs() < f32::EPSILON && (dialog.opacity - 1.0).abs() < 0.01,
            "[{tag}] dialog must be fully opaque: fill.a={:.2} opacity={:.2}",
            dialog.fill.a,
            dialog.opacity
        );
        assert!(
            dialog.rect[1] >= -1.0 && dialog.rect[1] + dialog.rect[3] <= vp.1 + 1.0,
            "[{tag}] dialog {:?} must fit inside viewport {vp:?}",
            dialog.rect
        );

        // 2. Markdown content MUST live inside the clipping vertical scroll viewport (not as a sibling!).
        assert!(
            md.path.starts_with(&format!("{}/", scroll.path)),
            "[{tag}] markdown must be child of scroll viewport: md={} scroll={}",
            md.path,
            scroll.path
        );
        assert!(
            scroll.clips && scroll.scroll_axes == [false, true] && scroll.rect[3] >= 60.0,
            "[{tag}] scroll viewport must clip & scroll vertically with positive height: clips={} axes={:?} rect={:?}",
            scroll.clips,
            scroll.scroll_axes,
            scroll.rect
        );

        // 3. Visible changelog region must NEVER spill past its scroll viewport or dialog card.
        let scroll_bottom = scroll.rect[1] + scroll.rect[3];
        let changelog_bottom = changelog.rect[1] + changelog.rect[3];
        let dialog_bottom = dialog.rect[1] + dialog.rect[3];
        assert!(
            md.visible[1] + md.visible[3] <= scroll_bottom + 1.5,
            "[{tag}] visible markdown {:?} spilled past scroll viewport {:?}",
            md.visible,
            scroll.rect
        );
        assert!(
            changelog_bottom <= dialog_bottom + 1.0,
            "[{tag}] changelog card {:?} spilled past dialog {:?}",
            changelog.rect,
            dialog.rect
        );

        // 4. Footer actions must stay cleanly below the changelog and fully inside the dialog & viewport.
        for (btn_name, btn) in [("cancel", cancel_btn), ("execute", exec_btn)] {
            assert!(
                btn.rect[1] >= changelog_bottom - 1.0,
                "[{tag}] {btn_name} button {:?} overlapped changelog {:?}",
                btn.rect,
                changelog.rect
            );
            assert!(
                btn.rect[1] + btn.rect[3] <= dialog_bottom + 1.0
                    && btn.rect[1] + btn.rect[3] <= vp.1 + 1.0,
                "[{tag}] {btn_name} button {:?} pushed outside dialog {:?} / viewport {vp:?}",
                btn.rect,
                dialog.rect
            );
        }
    }

    // 5. Dynamic opening after frame 0 + mouse wheel scroll inside the changelog viewport.
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "update");
        st.section = GuiSection::Update;
        st.update_method = UpdateMethod::MacAppBundle;
        st.update_check = Some(release.clone());

        let mut rt = Runtime::new(st, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ApplyVerifiedUpdate));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let els_before = rt.elements();
        let dialog = els_before
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-dialog"))
            .unwrap_or_else(|| panic!("missing dynamically opened confirm-dialog"));
        assert!((dialog.opacity - 1.0).abs() < 0.01 && (dialog.fill.a - 1.0).abs() < f32::EPSILON);

        let scroll = els_before
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-update-changelog-scroll"))
            .unwrap_or_else(|| panic!("missing scroll viewport"));
        let scroll_prefix = format!("{}/", scroll.path);
        let last_before = els_before
            .iter()
            .find(|e| {
                e.path.starts_with(&scroll_prefix)
                    && e.text
                        .as_deref()
                        .is_some_and(|t| t.contains("Existing configuration"))
            })
            .unwrap_or_else(|| panic!("missing last changelog item inside modal scroll"));
        let y_before = last_before.rect[1];

        let cx = scroll.rect[0] + scroll.rect[2] * 0.5;
        let cy = scroll.rect[1] + scroll.rect[3] * 0.5;
        rt.wheel(cx, cy, -240.0);
        rt.settle_all();
        rt.frame(0.0);

        let els_after = rt.elements();
        let last_after = els_after
            .iter()
            .find(|e| {
                e.path.starts_with(&scroll_prefix)
                    && e.text
                        .as_deref()
                        .is_some_and(|t| t.contains("Existing configuration"))
            })
            .unwrap_or_else(|| panic!("missing last changelog item after scroll"));
        assert!(
            last_after.rect[1] < y_before - 20.0,
            "wheel scrolling changelog should move bottom item up: before={y_before:.1}, after={:.1}",
            last_after.rect[1]
        );
        assert!(
            last_after.visible[3] > 0.0,
            "scrolling down must reveal bottom changelog item: visible={:?}",
            last_after.visible
        );
    }
}

#[tokio::test]
async fn shared_modals_nest_scrollable_lists_inside_viewports_and_keep_footers_bounded() {
    use broomie_core::analyzer::{BasketItem, FileVisualCategory};
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::{DeletionMode, Language};
    use broomie_gui::state::{GuiConfirmAction, GuiConfirmModal};
    use std::path::PathBuf;

    let base = build_rich_mock_state().await;
    let vp = (960.0_f32, 620.0_f32);

    // 1. Command Palette: palette rows must sit inside the clipping scroll viewport.
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "dashboard-dark");
        st.command_palette.open = true;
        let mut rt = Runtime::new(st, view_gui, vp, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let els = rt.elements();
        let modal = els
            .iter()
            .find(|e| e.key.as_deref() == Some("command-palette-modal"))
            .unwrap_or_else(|| panic!("missing command-palette-modal"));
        let list = els
            .iter()
            .find(|e| e.key.as_deref() == Some("command-palette-list"))
            .unwrap_or_else(|| panic!("missing command-palette-list"));
        let row = els
            .iter()
            .find(|e| {
                e.key
                    .as_deref()
                    .is_some_and(|k| k.starts_with("palette-row-"))
            })
            .unwrap_or_else(|| panic!("missing palette-row-*"));
        assert!(
            row.path.starts_with(&format!("{}/", list.path)),
            "command palette row must be inside scroll viewport: row={} list={}",
            row.path,
            list.path
        );
        assert!(list.clips && list.scroll_axes == [false, true] && list.rect[3] >= 120.0);
        assert!(
            list.rect[1] + list.rect[3] <= modal.rect[1] + modal.rect[3] + 1.0,
            "command palette list {:?} spilled past modal {:?}",
            list.rect,
            modal.rect
        );
    }

    // 2. Collector Basket confirmation modal with 25 items: list clipped inside scroll viewport, footer inside dialog.
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "disk");
        let items: Vec<BasketItem> = (0..25)
            .map(|i| BasketItem {
                path: PathBuf::from(format!("/tmp/broomie-staged/item-{i:02}.bin")),
                size_bytes: 1024 * 1024 * (i as u64 + 1),
                is_dir: i % 3 == 0,
                category: FileVisualCategory::SystemOrCache,
            })
            .collect();
        st.confirm_modal = Some(GuiConfirmModal {
            title: "Clean Staged Collector Basket".to_string(),
            message: "Review staged items before moving to Trash.".to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: items.len(),
            total_bytes: items.iter().map(|i| i.size_bytes).sum(),
            mode: Some(DeletionMode::Trash),
            action: GuiConfirmAction::CleanCollectorBasket {
                items,
                mode: DeletionMode::Trash,
            },
        });

        let mut rt = Runtime::new(st, view_gui, vp, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let els = rt.elements();
        let dialog = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-dialog"))
            .unwrap_or_else(|| panic!("missing confirm-dialog"));
        let list = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-basket-items-list"))
            .unwrap_or_else(|| panic!("missing confirm-basket-items-list"));
        let item0 = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-basket-item-0"))
            .unwrap_or_else(|| panic!("missing confirm-basket-item-0"));
        let exec_btn = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-execute-btn"))
            .unwrap_or_else(|| panic!("missing confirm-execute-btn"));
        assert!(item0.path.starts_with(&format!("{}/", list.path)));
        assert!(list.clips && list.scroll_axes == [false, true] && list.rect[3] >= 80.0);
        assert!(exec_btn.rect[1] + exec_btn.rect[3] <= dialog.rect[1] + dialog.rect[3] + 1.0);
        assert!(dialog.rect[1] + dialog.rect[3] <= vp.1 + 1.0);
    }

    // 3. Dev Caches confirmation modal with 20 items: list clipped inside scroll viewport, footer inside dialog.
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "dev-caches");
        st.config.lang = Language::En;
        let items: Vec<CleanItem> = (0..20)
            .map(|i| CleanItem {
                id: format!("dev-{i}"),
                cleaner_id: "dev.cargo_target".to_string(),
                category: CleanerCategory::DevProject,
                label: format!("Cargo Target Cache #{i}"),
                path: PathBuf::from(format!("/tmp/projects/app-{i}/target")),
                allowed_root: Some(PathBuf::from("/tmp/projects")),
                size_bytes: 50 * 1024 * 1024,
                file_count: 12,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            })
            .collect();
        st.confirm_modal = Some(GuiConfirmModal {
            title: "Confirm Developer Cleanup".to_string(),
            message: "Clean selected developer build artifacts.".to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: items.len(),
            total_bytes: items.iter().map(|i| i.size_bytes).sum(),
            mode: Some(DeletionMode::Trash),
            action: GuiConfirmAction::CleanItems {
                section: GuiSection::DevCaches,
                items,
                mode: DeletionMode::Trash,
            },
        });

        let mut rt = Runtime::new(st, view_gui, vp, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let els = rt.elements();
        let dialog = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-dialog"))
            .unwrap_or_else(|| panic!("missing confirm-dialog"));
        let list = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-clean-items-list"))
            .unwrap_or_else(|| panic!("missing confirm-clean-items-list"));
        let item0 = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-dev-item-0"))
            .unwrap_or_else(|| panic!("missing confirm-dev-item-0"));
        let exec_btn = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-execute-btn"))
            .unwrap_or_else(|| panic!("missing confirm-execute-btn"));
        assert!(item0.path.starts_with(&format!("{}/", list.path)));
        assert!(list.clips && list.scroll_axes == [false, true] && list.rect[3] >= 80.0);
        assert!(exec_btn.rect[1] + exec_btn.rect[3] <= dialog.rect[1] + dialog.rect[3] + 1.0);
        assert!(dialog.rect[1] + dialog.rect[3] <= vp.1 + 1.0);
    }

    // 4. Jobs Drawer: scroll container clips & scrolls vertically inside bounded dialog.
    {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "dashboard-dark");
        st.jobs_drawer_open = true;
        let mut rt = Runtime::new(st, view_gui, vp, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let els = rt.elements();
        let dialog = els
            .iter()
            .find(|e| e.key.as_deref() == Some("jobs-drawer-dialog"))
            .unwrap_or_else(|| panic!("missing jobs-drawer-dialog"));
        let scroll = els
            .iter()
            .find(|e| e.key.as_deref() == Some("jobs-drawer-scroll"))
            .unwrap_or_else(|| panic!("missing jobs-drawer-scroll"));
        assert!(scroll.clips && scroll.scroll_axes == [false, true]);
        assert!(dialog.rect[1] + dialog.rect[3] <= vp.1 + 1.0);
    }
}

#[tokio::test]
async fn self_update_force_update_modals_and_bg_banner_have_zero_overflows_en_vi() {
    use broomie_core::{
        BackgroundJobInfo, BackgroundJobState, Language, UpdateCheckResult, UpdateMethod,
    };
    use broomie_gui::state::{
        RunningTaskInfo, TaskSlot, build_apply_update_confirm_modal_with_background,
    };

    let base = build_rich_mock_state().await;
    let release = UpdateCheckResult {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-gui-aarch64-apple-darwin.tar.xz".to_string()),
        notes_excerpt: Some(
            "## What's Changed\n\n\
             - **feat**: Force update when daemon or local scans are busy\n\
             - *fix*: Clean modal bounds on compact viewports\n\n\
             ```sh\n\
             broomie update --apply --force\n\
             ```"
            .to_string(),
        ),
        ..Default::default()
    };

    for lang in [Language::En, Language::Vi] {
        for viewport in [(960.0_f32, 620.0_f32), (960.0_f32, 480.0_f32)] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "update");
            st.config.lang = lang;
            st.section = GuiSection::Update;
            st.update_method = UpdateMethod::MacAppBundle;
            st.update_check = Some(release.clone());
            st.running_tasks.push(RunningTaskInfo {
                slot: TaskSlot::CleanerScan,
                label: "Smart Care scan".to_string(),
                detail: String::new(),
                total_steps: 1,
                completed_steps: 0,
                started_at_ms: 0,
                progress_fraction: None,
            });
            st.background_jobs.push(BackgroundJobInfo {
                job_id: "job-bg-1".to_string(),
                label: "Orphan scan".to_string(),
                state: BackgroundJobState::Running,
                started_at: chrono::Utc::now(),
                finished_at: None,
                event_count: 1,
                error: None,
                dedup_key: None,
            });
            let bg_items = st.active_background_work_for_update();

            // 1. Update view with background warning banner + Force Update button.
            assert_clean_layout(
                &format!(
                    "self-update-bg-banner-{lang:?}-{}x{}",
                    viewport.0, viewport.1
                ),
                st.clone(),
                viewport,
                true,
            );

            // 2. Normal Confirm Self-Update modal with bg warning banner & confirm-force-update-btn.
            let mut st_norm = st.clone();
            st_norm.confirm_modal = Some(build_apply_update_confirm_modal_with_background(
                lang,
                &release,
                UpdateMethod::MacAppBundle,
                &bg_items,
                false,
            ));
            let mut rt_norm = Runtime::new(st_norm, view_gui, viewport, Env::new(true, 1.0));
            rt_norm.frame(0.0);
            rt_norm.settle_all();
            rt_norm.frame(0.0);
            assert_update_modal_geometry(
                &format!("force-modal-blocked-{lang:?}-{}x{}", viewport.0, viewport.1),
                &rt_norm,
                viewport,
                lang,
                false,
            );

            // 3. Direct Force Update modal (EN & VI, 960x620 & 960x480).
            let mut st_force = st.clone();
            st_force.confirm_modal = Some(build_apply_update_confirm_modal_with_background(
                lang,
                &release,
                UpdateMethod::MacAppBundle,
                &bg_items,
                true,
            ));
            let mut rt_force = Runtime::new(st_force, view_gui, viewport, Env::new(true, 1.0));
            rt_force.frame(0.0);
            rt_force.settle_all();
            rt_force.frame(0.0);
            assert_update_modal_geometry(
                &format!(
                    "self-update-force-modal-{lang:?}-{}x{}",
                    viewport.0, viewport.1
                ),
                &rt_force,
                viewport,
                lang,
                true,
            );

            // 4. DaemonBusy runtime redirect Force Update modal.
            let mut st_busy = st;
            st_busy.confirm_modal = Some(broomie_gui::state::build_daemon_busy_force_update_modal(
                lang,
                Some(&release),
                UpdateMethod::MacAppBundle,
                &bg_items,
                "Daemon has 2 active job(s)",
            ));
            let mut rt_busy = Runtime::new(st_busy, view_gui, viewport, Env::new(true, 1.0));
            rt_busy.frame(0.0);
            rt_busy.settle_all();
            rt_busy.frame(0.0);
            assert_update_modal_geometry(
                &format!(
                    "self-update-daemon-busy-{lang:?}-{}x{}",
                    viewport.0, viewport.1
                ),
                &rt_busy,
                viewport,
                lang,
                true,
            );
        }
    }

    if let Ok(out_dir) = std::env::var("BROOMIE_UPDATE_MODAL_SNAP_DIR") {
        let out = std::path::PathBuf::from(out_dir);
        let snap_notes = "\
## What's Changed in v0.9.0

### Highlights
- **feat**: Native GPU UI 2.0 across Dashboard, Cleanup, Storage, Recovery, Apps, and Settings ([#241](https://github.com/era-oss/broomie/pull/241))
- **feat**: One-click verified self-update for `Broomie.app` DMG, Linux `.AppImage`, and Windows `.msi` with automatic SHA-256 verification and atomic rollback ([#248](https://github.com/era-oss/broomie/pull/248))
- **feat**: 40+ coding agent harnesses monitored in real time with runaway CPU/RAM detection and safe orphan cleanup ([#252](https://github.com/era-oss/broomie/pull/252))
- **feat**: CoW Vault soft-delete with instant undo and zero-loss reflink deduplication";
        let mut snap_release = release;
        snap_release.notes_excerpt = Some(snap_notes.to_string());

        let snap_cases = [
            (
                "confirm_update_force_1280x820_dark.png",
                broomie_core::ThemeKind::Adaptive,
                true,
                Language::En,
                (1280.0_f32, 820.0_f32),
                true,
                false,
            ),
            (
                "confirm_update_force_1280x820_light.png",
                broomie_core::ThemeKind::StudioLight,
                false,
                Language::En,
                (1280.0, 820.0),
                true,
                false,
            ),
            (
                "confirm_update_force_1280x820_vi_dark.png",
                broomie_core::ThemeKind::Adaptive,
                true,
                Language::Vi,
                (1280.0, 820.0),
                true,
                false,
            ),
            (
                "confirm_update_force_960x480_dark.png",
                broomie_core::ThemeKind::Adaptive,
                true,
                Language::En,
                (960.0, 480.0),
                true,
                false,
            ),
            (
                "confirm_update_bg_1280x820_dark.png",
                broomie_core::ThemeKind::Adaptive,
                true,
                Language::En,
                (1280.0, 820.0),
                false,
                false,
            ),
            (
                "confirm_update_daemon_busy_960x480_dark.png",
                broomie_core::ThemeKind::Adaptive,
                true,
                Language::En,
                (960.0, 480.0),
                true,
                true,
            ),
        ];

        for (file_name, theme, dark, lang, vp, force, daemon_busy) in snap_cases {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "update");
            st.config.theme = theme;
            st.settings_draft.theme = theme;
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            st.section = GuiSection::Update;
            st.update_method = UpdateMethod::MacAppBundle;
            st.update_check = Some(snap_release.clone());
            st.running_tasks.push(RunningTaskInfo {
                slot: TaskSlot::CleanerScan,
                label: "Smart Care scan".to_string(),
                detail: String::new(),
                total_steps: 1,
                completed_steps: 0,
                started_at_ms: 0,
                progress_fraction: None,
            });
            st.background_jobs.push(BackgroundJobInfo {
                job_id: "job-bg-1".to_string(),
                label: "Orphan scan".to_string(),
                state: BackgroundJobState::Running,
                started_at: chrono::Utc::now(),
                finished_at: None,
                event_count: 1,
                error: None,
                dedup_key: None,
            });
            let bg_items = st.active_background_work_for_update();
            st.confirm_modal = Some(if daemon_busy {
                broomie_gui::state::build_daemon_busy_force_update_modal(
                    lang,
                    Some(&snap_release),
                    UpdateMethod::MacAppBundle,
                    &bg_items,
                    "Daemon has 2 active job(s)",
                )
            } else {
                build_apply_update_confirm_modal_with_background(
                    lang,
                    &snap_release,
                    UpdateMethod::MacAppBundle,
                    &bg_items,
                    force,
                )
            });
            let mut rt = Runtime::new(st, view_gui, vp, Env::new(dark, 1.0));
            broomie_gui::preview::render_runtime_png_cpu(&mut rt, &out.join(file_name))
                .expect("render update modal snapshot");
            assert_update_modal_geometry(file_name, &rt, vp, lang, force);
        }
    }
}

fn assert_update_modal_geometry(
    tag: &str,
    rt: &Runtime<broomie_gui::GuiState>,
    viewport: (f32, f32),
    lang: broomie_core::Language,
    is_force: bool,
) {
    let rep = audit_runtime_layout(rt, viewport);
    assert!(
        rep.overflow_elements.is_empty(),
        "[{tag}] horizontal overflow: {:#?}",
        rep.overflow_elements
    );
    let els = rt.elements();
    let dialog = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-dialog"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-dialog"));
    let modal_scroll = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-modal-scroll"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-modal-scroll"));
    let changelog_scroll = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-update-changelog-scroll"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-update-changelog-scroll"));
    let summary_box = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-summary-box"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-summary-box"));
    let cancel_btn = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-cancel-btn"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-cancel-btn"));
    let exec_btn = els
        .iter()
        .find(|e| e.key.as_deref() == Some("confirm-execute-btn"))
        .unwrap_or_else(|| panic!("[{tag}] missing confirm-execute-btn"));

    // 1. Dialog stays bounded inside viewport and body scroll container clips vertically.
    let dialog_bottom = dialog.rect[1] + dialog.rect[3];
    assert!(
        dialog.rect[1] >= -1.0 && dialog_bottom <= viewport.1 + 1.0,
        "[{tag}] confirm-dialog {:?} spilled past viewport {viewport:?}",
        dialog.rect
    );
    assert!(
        modal_scroll.clips && modal_scroll.scroll_axes == [false, true],
        "[{tag}] confirm-modal-scroll must clip vertically: clips={} axes={:?}",
        modal_scroll.clips,
        modal_scroll.scroll_axes
    );

    // 2. Changelog scroll viewport must NEVER collapse to 0px.
    assert!(
        changelog_scroll.clips
            && changelog_scroll.scroll_axes == [false, true]
            && changelog_scroll.rect[3] >= 80.0,
        "[{tag}] confirm-update-changelog-scroll collapsed or failed to clip: rect={:?}",
        changelog_scroll.rect
    );

    // 3. Footer buttons must NEVER intersect confirm-modal-scroll or visible Items affected box.
    let modal_scroll_bottom = modal_scroll.rect[1] + modal_scroll.rect[3];
    let summary_vis_bottom = summary_box.visible[1] + summary_box.visible[3];
    let mut footer_btns: Vec<(&str, &rune::ElementInfo)> =
        vec![("cancel", cancel_btn), ("execute", exec_btn)];
    if !is_force {
        let force_btn = els
            .iter()
            .find(|e| e.key.as_deref() == Some("confirm-force-update-btn"))
            .unwrap_or_else(|| panic!("[{tag}] missing confirm-force-update-btn"));
        footer_btns.push(("force", force_btn));
    }
    for (name, btn) in footer_btns {
        assert!(
            btn.rect[1] >= modal_scroll_bottom - 1.0,
            "[{tag}] {name} button {:?} overlapped confirm-modal-scroll {:?}",
            btn.rect,
            modal_scroll.rect
        );
        if summary_box.visible[3] > 0.0 {
            assert!(
                summary_vis_bottom <= btn.rect[1] + 1.0,
                "[{tag}] visible confirm-summary-box {:?} collided with {name} button {:?}",
                summary_box.visible,
                btn.rect
            );
        }
        assert!(
            btn.rect[1] + btn.rect[3] <= dialog_bottom + 1.0
                && btn.rect[1] + btn.rect[3] <= viewport.1 + 1.0,
            "[{tag}] {name} button {:?} spilled past dialog {:?} / viewport {viewport:?}",
            btn.rect,
            dialog.rect
        );
    }

    // 4. No false file-destruction danger banner, no TUI [f] hint, and no duplicate force warning.
    let texts: Vec<&str> = els.iter().filter_map(|e| e.text.as_deref()).collect();
    let danger_banner = broomie_i18n::tr(lang, "delete_mode.danger_warning");
    assert!(
        !texts.iter().any(|t| t.contains(danger_banner)),
        "[{tag}] false file-destruction danger banner leaked into self-update modal"
    );
    assert!(
        !texts.iter().any(|t| t.contains("[f]")),
        "[{tag}] TUI-only [f] hint leaked into GUI modal"
    );
    let force_warn = broomie_i18n::tr(lang, "update.force_warning");
    let force_warn_hits = texts.iter().filter(|t| t.contains(force_warn)).count();
    if is_force {
        assert_eq!(
            force_warn_hits, 1,
            "[{tag}] expected update.force_warning exactly once, found {force_warn_hits}"
        );
    } else {
        assert_eq!(
            force_warn_hits, 0,
            "[{tag}] unexpected update.force_warning on non-force modal"
        );
    }
}

#[tokio::test]
async fn uninstaller_real_app_icons_audit_dark_and_studio_light() {
    use std::path::PathBuf;

    use broomie_core::ThemeKind;
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};
    use broomie_gui::preview::render_runtime_png_cpu;
    use broomie_gui::state::{AppSortBy, AppsSubView};

    let tmp = tempfile::tempdir().expect("tempdir");

    // Helper: create crisp multi-color fixture PNG/SVG/ICNS/ICO icons so tests work identically
    // on CI/macOS/Windows while preferring real host Linux icons when available.
    let write_png = |path: &std::path::Path, bg: [u8; 4], fg: [u8; 4]| {
        let mut img = image::RgbaImage::from_pixel(64, 64, image::Rgba(bg));
        for y in 16..48 {
            for x in 16..48 {
                let dx = x as i32 - 32;
                let dy = y as i32 - 32;
                if dx * dx + dy * dy <= 14 * 14 {
                    img.put_pixel(x, y, image::Rgba(fg));
                }
            }
        }
        let mut buf = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
            .expect("encode png");
        std::fs::write(path, &buf).expect("write png");
        buf
    };

    let fallback_png_1 = tmp.path().join("browser.png");
    write_png(&fallback_png_1, [37, 99, 235, 255], [255, 255, 255, 255]);
    let fallback_png_2 = tmp.path().join("terminal.png");
    write_png(&fallback_png_2, [24, 24, 27, 255], [56, 189, 248, 255]);

    let fallback_svg_1 = tmp.path().join("btop.svg");
    std::fs::write(
        &fallback_svg_1,
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="4" y="4" width="56" height="56" rx="14" fill="#ef4444"/><rect x="14" y="34" width="8" height="16" rx="2" fill="#fff"/><rect x="28" y="22" width="8" height="28" rx="2" fill="#fff"/><rect x="42" y="14" width="8" height="36" rx="2" fill="#fff"/></svg>"##,
    )
    .expect("write svg 1");

    let fallback_svg_2 = tmp.path().join("foot.svg");
    std::fs::write(
        &fallback_svg_2,
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="4" y="4" width="56" height="56" rx="14" fill="#10b981"/><path d="M18 22l12 10-12 10M34 42h12" stroke="#fff" stroke-width="5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>"##,
    )
    .expect("write svg 2");

    // macOS .icns fixture (PNG chunk `ic07`)
    let icns_png = write_png(
        &tmp.path().join("mac_inner.png"),
        [245, 158, 11, 255],
        [255, 255, 255, 255],
    );
    let icns_path = tmp.path().join("Raycast.icns");
    {
        let chunk_len = (8 + icns_png.len()) as u32;
        let total_len = 8 + chunk_len;
        let mut icns = Vec::with_capacity(total_len as usize);
        icns.extend_from_slice(b"icns");
        icns.extend_from_slice(&total_len.to_be_bytes());
        icns.extend_from_slice(b"ic07");
        icns.extend_from_slice(&chunk_len.to_be_bytes());
        icns.extend_from_slice(&icns_png);
        std::fs::write(&icns_path, icns).expect("write icns");
    }

    // Windows .ico fixture (PNG-backed ICO)
    let ico_png = write_png(
        &tmp.path().join("win_inner.png"),
        [139, 92, 246, 255],
        [255, 255, 255, 255],
    );
    let ico_path = tmp.path().join("PowerToys.ico");
    {
        let mut ico = Vec::with_capacity(22 + ico_png.len());
        ico.extend_from_slice(&0u16.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.push(64);
        ico.push(64);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(ico_png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&ico_png);
        std::fs::write(&ico_path, ico).expect("write ico");
    }

    let prefer_host = |host: &str, fallback: PathBuf| -> PathBuf {
        let p = PathBuf::from(host);
        if p.is_file() { p } else { fallback }
    };

    let chromium_icon = prefer_host(
        "/usr/share/icons/hicolor/64x64/apps/chromium.png",
        fallback_png_1,
    );
    let ghostty_icon = prefer_host(
        "/usr/share/icons/hicolor/128x128/apps/com.mitchellh.ghostty.png",
        fallback_png_2,
    );
    let btop_icon = prefer_host(
        "/usr/share/icons/hicolor/scalable/apps/btop.svg",
        fallback_svg_1,
    );
    let foot_icon = prefer_host(
        "/usr/share/icons/hicolor/scalable/apps/foot.svg",
        fallback_svg_2,
    );

    let apps = vec![
        InstalledApp {
            name: "Chromium".to_string(),
            identifier: "chromium".to_string(),
            version: Some("134.0.6998".to_string()),
            install_path: Some(PathBuf::from("/usr/share/applications/chromium.desktop")),
            estimated_size_bytes: Some(365 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_738_368_000, 0),
            source: AppSource::Pacman,
            icon_path: Some(chromium_icon),
        },
        InstalledApp {
            name: "Ghostty".to_string(),
            identifier: "com.mitchellh.ghostty".to_string(),
            version: Some("1.1.3".to_string()),
            install_path: Some(PathBuf::from(
                "/usr/share/applications/com.mitchellh.ghostty.desktop",
            )),
            estimated_size_bytes: Some(54 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_739_145_600, 0),
            source: AppSource::Other,
            icon_path: Some(ghostty_icon),
        },
        InstalledApp {
            name: "btop++".to_string(),
            identifier: "btop".to_string(),
            version: Some("1.4.0".to_string()),
            install_path: Some(PathBuf::from("/usr/share/applications/btop.desktop")),
            estimated_size_bytes: Some(4 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_736_899_200, 0),
            source: AppSource::Pacman,
            icon_path: Some(btop_icon),
        },
        InstalledApp {
            name: "Foot Terminal".to_string(),
            identifier: "foot".to_string(),
            version: Some("1.21.0".to_string()),
            install_path: Some(PathBuf::from("/usr/share/applications/foot.desktop")),
            estimated_size_bytes: Some(3 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_737_244_800, 0),
            source: AppSource::Pacman,
            icon_path: Some(foot_icon),
        },
        InstalledApp {
            name: "Raycast".to_string(),
            identifier: "com.raycast.macos".to_string(),
            version: Some("1.92.0".to_string()),
            install_path: Some(PathBuf::from("/Applications/Raycast.app")),
            estimated_size_bytes: Some(148 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_740_009_600, 0),
            source: AppSource::MacAppBundle,
            icon_path: Some(icns_path),
        },
        InstalledApp {
            name: "PowerToys".to_string(),
            identifier: "Microsoft.PowerToys".to_string(),
            version: Some("0.89.0".to_string()),
            install_path: Some(PathBuf::from(r"C:\Program Files\PowerToys")),
            estimated_size_bytes: Some(212 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_739_577_600, 0),
            source: AppSource::WindowsUninstall,
            icon_path: Some(ico_path),
        },
        InstalledApp {
            name: "Ripgrep CLI".to_string(),
            identifier: "ripgrep".to_string(),
            version: Some("14.1.1".to_string()),
            install_path: None,
            estimated_size_bytes: Some(5 * 1024 * 1024),
            installed_at: chrono::DateTime::from_timestamp(1_735_689_600, 0),
            source: AppSource::Pacman,
            icon_path: None,
        },
    ];

    let remnants = vec![
        AppRemnant {
            app_name: "Chromium".to_string(),
            path: PathBuf::from("/home/user/.cache/chromium/Default/Cache"),
            size_bytes: 184 * 1024 * 1024,
            kind: RemnantKind::Cache,
        },
        AppRemnant {
            app_name: "Chromium".to_string(),
            path: PathBuf::from("/home/user/.config/chromium"),
            size_bytes: 36 * 1024 * 1024,
            kind: RemnantKind::Config,
        },
    ];

    let base = build_rich_mock_state().await;
    let capture_dir = std::env::var_os("BROOMIE_CAPTURE_APP_ICONS_DIR").map(PathBuf::from);

    for (tag, theme_kind, dark, filename) in [
        (
            "apps-icons-dark",
            ThemeKind::Adaptive,
            true,
            "uninstaller_app_icons_dark.png",
        ),
        (
            "apps-icons-studio-light",
            ThemeKind::StudioLight,
            false,
            "uninstaller_app_icons_light.png",
        ),
    ] {
        let mut st = base.clone();
        st.section = GuiSection::AppsStartup;
        st.apps_subview = AppsSubView::Uninstaller;
        st.apps_sort_by = AppSortBy::Name;
        st.apps_sort_desc = false;
        st.config.theme = theme_kind;
        st.settings_draft.theme = theme_kind;
        st.installed_apps = apps.clone();
        st.app_remnants = remnants.clone();
        st.selected_app_id = Some("chromium".to_string());
        st.widgets.inspector_pane.set_open(true);
        st.widgets.app_icons.preload_sync(&st.installed_apps);

        let viewport = (1280.0, 820.0);
        let env = Env {
            system_dark: dark,
            scale: 1.0,
        };
        let mut rt = Runtime::new(st, view_gui, viewport, env);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.05);

        // Verify icons in both rows and detail inspector + monogram fallback for Ripgrep CLI.
        assert!(
            rt.find("inspector-app-icon").is_some(),
            "[{tag}] expected real icon in Right App Detail Inspector"
        );
        // Sorted by Name ascending: btop++(0), Chromium(1), Foot(2), Ghostty(3), PowerToys(4), Raycast(5), Ripgrep(6)
        for row_idx in 0..6 {
            assert!(
                rt.find(&format!("installed-app-icon-{row_idx}")).is_some(),
                "[{tag}] expected decoded icon in row {row_idx}"
            );
        }
        assert!(
            rt.find("installed-app-icon-6").is_none(),
            "[{tag}] expected Ripgrep CLI row to fall back to monogram"
        );
        assert!(
            rt.find("installed-app-avatar-6").is_some(),
            "[{tag}] expected monogram avatar for Ripgrep CLI"
        );

        let report = audit_runtime_layout(&rt, viewport);
        assert_eq!(report.toolbar_count, 1, "[{tag}] toolbar count");
        assert_eq!(report.empty_toolbars, 0, "[{tag}] empty toolbars");
        assert!(
            report.overflow_elements.is_empty(),
            "[{tag}] overflow elements: {:#?}",
            report.overflow_elements
        );
        assert!(
            report.debug_leak_texts.is_empty(),
            "[{tag}] debug leak texts: {:#?}",
            report.debug_leak_texts
        );

        if let Some(ref dir) = capture_dir {
            let out = dir.join(filename);
            let (w, h) = render_runtime_png_cpu(&mut rt, &out).expect("capture PNG");
            assert!(w >= 1280 && h >= 820, "[{tag}] unexpected PNG dims {w}x{h}");
        }
    }
}

#[tokio::test]
async fn settings_system_helper_tab_and_v12_views_audit_cleanly() {
    let base = build_rich_mock_state().await;

    for ui_mode in [
        broomie_gui::GuiUiMode::Standard,
        broomie_gui::GuiUiMode::Power,
    ] {
        let mut st = base.clone();
        apply_scene_preset(&mut st, "settings");
        st.ui_mode = ui_mode;
        st.settings_tab = SettingsTab::SystemHelper;
        let viewport = (1280.0, 820.0);
        let mut rt = Runtime::new(
            st.clone(),
            view_gui,
            viewport,
            Env {
                system_dark: true,
                scale: 1.0,
            },
        );
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("settings-system-helper-card").is_some());
        assert!(rt.find("settings-helper-capabilities-card").is_some());
        assert!(rt.find("settings-helper-guarantee-banner").is_some());
        assert_clean_layout(
            &format!("settings-system-helper-{ui_mode:?}"),
            st,
            viewport,
            true,
        );
    }
}

fn rects_overlap(a: [f32; 4], b: [f32; 4], tol: f32) -> bool {
    let ax2 = a[0] + a[2];
    let ay2 = a[1] + a[3];
    let bx2 = b[0] + b[2];
    let by2 = b[1] + b[3];
    a[0] + tol < bx2 && ax2 - tol > b[0] && a[1] + tol < by2 && ay2 - tol > b[1]
}

fn rect_contains(outer: [f32; 4], inner: [f32; 4], tol: f32) -> bool {
    inner[0] >= outer[0] - tol
        && inner[1] >= outer[1] - tol
        && inner[0] + inner[2] <= outer[0] + outer[2] + tol
        && inner[1] + inner[3] <= outer[1] + outer[3] + tol
}

fn is_descendant_of(els: &[rune::ElementInfo], mut idx: usize, ancestor_idx: usize) -> bool {
    while let Some(p) = els[idx].parent {
        if p == ancestor_idx {
            return true;
        }
        idx = p;
    }
    false
}

#[test]
fn space_lens_treemap_and_list_never_overlap_across_long_names_nested_tiles_and_viewports() {
    use std::path::PathBuf;

    use broomie_core::analyzer::{
        DiskColorMode, DiskTreeNode, DiskTreeScanExtras, NodeProvenanceFlags, TreemapRect,
    };
    use broomie_core::{CoreEvent, Language, ThemeKind};
    use broomie_gui::components::charts::interactive_treemap_v2;
    use broomie_gui::preview::render_runtime_png_cpu;
    use broomie_gui::state::SpaceLensViewMode;
    use broomie_gui::theme::BroomieTheme;
    use broomie_gui::{GuiAction, GuiHost};

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    let mk_file = |parent: &str, name: &str, bytes: u64| DiskTreeNode {
        name: name.to_string(),
        path: PathBuf::from(format!("{parent}/{name}")),
        size_bytes: bytes,
        apparent_bytes: bytes,
        file_count: 1,
        dir_count: 0,
        is_dir: false,
        modified_at: Some(chrono::Utc::now()),
        children: Vec::new(),
    };
    let mk_dir = |parent: &str, name: &str, children: Vec<DiskTreeNode>| -> DiskTreeNode {
        let size_bytes = children.iter().map(|c| c.size_bytes).sum();
        let apparent_bytes = children.iter().map(|c| c.apparent_bytes).sum();
        let file_count = children.iter().map(|c| c.file_count).sum();
        let dir_count = children.len() as u64;
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(format!("{parent}/{name}")),
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at: Some(chrono::Utc::now()),
            children,
        }
    };

    let onedrive_name = "UBF8T346G9.OneDriveSyncClientSuite.EnterpriseCloudSyncStorageVolume";
    let app_support_name = "Application Support";
    let vi_name = "Thư mục lưu trữ tài liệu dự án tiếng Việt cực kỳ dài không bị đè chữ";
    let xcode_name = "XcodeDerivedDataVeryLongDirectoryNameForNarrowTileCheck";
    let strip_name = "SmallButWideStripFolderWithVeryLongDirectoryNameAndSuffix";

    let root = PathBuf::from("/Users/tester/Library");
    let root_str = "/Users/tester/Library";
    let onedrive_dir = mk_dir(
        root_str,
        onedrive_name,
        vec![
            mk_file(
                &format!("{root_str}/{onedrive_name}"),
                "SyncEngineTelemetryArtifactsVeryLongChildName.db",
                58 * GIB,
            ),
            mk_file(
                &format!("{root_str}/{onedrive_name}"),
                "CachedOfflineSharePointLibrariesLongChildBundle.zip",
                42 * GIB,
            ),
            mk_file(
                &format!("{root_str}/{onedrive_name}"),
                "DiagnosticTraceArchiveBundleLogsWithExtraSuffix.tar.zst",
                20 * GIB,
            ),
            mk_file(
                &format!("{root_str}/{onedrive_name}"),
                "MetadataDeltaJournalSnapshot.bin",
                8 * GIB,
            ),
        ],
    );
    let app_support_dir = mk_dir(
        root_str,
        app_support_name,
        vec![
            mk_dir(
                &format!("{root_str}/{app_support_name}"),
                "Google Chrome Canary Default Profile Cache",
                vec![mk_file(
                    &format!(
                        "{root_str}/{app_support_name}/Google Chrome Canary Default Profile Cache"
                    ),
                    "CodeCache.bin",
                    34 * GIB,
                )],
            ),
            mk_dir(
                &format!("{root_str}/{app_support_name}"),
                "JetBrains IntelliJ IDEA Ultimate Indexes",
                vec![mk_file(
                    &format!(
                        "{root_str}/{app_support_name}/JetBrains IntelliJ IDEA Ultimate Indexes"
                    ),
                    "shared-index.pak",
                    20 * GIB,
                )],
            ),
            mk_file(
                &format!("{root_str}/{app_support_name}"),
                "DockerDesktopRawDiskImageStore.raw",
                10 * GIB,
            ),
        ],
    );
    let vi_dir = mk_dir(
        root_str,
        vi_name,
        vec![
            mk_file(
                &format!("{root_str}/{vi_name}"),
                "Báo cáo tổng kết quý IV năm 2026 bản đầy đủ.pdf",
                18 * GIB,
            ),
            mk_file(
                &format!("{root_str}/{vi_name}"),
                "Video hướng dẫn sử dụng chi tiết phiên bản mới.mkv",
                11 * GIB,
            ),
        ],
    );
    let tree = mk_dir(
        "/Users/tester",
        "Library",
        vec![
            onedrive_dir,
            app_support_dir,
            vi_dir,
            mk_dir(
                root_str,
                xcode_name,
                vec![mk_file(
                    &format!("{root_str}/{xcode_name}"),
                    "build.ipa",
                    6 * GIB,
                )],
            ),
            mk_dir(
                root_str,
                strip_name,
                vec![mk_file(
                    &format!("{root_str}/{strip_name}"),
                    "cache.blob",
                    2200 * MIB,
                )],
            ),
            mk_file(root_str, "MediumTileFolderWithoutOverflow.dmg", 950 * MIB),
            mk_file(root_str, "NarrowTileAlphaLongDirectoryLabel", 420 * MIB),
            mk_file(root_str, "TinyTileBeta", 180 * MIB),
        ],
    );

    let mut extras = DiskTreeScanExtras::default();
    extras.provenance_by_path.insert(
        root.join(onedrive_name),
        NodeProvenanceFlags::CLOUD_PLACEHOLDER,
    );
    extras
        .provenance_by_path
        .insert(root.join(vi_name), NodeProvenanceFlags::SPARSE_FILE);
    extras.populate_precompacted_indices(&tree, 100);

    let snap_dir = std::env::var_os("BROOMIE_SPACE_LENS_SNAP_DIR").map(PathBuf::from);

    run_with_large_stack(move || async move {
        let base = build_rich_mock_state().await;

        for (case_tag, viewport, scale, dark, lang) in [
            (
                "spacelens-960-en",
                (960.0_f32, 620.0_f32),
                1.0_f32,
                true,
                Language::En,
            ),
            (
                "spacelens-1280-dark-en",
                (1280.0, 820.0),
                1.0,
                true,
                Language::En,
            ),
            (
                "spacelens-1280-light-vi",
                (1280.0, 820.0),
                1.0,
                false,
                Language::Vi,
            ),
            (
                "spacelens-1728-macos-2x",
                (1728.0, 1117.0),
                2.0,
                true,
                Language::Vi,
            ),
        ] {
            for mode in SpaceLensViewMode::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "disk");
                st.config.lang = lang;
                st.settings_draft.lang = lang;
                st.config.theme = if dark {
                    ThemeKind::Adaptive
                } else {
                    ThemeKind::StudioLight
                };
                st.settings_draft.theme = st.config.theme;
                st.disk_view_mode = mode;
                st.apply_event(CoreEvent::DiskTreeReady(tree.clone()));
                st.apply_event(CoreEvent::DiskTreeExtrasReady(extras.clone()));
                // Stage OneDrive parent to also exercise the `✓` badge alongside nested previews + [Cloud-only].
                st.collector_basket.add(root.join(onedrive_name), 0, true);
                if mode == SpaceLensViewMode::MillerColumns {
                    st.disk_selected_path = Some(root.join(onedrive_name));
                }

                let mut rt = Runtime::new(
                    st,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: dark,
                        scale,
                    },
                );
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.05);

                if let Some(ref dir) = snap_dir
                    && mode == SpaceLensViewMode::Treemap
                    && matches!(
                        case_tag,
                        "spacelens-1280-dark-en" | "spacelens-1280-light-vi"
                    )
                {
                    let out = dir.join(format!("{case_tag}.png"));
                    render_runtime_png_cpu(&mut rt, &out).expect("render space lens snap");
                }

                let report = audit_runtime_layout(&rt, viewport);
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{case_tag}/{mode:?}] horizontal overflow: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.debug_leak_texts.is_empty(),
                    "[{case_tag}/{mode:?}] debug leaks: {:#?}",
                    report.debug_leak_texts
                );

                let els = rt.elements();
                match mode {
                    SpaceLensViewMode::Treemap => {
                        let tile_indices: Vec<usize> = els
                            .iter()
                            .enumerate()
                            .filter_map(|(i, e)| {
                                e.key
                                    .as_deref()
                                    .is_some_and(|k| k.starts_with("disk-treemap-tile-"))
                                    .then_some(i)
                            })
                            .collect();
                        assert!(
                            !tile_indices.is_empty(),
                            "[{case_tag}] expected treemap tiles"
                        );

                        for t_idx in tile_indices {
                            let tile = &els[t_idx];
                            assert!(
                                tile.clips,
                                "[{case_tag}] tile {:?} must clip overflowing content",
                                tile.key
                            );

                            let sub_indices: Vec<usize> = els
                                .iter()
                                .enumerate()
                                .filter_map(|(i, e)| {
                                    (is_descendant_of(&els, i, t_idx)
                                        && e.key
                                            .as_deref()
                                            .is_some_and(|k| k.starts_with("disk-treemap-sub-")))
                                    .then_some(i)
                                })
                                .collect();

                            let header_text_indices: Vec<usize> = els
                                .iter()
                                .enumerate()
                                .filter_map(|(i, e)| {
                                    (e.text.is_some()
                                        && e.rect[2] > 0.0
                                        && e.rect[3] > 0.0
                                        && is_descendant_of(&els, i, t_idx)
                                        && !sub_indices
                                            .iter()
                                            .any(|&s| is_descendant_of(&els, i, s)))
                                    .then_some(i)
                                })
                                .collect();

                            for &h_i in &header_text_indices {
                                assert!(
                                    rect_contains(tile.rect, els[h_i].rect, 0.75),
                                    "[{case_tag}] tile {:?} header text {:?} ({:?}) spilled outside tile {:?}",
                                    tile.key,
                                    els[h_i].text,
                                    els[h_i].rect,
                                    tile.rect
                                );
                            }
                            for (a_pos, &a_i) in header_text_indices.iter().enumerate() {
                                for &b_i in &header_text_indices[a_pos + 1..] {
                                    assert!(
                                        !rects_overlap(els[a_i].rect, els[b_i].rect, 0.5),
                                        "[{case_tag}] tile {:?} header texts collided: {:?} ({:?}) vs {:?} ({:?})",
                                        tile.key,
                                        els[a_i].text,
                                        els[a_i].rect,
                                        els[b_i].text,
                                        els[b_i].rect
                                    );
                                }
                            }

                            for (s_pos, &s_i) in sub_indices.iter().enumerate() {
                                let sub_el = &els[s_i];
                                assert!(
                                    sub_el.clips,
                                    "[{case_tag}] sub_badge {:?} must clip",
                                    sub_el.key
                                );
                                assert!(
                                    rect_contains(tile.rect, sub_el.rect, 0.75),
                                    "[{case_tag}] sub_badge {:?} ({:?}) spilled outside tile {:?}",
                                    sub_el.key,
                                    sub_el.rect,
                                    tile.rect
                                );
                                for &h_i in &header_text_indices {
                                    assert!(
                                        sub_el.rect[1] >= els[h_i].rect[1] + els[h_i].rect[3] + 0.5,
                                        "[{case_tag}] sub_badge {:?} ({:?}) overlapped parent header {:?} ({:?})",
                                        sub_el.key,
                                        sub_el.rect,
                                        els[h_i].text,
                                        els[h_i].rect
                                    );
                                }
                                for &other_s in &sub_indices[s_pos + 1..] {
                                    assert!(
                                        !rects_overlap(sub_el.rect, els[other_s].rect, 0.5),
                                        "[{case_tag}] nested sub_badges {:?} ({:?}) and {:?} ({:?}) overlapped",
                                        sub_el.key,
                                        sub_el.rect,
                                        els[other_s].key,
                                        els[other_s].rect
                                    );
                                }
                                for (i, e) in els.iter().enumerate() {
                                    if e.text.is_some()
                                        && e.rect[2] > 0.0
                                        && e.rect[3] > 0.0
                                        && is_descendant_of(&els, i, s_i)
                                    {
                                        assert!(
                                            rect_contains(sub_el.rect, e.rect, 0.75),
                                            "[{case_tag}] sub text {:?} ({:?}) spilled outside {:?}",
                                            e.text,
                                            e.rect,
                                            sub_el.rect
                                        );
                                    }
                                }
                            }
                        }

                        // Verify side list rows (`disk-tree-dir-{idx}`) have zero overlap between name, size, meta, and Stage button.
                        for idx in 0..8 {
                            let row_key = format!("disk-tree-dir-{idx}");
                            let Some(row_el) =
                                els.iter().find(|e| e.key.as_deref() == Some(&row_key))
                            else {
                                break;
                            };
                            let name_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-tree-name-{idx}"))
                                })
                                .expect("disk-tree-name");
                            let size_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-tree-size-{idx}"))
                                })
                                .expect("disk-tree-size");
                            let stat_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-tree-stat-{idx}"))
                                })
                                .expect("disk-tree-stat");
                            let meta_el = els.iter().find(|e| {
                                e.key.as_deref() == Some(&format!("disk-tree-meta-{idx}"))
                            });
                            let stage_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-stage-basket-{idx}"))
                                })
                                .expect("disk-stage-basket");

                            assert!(
                                rect_contains(row_el.rect, name_el.rect, 0.75)
                                    && rect_contains(row_el.rect, size_el.rect, 0.75)
                                    && rect_contains(row_el.rect, stat_el.rect, 0.75),
                                "[{case_tag}] row {idx} content spilled outside row {:?}",
                                row_el.rect
                            );
                            assert!(
                                name_el.rect[0] + name_el.rect[2] <= size_el.rect[0] - 2.0,
                                "[{case_tag}] row {idx} folder name {:?} overlapped size {:?}",
                                name_el.rect,
                                size_el.rect
                            );
                            assert!(
                                !rects_overlap(name_el.rect, stat_el.rect, 0.5)
                                    && !rects_overlap(size_el.rect, stat_el.rect, 0.5),
                                "[{case_tag}] row {idx} stat {:?} collided with name {:?} or size {:?}",
                                stat_el.rect,
                                name_el.rect,
                                size_el.rect
                            );
                            assert!(
                                size_el.rect[0] + size_el.rect[2] <= stage_el.rect[0] - 2.0,
                                "[{case_tag}] row {idx} size {:?} overlapped Stage button {:?}",
                                size_el.rect,
                                stage_el.rect
                            );
                            if let Some(meta_el) = meta_el {
                                assert!(
                                    rect_contains(row_el.rect, meta_el.rect, 0.75)
                                        && meta_el.rect[0] + meta_el.rect[2]
                                            <= stage_el.rect[0] - 2.0
                                        && meta_el.rect[1]
                                            >= name_el.rect[1] + name_el.rect[3] - 0.5,
                                    "[{case_tag}] row {idx} meta {:?} collided with name {:?} or Stage {:?}",
                                    meta_el.rect,
                                    name_el.rect,
                                    stage_el.rect
                                );
                            }
                        }
                    }
                    SpaceLensViewMode::Sunburst => {
                        for idx in 0..8 {
                            let Some(name_el) = els.iter().find(|e| {
                                e.key.as_deref() == Some(&format!("disk-sunburst-slice-name-{idx}"))
                            }) else {
                                break;
                            };
                            let size_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref()
                                        == Some(&format!("disk-sunburst-slice-size-{idx}"))
                                })
                                .expect("disk-sunburst-slice-size");
                            assert!(
                                name_el.rect[0] + name_el.rect[2] <= size_el.rect[0] - 2.0,
                                "[{case_tag}] sunburst slice {idx} name {:?} overlapped size {:?}",
                                name_el.rect,
                                size_el.rect
                            );
                        }
                    }
                    SpaceLensViewMode::MillerColumns => {
                        for ridx in 0..8 {
                            let Some(row_el) = els.iter().find(|e| {
                                e.key.as_deref() == Some(&format!("disk-miller-row-0-{ridx}"))
                            }) else {
                                break;
                            };
                            let name_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-miller-name-0-{ridx}"))
                                })
                                .expect("disk-miller-name");
                            let size_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-miller-size-0-{ridx}"))
                                })
                                .expect("disk-miller-size");
                            assert!(
                                rect_contains(row_el.rect, name_el.rect, 0.75)
                                    && rect_contains(row_el.rect, size_el.rect, 0.75),
                                "[{case_tag}] miller row {ridx} spilled outside {:?}",
                                row_el.rect
                            );
                            assert!(
                                name_el.rect[0] + name_el.rect[2] <= size_el.rect[0] - 2.0,
                                "[{case_tag}] miller row {ridx} name {:?} overlapped size {:?}",
                                name_el.rect,
                                size_el.rect
                            );
                        }
                    }
                    SpaceLensViewMode::FlatFiles => {
                        for fidx in 0..8 {
                            let Some(row_el) = els.iter().find(|e| {
                                e.key.as_deref() == Some(&format!("disk-flat-row-{fidx}"))
                            }) else {
                                break;
                            };
                            let path_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-flat-path-{fidx}"))
                                })
                                .expect("disk-flat-path");
                            let size_el = els
                                .iter()
                                .find(|e| {
                                    e.key.as_deref() == Some(&format!("disk-flat-size-{fidx}"))
                                })
                                .expect("disk-flat-size");
                            assert!(
                                rect_contains(row_el.rect, path_el.rect, 0.75)
                                    && rect_contains(row_el.rect, size_el.rect, 0.75),
                                "[{case_tag}] flat row {fidx} spilled outside {:?}",
                                row_el.rect
                            );
                            assert!(
                                path_el.rect[0] + path_el.rect[2] <= size_el.rect[0] - 2.0,
                                "[{case_tag}] flat row {fidx} path {:?} overlapped size {:?}",
                                path_el.rect,
                                size_el.rect
                            );
                        }
                    }
                }
            }
        }

        // Verify HoverCard open on 60+ char no-space path folder never overflows.
        let mut hover_st = base.clone();
        apply_scene_preset(&mut hover_st, "disk");
        hover_st.apply_event(CoreEvent::DiskTreeReady(tree.clone()));
        hover_st.apply_event(CoreEvent::DiskTreeExtrasReady(extras.clone()));
        hover_st.treemap_hovered_path = Some(root.join(onedrive_name));
        let mut hover_rt = Runtime::new(
            hover_st,
            view_gui,
            (1280.0, 820.0),
            Env {
                system_dark: true,
                scale: 1.0,
            },
        );
        hover_rt.frame(0.0);
        hover_rt.settle_all();
        hover_rt.frame(0.05);
        let hover_rep = audit_runtime_layout(&hover_rt, (1280.0, 820.0));
        assert!(
            hover_rep.overflow_elements.is_empty(),
            "HoverCard on long path overflowed: {:#?}",
            hover_rep.overflow_elements
        );
    });

    // Also verify `interactive_treemap_v2` across narrow, short-wide-strip, name-only, and tiny tiles.
    #[derive(Clone)]
    struct DummyHost {
        gui: broomie_gui::GuiState,
        theme: BroomieTheme,
        rects: Vec<TreemapRect>,
    }
    impl GuiHost for DummyHost {
        fn gui(&self) -> &broomie_gui::GuiState {
            &self.gui
        }
        fn gui_mut(&mut self) -> &mut broomie_gui::GuiState {
            &mut self.gui
        }
        fn dispatch_action(&mut self, _: &mut rune::Tx, _: GuiAction) {}
    }

    let host = DummyHost {
        gui: broomie_gui::preview::build_standalone_preview_state("disk"),
        theme: BroomieTheme::resolve(ThemeKind::Adaptive, true),
        rects: vec![
            TreemapRect {
                name: "TwoLineNarrowLongFolderName_0123456789_ABCDEFGHIJ".to_string(),
                path: PathBuf::from("/root/two_line_narrow"),
                size_bytes: 88 * GIB,
                is_dir: true,
                x: 0.0,
                y: 0.0,
                w: 88.0,
                h: 48.0,
                ratio: 0.55,
                depth: 1,
            },
            TreemapRect {
                name: "WideShortStripLongFolderName_0123456789_ABCDEFGHIJ".to_string(),
                path: PathBuf::from("/root/wide_strip"),
                size_bytes: 42 * GIB,
                is_dir: true,
                x: 88.0,
                y: 0.0,
                w: 240.0,
                h: 28.0,
                ratio: 0.30,
                depth: 1,
            },
            TreemapRect {
                name: "NameOnlyNarrowFolderLabel".to_string(),
                path: PathBuf::from("/root/name_only"),
                size_bytes: 12 * GIB,
                is_dir: true,
                x: 88.0,
                y: 28.0,
                w: 58.0,
                h: 24.0,
                ratio: 0.10,
                depth: 1,
            },
            TreemapRect {
                name: "TinyHidden".to_string(),
                path: PathBuf::from("/root/tiny"),
                size_bytes: 2 * GIB,
                is_dir: false,
                x: 146.0,
                y: 28.0,
                w: 32.0,
                h: 18.0,
                ratio: 0.05,
                depth: 1,
            },
        ],
    };
    fn v2_view(s: &DummyHost, _: &mut rune::Cx<DummyHost>) -> rune::El {
        let mut layer = Vec::new();
        let map = interactive_treemap_v2(
            &s.theme,
            Language::En,
            &s.rects,
            None,
            None,
            340.0,
            80.0,
            None,
            DiskColorMode::ByType,
            None,
            &s.gui.collector_basket,
            &s.gui.ephemeral,
            &mut layer,
            <DummyHost as GuiHost>::dispatch_action,
        );
        rune::col().w(340.0).h(80.0).child(map)
    }
    let mut v2_rt = Runtime::new(host, v2_view, (340.0, 80.0), Env::new(true, 1.0));
    v2_rt.frame(0.0);
    let v2_els = v2_rt.elements();
    for t_idx in 0..4 {
        let key = format!("disk-treemap-tile-{t_idx}");
        let (ti, tile) = v2_els
            .iter()
            .enumerate()
            .find(|(_, e)| e.key.as_deref() == Some(&key))
            .expect("v2 tile");
        assert!(tile.clips, "v2 tile {t_idx} must clip");
        let texts: Vec<&rune::ElementInfo> = v2_els
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                (e.text.is_some()
                    && e.rect[2] > 0.0
                    && e.rect[3] > 0.0
                    && is_descendant_of(&v2_els, i, ti))
                .then_some(e)
            })
            .collect();
        for t in &texts {
            assert!(
                rect_contains(tile.rect, t.rect, 0.75),
                "v2 tile {t_idx} text {:?} ({:?}) spilled outside {:?}",
                t.text,
                t.rect,
                tile.rect
            );
        }
        for (a_pos, a) in texts.iter().enumerate() {
            for b in &texts[a_pos + 1..] {
                assert!(
                    !rects_overlap(a.rect, b.rect, 0.5),
                    "v2 tile {t_idx} texts collided: {:?} ({:?}) vs {:?} ({:?})",
                    a.text,
                    a.rect,
                    b.text,
                    b.rect
                );
            }
        }
        if t_idx == 3 {
            assert!(texts.is_empty(), "tiny 32x18 tile should hide text");
        }
    }
}

#[tokio::test]
async fn cleaner_filter_toolbar_chrome_reduction_and_single_slot_overlay_invariants() {
    use broomie_core::{Language, ThemeKind};
    use broomie_gui::state::GuiUiMode;

    let base_state = build_rich_mock_state().await;

    for lang in [Language::En, Language::Vi] {
        let mut st = base_state.clone();
        st.config.lang = lang;
        st.config.theme = ThemeKind::Adaptive;
        st.ui_mode = GuiUiMode::Power;
        st.section = GuiSection::Cleaner;
        st.rebuild_cleaner_cache();

        let mut rt = Runtime::new(
            st,
            view_gui,
            (1280.0, 820.0),
            Env {
                system_dark: true,
                scale: 1.0,
            },
        );
        rt.frame(0.0);
        rt.frame(0.05);
        rt.settle_all();
        rt.frame(0.0);

        let report = audit_runtime_layout(&rt, (1280.0, 820.0));
        assert_eq!(
            report.toolbar_count, 1,
            "[{lang:?}] expected toolbar_count == 1"
        );
        assert!(
            report.overflow_elements.is_empty(),
            "[{lang:?}] Cleaner 1280x820 overflow: {:#?}",
            report.overflow_elements
        );

        let els = rt.elements();

        // 1. Cleaner Tier 1 filter toolbar fits cleanly in a single compact row (<= 56px)
        let primary_bar = els
            .iter()
            .find(|e| !e.exiting && e.key.as_deref() == Some("cleaner-filter-toolbar-primary"))
            .unwrap_or_else(|| panic!("[{lang:?}] missing cleaner-filter-toolbar-primary"));
        assert!(
            primary_bar.rect[3] <= 56.0,
            "[{lang:?}] expected cleaner-filter-toolbar-primary height <= 56px, got {:.1}",
            primary_bar.rect[3]
        );

        // 2. Exactly ONE deletion-mode-bar exists, anchored in the bottom StickyActionDock
        let del_bars: Vec<_> = els
            .iter()
            .filter(|e| !e.exiting && e.key.as_deref() == Some("deletion-mode-bar"))
            .collect();
        assert_eq!(
            del_bars.len(),
            1,
            "[{lang:?}] expected exactly 1 deletion-mode-bar, found {}",
            del_bars.len()
        );
        let action_dock = els
            .iter()
            .find(|e| !e.exiting && e.key.as_deref() == Some("cleaner-action-bar"))
            .unwrap_or_else(|| panic!("[{lang:?}] missing cleaner-action-bar"));
        assert!(
            del_bars[0].rect[1] >= action_dock.rect[1] - 1.0
                && del_bars[0].rect[1] > primary_bar.rect[1] + primary_bar.rect[3],
            "[{lang:?}] deletion-mode-bar ({:?}) must live inside bottom cleaner-action-bar ({:?}), not top toolbar ({:?})",
            del_bars[0].rect,
            action_dock.rect,
            primary_bar.rect
        );

        // 3. Tier 2 active filter chips bar is absent at default and appears when Risk/Admin active
        assert!(
            rt.find("cleaner-active-chips").is_none(),
            "[{lang:?}] expected cleaner-active-chips hidden at default filter state"
        );

        // 4. Single-slot overlay invariant: open Filter popover, activate Risk filter, then open Sort menu
        let (fx, fy) = rt
            .find("cleaner-filter-trigger")
            .expect("cleaner-filter-trigger");
        rt.pointer_down(fx, fy);
        rt.pointer_up(fx, fy);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(
            rt.state.active_filter_menu.as_deref(),
            Some("cleaner-filter-popover"),
            "[{lang:?}] opening Filter trigger must open cleaner-filter-popover"
        );
        assert!(rt.find("cleaner-risk-tabs-tab-1").is_some());

        let (rx, ry) = rt
            .find("cleaner-risk-tabs-tab-1")
            .expect("cleaner-risk-tabs-tab-1");
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(
            rt.find("cleaner-active-chips").is_some(),
            "[{lang:?}] Tier 2 cleaner-active-chips must appear once Risk filter is active"
        );
        assert!(rt.find("cleaner-chip-risk").is_some());

        // Outside pointer press on open Filter popover hits its modal scrim -> auto-closes cleanly
        let (sx, sy) = rt
            .find("cleaner-sort-bar-trigger")
            .expect("cleaner-sort-bar-trigger");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(
            rt.state.active_filter_menu, None,
            "[{lang:?}] clicking outside open Filter popover must dismiss it"
        );
        assert!(rt.find("cleaner-risk-tabs-tab-1").is_none());

        // Single-slot invariant via direct dispatch: opening Sort menu while Filter popover is open closes Filter popover
        rt.update(|s, tx| {
            use broomie_gui::GuiHost;
            use broomie_gui::state::GuiAction;
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::ToggleFilterMenu("cleaner-filter-popover".to_string()),
            );
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(
            rt.state.active_filter_menu.as_deref(),
            Some("cleaner-filter-popover")
        );
        assert!(rt.find("cleaner-risk-tabs-tab-1").is_some());

        rt.update(|s, tx| {
            use broomie_gui::GuiHost;
            use broomie_gui::state::GuiAction;
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::ToggleFilterMenu("cleaner-sort-menu".to_string()),
            );
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(
            rt.state.active_filter_menu.as_deref(),
            Some("cleaner-sort-menu"),
            "[{lang:?}] opening Sort menu must atomically replace cleaner-filter-popover"
        );
        assert!(
            rt.find("cleaner-risk-tabs-tab-1").is_none(),
            "[{lang:?}] Filter popover must auto-close when Sort menu opens"
        );
        assert!(
            rt.find("cleaner-sort-name").is_some(),
            "[{lang:?}] Sort menu items must be open"
        );

        // Close Sort menu cleanly, then Reset via Tier 2 Reset chip -> hides cleaner-active-chips again
        rt.update(|s, tx| {
            use broomie_gui::GuiHost;
            use broomie_gui::state::GuiAction;
            GuiHost::dispatch_action(s, tx, GuiAction::CloseFilterMenu);
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        let (res_x, res_y) = rt
            .find("cleaner-active-chips-reset")
            .expect("cleaner-active-chips-reset");
        rt.pointer_down(res_x, res_y);
        rt.pointer_up(res_x, res_y);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(
            rt.find("cleaner-active-chips").is_none(),
            "[{lang:?}] Reset All must restore default filter state and collapse Tier 2 bar"
        );
    }
}

#[tokio::test]
async fn anti_overlap_smoke_existing_non_monitor_and_monitor_overview() {
    let base = build_rich_mock_state().await;
    for (scene, expected_key) in [
        ("dashboard-dark", "nav-dashboard"),
        ("cleaner", "view-cleaner"),
        ("settings", "view-settings"),
        ("monitor", "view-monitor"),
    ] {
        for (vp_name, viewport) in [
            ("narrow", (960.0_f32, 620.0_f32)),
            ("desktop", (1280.0_f32, 820.0_f32)),
        ] {
            for lang in [broomie_core::Language::En, broomie_core::Language::Vi] {
                let mut st = base.clone();
                apply_scene_preset(&mut st, scene);
                st.config.lang = lang;
                st.settings_draft.lang = lang;
                let mut rt = Runtime::new(
                    st,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: true,
                        scale: 1.0,
                    },
                );
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                assert!(
                    rt.find(expected_key).is_some(),
                    "[{scene}/{vp_name}/{lang:?}] expected rendered root key {expected_key}"
                );
                let report = audit_runtime_layout(&rt, viewport);
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{scene}/{vp_name}/{lang:?}] horizontal overflow: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.sibling_text_overlaps.is_empty(),
                    "[{scene}/{vp_name}/{lang:?}] sibling text overlap: {:#?}",
                    report.sibling_text_overlaps
                );
                assert!(
                    report.parent_box_clip_overflows.is_empty(),
                    "[{scene}/{vp_name}/{lang:?}] parent box overflow: {:#?}",
                    report.parent_box_clip_overflows
                );
            }
        }
    }
}

#[derive(Clone, Copy)]
struct MonitorMatrixCase(
    &'static str,
    broomie_gui::state::MonitorSubView,
    broomie_gui::state::ProcessViewMode,
    Option<broomie_gui::state::HardwareSubTab>,
    Option<broomie_gui::state::NetworkSubTab>,
    Option<broomie_gui::state::AutomationSubTab>,
    bool,
);

async fn build_rich_monitor_audit_state() -> broomie_gui::GuiState {
    use std::path::PathBuf;

    use broomie_core::events::{
        AlertSinkTestStatus, AutomationEvent, NetworkContextSnapshot, OtlpPushReport,
    };
    use broomie_core::monitor::{
        AggregatedAppGroup, AlertSeverity, AlertSinkConfig, AppleSiliconSensors,
        BandwidthCaptureMode, BatteryHealth, BluetoothBatteryDevice, BootPhaseKind, BootPhaseSpan,
        BootProfileReport, BootServiceDelta, DeepSensorsSnapshot, DirGrowthCulprit,
        DiskForecastReport, DiskSmartHealth, EcmpHopSummary, EcmpTracerouteReport,
        EnergyImpactTier, EnrichedRemoteEndpoint, FanSensorReading, ForecastConfidence,
        GpuDeviceTelemetry, HardwareHealthSnapshot, LanNeighborEntry, LinuxPsiMetrics,
        ListeningPortEntry, NetworkAnomalyAlert, NetworkAnomalyKind, NetworkAppRollupSummary,
        NetworkAsnRollupSummary, NetworkCountryRollupSummary, NetworkInterfaceSummary,
        NetworkTimelineBucket, NetworkTimelineReport, NpuTelemetry, PcapInspectReport,
        PcapPacketSummary, PoolHealthReport, PoolKind, PoolStatus, ProBalancePassReport,
        ProBalanceRestraintOutcome, ProcessBandwidthEntry, ProcessBandwidthSnapshot,
        ProcessDetailSnapshot, ProcessEnergyImpact, ProcessGpuUsage, ProcessSocketSummary,
        PsiMetricLine, PsiResourceMetrics, RemoteHostTraffic, SleepBlockerEntry, SmartHealthGrade,
        SmartPredictiveReport, SmartProtocol, SmartTrendDelta, SnapshotRetentionAdvisory,
        SocketConnectionRow, SocketInspectionSnapshot, SsdTrimAndBenchmarkReport, StoragePoolInfo,
        SystemHardwareSpec, ThermalSensorReading, ThermalThrottleState, TopProcessEntry,
        TriggerActionKind, TriggerAlertEvent, TriggerComparator, TriggerMetric, VolumeForecast,
        WifiConnectionObservation, ZfsArcStats,
    };
    use broomie_core::platform::{AppGroupSource, FileLockHolder, FileLockReport};
    use broomie_core::storage::{AppSleepStateRecord, TriggerRuleRecord};

    let mut base = build_rich_mock_state().await;
    let now = chrono::Utc::now();

    if let Some(res) = base.resources.as_mut() {
        res.top_processes = vec![
            TopProcessEntry {
                pid: 4201,
                name: "com.apple.WebKit.WebContent.VeryLongUnspacedBundleIdentifierProcessName"
                    .to_string(),
                cpu_percent: 64.5,
                mem_bytes: 2_400_000_000,
                disk_write_bytes_per_sec: 12_500_000.0,
                energy_impact_score: Some(38.4),
                ppid: Some(1),
                disk_read_bytes_per_sec: 4_200_000.0,
                network_bytes_per_sec: Some(3_100_000.0),
            },
            TopProcessEntry {
                pid: 4202,
                name: "rust-analyzer-proc-macro-srv".to_string(),
                cpu_percent: 22.1,
                mem_bytes: 980_000_000,
                disk_write_bytes_per_sec: 500_000.0,
                energy_impact_score: Some(14.2),
                ppid: Some(4201),
                disk_read_bytes_per_sec: 120_000.0,
                network_bytes_per_sec: Some(0.0),
            },
            TopProcessEntry {
                pid: 4203,
                name: "vite-dev-server-long-child-worker".to_string(),
                cpu_percent: 8.7,
                mem_bytes: 340_000_000,
                disk_write_bytes_per_sec: 40_000.0,
                energy_impact_score: Some(5.1),
                ppid: Some(4202),
                disk_read_bytes_per_sec: 12_000.0,
                network_bytes_per_sec: Some(820_000.0),
            },
        ];
        res.process_energy = vec![
            ProcessEnergyImpact {
                pid: 4201,
                name: "com.apple.WebKit.WebContent.VeryLongUnspacedBundleIdentifierProcessName"
                    .to_string(),
                power_score: 68.4,
                cpu_percent: 64.5,
                wakeups_per_sec: 1_240.0,
                disk_io_bytes_per_sec: 16_700_000.0,
                gpu_busy_percent: Some(31.2),
                impact_tier: EnergyImpactTier::VeryHigh,
            },
            ProcessEnergyImpact {
                pid: 4202,
                name: "rust-analyzer-proc-macro-srv".to_string(),
                power_score: 14.2,
                cpu_percent: 22.1,
                wakeups_per_sec: 320.0,
                disk_io_bytes_per_sec: 620_000.0,
                gpu_busy_percent: None,
                impact_tier: EnergyImpactTier::Moderate,
            },
        ];
        res.hardware_spec = Some(SystemHardwareSpec {
            cpu_brand: "Apple M3 Max (Very Long Workstation Model String With Cores)".to_string(),
            logical_cores: 16,
            p_cores: 12,
            e_cores: 4,
            total_memory_bytes: 68_719_476_736,
            os_version: Some("macOS 15.2 Sequoia".to_string()),
            kernel_version: Some("Darwin 24.2.0".to_string()),
            uptime_secs: 284_390,
        });
        if let Some(comp) = res.memory_composition.as_mut() {
            comp.page_ins_per_sec = Some(142.5);
            comp.page_outs_per_sec = Some(18.0);
            comp.swap_ins_per_sec = Some(4.2);
            comp.swap_outs_per_sec = Some(0.0);
        }
    }
    base.pinned_pids.insert(4201);
    base.pinned_process_names.insert(
        "com.apple.WebKit.WebContent.VeryLongUnspacedBundleIdentifierProcessName".to_string(),
    );

    base.selected_process_pid = Some(4201);
    base.selected_process_cpu_history = [18.0, 24.0, 39.0, 64.5, 51.0].into();
    base.selected_process_ram_history = [1900.0, 2050.0, 2200.0, 2400.0, 2380.0].into();
    base.selected_process_detail = Some(ProcessDetailSnapshot {
        pid: 4201,
        ppid: Some(1),
        name: "com.apple.WebKit.WebContent.VeryLongUnspacedBundleIdentifierProcessName".to_string(),
        cmdline: vec![
            "/opt/toolchains/super/long/unspaced/workspace/path/to/binary/runner_daemon_x86_64"
                .to_string(),
            "--listen=127.0.0.1:8080".to_string(),
            "--config=/var/lib/broomie/long_configuration_file_name_without_spaces.toml"
                .to_string(),
        ],
        exe_path: Some(PathBuf::from(
            "/opt/toolchains/super/long/unspaced/workspace/path/to/binary/runner_daemon_x86_64",
        )),
        cwd: Some(PathBuf::from(
            "/home/developer/projects/monorepo/packages/very-long-service-folder/subpath",
        )),
        user: Some("developer_account".to_string()),
        uptime_secs: 9_842,
        cpu_percent: 64.5,
        mem_bytes: 2_400_000_000,
        thread_count: Some(24),
        open_fd_count: Some(148),
        disk_read_bytes_per_sec: 4_200_000.0,
        disk_write_bytes_per_sec: 12_500_000.0,
        listening_ports: vec![3000, 8080, 9229],
        remote_endpoints: vec![
            "203.0.113.42:443".to_string(),
            "198.51.100.18:8443".to_string(),
        ],
        enriched_remotes: vec![
            EnrichedRemoteEndpoint {
                endpoint: "203.0.113.42:443".to_string(),
                remote_host: "203.0.113.42".to_string(),
                remote_port: Some(443),
                service_name: Some("HTTPS".to_string()),
                service_category: Some("Web".to_string()),
                country_code: Some("US".to_string()),
                country_name: Some("United States".to_string()),
                asn: Some(13335),
                asn_org: Some("Cloudflare".to_string()),
            },
            EnrichedRemoteEndpoint {
                endpoint: "198.51.100.18:8443".to_string(),
                remote_host: "198.51.100.18".to_string(),
                remote_port: Some(8443),
                service_name: Some("HTTPS-Alt".to_string()),
                service_category: Some("Web".to_string()),
                country_code: Some("DE".to_string()),
                country_name: Some("Germany".to_string()),
                asn: Some(24940),
                asn_org: Some("Hetzner".to_string()),
            },
        ],
        is_protected_system_pid: false,
    });
    base.aggregated_apps = vec![AggregatedAppGroup {
        group_id: "org.mozilla.firefox.very.long.identifier".to_string(),
        display_name: "Firefox Nightly Developer Edition Long Bundle Name".to_string(),
        source: AppGroupSource::Flatpak,
        is_background_service: false,
        pids: vec![4201, 4202],
        process_count: 14,
        total_cpu_percent: 71.2,
        total_memory_bytes: 3_380_000_000,
        total_vram_bytes: 512_000_000,
        total_net_rx_bytes_per_sec: 1_200_000,
        total_net_tx_bytes_per_sec: 420_000,
    }];
    base.hardware_health = Some(HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(86.0),
            charging: true,
            cycle_count: Some(184),
            max_capacity_percent: Some(93.4),
            detail: "Charging on USB-C PD 100W adapter".to_string(),
            power_watts: Some(42.8),
            time_remaining_mins: Some(28),
            adapter_watts: Some(100),
            temp_celsius: Some(33.2),
            ..Default::default()
        }),
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0n1".to_string(),
            model: Some("Samsung SSD 990 PRO 2TB NVMe".to_string()),
            wear_percent_used: Some(18),
            temperature_celsius: Some(46.0),
            power_on_hours: Some(4_120),
            data_units_written_tb: Some(42.8),
            healthy: Some(true),
            detail: "0 media errors · 100% spare capacity remaining".to_string(),
        }],
        bluetooth_batteries: vec![BluetoothBatteryDevice {
            name: "Keychron Q1 Pro Mechanical Keyboard Long Model".to_string(),
            address: Some("AA:BB:CC:DD:EE:FF".to_string()),
            kind: "keyboard".to_string(),
            battery_percent: Some(78),
            charging: Some(false),
            source: "upower".to_string(),
            ..Default::default()
        }],
    });
    base.deep_sensors = Some(DeepSensorsSnapshot {
        captured_at: now,
        platform: "linux".to_string(),
        apple_silicon: Some(AppleSiliconSensors {
            soc_model: Some("Apple M3 Max (16-Core)".to_string()),
            cpu_power_watts: Some(14.25),
            gpu_power_watts: Some(8.60),
            ane_power_watts: Some(1.15),
            package_power_watts: Some(25.40),
            cpu_temp_celsius: Some(61.5),
            gpu_temp_celsius: Some(54.2),
            memory_pressure_level: Some("normal".to_string()),
            memory_free_percent: Some(44.5),
            nvme_temp_celsius: Some(42.0),
            nvme_percentage_used: Some(12),
            thermal_zones: vec![ThermalSensorReading {
                label: "SoC Die Average Temperature Sensor".to_string(),
                celsius: 58.3,
            }],
        }),
        linux_psi: Some(LinuxPsiMetrics {
            cpu: Some(PsiResourceMetrics {
                some: Some(PsiMetricLine {
                    avg10: 4.2,
                    avg60: 2.8,
                    avg300: 1.9,
                    total_us: 120_000,
                }),
                full: None,
            }),
            io: Some(PsiResourceMetrics {
                some: Some(PsiMetricLine {
                    avg10: 1.4,
                    avg60: 1.1,
                    avg300: 0.7,
                    total_us: 45_000,
                }),
                full: None,
            }),
            memory: Some(PsiResourceMetrics {
                some: Some(PsiMetricLine {
                    avg10: 0.5,
                    avg60: 0.4,
                    avg300: 0.2,
                    total_us: 8_000,
                }),
                full: None,
            }),
        }),
        gpus: vec![GpuDeviceTelemetry {
            card: "card0".to_string(),
            vendor: "AMD Radeon RX 7900 XTX Graphics Card".to_string(),
            busy_percent: Some(47.8),
            vram_used_bytes: Some(9_200_000_000),
            vram_total_bytes: Some(24_000_000_000),
            temp_celsius: Some(62.0),
            fan_percent: Some(38),
            fan_rpm: Some(1_320),
            core_clock_mhz: Some(2_410),
            mem_clock_mhz: Some(1_240),
            power_watts: Some(186.4),
        }],
        process_gpu_usage: vec![ProcessGpuUsage {
            pid: 4201,
            process_name: "ollama-llama-server-long-process-name".to_string(),
            driver: "amdgpu".to_string(),
            engine: "compute".to_string(),
            busy_ns: 950_000_000,
            vram_bytes: 8_400_000_000,
            gtt_bytes: 512_000_000,
        }],
        npu: Some(NpuTelemetry {
            available: true,
            vendor: Some("AMD".to_string()),
            model: Some("Ryzen AI XDNA2 NPU".to_string()),
            driver: Some("amdxdna".to_string()),
            utilization_percent: Some(34.0),
            power_watts: Some(4.8),
            memory_used_bytes: Some(268_435_456),
            note: Some(
                "Active inference session with nominal thermal headroom across all tiles."
                    .to_string(),
            ),
        }),
        notes: vec![],
        fans: vec![FanSensorReading {
            label: "Primary System Chassis & CPU Cooling Fan 1".to_string(),
            rpm: 2_150,
            min_rpm: Some(600),
            max_rpm: Some(4_500),
            target_rpm: Some(2_100),
            percent: Some(47.8),
        }],
        thermal_throttle: ThermalThrottleState::Nominal,
        fanless_hint: false,
    });
    base.predictive_smart_reports = vec![SmartPredictiveReport {
        device_id: "/dev/nvme0n1".to_string(),
        model: "Samsung SSD 990 PRO 2TB NVMe".to_string(),
        protocol: SmartProtocol::Nvme,
        grade: SmartHealthGrade::Warning,
        temperature_c: Some(59),
        wear_percent: Some(68),
        power_on_hours: Some(14_800),
        data_units_written_tb: Some(312.5),
        reallocated_sectors: Some(0),
        reported_uncorrect: Some(0),
        command_timeouts: Some(1),
        pending_sectors: Some(0),
        uncorrectable_sectors: Some(0),
        nvme_critical_warning: Some(0),
        nvme_available_spare: Some(92),
        nvme_media_errors: Some(2),
        reasons: vec![
            "Elevated write wear and thermal excursions detected over past 7 days.".to_string(),
        ],
        recommend_image_first: true,
    }];
    base.predictive_smart_trends = vec![SmartTrendDelta {
        reallocated_delta: 0,
        pending_delta: 0,
        uncorrectable_delta: 0,
        nvme_media_errors_delta: 1,
        worsening: true,
        summary: "NVMe media errors increased (+1) since baseline snapshot".to_string(),
    }];
    base.ssd_benchmark_report = Some(Box::new(SsdTrimAndBenchmarkReport {
        device_id: "/dev/nvme0n1".to_string(),
        trim_supported: Some(true),
        trim_detail: "Discard enabled (4 KiB granularity)".to_string(),
        benchmark_dir: None,
        sequential_read_mb_per_sec: None,
        sequential_write_mb_per_sec: None,
        benchmark_skipped_reason: None,
    }));
    base.disk_forecast = Some(Box::new(DiskForecastReport {
        generated_at: now,
        volumes: vec![VolumeForecast {
            mount_point: "/home/developer/workspace".to_string(),
            used_bytes: 720_000_000_000,
            total_bytes: 1_000_000_000_000,
            free_bytes: 280_000_000_000,
            daily_growth_bytes: 12_400_000_000.0,
            theil_sen_daily_bytes: 11_800_000_000.0,
            ewma_daily_bytes: 13_100_000_000.0,
            days_remaining: Some(22.5),
            confidence: ForecastConfidence::High,
            sample_count: 14,
            span_days: 14.0,
            top_culprits: vec![DirGrowthCulprit {
                dir_path: "/home/developer/.cache/huggingface/hub/models--super-long-unspaced-repo-identifier-v2".to_string(),
                category: "AI Models".to_string(),
                current_bytes: 94_000_000_000,
                delta_bytes: 18_500_000_000,
                daily_growth_bytes: 6_200_000_000.0,
                share_of_growth_percent: Some(50.0),
            }],
            buy_days_reclaim_estimate: None,
        }],
        soonest_exhaustion_mount: Some("/home/developer/workspace".to_string()),
        min_days_remaining: Some(22.5),
    }));
    base.pool_health = Some(Box::new(PoolHealthReport {
        generated_at: now,
        pools: vec![StoragePoolInfo {
            name: "nvme_fast_pool".to_string(),
            kind: PoolKind::Zfs,
            status: PoolStatus::Online,
            raw_status: "ONLINE".to_string(),
            mount_point: Some("/tank".to_string()),
            total_bytes: 2_000_000_000_000,
            used_bytes: 1_120_000_000_000,
            free_bytes: 880_000_000_000,
            unallocated_bytes: None,
            unallocated_percent: None,
            unallocated_space_warning: false,
            fragmentation_percent: Some(12.0),
            dedup_ratio: Some(1.04),
            data_ratio: None,
            metadata_ratio: None,
            metadata_data_ratio: None,
            read_errors: 0,
            write_errors: 0,
            checksum_errors: 0,
            flush_errors: 0,
            generation_errors: 0,
            scrub_age_days: Some(6.0),
            scrub_in_progress: false,
            scrub_errors: Some(0),
            snapshot_count: Some(36),
            warnings: vec![],
        }],
        zfs_arc: Some(ZfsArcStats {
            hits: 980_000,
            misses: 20_000,
            hit_ratio_percent: 98.0,
            size_bytes: 8_400_000_000,
            max_bytes: Some(16_000_000_000),
        }),
        retention_advisories: vec![SnapshotRetentionAdvisory {
            pool_name: "nvme_fast_pool".to_string(),
            snapshot_count: 36,
            oldest_snapshot_age_days: Some(30.0),
            newest_snapshot_age_days: Some(1.0),
            total_snapshot_bytes: Some(48_000_000_000),
            excess_snapshot_count: 0,
            recommended_policy: "7 daily / 4 weekly".to_string(),
            summary: "Snapshot count within healthy retention budget.".to_string(),
        }],
        notes: vec![],
    }));

    base.process_bandwidth = Some(ProcessBandwidthSnapshot {
        captured_at: now,
        capture_mode: BandwidthCaptureMode::KernelZeroDriver,
        fallback_note: None,
        total_rx_bytes_per_sec: 4_820_000,
        total_tx_bytes_per_sec: 980_000,
        processes: vec![ProcessBandwidthEntry {
            pid: 4201,
            process_name: "firefox-nightly-long-process-name".to_string(),
            rx_bytes_total: 1_240_000_000,
            tx_bytes_total: 240_000_000,
            rx_bytes_per_sec: 3_400_000,
            tx_bytes_per_sec: 640_000,
            active_sockets: 14,
            top_hosts: vec![RemoteHostTraffic {
                remote_host: "cdn.example-edge-long-hostname.net".to_string(),
                remote_port: Some(443),
                rx_bytes: 900_000_000,
                tx_bytes: 120_000_000,
                rx_bytes_per_sec: 2_800_000,
                tx_bytes_per_sec: 400_000,
                connections: 8,
            }],
        }],
        top_remote_hosts: vec![RemoteHostTraffic {
            remote_host: "cdn.example-edge-long-hostname.net".to_string(),
            remote_port: Some(443),
            rx_bytes: 900_000_000,
            tx_bytes: 120_000_000,
            rx_bytes_per_sec: 2_800_000,
            tx_bytes_per_sec: 400_000,
            connections: 8,
        }],
    });
    base.process_network = vec![ProcessSocketSummary {
        pid: 4201,
        process_name: "firefox-nightly-long-process-name".to_string(),
        tcp_established: 14,
        tcp_listen: 1,
        udp_sockets: 3,
        local_ports: vec![3000, 8080],
        remote_endpoints: vec!["203.0.113.42:443".to_string()],
        enriched_remotes: vec![EnrichedRemoteEndpoint {
            endpoint: "203.0.113.42:443".to_string(),
            remote_host: "203.0.113.42".to_string(),
            remote_port: Some(443),
            service_name: Some("HTTPS".to_string()),
            service_category: Some("Web".to_string()),
            country_code: Some("US".to_string()),
            country_name: Some("United States".to_string()),
            asn: Some(13335),
            asn_org: Some("Cloudflare".to_string()),
        }],
    }];
    base.network_timeline = Some(Box::new(NetworkTimelineReport {
        generated_at: now,
        since_hours: 24,
        bucket_secs: 3600,
        total_rx_bytes: 14_200_000_000,
        total_tx_bytes: 2_900_000_000,
        buckets: (0..8)
            .map(|h| NetworkTimelineBucket {
                bucket_start: now - chrono::Duration::hours(8 - h),
                bucket_secs: 3600,
                rx_bytes: 1_500_000_000,
                tx_bytes: 320_000_000,
                total_bytes: 1_820_000_000,
                flow_count: 42,
            })
            .collect(),
        top_apps: vec![NetworkAppRollupSummary {
            app_group: "firefox".to_string(),
            process_name: "firefox-nightly-long-process-name".to_string(),
            rx_bytes: 9_100_000_000,
            tx_bytes: 1_100_000_000,
            total_bytes: 10_200_000_000,
            flow_count: 140,
        }],
        top_asns: vec![NetworkAsnRollupSummary {
            asn: Some(13335),
            asn_org: "Cloudflare Edge Global Anycast Network".to_string(),
            rx_bytes: 6_200_000_000,
            tx_bytes: 800_000_000,
            total_bytes: 7_000_000_000,
        }],
        top_countries: vec![NetworkCountryRollupSummary {
            country_code: "US".to_string(),
            rx_bytes: 8_400_000_000,
            tx_bytes: 1_200_000_000,
            total_bytes: 9_600_000_000,
        }],
        record_count: 320,
    }));
    base.network_anomalies = vec![NetworkAnomalyAlert {
        id: "anom-1".to_string(),
        kind: NetworkAnomalyKind::FirstSeenBinaryOutbound,
        severity: AlertSeverity::Warning,
        detected_at: now,
        title: "First-seen outbound TLS connection from custom toolchain binary".to_string(),
        detail: "Observed initial outbound HTTPS flow without prior baseline fingerprint; verify binary signature.".to_string(),
        suppressed_by_silent_mode: false,
        binary_path: Some(PathBuf::from("/opt/toolchains/very/long/unspaced/bin/custom_agent_helper")),
        remote_endpoint: Some("198.51.100.88:443".to_string()),
        ssid: None,
        bssid: None,
        mac_addr: None,
    }];
    base.last_pcap_inspect = Some(Box::new(PcapInspectReport {
        magic: "0xa1b2c3d4".to_string(),
        version_major: 2,
        version_minor: 4,
        snaplen: 65535,
        linktype: 1,
        packet_count: 2,
        total_bytes: 1_536,
        truncated: false,
        packets: vec![PcapPacketSummary {
            ts_sec: 1710000100,
            ts_usec: 120450,
            incl_len: 742,
            orig_len: 742,
            src_ip: Some("192.168.1.42".to_string()),
            dst_ip: Some("203.0.113.42".to_string()),
            protocol: Some("tcp".to_string()),
            src_port: Some(52412),
            dst_port: Some(443),
        }],
    }));
    base.ecmp_report = Some(Box::new(EcmpTracerouteReport {
        target: "1.1.1.1".to_string(),
        tool_used: "dublin-traceroute".to_string(),
        flows_probed: 16,
        distinct_path_count: 2,
        ecmp_detected: true,
        divergent_hops: vec![3],
        hops: vec![
            EcmpHopSummary {
                hop_ttl: 1,
                responders: vec!["192.168.1.1".to_string()],
                asns: vec!["AS0".to_string()],
                distinct_responder_count: 1,
                is_divergent: false,
                min_rtt_ms: Some(1.2),
                avg_rtt_ms: Some(1.4),
                max_rtt_ms: Some(1.8),
                jitter_ms: Some(0.25),
                rtt_samples_ms: vec![1.2, 1.4, 1.8, 1.3],
                lost_flows: 0,
            },
            EcmpHopSummary {
                hop_ttl: 3,
                responders: vec!["10.44.1.2".to_string(), "10.44.2.2".to_string()],
                asns: vec!["AS64512".to_string()],
                distinct_responder_count: 2,
                is_divergent: true,
                min_rtt_ms: Some(7.8),
                avg_rtt_ms: Some(9.2),
                max_rtt_ms: Some(11.4),
                jitter_ms: Some(1.6),
                rtt_samples_ms: vec![7.8, 9.2, 11.4, 8.9],
                lost_flows: 1,
            },
        ],
        flow_paths: vec![],
        notes: vec![],
    }));
    base.trigger_rules = vec![TriggerRuleRecord {
        id: "rule-1".to_string(),
        name: "Sustained CPU Pressure Notification Rule".to_string(),
        enabled: true,
        metric: "cpu_percent".to_string(),
        comparator: "gt".to_string(),
        threshold_value: 90.0,
        sustained_secs: 60,
        action_kind: "os_notification".to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: 1700000000000,
        updated_at_ms: 1700000000000,
    }];
    base.trigger_alerts = vec![TriggerAlertEvent {
        id: "rule-1:1700000000000".to_string(),
        rule_id: "rule-1".to_string(),
        rule_name: "Sustained CPU Pressure Notification Rule".to_string(),
        metric: TriggerMetric::CpuPercent,
        comparator: TriggerComparator::Gt,
        observed_value: 94.2,
        threshold_value: 90.0,
        action_kind: TriggerActionKind::OsNotification,
        action_target: None,
        triggered_at: now,
        title: "CPU > 90%".to_string(),
        detail: "Sustained CPU utilization remained above threshold.".to_string(),
    }];
    base.probalance_last_report = Some(Box::new(ProBalancePassReport {
        evaluated_at: now,
        enabled: true,
        dry_run: true,
        candidates: vec![],
        outcomes: vec![ProBalanceRestraintOutcome {
            pid: 4201,
            process_name: "cargo-rustc-very-long-compiler-invocation".to_string(),
            applied: false,
            applied_nice: Some(10),
            soft_ecore_hint: true,
            dry_run: true,
            note: "Dry-run preview: would renice sustained background build worker cleanly without affecting foreground audio or UI compositor responsiveness.".to_string(),
        }],
        skipped_protected_count: 1,
    }));
    base.file_lock_inspect_path = "/tmp/broomie/long/path/db.sqlite".to_string();
    base.file_lock_report = Some(Box::new(FileLockReport {
        target_paths: vec![PathBuf::from("/tmp/broomie/long/path/db.sqlite")],
        holders: vec![FileLockHolder {
            pid: 4201,
            process_name: "sqlite-worker-long-name".to_string(),
            exe: Some(PathBuf::from("/usr/local/bin/sqlite-worker")),
            matched_path: PathBuf::from(
                "/home/developer/very/long/unspaced/workspace/data/storage_index_cache.sqlite3-wal",
            ),
            fd_or_handle: "fd:19".to_string(),
            access_mode: "read-write".to_string(),
            is_elevated_target: false,
        }],
        used_helper: false,
        partial_permission_warning: None,
        notes: vec![],
    }));
    base.app_sleep_states = vec![AppSleepStateRecord {
        app_id: "org.mozilla.firefox".to_string(),
        display_name: "Firefox Nightly Developer Edition Long Bundle Name".to_string(),
        platform: "linux".to_string(),
        state: "sleeping".to_string(),
        suspended_pids_json: "[4201]".to_string(),
        disabled_units_json: "[]".to_string(),
        estimated_ram_bytes: 2_400_000_000,
        slept_at_ms: 1700000000000,
        woken_at_ms: None,
    }];
    base.boot_profile = Some(BootProfileReport {
        platform: "linux".to_string(),
        total_boot_ms: 14_850,
        firmware_ms: Some(2_400),
        loader_ms: Some(1_150),
        kernel_ms: Some(3_420),
        userspace_ms: Some(7_880),
        phases: vec![
            BootPhaseSpan {
                name: "UEFI Firmware & POST Initialization".to_string(),
                kind: BootPhaseKind::Firmware,
                start_ms: 0,
                duration_ms: 2_400,
                is_critical_path: true,
                detail: None,
            },
            BootPhaseSpan {
                name: "systemd-networkd-wait-online.very.long.service.unit".to_string(),
                kind: BootPhaseKind::Service,
                start_ms: 7_000,
                duration_ms: 4_850,
                is_critical_path: true,
                detail: None,
            },
            BootPhaseSpan {
                name: "quick-daemon".to_string(),
                kind: BootPhaseKind::Userspace,
                start_ms: 11_850,
                duration_ms: 420,
                is_critical_path: false,
                detail: None,
            },
        ],
        slowest_services: vec![BootPhaseSpan {
            name: "docker-containerd-super-long-service-unit-name.service".to_string(),
            kind: BootPhaseKind::Service,
            start_ms: 7_000,
            duration_ms: 4_850,
            is_critical_path: true,
            detail: None,
        }],
        critical_chain: vec![],
        notes: vec![],
    });
    base.prometheus_metrics_text = Some(
        "# HELP broomie_cpu_percent Total CPU usage\nbroomie_cpu_percent{host=\"dev-workstation-very-long-hostname\"} 64.5\n".to_string(),
    );
    base.config.otlp.enabled = true;
    base.config.otlp.endpoint =
        "https://collector.very.long.observability.example.com:4318/v1/metrics?token=secret"
            .to_string();
    base.config.otlp.service_name = "broomie-workstation".to_string();
    base.otlp_last_push = Some(OtlpPushReport {
        succeeded: true,
        status_code: Some(200),
        metrics_sent: 24,
        endpoint: "https://collector.very.long.observability.example.com:4318/v1/metrics"
            .to_string(),
        message: "HTTP 200 · 24 metrics pushed".to_string(),
        pushed_at: now,
    });
    base.config.alert_sinks = vec![
        AlertSinkConfig::Slack {
            webhook_url: "https://hooks.slack.com/services/T000/B000/SECRET".to_string(),
        },
        AlertSinkConfig::Gotify {
            server_url: "https://gotify.internal.example.com".to_string(),
            app_token: "super-secret-token".to_string(),
            priority: Some(5),
        },
    ];
    base.alert_sink_tests = Some((
        vec![
            AlertSinkTestStatus {
                sink_index: 0,
                sink_kind: "slack".to_string(),
                redacted_target: "https://hooks.slack.com/…".to_string(),
                succeeded: true,
                status_code: Some(200),
                message: "HTTP 200 OK".to_string(),
            },
            AlertSinkTestStatus {
                sink_index: 1,
                sink_kind: "gotify".to_string(),
                redacted_target: "https://gotify.internal.example.com".to_string(),
                succeeded: false,
                status_code: Some(503),
                message: "HTTP 503 Temporarily Unavailable".to_string(),
            },
        ],
        now,
    ));
    base.network_context = Some(Box::new(NetworkContextSnapshot {
        wifi: vec![WifiConnectionObservation {
            interface: Some("wlan0".to_string()),
            ssid: "BroomieStudio-Enterprise-6E-SSID".to_string(),
            bssid: Some("00:11:22:33:44:55".to_string()),
            security: Some("WPA3-SAE".to_string()),
            signal_dbm: Some(-49),
            channel: Some(149),
            is_connected: true,
            ..Default::default()
        }],
        lan_neighbors: vec![
            LanNeighborEntry {
                ip: "192.168.1.1".to_string(),
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                interface: Some("wlan0".to_string()),
                state: Some("REACHABLE".to_string()),
            },
            LanNeighborEntry {
                ip: "fe80::1ff:fe23:4567:890a%wlan0".to_string(),
                mac: "aa:bb:cc:dd:ee:02".to_string(),
                interface: Some("enp4s0".to_string()),
                state: Some("STALE".to_string()),
            },
        ],
        interfaces: vec![
            NetworkInterfaceSummary {
                name: "wlan0".to_string(),
                ipv4: Some("192.168.1.42/24".to_string()),
                ipv6: Some("fe80::1ff:fe23:4567:890a".to_string()),
                gateway: Some("192.168.1.1".to_string()),
                dns_servers: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
                link_speed_mbps: Some(866),
                is_up: true,
                is_wifi: true,
                mac_address: Some("aa:bb:cc:dd:ee:10".to_string()),
                is_virtual: false,
                rx_bytes: 0,
                tx_bytes: 0,
            },
            NetworkInterfaceSummary {
                name: "enp4s0".to_string(),
                ipv4: Some("10.44.0.15/24".to_string()),
                ipv6: None,
                gateway: Some("10.44.0.1".to_string()),
                dns_servers: vec!["10.44.0.2".to_string()],
                link_speed_mbps: Some(2500),
                is_up: true,
                is_wifi: false,
                mac_address: Some("aa:bb:cc:dd:ee:20".to_string()),
                is_virtual: false,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        ],
        dns_posture: Some(broomie_core::monitor::audit_dns_posture_from_config(
            Some("nameserver 1.1.1.1\nnameserver 8.8.8.8\n"),
            Some(
                "Global\n  Protocols: +DNSOverTLS\n  Current DNS Server: 1.1.1.1#cloudflare-dns.com\n",
            ),
            None,
            None,
            &[],
        )),
        tailscale_exposures: vec![broomie_core::monitor::TailscaleServeExposure {
            local_port: 3000,
            exposure: broomie_core::monitor::ListeningPortExposure::PublicFunnel,
            public_url: Some("https://studio.tail.ts.net/".to_string()),
        }],
        public_ip: None,
        public_ip_updated_at: None,
        latency: None,
        sampled_at: now,
    }));
    base.camera_mic = Some(broomie_core::monitor::CameraMicSnapshot {
        active_accesses: vec![broomie_core::monitor::MediaDeviceAccess {
            kind: broomie_core::monitor::MediaDeviceKind::Microphone,
            pid: Some(4201),
            process_name: "zoom".to_string(),
            binary_path: None,
            device_label: "USB Studio Mic".to_string(),
            backend: "pipewire".to_string(),
        }],
        camera_active: false,
        mic_active: true,
        probe_backend: "pipewire".to_string(),
        notes: Vec::new(),
    });
    base.sleep_blockers = vec![SleepBlockerEntry {
        pid: Some(4201),
        process_name: "vite-dev-server-long-child-worker".to_string(),
        assertion_type: "PreventUserIdleSystemSleep".to_string(),
        reason: "Active long-running dev watcher inhibiting idle sleep".to_string(),
        duration_secs: Some(3_420),
    }];
    base.sleep_blockers_loaded = true;
    base.socket_inspection = Some(Box::new(SocketInspectionSnapshot {
        connections: vec![
            SocketConnectionRow {
                pid: 4203,
                process_name: "vite-dev-server-long-child-worker".to_string(),
                protocol: "tcp".to_string(),
                state: "LISTEN".to_string(),
                local_addr: "127.0.0.1".to_string(),
                local_port: 5173,
                remote_addr: None,
                remote_port: None,
                service: Some("vite-hmr".to_string()),
                country_code: None,
                asn_org: None,
            },
            SocketConnectionRow {
                pid: 4201,
                process_name:
                    "com.apple.WebKit.WebContent.VeryLongUnspacedBundleIdentifierProcessName"
                        .to_string(),
                protocol: "tcp".to_string(),
                state: "ESTABLISHED".to_string(),
                local_addr: "192.168.1.42".to_string(),
                local_port: 52412,
                remote_addr: Some("203.0.113.42".to_string()),
                remote_port: Some(443),
                service: Some("HTTPS".to_string()),
                country_code: Some("US".to_string()),
                asn_org: Some("Cloudflare".to_string()),
            },
        ],
        listening_ports: vec![ListeningPortEntry {
            port: 5173,
            protocol: "tcp".to_string(),
            bind_addr: "127.0.0.1".to_string(),
            pid: 4203,
            process_name: "vite-dev-server-long-child-worker".to_string(),
            service: Some("vite-hmr".to_string()),
            is_loopback: true,
        }],
    }));
    base.boot_profile_deltas = vec![BootServiceDelta {
        name: "docker-containerd-super-long-service-unit-name.service".to_string(),
        current_ms: 4_850,
        previous_ms: 4_120,
        delta_ms: 730,
    }];
    base.automation_timeline = [
        AutomationEvent {
            timestamp: now,
            kind: "trigger".to_string(),
            title: "Sustained CPU Pressure Notification Rule".to_string(),
            detail: "CPU 94.2% exceeded 90% threshold for 60s".to_string(),
            severity: AlertSeverity::Warning,
        },
        AutomationEvent {
            timestamp: now,
            kind: "probalance".to_string(),
            title: "rust-analyzer (PID 4202)".to_string(),
            detail: "Reniced to +10 during background compile spike".to_string(),
            severity: AlertSeverity::Info,
        },
    ]
    .into();
    if let Some(bench) = base.ssd_benchmark_report.as_deref_mut() {
        bench.sequential_read_mb_per_sec = Some(4_820.4);
        bench.benchmark_skipped_reason = None;
    }

    base
}

fn run_monitor_audit_matrix(base: &broomie_gui::GuiState, cases: &[MonitorMatrixCase]) -> usize {
    use broomie_core::Language;
    use broomie_gui::state::{
        GuiUiMode, MonitorInspectorOpenSections, MonitorSubView, NetworkSubTab, ProcessViewMode,
    };

    let mut checked = 0usize;
    for (vp_name, viewport) in [
        ("960x620", (960.0_f32, 620.0_f32)),
        ("1280x820", (1280.0_f32, 820.0_f32)),
    ] {
        for lang in [Language::En, Language::Vi] {
            for ui_mode in [GuiUiMode::Standard, GuiUiMode::Power] {
                for inspector_open in [false, true] {
                    for &MonitorMatrixCase(
                        case_name,
                        subview,
                        proc_mode,
                        hw_tab,
                        net_tab,
                        auto_tab,
                        trig_open,
                    ) in cases
                    {
                        if ui_mode == GuiUiMode::Standard
                            && (subview == MonitorSubView::Automation
                                || net_tab.is_some_and(|t| t != NetworkSubTab::LiveTrafficPorts))
                        {
                            continue;
                        }
                        let mut st = base.clone();
                        apply_scene_preset(&mut st, "monitor");
                        st.config.lang = lang;
                        st.settings_draft.lang = lang;
                        st.ui_mode = ui_mode;
                        st.monitor_subview = subview;
                        st.process_view_mode = proc_mode;
                        st.monitor_apps_view = proc_mode == ProcessViewMode::GroupedApps;
                        if let Some(t) = hw_tab {
                            st.hardware_subtab = t;
                        }
                        if let Some(t) = net_tab {
                            st.network_subtab = t;
                        }
                        if let Some(t) = auto_tab {
                            st.automation_subtab = t;
                        }
                        st.triggers_modal_open = trig_open;
                        st.widgets.inspector_pane.set_open(inspector_open);
                        st.monitor_inspector_sections = MonitorInspectorOpenSections {
                            ports: true,
                            paths: true,
                            cmdline: true,
                        };
                        st.rebuild_process_cache();

                        let mut rt = Runtime::new(
                            st,
                            view_gui,
                            viewport,
                            Env {
                                system_dark: true,
                                scale: 1.0,
                            },
                        );
                        rt.frame(0.0);
                        rt.settle_all();
                        rt.frame(0.0);
                        assert!(
                            rt.find("view-monitor").is_some(),
                            "[{case_name}/{vp_name}/{lang:?}/{ui_mode:?}/insp={inspector_open}] view-monitor missing"
                        );

                        let report = audit_runtime_layout(&rt, viewport);
                        let tag = format!(
                            "{case_name}/{vp_name}/{lang:?}/{ui_mode:?}/insp={inspector_open}"
                        );
                        assert!(
                            report.overflow_elements.is_empty(),
                            "[{tag}] horizontal overflow: {:#?}",
                            report.overflow_elements
                        );
                        assert!(
                            report.sibling_text_overlaps.is_empty(),
                            "[{tag}] sibling text overlap: {:#?}",
                            report.sibling_text_overlaps
                        );
                        assert!(
                            report.parent_box_clip_overflows.is_empty(),
                            "[{tag}] parent box overflow: {:#?}",
                            report.parent_box_clip_overflows
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    checked
}

fn run_monitor_popover_audit(base: &broomie_gui::GuiState) -> usize {
    use broomie_core::Language;
    use broomie_gui::state::{AutomationSubTab, GuiUiMode, MonitorSubView};

    let popover_cases = [
        (
            "live-popover",
            MonitorSubView::Overview,
            false,
            "monitor-live-popover-trigger",
        ),
        (
            "export-menu",
            MonitorSubView::Overview,
            false,
            "monitor-export-menu-trigger",
        ),
        (
            "quick-filter-popover",
            MonitorSubView::Processes,
            false,
            "monitor-quick-filter-trigger",
        ),
        (
            "sort-menu",
            MonitorSubView::Processes,
            false,
            "monitor-sort-control-trigger",
        ),
        (
            "trigger-metric-menu",
            MonitorSubView::Automation,
            true,
            "trigger-draft-metric",
        ),
    ];
    let mut checked = 0usize;
    for (vp_name, viewport) in [
        ("960x620", (960.0_f32, 620.0_f32)),
        ("1280x820", (1280.0_f32, 820.0_f32)),
    ] {
        for lang in [Language::En, Language::Vi] {
            for &(pop_name, subview, trig_open, trigger_key) in &popover_cases {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "monitor");
                st.config.lang = lang;
                st.settings_draft.lang = lang;
                st.ui_mode = GuiUiMode::Power;
                st.monitor_subview = subview;
                st.automation_subtab = AutomationSubTab::TriggersProBalance;
                st.triggers_modal_open = trig_open;
                st.rebuild_process_cache();

                let mut rt = Runtime::new(
                    st,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: true,
                        scale: 1.0,
                    },
                );
                rt.frame(0.0);
                rt.settle_all();
                let found = rt.find(trigger_key);
                assert!(
                    found.is_some(),
                    "[{pop_name}/{vp_name}/{lang:?}] missing popover trigger {trigger_key}"
                );
                rt.click(trigger_key);
                rt.settle_all();
                rt.frame(0.0);

                let report = audit_runtime_layout(&rt, viewport);
                let tag = format!("popover-{pop_name}/{vp_name}/{lang:?}");
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{tag}] horizontal overflow: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.sibling_text_overlaps.is_empty(),
                    "[{tag}] sibling text overlap: {:#?}",
                    report.sibling_text_overlaps
                );
                assert!(
                    report.parent_box_clip_overflows.is_empty(),
                    "[{tag}] parent box overflow: {:#?}",
                    report.parent_box_clip_overflows
                );
                checked += 1;
            }
        }
    }
    checked
}

#[tokio::test]
async fn monitor_comprehensive_overview_and_processes_audit() {
    use broomie_gui::state::{MonitorSubView, ProcessViewMode};

    let base = build_rich_monitor_audit_state().await;
    let cases = [
        MonitorMatrixCase(
            "overview",
            MonitorSubView::Overview,
            ProcessViewMode::Flat,
            None,
            None,
            None,
            false,
        ),
        MonitorMatrixCase(
            "procs-flat",
            MonitorSubView::Processes,
            ProcessViewMode::Flat,
            None,
            None,
            None,
            false,
        ),
        MonitorMatrixCase(
            "procs-tree",
            MonitorSubView::Processes,
            ProcessViewMode::Tree,
            None,
            None,
            None,
            false,
        ),
        MonitorMatrixCase(
            "procs-apps",
            MonitorSubView::Processes,
            ProcessViewMode::GroupedApps,
            None,
            None,
            None,
            false,
        ),
    ];
    let checked = run_monitor_audit_matrix(&base, &cases);
    assert_eq!(checked, 64);
}

#[tokio::test]
async fn monitor_comprehensive_hardware_audit() {
    use broomie_gui::state::{HardwareSubTab, MonitorSubView, ProcessViewMode};

    let base = build_rich_monitor_audit_state().await;
    let cases = [
        MonitorMatrixCase(
            "hw-power",
            MonitorSubView::Hardware,
            ProcessViewMode::Flat,
            Some(HardwareSubTab::PowerThermals),
            None,
            None,
            false,
        ),
        MonitorMatrixCase(
            "hw-gpu",
            MonitorSubView::Hardware,
            ProcessViewMode::Flat,
            Some(HardwareSubTab::GpuNpu),
            None,
            None,
            false,
        ),
        MonitorMatrixCase(
            "hw-storage",
            MonitorSubView::Hardware,
            ProcessViewMode::Flat,
            Some(HardwareSubTab::StorageSmart),
            None,
            None,
            false,
        ),
    ];
    let checked = run_monitor_audit_matrix(&base, &cases);
    assert_eq!(checked, 48);
}

#[tokio::test]
async fn monitor_comprehensive_network_audit() {
    use broomie_gui::state::{MonitorSubView, NetworkSubTab, ProcessViewMode};

    let base = build_rich_monitor_audit_state().await;
    let cases = [
        MonitorMatrixCase(
            "net-live",
            MonitorSubView::Network,
            ProcessViewMode::Flat,
            None,
            Some(NetworkSubTab::LiveTrafficPorts),
            None,
            false,
        ),
        MonitorMatrixCase(
            "net-tm",
            MonitorSubView::Network,
            ProcessViewMode::Flat,
            None,
            Some(NetworkSubTab::TimeMachine),
            None,
            false,
        ),
        MonitorMatrixCase(
            "net-sec",
            MonitorSubView::Network,
            ProcessViewMode::Flat,
            None,
            Some(NetworkSubTab::SecurityAnomalies),
            None,
            false,
        ),
        MonitorMatrixCase(
            "net-diag",
            MonitorSubView::Network,
            ProcessViewMode::Flat,
            None,
            Some(NetworkSubTab::Diagnostics),
            None,
            false,
        ),
    ];
    let checked = run_monitor_audit_matrix(&base, &cases);
    assert_eq!(checked, 40);
}

#[tokio::test]
async fn monitor_comprehensive_automation_and_popovers_audit() {
    use broomie_gui::state::{AutomationSubTab, MonitorSubView, ProcessViewMode};

    let base = build_rich_monitor_audit_state().await;
    let cases = [
        MonitorMatrixCase(
            "auto-trig-closed",
            MonitorSubView::Automation,
            ProcessViewMode::Flat,
            None,
            None,
            Some(AutomationSubTab::TriggersProBalance),
            false,
        ),
        MonitorMatrixCase(
            "auto-trig-builder",
            MonitorSubView::Automation,
            ProcessViewMode::Flat,
            None,
            None,
            Some(AutomationSubTab::TriggersProBalance),
            true,
        ),
        MonitorMatrixCase(
            "auto-locks",
            MonitorSubView::Automation,
            ProcessViewMode::Flat,
            None,
            None,
            Some(AutomationSubTab::LocksSleep),
            false,
        ),
        MonitorMatrixCase(
            "auto-boot",
            MonitorSubView::Automation,
            ProcessViewMode::Flat,
            None,
            None,
            Some(AutomationSubTab::BootProfiler),
            false,
        ),
        MonitorMatrixCase(
            "auto-exporters",
            MonitorSubView::Automation,
            ProcessViewMode::Flat,
            None,
            None,
            Some(AutomationSubTab::Exporters),
            false,
        ),
    ];
    let checked = run_monitor_audit_matrix(&base, &cases) + run_monitor_popover_audit(&base);
    assert_eq!(checked, 60);
}

fn assert_font_scale_115_narrow_clean(
    label: &str,
    mut state: broomie_gui::GuiState,
    lang: broomie_core::Language,
) {
    let viewport = (960.0_f32, 620.0_f32);
    state.config.lang = lang;
    state.settings_draft.lang = lang;
    state.ui_font_scale = 1.15;

    let mut rt = Runtime::new(
        state,
        view_gui,
        viewport,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    rt.frame(0.05);
    rt.settle_all();
    rt.frame(0.0);

    let report = audit_runtime_layout(&rt, viewport);
    assert!(
        report.total_elements >= 40,
        "[{label}] expected >= 40 elements, got {}",
        report.total_elements
    );
    assert_eq!(
        report.toolbar_count, 1,
        "[{label}] expected exactly 1 toolbar, got {}",
        report.toolbar_count
    );
    assert_eq!(
        report.empty_toolbars, 0,
        "[{label}] expected 0 empty toolbars, got {}",
        report.empty_toolbars
    );
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] 1.15x narrow-pane horizontal overflow: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.parent_box_clip_overflows.is_empty(),
        "[{label}] 1.15x narrow-pane parent-box overflow: {:#?}",
        report.parent_box_clip_overflows
    );
    assert!(
        report.sibling_text_overlaps.is_empty(),
        "[{label}] 1.15x narrow-pane sibling text overlap: {:#?}",
        report.sibling_text_overlaps
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug text leak: {:#?}",
        report.debug_leak_texts
    );
}

#[test]
fn font_scale_115_narrow_monitor_overview_and_processes() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{MonitorSubView, ProcessViewMode};

        let base = build_rich_mock_state().await;
        for lang in [Language::En, Language::Vi] {
            let mut ov = base.clone();
            apply_scene_preset(&mut ov, "monitor");
            ov.ui_mode = GuiUiMode::Power;
            ov.monitor_subview = MonitorSubView::Overview;
            ov.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-monitor-overview-{lang:?}"),
                ov,
                lang,
            );

            for mode in ProcessViewMode::ALL {
                let mut pr = base.clone();
                apply_scene_preset(&mut pr, "monitor");
                pr.ui_mode = GuiUiMode::Power;
                pr.monitor_subview = MonitorSubView::Processes;
                pr.process_view_mode = mode;
                pr.monitor_apps_view = mode == ProcessViewMode::GroupedApps;
                pr.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-monitor-procs-{mode:?}-{lang:?}"),
                    pr,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_monitor_hardware_network_automation() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::MonitorSubView;

        let base = build_rich_mock_state().await;
        for lang in [Language::En, Language::Vi] {
            for sv in [
                MonitorSubView::Hardware,
                MonitorSubView::Network,
                MonitorSubView::Automation,
            ] {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "monitor");
                st.ui_mode = GuiUiMode::Power;
                st.monitor_subview = sv;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-monitor-{sv:?}-{lang:?}"),
                    st,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_cleaner_and_dev_caches() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{CleanerSubView, DevCachesSubView};

        let base = build_rich_mock_state().await;
        for lang in [Language::En, Language::Vi] {
            for sv in CleanerSubView::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "cleaner");
                st.ui_mode = GuiUiMode::Power;
                st.cleaner_subview = sv;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-cleaner-{sv:?}-{lang:?}"),
                    st,
                    lang,
                );
            }
            for sv in DevCachesSubView::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "dev-caches");
                st.ui_mode = GuiUiMode::Power;
                st.dev_caches_subview = sv;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-devcaches-{sv:?}-{lang:?}"),
                    st,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_disk_and_recovery() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{DiskSubView, RecoverySubTab};

        let base = build_rich_mock_state().await;
        for lang in [Language::En, Language::Vi] {
            for sv in DiskSubView::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "disk");
                st.ui_mode = GuiUiMode::Power;
                st.disk_subview = sv;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(&format!("115x-disk-{sv:?}-{lang:?}"), st, lang);
            }
            for tab in RecoverySubTab::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "recovery");
                st.ui_mode = GuiUiMode::Power;
                st.recovery.sub_tab = tab;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-recovery-{tab:?}-{lang:?}"),
                    st,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_apps_and_settings() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{AppsSubView, SettingsTab};

        let base = build_rich_mock_state().await;
        for lang in [Language::En, Language::Vi] {
            for sv in AppsSubView::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "apps");
                st.ui_mode = GuiUiMode::Power;
                st.apps_subview = sv;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(&format!("115x-apps-{sv:?}-{lang:?}"), st, lang);
            }
            for tab in SettingsTab::ALL {
                let mut st = base.clone();
                apply_scene_preset(&mut st, "settings");
                st.ui_mode = GuiUiMode::Power;
                st.settings_tab = tab;
                st.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-settings-{tab:?}-{lang:?}"),
                    st,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_explainer_cards_across_views() {
    run_with_large_stack(|| async move {
        use broomie_core::{ExplainerKind, Language, PlainEnglishExplanation};
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{AppsSubView, MonitorSubView, OptimizeSubView};

        let base = build_rich_mock_state().await;
        let sample_exp = PlainEnglishExplanation {
            kind: ExplainerKind::Cleaner,
            identifier: "unlisted.custom.cache".to_string(),
            title: "Custom Build Cache & Diagnostic Archive".to_string(),
            summary: "Stores incremental compiler intermediates and diagnostic telemetry."
                .to_string(),
            category: "dev_cleaner".to_string(),
            safe_to_disable_or_clean: false,
            safety_notes: "Review active workspace locks before deleting.".to_string(),
            source: "heuristic".to_string(),
            used_network: false,
            ai_note: None,
            trust: Default::default(),
        };

        for lang in [Language::En, Language::Vi] {
            for ai_on in [false, true] {
                let mut cleaner = base.clone();
                apply_scene_preset(&mut cleaner, "cleaner");
                cleaner.ui_mode = GuiUiMode::Power;
                cleaner.config.llm.enabled = ai_on;
                cleaner.last_explanation = Some(Box::new(sample_exp.clone()));
                cleaner.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-explainer-cleaner-ai{ai_on}-{lang:?}"),
                    cleaner,
                    lang,
                );

                let mut opt = base.clone();
                apply_scene_preset(&mut opt, "optimize");
                opt.ui_mode = GuiUiMode::Power;
                opt.optimize_subview = OptimizeSubView::Rules;
                opt.config.llm.enabled = ai_on;
                opt.last_explanation = Some(Box::new(sample_exp.clone()));
                opt.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-explainer-opt-ai{ai_on}-{lang:?}"),
                    opt,
                    lang,
                );

                let mut apps = base.clone();
                apply_scene_preset(&mut apps, "apps");
                apps.ui_mode = GuiUiMode::Power;
                apps.apps_subview = AppsSubView::Uninstaller;
                apps.config.llm.enabled = ai_on;
                apps.last_explanation = Some(Box::new(sample_exp.clone()));
                apps.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-explainer-apps-ai{ai_on}-{lang:?}"),
                    apps,
                    lang,
                );

                let mut mon = base.clone();
                apply_scene_preset(&mut mon, "monitor");
                mon.ui_mode = GuiUiMode::Power;
                mon.monitor_subview = MonitorSubView::Processes;
                mon.config.llm.enabled = ai_on;
                mon.last_explanation = Some(Box::new(sample_exp.clone()));
                mon.widgets.inspector_pane.set_open(false);
                assert_font_scale_115_narrow_clean(
                    &format!("115x-explainer-monitor-ai{ai_on}-{lang:?}"),
                    mon,
                    lang,
                );
            }
        }
    });
}

#[test]
fn font_scale_115_narrow_agents_mcp_setup_card() {
    run_with_large_stack(|| async move {
        use broomie_core::{
            Language, McpClientKind, McpClientTargetStatus, McpConfigFormat, McpInstallAction,
            McpInstallOutcome, McpInstallReport, McpInstallTargetReport,
        };
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::AgentsSubView;
        use std::path::PathBuf;

        let base = build_rich_mock_state().await;
        let sample_targets = vec![
            McpClientTargetStatus {
                client: McpClientKind::Claude,
                target_id: "claude_code".to_string(),
                display_name: "Claude Code".to_string(),
                config_path: PathBuf::from("/Users/developer/.claude.json"),
                format: McpConfigFormat::Json,
                client_detected: true,
                config_exists: true,
                broomie_configured: true,
                configured_profile: Some("security".to_string()),
            },
            McpClientTargetStatus {
                client: McpClientKind::Cursor,
                target_id: "cursor".to_string(),
                display_name: "Cursor".to_string(),
                config_path: PathBuf::from("/Users/developer/.cursor/mcp.json"),
                format: McpConfigFormat::Json,
                client_detected: true,
                config_exists: true,
                broomie_configured: false,
                configured_profile: None,
            },
            McpClientTargetStatus {
                client: McpClientKind::Codex,
                target_id: "codex".to_string(),
                display_name: "OpenAI Codex".to_string(),
                config_path: PathBuf::from("/Users/developer/.codex/config.toml"),
                format: McpConfigFormat::Toml,
                client_detected: false,
                config_exists: false,
                broomie_configured: false,
                configured_profile: None,
            },
        ];
        let sample_report = McpInstallReport {
            dry_run: true,
            uninstall: false,
            profile: "security".to_string(),
            command: "/usr/local/bin/broomie".to_string(),
            args: vec![
                "mcp".to_string(),
                "--profile".to_string(),
                "security".to_string(),
            ],
            backup_dir: PathBuf::from("/tmp/broomie-backups"),
            targets: vec![McpInstallTargetReport {
                client: McpClientKind::Cursor,
                target_id: "cursor".to_string(),
                display_name: "Cursor".to_string(),
                config_path: PathBuf::from("/Users/developer/.cursor/mcp.json"),
                action: McpInstallAction::Install,
                outcome: McpInstallOutcome::WouldInstall,
                profile: "security".to_string(),
                backup_path: None,
                used_cow_backup: false,
                preview_snippet: None,
            }],
        };

        for lang in [Language::En, Language::Vi] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "agents");
            st.ui_mode = GuiUiMode::Power;
            st.agents_subview = AgentsSubView::McpSecurity;
            st.mcp_client_targets = sample_targets.clone();
            st.mcp_client_targets_loaded = true;
            st.last_mcp_install_report = Some(Box::new(sample_report.clone()));
            st.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-agents-mcp-setup-{lang:?}"),
                st,
                lang,
            );
        }
    });
}

#[test]
fn font_scale_115_narrow_agents_ingest_panel() {
    run_with_large_stack(|| async move {
        use broomie_core::{
            AgentIngestReport, AgentIngestSessionSummary, ContextSaturationLevel, Language,
            RepoBranchAttribution, StuckLoopAlert, StuckLoopSafeAction,
        };
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::AgentsSubView;

        let base = build_rich_mock_state().await;
        let sample_ingest = AgentIngestReport {
            sessions: vec![
                AgentIngestSessionSummary {
                    session_id: "ingest-claude-audit-session-01".to_string(),
                    harness_id: "claude".to_string(),
                    source: "otlp_http".to_string(),
                    repo: Some("broomie-desktop-monorepo".to_string()),
                    branch: Some("feat/agent-ingest-otel-loop-guard".to_string()),
                    cwd: Some("/Users/developer/src/broomie".to_string()),
                    model: Some("claude-sonnet-4-5".to_string()),
                    pid: Some(41002),
                    flight_session_id: Some("flight-claude-41002-1700000000".to_string()),
                    started_at_ms: 1_730_000_000_000,
                    ended_at_ms: None,
                    updated_at_ms: 1_730_000_060_000,
                    status: "active".to_string(),
                    total_tokens: 184_500,
                    tokens_in: 170_000,
                    tokens_out: 14_500,
                    estimated_usd: 0.728,
                    span_count: 18,
                    error_span_count: 3,
                    latest_context_tokens: 186_000,
                    context_window_tokens: 200_000,
                    context_saturation_pct: 93.0,
                    compaction_count: 1,
                    context_saturation_level: ContextSaturationLevel::Critical,
                },
                AgentIngestSessionSummary {
                    session_id: "ingest-codex-audit-session-02".to_string(),
                    harness_id: "codex".to_string(),
                    source: "hook".to_string(),
                    repo: Some("broomie".to_string()),
                    branch: Some("main".to_string()),
                    cwd: Some("/Users/developer/src/broomie".to_string()),
                    model: Some("gpt-5".to_string()),
                    pid: Some(42009),
                    flight_session_id: None,
                    started_at_ms: 1_730_000_010_000,
                    ended_at_ms: None,
                    updated_at_ms: 1_730_000_050_000,
                    status: "active".to_string(),
                    total_tokens: 65_000,
                    tokens_in: 58_000,
                    tokens_out: 7_000,
                    estimated_usd: 0.215,
                    span_count: 9,
                    error_span_count: 0,
                    latest_context_tokens: 102_400,
                    context_window_tokens: 128_000,
                    context_saturation_pct: 80.0,
                    compaction_count: 0,
                    context_saturation_level: ContextSaturationLevel::Warning,
                },
            ],
            repo_attribution: vec![RepoBranchAttribution {
                repo: "broomie-desktop-monorepo".to_string(),
                branch: "feat/agent-ingest-otel-loop-guard".to_string(),
                session_count: 2,
                total_tokens: 249_500,
                estimated_usd: 0.943,
                harnesses: vec!["claude".to_string(), "codex".to_string()],
            }],
            stuck_loop_alerts: vec![StuckLoopAlert {
                alert_id: "stuck-loop:ingest-claude-audit-session-01:cargo test:4".to_string(),
                session_id: "ingest-claude-audit-session-01".to_string(),
                harness_id: "claude".to_string(),
                repo: Some("broomie-desktop-monorepo".to_string()),
                branch: Some("feat/agent-ingest-otel-loop-guard".to_string()),
                tool_name: "cargo test --workspace".to_string(),
                repeated_failures: 4,
                tokens_burned: 22_400,
                usd_burned: 0.142,
                duration_ms: 64_000,
                detected_at_ms: 1_730_000_060_000,
                detail: "claude repeated `cargo test --workspace` failure 4x (22400 tokens, $0.1420, 64000ms) · Flight Recorder: flight-claude-41002-1700000000".to_string(),
                pid: Some(41002),
                flight_session_id: Some("flight-claude-41002-1700000000".to_string()),
                recommended_actions: vec![
                    StuckLoopSafeAction::PauseProcess { pid: 41002 },
                    StuckLoopSafeAction::RewindFlightRecorder {
                        flight_session_id: "flight-claude-41002-1700000000".to_string(),
                    },
                ],
            }],
            total_tokens: 249_500,
            total_estimated_usd: 0.943,
            active_sessions: 2,
            compacted_sessions: 1,
        };

        let sample_usage = broomie_core::monitor::AgentUsageReport {
            mcp_context_tax: vec![
                broomie_core::monitor::McpServerContextTax {
                    harness_id: "claude".to_string(),
                    server_name: "broomie-full-toolset".to_string(),
                    config_path: std::path::PathBuf::from("/Users/developer/.claude.json"),
                    transport: "stdio".to_string(),
                    tools_count: 55,
                    turn1_schema_tokens: 16_500,
                    share_of_harness_pct: 68.4,
                    estimated_weekly_usd: 1.98,
                    weekly_sessions_observed: 42,
                    is_projected: false,
                    attribution_source: "broomie_profile".to_string(),
                    recommendation: Some(
                        "Switch to `broomie mcp --profile core|dev|security` to cut Turn-1 schema tokens by ~75%".to_string(),
                    ),
                },
                broomie_core::monitor::McpServerContextTax {
                    harness_id: "cursor".to_string(),
                    server_name: "github".to_string(),
                    config_path: std::path::PathBuf::from("/Users/developer/.cursor/mcp.json"),
                    transport: "stdio".to_string(),
                    tools_count: 26,
                    turn1_schema_tokens: 7_800,
                    share_of_harness_pct: 100.0,
                    estimated_weekly_usd: 0.46,
                    weekly_sessions_observed: 0,
                    is_projected: true,
                    attribution_source: "baseline_manifest".to_string(),
                    recommendation: None,
                },
            ],
            ..Default::default()
        };

        for lang in [Language::En, Language::Vi] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "agents");
            st.ui_mode = GuiUiMode::Power;
            st.agents_subview = AgentsSubView::UsageCost;
            st.agent_ingest = Some(Box::new(sample_ingest.clone()));
            st.agent_usage = Some(Box::new(sample_usage.clone()));
            st.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-agents-ingest-panel-{lang:?}"),
                st,
                lang,
            );
        }
    });
}

#[test]
fn font_scale_115_narrow_settings_context_menus() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_core::platform::context_menus::{
            ContextMenuOs, ContextMenuStatus, ContextMenuTargetStatus,
        };
        use broomie_gui::{GuiUiMode, SettingsTab};

        let base = build_rich_mock_state().await;
        let sample_status = ContextMenuStatus {
            os: ContextMenuOs::Linux,
            installed: true,
            partially_installed: false,
            dry_run: false,
            broomie_exe: "/home/developer/Applications/Broomie/broomie".to_string(),
            targets: vec![
                ContextMenuTargetStatus {
                    backend: "linux_dolphin".to_string(),
                    action: "all".to_string(),
                    location: "/home/developer/.local/share/kio/servicemenus/broomie.desktop"
                        .to_string(),
                    installed: true,
                },
                ContextMenuTargetStatus {
                    backend: "linux_nautilus".to_string(),
                    action: "deep_uninstall".to_string(),
                    location:
                        "/home/developer/.local/share/nautilus/scripts/Broomie-Deep-Uninstall"
                            .to_string(),
                    installed: true,
                },
            ],
            detail: "installed: 2/2 user-scope context menu targets installed".to_string(),
        };

        for lang in [Language::En, Language::Vi] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "settings");
            st.ui_mode = GuiUiMode::Power;
            st.settings_tab = SettingsTab::DaemonStartup;
            st.context_menu_status = Some(sample_status.clone());
            st.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-settings-context-menus-{lang:?}"),
                st,
                lang,
            );
        }
    });
}

#[test]
fn font_scale_115_narrow_dev_ai_live_llm_and_vram_panel() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_core::cleaners::{
            GgufMetadata, GgufVramAssessment, HostMemoryBudget, KvCacheQuant, ModelWeightFormat,
            VramCalculationOptions, VramFitStatus, VramFootprintEstimate,
        };
        use broomie_core::monitor::{LiveLocalLlmSnapshot, LocalLlmRuntimeKind, ResidentLlmModel};
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::DevCachesSubView;

        let base = build_rich_mock_state().await;
        let live_snap = LiveLocalLlmSnapshot {
            captured_at: chrono::Utc::now(),
            models: vec![
                ResidentLlmModel {
                    runtime: LocalLlmRuntimeKind::Ollama,
                    model_name: "llama3.1:8b-instruct-q4_K_M".into(),
                    model_id: Some("421824199950".into()),
                    resident_vram_bytes: Some(5_200_000_000),
                    resident_ram_bytes: Some(0),
                    total_size_bytes: 5_200_000_000,
                    gpu_layer_percent: Some(100),
                    cpu_layer_percent: Some(0),
                    layer_split_label: Some("100% GPU".into()),
                    keep_alive_ttl: Some("4 minutes from now".into()),
                    keep_alive_remaining_secs: Some(240),
                    idle_duration_secs: Some(120),
                    context_length: Some(8192),
                    pid: None,
                    unload_supported: true,
                },
                ResidentLlmModel {
                    runtime: LocalLlmRuntimeKind::LmStudio,
                    model_name: "mlx-community/Qwen2.5-Coder-7B-Instruct-4bit".into(),
                    model_id: None,
                    resident_vram_bytes: Some(4_300_000_000),
                    resident_ram_bytes: Some(0),
                    total_size_bytes: 4_300_000_000,
                    gpu_layer_percent: Some(100),
                    cpu_layer_percent: Some(0),
                    layer_split_label: Some("100% GPU".into()),
                    keep_alive_ttl: Some("1800s".into()),
                    keep_alive_remaining_secs: Some(1800),
                    idle_duration_secs: Some(300),
                    context_length: Some(32768),
                    pid: None,
                    unload_supported: true,
                },
            ],
            total_resident_vram_bytes: 9_500_000_000,
            total_resident_ram_bytes: 0,
            idle_models_count: 2,
            runtimes_probed: vec!["ollama".into(), "lms".into()],
            notes: Vec::new(),
        };

        let gib = 1024 * 1024 * 1024u64;
        let budget = HostMemoryBudget::from_telemetry(Some(16 * gib), Some(16 * gib), true)
            .with_wired_memory(Some(3 * gib))
            .with_options(VramCalculationOptions {
                context_length: Some(32768),
                kv_cache_quant: KvCacheQuant::Q8_0,
                parallel_slots: 2,
            });
        let vram_rep = broomie_core::AiModelsVramReport {
            budget,
            assessments: vec![GgufVramAssessment {
                path: std::path::PathBuf::from("/Users/dev/.cache/mlx/Qwen2.5-Coder-7B-4bit"),
                metadata: GgufMetadata {
                    model_format: ModelWeightFormat::MlxSafetensors,
                    model_name: Some("Qwen2.5-Coder-7B-Instruct-4bit".into()),
                    quantization: Some("MLX-4bit-g64".into()),
                    ..Default::default()
                },
                footprint: VramFootprintEstimate {
                    weights_bytes: 4 * gib,
                    kv_cache_bytes: gib,
                    runtime_overhead_bytes: 320 * 1024 * 1024,
                    total_estimated_bytes: 5 * gib + 320 * 1024 * 1024,
                    effective_context_length: 32768,
                    kv_cache_quant: KvCacheQuant::Q8_0,
                    parallel_slots: 2,
                    per_slot_kv_cache_bytes: 512 * 1024 * 1024,
                },
                fit_status: VramFitStatus::FitsInVram,
                summary: "Fits in VRAM: est. 5440 MiB total (4096 MiB weights + 1024 MiB Q8_0 KV @ 32768 ctx × 2 slots) vs 13312 MiB VRAM budget".into(),
            }],
            redundant_groups: Vec::new(),
        };

        for lang in [Language::En, Language::Vi] {
            let mut st = base.clone();
            apply_scene_preset(&mut st, "dev-caches");
            st.ui_mode = GuiUiMode::Power;
            st.dev_caches_subview = DevCachesSubView::AiModels;
            st.vram_advisor_ctx = 32768;
            st.vram_advisor_kv_quant = KvCacheQuant::Q8_0;
            st.vram_advisor_parallel = 2;
            st.live_local_llms = Some(Box::new(live_snap.clone()));
            st.ai_models_vram = Some(Box::new(vram_rep.clone()));
            st.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-dev-ai-live-llm-vram-{lang:?}"),
                st,
                lang,
            );
        }
    });
}

#[test]
fn font_scale_115_narrow_recovery_triage_hex_heatmap_unlock_en_vi() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_core::recovery::{
            BadSectorHeatmap, DdrescuePhase, DdrescueSummary, DriveEntry, EncryptionStatus, Extent,
            HeatmapBin, HexSearchHit, MediaCategory, PartitionScheme, PreviewKind, PreviewPayload,
            Recoverability, RecoveryCandidate, RecoveryTier, RecoveryTimestamps, ValidationLevel,
        };
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{RecoveryInspectorTarget, RecoveryViewMode};
        use std::path::PathBuf;

        let base = build_rich_mock_state().await;

        for lang in [Language::En, Language::Vi] {
            // 1. Deep Scan with Triage strip + inline encrypted unlock drawer + Hide noise filter + Live Preview + custody manifest
            let mut ds = base.clone();
            apply_scene_preset(&mut ds, "recovery");
            ds.ui_mode = GuiUiMode::Power;
            ds.recovery.sub_tab = RecoverySubTab::DeepScan;
            ds.recovery.view_mode = RecoveryViewMode::TypeList;
            ds.recovery.triage_guide_open = true;
            ds.recovery.scanning = true;
            ds.recovery.hide_noise_and_corrupt = true;
            ds.recovery.write_custody_manifest = true;
            ds.recovery.inline_unlock_drawer_open = true;
            ds.recovery.selected_source_path = Some(PathBuf::from("/dev/nvme0n1p3"));
            ds.recovery.drives.push(DriveEntry {
                id: "nvme0n1p3".into(),
                name: "Encrypted Data".into(),
                device_path: PathBuf::from("/dev/nvme0n1p3"),
                mount_points: Vec::new(),
                total_bytes: 512 * 1024 * 1024 * 1024,
                sector_size: 4096,
                filesystem: None,
                removable: false,
                is_ssd: Some(true),
                is_system_volume: false,
                encryption: EncryptionStatus::Luks { version: 2 },
                scheme: PartitionScheme::Gpt,
            });
            ds.recovery.set_candidates(vec![RecoveryCandidate {
                id: 501,
                tier: RecoveryTier::RawCarving,
                kind: "SQLite".into(),
                category: MediaCategory::Database,
                extension: "sqlite".into(),
                original_name: Some("ledger.sqlite".into()),
                virtual_path: Some("<Carved>/ledger.sqlite".into()),
                offset: 4096,
                extents: vec![Extent {
                    offset: 4096,
                    length: 8192,
                }],
                size_bytes: 8192,
                validation: ValidationLevel::Validated,
                recoverability: Recoverability::High,
                timestamps: RecoveryTimestamps::default(),
                resident_data: None,
            }]);
            ds.recovery.focused_candidate_id = Some(501);
            ds.selected_recovery_inspector_target =
                Some(RecoveryInspectorTarget::DeepScanCandidate(501));
            ds.recovery.preview = Some(PreviewPayload {
                candidate_id: 501,
                kind: PreviewKind::TextSnippet,
                data: b"Table: accounts".to_vec(),
                text: Some("SQLite 3 Database\nTable: accounts\n  rowid=1: alice".into()),
                width: None,
                height: None,
                truncated: false,
                note: Some("SQLite 3 (page 4096B, 2 pages, UTF-8)".into()),
            });
            ds.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-recovery-m4-deepscan-{lang:?}"),
                ds.clone(),
                lang,
            );

            // 1b. Live Preview inspector pane open at narrow 960x620 (Standard mode so toolbar badge fits)
            ds.ui_mode = GuiUiMode::Standard;
            ds.widgets.inspector_pane.set_open(true);
            assert_font_scale_115_narrow_clean(
                &format!("115x-recovery-m4-live-preview-inspector-{lang:?}"),
                ds,
                lang,
            );

            // 2. Imaging with clickable Bad-Sector Heatmap + impact list + Interactive Hex/Structure Inspector
            let mut img = base.clone();
            apply_scene_preset(&mut img, "recovery");
            img.ui_mode = GuiUiMode::Power;
            img.recovery.sub_tab = RecoverySubTab::Imaging;
            img.recovery.triage_guide_open = true;
            img.recovery.selected_source_path = Some(PathBuf::from("/tmp/evidence.vhd"));
            img.recovery.set_candidates(vec![RecoveryCandidate {
                id: 701,
                tier: RecoveryTier::FilesystemMetadata,
                kind: "PDF".into(),
                category: MediaCategory::Document,
                extension: "pdf".into(),
                original_name: Some("contract.pdf".into()),
                virtual_path: Some("/Docs/contract.pdf".into()),
                offset: 0,
                extents: vec![Extent {
                    offset: 0,
                    length: 4096,
                }],
                size_bytes: 4096,
                validation: ValidationLevel::Validated,
                recoverability: Recoverability::Partial { intact_pct: 60 },
                timestamps: RecoveryTimestamps::default(),
                resident_data: None,
            }]);
            img.recovery.ddrescue_summary = Some(DdrescueSummary {
                source_path: PathBuf::from("/dev/sdb"),
                image_path: PathBuf::from("/mnt/backup/sdb.img"),
                mapfile_path: PathBuf::from("/mnt/backup/sdb.mapfile"),
                total_bytes: 65536,
                bytes_rescued: 61440,
                bytes_bad: 4096,
                bytes_non_trimmed: 0,
                bytes_non_scraped: 0,
                bytes_non_tried: 0,
                phases_completed: vec![DdrescuePhase::Copy, DdrescuePhase::Finished],
                retries_performed: 2,
                bad_ranges: vec![Extent {
                    offset: 0,
                    length: 4096,
                }],
                heatmap: BadSectorHeatmap {
                    total_bytes: 65536,
                    bins: vec![
                        HeatmapBin {
                            index: 0,
                            start_offset: 0,
                            length: 32768,
                            good_bytes: 28672,
                            bad_bytes: 4096,
                            non_trimmed_bytes: 0,
                            non_scraped_bytes: 0,
                            untried_bytes: 0,
                        },
                        HeatmapBin {
                            index: 1,
                            start_offset: 32768,
                            length: 32768,
                            good_bytes: 32768,
                            bad_bytes: 0,
                            non_trimmed_bytes: 0,
                            non_scraped_bytes: 0,
                            untried_bytes: 0,
                        },
                    ],
                },
                completed: true,
                cancelled: false,
            });
            img.recovery.selected_heatmap_bin = Some(0);
            img.recovery.compute_local_bad_sector_impact();

            let mut hex_bytes = vec![0u8; 512];
            hex_bytes[0..16].copy_from_slice(b"SQLite format 3\0");
            hex_bytes[16..18].copy_from_slice(&4096u16.to_be_bytes());
            hex_bytes[28..32].copy_from_slice(&4u32.to_be_bytes());
            img.recovery.sector_hex_offset = 0;
            img.recovery.sector_hex_bytes = hex_bytes;
            img.recovery.refresh_hex_overlays_from_bytes();
            img.recovery.hex_search_hits = vec![HexSearchHit {
                offset: 0,
                length: 16,
                preview: "SQLite format 3.".into(),
            }];
            img.widgets.inspector_pane.set_open(false);

            assert_font_scale_115_narrow_clean(
                &format!("115x-recovery-m4-imaging-hex-heatmap-{lang:?}"),
                img,
                lang,
            );
        }
    });
}

#[test]
fn font_scale_115_narrow_wave4b_space_query_quick_look_media_and_updater_en_vi() {
    run_with_large_stack(|| async move {
        use broomie_core::Language;
        use broomie_core::analyzer::{
            DiskTreeNode, DiskTreeScanExtras, MediaDuplicateGroup, MediaDuplicateReport, MediaItem,
            MediaKind, MediaQualityMetrics, RcloneScanReport, UniversalUpgradeCandidate,
            UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
        };
        use broomie_gui::GuiUiMode;
        use broomie_gui::state::{AppsSubView, DiskSubView, DupesMode, QuickLookState};
        use chrono::Utc;
        use std::path::PathBuf;

        let base = build_rich_mock_state().await;
        let now = Utc::now();

        for lang in [Language::En, Language::Vi] {
            // 1. Space Lens with Live Query Bar + Quick Look Drawer + Read-Only Remote (rclone) badge
            let mut sl = base.clone();
            apply_scene_preset(&mut sl, "disk-treemap");
            sl.ui_mode = GuiUiMode::Power;
            sl.disk_subview = DiskSubView::SpaceLens;
            sl.space_lens_query = "ext:zst size>1mb".to_string();
            sl.space_lens_query_matches = Some((3, 512 * 1024 * 1024));
            sl.rclone_target_input = "rclone:s3prod/backups".to_string();
            sl.disk_is_remote_readonly = true;
            sl.disk_rclone_report = Some(Box::new(RcloneScanReport {
                remote_spec: "s3prod:backups".to_string(),
                target_uri: "rclone:s3prod/backups".to_string(),
                tree: DiskTreeNode {
                    name: "backups".to_string(),
                    path: PathBuf::from("rclone:s3prod/backups"),
                    size_bytes: 512 * 1024 * 1024,
                    apparent_bytes: 512 * 1024 * 1024,
                    file_count: 3,
                    dir_count: 1,
                    is_dir: true,
                    modified_at: Some(now),
                    children: Vec::new(),
                },
                extras: DiskTreeScanExtras::default(),
                total_bytes: 512 * 1024 * 1024,
                file_count: 3,
                dir_count: 1,
                truncated: false,
                read_only: true,
            }));
            sl.quick_look = Some(QuickLookState {
                path: PathBuf::from("/var/log/very/long/archive/system-diagnostics-2026.log"),
                name: "system-diagnostics-2026.log".to_string(),
                is_dir: false,
                is_cloud_placeholder: false,
                is_remote_readonly: true,
                size_bytes: 4_194_304,
                apparent_bytes: 4_194_304,
                modified_at: Some(now),
                dimensions: Some((1920, 1080)),
                exif_summary: Some("EXIF: 2026-12-18 06:00:00 UTC · Sharpness: 184.2".to_string()),
                text_excerpt: Some("INFO startup ok\nWARN cache compacted".to_string()),
                has_image_preview: false,
            });
            sl.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-wave4b-space-query-quicklook-{lang:?}"),
                sl,
                lang,
            );

            // 2. Media Dupes with Sharpest / Blurry / Overexposed badges (zero auto-select)
            let mut md = base.clone();
            apply_scene_preset(&mut md, "disk-dupes");
            md.disk_subview = DiskSubView::Duplicates;
            md.dupes_mode = DupesMode::Media;
            let p1 = PathBuf::from("/Users/alice/Photos/IMG_1001.jpg");
            let p2 = PathBuf::from("/Users/alice/Photos/IMG_1002_blur.jpg");
            md.media_duplicates = Some(MediaDuplicateReport {
                scanned_images: 2,
                scanned_audio: 0,
                scanned_video: 0,
                cache_hits: 0,
                video_skipped_no_ffmpeg: false,
                groups: vec![MediaDuplicateGroup {
                    group_key: "burst-1".to_string(),
                    kind: MediaKind::Image,
                    max_hamming_distance: 2,
                    wasted_bytes: 2_500_000,
                    items: vec![
                        MediaItem {
                            path: p1.clone(),
                            kind: MediaKind::Image,
                            size_bytes: 2_500_000,
                            width: Some(4032),
                            height: Some(3024),
                            bitrate: None,
                            duration_ms: None,
                            is_lossless: false,
                            dhash: Some(1),
                            audio_key: None,
                            exif_taken_at: Some(now),
                            acoustic_fp: None,
                            is_recommended_keep: true,
                        },
                        MediaItem {
                            path: p2.clone(),
                            kind: MediaKind::Image,
                            size_bytes: 2_400_000,
                            width: Some(4032),
                            height: Some(3024),
                            bitrate: None,
                            duration_ms: None,
                            is_lossless: false,
                            dhash: Some(2),
                            audio_key: None,
                            exif_taken_at: Some(now),
                            acoustic_fp: None,
                            is_recommended_keep: false,
                        },
                    ],
                }],
                total_wasted_bytes: 2_400_000,
            });
            md.selected_media_paths.clear();
            md.media_quality_by_path.insert(
                p1,
                MediaQualityMetrics {
                    sharpness_variance: 240.0,
                    is_blurry: false,
                    mean_luminance: 128.0,
                    overexposed_ratio: 0.01,
                    underexposed_ratio: 0.01,
                    is_overexposed: false,
                    is_underexposed: false,
                },
            );
            md.media_quality_by_path.insert(
                p2,
                MediaQualityMetrics {
                    sharpness_variance: 15.0,
                    is_blurry: true,
                    mean_luminance: 230.0,
                    overexposed_ratio: 0.42,
                    underexposed_ratio: 0.01,
                    is_overexposed: true,
                    is_underexposed: false,
                },
            );
            md.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-wave4b-media-blur-burst-{lang:?}"),
                md,
                lang,
            );

            // 3. Apps Outdated with Skip this version + expanded inline Release Notes
            let mut up = base.clone();
            apply_scene_preset(&mut up, "apps-outdated");
            up.apps_subview = AppsSubView::Outdated;
            up.universal_upgrade_plan = Some(UpgradePlan {
                generated_at: now,
                policy: UpgradePolicy::default(),
                checked_managers: vec!["brew".into()],
                items: vec![UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".into(),
                        name: "ripgrep".into(),
                        current_version: "14.1.0".into(),
                        latest_version: "14.1.1".into(),
                        update_command: "brew upgrade ripgrep".into(),
                        argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                        released_at: Some(now),
                        release_notes_url: Some("https://example.com/notes".into()),
                        release_notes: Some(
                            "Security & performance release with improved PCRE2 JIT".into(),
                        ),
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    decision: UpgradeDecision::Ready,
                }],
                ready_count: 1,
                skipped_pinned_count: 0,
                skipped_cooldown_count: 0,
                skipped_version_count: 0,
                manual_only_count: 0,
            });
            up.expanded_release_notes
                .insert(("brew".into(), "ripgrep".into()));
            up.widgets.inspector_pane.set_open(false);
            assert_font_scale_115_narrow_clean(
                &format!("115x-wave4b-apps-updater-notes-{lang:?}"),
                up,
                lang,
            );
        }
    });
}
