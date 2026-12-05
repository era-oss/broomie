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

#[tokio::test]
async fn settings_fills_available_width_across_viewports_and_hidpi_scale() {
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
                SettingsTab::Appearance => &["settings-appearance", "settings-appearance-prefs"],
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
                    "settings-daemon-tray",
                    "settings-daemon-control",
                ],
                SettingsTab::Permissions => &[
                    "settings-permissions-overview",
                    "settings-permissions-required",
                    "settings-permissions-optional",
                ],
                SettingsTab::UpdatesAbout => {
                    &["update-hero-card", "settings-env-card", "settings-about"]
                }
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
            "Prompted folder access and opened System Settings -> Full Disk Access.".to_string(),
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
                "module=broomie_core::safety\nfeature=Cleaner -> CleanItems\npath=/Users/oo00spy00oo/Library/Caches/com.brave.Browser/org.sparkle-project.Sparkle/PersistentDownloads/BJfVLdLVK/Brave Browser 200.62/\nbackend=Daemon".to_string(),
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

    // Individual Grant on Touch ID opens Broomie's Touch ID elevation prompt.
    let (tidx, tidy) = rt
        .find("settings-perm-grant-touchid-sudo")
        .expect("Touch ID Grant button");
    rt.pointer_down(tidx, tidy);
    rt.pointer_up(tidx, tidy);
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
    let (rx, ry) = rt
        .find("settings-permissions-refresh-btn")
        .expect("Refresh Permissions button");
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
            apply_scene_preset(&mut st, "settings");
            st.config.lang = lang;
            st.section = GuiSection::Update;
            st.settings_tab = SettingsTab::UpdatesAbout;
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
    use broomie_gui::GuiHub;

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
                        for hub in GuiHub::ALL {
                            let key = hub.nav_key();
                            let row = els
                                .iter()
                                .find(|e| e.key.as_deref() == Some(key))
                                .unwrap_or_else(|| panic!("[{tag}] missing {key}"));
                            assert!(
                                row.rect[1] >= scroll_rect[1] - 1.0
                                    && row.rect[1] + row.rect[3]
                                        <= scroll_rect[1] + scroll_rect[3] + 1.0,
                                "[{tag}] sidebar row {key} ({:?}) clipped or overflows sidebar-scroll ({:?})",
                                row.rect,
                                scroll_rect
                            );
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
    use broomie_gui::state::GuiHub;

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
                        let _ = GuiHub::Storage;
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

#[tokio::test]
async fn dashboard_fills_available_width_across_viewports_themes_langs_and_sidebar_states() {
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
}

#[tokio::test]
async fn wave_c_global_drop_overlay_and_unified_empty_state_zero_overflow_at_960x620() {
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
