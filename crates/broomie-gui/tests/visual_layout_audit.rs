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
