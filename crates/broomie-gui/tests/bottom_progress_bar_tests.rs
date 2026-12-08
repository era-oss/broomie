//! Regression tests for the unified single Bottom Progress Bar (`crates/broomie-gui`).

#![cfg(feature = "rune-ui")]

use broomie_core::{BackgroundJobInfo, BackgroundJobState, Language, MockCoreBackend, ThemeKind};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    CompletedJobNotice, DiskSubView, GuiSection, GuiState, GuiToastLevel, RunningTaskInfo,
    TaskSlot, now_epoch_ms,
};
use broomie_gui::{new_headless_runtime, view_gui};
use rune::{Env, Runtime};

fn make_base_state() -> GuiState {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.onboarding_open = false;
    state
}

fn find_rect(rt: &Runtime<GuiState>, key: &str) -> Option<[f32; 4]> {
    rt.elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some(key))
        .map(|el| el.rect)
}

#[test]
fn idle_collapses_to_zero_height_and_no_duplicate_top_strip() {
    let mut state = make_base_state();
    // Silent MonitorTick must never trigger the bottom progress bar.
    state.running_tasks.push(RunningTaskInfo {
        slot: TaskSlot::MonitorTick,
        label: "Live Telemetry Poll".to_string(),
        detail: "SampleResources".to_string(),
        total_steps: 1,
        completed_steps: 0,
        started_at_ms: now_epoch_ms(),
        progress_fraction: None,
    });

    let viewport = (1280.0, 820.0);
    let mut rt = new_headless_runtime(state, viewport);
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("bottom-progress-bar").is_none());
    assert!(rt.find("update-applying-strip").is_none());
    assert!(rt.find("header-activity-pill").is_none());
    assert!(rt.find("action-cancel").is_none());
    assert!(!rt.state.has_visible_bottom_progress());

    let report = audit_runtime_layout(&rt, viewport);
    assert_eq!(report.toolbar_count, 1);
    assert_eq!(report.empty_toolbars, 0);
    assert!(report.overflow_elements.is_empty());
}

#[test]
fn single_job_determinate_and_indeterminate_renders_across_viewports_themes_langs() {
    let viewports = [
        (960.0, 620.0),
        (1024.0, 768.0),
        (1280.0, 820.0),
        (1728.0, 1117.0),
    ];
    let themes = [
        (ThemeKind::Adaptive, true),
        (ThemeKind::StudioLight, false),
        (ThemeKind::HighContrast, true),
    ];
    let langs = [Language::En, Language::Vi];

    for (progress_frac, label, detail) in [
        (
            Some(0.42),
            "Cleaner & Privacy Scan",
            "browser_cache (412 files, 128 MiB)",
        ),
        (None, "Deep Disk Scan", "Scanning /Users/dev/Projects"),
    ] {
        for viewport in viewports {
            for (theme_kind, system_dark) in themes {
                for lang in langs {
                    let mut state = make_base_state();
                    state.config.theme = theme_kind;
                    state.settings_draft.theme = theme_kind;
                    state.config.lang = lang;
                    state.settings_draft.lang = lang;
                    state.section = GuiSection::Disk;
                    state.disk_subview = DiskSubView::SpaceLens;
                    state.running_tasks.push(RunningTaskInfo {
                        slot: TaskSlot::CleanerScan,
                        label: label.to_string(),
                        detail: detail.to_string(),
                        total_steps: 1,
                        completed_steps: 0,
                        started_at_ms: now_epoch_ms().saturating_sub(4_000),
                        progress_fraction: progress_frac,
                    });
                    state.active_slot_count = 1;
                    state.busy = true;
                    state.push_toast(
                        GuiToastLevel::Info,
                        "Scanner",
                        "Live scan status toast",
                        None,
                    );

                    let env = Env {
                        system_dark,
                        scale: 1.0,
                    };
                    let mut rt = Runtime::new(state, view_gui, viewport, env);
                    rt.frame(0.0);
                    rt.frame(0.05);

                    let tag = format!("{viewport:?}-{theme_kind:?}-{lang:?}-{progress_frac:?}");
                    assert!(
                        rt.find("bottom-progress-bar").is_some(),
                        "[{tag}] bottom-progress-bar missing"
                    );
                    assert!(
                        rt.find("bottom-progress-track").is_some(),
                        "[{tag}] bottom-progress-track missing"
                    );
                    assert!(
                        rt.find("bottom-progress-fill").is_some(),
                        "[{tag}] bottom-progress-fill missing"
                    );
                    assert!(
                        rt.find("bottom-progress-cancel-btn").is_some(),
                        "[{tag}] bottom-progress-cancel-btn missing"
                    );
                    assert!(
                        rt.find("header-activity-pill").is_none(),
                        "[{tag}] redundant header-activity-pill must be removed"
                    );
                    assert!(
                        rt.find("action-cancel").is_none(),
                        "[{tag}] redundant action-cancel must be removed"
                    );

                    if progress_frac.is_some() {
                        let has_pct = rt
                            .elements()
                            .into_iter()
                            .filter_map(|e| e.text)
                            .any(|t| t == "42%");
                        assert!(has_pct, "[{tag}] expected 42% readout");
                    }

                    let report = audit_runtime_layout(&rt, viewport);
                    assert_eq!(report.toolbar_count, 1, "[{tag}] toolbar_count");
                    assert_eq!(report.empty_toolbars, 0, "[{tag}] empty_toolbars");
                    assert!(
                        report.overflow_elements.is_empty(),
                        "[{tag}] overflow: {:?}",
                        report.overflow_elements
                    );
                    assert!(
                        report.debug_leak_texts.is_empty(),
                        "[{tag}] debug_leak_texts: {:?}",
                        report.debug_leak_texts
                    );

                    let bar_rect = find_rect(&rt, "bottom-progress-bar").expect("bar rect");
                    let scroll_rect = find_rect(&rt, "main-scroll").expect("main-scroll rect");
                    let basket_rect = find_rect(&rt, "disk-collector-basket-card")
                        .expect("disk-collector-basket-card rect");
                    let toast_rect = find_rect(&rt, "toast-stack").expect("toast-stack rect");

                    assert!(
                        bar_rect[1] >= scroll_rect[1] + scroll_rect[3] - 1.0,
                        "[{tag}] bar ({bar_rect:?}) must sit below main-scroll ({scroll_rect:?})"
                    );
                    assert!(
                        bar_rect[1] >= basket_rect[1] + basket_rect[3] - 1.0,
                        "[{tag}] bar ({bar_rect:?}) must sit below collector basket ({basket_rect:?})"
                    );
                    assert!(
                        toast_rect[1] + toast_rect[3] <= bar_rect[1] + 1.0,
                        "[{tag}] toast-stack ({toast_rect:?}) must sit strictly above bottom-progress-bar ({bar_rect:?})"
                    );
                }
            }
        }
    }

    // Also verify LargeOld dock sits strictly above bottom-progress-bar.
    let mut state = make_base_state();
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::LargeOld;
    state.running_tasks.push(RunningTaskInfo {
        slot: TaskSlot::LargeFiles,
        label: "Large & Old Files Scan".to_string(),
        detail: "Scanning /Users".to_string(),
        total_steps: 1,
        completed_steps: 0,
        started_at_ms: now_epoch_ms().saturating_sub(2_000),
        progress_fraction: None,
    });
    let mut rt = new_headless_runtime(state, (1024.0, 768.0));
    rt.frame(0.0);
    rt.frame(0.05);
    let bar_rect = find_rect(&rt, "bottom-progress-bar").expect("bar rect");
    let dock_rect = find_rect(&rt, "disk-large-action-dock").expect("disk-large-action-dock rect");
    assert!(
        bar_rect[1] >= dock_rect[1] + dock_rect[3] - 1.0,
        "bar ({bar_rect:?}) must sit below disk-large-action-dock ({dock_rect:?})"
    );
}

#[test]
fn multi_job_priority_selection_and_plus_n_pill_opens_jobs_drawer() {
    let mut state = make_base_state();
    state.section = GuiSection::Cleaner;
    let now = now_epoch_ms();
    state.running_tasks = vec![
        RunningTaskInfo {
            slot: TaskSlot::DiskTree,
            label: "Disk & Space Lens Scan".to_string(),
            detail: "Background disk scan".to_string(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: now.saturating_sub(10_000),
            progress_fraction: None,
        },
        RunningTaskInfo {
            slot: TaskSlot::CleanerScan,
            label: "Cleaner & Privacy Scan".to_string(),
            detail: "Active view scan".to_string(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: now.saturating_sub(5_000),
            progress_fraction: Some(0.3),
        },
        RunningTaskInfo {
            slot: TaskSlot::Mutation,
            label: "Cleanup / System Action".to_string(),
            detail: "Cleaning 3/5".to_string(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: now.saturating_sub(1_000),
            progress_fraction: Some(0.6),
        },
    ];
    state.background_jobs.push(BackgroundJobInfo {
        job_id: "job-daemon-7".to_string(),
        label: "Daemon Orphan Scan".to_string(),
        state: BackgroundJobState::Running,
        started_at: chrono::Utc::now(),
        finished_at: None,
        event_count: 4,
        error: None,
        dedup_key: None,
    });
    state.active_slot_count = 3;
    state.busy = true;

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    let bar_el = rt
        .elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some("bottom-progress-bar"))
        .expect("bottom-progress-bar");
    let bar_label = bar_el.label.unwrap_or_default();
    assert!(
        bar_label.contains("Cleanup / System Action"),
        "Tier 1 Mutation must win primary slot, got: {bar_label}"
    );

    let pill_el = rt
        .elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some("bottom-progress-more-pill"))
        .expect("bottom-progress-more-pill");
    let pill_texts: Vec<String> = rt
        .elements()
        .into_iter()
        .filter(|e| e.path.starts_with(&pill_el.path))
        .filter_map(|e| e.text)
        .collect();
    assert!(
        pill_texts.iter().any(|t| t == "+3"),
        "expected +3 pill, got {pill_texts:?}"
    );

    // Clicking the +3 pill opens jobs-drawer-modal.
    let (px, py) = rt
        .find("bottom-progress-more-pill")
        .expect("more pill center");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.frame(0.0);
    assert!(rt.state.jobs_drawer_open);
    assert!(rt.find("jobs-drawer-modal").is_some());

    // Closing and clicking the bar itself also opens jobs-drawer-modal.
    rt.update(|s, _| s.jobs_drawer_open = false);
    rt.frame(0.0);
    assert!(rt.find("jobs-drawer-modal").is_none());
    let (bx, by) = rt
        .find("bottom-progress-open-drawer")
        .expect("open drawer region");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    assert!(rt.state.jobs_drawer_open);
    assert!(rt.find("jobs-drawer-modal").is_some());
}

#[test]
fn bottom_bar_cancel_cancels_only_primary_job() {
    let mut state = make_base_state();
    let now = now_epoch_ms();
    state.running_tasks = vec![
        RunningTaskInfo {
            slot: TaskSlot::DiskTree,
            label: "Disk & Space Lens Scan".to_string(),
            detail: "Scanning /Users".to_string(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: now.saturating_sub(3_000),
            progress_fraction: None,
        },
        RunningTaskInfo {
            slot: TaskSlot::Mutation,
            label: "Cleanup / System Action".to_string(),
            detail: "Removing temp files".to_string(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: now.saturating_sub(1_000),
            progress_fraction: Some(0.5),
        },
    ];
    state.active_slot_count = 2;
    state.busy = true;

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(rt.find("bottom-progress-more-pill").is_some());

    let (cx, cy) = rt
        .find("bottom-progress-cancel-btn")
        .expect("bottom-progress-cancel-btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);

    assert_eq!(rt.state.running_tasks.len(), 1);
    assert_eq!(rt.state.running_tasks[0].slot, TaskSlot::DiskTree);
    assert!(rt.find("bottom-progress-bar").is_some());
    assert!(rt.find("bottom-progress-more-pill").is_none());

    let bar_label = rt
        .elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some("bottom-progress-bar"))
        .and_then(|el| el.label)
        .unwrap_or_default();
    assert!(
        bar_label.contains("Disk & Space Lens Scan"),
        "DiskTree should be promoted immediately after cancelling primary job, got {bar_label}"
    );
}

#[test]
fn completion_flash_auto_collapses_after_expiry() {
    let mut state = make_base_state();
    let now = now_epoch_ms();
    let expires_at_ms = now.saturating_add(2_500);
    state.last_completed_job = Some(CompletedJobNotice {
        label: "Cleaner & Privacy Scan".to_string(),
        duration_secs: 4,
        cancelled: false,
        failed: false,
        expires_at_ms,
    });

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("bottom-progress-bar").is_some());
    assert!(rt.find("bottom-progress-cancel-btn").is_none());
    let has_done =
        rt.elements().into_iter().filter_map(|e| e.text).any(|t| {
            t.contains("Done") && t.contains("Cleaner & Privacy Scan") && t.contains("4s")
        });
    assert!(has_done, "expected 'Done · Cleaner & Privacy Scan · 4s'");

    rt.update(|s, _| {
        assert!(s.prune_expired_completed_job(expires_at_ms + 1));
    });
    rt.frame(0.0);
    assert!(rt.state.last_completed_job.is_none());
    assert!(rt.find("bottom-progress-bar").is_none());
}
