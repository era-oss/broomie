#![cfg(feature = "rune-ui")]

use std::path::{Path, PathBuf};
use std::time::Instant;

use broomie_core::analyzer::{
    DiskSizeBasis, DiskTreeCloudStats, DiskTreeNode, DiskTreeScanExtras, MediaDuplicateGroup,
    MediaDuplicateReport, MediaItem, MediaKind, NodeProvenanceFlags, SmartSelectStrategy,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::{CoreEvent, DeletionMode, MockCoreBackend};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{DiskSubView, DupesMode, SpaceLensViewMode};
use broomie_gui::{
    GuiAction, GuiConfirmAction, GuiConfirmModal, GuiHost, GuiSection, GuiState,
    new_headless_runtime,
};
use chrono::{TimeZone, Utc};

/// Constructs a deterministic 100,101-node `DiskTreeNode` fixture (1 root + 100 dirs +
/// 1,000 subdirs + 99,000 files) plus `DiskTreeScanExtras` with provenance flags, sparse
/// entries, cloud stats, and unreadable paths.
fn build_100k_space_lens_fixture() -> (DiskTreeNode, DiskTreeScanExtras) {
    let extensions = ["rs", "mp4", "jpg", "zip", "pdf", "log", "qcow2", "bin"];
    let base_dates = [
        Utc.with_ymd_and_hms(2024, 2, 14, 10, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2024, 11, 5, 15, 30, 0).unwrap(),
        Utc.with_ymd_and_hms(2025, 4, 20, 8, 15, 0).unwrap(),
        Utc.with_ymd_and_hms(2026, 1, 9, 18, 45, 0).unwrap(),
    ];

    let mut provenance_by_path = std::collections::BTreeMap::new();
    let mut top_children = Vec::with_capacity(100);
    let mut root_size = 0u64;
    let mut root_apparent = 0u64;
    let mut root_files = 0u64;
    let mut root_dirs = 0u64;

    for d in 0..100usize {
        let dir_path = PathBuf::from(format!("/scan_100k/dir_{d:03}"));
        let mut subdirs = Vec::with_capacity(10);
        let mut dir_size = 0u64;
        let mut dir_apparent = 0u64;
        let mut dir_files = 0u64;
        let mut dir_dirs = 0u64;

        for s in 0..10usize {
            let sub_path = dir_path.join(format!("sub_{s:02}"));
            let mut files = Vec::with_capacity(99);
            let mut sub_size = 0u64;
            let mut sub_apparent = 0u64;

            for f in 0..99usize {
                let idx = (d * 10 + s) * 99 + f;
                let ext = extensions[idx % extensions.len()];
                let name = format!("file_{f:02}.{ext}");
                let file_path = sub_path.join(&name);
                let size_bytes =
                    (((100 - d) * 10 + (10 - s)) as u64) * 512 + ((f as u64 + 1) * 128);
                let apparent_bytes = if ext == "qcow2" {
                    size_bytes * 4
                } else {
                    size_bytes
                };
                if ext == "qcow2" && f == 0 && s == 0 && d < 5 {
                    provenance_by_path.insert(file_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
                }
                sub_size += size_bytes;
                sub_apparent += apparent_bytes;
                files.push(DiskTreeNode {
                    name,
                    path: file_path,
                    size_bytes,
                    apparent_bytes,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                    modified_at: Some(base_dates[idx % base_dates.len()]),
                    children: Vec::new(),
                });
            }

            dir_size += sub_size;
            dir_apparent += sub_apparent;
            dir_files += 99;
            dir_dirs += 1;
            subdirs.push(DiskTreeNode {
                name: format!("sub_{s:02}"),
                path: sub_path,
                size_bytes: sub_size,
                apparent_bytes: sub_apparent,
                file_count: 99,
                dir_count: 0,
                is_dir: true,
                modified_at: Some(base_dates[s % base_dates.len()]),
                children: files,
            });
        }

        if d == 0 {
            provenance_by_path.insert(dir_path.clone(), NodeProvenanceFlags::FIRMLINK_TWIN);
        } else if d == 1 {
            provenance_by_path.insert(dir_path.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
        } else if d == 2 {
            provenance_by_path.insert(dir_path.clone(), NodeProvenanceFlags::PERMISSION_DENIED);
        } else if d == 3 {
            provenance_by_path.insert(dir_path.clone(), NodeProvenanceFlags::HARDLINK_DUPLICATE);
        } else if d == 4 {
            provenance_by_path.insert(dir_path.clone(), NodeProvenanceFlags::APFS_CLONE);
        }

        root_size += dir_size;
        root_apparent += dir_apparent;
        root_files += dir_files;
        root_dirs += 1 + dir_dirs;
        top_children.push(DiskTreeNode {
            name: format!("dir_{d:03}"),
            path: dir_path,
            size_bytes: dir_size,
            apparent_bytes: dir_apparent,
            file_count: dir_files,
            dir_count: dir_dirs,
            is_dir: true,
            modified_at: Some(base_dates[d % base_dates.len()]),
            children: subdirs,
        });
    }

    let tree = DiskTreeNode {
        name: "scan_100k".to_string(),
        path: PathBuf::from("/scan_100k"),
        size_bytes: root_size,
        apparent_bytes: root_apparent,
        file_count: root_files,
        dir_count: root_dirs,
        is_dir: true,
        modified_at: Some(base_dates[3]),
        children: top_children,
    };

    let extras = DiskTreeScanExtras {
        cloud_stats: DiskTreeCloudStats {
            placeholder_files: 12,
            placeholder_apparent_bytes: 256 * 1024 * 1024,
        },
        permission_denied_count: 2,
        unreadable_paths: vec![
            PathBuf::from("/scan_100k/dir_002"),
            PathBuf::from("/scan_100k/dir_002/protected"),
        ],
        provenance_by_path,
        ..Default::default()
    };

    (tree, extras)
}

fn count_nodes(node: &DiskTreeNode) -> usize {
    1 + node.children.iter().map(count_nodes).sum::<usize>()
}

fn dummy_clean_item(path: &str, bytes: u64) -> CleanItem {
    CleanItem {
        id: format!("test:{path}"),
        cleaner_id: "test.cleaner".to_string(),
        label: path.to_string(),
        path: PathBuf::from(path),
        allowed_root: Some(PathBuf::from("/tmp")),
        size_bytes: bytes,
        file_count: 1,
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

#[test]
fn space_lens_100k_nodes_steady_state_60fps_across_all_4_views() {
    let (tree, extras) = build_100k_space_lens_fixture();
    assert_eq!(count_nodes(&tree), 100_101);

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(tree));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));

    for mode in SpaceLensViewMode::ALL {
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SetSpaceLensViewMode(mode));
        });
        // Warm up caches and glyph metrics on mount.
        rt.frame(0.0);
        rt.frame(0.05);
        rt.settle_all();

        let t0 = Instant::now();
        rt.frame(0.016);
        let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!("SpaceLens 100k {mode:?} steady frame: {frame_ms:.2} ms");

        #[cfg(debug_assertions)]
        let budget_ms = 500.0;
        #[cfg(not(debug_assertions))]
        let budget_ms = 16.6;
        assert!(
            frame_ms < budget_ms,
            "SpaceLens 100k {mode:?} steady frame exceeded {budget_ms:.1}ms budget: {frame_ms:.2}ms"
        );

        let audit = audit_runtime_layout(&rt, (1280.0, 900.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "[{mode:?}] overflow detected on 100k fixture: {:?}",
            audit.overflow_elements
        );
    }

    // Verify Size on Disk (Allocated) vs File Size (Apparent) basis toggle updates Space Lens caches.
    let alloc_rects = rt.state.disk_treemap_v3_rects(480.0, 320.0);
    assert!(!alloc_rects.is_empty());
    let alloc_top = alloc_rects[0].rect.size_bytes;

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSizeBasis(DiskSizeBasis::Apparent));
    });
    rt.frame(0.0);
    let apparent_rects = rt.state.disk_treemap_v3_rects(480.0, 320.0);
    assert!(!apparent_rects.is_empty());
    assert!(
        apparent_rects[0].rect.size_bytes > alloc_top,
        "Apparent basis must exceed Allocated basis when sparse .qcow2 files are present"
    );
}

#[test]
fn sticky_action_dock_outside_main_scroll_and_strictly_gated() {
    let (tree, _extras) = build_100k_space_lens_fixture();
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(tree));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // 1. In DiskSubView::SpaceLens, "disk-collector-basket-card" renders strictly OUTSIDE "main-scroll".
    let elements = rt.elements();
    let main_scroll = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("main-scroll"))
        .expect("main-scroll element");
    let dock_cards: Vec<_> = elements
        .iter()
        .filter(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
        .collect();
    assert_eq!(dock_cards.len(), 1);
    let scroll_bottom = main_scroll.rect[1] + main_scroll.rect[3];
    assert!(
        dock_cards[0].rect[1] >= scroll_bottom - 1.0,
        "StickyActionDock ({:?}) must render below main-scroll ({:?})",
        dock_cards[0].rect,
        main_scroll.rect
    );

    // 2. In DiskSubView::LargeOld: renders single-model `disk-large-action-dock` outside main-scroll
    //    and never leaks `disk-collector-basket-card` even when Collector Basket is populated.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::LargeOld));
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("disk-collector-basket-card").is_none());
    let elements = rt.elements();
    let main_scroll = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("main-scroll"))
        .expect("main-scroll");
    let large_old_dock = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("disk-large-action-dock"))
        .expect("single-model sticky action dock shown in LargeOld");
    assert!(
        large_old_dock.rect[1] >= main_scroll.rect[1] + main_scroll.rect[3] - 1.0,
        "LargeOld dock ({:?}) must render below main-scroll ({:?})",
        large_old_dock.rect,
        main_scroll.rect
    );

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ToggleCollectorBasketItem {
                path: PathBuf::from("/scan_100k/dir_000"),
                size_bytes: 4096,
                is_dir: true,
            },
        );
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(
        rt.find("disk-collector-basket-card").is_none(),
        "LargeOld must not bleed Collector Basket card when basket is populated"
    );

    // 3. In DiskSubView::Basket: exactly 1 card rendered inside main-scroll (never duplicated).
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::Basket));
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let elements = rt.elements();
    let main_scroll = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("main-scroll"))
        .expect("main-scroll");
    let basket_cards: Vec<_> = elements
        .iter()
        .filter(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
        .collect();
    assert_eq!(basket_cards.len(), 1);
    assert!(
        basket_cards[0].rect[1] >= main_scroll.rect[1]
            && basket_cards[0].rect[1] < main_scroll.rect[1] + main_scroll.rect[3],
        "Basket view renders its own single card inside main-scroll"
    );

    // 4. Never rendered in Duplicates or other Hubs (Dashboard, Cleaner).
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::Duplicates));
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("disk-collector-basket-card").is_none());

    for hub_section in [GuiSection::Dashboard, GuiSection::Cleaner] {
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(hub_section));
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(rt.find("disk-collector-basket-card").is_none());
    }
}

#[test]
fn irreversible_countdown_cancels_cleanly_and_trash_dryrun_are_immediate() {
    let backend = MockCoreBackend::new();
    let base_state = GuiState::from_backend(&backend);

    // 1. Permanent, Shred, and EmptyTrash all stage the 5-second countdown undo bar;
    //    clicking Undo cancels cleanly without dispatching execution.
    for (label, action) in [
        (
            "Permanent",
            GuiConfirmAction::CleanItems {
                section: GuiSection::Disk,
                items: vec![dummy_clean_item("/tmp/perm_target.bin", 4096)],
                mode: DeletionMode::Permanent,
            },
        ),
        (
            "Shred",
            GuiConfirmAction::CleanItems {
                section: GuiSection::Disk,
                items: vec![dummy_clean_item("/tmp/shred_target.bin", 8192)],
                mode: DeletionMode::Shred,
            },
        ),
        ("EmptyTrash", GuiConfirmAction::EmptyTrash),
    ] {
        assert!(
            GuiState::is_irreversible_confirm_action(&action),
            "{label} must be treated as irreversible"
        );
        let mut st = base_state.clone();
        st.confirm_modal = Some(GuiConfirmModal {
            title: label.to_string(),
            message: format!("Confirm {label}"),
            is_danger: true,
            requires_checkbox: false,
            danger_acknowledged: true,
            item_count: 1,
            total_bytes: 4096,
            mode: Some(DeletionMode::Permanent),
            action,
        });

        let mut rt = new_headless_runtime(st, (1280.0, 900.0));
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
        });
        rt.frame(0.0);
        rt.frame(0.05);

        assert!(
            rt.state.pending_irreversible_countdown.is_some(),
            "{label} must stage pending_irreversible_countdown"
        );
        assert!(
            !rt.state.busy,
            "{label} must not begin execution before countdown finishes"
        );
        assert!(
            rt.find("irreversible-countdown-bar").is_some(),
            "{label} must render irreversible-countdown-bar"
        );

        let (cx, cy) = rt
            .find("irreversible-countdown-cancel-btn")
            .expect("cancel button");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);

        assert!(
            rt.state.pending_irreversible_countdown.is_none(),
            "{label} Undo must clear pending_irreversible_countdown"
        );
        assert!(!rt.state.busy);
        assert!(rt.find("irreversible-countdown-bar").is_none());
    }

    // 2. Expiration after 5,000ms returns the confirmed action for dispatch.
    let mut exp_state = base_state.clone();
    exp_state.stage_irreversible_countdown(
        "Shred".to_string(),
        GuiConfirmAction::CleanItems {
            section: GuiSection::Disk,
            items: vec![dummy_clean_item("/tmp/expire.bin", 2048)],
            mode: DeletionMode::Shred,
        },
        false,
        10_000,
    );
    assert!(exp_state.tick_irreversible_countdown(14_999).is_none());
    let remaining = exp_state
        .pending_irreversible_countdown
        .as_ref()
        .expect("still pending at 4999ms")
        .remaining_ms;
    assert_eq!(remaining, 1);

    let expired = exp_state
        .tick_irreversible_countdown(15_000)
        .expect("must fire at 5000ms");
    assert!(matches!(
        expired.0,
        GuiConfirmAction::CleanItems {
            mode: DeletionMode::Shred,
            ..
        }
    ));
    assert!(exp_state.pending_irreversible_countdown.is_none());

    // 3. Trash and DryRun remain immediate (never staged in countdown).
    for (label, mode) in [
        ("Trash", DeletionMode::Trash),
        ("DryRun", DeletionMode::DryRun),
    ] {
        let action = GuiConfirmAction::CleanItems {
            section: GuiSection::Disk,
            items: vec![dummy_clean_item("/tmp/immediate.bin", 1024)],
            mode,
        };
        assert!(!GuiState::is_irreversible_confirm_action(&action));
        let mut st = base_state.clone();
        st.confirm_modal = Some(GuiConfirmModal {
            title: label.to_string(),
            message: format!("Confirm {label}"),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 1024,
            mode: Some(mode),
            action,
        });
        let mut rt = new_headless_runtime(st, (1280.0, 900.0));
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
        });
        rt.frame(0.0);
        assert!(
            rt.state.pending_irreversible_countdown.is_none(),
            "{label} must remain immediate without 5s countdown"
        );
        assert!(rt.find("irreversible-countdown-bar").is_none());
    }
}

#[test]
fn media_dupes_2_zero_autoselect_diff_badges_and_adaptive_learning() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::Duplicates;
    state.dupes_mode = DupesMode::Media;

    let report = MediaDuplicateReport {
        scanned_images: 2,
        scanned_audio: 0,
        scanned_video: 0,
        video_skipped_no_ffmpeg: false,
        cache_hits: 0,
        groups: vec![MediaDuplicateGroup {
            group_key: "grp-media-1".to_string(),
            kind: MediaKind::Image,
            max_hamming_distance: 4,
            wasted_bytes: 1_000_000,
            items: vec![
                MediaItem {
                    path: PathBuf::from("/Photos/vacation_keep.dng"),
                    kind: MediaKind::Image,
                    size_bytes: 8_000_000,
                    width: Some(4000),
                    height: Some(3000),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: true,
                    dhash: Some(0x100),
                    audio_key: None,
                    exif_taken_at: Some(Utc.with_ymd_and_hms(2024, 5, 1, 12, 0, 0).unwrap()),
                    acoustic_fp: None,
                    is_recommended_keep: true,
                },
                MediaItem {
                    path: PathBuf::from("/Downloads/vacation_copy.jpg"),
                    kind: MediaKind::Image,
                    size_bytes: 1_000_000,
                    width: Some(1000),
                    height: Some(1000),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: false,
                    dhash: Some(0x10F),
                    audio_key: None,
                    exif_taken_at: Some(Utc.with_ymd_and_hms(2025, 1, 1, 12, 0, 0).unwrap()),
                    acoustic_fp: None,
                    is_recommended_keep: false,
                },
            ],
        }],
        total_wasted_bytes: 1_000_000,
    };
    state.apply_event(CoreEvent::MediaDuplicatesReady(report));

    // Zero auto-selection for perceptual similars on scan completion.
    assert!(state.selected_media_paths.is_empty());

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // Difference badges ("RAW", "+11.0 MP", "8.0× larger") & side-by-side thumbnails are rendered.
    let rendered_texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
    assert!(
        rendered_texts.iter().any(|t| t.contains("RAW")),
        "Expected RAW/Lossless difference badge in {rendered_texts:?}"
    );
    assert!(
        rendered_texts.iter().any(|t| t.contains("MP")),
        "Expected +MP difference badge in {rendered_texts:?}"
    );
    assert!(rt.find("disk-media-thumb-0-0").is_some());
    assert!(rt.find("disk-media-thumb-0-1").is_some());

    // Explicit Smart Select selects the lower-resolution copy while preserving Keep.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SelectMediaSimilars(SmartSelectStrategy::LowestResolution),
        );
    });
    rt.frame(0.0);
    assert!(
        rt.state
            .selected_media_paths
            .contains(Path::new("/Downloads/vacation_copy.jpg"))
    );
    assert!(
        !rt.state
            .selected_media_paths
            .contains(Path::new("/Photos/vacation_keep.dng"))
    );

    // Trigger Adaptive Learning banner after >= 3 manual overrides.
    rt.update(|s, _tx| {
        s.record_media_manual_override(Path::new("/Downloads/a.jpg"));
        s.record_media_manual_override(Path::new("/Downloads/b.jpg"));
        assert!(s.media_learning_prompt_strategy.is_none());
        s.record_media_manual_override(Path::new("/Downloads/c.jpg"));
        assert!(s.media_learning_prompt_strategy.is_some());
    });
    rt.frame(0.0);
    assert!(rt.find("disk-media-adaptive-learning-banner").is_some());

    let (ax, ay) = rt
        .find("disk-media-learning-accept-btn")
        .expect("accept adaptive rule button");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.find("disk-media-adaptive-learning-banner").is_none());
    assert!(
        rt.state
            .config
            .media_selection_learning
            .preferred_strategy
            .is_some()
    );
}
