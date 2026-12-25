#![cfg(feature = "rune-ui")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{
    DiskSizeBasis, DiskTreeNode, DiskTreeScanExtras, MAX_IPC_DISK_TREE_NODES, NodeProvenanceFlags,
    compact_disk_tree_for_ipc, count_disk_tree_nodes, dynamic_treemap_tile_cap,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::{CoreEvent, DeletionMode, Language, MockCoreBackend};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{DiskSubView, SpaceLensViewMode, format_bytes};
use broomie_gui::{
    GuiAction, GuiConfirmAction, GuiHost, GuiSection, GuiState, new_headless_runtime,
};
use chrono::{TimeZone, Utc};
use rune::Runtime;

fn dispatch_sync(rt: &mut Runtime<GuiState>, action: GuiAction) {
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, action);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn collect_texts(rt: &Runtime<GuiState>) -> Vec<String> {
    let mut out = Vec::new();
    for el in rt.elements() {
        if let Some(t) = &el.text {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        if let Some(l) = &el.label {
            let trimmed = l.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn dummy_clean_item(path: &str, bytes: u64) -> CleanItem {
    CleanItem {
        id: format!("probe:{path}"),
        cleaner_id: "probe.cleaner".to_string(),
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

fn make_multi_depth_tree() -> DiskTreeNode {
    let dt_old = Utc.with_ymd_and_hms(2023, 3, 10, 12, 0, 0).unwrap();
    let dt_new = Utc.with_ymd_and_hms(2026, 2, 1, 9, 0, 0).unwrap();

    let sparse_file = DiskTreeNode {
        name: "vm_disk.qcow2".to_string(),
        path: PathBuf::from("/probe/alpha/deep/vm_disk.qcow2"),
        size_bytes: 4_096,
        apparent_bytes: 500 * 1024 * 1024,
        file_count: 1,
        dir_count: 0,
        is_dir: false,
        modified_at: Some(dt_old),
        children: Vec::new(),
    };
    let dense_file = DiskTreeNode {
        name: "archive.tar.zst".to_string(),
        path: PathBuf::from("/probe/beta/archive.tar.zst"),
        size_bytes: 120 * 1024 * 1024,
        apparent_bytes: 120 * 1024 * 1024,
        file_count: 1,
        dir_count: 0,
        is_dir: false,
        modified_at: Some(dt_new),
        children: Vec::new(),
    };
    let deep_dir = DiskTreeNode {
        name: "deep".to_string(),
        path: PathBuf::from("/probe/alpha/deep"),
        size_bytes: sparse_file.size_bytes,
        apparent_bytes: sparse_file.apparent_bytes,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: Some(dt_old),
        children: vec![sparse_file],
    };
    let alpha = DiskTreeNode {
        name: "alpha".to_string(),
        path: PathBuf::from("/probe/alpha"),
        size_bytes: deep_dir.size_bytes,
        apparent_bytes: deep_dir.apparent_bytes,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: Some(dt_old),
        children: vec![deep_dir],
    };
    let beta = DiskTreeNode {
        name: "beta".to_string(),
        path: PathBuf::from("/probe/beta"),
        size_bytes: dense_file.size_bytes,
        apparent_bytes: dense_file.apparent_bytes,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: Some(dt_new),
        children: vec![dense_file],
    };
    DiskTreeNode {
        name: "probe".to_string(),
        path: PathBuf::from("/probe"),
        size_bytes: alpha.size_bytes + beta.size_bytes,
        apparent_bytes: alpha.apparent_bytes + beta.apparent_bytes,
        file_count: 2,
        dir_count: 3,
        is_dir: true,
        modified_at: Some(dt_new),
        children: vec![beta, alpha],
    }
}

#[test]
fn probe_1a_space_lens_view_switching_empty_single_and_multi_depth_trees() {
    let backend = MockCoreBackend::new();

    // 1. Empty directory tree
    let empty_tree = DiskTreeNode {
        name: "empty".to_string(),
        path: PathBuf::from("/empty"),
        size_bytes: 0,
        apparent_bytes: 0,
        file_count: 0,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    };
    // 2. Single-file tree (directory containing 1 file)
    let single_child_tree = DiskTreeNode {
        name: "single".to_string(),
        path: PathBuf::from("/single"),
        size_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "only.bin".to_string(),
            path: PathBuf::from("/single/only.bin"),
            size_bytes: 8_192,
            apparent_bytes: 8_192,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    // 3. Multi-depth tree
    let multi_tree = make_multi_depth_tree();

    for (label, tree) in [
        ("empty", empty_tree),
        ("single_file", single_child_tree),
        ("multi_depth", multi_tree),
    ] {
        let mut state = GuiState::from_backend(&backend);
        state.section = GuiSection::Disk;
        state.disk_subview = DiskSubView::SpaceLens;
        state.apply_event(CoreEvent::DiskTreeReady(tree));

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);
        rt.settle_all();

        for mode in SpaceLensViewMode::ALL {
            dispatch_sync(&mut rt, GuiAction::SetSpaceLensViewMode(mode));
            let audit = audit_runtime_layout(&rt, (1280.0, 900.0));
            assert!(
                audit.overflow_elements.is_empty(),
                "[{label} / {mode:?}] layout overflow: {:?}",
                audit.overflow_elements
            );

            match mode {
                SpaceLensViewMode::Treemap => {
                    if label == "empty" {
                        assert!(
                            rt.find("disk-treemap-empty-placeholder").is_some(),
                            "[{label}] Treemap should show empty placeholder"
                        );
                    } else {
                        assert!(
                            rt.find("disk-treemap").is_some(),
                            "[{label}] Treemap canvas missing"
                        );
                    }
                }
                SpaceLensViewMode::Sunburst => {
                    assert!(
                        rt.find("disk-sunburst").is_some(),
                        "[{label}] Sunburst missing"
                    );
                }
                SpaceLensViewMode::MillerColumns => {
                    assert!(
                        rt.find("disk-miller-columns").is_some(),
                        "[{label}] MillerColumns missing"
                    );
                }
                SpaceLensViewMode::FlatFiles => {
                    assert!(
                        rt.find("disk-flat-files-list").is_some(),
                        "[{label}] FlatFiles list missing"
                    );
                    if label != "empty" {
                        assert!(
                            rt.find("disk-flat-row-0").is_some(),
                            "[{label}] FlatFiles row 0 missing"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn probe_1b_size_basis_toggle_updates_flat_files_and_extensions_for_sparse_files() {
    let backend = MockCoreBackend::new();
    let tree = make_multi_depth_tree();
    let mut extras = DiskTreeScanExtras::default();
    extras.populate_precompacted_indices(&tree, 100);

    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(tree));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    dispatch_sync(
        &mut rt,
        GuiAction::SetSpaceLensViewMode(SpaceLensViewMode::FlatFiles),
    );

    // Under Allocated basis: archive.tar.zst (120 MiB) is row 0, vm_disk.qcow2 (4 KiB) is row 1.
    let texts_alloc = collect_texts(&rt);
    assert!(
        texts_alloc
            .iter()
            .any(|t| t.contains(&format_bytes(120 * 1024 * 1024))),
        "Allocated FlatFiles should display 120 MiB allocated size"
    );

    // Toggle to Apparent basis: vm_disk.qcow2 has apparent_bytes = 500 MiB (> 120 MiB),
    // so disk-flat-row-0 MUST display vm_disk.qcow2 AND 500.0 MiB (not 4.0 KiB allocated size!).
    dispatch_sync(
        &mut rt,
        GuiAction::SetDiskSizeBasis(DiskSizeBasis::Apparent),
    );
    let els = rt.elements();
    let row0 = els
        .iter()
        .find(|e| e.key.as_deref() == Some("disk-flat-row-0"))
        .expect("disk-flat-row-0");
    let row0_texts: Vec<String> = els
        .iter()
        .filter(|e| {
            e.rect[0] >= row0.rect[0] - 1.0
                && e.rect[1] >= row0.rect[1] - 1.0
                && e.rect[0] + e.rect[2] <= row0.rect[0] + row0.rect[2] + 1.0
                && e.rect[1] + e.rect[3] <= row0.rect[1] + row0.rect[3] + 1.0
        })
        .filter_map(|e| e.text.clone())
        .collect();
    assert!(
        row0_texts
            .iter()
            .any(|t| t.contains(&format_bytes(500 * 1024 * 1024))),
        "Apparent FlatFiles row-0 (vm_disk.qcow2) must display 500 MiB apparent size, got: {row0_texts:?}"
    );

    // Also verify cached extension breakdown switches basis to Apparent (qcow2 = 500 MiB > zst = 120 MiB).
    let (_, exts) = rt.state.cached_flat_file_index_and_extensions();
    assert_eq!(
        exts.first().map(|e| e.extension.as_str()),
        Some("qcow2"),
        "Apparent extension breakdown should rank .qcow2 (500 MiB) above .zst (120 MiB), got: {exts:?}"
    );
}

#[test]
fn probe_1c_treemap_other_tail_expansion_preserves_every_folded_child() {
    let backend = MockCoreBackend::new();
    let total_children = 150usize;
    let mut children = Vec::with_capacity(total_children);
    let mut total_size = 0u64;
    for i in 0..total_children {
        // Strictly descending unique sizes.
        let sz = ((total_children - i) as u64) * 10_000;
        total_size += sz;
        children.push(DiskTreeNode {
            name: format!("item_{i:03}.bin"),
            path: PathBuf::from(format!("/many/item_{i:03}.bin")),
            size_bytes: sz,
            apparent_bytes: sz,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        });
    }
    let tree = DiskTreeNode {
        name: "many".to_string(),
        path: PathBuf::from("/many"),
        size_bytes: total_size,
        apparent_bytes: total_size,
        file_count: total_children as u64,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children,
    };

    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(tree));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.settle_all();

    // Find the `"⊕ Other (N items)"` tile in the rendered treemap.
    let other_tile = rt
        .elements()
        .into_iter()
        .find(|e| {
            e.key
                .as_deref()
                .is_some_and(|k| k.starts_with("disk-treemap-tile-"))
                && e.label.as_deref().is_some_and(|l| l.contains("Other ("))
        })
        .expect("Other tail tile must be rendered when 150 children exceed dynamic cap");

    let other_label = other_tile.label.clone().unwrap_or_default();
    let folded_count: usize = other_label
        .split("Other (")
        .nth(1)
        .and_then(|s| s.split(" items)").next())
        .and_then(|n| n.parse().ok())
        .expect("parse folded count from Other label");
    let first_folded_idx = total_children - folded_count;
    let first_folded_name = format!("item_{first_folded_idx:03}.bin");

    // Click the Other tile (or toggle expansion) to filter the table to the folded tail.
    let ox = other_tile.rect[0] + other_tile.rect[2] * 0.5;
    let oy = other_tile.rect[1] + other_tile.rect[3] * 0.5;
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    rt.settle_all();
    assert!(rt.state.disk_treemap_other_expanded);

    // The very first row in the expanded "Other" child table MUST be `first_folded_name`!
    let first_row_text = rt.find("disk-tree-dir-0").is_some();
    assert!(first_row_text, "disk-tree-dir-0 must render");
    let row0_texts: Vec<String> = rt
        .elements()
        .into_iter()
        .filter(|e| {
            e.key.as_deref() == Some("disk-tree-dir-0")
                || e.label
                    .as_deref()
                    .is_some_and(|l| l.starts_with(&first_folded_name))
        })
        .filter_map(|e| e.label)
        .collect();
    assert!(
        row0_texts.iter().any(|l| l.contains(&first_folded_name)),
        "Expanded Other tail must include the first folded child `{first_folded_name}` (cap={}), got labels: {row0_texts:?}",
        dynamic_treemap_tile_cap(720.0, 450.0)
    );
}

#[test]
fn probe_1d_hover_decoupled_stage_and_exited_child_rehighlight() {
    let backend = MockCoreBackend::new();
    let tree = make_multi_depth_tree();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(tree));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.settle_all();

    // Hover /probe/beta while /probe/alpha is explicitly selected -> Stage button must target /probe/alpha (NOT hovered /probe/beta).
    dispatch_sync(
        &mut rt,
        GuiAction::SetDiskSelectedPath(Some(PathBuf::from("/probe/alpha"))),
    );
    dispatch_sync(
        &mut rt,
        GuiAction::SetDiskTreemapHover(Some(PathBuf::from("/probe/beta"))),
    );

    let (sx, sy) = rt
        .find("disk-treemap-stage-basket-btn")
        .expect("stage button");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);

    assert!(
        rt.state
            .collector_basket
            .items()
            .iter()
            .any(|i| i.path == *"/probe/alpha"),
        "Explicitly selected /probe/alpha must be staged"
    );
    assert!(
        !rt.state
            .collector_basket
            .items()
            .iter()
            .any(|i| i.path == *"/probe/beta"),
        "Hovered /probe/beta must NOT be staged by header Stage button"
    );

    // Drill into /probe/alpha -> /probe/alpha/deep, then Backspace / .. Up re-highlights exited child.
    dispatch_sync(
        &mut rt,
        GuiAction::DrillIntoDiskPath(PathBuf::from("/probe/alpha/deep")),
    );
    assert_eq!(rt.state.disk_breadcrumb, vec!["alpha", "deep"]);

    // Keyboard Backspace (KeyboardNavBack) pops to ["alpha"] and highlights /probe/alpha/deep.
    dispatch_sync(&mut rt, GuiAction::KeyboardNavBack);
    assert_eq!(rt.state.disk_breadcrumb, vec!["alpha"]);
    assert_eq!(
        rt.state.disk_selected_path,
        Some(PathBuf::from("/probe/alpha/deep"))
    );

    // Clicking `.. Up` button pops to root and highlights /probe/alpha.
    let (ux, uy) = rt.find("disk-breadcrumb-up").expect("disk-breadcrumb-up");
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(0.0);
    assert!(rt.state.disk_breadcrumb.is_empty());
    assert_eq!(
        rt.state.disk_selected_path,
        Some(PathBuf::from("/probe/alpha"))
    );
}

#[test]
fn probe_2_sticky_action_dock_all_hubs_and_disk_subviews() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(make_multi_depth_tree()));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.settle_all();

    // 1. SpaceLens always shows dock outside main-scroll.
    assert_eq!(
        rt.elements()
            .iter()
            .filter(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
            .count(),
        1
    );

    // 2. LargeOld never bleeds Collector Basket card (even when basket is populated);
    //    instead it renders its own single-model `disk-large-action-dock`.
    dispatch_sync(&mut rt, GuiAction::SetDiskSubView(DiskSubView::LargeOld));
    assert!(rt.find("disk-collector-basket-card").is_none());
    assert!(rt.find("disk-large-action-dock").is_some());

    dispatch_sync(
        &mut rt,
        GuiAction::ToggleCollectorBasketItem {
            path: PathBuf::from("/probe/alpha"),
            size_bytes: 4096,
            is_dir: true,
        },
    );
    assert!(
        rt.find("disk-collector-basket-card").is_none(),
        "LargeOld must not bleed Collector Basket dock"
    );
    assert!(rt.find("disk-large-action-dock").is_some());

    // 3. Basket renders exactly 1 card (zero duplicate).
    dispatch_sync(&mut rt, GuiAction::SetDiskSubView(DiskSubView::Basket));
    assert_eq!(
        rt.elements()
            .iter()
            .filter(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
            .count(),
        1
    );

    // 4. Duplicates and Insights never render the card.
    for sub in [DiskSubView::Duplicates, DiskSubView::Insights] {
        dispatch_sync(&mut rt, GuiAction::SetDiskSubView(sub));
        assert!(
            rt.find("disk-collector-basket-card").is_none(),
            "disk-collector-basket-card leaked in {sub:?}"
        );
    }

    // 5. All other Hubs (Overview, Clean, Recovery, Live, System, Logs) never render the card.
    for sec in [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Settings,
        GuiSection::Logs,
    ] {
        dispatch_sync(&mut rt, GuiAction::Navigate(sec));
        assert!(
            rt.find("disk-collector-basket-card").is_none(),
            "disk-collector-basket-card leaked on {sec:?}"
        );
    }
}

#[test]
fn probe_3_five_second_countdown_expiry_fires_once_and_cancel_aborts() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.stage_irreversible_countdown(
        "Permanent Clean".to_string(),
        GuiConfirmAction::CleanItems {
            section: GuiSection::Disk,
            items: vec![dummy_clean_item("/tmp/a.bin", 1024)],
            mode: DeletionMode::Permanent,
        },
        false,
        1_000,
    );

    // Before 5s: does not fire.
    assert!(state.tick_irreversible_countdown(5_999).is_none());
    assert!(state.pending_irreversible_countdown.is_some());

    // At 5s: fires exactly once and clears pending countdown.
    let first = state.tick_irreversible_countdown(6_000);
    assert!(first.is_some(), "countdown must fire at 5,000ms");
    assert!(state.pending_irreversible_countdown.is_none());
    let second = state.tick_irreversible_countdown(7_000);
    assert!(second.is_none(), "countdown must only fire once");

    // Cancel aborts cleanly in EN and VI.
    for lang in [Language::En, Language::Vi] {
        state.config.lang = lang;
        state.stage_irreversible_countdown(
            "Empty Trash".to_string(),
            GuiConfirmAction::EmptyTrash,
            false,
            10_000,
        );
        assert!(state.cancel_irreversible_countdown());
        assert!(state.pending_irreversible_countdown.is_none());
        assert!(state.tick_irreversible_countdown(20_000).is_none());
    }
}

#[test]
fn probe_4_precompacted_extras_survive_ipc_compaction_and_fallback_when_absent() {
    // Build a tree exceeding MAX_IPC_DISK_TREE_NODES (32,000) where deepest leaves are
    // collapsed by `compact_disk_tree_for_ipc`.
    let old_dt = Utc.with_ymd_and_hms(2021, 7, 15, 10, 0, 0).unwrap();
    let mut dirs = Vec::with_capacity(100);
    let mut root_size = 0u64;
    let mut root_app = 0u64;
    let mut root_files = 0u64;
    let mut root_dirs = 0u64;

    for d in 0..100usize {
        let mut subs = Vec::with_capacity(33);
        let mut d_sz = 0u64;
        let mut d_app = 0u64;
        let mut d_files = 0u64;
        for s in 0..33usize {
            let mut leaves = Vec::with_capacity(10);
            let mut s_sz = 0u64;
            for f in 0..10usize {
                let sz = 1024 + ((d * 33 + s) * 10 + f) as u64;
                s_sz += sz;
                leaves.push(DiskTreeNode {
                    name: format!("deep_{f}.mkv"),
                    path: PathBuf::from(format!("/big/d{d:02}/s{s:02}/deep_{f}.mkv")),
                    size_bytes: sz,
                    apparent_bytes: sz,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                    modified_at: Some(old_dt),
                    children: Vec::new(),
                });
            }
            d_sz += s_sz;
            d_app += s_sz;
            d_files += 10;
            subs.push(DiskTreeNode {
                name: format!("s{s:02}"),
                path: PathBuf::from(format!("/big/d{d:02}/s{s:02}")),
                size_bytes: s_sz,
                apparent_bytes: s_sz,
                file_count: 10,
                dir_count: 0,
                is_dir: true,
                modified_at: Some(old_dt),
                children: leaves,
            });
        }
        root_size += d_sz;
        root_app += d_app;
        root_files += d_files;
        root_dirs += 34;
        dirs.push(DiskTreeNode {
            name: format!("d{d:02}"),
            path: PathBuf::from(format!("/big/d{d:02}")),
            size_bytes: d_sz,
            apparent_bytes: d_app,
            file_count: d_files,
            dir_count: 33,
            is_dir: true,
            modified_at: Some(old_dt),
            children: subs,
        });
    }
    let mut tree = DiskTreeNode {
        name: "big".to_string(),
        path: PathBuf::from("/big"),
        size_bytes: root_size,
        apparent_bytes: root_app,
        file_count: root_files,
        dir_count: root_dirs,
        is_dir: true,
        modified_at: Some(old_dt),
        children: dirs,
    };

    assert!(count_disk_tree_nodes(&tree) > MAX_IPC_DISK_TREE_NODES);
    let mut extras = DiskTreeScanExtras::default();
    extras.populate_precompacted_indices(&tree, 1_000);

    let compacted = compact_disk_tree_for_ipc(&mut tree, MAX_IPC_DISK_TREE_NODES);
    assert!(compacted);
    assert!(count_disk_tree_nodes(&tree) <= MAX_IPC_DISK_TREE_NODES);

    // 1. With pre-compacted extras, FlatFiles & Age×MIME retain full 33,000-file totals!
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.apply_event(CoreEvent::DiskTreeReady(tree.clone()));
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

    let (flat, exts) = state.cached_flat_file_index_and_extensions();
    assert_eq!(flat.len(), 1_000);
    let mkv_ext = exts.iter().find(|e| e.extension == "mkv").expect("mkv ext");
    assert_eq!(
        mkv_ext.file_count, 33_000,
        "pre-compacted extension breakdown must preserve full 33,000 file count"
    );

    let (age, mime) = state.cached_age_matrix_and_mime();
    let jul_2021 = age
        .iter()
        .find(|c| c.year == 2021 && c.month == 7)
        .expect("2021-07 age cell");
    assert_eq!(jul_2021.file_count, 33_000);
    let video_mime = mime
        .iter()
        .find(|m| m.mime_group == "video")
        .expect("video mime");
    assert_eq!(video_mime.file_count, 33_000);

    // 2. Direct disk_tree injection WITHOUT extras falls back cleanly without panics.
    let mut direct_state = GuiState::from_backend(&backend);
    direct_state.ui_mode = broomie_gui::state::GuiUiMode::Power;
    direct_state.section = GuiSection::Disk;
    direct_state.disk_subview = DiskSubView::SpaceLens;
    direct_state.disk_view_mode = SpaceLensViewMode::FlatFiles;
    direct_state.apply_event(CoreEvent::DiskTreeReady(make_multi_depth_tree()));
    assert!(direct_state.disk_tree_extras.is_none());

    let (fb_flat, fb_exts) = direct_state.cached_flat_file_index_and_extensions();
    assert_eq!(fb_flat.len(), 2);
    assert_eq!(fb_exts.len(), 2);
    let (fb_age, fb_mime) = direct_state.cached_age_matrix_and_mime();
    assert_eq!(fb_age.len(), 2);
    // Both `vm_disk.qcow2` and `archive.tar.zst` classify under `archive` after VM image support.
    assert_eq!(fb_mime.len(), 1);

    let mut rt = new_headless_runtime(direct_state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.settle_all();
    assert!(rt.find("disk-flat-files-list").is_some());
    assert!(rt.find("disk-age-mime-card").is_some());

    // 3. Lazy subdirectory drill scan (`DiskTreeReady(subtree)` + `DiskTreeExtrasReady(sub_extras)`)
    //    must NOT wipe out the root's pre-compacted analytics & provenance!
    let mut drill_state = GuiState::from_backend(&backend);
    let mut parent = make_multi_depth_tree();
    // Simulate depth-pruned `alpha` directory
    parent.children[1].children.clear();
    let mut root_extras = DiskTreeScanExtras {
        permission_denied_count: 3,
        ..Default::default()
    };
    root_extras.provenance_by_path.insert(
        PathBuf::from("/probe/beta"),
        NodeProvenanceFlags::SPARSE_FILE,
    );
    root_extras.populate_precompacted_indices(&make_multi_depth_tree(), 100);

    drill_state.apply_event(CoreEvent::DiskTreeReady(parent));
    drill_state.apply_event(CoreEvent::DiskTreeExtrasReady(root_extras));
    drill_state.drill_into_disk_path(std::path::Path::new("/probe/alpha"));
    drill_state.disk_drill_scanning_path = Some(PathBuf::from("/probe/alpha"));

    let sub = make_multi_depth_tree().children[1].clone();
    let mut sub_extras = DiskTreeScanExtras::default();
    sub_extras.populate_precompacted_indices(&sub, 100);
    drill_state.apply_event(CoreEvent::DiskTreeReady(sub));
    drill_state.apply_event(CoreEvent::DiskTreeExtrasReady(sub_extras));

    let (_, post_exts) = drill_state.cached_flat_file_index_and_extensions();
    assert!(
        post_exts.iter().any(|e| e.extension == "tar.zst"),
        "Lazy subdir DiskTreeExtrasReady must not clobber root's precompacted extensions (.tar.zst): {post_exts:?}"
    );
}
