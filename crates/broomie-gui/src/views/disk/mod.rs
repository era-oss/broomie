//! Disk & Space Lens 2.0 view:
//! 1. Space Lens & Tree: full-viewport 60/40 responsive Treemap 2.0 + scrollable Drill-down List,
//!    breadcrumbs + `.. Up`, `skeleton_treemap` while scanning, Floating Glass Sticky Collector Basket Dock
//! 2. Large & Old Files 2.0: interactive 5-bucket Size Distribution Histogram (`interactive_bar_chart`),
//!    file-category badges (`Video`, `Disk Image/ISO`, `Archive`, `Model/Data`), per-row `+ Stage` to
//!    Collector Basket, `skeleton_table_rows`, Floating Glass Sticky Collector Basket Dock
//! 3. Duplicates & Hygiene: Exact BLAKE3 + Reflink/Hardlink vs Perceptual Media + Hygiene/Broken Files
//! 4. Collector Basket: full review & execution tab with `RollingText` total size
//! 5. Insights & Snapshots: clean IA home for Hidden Space Insights, Volume Breakdown, Package Lens,
//!    and Disk Snapshots (with optional Custom Snapshot Label & 2-Snapshot Pair Diff selector).

mod basket;
mod duplicates;
mod insights;
mod large_old;
mod space_lens;

pub(crate) use basket::render_sticky_collector_basket_dock;
pub(crate) use large_old::render_sticky_large_old_dock;

use std::borrow::Cow;

use broomie_core::analyzer::{
    DiskTreeScanExtras, FlatFileEntry, LargeFileEntry, NodeProvenanceFlags,
};
use broomie_core::{DeletionMode, Language};
use broomie_i18n::{format_datetime, tr};
use rune::{Cx, El, Icon, SurfaceFit, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::HubTabItem;
#[cfg(feature = "rune-ui")]
use crate::components::inspector::{
    bento_card, empty_trash_header_pill, hub_tabs_bar_with_badges, status_pill,
};
use crate::state::{
    DiskSubView, DiskUiLocalState, FolderPickTarget, GuiAction, GuiState, LargeFileCategory,
    QuickLookState, format_bytes_localized,
};

pub(super) static ICON_TRASH: Icon = Icon {
    name: "broomie-disk-trash",
    view: 16.0,
    body: r#"<path d="M2.5 4.5H13.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><path d="M5.5 4.5V3A1 1 0 0 1 6.5 2H9.5A1 1 0 0 1 10.5 3V4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><path d="M4 4.5L4.7 13A1 1 0 0 0 5.7 14H10.3A1 1 0 0 0 11.3 13L12 4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.5 7.2V11.5M9.5 7.2V11.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) const HAMMING_PRESETS: [u32; 5] = [0, 4, 6, 10, 16];

#[cfg(test)]
const MIB: u64 = 1024 * 1024;
#[cfg(test)]
const GIB: u64 = 1024 * MIB;

pub(super) fn localized_deletion_mode(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

pub(super) fn localized_outcome_label(lang: Language, outcome: &str) -> Cow<'_, str> {
    if outcome.eq_ignore_ascii_case("failed") {
        Cow::Borrowed(tr(lang, "gui.disk.outcome.failed"))
    } else if outcome.eq_ignore_ascii_case("skipped")
        || outcome.eq_ignore_ascii_case("alreadydataless")
    {
        Cow::Borrowed(tr(lang, "gui.disk.outcome.skipped"))
    } else if outcome.eq_ignore_ascii_case("dryrun") {
        Cow::Borrowed(tr(lang, "gui.disk.outcome.dry_run"))
    } else if outcome.eq_ignore_ascii_case("trashed") {
        Cow::Borrowed(tr(lang, "gui.disk.outcome.trashed"))
    } else if outcome.eq_ignore_ascii_case("deleted") {
        Cow::Borrowed(tr(lang, "gui.disk.outcome.deleted"))
    } else {
        Cow::Borrowed(outcome)
    }
}

pub(super) fn sync_disk_local(state: &GuiState) -> DiskUiLocalState {
    let cur_ids: Vec<String> = state.disk_snapshots.iter().map(|s| s.id.clone()).collect();
    state
        .ephemeral
        .sync_disk_local(&state.disk_root, state.large_files.len(), cur_ids)
}

pub(super) fn update_disk_local(state: &GuiState, f: impl FnOnce(&mut DiskUiLocalState)) {
    state.ephemeral.update_disk_local(f);
}

pub(super) const SNAPSHOT_LABEL_PRESETS: [(Option<&str>, &str); 5] = [
    (None, "gui_m.disk.snap_preset_auto"),
    (Some("Pre-Cleanup"), "gui_m.disk.snap_preset_pre"),
    (Some("Weekly Baseline"), "gui_m.disk.snap_preset_weekly"),
    (Some("Post-Build"), "gui_m.disk.snap_preset_post"),
    (Some("Before Upgrade"), "gui_m.disk.snap_preset_upgrade"),
];

#[cfg(test)]
pub(super) fn large_size_bucket_for_bytes(bytes: u64) -> usize {
    if bytes >= 5 * GIB {
        4
    } else if bytes >= GIB {
        3
    } else if bytes >= 500 * MIB {
        2
    } else if bytes >= 250 * MIB {
        1
    } else {
        0
    }
}

pub(super) fn large_size_bucket_label(bucket: usize) -> &'static str {
    match bucket {
        0 => "< 250 MB",
        1 => "250–500MB",
        2 => "500MB–1GB",
        3 => "1–5GB",
        _ => ">5GB",
    }
}

pub(super) fn large_file_category_badge(
    theme: &BroomieTheme,
    lang: Language,
    entry: &LargeFileEntry,
) -> El {
    let k = &theme.kit;
    let cat = LargeFileCategory::from_entry(entry);
    let label = tr(lang, cat.i18n_key());
    let fg = match cat {
        LargeFileCategory::Videos => theme.chart_palette[0],
        LargeFileCategory::DiskImages => k.c.warning.fg,
        LargeFileCategory::Archives => k.c.info.fg,
        LargeFileCategory::VirtualMachines => theme.chart_palette[2],
        LargeFileCategory::ModelsAndData => theme.chart_palette[3],
        LargeFileCategory::Other => k.c.text_muted,
    };
    let bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        fg.alpha(if theme.dark { 0.16 } else { 0.12 })
    };
    let border = if theme.is_high_contrast() {
        fg
    } else {
        fg.alpha(0.36)
    };
    status_pill(theme, label, fg, bg, border)
}

pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    let large_count = state.large_files.len();
    let dupes_count = state
        .duplicates
        .as_ref()
        .map(|d| d.groups.len())
        .unwrap_or(0)
        + state
            .media_duplicates
            .as_ref()
            .map(|m| m.groups.len())
            .unwrap_or(0);
    let basket_count = state.collector_basket.len();
    let insights_count = state.hidden_space_insights.len() + state.disk_snapshots.len();

    let tab_specs: Vec<HubTabItem<'_>> = DiskSubView::ALL
        .iter()
        .map(|&v| {
            let mut item = HubTabItem::new(
                tr(lang, v.i18n_key()),
                state.disk_subview == v,
                GuiAction::SetDiskSubView(v),
            );
            match v {
                DiskSubView::LargeOld if large_count > 0 => {
                    item = item.badge(large_count.to_string());
                }
                DiskSubView::Duplicates if dupes_count > 0 => {
                    item = item.badge(dupes_count.to_string());
                }
                DiskSubView::Basket if basket_count > 0 => {
                    item = item
                        .badge(basket_count.to_string())
                        .badge_color(k.c.warning.fg);
                }
                DiskSubView::Insights if insights_count > 0 => {
                    item = item.badge(insights_count.to_string());
                }
                _ => {}
            }
            item
        })
        .collect();

    let trailing = if state.disk_subview == DiskSubView::SpaceLens {
        None
    } else {
        let root_label = if state.disk_root.as_os_str().is_empty() {
            tr(lang, "picker.home_root").to_string()
        } else {
            state.disk_root.display().to_string()
        };
        let mut trailing_row = row()
            .min_w(0.0)
            .shrink()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(tr(lang, "picker.choose_folder"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PickFolder(FolderPickTarget::DiskRoot));
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "jobs.run_in_bg"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(!matches!(
                        state.runtime_info.mode,
                        broomie_core::BackendMode::Daemon { .. }
                    ))
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitDiskBackgroundJob);
                    })
                    .build(k),
            );
        if matches!(
            state.disk_subview,
            DiskSubView::LargeOld | DiskSubView::Duplicates | DiskSubView::Basket
        ) {
            trailing_row = trailing_row.child(empty_trash_header_pill(state, theme, dispatch));
        }
        Some(
            trailing_row.child(
                el().min_w(0.0).shrink().max_w(260.0).child(
                    text(format!("{}: {root_label}", tr(lang, "picker.current_root")))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
            ),
        )
    };

    let header_bar = el()
        .key("disk-summary")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar_with_badges(
            theme,
            "disk-subview-tabs",
            &tab_specs,
            trailing,
            reduced_motion,
            dispatch,
        ));

    let (win_w, win_h) = cx.window_size();
    let sidebar_w = state.widgets.sidebar_pane.shown_width();
    let inspector_w = state.widgets.inspector_pane.shown_width();
    // Account for main-scroll horizontal padding (40px) + outer chrome margin.
    let avail_w = (win_w - sidebar_w - inspector_w - 48.0).max(260.0);

    let body = match state.disk_subview {
        DiskSubView::SpaceLens => space_lens::render_space_lens(
            host,
            state,
            theme,
            avail_w,
            win_h,
            reduced_motion,
            layer,
            dispatch,
        ),
        DiskSubView::LargeOld => {
            large_old::render_large_old(host, state, theme, reduced_motion, layer, dispatch)
        }
        DiskSubView::Duplicates => {
            duplicates::render_dupes_hygiene(state, theme, reduced_motion, layer, dispatch)
        }
        DiskSubView::Basket => {
            basket::render_collector_basket_tab(state, theme, reduced_motion, dispatch)
        }
        DiskSubView::Insights => insights::render_insights_and_snapshots(state, theme, dispatch),
    };

    let mut root_col = col()
        .key("view-disk")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(header_bar);

    if let Some(ql) = &state.quick_look
        && matches!(
            state.disk_subview,
            DiskSubView::SpaceLens | DiskSubView::LargeOld | DiskSubView::Duplicates
        )
    {
        root_col = root_col.child(render_quick_look_drawer(state, ql, theme, lang, dispatch));
    }

    root_col.child(body)
}

fn render_quick_look_drawer<S: GuiHost>(
    state: &GuiState,
    ql: &QuickLookState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let close_btn = Button::new(tr(lang, "modal.btn_close"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Mini)
        .icon(&glyphs::CLOSE)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseQuickLook);
        })
        .build(k)
        .key("disk-quick-look-close-btn");

    let mut meta_pills = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(status_pill(
            theme,
            tr(lang, "gui.disk.quick_look_readonly"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ))
        .child(status_pill(
            theme,
            format_bytes_localized(lang, ql.size_bytes),
            k.c.text_base,
            k.c.layer_02,
            k.c.border_muted,
        ));

    if ql.is_remote_readonly {
        meta_pills = meta_pills.child(status_pill(
            theme,
            tr(lang, "gui.disk.rclone_readonly_badge"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }
    if ql.is_cloud_placeholder {
        meta_pills = meta_pills.child(status_pill(
            theme,
            tr(lang, "gui.disk.quick_look_cloud_disabled"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }
    if let Some((w, h)) = ql.dimensions {
        meta_pills = meta_pills.child(status_pill(
            theme,
            format!("{w}×{h}"),
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_muted,
        ));
    }
    if let Some(mtime) = ql.modified_at {
        meta_pills = meta_pills.child(status_pill(
            theme,
            format_datetime(lang, mtime),
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_muted,
        ));
    }

    let mut details = col()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .gap(6.0)
        .child(
            text(ql.path.display().to_string())
                .font(theme.ty_mono_path)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(meta_pills);

    if let Some(exif) = &ql.exif_summary {
        details = details.child(
            text(exif)
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if let Some(excerpt) = &ql.text_excerpt {
        details = details.child(
            col()
                .key("disk-quick-look-text-excerpt")
                .w_full()
                .min_w(0.0)
                .max_h(120.0)
                .padding(8.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(excerpt)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    let mut content = row()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .items_start()
        .flex_wrap();
    if let Some((cached_path, px)) = &state.widgets.quick_look_pixels
        && *cached_path == ql.path
    {
        content = content.child(
            el().key("disk-quick-look-thumb")
                .w(160.0)
                .h(120.0)
                .radius(k.radius.xs)
                .pixels_fit(px, SurfaceFit::Fit),
        );
    } else if let Some(px) = state.widgets.media_thumbnail_pixels.get(&ql.path) {
        content = content.child(
            el().key("disk-quick-look-thumb")
                .w(160.0)
                .h(120.0)
                .radius(k.radius.xs)
                .pixels_fit(px, SurfaceFit::Fit),
        );
    }
    content = content.child(details);

    let header_actions = row().gap(6.0).center_y().child(spacer()).child(close_btn);

    bento_card(
        theme,
        "disk-quick-look-drawer",
        format!("{}: {}", tr(lang, "gui.disk.quick_look"), ql.name),
        None,
        None,
        None,
        vec![header_actions],
        content,
    )
}

pub(super) fn render_provenance_badges(
    theme: &BroomieTheme,
    lang: Language,
    flags: NodeProvenanceFlags,
    is_power: bool,
) -> Vec<El> {
    let k = &theme.kit;
    let mut badges = Vec::new();
    let specs = [
        (
            NodeProvenanceFlags::PERMISSION_DENIED,
            "[Denied]",
            "space_lens.prov_denied_tip",
            k.c.danger,
            true,
        ),
        (
            NodeProvenanceFlags::FIRMLINK_TWIN,
            "[Firmlink]",
            "space_lens.prov_firmlink_tip",
            k.c.info,
            false,
        ),
        (
            NodeProvenanceFlags::SKIPPED_MOUNT,
            "[Mount]",
            "space_lens.prov_mount_tip",
            k.c.info,
            false,
        ),
        (
            NodeProvenanceFlags::CLOUD_PLACEHOLDER,
            "[Cloud-only]",
            "space_lens.prov_cloud_placeholder_tip",
            k.c.info,
            true,
        ),
        (
            NodeProvenanceFlags::SPARSE_FILE,
            "[Sparse]",
            "space_lens.prov_sparse_tip",
            k.c.warning,
            false,
        ),
        (
            NodeProvenanceFlags::APFS_CLONE,
            "[Clone]",
            "space_lens.prov_clone_tip",
            k.c.info,
            false,
        ),
        (
            NodeProvenanceFlags::HARDLINK_DUPLICATE,
            "[Hardlink]",
            "space_lens.prov_hardlink_tip",
            k.c.warning,
            false,
        ),
        (
            NodeProvenanceFlags::REFLINK_RECLAIMABLE,
            "[Reflink]",
            "worktree.reflink_tip",
            k.c.success,
            false,
        ),
    ];
    for (bit, short_lbl, tip_key, role, show_in_standard) in specs {
        if (show_in_standard || is_power) && flags.contains(bit) {
            let tip = tr(lang, tip_key);
            badges.push(
                status_pill(theme, short_lbl, role.fg, role.bg, role.border)
                    .label(format!("{short_lbl}: {tip}")),
            );
        }
    }
    badges
}

pub(super) fn flat_file_provenance_flags(
    extras: Option<&DiskTreeScanExtras>,
    entry: &FlatFileEntry,
) -> NodeProvenanceFlags {
    let mut entry_flags = extras
        .and_then(|ex| ex.provenance_by_path.get(&entry.path).copied())
        .unwrap_or(NodeProvenanceFlags::NONE);
    if !entry_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER)
        && entry.size_bytes > 0
        && entry.apparent_bytes > entry.size_bytes.saturating_mul(3) / 2
    {
        entry_flags.insert(NodeProvenanceFlags::SPARSE_FILE);
    }
    entry_flags
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use broomie_core::storage::DiskSnapshotSummary;
    use broomie_core::{CoreBackend, MockCoreBackend};

    use super::{
        GIB, MIB, large_size_bucket_for_bytes, large_size_bucket_label, sync_disk_local,
        update_disk_local,
    };
    use crate::GuiAdapter;

    #[test]
    fn large_size_buckets_include_50_to_100_mib_and_sum_to_total() {
        let sizes = [
            50 * MIB,
            75 * MIB,
            99 * MIB,
            100 * MIB,
            249 * MIB,
            250 * MIB,
            500 * MIB,
            GIB,
            5 * GIB,
            12 * GIB,
        ];
        assert_eq!(large_size_bucket_label(0), "< 250 MB");
        assert_eq!(large_size_bucket_for_bytes(50 * MIB), 0);
        assert_eq!(large_size_bucket_for_bytes(99 * MIB), 0);
        assert_eq!(large_size_bucket_for_bytes(250 * MIB), 1);
        assert_eq!(large_size_bucket_for_bytes(500 * MIB), 2);
        assert_eq!(large_size_bucket_for_bytes(GIB), 3);
        assert_eq!(large_size_bucket_for_bytes(5 * GIB), 4);

        let mut counts = [0usize; 5];
        for sz in sizes {
            counts[large_size_bucket_for_bytes(sz)] += 1;
        }
        assert_eq!(counts.iter().sum::<usize>(), sizes.len());
        assert_eq!(counts, [5, 1, 1, 1, 2]);
    }

    #[test]
    fn disk_local_is_isolated_across_instances_and_prunes_stale_snapshot_ids() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut st_a = adapter.initial_state();
        let mut st_b = adapter.initial_state();

        let make_snap = |id: &str| DiskSnapshotSummary {
            id: id.to_string(),
            root_path: "/tmp".to_string(),
            label: Some(id.to_string()),
            captured_at_ms: 1000,
            total_bytes: 1000,
            file_count: 2,
            dir_count: 1,
        };

        st_a.disk_snapshots = vec![make_snap("snap-1"), make_snap("snap-2")];
        st_b.disk_snapshots = vec![make_snap("snap-1"), make_snap("snap-2")];
        let _ = sync_disk_local(&st_a);
        update_disk_local(&st_a, |entry| {
            entry.pair_before_id = Some("snap-1".to_string());
            entry.pair_after_id = Some("snap-2".to_string());
            entry.snapshot_label_preset = 3;
        });

        // Unrelated GuiState instance must NOT inherit st_a's thread-local state.
        let b_local = sync_disk_local(&st_b);
        assert_eq!(b_local.pair_before_id, None);
        assert_eq!(b_local.pair_after_id, None);
        assert_eq!(b_local.snapshot_label_preset, 0);

        // Removing snap-2 from st_a prunes pair_after_id while keeping valid pair_before_id.
        st_a.disk_snapshots = vec![make_snap("snap-1"), make_snap("snap-3")];
        let a_pruned = sync_disk_local(&st_a);
        assert_eq!(a_pruned.pair_before_id.as_deref(), Some("snap-1"));
        assert_eq!(a_pruned.pair_after_id, None);

        // Changing disk_root resets pair selections cleanly.
        st_a.disk_root = PathBuf::from("/var/tmp/other");
        let a_reset = sync_disk_local(&st_a);
        assert_eq!(a_reset.pair_before_id, None);
        assert_eq!(a_reset.pair_after_id, None);
    }

    #[test]
    fn flat_files_never_mislabels_cloud_placeholder_as_sparse() {
        use broomie_core::analyzer::{
            DiskTreeScanExtras, FileVisualCategory, FlatFileEntry, NodeProvenanceFlags,
        };

        let cloud_path = PathBuf::from("/Users/alice/OneDrive/invoice.zip");
        let mut extras = DiskTreeScanExtras::default();
        extras
            .provenance_by_path
            .insert(cloud_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
        let cloud_entry = FlatFileEntry {
            path: cloud_path,
            name: "invoice.zip".to_string(),
            extension: "zip".to_string(),
            category: FileVisualCategory::Archive,
            size_bytes: 0,
            apparent_bytes: 10 * 1024 * 1024,
            modified_at: None,
        };
        let flags = super::flat_file_provenance_flags(Some(&extras), &cloud_entry);
        assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));

        let sparse_entry = FlatFileEntry {
            path: PathBuf::from("/Users/alice/VMs/disk.qcow2"),
            name: "disk.qcow2".to_string(),
            extension: "qcow2".to_string(),
            category: FileVisualCategory::Archive,
            size_bytes: 1024 * 1024,
            apparent_bytes: 10 * 1024 * 1024,
            modified_at: None,
        };
        let sparse_flags = super::flat_file_provenance_flags(Some(&extras), &sparse_entry);
        assert!(sparse_flags.contains(NodeProvenanceFlags::SPARSE_FILE));
        assert!(!sparse_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
    }

    #[tokio::test]
    async fn space_lens_chrome_merges_controls_and_tools_overflow_menu() {
        use rune::{Env, Runtime};

        use crate::state::{DiskSubView, GuiSection};
        use crate::view_gui;

        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::Disk)
            .await
            .expect("refresh disk");
        state.section = GuiSection::Disk;
        state.disk_subview = DiskSubView::SpaceLens;

        let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("disk-volumes-refresh-btn").is_none());
        assert!(rt.find("disk-choose-folder-btn").is_some());
        assert!(rt.find("disk-scan-root-pill").is_some());
        assert!(rt.find("disk-view-mode-switcher").is_some());
        let (tx, ty) = rt.find("disk-tools-trigger").expect("disk-tools-trigger");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert!(rt.find("space-lens-export-svg-btn").is_some());
        assert!(rt.find("space-lens-export-png-btn").is_some());
        assert!(rt.find("disk-run-bg-btn").is_some());
        assert!(rt.find("disk-reflink-overlay-btn").is_some());
    }
}
