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

use std::borrow::Cow;
use std::path::PathBuf;

use broomie_core::analyzer::{
    DedupeAction, DiskColorMode, DiskSizeBasis, DiskTreeScanExtras, FileVisualCategory,
    FlatFileEntry, LargeFileEntry, MediaDiffBadge, NodeProvenanceFlags, SmartSelectStrategy,
    compute_media_diff_badges,
};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    CleanItemOutcome, DeletionMode, HiddenSpaceInsightGuidance, Language,
    classify_hidden_space_insight,
};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_pick};
use chrono::Utc;
use rune::{Align, Cx, El, Icon, ScrollSpec, SurfaceFit, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, Progress, RollingText, ScrollBar, SegmentedControl, SortDir, Switch, Table,
    TableColumn, TableStyle, TextInput, Tree, TreeItem, glyphs,
};

use crate::components::charts::{
    interactive_bar_chart, interactive_sunburst, interactive_treemap_v3, treemap_tile_color,
};
use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, SortMenuOption, active_filter_chips_bar,
    filter_count_label, filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_search_input, filter_segment_track, filter_trigger_button,
    is_filter_menu_open, list_selection_header, sort_menu_control, tools_overflow_menu,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, MetricTile, MetricTileSize, StickyActionDock, apply_card_surface,
    bento_card, copyable_command_box_localized, deletion_mode_bar_for_mode,
    deletion_mode_pills_compact, deletion_mode_pills_compact_keyed, empty_state,
    hub_tabs_bar_with_badges, kv_row, neutral_badge, risk_badge, section_card, status_pill,
    unified_empty_state,
};
use crate::components::skeleton::{skeleton_table_rows, skeleton_treemap};
use crate::state::disk::media_smart_strategy_i18n_key;
use crate::state::{
    AgeThresholdFilter, BasketPathStatus, DiskSortBy, DiskSubView, DiskUiLocalState, DupesMode,
    FilePickTarget, FolderPickTarget, GUI_LARGE_FILE_THRESHOLDS_MB, GUI_LIST_PAGE_SIZE, GuiAction,
    GuiListKind, GuiState, LargeFileCategory, LargeFileSortBy, RmaExportFormat, SpaceLensViewMode,
    format_bytes, format_compact_parent_path, format_signed_i128_bytes,
    is_likely_protected_large_path,
};

static ICON_TRASH: Icon = Icon {
    name: "broomie-disk-trash",
    view: 16.0,
    body: r#"<path d="M2.5 4.5H13.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><path d="M5.5 4.5V3A1 1 0 0 1 6.5 2H9.5A1 1 0 0 1 10.5 3V4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><path d="M4 4.5L4.7 13A1 1 0 0 0 5.7 14H10.3A1 1 0 0 0 11.3 13L12 4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.5 7.2V11.5M9.5 7.2V11.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};
use crate::theme::BroomieTheme;
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

const HAMMING_PRESETS: [u32; 5] = [0, 4, 6, 10, 16];

#[cfg(test)]
const MIB: u64 = 1024 * 1024;
#[cfg(test)]
const GIB: u64 = 1024 * MIB;

fn localized_deletion_mode(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

fn localized_outcome_label(lang: Language, outcome: &str) -> Cow<'_, str> {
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

fn sync_disk_local(state: &GuiState) -> DiskUiLocalState {
    let cur_ids: Vec<String> = state.disk_snapshots.iter().map(|s| s.id.clone()).collect();
    state
        .ephemeral
        .sync_disk_local(&state.disk_root, state.large_files.len(), cur_ids)
}

fn update_disk_local(state: &GuiState, f: impl FnOnce(&mut DiskUiLocalState)) {
    state.ephemeral.update_disk_local(f);
}

const SNAPSHOT_LABEL_PRESETS: [(Option<&str>, &str, &str); 5] = [
    (None, "Auto (Timestamp)", "Tự động (Thời gian)"),
    (Some("Pre-Cleanup"), "Pre-Cleanup", "Trước khi dọn"),
    (Some("Weekly Baseline"), "Weekly Baseline", "Mốc hàng tuần"),
    (Some("Post-Build"), "Post-Build", "Sau khi build"),
    (Some("Before Upgrade"), "Before Upgrade", "Trước nâng cấp"),
];

#[cfg(test)]
fn large_size_bucket_for_bytes(bytes: u64) -> usize {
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

fn large_size_bucket_label(bucket: usize) -> &'static str {
    match bucket {
        0 => "< 250 MB",
        1 => "250–500MB",
        2 => "500MB–1GB",
        3 => "1–5GB",
        _ => ">5GB",
    }
}

fn large_file_category_badge(theme: &BroomieTheme, lang: Language, entry: &LargeFileEntry) -> El {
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

    let root_label = if state.disk_root.as_os_str().is_empty() {
        tr(lang, "picker.home_root").to_string()
    } else {
        state.disk_root.display().to_string()
    };

    let trailing = row()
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
        )
        .child(
            text(format!("{}: {root_label}", tr(lang, "picker.current_root")))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate(),
        );

    let header_bar = el()
        .key("disk-summary")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar_with_badges(
            theme,
            "disk-subview-tabs",
            &tab_specs,
            Some(trailing),
            reduced_motion,
            dispatch,
        ));

    let (win_w, win_h) = cx.window_size();
    let sidebar_w = state.widgets.sidebar_pane.shown_width();
    let inspector_w = state.widgets.inspector_pane.shown_width();
    // Account for main-scroll horizontal padding (40px) + outer chrome margin.
    let avail_w = (win_w - sidebar_w - inspector_w - 48.0).max(260.0);

    let body = match state.disk_subview {
        DiskSubView::SpaceLens => render_space_lens(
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
            render_large_old(host, state, theme, reduced_motion, layer, dispatch)
        }
        DiskSubView::Duplicates => {
            render_dupes_hygiene(state, theme, reduced_motion, layer, dispatch)
        }
        DiskSubView::Basket => render_collector_basket_tab(state, theme, reduced_motion, dispatch),
        DiskSubView::Insights => render_insights_and_snapshots(state, theme, dispatch),
    };

    col()
        .key("view-disk")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(header_bar)
        .child(body)
}

fn render_provenance_badges(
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

fn render_space_lens_top_strip<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    wide_split: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let is_power = state.ui_mode.is_power();

    let visible_modes: Vec<SpaceLensViewMode> = SpaceLensViewMode::ALL
        .iter()
        .copied()
        .filter(|m| m.visible_in(state.ui_mode))
        .collect();
    let view_labels: Vec<&str> = visible_modes
        .iter()
        .map(|m| tr(lang, m.i18n_key()))
        .collect();
    let view_idx = visible_modes
        .iter()
        .position(|&m| m == state.disk_view_mode);
    let visible_modes_pick = visible_modes.clone();
    let view_switcher = SegmentedControl::new(&view_labels, view_idx)
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&mode) = visible_modes_pick.get(idx) {
                dispatch(s, tx, GuiAction::SetSpaceLensViewMode(mode));
            }
        })
        .build(k)
        .key("disk-view-mode-switcher");

    let mut top_bar = row()
        .key("disk-v3-controls-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(view_switcher);

    if is_power {
        let basis_labels = [
            tr(lang, "space_lens.basis_allocated"),
            tr(lang, "space_lens.basis_apparent"),
        ];
        let basis_idx = Some(match state.disk_size_basis {
            DiskSizeBasis::Allocated => 0,
            DiskSizeBasis::Apparent => 1,
        });
        let basis_toggle = SegmentedControl::new(&basis_labels, basis_idx)
            .fit()
            .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                let next = if idx == 1 {
                    DiskSizeBasis::Apparent
                } else {
                    DiskSizeBasis::Allocated
                };
                dispatch(s, tx, GuiAction::SetDiskSizeBasis(next));
            })
            .build(k)
            .key("disk-size-basis-toggle");

        top_bar = top_bar.child(basis_toggle);

        if wide_split {
            let wide_tree_btn = filter_trigger_button(
                theme,
                "disk-wide-tree-toggle",
                tr(lang, "space_lens.toggle_tree"),
                None,
                Some(tr(lang, "space_lens.toggle_tree")),
                0,
                false,
                state.disk_show_wide_tree,
                GuiAction::ToggleDiskWideTree,
                dispatch,
            );
            top_bar = top_bar.child(wide_tree_btn);
        }
    }

    if let Some(bd) = &state.volume_space_breakdown
        && bd
            .reconciliation
            .as_ref()
            .is_some_and(|r| r.has_significant_discrepancy)
    {
        top_bar = top_bar.child(filter_trigger_button(
            theme,
            "disk-discrepancy-badge",
            tr(lang, "space_lens.discrepancy_badge"),
            None,
            Some(tr(lang, "space_lens.discrepancy_badge")),
            1,
            false,
            false,
            GuiAction::SetDiskSubView(DiskSubView::Insights),
            dispatch,
        ));
    }

    let mut strip = col().w_full().min_w(0.0).gap(6.0).child(top_bar);

    // Mounted Volume Quick-Switcher (with capacity bars & read-only/.dmg toggle)
    if !state.mounted_volumes.is_empty() {
        let mut vol_row = row()
            .key("disk-volume-switcher")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "space_lens.volumes_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        for (vidx, vol) in state
            .mounted_volumes
            .iter()
            .filter(|v| state.disk_include_readonly_mounts || (!v.is_read_only && !v.is_disk_image))
            .take(6)
            .enumerate()
        {
            let mp = vol.mount_point.clone();
            let active_vol = state.disk_root == vol.mount_point;
            let pct = if vol.total_bytes > 0 {
                (vol.used_bytes as f32 / vol.total_bytes as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let ro_tag = if vol.is_disk_image {
                " .dmg"
            } else if vol.is_read_only {
                " RO"
            } else {
                ""
            };
            let vol_title = format!("{}{}", vol.name, ro_tag);
            let vol_usage = format!(
                "{}/{}",
                format_bytes(vol.used_bytes),
                format_bytes(vol.total_bytes)
            );
            let label = format!("{vol_title} ({vol_usage})");
            vol_row = vol_row.child(
                col()
                    .key(format!("disk-volume-chip-{vidx}"))
                    .role("button")
                    .label(label)
                    .min_w(130.0)
                    .max_w(210.0)
                    .padding(5.0)
                    .gap(3.0)
                    .radius(k.radius.xs)
                    .clip_rounded(k.radius.xs)
                    .fill(if active_vol {
                        k.c.layer_03
                    } else {
                        k.c.layer_01
                    })
                    .hover_fill(k.c.layer_02)
                    .border(
                        1.0,
                        if active_vol {
                            k.c.bg_accent
                        } else {
                            k.c.border_muted
                        },
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectMountedVolume(mp.clone()));
                    })
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(4.0)
                            .center_y()
                            .child(
                                text(vol_title)
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(
                                text(vol_usage)
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .nowrap(),
                            ),
                    )
                    .child(Progress::new(Some(pct)).build(k)),
            );
        }
        if is_power {
            vol_row = vol_row.child(
                Switch::new(state.disk_include_readonly_mounts)
                    .label(tr(lang, "space_lens.show_readonly_dmg"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDiskIncludeReadonlyMounts);
                    })
                    .build(k)
                    .key("disk-readonly-mounts-toggle"),
            );
        }
        vol_row = vol_row.child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshMountedVolumes);
                })
                .build(k)
                .key("disk-volumes-refresh-btn"),
        );
        strip = strip.child(vol_row);
    }

    // Bounded LRU session cache bar ("Scanned HH:MM", max 4 roots)
    if state.disk_session_cache.len() > 1 {
        let mut cache_row = row()
            .key("disk-session-cache-bar")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "space_lens.recent_scans"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        for (cidx, entry) in state.disk_session_cache.iter().enumerate() {
            let root = entry.root.clone();
            let is_cur = state.disk_root == entry.root;
            let scanned_lbl = tr_fmt(
                lang,
                "space_lens.scanned_at_hhmm",
                &[("name", &entry.tree.name), ("time", &entry.scanned_hh_mm)],
            );
            cache_row = cache_row.child(
                Button::new(scanned_lbl)
                    .variant(if is_cur {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SwitchDiskSessionCache(root.clone()));
                    })
                    .build(k)
                    .key(format!("disk-session-cache-item-{cidx}")),
            );
        }
        strip = strip.child(cache_row);
    }

    // In-View Full Disk Access / Unreadable Paths Banner + Drawer
    if let Some(extras) = &state.disk_tree_extras
        && extras.permission_denied_count > 0
    {
        let denied_cnt = extras.permission_denied_count.to_string();
        let banner = row()
            .key("disk-fda-banner")
            .role("status")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.sm)
            .fill(k.c.warning.bg)
            .border(1.0, k.c.warning.border)
            .child(
                text(tr_fmt(
                    lang,
                    "space_lens.fda_unreadable_banner",
                    &[("count", &denied_cnt)],
                ))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
            )
            .child(
                Button::new(tr(lang, "space_lens.open_privacy_settings"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenPrivacySettings);
                    })
                    .build(k)
                    .key("disk-fda-privacy-btn"),
            )
            .child(
                Button::new(tr(lang, "space_lens.reveal_app"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealAppBundle);
                    })
                    .build(k)
                    .key("disk-fda-reveal-btn"),
            )
            .child(
                Button::new(tr(lang, "space_lens.toggle_unreadable_drawer"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDiskUnreadableDrawer);
                    })
                    .build(k)
                    .key("disk-unreadable-drawer-btn"),
            );
        strip = strip.child(banner);

        if state.disk_unreadable_drawer_open && !extras.unreadable_paths.is_empty() {
            let mut drawer = col()
                .key("disk-unreadable-drawer")
                .w_full()
                .min_w(0.0)
                .max_h(160.0)
                .padding(8.0)
                .gap(3.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k);
            let (u_start, u_end, u_pager) = pagination_bar_with_page_size(
                theme,
                "disk-unreadable",
                GuiListKind::DiskUnreadablePaths,
                extras.unreadable_paths.len(),
                200,
                state,
                dispatch,
            );
            for (uidx, p) in extras.unreadable_paths[u_start..u_end].iter().enumerate() {
                drawer = drawer.child(
                    text(p.display().to_string())
                        .key(format!("disk-unreadable-path-{uidx}"))
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .truncate(),
                );
            }
            if let Some(pg) = u_pager {
                drawer = drawer.child(pg);
            }
            strip = strip.child(drawer);
        }
    }

    strip
}

fn render_age_mime_and_hooks_strip<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (age_cells, mime_entries) = state.cached_age_matrix_and_mime();

    let mut age_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap();
    for (idx, cell) in age_cells.iter().rev().take(18).enumerate() {
        let ym = (cell.year, cell.month);
        let active = state.disk_selected_age_ym == Some(ym);
        let lbl = format!(
            "{:04}-{:02} ({} • {})",
            cell.year,
            cell.month,
            cell.file_count,
            format_bytes(cell.bytes)
        );
        age_row = age_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().disk_selected_age_ym == Some(ym) {
                        None
                    } else {
                        Some(ym)
                    };
                    dispatch(s, tx, GuiAction::SetDiskAgeYmFilter(next));
                })
                .build(k)
                .key(format!("disk-age-cell-{idx}")),
        );
    }

    let mut mime_col = col().w_full().min_w(0.0).gap(4.0);
    for (idx, entry) in mime_entries.iter().take(10).enumerate() {
        let group_name = entry.mime_group.clone();
        let active = state.disk_selected_mime_group.as_deref() == Some(entry.mime_group.as_str());
        let metric_part = format!(
            "{} ({:.1}%)",
            format_bytes(entry.bytes),
            entry.ratio * 100.0
        );
        let label = format!("{} • {metric_part}", entry.mime_group);
        mime_col = mime_col.child(
            row()
                .key(format!("disk-mime-row-{idx}"))
                .role("button")
                .label(label)
                .w_full()
                .min_w(0.0)
                .padding(5.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(if active { k.c.layer_03 } else { k.c.layer_01 })
                .hover_fill(k.c.layer_02)
                .border(
                    1.0,
                    if active {
                        k.c.bg_accent
                    } else {
                        k.c.border_muted
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().disk_selected_mime_group.as_deref()
                        == Some(group_name.as_str())
                    {
                        None
                    } else {
                        Some(group_name.clone())
                    };
                    dispatch(s, tx, GuiAction::SetDiskMimeGroupFilter(next));
                })
                .child(
                    text(&entry.mime_group)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    text(metric_part)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .nowrap(),
                )
                .child(
                    Progress::new(Some(entry.ratio.clamp(0.0, 1.0)))
                        .build(k)
                        .w(80.0),
                ),
        );
    }

    let clear_filters_btn = Button::new(tr(lang, "space_lens.clear_filters"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Mini)
        .disabled(
            state.disk_selected_ext_filter.is_none()
                && state.disk_selected_age_ym.is_none()
                && state.disk_selected_mime_group.is_none(),
        )
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearSpaceLensFilters);
        })
        .build(k)
        .key("disk-clear-analytics-filters");

    let analytics_card = bento_card(
        theme,
        "disk-age-mime-card",
        tr(lang, "space_lens.age_mime_title"),
        None,
        None,
        None,
        vec![clear_filters_btn],
        col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(
                text(tr(lang, "space_lens.age_matrix_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(age_row)
            .child(
                text(tr(lang, "space_lens.mime_histogram_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(mime_col),
    );

    // Custom Cleanup Action Hook runner pane (%p, %f, %d stdout/stderr)
    let target_path = state
        .disk_selected_path
        .clone()
        .or_else(|| state.active_disk_node().map(|n| n.path.clone()))
        .unwrap_or_else(|| state.disk_root.clone());

    let mut hooks_body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "custom_hook.tokens_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&state.widgets.disk_hook_label_edit)
                        .placeholder(tr(lang, "custom_hook.label_placeholder"))
                        .width(Some(160.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.disk_hook_label_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.disk_hook_label_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCustomDiskHookLabelDraft(val));
                        })
                        .build(k)
                        .key("disk-hook-label-input"),
                )
                .child(
                    TextInput::new(&state.widgets.disk_hook_template_edit)
                        .placeholder(tr(lang, "custom_hook.template_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.disk_hook_template_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.disk_hook_template_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCustomDiskHookTemplateDraft(val));
                        })
                        .build(k)
                        .key("disk-hook-template-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "custom_hook.save_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.disk_hook_template_draft.trim().is_empty())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SaveCustomDiskHook);
                        })
                        .build(k)
                        .key("disk-hook-save-btn"),
                ),
        );

    for (hidx, hook) in state.config.custom_disk_hooks.iter().enumerate() {
        let hid_run = hook.id.clone();
        let tmpl_run = hook.command_template.clone();
        let tp = target_path.clone();
        let hid_del = hook.id.clone();
        hooks_body = hooks_body.child(
            row()
                .key(format!("disk-custom-hook-{hidx}"))
                .w_full()
                .min_w(0.0)
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(&hook.label)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            text(&hook.command_template)
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate(),
                        ),
                )
                .child(
                    Button::new(tr(lang, "custom_hook.run_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .disabled(
                            state.disk_hook_running
                                || state.backend_read_only
                                || tp.as_os_str().is_empty(),
                        )
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RunCustomDiskHook {
                                    hook_id: hid_run.clone(),
                                    command_template: tmpl_run.clone(),
                                    target_path: tp.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("disk-custom-hook-run-{hidx}")),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DeleteCustomDiskHook(hid_del.clone()));
                        })
                        .build(k)
                        .key(format!("disk-custom-hook-del-{hidx}")),
                ),
        );
    }

    if let Some(res) = &state.disk_last_hook_result {
        let mut out_box = col()
            .key("disk-custom-hook-output")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .border(
                1.0,
                if res.exit_code == 0 {
                    k.c.success.border
                } else {
                    k.c.warning.border
                },
            )
            .child(
                text(format!(
                    "{} ({}) -> exit {}",
                    res.hook_id,
                    res.target_path.display(),
                    res.exit_code
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
            );
        if !res.stdout.is_empty() {
            out_box = out_box.child(
                text(format!("stdout: {}", res.stdout))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        }
        if !res.stderr.is_empty() {
            out_box = out_box.child(
                text(format!("stderr: {}", res.stderr))
                    .font(k.ty.mono)
                    .color(k.c.warning.fg)
                    .wrap(),
            );
        }
        hooks_body = hooks_body.child(out_box);
    }

    let hooks_card = bento_card(
        theme,
        "disk-custom-hooks-card",
        tr(lang, "custom_hook.title"),
        None,
        None,
        None,
        vec![],
        hooks_body,
    );

    col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(analytics_card)
        .child(hooks_card)
}

fn truncate_middle_for_ui(s: &str, max_chars: usize) -> String {
    let char_count = s.chars().count();
    if max_chars < 5 || char_count <= max_chars {
        return s.to_string();
    }
    let keep_head = (max_chars - 1) / 2;
    let keep_tail = max_chars - 1 - keep_head;
    let head: String = s.chars().take(keep_head).collect();
    let tail: String = s
        .chars()
        .skip(char_count.saturating_sub(keep_tail))
        .collect();
    format!("{head}…{tail}")
}

#[allow(clippy::too_many_arguments)]
fn render_space_lens<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    avail_w: f32,
    win_h: f32,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let wide_split = avail_w >= 960.0;
    let treemap_w = if wide_split {
        ((avail_w - 12.0) * 0.60 - 40.0).max(260.0).floor()
    } else {
        (avail_w - 40.0).max(220.0).floor()
    };
    let treemap_h = if wide_split {
        (win_h * 0.50).clamp(320.0, 480.0).floor()
    } else {
        (win_h * 0.22).clamp(136.0, 280.0).floor()
    };

    let mut out = col().w_full().min_w(0.0).min_h(0.0).gap(10.0);
    out = out.child(render_space_lens_top_strip(
        state, theme, lang, wide_split, dispatch,
    ));

    // Breadcrumbs + `.. Up` + Color mode switcher on one crisp top control strip
    let color_mode_bar = row()
        .key("disk-color-mode-bar")
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new(tr(lang, "space_lens.color_by_type"))
                .variant(if state.disk_color_mode == DiskColorMode::ByType {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDiskColorMode(DiskColorMode::ByType));
                })
                .build(k)
                .key("disk-color-mode-type"),
        )
        .child(
            Button::new(tr(lang, "space_lens.color_by_age"))
                .variant(if state.disk_color_mode == DiskColorMode::ByAge {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDiskColorMode(DiskColorMode::ByAge));
                })
                .build(k)
                .key("disk-color-mode-age"),
        )
        .child(
            Button::new(tr(lang, "space_lens.color_by_size"))
                .variant(if state.disk_color_mode == DiskColorMode::BySize {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDiskColorMode(DiskColorMode::BySize));
                })
                .build(k)
                .key("disk-color-mode-size"),
        );

    let root_crumb_full = state
        .disk_tree
        .as_ref()
        .map(|t| t.name.as_str())
        .unwrap_or_else(|| tr_pick(lang, "Root", "Thư mục gốc"));
    let root_crumb_display = truncate_middle_for_ui(root_crumb_full, 28);
    let mut crumbs = row()
        .key("disk-breadcrumbs")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(root_crumb_display)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(0));
                })
                .build(k)
                .label(root_crumb_full),
        );
    for (i, seg) in state.disk_breadcrumb.iter().enumerate() {
        let depth = i + 1;
        let seg_display = truncate_middle_for_ui(seg, 28);
        crumbs = crumbs
            .child(text("›").font(k.ty.small).color(k.c.text_faint))
            .child(
                Button::new(seg_display)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(depth));
                    })
                    .build(k)
                    .label(seg.clone()),
            );
    }
    let up_label = tr(lang, "gui.disk.up");
    if !state.disk_breadcrumb.is_empty() {
        let parent_depth = state.disk_breadcrumb.len().saturating_sub(1);
        crumbs = crumbs.child(
            Button::new(up_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(parent_depth));
                })
                .build(k)
                .key("disk-breadcrumb-up"),
        );
    }
    crumbs = crumbs.child(spacer()).child(
        Button::new(tr(lang, "worktree.reflink_overlay"))
            .variant(if state.disk_reflink_overlay_enabled {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleDiskReflinkOverlay);
            })
            .build(k)
            .key("disk-reflink-overlay-btn"),
    );
    out = out.child(crumbs);

    let reflink_reclaimable_bytes = state
        .disk_tree_extras
        .as_ref()
        .map(|e| e.reflink_reclaimable_bytes)
        .unwrap_or(0);
    if state.disk_reflink_overlay_enabled || reflink_reclaimable_bytes > 0 {
        let dedupe_root = state.active_disk_node().map(|n| n.path.clone());
        let dry_root = dedupe_root.clone();
        let banner_body = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(status_pill(
                theme,
                tr(lang, "worktree.reflink_badge"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            ))
            .child(
                text(format!(
                    "{}: {} — {}",
                    tr(lang, "worktree.reflink_overlay"),
                    format_bytes(reflink_reclaimable_bytes),
                    tr(lang, "worktree.dedupe_zero_loss")
                ))
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "delete_mode.dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::DryRunDeduplicateWorktreeReflinks {
                                repo_root: dry_root.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("disk-reflink-dryrun-btn"),
            )
            .child(
                Button::new(tr(lang, "worktree.dedupe_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestDeduplicateWorktreeReflinks {
                                repo_root: dedupe_root.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("disk-reflink-dedupe-btn"),
            );
        out = out.child(
            col()
                .key("disk-reflink-overlay-banner")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.success.bg)
                .border(1.0, k.c.success.border)
                .child(banner_body),
        );
    }

    let active_node = state.active_disk_node();
    let is_initial_scanning = active_node.is_none() && (state.busy || state.active_slot_count > 0);
    let now_utc = Utc::now();
    let (nested_rects, cached_colors, hovered_meta) = if let Some(active) = active_node {
        state.treemap_cache.cached_v3_render_data(
            active,
            treemap_w,
            treemap_h,
            state.disk_size_basis,
            None,
            state.disk_color_mode,
            theme.dark,
            theme.is_high_contrast(),
            state.disk_reflink_overlay_enabled,
            state.treemap_hovered_path.as_deref(),
            |rects, node_meta_map| {
                let max_bytes = rects.iter().map(|r| r.size_bytes).max().unwrap_or(1).max(1);
                rects
                    .iter()
                    .enumerate()
                    .map(|(idx, r)| {
                        let mtime = node_meta_map.get(&r.path).and_then(|(_, m)| *m);
                        let mut c = treemap_tile_color(
                            theme,
                            r,
                            idx,
                            max_bytes,
                            state.disk_color_mode,
                            mtime,
                            now_utc,
                        );
                        if state.disk_reflink_overlay_enabled
                            && state
                                .disk_tree_extras
                                .as_ref()
                                .and_then(|e| e.provenance_by_path.get(&r.path))
                                .is_some_and(|f| {
                                    f.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE)
                                })
                        {
                            c = k.c.success.fg;
                        }
                        [c.r, c.g, c.b, c.a]
                    })
                    .collect()
            },
        )
    } else {
        (Vec::new(), Vec::new(), None)
    };

    if let Some(active) = active_node {
        let is_scanning_active =
            state.disk_drill_scanning_path.as_deref() == Some(active.path.as_path());
        let mut treemap_body = col()
            .key("disk-treemap-viewport")
            .w_full()
            .min_w(0.0)
            .gap(6.0);

        match state.disk_view_mode {
            SpaceLensViewMode::Treemap => {
                if !nested_rects.is_empty() {
                    treemap_body = treemap_body.child(interactive_treemap_v3(
                        theme,
                        lang,
                        &nested_rects,
                        Some(&cached_colors),
                        hovered_meta,
                        treemap_w,
                        treemap_h,
                        state.treemap_hovered_path.as_ref(),
                        state.disk_selected_path.as_ref(),
                        state.disk_treemap_other_expanded,
                        state.disk_color_mode,
                        state.disk_size_basis,
                        active_node,
                        state
                            .disk_tree_extras
                            .as_deref()
                            .map(|e| &e.provenance_by_path),
                        &state.collector_basket,
                        &state.ephemeral,
                        layer,
                        dispatch,
                    ));
                    let footer_hint = if let Some(hovered) = &state.treemap_hovered_path {
                        hovered.display().to_string()
                    } else {
                        tr(lang, "gui.disk.click_tile_to_drill_in").to_string()
                    };
                    treemap_body = treemap_body.child(
                        text(footer_hint)
                            .font(theme.ty_mono_path)
                            .color(k.c.text_muted)
                            .w_full()
                            .min_w(0.0)
                            .truncate_middle(),
                    );
                } else {
                    let msg = if is_scanning_active {
                        tr(lang, "gui.disk.scanning_subdirectory_contents")
                    } else if active.children.is_empty()
                        && (active.file_count > 0 || active.dir_count > 0 || active.size_bytes > 0)
                    {
                        tr(lang, "gui.disk.subdirectory_details_not_loaded_yet")
                    } else if active.children.is_empty() {
                        tr(lang, "gui.disk.this_directory_is_empty_0")
                    } else {
                        tr(lang, "gui.disk.all_items_in_this_directory")
                    };
                    let mut placeholder_actions = row().gap(8.0).center_y().flex_wrap();
                    if !is_scanning_active
                        && active.is_dir
                        && active.children.is_empty()
                        && (active.file_count > 0 || active.dir_count > 0 || active.size_bytes > 0)
                    {
                        let scan_p = active.path.clone();
                        placeholder_actions = placeholder_actions.child(
                            Button::new(tr(lang, "gui.disk.scan_subfolder"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DrillIntoDiskPath(scan_p.clone()));
                                })
                                .build(k)
                                .key("disk-treemap-rescan-btn"),
                        );
                    }
                    if !state.disk_breadcrumb.is_empty() {
                        let parent_depth = state.disk_breadcrumb.len().saturating_sub(1);
                        placeholder_actions = placeholder_actions.child(
                            Button::new(up_label)
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::NavigateDiskBreadcrumb(parent_depth),
                                    );
                                })
                                .build(k)
                                .key("disk-treemap-up-btn"),
                        );
                    }
                    let mut placeholder = col()
                        .key("disk-treemap-empty-placeholder")
                        .w_full()
                        .min_w(0.0)
                        .padding(14.0)
                        .gap(8.0)
                        .radius(k.radius.md)
                        .continuous_corners()
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted);
                    if is_scanning_active {
                        placeholder = placeholder.child(skeleton_treemap(
                            theme,
                            lang,
                            "disk-treemap-drill-skeleton",
                            treemap_h.min(260.0),
                            reduced_motion,
                        ));
                    }
                    placeholder = placeholder
                        .child(
                            text(msg)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .child(placeholder_actions);
                    treemap_body = treemap_body.child(placeholder);
                }
            }
            SpaceLensViewMode::Sunburst => {
                let arcs = state.cached_sunburst_arcs();
                let parent_depth = state.disk_breadcrumb.len().saturating_sub(1);
                treemap_body = treemap_body.child(interactive_sunburst(
                    theme,
                    lang,
                    &arcs,
                    active,
                    state.disk_size_basis,
                    treemap_w,
                    treemap_h,
                    state.treemap_hovered_path.as_ref(),
                    state.disk_selected_path.as_ref(),
                    !state.disk_breadcrumb.is_empty(),
                    parent_depth,
                    dispatch,
                ));
            }
            SpaceLensViewMode::MillerColumns => {
                let cols = state.miller_columns();
                let nav_bar = row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Button::new("←")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .disabled(state.disk_breadcrumb.is_empty())
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::MillerMoveColumn(-1));
                            })
                            .build(k)
                            .key("disk-miller-left-btn"),
                    )
                    .child(
                        Button::new("↑")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::MillerMoveRow(-1));
                            })
                            .build(k)
                            .key("disk-miller-up-btn"),
                    )
                    .child(
                        Button::new("↓")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::MillerMoveRow(1));
                            })
                            .build(k)
                            .key("disk-miller-down-btn"),
                    )
                    .child(
                        Button::new("→")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::MillerMoveColumn(1));
                            })
                            .build(k)
                            .key("disk-miller-right-btn"),
                    );
                let mut cols_row = row()
                    .key("disk-miller-columns")
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .items_start()
                    .flex_wrap();
                for (cidx, (col_node, sel_opt)) in cols
                    .iter()
                    .rev()
                    .take(3)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .enumerate()
                {
                    let mut col_box = col()
                        .key(format!("disk-miller-col-{cidx}"))
                        .grow(1.0)
                        .shrink()
                        .min_w(176.0)
                        .max_h(treemap_h)
                        .padding(6.0)
                        .gap(4.0)
                        .radius(k.radius.sm)
                        .clip_rounded(k.radius.sm)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .scroll_bar(k)
                        .child(
                            text(&col_node.name)
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted)
                                .w_full()
                                .min_w(0.0)
                                .truncate(),
                        );
                    for (ridx, child) in col_node
                        .children
                        .iter()
                        .take(GUI_LIST_PAGE_SIZE)
                        .enumerate()
                    {
                        let is_sel = sel_opt.as_ref() == Some(&child.path);
                        let p_sel = child.path.clone();
                        let is_dir = child.is_dir;
                        let bytes = state.disk_size_basis.node_bytes(child);
                        let is_cloud = state
                            .disk_node_provenance(child)
                            .contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER);
                        let size_str = format_bytes(bytes);
                        let mut row_content = col().w_full().min_w(0.0).gap(3.0).child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .center_y()
                                .child(
                                    text(&child.name)
                                        .key(format!("disk-miller-name-{cidx}-{ridx}"))
                                        .font(k.ty.small)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(size_str.clone())
                                        .key(format!("disk-miller-size-{cidx}-{ridx}"))
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted)
                                        .nowrap(),
                                ),
                        );
                        if is_cloud {
                            row_content = row_content.child(
                                status_pill(
                                    theme,
                                    "[Cloud-only]",
                                    k.c.info.fg,
                                    k.c.info.bg,
                                    k.c.info.border,
                                )
                                .label(format!(
                                    "[Cloud-only]: {}",
                                    tr(lang, "space_lens.prov_cloud_placeholder_tip")
                                )),
                            );
                        }
                        let miller_row = col()
                            .key(format!("disk-miller-row-{cidx}-{ridx}"))
                            .role("button")
                            .label(format!("{} — {size_str}", child.name))
                            .w_full()
                            .min_w(0.0)
                            .padding(5.0)
                            .radius(k.radius.xs)
                            .fill(if is_sel { k.c.layer_03 } else { k.c.layer_01 })
                            .hover_fill(k.c.layer_02)
                            .border(
                                1.0,
                                if is_sel {
                                    k.c.bg_accent
                                } else {
                                    k.c.border_muted
                                },
                            )
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetDiskSelectedPath(Some(p_sel.clone())),
                                );
                                if is_dir {
                                    dispatch(s, tx, GuiAction::DrillIntoDiskPath(p_sel.clone()));
                                }
                            })
                            .child(row_content);
                        col_box = col_box.child(miller_row);
                    }
                    cols_row = cols_row.child(col_box);
                }
                treemap_body = treemap_body.child(nav_bar).child(cols_row);
            }
            SpaceLensViewMode::FlatFiles => {
                let (flat_files, exts) = state.cached_flat_file_index_and_extensions();
                let mut ext_bar = row()
                    .key("disk-flat-ext-bar")
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0)
                    .flex_wrap();
                for (eidx, ext) in exts.iter().take(12).enumerate() {
                    let ext_name = ext.extension.clone();
                    let active_ext =
                        state.disk_selected_ext_filter.as_deref() == Some(ext.extension.as_str());
                    ext_bar = ext_bar.child(
                        Button::new(format!(
                            ".{} ({} • {})",
                            ext.extension,
                            ext.file_count,
                            format_bytes(ext.total_bytes)
                        ))
                        .variant(if active_ext {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let next = if s.gui().disk_selected_ext_filter.as_deref()
                                == Some(ext_name.as_str())
                            {
                                None
                            } else {
                                Some(ext_name.clone())
                            };
                            dispatch(s, tx, GuiAction::SetDiskExtensionFilter(next));
                        })
                        .build(k)
                        .key(format!("disk-ext-chip-{eidx}")),
                    );
                }
                let filtered_flat: Vec<&broomie_core::analyzer::FlatFileEntry> = flat_files
                    .iter()
                    .filter(|f| {
                        state
                            .disk_selected_ext_filter
                            .as_ref()
                            .is_none_or(|ext| &f.extension == ext)
                    })
                    .collect();
                let (f_start, f_end, f_pager) = pagination_bar(
                    theme,
                    "disk-flat-files",
                    GuiListKind::DiskFlatFiles,
                    filtered_flat.len(),
                    state,
                    dispatch,
                );
                let mut flat_col = col()
                    .key("disk-flat-files-list")
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0);
                for (fidx, entry) in filtered_flat[f_start..f_end].iter().enumerate() {
                    let p_stage = entry.path.clone();
                    let bytes = state.disk_size_basis_bytes(entry.size_bytes, entry.apparent_bytes);
                    let entry_flags =
                        flat_file_provenance_flags(state.disk_tree_extras.as_deref(), entry);
                    let stage_bytes =
                        if entry_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER) {
                            0
                        } else {
                            bytes
                        };
                    let staged =
                        state.basket_path_status(&entry.path) == BasketPathStatus::StagedDirect;
                    flat_col = flat_col.child(
                        row()
                            .key(format!("disk-flat-row-{fidx}"))
                            .w_full()
                            .min_w(0.0)
                            .padding(6.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.xs)
                            .fill(k.c.layer_01)
                            .border(1.0, k.c.border_muted)
                            .child(neutral_badge(theme, format!(".{}", entry.extension)))
                            .children(render_provenance_badges(
                                theme,
                                lang,
                                entry_flags,
                                state.ui_mode.is_power(),
                            ))
                            .child(
                                text(entry.path.display().to_string())
                                    .key(format!("disk-flat-path-{fidx}"))
                                    .font(theme.ty_mono_path)
                                    .color(k.c.text_base)
                                    .truncate_middle()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(
                                text(format_bytes(bytes))
                                    .key(format!("disk-flat-size-{fidx}"))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_accent)
                                    .nowrap(),
                            )
                            .child(
                                Button::new(if staged {
                                    tr(lang, "space_lens.staged_pill")
                                } else {
                                    tr(lang, "space_lens.stage_btn")
                                })
                                .variant(if staged {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ToggleCollectorBasketItem {
                                            path: p_stage.clone(),
                                            size_bytes: stage_bytes,
                                            is_dir: false,
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("disk-flat-stage-{fidx}")),
                            ),
                    );
                }
                if let Some(pager) = f_pager {
                    flat_col = flat_col.child(pager);
                }
                treemap_body = treemap_body.child(ext_bar).child(flat_col);
            }
        }

        // Header Stage button strictly DECOUPLED from hover (uses explicit selection or active dir)
        let mut treemap_actions = vec![color_mode_bar];
        let stage_target = state
            .disk_selected_path
            .as_ref()
            .and_then(|sp| {
                active.children.iter().find(|c| &c.path == sp).map(|c| {
                    let stage_bytes = if state
                        .disk_node_provenance(c)
                        .contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER)
                    {
                        0
                    } else {
                        state.disk_size_basis.node_bytes(c)
                    };
                    (c.path.clone(), stage_bytes, c.is_dir)
                })
            })
            .unwrap_or_else(|| {
                let stage_bytes = if state
                    .disk_node_provenance(active)
                    .contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER)
                {
                    0
                } else {
                    state.disk_size_basis.node_bytes(active)
                };
                (active.path.clone(), stage_bytes, active.is_dir)
            });
        {
            let target_status = state.basket_path_status(&stage_target.0);
            let target_staged = target_status == BasketPathStatus::StagedDirect;
            let target_covered = target_status == BasketPathStatus::CoveredByAncestor;
            let btn_label = if target_staged {
                tr(lang, "space_lens.staged_pill")
            } else if target_covered {
                tr(lang, "space_lens.in_parent_pill")
            } else {
                tr(lang, "space_lens.basket_add")
            };
            treemap_actions.push(
                Button::new(btn_label)
                    .variant(if target_staged {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .disabled(target_covered)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ToggleCollectorBasketItem {
                                path: stage_target.0.clone(),
                                size_bytes: stage_target.1,
                                is_dir: stage_target.2,
                            },
                        );
                    })
                    .build(k)
                    .key("disk-treemap-stage-basket-btn"),
            );
        }

        let treemap_card = bento_card(
            theme,
            "disk-treemap-card",
            tr(lang, "gui.disk.treemap_title"),
            Some(tr(lang, "gui.disk.treemap_hint").to_string()),
            None,
            None,
            treemap_actions,
            treemap_body,
        );

        let parent_bytes = state.disk_size_basis.node_bytes(active).max(1);
        let display_indices = state.cached_active_treemap_display_indices(treemap_w, treemap_h);

        let sort_bar = row()
            .key("disk-children-sort-bar")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .center_y()
            .flex_wrap()
            .children(DiskSortBy::ALL.iter().map(|&col_kind| {
                let is_cur = state.disk_sort_by == col_kind;
                let arrow = if is_cur {
                    if state.disk_sort_desc { " ↓" } else { " ↑" }
                } else {
                    ""
                };
                Button::new(format!("{}{arrow}", tr(lang, col_kind.i18n_key())))
                    .variant(if is_cur {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        if s.gui().disk_sort_by == col_kind {
                            dispatch(s, tx, GuiAction::ToggleDiskSortDir);
                        } else {
                            dispatch(s, tx, GuiAction::SetDiskSortBy(col_kind));
                        }
                    })
                    .build(k)
            }));

        let (c_start, c_end, c_pager) = pagination_bar(
            theme,
            "disk-children",
            GuiListKind::DiskChildren,
            display_indices.len(),
            state,
            dispatch,
        );

        let mut dirs = col().key("disk-tree-dirs").w_full().min_w(0.0).gap(6.0);
        for (idx, &child_idx) in display_indices[c_start..c_end].iter().enumerate() {
            let child = &active.children[child_idx];
            let p = child.path.clone();
            let p_hover = child.path.clone();
            let p_sel = child.path.clone();
            let p_check = child.path.clone();
            let p_basket = child.path.clone();
            let child_bytes = state.disk_size_basis.node_bytes(child);
            let child_is_dir = child.is_dir;
            let pct = (child_bytes as f32 / parent_bytes as f32).clamp(0.0, 1.0);
            let basket_status = state.basket_path_status(&child.path);
            let is_staged_direct = basket_status == BasketPathStatus::StagedDirect;
            let is_covered = basket_status == BasketPathStatus::CoveredByAncestor;
            let is_selected = state.disk_selected_path.as_ref() == Some(&child.path);
            let is_hovered = state.treemap_hovered_path.as_ref() == Some(&child.path);
            let nested_count = match basket_status {
                BasketPathStatus::ContainsStagedDescendants(n) => n,
                _ => 0,
            };
            let child_prov = state.disk_node_provenance(child);
            let child_stage_bytes = if child_prov.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER) {
                0
            } else {
                child_bytes
            };
            let prov_badges =
                render_provenance_badges(theme, lang, child_prov, state.ui_mode.is_power());

            let (card_fill, card_border_w, card_border_c) = if is_staged_direct {
                (k.c.layer_02, 1.5, k.c.warning.fg)
            } else if is_selected {
                (k.c.layer_03, 1.5, k.c.bg_accent)
            } else if is_hovered {
                (k.c.layer_02, 1.5, k.c.text_base)
            } else if is_covered || nested_count > 0 {
                (k.c.layer_02, 1.0, k.c.info.border)
            } else {
                (k.c.layer_01, 1.0, k.c.border_muted)
            };

            let stage_check = Checkbox::new(is_staged_direct || is_covered)
                .label(tr_args(lang, "gui.disk.stage", &[&child.name]))
                .hide_label()
                .disabled(is_covered)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleCollectorBasketItem {
                            path: p_check.clone(),
                            size_bytes: child_stage_bytes,
                            is_dir: child_is_dir,
                        },
                    );
                })
                .build(k)
                .key(format!("disk-stage-check-{idx}"));

            let mod_str = child
                .modified_at
                .map(|m| m.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "—".to_string());
            let items_count = child.file_count + child.dir_count;

            let has_pills =
                !prov_badges.is_empty() || is_staged_direct || is_covered || nested_count > 0;
            let inline_stat = !wide_split && !has_pills;
            let stat_text = format!("{:.1}% • {} • {mod_str}", pct * 100.0, items_count);

            let mut title_row = row()
                .key(format!("disk-tree-title-{idx}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(neutral_badge(theme, format_basket_kind(lang, child_is_dir)))
                .child(
                    text(&child.name)
                        .key(format!("disk-tree-name-{idx}"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                );
            if inline_stat {
                title_row = title_row.child(
                    text(stat_text.clone())
                        .key(format!("disk-tree-stat-{idx}"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .nowrap(),
                );
            }
            title_row = title_row.child(
                text(format_bytes(child_bytes))
                    .key(format!("disk-tree-size-{idx}"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .nowrap(),
            );

            let mut body_col = col()
                .key(format!("disk-tree-body-{idx}"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
                    if inside {
                        if s.gui().treemap_hovered_path.as_ref() != Some(&p_hover) {
                            dispatch(s, tx, GuiAction::SetDiskTreemapHover(Some(p_hover.clone())));
                        }
                    } else if s.gui().treemap_hovered_path.as_ref() == Some(&p_hover) {
                        dispatch(s, tx, GuiAction::SetDiskTreemapHover(None));
                    }
                })
                .child(title_row);

            if !inline_stat {
                let mut meta_row = row()
                    .key(format!("disk-tree-meta-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .children(prov_badges);
                if is_staged_direct {
                    meta_row = meta_row.child(status_pill(
                        theme,
                        tr(lang, "space_lens.staged_pill"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                } else if is_covered {
                    meta_row = meta_row.child(status_pill(
                        theme,
                        tr(lang, "space_lens.in_parent_pill"),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ));
                } else if nested_count > 0 {
                    meta_row = meta_row.child(status_pill(
                        theme,
                        format!(
                            "{nested_count} {}",
                            tr(lang, "space_lens.nested_staged_fmt")
                        ),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ));
                }
                meta_row = meta_row.child(
                    text(stat_text)
                        .key(format!("disk-tree-stat-{idx}"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                );
                body_col = body_col.child(meta_row);
            }
            body_col = body_col.child(Progress::new(Some(pct)).build(k));
            if child_is_dir {
                body_col = body_col
                    .role("button")
                    .label(tr_args(lang, "gui.disk.open", &[&child.name]))
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetDiskSelectedPath(Some(p_sel.clone())));
                        dispatch(s, tx, GuiAction::DrillIntoDiskPath(p.clone()));
                    });
            } else {
                body_col = body_col
                    .role("button")
                    .label(child.name.clone())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetDiskSelectedPath(Some(p_sel.clone())));
                    });
            }

            let stage_btn = if is_covered {
                Button::new(tr(lang, "space_lens.in_parent_pill"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .disabled(true)
                    .build(k)
                    .key(format!("disk-stage-basket-{idx}"))
            } else {
                Button::new(if is_staged_direct {
                    tr(lang, "space_lens.staged_pill")
                } else {
                    tr(lang, "space_lens.stage_btn")
                })
                .variant(if is_staged_direct {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleCollectorBasketItem {
                            path: p_basket.clone(),
                            size_bytes: child_stage_bytes,
                            is_dir: child_is_dir,
                        },
                    );
                })
                .build(k)
                .key(format!("disk-stage-basket-{idx}"))
            };

            let item_row = row()
                .key(format!("disk-tree-dir-{idx}"))
                .role("group")
                .label(format!(
                    "{} ({}, {:.0}%)",
                    child.name,
                    format_bytes(child_bytes),
                    pct * 100.0
                ))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(card_fill)
                .hover_fill(k.c.layer_02)
                .border(card_border_w, card_border_c)
                .child(stage_check)
                .child(body_col)
                .child(stage_btn);

            dirs = dirs.child(item_row);
        }
        if let Some(pager) = c_pager {
            dirs = dirs.child(pager);
        }

        if active.children.is_empty() {
            let empty_msg = if is_scanning_active {
                tr(lang, "gui.disk.scanning_subdirectory_contents")
            } else {
                tr(lang, "gui.disk.no_items_in_this_directory")
            };
            dirs = dirs.child(
                row()
                    .key("disk-tree-empty-card")
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(empty_msg)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        } else if !state.widgets.disk_tree_model.is_empty()
            && (!wide_split || state.disk_show_wide_tree)
        {
            let tree_el = Tree::new(
                |s: &S| &s.gui().widgets.disk_tree_model,
                |s: &mut S| &mut s.gui_mut().widgets.disk_tree_model,
                |node| &node.label,
            )
            .row(|node, _row| TreeItem::new(&node.label).badge(&node.size_label))
            .scroll_bar(true)
            .build(host, k);
            dirs = dirs.child(
                col()
                    .key("disk-tree-widget-box")
                    .w_full()
                    .min_w(0.0)
                    .h(200.0)
                    .min_h(0.0)
                    .padding(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(tree_el.h(188.0).min_h(0.0)),
            );
        }

        let tree_body = if wide_split {
            col()
                .w_full()
                .min_w(0.0)
                .max_h(treemap_h + 24.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k)
                .child(dirs)
        } else {
            dirs
        };

        let tree_card = bento_card(
            theme,
            "disk-tree-card",
            &active.name,
            Some(format!(
                "{} • {}",
                format_bytes(state.disk_size_basis.node_bytes(active)),
                truncate_middle_for_ui(&active.path.display().to_string(), 56)
            )),
            None,
            None,
            vec![sort_bar],
            tree_body,
        );

        if wide_split {
            out = out.child(
                row()
                    .key("disk-lens-split")
                    .w_full()
                    .min_w(0.0)
                    .gap(12.0)
                    .items_start()
                    .child(el().grow(6.0).shrink().min_w(0.0).child(treemap_card))
                    .child(el().grow(4.0).shrink().min_w(0.0).child(tree_card)),
            );
        } else {
            out = out.child(treemap_card).child(tree_card);
        }

        if state.ui_mode.is_power() {
            out = out.child(render_age_mime_and_hooks_strip(
                state, theme, lang, dispatch,
            ));
        }
    } else if is_initial_scanning {
        out = out
            .child(skeleton_treemap(
                theme,
                lang,
                "disk-treemap-skeleton",
                treemap_h,
                reduced_motion,
            ))
            .child(skeleton_table_rows(
                theme,
                lang,
                "disk-tree-skeleton",
                5,
                reduced_motion,
            ));
    } else {
        let scan_cta = Button::new(tr(lang, "gui.disk.scan_space_lens"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanDiskRoot);
            })
            .build(k);
        out = out.child(unified_empty_state(
            theme,
            "disk-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "nav.section.disk"),
            tr(lang, "gui.disk.scan_a_directory_to_explore"),
            Some(scan_cta),
        ));
    }

    if let Some(banner) = render_basket_clean_summary_banner(state, theme, dispatch) {
        out = out.child(banner);
    }

    out
}

fn render_insights_and_snapshots<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut out = col()
        .key("disk-insights-view")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0);

    if !state.hidden_space_insights.is_empty() || state.last_hidden_insight_result.is_some() {
        out = out.child(render_hidden_space_insights_card(state, theme, dispatch));
    } else {
        let scan_btn = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveSection);
            })
            .build(k);
        out = out.child(unified_empty_state(
            theme,
            "disk-insights-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "disk.hidden_insights_title"),
            tr(lang, "gui.disk.no_hidden_space_insights_detected"),
            Some(scan_btn),
        ));
    }

    let mut out = out
        .child(render_volume_breakdown_card(state, theme, dispatch))
        .child(render_disk_snapshots_panel(state, theme, dispatch));
    if state.ui_mode == crate::state::GuiUiMode::Power {
        out = out
            .child(render_package_lens_card(state, theme, dispatch))
            .child(render_smart_story_benchmark_rma_card(
                state, theme, dispatch,
            ))
            .child(render_remote_ssh_card(state, theme, dispatch))
            .child(render_remote_upgrade_card(state, theme, dispatch));
    }

    out
}

fn render_smart_story_benchmark_rma_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let probe_btn = Button::new(tr(lang, "smart_story.title"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: false,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("disk-smart-story-probe-btn");

    let bench_btn = Button::new(tr(lang, "smart_story.trim_check_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: true,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("disk-ssd-benchmark-btn");

    let rma_btn = Button::new(tr(lang, "rma.export_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::RmaBundleSaveFile),
            );
        })
        .build(k)
        .key("disk-rma-export-btn");

    let mut fmt_row = row()
        .key("disk-rma-format-row")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y();
    for fmt_opt in RmaExportFormat::ALL {
        let active = state.rma_export_format == fmt_opt;
        fmt_row = fmt_row.child(
            Button::new(fmt_opt.label())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRmaExportFormat(fmt_opt));
                })
                .build(k)
                .key(format!("disk-rma-fmt-{}", fmt_opt.extension())),
        );
    }

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "smart_story.bench_blocked_failing"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(fmt_row);

    for (idx, story) in state.smart_stories.iter().enumerate() {
        let lifetime_badge = story
            .estimated_lifetime_left_days
            .map(|days| {
                tr_fmt(
                    lang,
                    "smart_story.lifetime_days",
                    &[("days", &days.to_string())],
                )
            })
            .unwrap_or_else(|| story.estimated_lifetime_label.clone());
        let mut story_col = col()
            .key(format!("disk-smart-story-{idx}"))
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        text(format!("{} ({})", story.model, story.device_id))
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base),
                    )
                    .child(spacer())
                    .child(status_pill(
                        theme,
                        lifetime_badge,
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )),
            )
            .child(
                text(&story.summary_story)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        for (aidx, attr) in story.attributes.iter().take(6).enumerate() {
            story_col = story_col.child(
                kv_row(theme, &attr.name, &attr.plain_english_meaning, false)
                    .key(format!("disk-smart-story-attr-{idx}-{aidx}")),
            );
        }
        body = body.child(story_col);
    }

    if let Some(bench) = &state.ssd_benchmark_report {
        let trim_s = match bench.trim_supported {
            Some(true) => "TRIM Enabled",
            Some(false) => "TRIM Disabled",
            None => "TRIM Unknown",
        };
        let mut bench_col = col()
            .key("disk-ssd-benchmark-report")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.info.border)
            .child(kv_row(
                theme,
                tr(lang, "smart_story.trim_supported"),
                format!("{trim_s} — {}", bench.trim_detail),
                false,
            ));
        if let Some(read_mb) = bench.sequential_read_mb_per_sec {
            let write_str = bench
                .sequential_write_mb_per_sec
                .map(|w| format!(" • Write: {w:.1} MB/s"))
                .unwrap_or_default();
            bench_col = bench_col.child(kv_row(
                theme,
                tr(lang, "smart_story.trim_check_btn"),
                format!("Read: {read_mb:.1} MB/s{write_str}"),
                true,
            ));
        }
        if let Some(reason) = &bench.benchmark_skipped_reason {
            bench_col = bench_col.child(text(reason).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        body = body.child(bench_col);
    }

    if let Some((out_path, dev_cnt)) = state.last_rma_bundle.as_deref() {
        body = body.child(
            status_pill(
                theme,
                format!(
                    "{} ({dev_cnt} drive(s))",
                    tr_fmt(
                        lang,
                        "rma.export_done",
                        &[("path", &out_path.display().to_string())],
                    )
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("disk-rma-exported-pill"),
        );
    }

    bento_card(
        theme,
        "disk-smart-story-card",
        tr(lang, "smart_story.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![probe_btn, bench_btn, rma_btn],
        body,
    )
}

fn render_remote_ssh_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(260.0).child(
                    TextInput::new(&state.v14_edits.remote_ssh_uri)
                        .placeholder(tr(lang, "homelab.ssh_uri_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.remote_ssh_uri)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.remote_ssh_uri.text.clone();
                            dispatch(s, tx, GuiAction::SetRemoteSshUri(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanRemoteDiskSsh);
                        })
                        .build(k)
                        .key("disk-remote-ssh-uri-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "homelab.ssh_scan_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.remote_ssh_uri.trim().is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanRemoteDiskSsh);
                    })
                    .build(k)
                    .key("disk-remote-ssh-scan-btn"),
            ),
    );

    if let Some(rep) = &state.remote_ssh_report {
        body = body.child(
            row()
                .key("disk-remote-ssh-result")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(status_pill(
                    theme,
                    format!(
                        "{}:{} ({})",
                        rep.target.host,
                        rep.target.remote_path,
                        format_bytes(rep.tree.size_bytes)
                    ),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ))
                .child(neutral_badge(theme, format!("{} entries", rep.entry_count))),
        );
    }

    bento_card(
        theme,
        "disk-remote-ssh-card",
        tr(lang, "homelab.ssh_analyze_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_remote_upgrade_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let has_hosts = !state.remote_upgrade_hosts.trim().is_empty();

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(260.0).child(
                    TextInput::new(&state.v14_edits.remote_upgrade_hosts)
                        .placeholder(tr(lang, "homelab.remote_hosts_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.remote_upgrade_hosts)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.remote_upgrade_hosts.text.clone();
                            dispatch(s, tx, GuiAction::SetRemoteUpgradeHostsDraft(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PlanRemoteUpgrade);
                        })
                        .build(k)
                        .key("disk-remote-upgrade-hosts-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_title"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PlanRemoteUpgrade);
                    })
                    .build(k)
                    .key("disk-remote-upgrade-plan-btn"),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_dry"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyRemoteUpgrade { dry_run: true });
                    })
                    .build(k)
                    .key("disk-remote-upgrade-dry-btn"),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_apply"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts || state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyRemoteUpgrade { dry_run: false });
                    })
                    .build(k)
                    .key("disk-remote-upgrade-apply-btn"),
            ),
    );

    if let Some(plan) = &state.remote_upgrade_plan {
        let mut plan_col = col()
            .key("disk-remote-upgrade-plan")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.info.border);
        for (idx, host) in plan.hosts.iter().enumerate() {
            plan_col = plan_col.child(
                kv_row(
                    theme,
                    &host.host_spec,
                    format!(
                        "{} • {} updates • {}",
                        host.package_manager, host.pending_updates, host.preview_command
                    ),
                    true,
                )
                .key(format!("disk-remote-upgrade-host-{idx}")),
            );
        }
        for warn in &plan.warnings {
            plan_col = plan_col.child(text(warn).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        body = body.child(plan_col);
    } else if state.remote_upgrade_report.is_none() {
        body = body.child(
            text(tr(lang, "homelab.remote_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    if let Some(rep) = &state.remote_upgrade_report {
        body = body.child(
            status_pill(
                theme,
                format!(
                    "{}/{} OK ({} failed, {} skipped){}",
                    rep.succeeded_hosts,
                    rep.total_hosts,
                    rep.failed_hosts,
                    rep.skipped_hosts,
                    if rep.dry_run { " [Dry-Run]" } else { "" }
                ),
                if rep.failed_hosts > 0 {
                    k.c.warning.fg
                } else {
                    k.c.success.fg
                },
                if rep.failed_hosts > 0 {
                    k.c.warning.bg
                } else {
                    k.c.success.bg
                },
                if rep.failed_hosts > 0 {
                    k.c.warning.border
                } else {
                    k.c.success.border
                },
            )
            .key("disk-remote-upgrade-report"),
        );
    }

    bento_card(
        theme,
        "disk-remote-upgrade-card",
        tr(lang, "homelab.remote_upgrade_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn truncate_insight_output(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{prefix}...")
}

fn render_hidden_space_insights_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let any_running = state.hidden_insight_running.is_some();

    let mut header_actions = Vec::new();
    if any_running {
        header_actions.push(
            status_pill(
                theme,
                tr(lang, "disk.hidden_insight_running_pill"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key("disk-hidden-insight-running-pill"),
        );
    }

    let mut insights_col = col()
        .key("disk-hidden-insights")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if let Some(res) = &state.last_hidden_insight_result {
        let role = if res.succeeded {
            k.c.success
        } else {
            k.c.danger
        };
        let status_label = if res.succeeded {
            tr(lang, "disk.hidden_insight_result_ok")
        } else {
            tr(lang, "disk.hidden_insight_result_fail")
        };
        let mut status_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(status_pill(
                theme,
                status_label,
                role.fg,
                role.bg,
                role.border,
            ));
        if let Some(code) = res.exit_code {
            status_row = status_row.child(neutral_badge(
                theme,
                tr_fmt(lang, "gui.disk.exit", &[("code", &code.to_string())]),
            ));
        }
        if res.reclaimed_bytes > 0 {
            status_row = status_row.child(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.disk.freed",
                    &[&format_bytes(res.reclaimed_bytes)],
                ),
            ));
        }
        status_row = status_row.child(spacer()).child(
            Button::new(tr(lang, "gui.modal.btn_close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissHiddenSpaceInsightResult);
                })
                .build(k)
                .key("disk-hidden-insight-result-dismiss"),
        );

        let mut res_box = col()
            .key("disk-hidden-insight-result")
            .role("status")
            .label(format!(
                "{status_label}: {}",
                res.error.as_deref().unwrap_or(&res.command_display)
            ))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(role.bg)
            .border(1.0, role.border)
            .child(status_row)
            .child(
                text(&res.command_display)
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            );
        if let Some(err) = &res.error
            && !err.is_empty()
        {
            res_box = res_box.child(
                text(truncate_insight_output(err, 450))
                    .font(k.ty.small_medium)
                    .color(role.fg)
                    .wrap()
                    .w_full(),
            );
        }
        if !res.stdout.is_empty() {
            res_box = res_box.child(
                text(format!(
                    "stdout: {}",
                    truncate_insight_output(&res.stdout, 450)
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        }
        if !res.stderr.is_empty() && res.error.as_deref() != Some(res.stderr.as_str()) {
            res_box = res_box.child(
                text(format!(
                    "stderr: {}",
                    truncate_insight_output(&res.stderr, 450)
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        }
        insights_col = insights_col.child(res_box);
    }

    for (idx, ins) in state.hidden_space_insights.iter().enumerate() {
        let p_str = ins.path.display().to_string();
        let guidance = classify_hidden_space_insight(ins);
        let is_this_running = state.hidden_insight_running.as_deref() == Some(ins.id.as_str());

        let action_el = match &guidance {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                let btn_label = if is_this_running {
                    tr(lang, "disk.hidden_insight_running_btn")
                } else if plan.uses_trash {
                    tr(lang, "disk.hidden_insight_trash_btn")
                } else {
                    tr(lang, "disk.hidden_insight_run_btn")
                };
                Button::new(btn_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(any_running)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanHiddenSpaceInsight(idx));
                    })
                    .build(k)
                    .key(format!("disk-hidden-insight-run-{idx}"))
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {
                Button::new(tr(lang, "disk.hidden_insight_review_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ReviewHiddenSpaceInsight(idx));
                    })
                    .build(k)
                    .key(format!("disk-hidden-insight-review-{idx}"))
            }
            HiddenSpaceInsightGuidance::ManualOnly { .. } => {
                neutral_badge(theme, tr(lang, "disk.hidden_insight_manual_badge"))
                    .key(format!("disk-hidden-insight-manual-{idx}"))
            }
        };

        let top_row = row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .center_y()
            .flex_wrap()
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(&ins.label)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .wrap(),
                    )
                    .child(
                        text(format!("{p_str} • {}", ins.hint))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            )
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format_bytes(ins.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                    )
                    .child(action_el),
            );

        let mut item_col = col()
            .key(format!("disk-hidden-insight-{idx}"))
            .role("group")
            .label(format!(
                "{} — {} — {} — {}",
                ins.label,
                format_bytes(ins.size_bytes),
                p_str,
                ins.hint
            ))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(top_row);

        match &guidance {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                item_col = item_col.child(copyable_command_box_localized(
                    theme,
                    lang,
                    &format!("disk-hidden-insight-cmd-{idx}"),
                    &plan.command_display,
                    tr(lang, "disk.hidden_insight_cmd_copied"),
                    dispatch,
                ));
            }
            HiddenSpaceInsightGuidance::ManualOnly { note_en, note_vi } => {
                let note = tr_pick(lang, note_en, note_vi);
                item_col = item_col.child(
                    text(note)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {}
        }

        insights_col = insights_col.child(item_col);
    }

    bento_card(
        theme,
        "disk-insights-card",
        tr(lang, "disk.hidden_insights_title"),
        None,
        Some(k.c.info.fg),
        None,
        header_actions,
        insights_col,
    )
}

fn render_package_lens_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectPackageDiskOwnership);
        })
        .build(k)
        .key("disk-pkg-lens-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(rep) = &state.package_ownership {
        let mut header_badges = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "gui.disk.manager"),
                    rep.package_manager
                        .as_deref()
                        .unwrap_or_else(|| tr(lang, "gui.disk.none"))
                ),
            ))
            .child(status_pill(
                theme,
                format!(
                    "{}: {} ({})",
                    tr(lang, "pkg_lens.packaged"),
                    rep.pkg_owned_files,
                    format_bytes(rep.pkg_owned_bytes)
                ),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(status_pill(
                theme,
                format!(
                    "{}: {} ({})",
                    tr(lang, "pkg_lens.unpackaged"),
                    rep.unpackaged_files,
                    format_bytes(rep.unpackaged_bytes)
                ),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        if rep.total_files == 0 && rep.notes.is_empty() {
            header_badges = header_badges.child(neutral_badge(theme, tr(lang, "gui.disk.0_files")));
        }
        body = body.child(header_badges);

        if !rep.top_packages.is_empty() {
            let mut pkg_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(tr(lang, "pkg_lens.packaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, pkg) in rep.top_packages.iter().take(12).enumerate() {
                pkg_col = pkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-pkg-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, &pkg.manager))
                        .child(
                            text(&pkg.package_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                        )
                        .child(spacer())
                        .child(
                            text(tr_args(
                                lang,
                                "gui.disk.files",
                                &[&pkg.file_count.to_string(), &format_bytes(pkg.total_bytes)],
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                        ),
                );
            }
            body = body.child(pkg_col);
        }

        if !rep.top_unpackaged.is_empty() {
            let mut unpkg_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(tr(lang, "pkg_lens.unpackaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, entry) in rep.top_unpackaged.iter().take(12).enumerate() {
                unpkg_col = unpkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-unpackaged-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(
                            text(entry.path.display().to_string())
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes(entry.size_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.warning.fg),
                        ),
                );
            }
            body = body.child(unpkg_col);
        }

        for note in &rep.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-pkg-lens-empty",
            tr(lang, "pkg_lens.title"),
            tr(lang, "pkg_lens.empty"),
        ));
    }

    bento_card(
        theme,
        "disk-pkg-lens-card",
        tr(lang, "pkg_lens.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_volume_breakdown_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectVolumeSpaceBreakdown);
        })
        .build(k)
        .key("disk-breakdown-refresh-btn");

    let compsize_btn = Button::new(tr(lang, "btrfs.inspect_compsize"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectBtrfsCompsize(None));
        })
        .build(k)
        .key("disk-btrfs-compsize-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(bd) = &state.volume_space_breakdown {
        body = body
            .child(kv_row(
                theme,
                tr(lang, "gui.disk.mount_filesystem"),
                format!(
                    "{} ({}) • {} {} / {} ({} {})",
                    bd.mount_point.display(),
                    bd.filesystem,
                    tr(lang, "gui.disk.used"),
                    format_bytes(bd.used_bytes),
                    format_bytes(bd.total_bytes),
                    format_bytes(bd.available_bytes),
                    tr(lang, "gui.disk.avail"),
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.scanned"),
                format_bytes(bd.scanned_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.purgeable"),
                format_bytes(bd.purgeable_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.apfs_snapshots"),
                format!(
                    "{} ({} snapshot)",
                    format_bytes(bd.apfs_local_snapshots_bytes),
                    bd.apfs_snapshots.len()
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.other_volumes"),
                format_bytes(bd.container_other_volumes_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.unreadable_hidden"),
                format_bytes(bd.unreadable_or_hidden_bytes),
                true,
            ));
        for snap in &bd.apfs_snapshots {
            let est = snap
                .estimated_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "—".to_string());
            body = body.child(
                text(format!("APFS Snapshot: {} ({est})", snap.name))
                    .font(k.ty.mono)
                    .color(k.c.text_muted),
            );
        }
        if let Some(ref btrfs) = bd.btrfs_audit {
            body = body.child(
                text(tr(lang, "btrfs.audit_title"))
                    .font(k.ty.small)
                    .color(k.c.info.fg),
            );
            if let Some(ref meta) = btrfs.metadata {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.metadata_alloc"),
                    format!(
                        "{} / {} ({:.1}%, {} {} — {})",
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.bytes_used),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.total_bytes),
                        meta.usage_percent(),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.sparse_bytes),
                        tr(lang, "btrfs.sparse"),
                        meta.profile_label,
                    ),
                    meta.is_bloated(),
                ));
                if meta.is_dup {
                    body = body.child(kv_row(
                        theme,
                        tr(lang, "btrfs.metadata_dup_impact"),
                        format!(
                            "{} / {} ({}x, {} {})",
                            broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_used),
                            broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_total),
                            meta.dup_multiplier,
                            broomie_core::analyzer::format_btrfs_binary_bytes(
                                meta.physical_sparse_bytes,
                            ),
                            tr(lang, "btrfs.sparse_physical"),
                        ),
                        meta.is_bloated(),
                    ));
                }
                if let Some(ref ex) = meta.exclusive_operation {
                    body = body.child(kv_row(
                        theme,
                        tr(lang, "btrfs.balance_status"),
                        ex.clone(),
                        meta.has_active_exclusive_operation(),
                    ));
                }
            }
            if !btrfs.snapper_configs.is_empty() {
                let cfgs: Vec<String> = btrfs
                    .snapper_configs
                    .iter()
                    .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                    .collect();
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_configs"),
                    cfgs.join(", "),
                    false,
                ));
            }
            if let Some(cnt) = btrfs.accessible_snapshot_count {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_snapshots"),
                    format!(
                        "{cnt} ({}: {})",
                        tr(lang, "btrfs.subvolumes"),
                        btrfs.btrfs_subvolumes.len()
                    ),
                    false,
                ));
            } else if btrfs.root_required_for_snapshots {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_snapshots"),
                    tr(lang, "btrfs.root_required"),
                    true,
                ));
            }
            for hint in &btrfs.cli_hints {
                body = body.child(
                    text(format!("{}: {hint}", tr(lang, "btrfs.root_hint")))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            }
            if !btrfs.qgroups.is_empty() {
                body = body.child(
                    text(tr(lang, "btrfs.qgroups_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                );
                for (qidx, qg) in btrfs.qgroups.iter().take(12).enumerate() {
                    body = body.child(
                        kv_row(
                            theme,
                            &qg.qgroupid,
                            format!(
                                "rfer {} • excl {} ({})",
                                format_bytes(qg.rfer_bytes),
                                format_bytes(qg.excl_bytes),
                                qg.subvolume_path.as_deref().unwrap_or("—")
                            ),
                            true,
                        )
                        .key(format!("btrfs-qgroup-{qidx}")),
                    );
                }
            }
        }
        if let Some(ref rec) = bd.reconciliation {
            body = body
                .child(
                    text(tr(lang, "space_lens.reconciler_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.reconciled_pct"),
                    format!("{:.1}%", rec.reconciled_percent),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.cloud_apparent"),
                    format_bytes(rec.cloud_placeholder_apparent_bytes),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.unreadable_est"),
                    format!(
                        "{} ({} dirs)",
                        format_bytes(rec.permission_denied_estimated_bytes),
                        rec.permission_denied_count
                    ),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.sparse_clone_delta"),
                    format_signed_i128_bytes(rec.sparse_clone_hardlink_delta_bytes),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.unexplained_residual"),
                    format_bytes(rec.unexplained_residual_bytes),
                    true,
                ));
        }
        if let Some(ref comp) = state.disk_btrfs_compsize {
            body = body
                .child(
                    text(tr(lang, "btrfs.compsize_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "btrfs.compsize_ratio"),
                    format!(
                        "{:.1}% • {} disk / {} uncompressed ({})",
                        comp.compression_ratio * 100.0,
                        format_bytes(comp.disk_compressed_bytes),
                        format_bytes(comp.uncompressed_bytes),
                        comp.source
                    ),
                    true,
                ));
        }
        for note in &bd.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-breakdown-empty",
            tr(lang, "space_lens.breakdown_title"),
            tr(lang, "gui.disk.inspect_volume_space_breakdown_to"),
        ));
    }

    let mut actions = vec![refresh_btn];
    if state.ui_mode.is_power() {
        actions.push(compsize_btn);
    }

    bento_card(
        theme,
        "disk-volume-breakdown-card",
        tr(lang, "space_lens.breakdown_title"),
        None,
        Some(k.c.info.fg),
        None,
        actions,
        body,
    )
}

fn format_basket_kind(lang: Language, is_dir: bool) -> &'static str {
    if is_dir {
        tr_pick(lang, "Folder", "Thư mục")
    } else {
        tr_pick(lang, "File", "Tệp")
    }
}

fn format_basket_category(lang: Language, category: FileVisualCategory) -> &'static str {
    match category {
        FileVisualCategory::Media => tr(lang, "gui.disk.media"),
        FileVisualCategory::Archive => tr(lang, "gui.disk.archive"),
        FileVisualCategory::Code => tr(lang, "gui.disk.code"),
        FileVisualCategory::Document => tr(lang, "gui.disk.docs"),
        FileVisualCategory::AppOrBinary => tr(lang, "gui.disk.app_bin"),
        FileVisualCategory::SystemOrCache => tr_pick(lang, "Cache", "Bộ nhớ đệm"),
        FileVisualCategory::Other => tr_pick(lang, "Other", "Khác"),
    }
}

fn render_basket_clean_summary_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let summary = state.basket_clean_summary.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    let role = if summary.failed_count > 0 {
        k.c.danger
    } else if summary.skipped_count > 0 || summary.mode == DeletionMode::DryRun {
        k.c.warning
    } else {
        k.c.success
    };
    let headline = tr_args(
        lang,
        "gui.disk.freed_cleaned_skipped_failed",
        &[
            tr(lang, "space_lens.basket_summary_title"),
            localized_deletion_mode(lang, summary.mode),
            &format_bytes(summary.freed_bytes),
            &summary.succeeded_count.to_string(),
            &summary.skipped_count.to_string(),
            &summary.failed_count.to_string(),
        ],
    );
    let mut box_el = col()
        .key("disk-basket-clean-summary")
        .role("status")
        .label(headline.clone())
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(role.bg)
        .border(1.0, role.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(headline)
                        .font(k.ty.small_medium)
                        .color(role.fg)
                        .wrap()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "gui.modal.btn_close"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DismissBasketCleanSummary);
                        })
                        .build(k)
                        .key("disk-basket-summary-dismiss"),
                ),
        );

    let failed_or_skipped: Vec<&CleanItemOutcome> = summary
        .outcomes
        .iter()
        .filter(|o| o.error.is_some() || matches!(o.outcome.as_str(), "Failed" | "Skipped"))
        .take(5)
        .collect();
    for outcome in failed_or_skipped {
        let err_detail = outcome.error.as_deref().unwrap_or(outcome.outcome.as_str());
        box_el = box_el.child(
            text(format!(
                "[{}] {} — {}",
                outcome.outcome,
                outcome.path.display(),
                err_detail
            ))
            .font(k.ty.mono)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
        );
    }
    Some(box_el)
}

fn render_basket_items_list<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    max_height: Option<f32>,
    item_key_prefix: &str,
    remove_key_prefix: &str,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut list_col = col().w_full().min_w(0.0).gap(6.0);
    for (idx, item) in state.collector_basket.items().iter().enumerate() {
        let rm_path = item.path.clone();
        let outcome = state.basket_item_outcomes.get(&item.path);
        let mut top = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(neutral_badge(theme, format_basket_kind(lang, item.is_dir)))
            .child(neutral_badge(
                theme,
                format_basket_category(lang, item.category),
            ));
        if state.is_basket_item_cloud_placeholder(item) {
            top = top.child(status_pill(
                theme,
                tr(lang, "space_lens.basket_badge_cloud_only"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }
        let top = top
            .child(
                text(item.path.display().to_string())
                    .font(theme.ty_mono_path)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .truncate(),
            )
            .child(
                text(format_bytes(item.size_bytes))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            )
            .child(
                Button::new("")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                    })
                    .build(k)
                    .label(tr(lang, "settings.remove_item"))
                    .key(format!("{remove_key_prefix}-{idx}")),
            );

        let mut item_box = col()
            .key(format!("{item_key_prefix}-{idx}"))
            .role("group")
            .label(format!(
                "{} ({})",
                item.path.display(),
                format_bytes(item.size_bytes)
            ))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(
                1.0,
                if outcome.is_some_and(|o| o.error.is_some()) {
                    k.c.danger.border
                } else {
                    k.c.border_muted
                },
            )
            .child(top);

        if let Some(o) = outcome {
            let role = if o.outcome == "Failed" {
                k.c.danger
            } else {
                k.c.warning
            };
            let detail = o.error.as_deref().unwrap_or(o.outcome.as_str());
            item_box = item_box.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(status_pill(
                        theme,
                        localized_outcome_label(lang, &o.outcome),
                        role.fg,
                        role.bg,
                        role.border,
                    ))
                    .child(
                        text(detail)
                            .font(k.ty.small)
                            .color(role.fg)
                            .wrap()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
        list_col = list_col.child(item_box);
    }

    if let Some(mh) = max_height {
        col()
            .w_full()
            .min_w(0.0)
            .max_h(mh)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .scroll_bar(k)
            .child(list_col)
    } else {
        list_col
    }
}

/// Floating Glass Sticky Collector Basket Dock pinned to the bottom of `SpaceLens` & `LargeOld`.
/// Preserves `"disk-collector-basket-card"`, `"disk-basket-empty"`, `"disk-basket-item-{idx}"`,
/// `"disk-basket-open-tab-btn"`, `"disk-basket-clear-btn"`, `"disk-basket-execute-btn"`.
/// Chains `.role("region")` so `audit_runtime_layout` keeps `toolbar_count == 1`.
pub(crate) fn render_sticky_collector_basket_dock<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let count = state.collector_basket.len();
    let total = state.collector_basket.total_bytes();
    let is_danger = matches!(
        state.deletion_mode,
        DeletionMode::Permanent | DeletionMode::Shred
    );

    let open_tab_btn = Button::new(tr(lang, "gui.disk.tab_basket"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::Basket));
        })
        .build(k)
        .key("disk-basket-open-tab-btn");

    let clear_btn = Button::new(tr(lang, "space_lens.basket_clear"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearCollectorBasket);
        })
        .build(k)
        .key("disk-basket-clear-btn");

    let execute_btn = Button::new(tr(lang, "space_lens.basket_review_clean"))
        .variant(if is_danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
        })
        .build(k)
        .key("disk-basket-execute-btn");

    if state.collector_basket.is_empty() {
        return StickyActionDock::new("disk-collector-basket-card")
            .danger(false)
            .leading(
                text(tr(lang, "space_lens.basket_title"))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            )
            .center(
                text(tr(lang, "space_lens.basket_empty"))
                    .key("disk-basket-empty")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .trailing(open_tab_btn)
            .trailing(clear_btn)
            .trailing(execute_btn)
            .build(theme)
            .role("region")
            .label(tr(lang, "space_lens.basket_title"));
    }

    let total_rolling = RollingText::new("disk-basket-total-rolling", format_bytes(total))
        .font(theme.ty_mono_num)
        .color(if is_danger {
            k.c.danger.fg
        } else {
            k.c.warning.fg
        })
        .duration(0.36)
        .reduced_motion(reduced_motion)
        .build(k);

    let summary_lead = row()
        .gap(8.0)
        .center_y()
        .child(status_pill(
            theme,
            tr_fmt(lang, "gui.disk.staged", &[("count", &count.to_string())]),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ))
        .child(total_rolling);

    let max_chips = 4usize;
    let items = state.collector_basket.items();
    let mut chips = row().gap(6.0).center_y().flex_wrap().min_w(0.0);
    for (idx, item) in items.iter().take(max_chips).enumerate() {
        let rm_path = item.path.clone();
        let short_name = item
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.path.display().to_string());
        let chip_text = if item.is_dir {
            format!("{short_name}/")
        } else {
            short_name
        };
        let chip = row()
            .key(format!("disk-basket-item-{idx}"))
            .role("group")
            .label(format!(
                "{} ({})",
                item.path.display(),
                format_bytes(item.size_bytes)
            ))
            .h(24.0)
            .pl(8.0)
            .pr(2.0)
            .gap(4.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(chip_text)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .max_w(140.0),
            )
            .child(
                Button::new("")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                    })
                    .build(k)
                    .label(tr(lang, "settings.remove_item"))
                    .key(format!("disk-basket-remove-{idx}")),
            );
        chips = chips.child(chip);
    }
    if items.len() > max_chips {
        chips = chips.child(neutral_badge(
            theme,
            tr_args(
                lang,
                "gui.disk.more",
                &[&(items.len() - max_chips).to_string()],
            ),
        ));
    }

    StickyActionDock::new("disk-collector-basket-card")
        .danger(is_danger)
        .leading(summary_lead)
        .center(chips)
        .trailing(open_tab_btn)
        .trailing(clear_btn)
        .trailing(execute_btn)
        .build(theme)
        .role("region")
        .label(tr(lang, "space_lens.basket_title"))
}

fn render_collector_basket_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let count = state.collector_basket.len();
    let total = state.collector_basket.total_bytes();

    let clear_btn = Button::new(tr(lang, "space_lens.basket_clear"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearCollectorBasket);
        })
        .build(k)
        .key("disk-basket-tab-clear-btn");

    let execute_btn = Button::new(tr(lang, "space_lens.basket_review_clean"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
        })
        .build(k)
        .key("disk-basket-tab-execute-btn");

    let total_rolling = RollingText::new("disk-basket-tab-total-rolling", format_bytes(total))
        .font(theme.ty_kpi)
        .color(k.c.warning.fg)
        .duration(0.40)
        .reduced_motion(reduced_motion)
        .build(k);

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(total_rolling)
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui.disk.item_s_staged",
                        &[("count", &count.to_string())],
                    ),
                )),
        )
        .child(deletion_mode_bar_for_mode(
            theme,
            lang,
            state.deletion_mode,
            state.ui_mode.is_power(),
            dispatch,
        ));

    if let Some(banner) = render_basket_clean_summary_banner(state, theme, dispatch) {
        body = body.child(banner);
    }

    if state.collector_basket.is_empty() {
        let empty_card = col()
            .key("disk-basket-tab-empty")
            .w_full()
            .min_w(0.0)
            .padding(24.0)
            .gap(10.0)
            .center()
            .radius(k.radius.lg)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(tr(lang, "space_lens.basket_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                text(tr(lang, "space_lens.basket_empty_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Button::new(tr(lang, "space_lens.basket_browse_lens"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::SpaceLens));
                            })
                            .build(k)
                            .key("disk-basket-goto-lens-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "gui.disk.tab_large"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::LargeOld));
                            })
                            .build(k)
                            .key("disk-basket-goto-large-btn"),
                    ),
            );
        body = body.child(empty_card);
    } else {
        body = body.child(render_basket_items_list(
            state,
            theme,
            None,
            "disk-basket-tab-item",
            "disk-basket-tab-remove",
            dispatch,
        ));
    }

    let subtitle = tr_fmt(
        lang,
        "gui.disk.item_s_staged_2",
        &[("count", &count.to_string()), ("0", &format_bytes(total))],
    );

    col()
        .key("disk-collector-basket-tab")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(bento_card(
            theme,
            "disk-collector-basket-card",
            tr(lang, "space_lens.basket_title"),
            Some(subtitle),
            Some(k.c.warning.fg),
            None,
            vec![clear_btn, execute_btn],
            body,
        ))
}

fn render_disk_snapshots_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let selected_id = state.selected_disk_snapshot().map(|s| s.id.clone());

    let local = sync_disk_local(state);
    let preset_idx = local.snapshot_label_preset;
    let pair_before_opt = local.pair_before_id;
    let pair_after_opt = local.pair_after_id;
    let chosen_label: Option<String> = SNAPSHOT_LABEL_PRESETS
        .get(preset_idx)
        .and_then(|(val, _, _)| val.map(str::to_string));

    let save_label = chosen_label.clone();
    let save_btn = Button::new(tr(lang, "snapshot.save"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SaveDiskSnapshot {
                    label: save_label.clone(),
                },
            );
        })
        .build(k)
        .key("disk-snapshot-save-btn");

    let diff_selected_btn = {
        let bid = selected_id.clone();
        Button::new(tr(lang, "snapshot.diff"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(bid.is_none())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                if let Some(before_id) = bid.clone() {
                    dispatch(s, tx, GuiAction::DiffDiskSnapshotVsLive { before_id });
                }
            })
            .build(k)
            .key("disk-snapshot-diff-live-btn")
    };

    let export_btn = {
        let sid = selected_id.clone();
        Button::new(tr(lang, "snapshot.export_ncdu"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ExportDiskSnapshotNcdu {
                        snapshot_id: sid.clone(),
                        out_path: None,
                    },
                );
            })
            .build(k)
            .key("disk-snapshot-export-btn")
    };

    let export_ncdu2_btn = Button::new(tr(lang, "snapshot.export_ncdu2"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportDiskSnapshotNcdu2 {
                    root: None,
                    out_path: None,
                },
            );
        })
        .build(k)
        .key("disk-snapshot-export-ncdu2-btn");

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDiskSnapshots);
        })
        .build(k)
        .key("disk-snapshot-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // Optional Custom Snapshot Label selector bar (parity #319 A4)
    let mut label_bar = row()
        .key("disk-snapshot-label-bar")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(tr(lang, "gui.disk.snapshot_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (idx, (_, en_lbl, vi_lbl)) in SNAPSHOT_LABEL_PRESETS.iter().enumerate() {
        let active = preset_idx == idx;
        let lbl = tr_pick(lang, en_lbl, vi_lbl);
        label_bar = label_bar.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    update_disk_local(s.gui(), |entry| {
                        entry.snapshot_label_preset = idx;
                    });
                    // Trigger clean re-render with existing selected snapshot
                    let cur = s.gui().selected_disk_snapshot_id.clone();
                    dispatch(s, tx, GuiAction::SelectDiskSnapshot(cur));
                })
                .build(k)
                .key(format!("disk-snapshot-label-preset-{idx}")),
        );
    }
    body = body.child(label_bar);

    if state.disk_snapshots.is_empty() {
        body = body.child(empty_state(
            theme,
            "disk-snapshots-empty",
            tr(lang, "snapshot.list"),
            tr(lang, "snapshot.empty"),
        ));
    } else {
        // Arbitrary 2-Snapshot Pair Diff selector when >= 2 snapshots exist
        if state.disk_snapshots.len() >= 2 {
            body = body.child(render_snapshot_pair_diff_selector(
                state,
                theme,
                lang,
                &state.disk_snapshots,
                pair_before_opt.as_deref(),
                pair_after_opt.as_deref(),
                dispatch,
            ));
        }

        let (snap_start, snap_end, snap_pager) = pagination_bar_with_page_size(
            theme,
            "disk-snapshots",
            GuiListKind::DiskSnapshots,
            state.disk_snapshots.len(),
            15,
            state,
            dispatch,
        );
        for (idx, snap) in state.disk_snapshots[snap_start..snap_end]
            .iter()
            .enumerate()
        {
            let sid_sel = snap.id.clone();
            let sid_diff = snap.id.clone();
            let sid_exp = snap.id.clone();
            let sid_del = snap.id.clone();
            let active = selected_id.as_deref() == Some(snap.id.as_str());
            let title = snap.label.as_deref().unwrap_or(snap.id.as_str());

            let row_body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(neutral_badge(theme, format_bytes(snap.total_bytes))),
                )
                .child(
                    text(tr_args(
                        lang,
                        "gui.disk.files_dirs",
                        &[
                            &snap.root_path,
                            &snap.file_count.to_string(),
                            &snap.dir_count.to_string(),
                        ],
                    ))
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .truncate(),
                );

            let trailing_btns = row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "snapshot.diff"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::DiffDiskSnapshotVsLive {
                                    before_id: sid_diff.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("disk-snapshot-diff-btn-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "snapshot.export_ncdu"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ExportDiskSnapshotNcdu {
                                    snapshot_id: Some(sid_exp.clone()),
                                    out_path: None,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("disk-snapshot-export-btn-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "settings.remove_item"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestDeleteDiskSnapshot(sid_del.clone()));
                        })
                        .build(k)
                        .key(format!("disk-snapshot-delete-btn-{idx}")),
                );

            body = body.child(
                InteractiveRow::new(
                    format!("disk-snapshot-row-{idx}"),
                    format!(
                        "{title} ({}) • {}",
                        snap.root_path,
                        format_bytes(snap.total_bytes)
                    ),
                    row_body,
                )
                .selected(active)
                .accent(k.c.info.fg)
                .trailing(trailing_btns)
                .build_clickable(
                    theme,
                    GuiAction::SelectDiskSnapshot(Some(sid_sel)),
                    dispatch,
                ),
            );
        }
        if let Some(pager_el) = snap_pager {
            body = body.child(pager_el);
        }
    }

    if let Some(diff) = &state.disk_snapshot_diff {
        let mut diff_col = col()
            .key("disk-snapshot-diff-panel")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                tr(lang, "snapshot.diff"),
                format!(
                    "{} → {} ({})",
                    format_bytes(diff.before_total_bytes),
                    format_bytes(diff.after_total_bytes),
                    format_signed_i128_bytes(diff.net_delta_bytes)
                ),
                true,
            ));

        if !diff.top_grew.is_empty() {
            diff_col = diff_col.child(
                text(tr(lang, "snapshot.grew"))
                    .font(k.ty.small_medium)
                    .color(k.c.warning.fg),
            );
            for g in diff.top_grew.iter().take(5) {
                diff_col = diff_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(
                            text(&g.relative_path)
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_signed_i128_bytes(g.delta_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.warning.fg),
                        ),
                );
            }
        }

        if !diff.top_shrunk.is_empty() {
            diff_col = diff_col.child(
                text(tr(lang, "snapshot.shrunk"))
                    .font(k.ty.small_medium)
                    .color(k.c.success.fg),
            );
            for sh in diff.top_shrunk.iter().take(5) {
                diff_col = diff_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(
                            text(&sh.relative_path)
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_signed_i128_bytes(sh.delta_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.success.fg),
                        ),
                );
            }
        }
        body = body.child(diff_col);
    }

    if let Some((out_path, bytes)) = &state.last_disk_snapshot_export {
        body = body.child(kv_row(
            theme,
            tr(lang, "snapshot.export_ncdu"),
            format!("{} ({})", out_path.display(), format_bytes(*bytes)),
            true,
        ));
    }

    bento_card(
        theme,
        "disk-snapshots-card",
        tr(lang, "snapshot.list"),
        None,
        Some(k.c.info.fg),
        None,
        vec![
            save_btn,
            diff_selected_btn,
            export_btn,
            export_ncdu2_btn,
            refresh_btn,
        ],
        body,
    )
}

fn render_snapshot_pair_diff_selector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    snapshots: &[DiskSnapshotSummary],
    pair_before: Option<&str>,
    pair_after: Option<&str>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let default_before = snapshots
        .get(1)
        .or_else(|| snapshots.first())
        .map(|s| s.id.as_str())
        .unwrap_or("");
    let effective_before = pair_before
        .filter(|id| snapshots.iter().any(|s| s.id == *id))
        .unwrap_or(default_before);
    let effective_after =
        pair_after.filter(|id| *id != effective_before && snapshots.iter().any(|s| s.id == *id));

    let mut before_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "gui.disk.compare_before"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    let (pair_start, pair_end, pair_pager) = pagination_bar_with_page_size(
        theme,
        "disk-snap-pair",
        GuiListKind::DiskSnapshots,
        snapshots.len(),
        15,
        state,
        dispatch,
    );
    for (idx, snap) in snapshots[pair_start..pair_end].iter().enumerate() {
        let active = snap.id == effective_before;
        let sid = snap.id.clone();
        let lbl = snap.label.as_deref().unwrap_or(snap.id.as_str());
        before_row = before_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let mut next_after: Option<String> = None;
                    let valid_ids: Vec<String> = s
                        .gui()
                        .disk_snapshots
                        .iter()
                        .map(|sn| sn.id.clone())
                        .collect();
                    update_disk_local(s.gui(), |entry| {
                        entry.pair_before_id = Some(sid.clone());
                        if entry.pair_after_id.as_deref() == Some(sid.as_str())
                            || entry
                                .pair_after_id
                                .as_ref()
                                .is_some_and(|aid| !valid_ids.contains(aid))
                        {
                            entry.pair_after_id = None;
                        }
                        next_after = entry.pair_after_id.clone();
                    });
                    dispatch(s, tx, GuiAction::SelectDiskSnapshot(Some(sid.clone())));
                    dispatch(
                        s,
                        tx,
                        GuiAction::DiffDiskSnapshots {
                            before_id: sid.clone(),
                            after_id: next_after,
                        },
                    );
                })
                .build(k)
                .key(format!("disk-snap-pair-before-{idx}")),
        );
    }
    if let Some(pager_el) = pair_pager {
        before_row = before_row.child(pager_el);
    }

    let mut after_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "gui.disk.after"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    let live_active = effective_after.is_none();
    let live_before_id = effective_before.to_string();
    after_row = after_row.child(
        Button::new(tr(lang, "gui.disk.live_disk"))
            .variant(if live_active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                update_disk_local(s.gui(), |entry| {
                    entry.pair_after_id = None;
                });
                dispatch(
                    s,
                    tx,
                    GuiAction::DiffDiskSnapshots {
                        before_id: live_before_id.clone(),
                        after_id: None,
                    },
                );
            })
            .build(k)
            .key("disk-snap-pair-after-live"),
    );

    for (idx, snap) in snapshots[pair_start..pair_end].iter().enumerate() {
        let active = effective_after == Some(snap.id.as_str());
        let same_as_before = snap.id == effective_before;
        let sid = snap.id.clone();
        let before_for_pair = effective_before.to_string();
        let lbl = snap.label.as_deref().unwrap_or(snap.id.as_str());
        after_row = after_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .disabled(same_as_before)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if sid == before_for_pair {
                        return;
                    }
                    update_disk_local(s.gui(), |entry| {
                        entry.pair_after_id = Some(sid.clone());
                    });
                    dispatch(
                        s,
                        tx,
                        GuiAction::DiffDiskSnapshots {
                            before_id: before_for_pair.clone(),
                            after_id: Some(sid.clone()),
                        },
                    );
                })
                .build(k)
                .key(format!("disk-snap-pair-after-{idx}")),
        );
    }

    let diff_pair_before = effective_before.to_string();
    let diff_pair_after = effective_after.map(str::to_string);
    let diff_pair_disabled = diff_pair_before.is_empty()
        || diff_pair_after.as_deref() == Some(diff_pair_before.as_str());
    after_row = after_row.child(
        Button::new(tr(lang, "gui.disk.compare_pair"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Mini)
            .disabled(diff_pair_disabled)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::DiffDiskSnapshots {
                        before_id: diff_pair_before.clone(),
                        after_id: diff_pair_after.clone(),
                    },
                );
            })
            .build(k)
            .key("disk-snapshot-pair-diff-btn"),
    );

    let mut box_col = col()
        .key("disk-snapshot-pair-selector")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(before_row)
        .child(after_row);

    if let (Some(before_snap), Some(after_id)) = (
        snapshots.iter().find(|s| s.id == effective_before),
        effective_after,
    ) && let Some(after_snap) = snapshots.iter().find(|s| s.id == after_id)
    {
        let byte_delta = after_snap.total_bytes as i128 - before_snap.total_bytes as i128;
        let file_delta = after_snap.file_count as i64 - before_snap.file_count as i64;
        let dir_delta = after_snap.dir_count as i64 - before_snap.dir_count as i64;
        let delta_color = if byte_delta > 0 {
            k.c.warning.fg
        } else if byte_delta < 0 {
            k.c.success.fg
        } else {
            k.c.text_muted
        };
        let b_lbl = before_snap
            .label
            .as_deref()
            .unwrap_or(before_snap.id.as_str());
        let a_lbl = after_snap
            .label
            .as_deref()
            .unwrap_or(after_snap.id.as_str());

        box_col = box_col.child(
            row()
                .key("disk-snapshot-pair-diff")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .child(
                    MetricTile::new(
                        "disk-pair-delta-bytes",
                        format!("{b_lbl} → {a_lbl}"),
                        format_signed_i128_bytes(byte_delta),
                    )
                    .size(MetricTileSize::Compact)
                    .accent(delta_color)
                    .detail(format!(
                        "{} → {}",
                        format_bytes(before_snap.total_bytes),
                        format_bytes(after_snap.total_bytes)
                    ))
                    .build(theme),
                )
                .child(
                    MetricTile::new(
                        "disk-pair-delta-files",
                        tr(lang, "gui.disk.files_delta"),
                        format!("{file_delta:+}"),
                    )
                    .size(MetricTileSize::Compact)
                    .detail(format!(
                        "{} → {}",
                        before_snap.file_count, after_snap.file_count
                    ))
                    .build(theme),
                )
                .child(
                    MetricTile::new(
                        "disk-pair-delta-dirs",
                        tr(lang, "gui.disk.dirs_delta"),
                        format!("{dir_delta:+}"),
                    )
                    .size(MetricTileSize::Compact)
                    .detail(format!(
                        "{} → {}",
                        before_snap.dir_count, after_snap.dir_count
                    ))
                    .build(theme),
                ),
        );
    }

    box_col
}

/// Floating Glass Sticky Action Dock pinned to the bottom of `DiskSubView::LargeOld`.
/// Preserves `"disk-clean-large-btn"` and routes cleanup directly through `RequestCleanLargeFiles`.
pub(crate) fn render_sticky_large_old_dock<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let stats = state.large_selection_stats();
    let is_danger = matches!(
        state.deletion_mode,
        DeletionMode::Permanent | DeletionMode::Shred
    );

    let count_str = stats.selected_count.to_string();
    let cta_label = match state.deletion_mode {
        DeletionMode::DryRun => tr_args(lang, "gui.disk.cta_dry_run_n", &[&count_str]),
        DeletionMode::Trash => tr_args(lang, "gui.disk.cta_trash_n", &[&count_str]),
        DeletionMode::Permanent => tr_args(lang, "gui.disk.cta_perm_n", &[&count_str]),
        DeletionMode::Shred => tr_args(lang, "gui.disk.cta_shred_n", &[&count_str]),
    };

    let clear_btn = Button::new(tr(lang, "gui.disk.clear_selection"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(stats.selected_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearLargeFileSelection);
        })
        .build(k)
        .key("disk-large-clear-btn");

    let execute_btn = Button::new(cta_label)
        .variant(if is_danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .disabled(stats.selected_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanLargeFiles);
        })
        .build(k)
        .key("disk-clean-large-btn");

    let mut leading_el = row().min_w(0.0).gap(8.0).center_y();
    let total_rolling = RollingText::new(
        "disk-large-total-rolling",
        format_bytes(stats.selected_local_bytes),
    )
    .font(k.ty.ui_medium)
    .color(if stats.selected_count > 0 {
        k.c.text_accent
    } else {
        k.c.text_muted
    })
    .reduced_motion(reduced_motion)
    .build(k);
    leading_el = leading_el.child(total_rolling);

    if stats.cloud_selected_count > 0 {
        leading_el = leading_el.child(status_pill(
            theme,
            tr_args(
                lang,
                "gui.disk.cloud_selected_pill",
                &[&stats.cloud_selected_count.to_string()],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let center_el = deletion_mode_pills_compact(
        theme,
        lang,
        state.deletion_mode,
        state.ui_mode.is_power(),
        dispatch,
    );

    StickyActionDock::new("disk-large-action-dock")
        .danger(is_danger)
        .leading(leading_el)
        .center(center_el)
        .trailing(clear_btn)
        .trailing(execute_btn)
        .build(theme)
        .role("region")
        .label(tr(lang, "gui.disk.tab_large"))
}

fn render_large_old<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let stats = state.large_selection_stats();

    let search_input = filter_search_input(
        theme,
        "disk-large-search",
        tr(lang, "gui.disk.large_search_placeholder"),
        &state.widgets.large_search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.large_search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.large_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetLargeSearchQuery(q));
        },
    );

    let threshold_opts: Vec<FilterSegmentOption> = GUI_LARGE_FILE_THRESHOLDS_MB
        .iter()
        .map(|&mb| FilterSegmentOption {
            key: format!("disk-threshold-{mb}"),
            label: format!("{mb} MiB"),
            count: None,
            dot_color: None,
            active: state.large_min_size_mb == mb,
            action: GuiAction::SetLargeMinSizeMb(mb),
        })
        .collect();
    let threshold_track = filter_segment_track(
        theme,
        "disk-large-threshold-track",
        tr(lang, "gui.disk.size_threshold"),
        threshold_opts,
        dispatch,
    );

    let age_opts: Vec<FilterSegmentOption> = AgeThresholdFilter::ALL
        .iter()
        .enumerate()
        .map(|(idx, &af)| FilterSegmentOption {
            key: format!("disk-large-age-{idx}"),
            label: tr(lang, af.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.large_age_filter == af,
            action: GuiAction::SetLargeAgeFilter(af),
        })
        .collect();

    let mut type_opts = vec![FilterSegmentOption {
        key: "disk-large-cat-all".to_string(),
        label: tr_args(
            lang,
            "gui.agents.all",
            &[&state.large_files.len().to_string()],
        ),
        count: None,
        dot_color: None,
        active: state.large_category_filter.is_none(),
        action: GuiAction::SetLargeCategoryFilter(None),
    }];
    for (idx, &cat) in LargeFileCategory::ALL.iter().enumerate() {
        let active = state.large_category_filter == Some(cat);
        let next = if active { None } else { Some(cat) };
        type_opts.push(FilterSegmentOption {
            key: format!("disk-large-cat-{idx}"),
            label: tr(lang, cat.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active,
            action: GuiAction::SetLargeCategoryFilter(next),
        });
    }

    let large_filter_active_count = state.large_filter_active_count();

    let pop_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.disk.age_threshold"),
            filter_popover_chip_grid(theme, "disk-large-age-grid", age_opts, dispatch),
        ))
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.disk.type"),
            filter_popover_chip_grid(theme, "disk-large-cat-grid", type_opts, dispatch),
        ))
        .child(
            Checkbox::new(state.large_include_cloud_placeholders)
                .label(tr(lang, "gui.disk.include_cloud_placeholders"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLargeIncludeCloudPlaceholders);
                })
                .build(k)
                .key("disk-large-cloud-toggle"),
        )
        .child(filter_popover_footer(
            theme,
            lang,
            large_filter_active_count > 0,
            GuiAction::ResetLargeFileFilters,
            dispatch,
        ));

    let large_filter_btn = filter_popover_trigger(
        theme,
        "disk-large-filter-popover",
        "disk-large-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        large_filter_active_count,
        is_filter_menu_open(state, "disk-large-filter-popover"),
        pop_body,
        layer,
        dispatch,
    );

    let large_sort_opts: Vec<SortMenuOption> = LargeFileSortBy::ALL
        .iter()
        .map(|&s| SortMenuOption {
            key: format!("disk-large-sort-{s:?}"),
            label: tr(lang, s.i18n_key()).to_string(),
            active: state.large_sort_by == s,
            action: GuiAction::SetLargeSortBy(s),
        })
        .collect();
    let large_dir_a11y = tr(
        lang,
        if !state.large_sort_asc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let large_sort_ctrl = sort_menu_control(
        theme,
        "disk-large-sort-menu",
        "disk-large-sort-bar",
        "disk-large-sort-dir-btn",
        tr(lang, state.large_sort_by.i18n_key()),
        !state.large_sort_asc,
        large_dir_a11y,
        large_sort_opts,
        is_filter_menu_open(state, "disk-large-sort-menu"),
        GuiAction::ToggleLargeSortDir,
        layer,
        dispatch,
    );

    let hist_toggle_lbl = if state.large_histogram_collapsed {
        tr(lang, "gui.disk.toggle_histogram_show")
    } else {
        tr(lang, "gui.disk.toggle_histogram_hide")
    };
    let hist_btn = filter_trigger_button(
        theme,
        "disk-large-hist-toggle",
        hist_toggle_lbl,
        None,
        Some(hist_toggle_lbl),
        0,
        false,
        !state.large_histogram_collapsed,
        GuiAction::ToggleLargeHistogramCollapsed,
        dispatch,
    );

    let mut large_chips = Vec::new();
    if state.large_age_filter != AgeThresholdFilter::Any {
        large_chips.push(ActiveFilterChip {
            key: "disk-large-chip-age".to_string(),
            facet: tr(lang, "gui.disk.age_threshold").to_string(),
            value: tr(lang, state.large_age_filter.i18n_key()).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetLargeAgeFilter(AgeThresholdFilter::Any),
        });
    }
    if let Some(cat) = state.large_category_filter {
        large_chips.push(ActiveFilterChip {
            key: "disk-large-chip-cat".to_string(),
            facet: tr(lang, "gui.disk.type").to_string(),
            value: tr(lang, cat.i18n_key()).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetLargeCategoryFilter(None),
        });
    }
    if state.large_include_cloud_placeholders {
        large_chips.push(ActiveFilterChip {
            key: "disk-large-chip-cloud".to_string(),
            facet: tr(lang, "gui.filter.title").to_string(),
            value: tr(lang, "gui.disk.include_cloud_placeholders").to_string(),
            dot_color: Some(k.c.info.fg),
            remove_action: GuiAction::ToggleLargeIncludeCloudPlaceholders,
        });
    }
    if let Some(bucket) = state.large_files_size_bucket {
        large_chips.push(ActiveFilterChip {
            key: "disk-large-chip-bucket".to_string(),
            facet: tr(lang, "gui.sort.size").to_string(),
            value: large_size_bucket_label(bucket).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetLargeFilesSizeBucket(None),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "disk-large-active-chips",
        large_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::ResetLargeFileFilters),
        dispatch,
    );

    let filtered_large_len = state.filtered_large_files_with_bucket_len();
    let mut controls_ft =
        FilterToolbar::new("disk-large-controls-toolbar", tr(lang, "gui.filter.title"))
            .leading(search_input)
            .leading(threshold_track)
            .leading(large_filter_btn);

    if !state.large_include_cloud_placeholders && stats.hidden_cloud_count > 0 {
        controls_ft = controls_ft.leading(status_pill(
            theme,
            tr_args(
                lang,
                "gui.disk.cloud_hidden_pill",
                &[&stats.hidden_cloud_count.to_string()],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let controls_toolbar = controls_ft
        .trailing(large_sort_ctrl)
        .trailing(hist_btn)
        .trailing(filter_count_label(
            theme,
            lang,
            filtered_large_len,
            state.large_files.len().max(filtered_large_len),
        ))
        .active_chips(active_chips_el)
        .build(theme);

    let select_visible_label = if stats.all_visible_selected {
        Cow::Borrowed(tr(lang, "gui.disk.deselect_visible"))
    } else {
        Cow::Owned(tr_args(
            lang,
            "gui.disk.select_visible",
            &[&stats.selectable_visible_count.to_string()],
        ))
    };
    let large_sel_summary = format!(
        "{} · {}",
        tr_args(
            lang,
            "gui.cleaner.selected",
            &[&stats.selected_count.to_string()],
        ),
        format_bytes(stats.selected_local_bytes),
    );
    let large_sel_header = list_selection_header(
        theme,
        "disk-large-selection-bar",
        stats.all_visible_selected,
        &select_visible_label,
        "disk-large-select-visible-btn",
        GuiAction::ToggleSelectVisibleLargeFiles,
        vec![(
            "disk-large-select-old-btn".to_string(),
            tr(lang, "gui.disk.select_older_1y").to_string(),
            GuiAction::SelectOldLargeFiles { min_age_days: 365 },
        )],
        large_sel_summary,
        dispatch,
    );

    let is_loading = state.large_files.is_empty()
        && (state.busy || state.active_slot_count > 0 || state.pending_large_files_root.is_some());

    let list_col = if is_loading {
        skeleton_table_rows(
            theme,
            lang,
            "disk-large-loading-skeleton",
            6,
            reduced_motion,
        )
    } else if filtered_large_len == 0 {
        let reset_cta = if state.large_files_size_bucket.is_some() {
            Some(
                Button::new(tr(lang, "gui.disk.show_all_sizes"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetLargeFilesSizeBucket(None));
                    })
                    .build(k),
            )
        } else {
            None
        };
        unified_empty_state(
            theme,
            "disk-large-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "gui.disk.tab_large"),
            tr(lang, "gui.disk.no_files_match_the_current"),
            reset_cta,
        )
    } else {
        let theme_cell = theme.clone();
        let accent = k.c.text_accent;
        let col_name_path = tr(lang, "gui.disk.col_name_path");
        let col_type = tr(lang, "gui.disk.type");
        let col_modified = tr(lang, "gui.disk.col_modified");
        let col_size = tr(lang, "gui.sort.size");
        let col_actions = tr(lang, "gui.disk.col_actions");
        let table = Table::new(
            |s: &S| &s.gui().widgets.large_files_table,
            |s: &mut S| &mut s.gui_mut().widgets.large_files_table,
            |s: &S| s.gui().filtered_large_files_with_bucket_len(),
            |s: &S, i| {
                s.gui()
                    .filtered_large_file_with_bucket_at(i)
                    .map(|f| Cow::Owned(f.path.display().to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("sel", "")
                .label(tr(lang, "gui.disk.select"))
                .width(34.0)
                .min(34.0)
                .max(34.0)
                .resizable(false),
        )
        .column(
            TableColumn::new("name", col_name_path)
                .flex(2.4)
                .min(180.0)
                .sortable(),
        )
        .column(TableColumn::new("type", col_type).width(108.0).min(88.0))
        .column(
            TableColumn::new("modified", col_modified)
                .width(104.0)
                .min(84.0)
                .sortable(),
        )
        .column(
            TableColumn::new("size", col_size)
                .width(106.0)
                .min(82.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("actions", col_actions)
                .width(96.0)
                .min(84.0)
                .align(Align::End),
        )
        .style(TableStyle {
            row_height: 48.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
            let sort = match col_id {
                "name" => LargeFileSortBy::Name,
                "modified" => LargeFileSortBy::Age,
                _ => LargeFileSortBy::Size,
            };
            s.gui_mut().large_sort_by = sort;
            s.gui_mut().large_sort_asc = matches!(dir, SortDir::Ascending);
            s.gui_mut().rebuild_large_files_cache();
            let _ = tx;
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            if !row_id.is_empty() {
                dispatch(
                    s,
                    tx,
                    GuiAction::SelectLargeInspectPath(Some(PathBuf::from(row_id))),
                );
            }
        })
        .cell(move |s: &S, i, col_id| {
            let Some(entry) = s.gui().filtered_large_file_with_bucket_at(i) else {
                return Cell::text("");
            };
            let cell_lang = s.gui().active_lang();
            let protected = is_likely_protected_large_path(&entry.path);
            match col_id {
                "sel" => {
                    let selected = s.gui().is_large_file_selected(&entry.path);
                    let p = entry.path.clone();
                    Cell::el(
                        Checkbox::new(selected)
                            .label(entry.path.display().to_string())
                            .hide_label()
                            .disabled(protected)
                            .on_toggle_tx(move |st: &mut S, tx: &mut Tx| {
                                dispatch(st, tx, GuiAction::ToggleLargeFile(p.clone()));
                            })
                            .build(&theme_cell.kit)
                            .key(format!("large-file-check-{i}")),
                    )
                }
                "name" => {
                    let fname = entry
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_string();
                    let parent_lbl = format_compact_parent_path(&entry.path);
                    let mut top_line = row().min_w(0.0).gap(6.0).center_y().child(
                        text(fname)
                            .key(format!("large-file-{i}"))
                            .font(theme_cell.kit.ty.ui_medium)
                            .color(theme_cell.kit.c.text_base)
                            .truncate(),
                    );
                    if protected {
                        top_line = top_line.child(status_pill(
                            &theme_cell,
                            tr(cell_lang, "gui.disk.protected_badge"),
                            theme_cell.kit.c.warning.fg,
                            theme_cell.kit.c.warning.bg,
                            theme_cell.kit.c.warning.border,
                        ));
                    } else if entry.is_cloud_placeholder {
                        let cloud_lbl = format!(
                            "{} · {}",
                            entry.cloud_provider.as_deref().unwrap_or("Cloud"),
                            tr(cell_lang, "gui.disk.cloud_only_local_zero")
                        );
                        top_line = top_line.child(status_pill(
                            &theme_cell,
                            cloud_lbl,
                            theme_cell.kit.c.info.fg,
                            theme_cell.kit.c.info.bg,
                            theme_cell.kit.c.info.border,
                        ));
                    }
                    Cell::el(
                        col().min_w(0.0).gap(2.0).child(top_line).child(
                            text(parent_lbl)
                                .font(theme_cell.kit.ty.small)
                                .color(theme_cell.kit.c.text_muted)
                                .truncate(),
                        ),
                    )
                }
                "type" => Cell::el(large_file_category_badge(&theme_cell, cell_lang, entry)),
                "modified" => Cell::el(
                    col()
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(tr_args(
                                cell_lang,
                                "gui.disk.d",
                                &[&entry.age_days.to_string()],
                            ))
                            .font(theme_cell.ty_mono_path)
                            .color(theme_cell.kit.c.text_base),
                        )
                        .child(
                            text(entry.modified_at.format("%Y-%m-%d").to_string())
                                .font(theme_cell.kit.ty.small)
                                .color(theme_cell.kit.c.text_muted),
                        ),
                ),
                "size" => {
                    if entry.is_cloud_placeholder {
                        Cell::el(
                            col()
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    text(tr(cell_lang, "gui.disk.cloud_only_local_zero"))
                                        .font(theme_cell.ty_mono_path)
                                        .color(theme_cell.kit.c.info.fg),
                                )
                                .child(
                                    text(tr_args(
                                        cell_lang,
                                        "gui.disk.cloud_size_suffix",
                                        &[&format_bytes(entry.size_bytes)],
                                    ))
                                    .font(theme_cell.kit.ty.small)
                                    .color(theme_cell.kit.c.text_muted),
                                ),
                        )
                    } else {
                        Cell::text(format_bytes(entry.local_bytes()))
                            .mono()
                            .color(accent)
                    }
                }
                _ => {
                    let p_rev = entry.path.clone();
                    let p_prev = entry.path.clone();
                    let p_trash = entry.path.clone();
                    let is_cloud = entry.is_cloud_placeholder;
                    let reveal_btn = IconButton::new(&glyphs::FOLDER)
                        .variant(IconButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .label(tr(cell_lang, "gui.charts.reveal_in_file_manager"))
                        .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                            dispatch(st, tx, GuiAction::RevealPath(p_rev.clone()));
                        })
                        .build(&theme_cell.kit)
                        .key(format!("disk-large-reveal-{i}"));
                    let preview_lbl = if is_cloud {
                        tr(cell_lang, "gui.disk.quick_look_cloud_disabled")
                    } else {
                        tr(cell_lang, "gui.disk.quick_look")
                    };
                    let preview_btn = IconButton::new(&glyphs::EYE)
                        .variant(IconButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .label(preview_lbl)
                        .disabled(is_cloud)
                        .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                            dispatch(st, tx, GuiAction::PreviewLargeFile(p_prev.clone()));
                        })
                        .build(&theme_cell.kit)
                        .key(format!("disk-large-preview-{i}"));
                    let trash_btn = IconButton::new(&ICON_TRASH)
                        .variant(IconButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .label(tr(cell_lang, "gui.disk.clean_single_file"))
                        .disabled(protected)
                        .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                            dispatch(
                                st,
                                tx,
                                GuiAction::RequestCleanSingleLargeFile(p_trash.clone()),
                            );
                        })
                        .build(&theme_cell.kit)
                        .key(format!("disk-large-trash-{i}"));
                    Cell::el(
                        row()
                            .gap(2.0)
                            .center_y()
                            .child(reveal_btn)
                            .child(preview_btn)
                            .child(trash_btn),
                    )
                }
            }
        })
        .build(host, k);

        let table_h = (filtered_large_len as f32 * 48.0 + 38.0).clamp(190.0, 480.0);
        apply_card_surface(
            col()
                .w_full()
                .min_w(0.0)
                .clip_rounded(k.radius.lg)
                .child(large_sel_header)
                .child(
                    el().w_full()
                        .min_w(0.0)
                        .h(table_h)
                        .min_h(0.0)
                        .child(table.h_full()),
                ),
            theme,
            k.radius.lg,
        )
    };

    let large_inspector = if state.widgets.inspector_pane.is_open() {
        None
    } else {
        state
            .large_inspect_path
            .as_ref()
            .and_then(|p| state.large_files.iter().find(|e| &e.path == p))
            .or_else(|| {
                state.widgets.large_files_table.cursor().and_then(|cur| {
                    (0..filtered_large_len)
                        .filter_map(|i| state.filtered_large_file_with_bucket_at(i))
                        .find(|f| f.path.to_string_lossy() == cur)
                })
            })
            .or_else(|| {
                (0..filtered_large_len)
                    .filter_map(|i| state.filtered_large_file_with_bucket_at(i))
                    .find(|f| state.is_large_file_selected(&f.path))
            })
            .or_else(|| state.filtered_large_file_with_bucket_at(0))
            .map(|entry| {
                let p_rev = entry.path.clone();
                let p_prev = entry.path.clone();
                let p_clean = entry.path.clone();
                let protected = is_likely_protected_large_path(&entry.path);
                let is_cloud = entry.is_cloud_placeholder;
                let reveal_btn = Button::new(tr(lang, "gui.charts.reveal_in_file_manager"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::FOLDER)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(p_rev.clone()));
                    })
                    .build(k);
                let preview_btn = Button::new(tr(lang, "gui.disk.quick_look"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .disabled(is_cloud)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PreviewLargeFile(p_prev.clone()));
                    })
                    .build(k);
                let trash_btn = Button::new(tr(lang, "gui.disk.clean_single_file"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Mini)
                    .disabled(protected)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestCleanSingleLargeFile(p_clean.clone()),
                        );
                    })
                    .build(k);

                bento_card(
                    theme,
                    "disk-large-inspector",
                    entry
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_else(|| tr(lang, "gui.disk.large_file")),
                    None,
                    Some(k.c.warning.fg),
                    None,
                    vec![
                        large_file_category_badge(theme, lang, entry),
                        reveal_btn,
                        preview_btn,
                        trash_btn,
                    ],
                    col()
                        .gap(6.0)
                        .child(kv_row(
                            theme,
                            tr(lang, "cleaner.path"),
                            entry.path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "gui.sort.size"),
                            if is_cloud {
                                tr(lang, "gui.disk.cloud_only_local_zero").to_string()
                            } else {
                                format_bytes(entry.local_bytes())
                            },
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "gui.disk.age_field"),
                            tr_args(lang, "gui.disk.day_s", &[&entry.age_days.to_string()]),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "delete_mode.label"),
                            localized_deletion_mode(lang, state.deletion_mode),
                            false,
                        )),
                )
            })
    };

    let mut out = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(controls_toolbar);
    if !state.large_histogram_collapsed {
        let hist_card = render_large_files_histogram_card(state, theme, lang, dispatch);
        out = out.child(hist_card);
    }
    out = out.child(list_col);
    if let Some(insp) = large_inspector {
        out = out.child(insp);
    }

    out
}

fn render_large_files_histogram_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (counts, bucket_bytes) = state.large_file_bucket_histogram();

    let bars: Vec<(String, f32)> = (0..5)
        .map(|idx| (large_size_bucket_label(idx).to_string(), counts[idx] as f32))
        .collect();

    let local_hover = sync_disk_local(state).large_hist_hover;
    let active_bucket = state.large_files_size_bucket;
    let chart_hovered = local_hover.or(active_bucket);

    let chart = interactive_bar_chart(
        theme,
        "disk-large-size-histogram",
        tr(lang, "gui.disk.size_distribution_histogram"),
        &bars,
        false,
        68.0,
        Some(theme.chart_palette[0]),
        chart_hovered,
        move |v| {
            let n = v.round().max(0.0) as u32;
            tr_fmt(lang, "gui.disk.file_s", &[("n", &n.to_string())])
        },
        |s: &mut S, idx| {
            update_disk_local(s.gui(), |entry| {
                entry.large_hist_hover = idx;
            });
        },
    );

    let mut bucket_chips = row()
        .key("disk-large-bucket-filters")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new(tr_args(
                lang,
                "gui.agents.all",
                &[&state.filtered_large_files_len().to_string()],
            ))
            .variant(if active_bucket.is_none() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLargeFilesSizeBucket(None));
            })
            .build(k)
            .key("disk-large-bucket-all"),
        );

    for idx in 0..5 {
        let active = active_bucket == Some(idx);
        let next = if active { None } else { Some(idx) };
        let lbl = if counts[idx] > 0 {
            format!(
                "{} ({} · {})",
                large_size_bucket_label(idx),
                counts[idx],
                format_bytes(bucket_bytes[idx])
            )
        } else {
            format!("{} (0)", large_size_bucket_label(idx))
        };
        bucket_chips = bucket_chips.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLargeFilesSizeBucket(next));
                })
                .build(k)
                .key(format!("disk-large-bucket-{idx}")),
        );
    }

    let body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(chart)
        .child(bucket_chips);

    bento_card(
        theme,
        "disk-large-histogram-card",
        tr(lang, "gui.disk.size_distribution"),
        Some(tr(lang, "gui.disk.select_any_size_bucket_below").to_string()),
        Some(theme.chart_palette[0]),
        None,
        vec![],
        body,
    )
}

fn render_dupes_hygiene<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    _reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mode_opts: Vec<FilterSegmentOption> = DupesMode::ALL
        .iter()
        .enumerate()
        .map(|(idx, &m)| FilterSegmentOption {
            key: format!("disk-dupes-mode-{idx}"),
            label: tr(lang, m.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.dupes_mode == m,
            action: GuiAction::SetDupesMode(m),
        })
        .collect();
    let mode_track = filter_segment_track(
        theme,
        "disk-dupes-mode-track",
        tr(lang, "gui.filter.title"),
        mode_opts,
        dispatch,
    );

    let mut dupes_ft =
        FilterToolbar::new("disk-dupes-filter-toolbar", tr(lang, "gui.filter.title"))
            .leading(mode_track);

    if state.dupes_mode == DupesMode::Exact {
        dupes_ft = dupes_ft
            .trailing(
                Button::new(tr(lang, "gui.disk.scan_exact_blake3"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanExactDuplicates);
                    })
                    .build(k),
            )
            .trailing(tools_overflow_menu(
                theme,
                "disk-dupes-tools-menu",
                "disk-dupes-tools-trigger",
                tr(lang, "gui.filter.more_tools"),
                vec![
                    MenuEntry::item(
                        MenuItem::new(tr(lang, "dedupe.action_reflink"))
                            .key("disk-dupes-menu-reflink")
                            .disabled(state.selected_dupe_paths.is_empty())
                            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseFilterMenu);
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDedupeZeroLoss {
                                        action: DedupeAction::Reflink,
                                    },
                                );
                            }),
                    ),
                    MenuEntry::item(
                        MenuItem::new(tr(lang, "dedupe.action_extent"))
                            .key("disk-dupes-menu-extent")
                            .disabled(state.selected_dupe_paths.is_empty())
                            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseFilterMenu);
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDedupeZeroLoss {
                                        action: DedupeAction::ExtentDedupe,
                                    },
                                );
                            }),
                    ),
                ],
                is_filter_menu_open(state, "disk-dupes-tools-menu"),
                layer,
                dispatch,
            ));
    } else if state.dupes_mode == DupesMode::Media {
        let dist_opts: Vec<FilterSegmentOption> = HAMMING_PRESETS
            .iter()
            .map(|&dist| FilterSegmentOption {
                key: format!("disk-media-hamming-{dist}"),
                label: dist.to_string(),
                count: None,
                dot_color: None,
                active: state.media_max_distance == dist,
                action: GuiAction::SetMediaMaxDistance(dist),
            })
            .collect();
        let media_filter_active_count = state.media_filter_active_count();
        let media_pop_body = col()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(filter_popover_section(
                theme,
                tr(lang, "gui.disk.max_hamming"),
                filter_popover_chip_grid(theme, "disk-media-hamming-grid", dist_opts, dispatch),
            ))
            .child(
                Checkbox::new(state.media_include_video)
                    .label(tr(lang, "gui.disk.include_video"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleMediaIncludeVideo);
                    })
                    .build(k),
            )
            .child(filter_popover_footer(
                theme,
                lang,
                media_filter_active_count > 0,
                GuiAction::ResetMediaDuplicateFilters,
                dispatch,
            ));
        dupes_ft = dupes_ft
            .leading(filter_popover_trigger(
                theme,
                "disk-media-filter-popover",
                "disk-media-filter-trigger",
                tr(lang, "gui.filter.button"),
                tr(lang, "gui.filter.title"),
                media_filter_active_count,
                is_filter_menu_open(state, "disk-media-filter-popover"),
                media_pop_body,
                layer,
                dispatch,
            ))
            .trailing(
                Button::new(tr(lang, "gui.disk.scan_media_duplicates"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanMediaDuplicates);
                    })
                    .build(k)
                    .key("disk-media-scan-btn"),
            );
    }

    let mode_bar = dupes_ft.build(theme);

    let dupes_card = match state.dupes_mode {
        DupesMode::Exact => {
            let reflink_btn = Button::new(tr(lang, "dedupe.action_reflink"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::Reflink,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-reflink-btn");
            let extent_btn = Button::new(tr(lang, "dedupe.action_extent"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::ExtentDedupe,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-extent-btn");
            let hardlink_btn = Button::new(tr(lang, "dedupe.action_hardlink"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::Hardlink,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-hardlink-btn");
            let mut body = if let Some(rep) = &state.duplicates {
                let mut gcol = col().w_full().gap(6.0).child(
                    text(tr(lang, "dedupe.reflink_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
                let (d_start, d_end, d_pager) = pagination_bar(
                    theme,
                    "disk-exact-dupes",
                    GuiListKind::DiskExactDupes,
                    rep.groups.len(),
                    state,
                    dispatch,
                );
                for (gi, grp) in rep.groups[d_start..d_end].iter().enumerate() {
                    let mut paths_col = col().w_full().gap(4.0);
                    let keep_prefix = format!("{} ", tr(lang, "disk.dupe_keep_tag"));
                    for (pi, p) in grp.paths.iter().enumerate() {
                        let p_clone = p.clone();
                        let checked = state.selected_dupe_paths.contains(p);
                        paths_col = paths_col.child(
                            Checkbox::new(checked)
                                .label(format!(
                                    "{}{}",
                                    if pi == 0 { keep_prefix.as_str() } else { "" },
                                    p.display()
                                ))
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ToggleExactDuplicate(p_clone.clone()),
                                    );
                                })
                                .build(k),
                        );
                    }
                    gcol = gcol.child(section_card(
                        theme,
                        &format!("exact-dupe-grp-{}", d_start + gi),
                        tr_args(
                            lang,
                            "gui.disk.group_wasted",
                            &[&format_bytes(grp.wasted_bytes)],
                        ),
                        None,
                        None,
                        None,
                        vec![],
                        paths_col,
                    ));
                }
                if let Some(pager) = d_pager {
                    gcol = gcol.child(pager);
                }
                gcol
            } else {
                empty_state(
                    theme,
                    "exact-dupes-empty",
                    tr(lang, "gui.disk.dupes_exact"),
                    tr(lang, "gui.disk.scan_for_byte_identical_blake3"),
                )
            };
            if let Some(dedupe) = &state.last_zero_loss_dedupe {
                body = col()
                    .w_full()
                    .gap(6.0)
                    .child(status_pill(
                        theme,
                        tr_args(
                            lang,
                            "gui.disk.ok_skipped_failed",
                            &[
                                tr(lang, "dedupe.reclaimed_zero_loss"),
                                &format_bytes(dedupe.total_reclaimed_bytes),
                                &dedupe.succeeded_count.to_string(),
                                &dedupe.skipped_unsupported_count.to_string(),
                                &dedupe.failed_count.to_string(),
                            ],
                        ),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(body);
            }
            section_card(
                theme,
                "disk-exact-dupes",
                tr(lang, "gui.disk.dupes_exact"),
                None,
                None,
                None,
                vec![reflink_btn, extent_btn, hardlink_btn],
                body,
            )
        }
        DupesMode::Media => {
            let mut mcol = col().w_full().gap(8.0);
            if let Some(rep) = &state.media_duplicates {
                mcol = mcol.child(
                    row().w_full().gap(8.0).flex_wrap().center_y().child(
                        text(tr_args(
                            lang,
                            "gui.disk.groups_reclaimable_images_audio_vide",
                            &[
                                &rep.groups.len().to_string(),
                                &format_bytes(rep.total_wasted_bytes),
                                &rep.scanned_images.to_string(),
                                &rep.scanned_audio.to_string(),
                                &rep.scanned_video.to_string(),
                                &rep.cache_hits.to_string(),
                            ],
                        ))
                        .key("disk-media-summary")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                    ),
                );
                if rep.video_skipped_no_ffmpeg {
                    mcol = mcol.child(status_pill(
                        theme,
                        tr(lang, "gui.disk.video_similarity_skipped_ffmpeg_not"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }

                // Media Dupes 2.0: Explicit "Select Similars" rules + "Select all non-keep" + Thumbnail loader
                let strategies = [
                    (
                        SmartSelectStrategy::LowestResolution,
                        "media_dupes.rule_lowest_res",
                    ),
                    (
                        SmartSelectStrategy::SmallestSize,
                        "media_dupes.rule_smallest",
                    ),
                    (
                        SmartSelectStrategy::OldestModified,
                        "media_dupes.rule_oldest",
                    ),
                    (
                        SmartSelectStrategy::NewestModified,
                        "media_dupes.rule_newest",
                    ),
                    (
                        SmartSelectStrategy::PathPriority,
                        "media_dupes.rule_path_prio",
                    ),
                ];
                let mut select_bar = row()
                    .key("disk-media-select-similars-bar")
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(tr(lang, "media_dupes.select_similars_label"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    );
                for (sidx, (strategy, key_str)) in strategies.into_iter().enumerate() {
                    let active = state.media_smart_strategy == strategy;
                    select_bar = select_bar.child(
                        Button::new(tr(lang, key_str))
                            .variant(if active {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectMediaSimilars(strategy));
                            })
                            .build(k)
                            .key(format!("disk-media-rule-{sidx}")),
                    );
                }
                select_bar = select_bar
                    .child(
                        Button::new(tr(lang, "media_dupes.select_all_non_keep"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectAllMediaNonKeep);
                            })
                            .build(k)
                            .key("disk-media-select-non-keep-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "media_dupes.load_thumbnails"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::LoadVisibleMediaThumbnails);
                            })
                            .build(k)
                            .key("disk-media-load-thumbs-btn"),
                    );
                mcol = mcol.child(select_bar);

                if let Some(learned) = state.media_learning_prompt_strategy {
                    mcol = mcol.child(
                        row()
                            .key("disk-media-adaptive-learning-banner")
                            .role("status")
                            .w_full()
                            .min_w(0.0)
                            .padding(8.0)
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .radius(k.radius.sm)
                            .fill(k.c.info.bg)
                            .border(1.0, k.c.info.border)
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "media_dupes.adaptive_learning_prompt",
                                    &[(
                                        "strategy",
                                        tr(lang, media_smart_strategy_i18n_key(learned)),
                                    )],
                                ))
                                .font(k.ty.small_medium)
                                .color(k.c.info.fg)
                                .grow(1.0)
                                .min_w(0.0)
                                .wrap(),
                            )
                            .child(
                                Button::new(tr(lang, "media_dupes.save_rule_btn"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ApplyMediaLearningPreference(true),
                                        );
                                    })
                                    .build(k)
                                    .key("disk-media-learning-accept-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "gui.modal.btn_close"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ApplyMediaLearningPreference(false),
                                        );
                                    })
                                    .build(k)
                                    .key("disk-media-learning-dismiss-btn"),
                            ),
                    );
                }

                let (m_start, m_end, m_pager) = pagination_bar(
                    theme,
                    "disk-media-dupes",
                    GuiListKind::DiskMediaDupes,
                    rep.groups.len(),
                    state,
                    dispatch,
                );

                for (gi, grp) in rep.groups[m_start..m_end].iter().enumerate() {
                    let abs_gi = m_start + gi;
                    let keep_item = grp
                        .items
                        .iter()
                        .find(|i| i.is_recommended_keep)
                        .or_else(|| grp.items.first());
                    let mut items_row = row()
                        .key(format!("disk-media-group-{abs_gi}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap();
                    let media_keep_prefix = format!("{} ", tr(lang, "disk.dupe_keep_tag"));
                    for (ii, item) in grp.items.iter().enumerate() {
                        let p = item.path.clone();
                        let sel = state.is_media_duplicate_selected(&p);
                        let keep_tag = if item.is_recommended_keep {
                            media_keep_prefix.as_str()
                        } else {
                            ""
                        };
                        let dims = match (item.width, item.height) {
                            (Some(w), Some(h)) => format!(" • {w}x{h}"),
                            _ => String::new(),
                        };
                        let badges = keep_item
                            .map(|k_item| compute_media_diff_badges(k_item, item))
                            .unwrap_or_default();

                        let thumb_box = if let Some(px) =
                            state.widgets.media_thumbnail_pixels.get(&item.path)
                        {
                            el().key(format!("disk-media-thumb-{abs_gi}-{ii}"))
                                .w(160.0)
                                .h(160.0)
                                .radius(k.radius.xs)
                                .pixels_fit(px, SurfaceFit::Fit)
                        } else {
                            el().key(format!("disk-media-thumb-{abs_gi}-{ii}"))
                                .w(160.0)
                                .h(160.0)
                                .radius(k.radius.xs)
                                .fill(k.c.layer_03)
                                .border(1.0, k.c.border_muted)
                                .center()
                                .child(
                                    text(format!("{:?}", item.kind))
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_muted),
                                )
                        };

                        let mut badge_row = row().gap(4.0).flex_wrap();
                        for badge in badges {
                            let badge_txt = match badge {
                                MediaDiffBadge::EarlierExif { .. } => {
                                    tr(lang, "media_dupes.badge_earlier_exif").to_string()
                                }
                                other => other.label().to_string(),
                            };
                            badge_row = badge_row.child(status_pill(
                                theme,
                                badge_txt,
                                k.c.info.fg,
                                k.c.info.bg,
                                k.c.info.border,
                            ));
                        }

                        items_row = items_row.child(
                            col()
                                .key(format!("disk-media-item-{abs_gi}-{ii}"))
                                .role("checkbox")
                                .label(format!(
                                    "{keep_tag}{} ({}{dims})",
                                    item.path.display(),
                                    format_bytes(item.size_bytes),
                                ))
                                .w(184.0)
                                .min_w(168.0)
                                .padding(8.0)
                                .gap(6.0)
                                .radius(k.radius.xs)
                                .fill(if sel { k.c.layer_03 } else { k.c.layer_02 })
                                .border(1.0, if sel { k.c.bg_accent } else { k.c.border_muted })
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleMediaDuplicate(p.clone()));
                                })
                                .child(thumb_box)
                                .child(badge_row)
                                .child(
                                    text(format!("{keep_tag}{}", item.path.display()))
                                        .font(k.ty.mono)
                                        .color(k.c.text_base)
                                        .truncate(),
                                )
                                .child(
                                    text(format!("{}{dims}", format_bytes(item.size_bytes)))
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted),
                                ),
                        );
                    }
                    mcol = mcol.child(items_row);
                }
                if let Some(pager) = m_pager {
                    mcol = mcol.child(pager);
                }
            } else {
                mcol = mcol.child(empty_state(
                    theme,
                    "media-dupes-empty",
                    tr(lang, "gui.disk.dupes_media"),
                    tr(lang, "gui.disk.scan_perceptual_image_audio_video"),
                ));
            }
            section_card(
                theme,
                "disk-media-dupes",
                tr(lang, "gui.disk.dupes_media"),
                None,
                None,
                None,
                vec![],
                mcol,
            )
        }
    };

    // Hygiene (Empty Dirs & Broken Symlinks) + Broken Files & Bad Extensions card
    let hygiene_scan_btn = Button::new(tr(lang, "gui.disk.scan_hygiene"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanHygiene);
        })
        .build(k)
        .key("disk-hygiene-scan-btn");
    let hygiene_clean_btn = Button::new(tr(lang, "gui.disk.delete_hygiene"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.selected_hygiene_paths.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanHygiene);
        })
        .build(k)
        .key("disk-hygiene-clean-btn");

    let broken_scan_btn = Button::new(tr(lang, "gui.disk.scan_broken_files"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanBrokenFiles);
        })
        .build(k)
        .key("disk-broken-scan-btn");
    let broken_clean_btn = Button::new(tr(lang, "gui.disk.delete_corrupt"))
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(state.selected_broken_paths.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanBrokenFiles);
        })
        .build(k)
        .key("disk-broken-clean-btn");

    let mut broken_body = col().w_full().gap(8.0);
    if let Some(hyg) = &state.hygiene {
        broken_body = broken_body.child(status_pill(
            theme,
            tr_args(
                lang,
                "gui.disk.empty_dirs_broken_symlinks",
                &[
                    &hyg.empty_dirs.len().to_string(),
                    &hyg.broken_symlinks.len().to_string(),
                ],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
        let (hyg_dir_start, hyg_dir_end, hyg_dir_pager) = pagination_bar_with_page_size(
            theme,
            "disk-hygiene-dirs",
            GuiListKind::DiskHygieneEmptyDirs,
            hyg.empty_dirs.len(),
            25,
            state,
            dispatch,
        );
        for dir in &hyg.empty_dirs[hyg_dir_start..hyg_dir_end] {
            let p = dir.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(tr_args(
                        lang,
                        "gui.disk.empty_dir",
                        &[&dir.display().to_string()],
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
        if let Some(pager_el) = hyg_dir_pager {
            broken_body = broken_body.child(pager_el);
        }
        let (hyg_sym_start, hyg_sym_end, hyg_sym_pager) = pagination_bar_with_page_size(
            theme,
            "disk-hygiene-syms",
            GuiListKind::DiskHygieneBrokenSymlinks,
            hyg.broken_symlinks.len(),
            25,
            state,
            dispatch,
        );
        for sym in &hyg.broken_symlinks[hyg_sym_start..hyg_sym_end] {
            let p = sym.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(tr_args(
                        lang,
                        "gui.disk.broken_symlink",
                        &[&sym.display().to_string()],
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
        if let Some(pager_el) = hyg_sym_pager {
            broken_body = broken_body.child(pager_el);
        }
    }

    if let Some(rep) = &state.broken_files {
        broken_body = broken_body.child(
            text(tr_args(
                lang,
                "gui.disk.broken_mismatched_scanned",
                &[
                    &rep.broken_files.len().to_string(),
                    &rep.bad_extensions.len().to_string(),
                    &rep.scanned_files.to_string(),
                ],
            ))
            .key("disk-broken-summary")
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
        let (bf_start, bf_end, bf_pager) = pagination_bar_with_page_size(
            theme,
            "disk-broken-files",
            GuiListKind::DiskHygieneBrokenFiles,
            rep.broken_files.len(),
            25,
            state,
            dispatch,
        );
        for (i, bf) in rep.broken_files[bf_start..bf_end].iter().enumerate() {
            let p = bf.path.clone();
            let sel = state.selected_broken_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(format!(
                        "{} — {} ({})",
                        bf.format,
                        bf.reason,
                        bf.path.display()
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBrokenFile(p.clone()));
                    })
                    .build(k)
                    .key(format!("disk-broken-file-{i}")),
            );
        }
        if let Some(pager_el) = bf_pager {
            broken_body = broken_body.child(pager_el);
        }
        let (be_start, be_end, be_pager) = pagination_bar_with_page_size(
            theme,
            "disk-bad-exts",
            GuiListKind::DiskHygieneBadExtensions,
            rep.bad_extensions.len(),
            25,
            state,
            dispatch,
        );
        for (i, be) in rep.bad_extensions[be_start..be_end].iter().enumerate() {
            let p = be.path.clone();
            let sel = state.selected_broken_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(format!(
                        "{} -> {} ({})",
                        be.current_extension,
                        be.detected_extension,
                        be.path.display()
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBrokenFile(p.clone()));
                    })
                    .build(k)
                    .key(format!("disk-bad-ext-{i}")),
            );
        }
        if let Some(pager_el) = be_pager {
            broken_body = broken_body.child(pager_el);
        }

        let selected_bf = rep
            .broken_files
            .iter()
            .find(|bf| state.selected_broken_paths.contains(&bf.path))
            .or_else(|| rep.broken_files.first());
        let selected_be = rep
            .bad_extensions
            .iter()
            .find(|be| state.selected_broken_paths.contains(&be.path))
            .or_else(|| rep.bad_extensions.first());

        let (lbl_path, lbl_format, lbl_reason, lbl_size, lbl_declared_ext, lbl_detected_ext) = (
            tr(lang, "cleaner.path"),
            tr(lang, "gui.disk.format"),
            tr(lang, "gui.disk.structural_reason"),
            tr(lang, "gui.sort.size"),
            tr(lang, "gui.disk.declared_extension"),
            tr(lang, "gui.disk.detected_magic_type"),
        );

        if let Some(bf) = selected_bf {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                tr_args(lang, "gui.disk.broken_file_inspector", &[&bf.format]),
                None,
                Some(k.c.danger.fg),
                None,
                vec![risk_badge(
                    theme,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, lbl_path, bf.path.display().to_string(), true))
                    .child(kv_row(theme, lbl_format, &bf.format, true))
                    .child(kv_row(theme, lbl_reason, &bf.reason, false))
                    .child(kv_row(theme, lbl_size, format_bytes(bf.size_bytes), true)),
            ));
        } else if let Some(be) = selected_be {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                tr(lang, "gui.disk.extension_mismatch_inspector"),
                None,
                Some(k.c.warning.fg),
                None,
                vec![risk_badge(
                    theme,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, lbl_path, be.path.display().to_string(), true))
                    .child(kv_row(theme, lbl_declared_ext, &be.current_extension, true))
                    .child(kv_row(
                        theme,
                        lbl_detected_ext,
                        &be.detected_extension,
                        true,
                    ))
                    .child(kv_row(theme, lbl_size, format_bytes(be.size_bytes), true)),
            ));
        }
    }

    let broken_card = section_card(
        theme,
        "disk-broken-files",
        tr(lang, "gui.disk.hygiene_section"),
        None,
        None,
        None,
        vec![
            hygiene_scan_btn,
            hygiene_clean_btn,
            broken_scan_btn,
            broken_clean_btn,
        ],
        broken_body,
    );

    let dupes_dock = {
        let is_danger = matches!(
            state.deletion_mode,
            DeletionMode::Permanent | DeletionMode::Shred
        );
        let (sel_count, cta_btn) = match state.dupes_mode {
            DupesMode::Exact => (
                state.selected_dupe_paths.len(),
                Button::new(tr(lang, "gui.cleaner.run_clean"))
                    .variant(if is_danger {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Regular)
                    .disabled(state.selected_dupe_paths.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanExactDuplicates);
                    })
                    .build(k)
                    .key("disk-exact-clean-btn"),
            ),
            DupesMode::Media => {
                let (media_clean_label, media_clean_variant) = match state.deletion_mode {
                    DeletionMode::DryRun => (
                        tr(lang, "gui.disk.media_clean_dry_run_btn"),
                        ButtonVariant::Outline,
                    ),
                    DeletionMode::Trash => (
                        tr(lang, "gui.disk.move_selected_to_trash"),
                        ButtonVariant::Submit,
                    ),
                    DeletionMode::Permanent => (
                        tr(lang, "gui.disk.media_clean_perm_btn"),
                        ButtonVariant::Danger,
                    ),
                    DeletionMode::Shred => (
                        tr(lang, "gui.disk.media_clean_shred_btn"),
                        ButtonVariant::Danger,
                    ),
                };
                (
                    state.selected_media_paths.len(),
                    Button::new(media_clean_label)
                        .variant(media_clean_variant)
                        .control_size(ControlSize::Regular)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanMediaDuplicates);
                        })
                        .build(k)
                        .key("disk-media-trash-btn"),
                )
            }
        };
        StickyActionDock::new("disk-dupes-action-dock")
            .danger(is_danger)
            .leading(neutral_badge(
                theme,
                tr_args(lang, "gui.cleaner.selected", &[&sel_count.to_string()]),
            ))
            .center(deletion_mode_pills_compact_keyed(
                theme,
                lang,
                "deletion-mode-bar",
                state.deletion_mode,
                true,
                state.ui_mode.is_power(),
                dispatch,
            ))
            .trailing(cta_btn)
            .build(theme)
            .role("region")
    };

    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(mode_bar)
        .child(dupes_card)
        .child(broken_card)
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(dupes_dock)
}

fn flat_file_provenance_flags(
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
}
