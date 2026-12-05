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
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use broomie_core::analyzer::{DedupeAction, DiskColorMode, FileVisualCategory, LargeFileEntry};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    CleanItemOutcome, DeletionMode, HiddenSpaceInsightGuidance, Language,
    classify_hidden_space_insight,
};
use broomie_i18n::tr;
use rune::{Align, Cx, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, Progress, RollingText, ScrollBar,
    SegmentedControl, Switch, Table, TableColumn, TableStyle, Tree, TreeItem, glyphs,
};

use crate::components::charts::{interactive_bar_chart, interactive_treemap_v2};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, MetricTile, MetricTileSize, StickyActionDock, apply_card_surface,
    bento_card, copyable_command_box, deletion_mode_bar, empty_state, hub_tabs_bar_with_badges,
    kv_row, neutral_badge, risk_badge, section_card, status_pill, unified_empty_state,
};
use crate::components::skeleton::{skeleton_table_rows, skeleton_treemap};
use crate::state::{
    AgeThresholdFilter, BasketPathStatus, DiskSubView, DupesMode, FolderPickTarget,
    GUI_LARGE_FILE_THRESHOLDS_MB, GuiAction, GuiState, format_bytes, format_signed_i128_bytes,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const HAMMING_PRESETS: [u32; 5] = [0, 4, 6, 10, 16];

const MIB: u64 = 1024 * 1024;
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
    if lang == Language::En {
        return Cow::Borrowed(outcome);
    }
    if outcome.eq_ignore_ascii_case("failed") {
        Cow::Borrowed("Thất bại")
    } else if outcome.eq_ignore_ascii_case("skipped")
        || outcome.eq_ignore_ascii_case("alreadydataless")
    {
        Cow::Borrowed("Đã bỏ qua")
    } else if outcome.eq_ignore_ascii_case("dryrun") {
        Cow::Borrowed("Chạy thử")
    } else if outcome.eq_ignore_ascii_case("trashed") {
        Cow::Borrowed("Đã chuyển thùng rác")
    } else if outcome.eq_ignore_ascii_case("deleted") {
        Cow::Borrowed("Đã xóa")
    } else {
        Cow::Borrowed(outcome)
    }
}

#[derive(Default, Clone)]
struct DiskUiLocalState {
    large_hist_hover: Option<usize>,
    snapshot_label_preset: usize,
    pair_before_id: Option<String>,
    pair_after_id: Option<String>, // None = Live (current disk)
    last_disk_root: PathBuf,
    last_snapshot_ids: Vec<String>,
    last_large_count: usize,
}

thread_local! {
    static DISK_LOCAL: RefCell<HashMap<usize, DiskUiLocalState>> = RefCell::new(HashMap::new());
}

fn disk_local_key(state: &GuiState) -> usize {
    std::ptr::from_ref(state) as usize
}

fn sync_disk_local(state: &GuiState) -> DiskUiLocalState {
    let key = disk_local_key(state);
    let cur_ids: Vec<String> = state.disk_snapshots.iter().map(|s| s.id.clone()).collect();
    DISK_LOCAL.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() > 32 && !map.contains_key(&key) {
            map.clear();
        }
        let entry = map.entry(key).or_default();
        if entry.last_disk_root != state.disk_root {
            entry.large_hist_hover = None;
            entry.pair_before_id = None;
            entry.pair_after_id = None;
            entry.snapshot_label_preset = 0;
            entry.last_disk_root = state.disk_root.clone();
        }
        if entry.last_large_count != state.large_files.len() {
            entry.large_hist_hover = None;
            entry.last_large_count = state.large_files.len();
        }
        if entry.last_snapshot_ids != cur_ids {
            let had_any_overlap = !entry.last_snapshot_ids.is_empty()
                && entry
                    .last_snapshot_ids
                    .iter()
                    .any(|old| cur_ids.contains(old));
            if !had_any_overlap && !entry.last_snapshot_ids.is_empty() {
                entry.pair_before_id = None;
                entry.pair_after_id = None;
                entry.snapshot_label_preset = 0;
            } else {
                if entry
                    .pair_before_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_before_id = None;
                }
                if entry
                    .pair_after_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_after_id = None;
                }
            }
            entry.last_snapshot_ids = cur_ids;
        }
        entry.clone()
    })
}

fn update_disk_local(state: &GuiState, f: impl FnOnce(&mut DiskUiLocalState)) {
    let key = disk_local_key(state);
    DISK_LOCAL.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() > 32 && !map.contains_key(&key) {
            map.clear();
        }
        let entry = map.entry(key).or_default();
        f(entry);
    });
}

const SNAPSHOT_LABEL_PRESETS: [(Option<&str>, &str, &str); 5] = [
    (None, "Auto (Timestamp)", "Tự động (Thời gian)"),
    (Some("Pre-Cleanup"), "Pre-Cleanup", "Trước khi dọn"),
    (Some("Weekly Baseline"), "Weekly Baseline", "Mốc hàng tuần"),
    (Some("Post-Build"), "Post-Build", "Sau khi build"),
    (Some("Before Upgrade"), "Before Upgrade", "Trước nâng cấp"),
];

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LargeFileCategory {
    Video,
    DiskImage,
    Archive,
    ModelData,
    Other,
}

fn classify_large_file_category(path: &Path) -> LargeFileCategory {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" | "flv" | "wmv" | "ts" | "prores" => {
            LargeFileCategory::Video
        }
        "dmg" | "iso" | "img" | "vhd" | "vhdx" | "vmdk" | "qcow2" | "ova" | "ovf" | "pkg"
        | "raw" => LargeFileCategory::DiskImage,
        "zip" | "tar" | "gz" | "tgz" | "xz" | "bz2" | "7z" | "rar" | "zst" | "lz4" | "cab" => {
            LargeFileCategory::Archive
        }
        "gguf" | "safetensors" | "bin" | "pt" | "pth" | "onnx" | "ckpt" | "parquet" | "sqlite"
        | "db" | "dump" | "sql" | "csv" | "json" | "jsonl" | "h5" | "arrow" | "npy" | "npz" => {
            LargeFileCategory::ModelData
        }
        _ => LargeFileCategory::Other,
    }
}

fn large_file_category_badge(theme: &BroomieTheme, lang: Language, path: &Path) -> El {
    let k = &theme.kit;
    let cat = classify_large_file_category(path);
    let (label, fg) = match cat {
        LargeFileCategory::Video => (
            match lang {
                Language::En => "Video",
                Language::Vi => "Video",
            },
            theme.chart_palette[0],
        ),
        LargeFileCategory::DiskImage => (
            match lang {
                Language::En => "Disk Image",
                Language::Vi => "Ảnh đĩa/ISO",
            },
            k.c.warning.fg,
        ),
        LargeFileCategory::Archive => (
            match lang {
                Language::En => "Archive",
                Language::Vi => "File nén",
            },
            k.c.info.fg,
        ),
        LargeFileCategory::ModelData => (
            match lang {
                Language::En => "Model/Data",
                Language::Vi => "Mô hình/Dữ liệu",
            },
            theme.chart_palette[3],
        ),
        LargeFileCategory::Other => (
            match lang {
                Language::En => "File",
                Language::Vi => "Tệp",
            },
            k.c.text_muted,
        ),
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

fn filtered_large_files_with_bucket(state: &GuiState) -> Vec<&LargeFileEntry> {
    let base = state.filtered_large_files();
    let Some(bucket) = state.large_files_size_bucket else {
        return base;
    };
    base.into_iter()
        .filter(|e| large_size_bucket_for_bytes(e.size_bytes) == bucket)
        .collect()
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
        DiskSubView::LargeOld => render_large_old(host, state, theme, reduced_motion, dispatch),
        DiskSubView::Duplicates => render_dupes_hygiene(state, theme, dispatch),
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
        (win_h * 0.34).clamp(180.0, 340.0).floor()
    };

    let mut out = col().w_full().min_w(0.0).min_h(0.0).gap(12.0);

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

    let mut crumbs =
        row()
            .key("disk-breadcrumbs")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(
                Button::new(state.disk_tree.as_ref().map(|t| t.name.as_str()).unwrap_or(
                    match lang {
                        Language::En => "Root",
                        Language::Vi => "Thư mục gốc",
                    },
                ))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(0));
                })
                .build(k),
            );
    for (i, seg) in state.disk_breadcrumb.iter().enumerate() {
        let depth = i + 1;
        crumbs = crumbs
            .child(text("›").font(k.ty.small).color(k.c.text_faint))
            .child(
                Button::new(seg)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(depth));
                    })
                    .build(k),
            );
    }
    let up_label = match lang {
        Language::En => ".. Up",
        Language::Vi => ".. Lên cấp",
    };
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
    out = out.child(crumbs);

    let active_node = state.active_disk_node();
    let is_initial_scanning = active_node.is_none() && (state.busy || state.active_slot_count > 0);
    let rects = state.disk_treemap_rects(treemap_w, treemap_h, 18);

    if let Some(active) = active_node {
        let is_scanning_active =
            state.disk_drill_scanning_path.as_deref() == Some(active.path.as_path());
        let mut treemap_body = col()
            .key("disk-treemap-viewport")
            .w_full()
            .min_w(0.0)
            .gap(6.0);
        if !rects.is_empty() {
            treemap_body = treemap_body.child(interactive_treemap_v2(
                theme,
                lang,
                &rects,
                treemap_w,
                treemap_h,
                state.treemap_hovered_path.as_ref(),
                state.disk_color_mode,
                active_node,
                &state.collector_basket,
                layer,
                dispatch,
            ));
            let footer_hint = if let Some(hovered) = &state.treemap_hovered_path {
                hovered.display().to_string()
            } else {
                match lang {
                    Language::En => "Click tile to drill in · Right-click for quick actions · Backspace for parent".to_string(),
                    Language::Vi => "Nhấn ô để mở thư mục · Nhấn chuột phải cho thao tác nhanh · Backspace để lên cấp".to_string(),
                }
            };
            treemap_body = treemap_body.child(
                text(footer_hint)
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        } else {
            let msg = if is_scanning_active {
                match lang {
                    Language::En => "Scanning subdirectory contents...",
                    Language::Vi => "Đang quét nội dung thư mục con...",
                }
            } else if active.children.is_empty()
                && (active.file_count > 0 || active.dir_count > 0 || active.size_bytes > 0)
            {
                match lang {
                    Language::En => "Subdirectory details not loaded yet.",
                    Language::Vi => "Chưa tải chi tiết thư mục con.",
                }
            } else if active.children.is_empty() {
                match lang {
                    Language::En => "This directory is empty (0 bytes).",
                    Language::Vi => "Thư mục này trống (0 byte).",
                }
            } else {
                match lang {
                    Language::En => "All items in this directory are 0 bytes.",
                    Language::Vi => "Tất cả mục trong thư mục này đều có dung lượng 0 byte.",
                }
            };
            let mut placeholder_actions = row().gap(8.0).center_y().flex_wrap();
            if !is_scanning_active
                && active.is_dir
                && active.children.is_empty()
                && (active.file_count > 0 || active.dir_count > 0 || active.size_bytes > 0)
            {
                let scan_p = active.path.clone();
                placeholder_actions = placeholder_actions.child(
                    Button::new(match lang {
                        Language::En => "Scan Subfolder",
                        Language::Vi => "Quét thư mục con",
                    })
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
                            dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(parent_depth));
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

        let mut treemap_actions = vec![color_mode_bar];
        if let Some(stage_target) = state
            .treemap_hovered_path
            .as_ref()
            .and_then(|hp| {
                rects
                    .iter()
                    .find(|r| &r.path == hp)
                    .map(|r| (r.path.clone(), r.size_bytes, r.is_dir))
            })
            .or_else(|| Some((active.path.clone(), active.size_bytes, active.is_dir)))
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

        let parent_bytes = active.size_bytes.max(1);
        let mut dirs = col().key("disk-tree-dirs").w_full().min_w(0.0).gap(6.0);
        for (idx, child) in active.children.iter().take(28).enumerate() {
            let p = child.path.clone();
            let p_check = child.path.clone();
            let p_basket = child.path.clone();
            let child_bytes = child.size_bytes;
            let child_is_dir = child.is_dir;
            let pct = (child.size_bytes as f32 / parent_bytes as f32).clamp(0.0, 1.0);
            let basket_status = state.basket_path_status(&child.path);
            let is_staged_direct = basket_status == BasketPathStatus::StagedDirect;
            let is_covered = basket_status == BasketPathStatus::CoveredByAncestor;
            let nested_count = match basket_status {
                BasketPathStatus::ContainsStagedDescendants(n) => n,
                _ => 0,
            };

            let (card_fill, card_border_w, card_border_c) = if is_staged_direct {
                (k.c.layer_02, 1.5, k.c.warning.fg)
            } else if is_covered || nested_count > 0 {
                (k.c.layer_02, 1.0, k.c.info.border)
            } else {
                (k.c.layer_01, 1.0, k.c.border_muted)
            };

            let stage_check = Checkbox::new(is_staged_direct || is_covered)
                .label(match lang {
                    Language::En => format!("Stage {}", child.name),
                    Language::Vi => format!("Thêm vào giỏ {}", child.name),
                })
                .hide_label()
                .disabled(is_covered)
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleCollectorBasketItem {
                            path: p_check.clone(),
                            size_bytes: child_bytes,
                            is_dir: child_is_dir,
                        },
                    );
                })
                .build(k)
                .key(format!("disk-stage-check-{idx}"));

            let mut name_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(neutral_badge(theme, format_basket_kind(lang, child_is_dir)))
                .child(
                    text(&child.name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                );
            if is_staged_direct {
                name_row = name_row.child(status_pill(
                    theme,
                    tr(lang, "space_lens.staged_pill"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            } else if is_covered {
                name_row = name_row.child(status_pill(
                    theme,
                    tr(lang, "space_lens.in_parent_pill"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ));
            } else if nested_count > 0 {
                name_row = name_row.child(status_pill(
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
            name_row = name_row.child(
                text(format!(
                    "{} ({:.1}%)",
                    format_bytes(child.size_bytes),
                    pct * 100.0
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
            );

            // Attach drill-down press handler ONLY to the central body so clicking the
            // checkbox or stage pill never accidentally navigates into the directory.
            let mut body_col = col()
                .key(format!("disk-tree-body-{idx}"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .child(name_row)
                .child(Progress::new(Some(pct)).build(k));
            if child_is_dir {
                body_col = body_col
                    .role("button")
                    .label(match lang {
                        Language::En => format!("Open {}", child.name),
                        Language::Vi => format!("Mở {}", child.name),
                    })
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DrillIntoDiskPath(p.clone()));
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
                            size_bytes: child_bytes,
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
                    format_bytes(child.size_bytes),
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

        if active.children.is_empty() {
            let empty_msg = if is_scanning_active {
                match lang {
                    Language::En => "Scanning subdirectory contents...",
                    Language::Vi => "Đang quét nội dung thư mục con...",
                }
            } else {
                match lang {
                    Language::En => "No items in this directory.",
                    Language::Vi => "Không có mục nào trong thư mục này.",
                }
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
        } else if !state.widgets.disk_tree_model.is_empty() && !wide_split {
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
                format_bytes(active.size_bytes),
                active.path.display()
            )),
            None,
            None,
            vec![],
            tree_body,
        );

        // Responsive 60/40 side-by-side split on wide screens; stacked cleanly on narrow screens.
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
    } else if is_initial_scanning {
        out = out
            .child(skeleton_treemap(
                theme,
                "disk-treemap-skeleton",
                treemap_h,
                reduced_motion,
            ))
            .child(skeleton_table_rows(
                theme,
                "disk-tree-skeleton",
                5,
                reduced_motion,
            ));
    } else {
        let scan_cta = Button::new(match lang {
            Language::En => "Scan Space Lens",
            Language::Vi => "Quét Space Lens",
        })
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
            match lang {
                Language::En => "Scan a directory to explore Space Lens treemap and stage large folders for cleanup.",
                Language::Vi => "Quét thư mục để khám phá bản đồ dung lượng Space Lens và gom mục cần dọn.",
            },
            Some(scan_cta),
        ));
    }

    if let Some(banner) = render_basket_clean_summary_banner(state, theme, dispatch) {
        out = out.child(banner);
    }

    // Floating Glass Sticky Collector Basket Dock pinned to the bottom of Space Lens,
    // preceded by bottom scroll clearance so users can scroll the last row above the dock.
    out =
        out.child(el().w_full().h(76.0).a11y_hidden())
            .child(render_sticky_collector_basket_dock(
                state,
                theme,
                reduced_motion,
                dispatch,
            ));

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
            match lang {
                Language::En => "No hidden space insights detected yet. Refresh Disk to inspect simulators, caches, and old downloads.",
                Language::Vi => "Chưa phát hiện dung lượng ẩn nào. Làm mới Lưu trữ để kiểm tra simulator, bộ đệm và tệp tải xuống cũ.",
            },
            Some(scan_btn),
        ));
    }

    out = out
        .child(render_volume_breakdown_card(state, theme, dispatch))
        .child(render_package_lens_card(state, theme, dispatch))
        .child(render_disk_snapshots_panel(state, theme, dispatch));

    out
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
                match lang {
                    Language::En => format!("Exit {code}"),
                    Language::Vi => format!("Mã thoát {code}"),
                },
            ));
        }
        if res.reclaimed_bytes > 0 {
            status_row = status_row.child(neutral_badge(
                theme,
                match lang {
                    Language::En => format!("{} freed", format_bytes(res.reclaimed_bytes)),
                    Language::Vi => {
                        format!("Đã giải phóng {}", format_bytes(res.reclaimed_bytes))
                    }
                },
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
                item_col = item_col.child(copyable_command_box(
                    theme,
                    &format!("disk-hidden-insight-cmd-{idx}"),
                    &plan.command_display,
                    tr(lang, "disk.hidden_insight_cmd_copied"),
                    dispatch,
                ));
            }
            HiddenSpaceInsightGuidance::ManualOnly { note_en, note_vi } => {
                let note = match lang {
                    Language::En => *note_en,
                    Language::Vi => *note_vi,
                };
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
                    match lang {
                        Language::En => "Manager",
                        Language::Vi => "Trình quản lý",
                    },
                    rep.package_manager.as_deref().unwrap_or(match lang {
                        Language::En => "none",
                        Language::Vi => "không có",
                    })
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
            header_badges = header_badges.child(neutral_badge(
                theme,
                match lang {
                    Language::En => "0 files",
                    Language::Vi => "0 tệp",
                },
            ));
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
                            text(match lang {
                                Language::En => {
                                    format!(
                                        "{} files • {}",
                                        pkg.file_count,
                                        format_bytes(pkg.total_bytes)
                                    )
                                }
                                Language::Vi => {
                                    format!(
                                        "{} tệp • {}",
                                        pkg.file_count,
                                        format_bytes(pkg.total_bytes)
                                    )
                                }
                            })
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

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(bd) = &state.volume_space_breakdown {
        body = body
            .child(kv_row(
                theme,
                match lang {
                    Language::En => "Mount / Filesystem",
                    Language::Vi => "Điểm gắn / Hệ tệp",
                },
                format!(
                    "{} ({}) • {} {} / {} ({} {})",
                    bd.mount_point.display(),
                    bd.filesystem,
                    match lang {
                        Language::En => "Used",
                        Language::Vi => "Đã dùng",
                    },
                    format_bytes(bd.used_bytes),
                    format_bytes(bd.total_bytes),
                    format_bytes(bd.available_bytes),
                    match lang {
                        Language::En => "avail",
                        Language::Vi => "trống",
                    },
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
        }
        for note in &bd.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-breakdown-empty",
            tr(lang, "space_lens.breakdown_title"),
            match lang {
                Language::En => "Inspect volume space breakdown to reconcile scanned files, purgeable space, and APFS snapshots.",
                Language::Vi => "Kiểm tra phân rã dung lượng phân vùng để đối chiếu tệp đã quét, dung lượng có thể giải phóng và snapshot APFS.",
            },
        ));
    }

    bento_card(
        theme,
        "disk-volume-breakdown-card",
        tr(lang, "space_lens.breakdown_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn format_basket_kind(lang: Language, is_dir: bool) -> &'static str {
    match (lang, is_dir) {
        (Language::En, true) => "Folder",
        (Language::En, false) => "File",
        (Language::Vi, true) => "Thư mục",
        (Language::Vi, false) => "Tệp",
    }
}

fn format_basket_category(lang: Language, category: FileVisualCategory) -> &'static str {
    match (lang, category) {
        (Language::En, FileVisualCategory::Media) => "Media",
        (Language::En, FileVisualCategory::Archive) => "Archive",
        (Language::En, FileVisualCategory::Code) => "Code",
        (Language::En, FileVisualCategory::Document) => "Docs",
        (Language::En, FileVisualCategory::AppOrBinary) => "App/Bin",
        (Language::En, FileVisualCategory::SystemOrCache) => "Cache",
        (Language::En, FileVisualCategory::Other) => "Other",
        (Language::Vi, FileVisualCategory::Media) => "Đa phương tiện",
        (Language::Vi, FileVisualCategory::Archive) => "Lưu trữ",
        (Language::Vi, FileVisualCategory::Code) => "Mã nguồn",
        (Language::Vi, FileVisualCategory::Document) => "Tài liệu",
        (Language::Vi, FileVisualCategory::AppOrBinary) => "Ứng dụng",
        (Language::Vi, FileVisualCategory::SystemOrCache) => "Bộ nhớ đệm",
        (Language::Vi, FileVisualCategory::Other) => "Khác",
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
    let headline = match lang {
        Language::En => format!(
            "{} ({}) • {} freed • {} cleaned, {} skipped, {} failed",
            tr(lang, "space_lens.basket_summary_title"),
            localized_deletion_mode(lang, summary.mode),
            format_bytes(summary.freed_bytes),
            summary.succeeded_count,
            summary.skipped_count,
            summary.failed_count
        ),
        Language::Vi => format!(
            "{} ({}) • đã giải phóng {} • {} đã dọn, {} bỏ qua, {} lỗi",
            tr(lang, "space_lens.basket_summary_title"),
            localized_deletion_mode(lang, summary.mode),
            format_bytes(summary.freed_bytes),
            summary.succeeded_count,
            summary.skipped_count,
            summary.failed_count
        ),
    };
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
        let top = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(neutral_badge(theme, format_basket_kind(lang, item.is_dir)))
            .child(neutral_badge(
                theme,
                format_basket_category(lang, item.category),
            ))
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
fn render_sticky_collector_basket_dock<S: GuiHost>(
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
            match lang {
                Language::En => format!("{count} staged"),
                Language::Vi => format!("{count} đã chọn"),
            },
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
            match lang {
                Language::En => format!("+{} more", items.len() - max_chips),
                Language::Vi => format!("+{} mục khác", items.len() - max_chips),
            },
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
                    match lang {
                        Language::En => format!("{count} item(s) staged"),
                        Language::Vi => format!("{count} mục đã chọn"),
                    },
                )),
        )
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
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

    let subtitle = match lang {
        Language::En => format!("{count} item(s) staged • {}", format_bytes(total)),
        Language::Vi => format!("{count} mục đã chọn • {}", format_bytes(total)),
    };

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
            text(match lang {
                Language::En => "Snapshot label:",
                Language::Vi => "Nhãn snapshot:",
            })
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
    for (idx, (_, en_lbl, vi_lbl)) in SNAPSHOT_LABEL_PRESETS.iter().enumerate() {
        let active = preset_idx == idx;
        let lbl = match lang {
            Language::En => *en_lbl,
            Language::Vi => *vi_lbl,
        };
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
                theme,
                lang,
                &state.disk_snapshots,
                pair_before_opt.as_deref(),
                pair_after_opt.as_deref(),
                dispatch,
            ));
        }

        for (idx, snap) in state.disk_snapshots.iter().take(15).enumerate() {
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
                    text(match lang {
                        Language::En => format!(
                            "{} • {} files • {} dirs",
                            snap.root_path, snap.file_count, snap.dir_count
                        ),
                        Language::Vi => format!(
                            "{} • {} tệp • {} thư mục",
                            snap.root_path, snap.file_count, snap.dir_count
                        ),
                    })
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
        vec![save_btn, diff_selected_btn, export_btn, refresh_btn],
        body,
    )
}

fn render_snapshot_pair_diff_selector<S: GuiHost>(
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
            text(match lang {
                Language::En => "Compare Before:",
                Language::Vi => "So sánh Trước:",
            })
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
    for (idx, snap) in snapshots.iter().take(15).enumerate() {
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

    let mut after_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(match lang {
                Language::En => "After:",
                Language::Vi => "Sau:",
            })
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
    let live_active = effective_after.is_none();
    let live_before_id = effective_before.to_string();
    after_row = after_row.child(
        Button::new(match lang {
            Language::En => "Live Disk",
            Language::Vi => "Ổ đĩa hiện tại",
        })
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

    for (idx, snap) in snapshots.iter().take(15).enumerate() {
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
        Button::new(match lang {
            Language::En => "Compare Pair",
            Language::Vi => "So sánh cặp",
        })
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
                        match lang {
                            Language::En => "Files Delta",
                            Language::Vi => "Chênh lệch tệp",
                        },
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
                        match lang {
                            Language::En => "Dirs Delta",
                            Language::Vi => "Chênh lệch thư mục",
                        },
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

fn render_large_old<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut threshold_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "gui.disk.size_threshold"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &mb in &GUI_LARGE_FILE_THRESHOLDS_MB {
        let active = state.large_min_size_mb == mb;
        threshold_row = threshold_row.child(
            Button::new(format!("{mb} MiB"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLargeMinSizeMb(mb));
                })
                .build(k)
                .key(format!("disk-threshold-{mb}")),
        );
    }

    let age_labels: Vec<&str> = AgeThresholdFilter::ALL
        .iter()
        .map(|a| tr(lang, a.i18n_key()))
        .collect();
    let age_idx = AgeThresholdFilter::ALL
        .iter()
        .position(|&a| a == state.large_age_filter);
    threshold_row = threshold_row
        .child(
            text(tr(lang, "gui.disk.age_threshold"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            SegmentedControl::new(&age_labels, age_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&af) = AgeThresholdFilter::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetLargeAgeFilter(af));
                    }
                })
                .build(k),
        );

    let clean_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "gui.cleaner.run_clean"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanLargeFiles);
                })
                .build(k)
                .key("disk-clean-large-btn"),
        );

    let base_files = state.filtered_large_files();
    let hist_card = render_large_files_histogram_card(state, theme, lang, &base_files, dispatch);

    let files = filtered_large_files_with_bucket(state);
    let is_loading = state.large_files.is_empty()
        && (state.busy || state.active_slot_count > 0 || state.pending_large_files_root.is_some());

    let list_col = if is_loading {
        skeleton_table_rows(theme, "disk-large-loading-skeleton", 6, reduced_motion)
    } else if files.is_empty() {
        let reset_cta = if state.large_files_size_bucket.is_some() {
            Some(
                Button::new(match lang {
                    Language::En => "Show All Sizes",
                    Language::Vi => "Hiện tất cả kích thước",
                })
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
            match lang {
                Language::En => "No files match the current size, bucket, and age filters.",
                Language::Vi => "Không có tệp nào khớp với bộ lọc kích thước và độ tuổi hiện tại.",
            },
            reset_cta,
        )
    } else {
        let theme_cell = theme.clone();
        let accent = k.c.text_accent;
        let col_path = match lang {
            Language::En => "File Path",
            Language::Vi => "Đường dẫn tệp",
        };
        let col_type = match lang {
            Language::En => "Type",
            Language::Vi => "Loại",
        };
        let col_age = match lang {
            Language::En => "Age",
            Language::Vi => "Tuổi",
        };
        let col_size = match lang {
            Language::En => "Size",
            Language::Vi => "Dung lượng",
        };
        let col_stage = match lang {
            Language::En => "Basket",
            Language::Vi => "Giỏ gom",
        };
        let table = Table::new(
            |s: &S| &s.gui().widgets.large_files_table,
            |s: &mut S| &mut s.gui_mut().widgets.large_files_table,
            |s: &S| filtered_large_files_with_bucket(s.gui()).len(),
            |s: &S, i| {
                filtered_large_files_with_bucket(s.gui())
                    .get(i)
                    .map(|f| Cow::Owned(f.path.display().to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("sel", "")
                .label(match lang {
                    Language::En => "Select",
                    Language::Vi => "Chọn",
                })
                .width(34.0)
                .min(34.0)
                .max(34.0)
                .resizable(false),
        )
        .column(TableColumn::new("path", col_path).flex(2.2).min(140.0))
        .column(TableColumn::new("type", col_type).width(96.0).min(80.0))
        .column(
            TableColumn::new("age", col_age)
                .width(64.0)
                .min(52.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("size", col_size)
                .width(92.0)
                .min(76.0)
                .align(Align::End),
        )
        .column(TableColumn::new("stage", col_stage).width(94.0).min(78.0))
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let entries = filtered_large_files_with_bucket(s.gui());
            let Some(entry) = entries.get(i) else {
                return Cell::text("");
            };
            let cell_lang = s.gui().active_lang();
            match col_id {
                "sel" => {
                    let selected = s.gui().is_large_file_selected(&entry.path);
                    let p = entry.path.clone();
                    Cell::el(
                        Checkbox::new(selected)
                            .label(entry.path.display().to_string())
                            .hide_label()
                            .on_toggle_tx(move |st: &mut S, tx: &mut Tx| {
                                dispatch(st, tx, GuiAction::ToggleLargeFile(p.clone()));
                            })
                            .build(&theme_cell.kit)
                            .key(format!("large-file-check-{i}")),
                    )
                }
                "path" => Cell::el(
                    text(entry.path.display().to_string())
                        .key(format!("large-file-{i}"))
                        .font(theme_cell.ty_mono_path)
                        .color(theme_cell.kit.c.text_base)
                        .truncate(),
                ),
                "type" => Cell::el(large_file_category_badge(
                    &theme_cell,
                    cell_lang,
                    &entry.path,
                )),
                "age" => Cell::text(match cell_lang {
                    Language::En => format!("{}d", entry.age_days),
                    Language::Vi => format!("{}n", entry.age_days),
                })
                .muted()
                .mono(),
                "size" => Cell::text(format_bytes(entry.size_bytes))
                    .mono()
                    .color(accent),
                _ => {
                    let status = s.gui().basket_path_status(&entry.path);
                    let staged = status == BasketPathStatus::StagedDirect;
                    let covered = status == BasketPathStatus::CoveredByAncestor;
                    let p = entry.path.clone();
                    let sz = entry.size_bytes;
                    let lbl = if staged {
                        match cell_lang {
                            Language::En => "✓ Staged",
                            Language::Vi => "✓ Đã chọn",
                        }
                    } else if covered {
                        tr(cell_lang, "space_lens.in_parent_pill")
                    } else {
                        match cell_lang {
                            Language::En => "+ Stage",
                            Language::Vi => "+ Giỏ",
                        }
                    };
                    Cell::el(
                        Button::new(lbl)
                            .variant(if staged {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Mini)
                            .disabled(covered)
                            .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                                dispatch(
                                    st,
                                    tx,
                                    GuiAction::ToggleCollectorBasketItem {
                                        path: p.clone(),
                                        size_bytes: sz,
                                        is_dir: false,
                                    },
                                );
                            })
                            .build(&theme_cell.kit)
                            .key(format!("disk-large-stage-{i}")),
                    )
                }
            }
        })
        .build(host, k);

        let table_h = (files.len() as f32 * 36.0 + 36.0).clamp(180.0, 420.0);
        apply_card_surface(
            el().w_full()
                .min_w(0.0)
                .h(table_h)
                .min_h(0.0)
                .child(table.h_full()),
            theme,
            k.radius.lg,
        )
    };

    let large_inspector = state
        .widgets
        .large_files_table
        .cursor()
        .and_then(|cur| {
            files
                .iter()
                .copied()
                .find(|f| f.path.to_string_lossy() == cur)
        })
        .or_else(|| {
            files
                .iter()
                .copied()
                .find(|f| state.is_large_file_selected(&f.path))
        })
        .or_else(|| files.first().copied())
        .map(|entry| {
            let entry_path = entry.path.clone();
            let entry_bytes = entry.size_bytes;
            let staged = state.basket_path_status(&entry_path) == BasketPathStatus::StagedDirect;
            let stage_action_btn = Button::new(if staged {
                tr(lang, "space_lens.staged_pill")
            } else {
                tr(lang, "space_lens.basket_add")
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
                        path: entry_path.clone(),
                        size_bytes: entry_bytes,
                        is_dir: false,
                    },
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
                    .unwrap_or(match lang {
                        Language::En => "Large File",
                        Language::Vi => "Tệp lớn",
                    }),
                None,
                Some(k.c.warning.fg),
                None,
                vec![
                    large_file_category_badge(theme, lang, &entry.path),
                    risk_badge(theme, broomie_core::cleaners::RiskLevel::Caution),
                    stage_action_btn,
                ],
                col()
                    .gap(6.0)
                    .child(kv_row(
                        theme,
                        match lang {
                            Language::En => "Path",
                            Language::Vi => "Đường dẫn",
                        },
                        entry.path.display().to_string(),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        match lang {
                            Language::En => "Size",
                            Language::Vi => "Dung lượng",
                        },
                        format_bytes(entry.size_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        match lang {
                            Language::En => "Age",
                            Language::Vi => "Tuổi tệp",
                        },
                        match lang {
                            Language::En => format!("{} day(s)", entry.age_days),
                            Language::Vi => format!("{} ngày", entry.age_days),
                        },
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "delete_mode.label"),
                        localized_deletion_mode(lang, state.deletion_mode),
                        false,
                    )),
            )
        });

    let controls_card = apply_card_surface(
        col()
            .w_full()
            .min_w(0.0)
            .padding(12.0)
            .gap(8.0)
            .child(threshold_row)
            .child(clean_bar),
        theme,
        k.radius.md,
    );

    let mut out = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(controls_card)
        .child(hist_card)
        .child(list_col);
    if let Some(insp) = large_inspector {
        out = out.child(insp);
    }

    // Floating Glass Sticky Collector Basket Dock whenever basket is non-empty on Large & Old,
    // preceded by bottom scroll clearance so users can scroll the last row above the dock.
    if !state.collector_basket.is_empty() {
        out = out.child(el().w_full().h(76.0).a11y_hidden()).child(
            render_sticky_collector_basket_dock(state, theme, reduced_motion, dispatch),
        );
    }
    out
}

fn render_large_files_histogram_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    base_files: &[&LargeFileEntry],
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut counts = [0u32; 5];
    let mut bucket_bytes = [0u64; 5];
    for entry in base_files {
        let b = large_size_bucket_for_bytes(entry.size_bytes);
        counts[b] += 1;
        bucket_bytes[b] = bucket_bytes[b].saturating_add(entry.size_bytes);
    }

    let bars: Vec<(String, f32)> = (0..5)
        .map(|idx| (large_size_bucket_label(idx).to_string(), counts[idx] as f32))
        .collect();

    let local_hover = sync_disk_local(state).large_hist_hover;
    let active_bucket = state.large_files_size_bucket;
    let chart_hovered = local_hover.or(active_bucket);

    let chart = interactive_bar_chart(
        theme,
        "disk-large-size-histogram",
        match lang {
            Language::En => "Size Distribution Histogram",
            Language::Vi => "Biểu đồ phân bố dung lượng",
        },
        &bars,
        false,
        96.0,
        Some(theme.chart_palette[0]),
        chart_hovered,
        move |v| {
            let n = v.round().max(0.0) as u32;
            match lang {
                Language::En => format!("{n} file(s)"),
                Language::Vi => format!("{n} tệp"),
            }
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
            Button::new(match lang {
                Language::En => format!("All ({})", base_files.len()),
                Language::Vi => format!("Tất cả ({})", base_files.len()),
            })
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
        match lang {
            Language::En => "Size Distribution",
            Language::Vi => "Phân bố dung lượng",
        },
        Some(match lang {
            Language::En => {
                "Select any size bucket below to filter the Large & Old Files table.".to_string()
            }
            Language::Vi => {
                "Chọn một khoảng dung lượng bên dưới để lọc nhanh bảng Tệp lớn & cũ.".to_string()
            }
        }),
        Some(theme.chart_palette[0]),
        None,
        vec![],
        body,
    )
}

fn render_dupes_hygiene<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mode_labels: Vec<&str> = DupesMode::ALL
        .iter()
        .map(|m| tr(lang, m.i18n_key()))
        .collect();
    let mode_idx = DupesMode::ALL.iter().position(|&m| m == state.dupes_mode);

    let mode_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            SegmentedControl::new(&mode_labels, mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&m) = DupesMode::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetDupesMode(m));
                    }
                })
                .build(k),
        )
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ));

    let dupes_card = match state.dupes_mode {
        DupesMode::Exact => {
            let scan_btn = Button::new(match lang {
                Language::En => "Scan Exact BLAKE3",
                Language::Vi => "Quét trùng lặp BLAKE3",
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanExactDuplicates);
            })
            .build(k);
            let clean_btn = Button::new(tr(lang, "gui.cleaner.run_clean"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanExactDuplicates);
                })
                .build(k);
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
                for (gi, grp) in rep.groups.iter().take(20).enumerate() {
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
                        &format!("exact-dupe-grp-{gi}"),
                        match lang {
                            Language::En => {
                                format!("Group ({} wasted)", format_bytes(grp.wasted_bytes))
                            }
                            Language::Vi => {
                                format!("Nhóm (lãng phí {})", format_bytes(grp.wasted_bytes))
                            }
                        },
                        None,
                        None,
                        None,
                        vec![],
                        paths_col,
                    ));
                }
                gcol
            } else {
                empty_state(
                    theme,
                    "exact-dupes-empty",
                    tr(lang, "gui.disk.dupes_exact"),
                    match lang {
                        Language::En => "Scan for byte-identical BLAKE3 duplicate files.",
                        Language::Vi => "Quét các tệp trùng lặp từng byte bằng BLAKE3.",
                    },
                )
            };
            if let Some(dedupe) = &state.last_zero_loss_dedupe {
                body = col()
                    .w_full()
                    .gap(6.0)
                    .child(status_pill(
                        theme,
                        match lang {
                            Language::En => format!(
                                "{}: {} ({} ok, {} skipped, {} failed)",
                                tr(lang, "dedupe.reclaimed_zero_loss"),
                                format_bytes(dedupe.total_reclaimed_bytes),
                                dedupe.succeeded_count,
                                dedupe.skipped_unsupported_count,
                                dedupe.failed_count
                            ),
                            Language::Vi => format!(
                                "{}: {} ({} xong, {} bỏ qua, {} lỗi)",
                                tr(lang, "dedupe.reclaimed_zero_loss"),
                                format_bytes(dedupe.total_reclaimed_bytes),
                                dedupe.succeeded_count,
                                dedupe.skipped_unsupported_count,
                                dedupe.failed_count
                            ),
                        },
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
                vec![scan_btn, reflink_btn, hardlink_btn, clean_btn],
                body,
            )
        }
        DupesMode::Media => {
            let scan_btn = Button::new(match lang {
                Language::En => "Scan Media Duplicates",
                Language::Vi => "Quét media trùng lặp",
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanMediaDuplicates);
            })
            .build(k)
            .key("disk-media-scan-btn");
            let trash_btn = Button::new(match lang {
                Language::En => "Move Selected to Trash",
                Language::Vi => "Chuyển mục đã chọn vào Thùng rác",
            })
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestCleanMediaDuplicates);
            })
            .build(k)
            .key("disk-media-trash-btn");

            let dist_labels: Vec<String> = HAMMING_PRESETS.iter().map(|d| d.to_string()).collect();
            let dist_refs: Vec<&str> = dist_labels.iter().map(String::as_str).collect();
            let dist_idx = HAMMING_PRESETS
                .iter()
                .position(|&d| d == state.media_max_distance);

            let media_controls = row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "gui.disk.max_hamming"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&dist_refs, dist_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&dist) = HAMMING_PRESETS.get(idx) {
                                dispatch(s, tx, GuiAction::SetMediaMaxDistance(dist));
                            }
                        })
                        .build(k),
                )
                .child(
                    Switch::new(state.media_include_video)
                        .label(tr(lang, "gui.disk.include_video"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleMediaIncludeVideo);
                        })
                        .build(k),
                );

            let mut mcol = col().w_full().gap(8.0).child(media_controls);
            if let Some(rep) = &state.media_duplicates {
                mcol = mcol.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(match lang {
                                Language::En => format!(
                                    "{} groups • {} reclaimable • {} images / {} audio / {} video ({} cache hits)",
                                    rep.groups.len(),
                                    format_bytes(rep.total_wasted_bytes),
                                    rep.scanned_images,
                                    rep.scanned_audio,
                                    rep.scanned_video,
                                    rep.cache_hits
                                ),
                                Language::Vi => format!(
                                    "{} nhóm • {} có thể giải phóng • {} ảnh / {} âm thanh / {} video ({} từ cache)",
                                    rep.groups.len(),
                                    format_bytes(rep.total_wasted_bytes),
                                    rep.scanned_images,
                                    rep.scanned_audio,
                                    rep.scanned_video,
                                    rep.cache_hits
                                ),
                            })
                            .key("disk-media-summary")
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                        ),
                );
                if rep.video_skipped_no_ffmpeg {
                    mcol = mcol.child(status_pill(
                        theme,
                        match lang {
                            Language::En => "Video similarity skipped (ffmpeg not found in PATH)",
                            Language::Vi => {
                                "Bỏ qua so sánh video (không tìm thấy ffmpeg trong PATH)"
                            }
                        },
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }

                for (gi, grp) in rep.groups.iter().take(20).enumerate() {
                    let mut items_col = col()
                        .key(format!("disk-media-group-{gi}"))
                        .w_full()
                        .gap(4.0);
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
                        items_col = items_col.child(
                            row()
                                .key(format!("disk-media-item-{gi}-{ii}"))
                                .role("checkbox")
                                .label(format!(
                                    "{keep_tag}{} ({}{dims})",
                                    item.path.display(),
                                    format_bytes(item.size_bytes),
                                ))
                                .w_full()
                                .padding(6.0)
                                .gap(8.0)
                                .radius(k.radius.xs)
                                .fill(if sel { k.c.layer_03 } else { k.c.layer_02 })
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleMediaDuplicate(p.clone()));
                                })
                                .child(
                                    text(format!("{keep_tag}{}", item.path.display()))
                                        .font(k.ty.mono)
                                        .color(k.c.text_base)
                                        .truncate(),
                                ),
                        );
                    }
                    mcol = mcol.child(items_col);
                }
            } else {
                mcol = mcol.child(empty_state(
                    theme,
                    "media-dupes-empty",
                    tr(lang, "gui.disk.dupes_media"),
                    match lang {
                        Language::En => "Scan perceptual image/audio/video similarity.",
                        Language::Vi => "Quét độ tương đồng hình ảnh/âm thanh/video.",
                    },
                ));
            }
            section_card(
                theme,
                "disk-media-dupes",
                tr(lang, "gui.disk.dupes_media"),
                None,
                None,
                None,
                vec![scan_btn, trash_btn],
                mcol,
            )
        }
    };

    // Hygiene (Empty Dirs & Broken Symlinks) + Broken Files & Bad Extensions card
    let hygiene_scan_btn = Button::new(match lang {
        Language::En => "Scan Hygiene",
        Language::Vi => "Quét vệ sinh tệp",
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ScanExactDuplicates);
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

    let broken_scan_btn = Button::new(match lang {
        Language::En => "Scan Broken Files",
        Language::Vi => "Quét tệp lỗi",
    })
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
            match lang {
                Language::En => format!(
                    "{} empty dirs • {} broken symlinks",
                    hyg.empty_dirs.len(),
                    hyg.broken_symlinks.len()
                ),
                Language::Vi => format!(
                    "{} thư mục trống • {} symlink hỏng",
                    hyg.empty_dirs.len(),
                    hyg.broken_symlinks.len()
                ),
            },
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
        for dir in hyg.empty_dirs.iter().take(15) {
            let p = dir.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(match lang {
                        Language::En => format!("[Empty Dir] {}", dir.display()),
                        Language::Vi => format!("[Thư mục rỗng] {}", dir.display()),
                    })
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
        for sym in hyg.broken_symlinks.iter().take(15) {
            let p = sym.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(match lang {
                        Language::En => format!("[Broken Symlink] {}", sym.display()),
                        Language::Vi => format!("[Symlink hỏng] {}", sym.display()),
                    })
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
    }

    if let Some(rep) = &state.broken_files {
        broken_body = broken_body.child(
            text(match lang {
                Language::En => format!(
                    "{} broken • {} mismatched ({} scanned)",
                    rep.broken_files.len(),
                    rep.bad_extensions.len(),
                    rep.scanned_files
                ),
                Language::Vi => format!(
                    "{} tệp lỗi • {} sai đuôi (đã quét {})",
                    rep.broken_files.len(),
                    rep.bad_extensions.len(),
                    rep.scanned_files
                ),
            })
            .key("disk-broken-summary")
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
        for (i, bf) in rep.broken_files.iter().take(15).enumerate() {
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
        for (i, be) in rep.bad_extensions.iter().take(15).enumerate() {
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

        let (lbl_path, lbl_format, lbl_reason, lbl_size, lbl_declared_ext, lbl_detected_ext) =
            match lang {
                Language::En => (
                    "Path",
                    "Format",
                    "Structural Reason",
                    "Size",
                    "Declared Extension",
                    "Detected Magic Type",
                ),
                Language::Vi => (
                    "Đường dẫn",
                    "Định dạng",
                    "Lý do cấu trúc",
                    "Dung lượng",
                    "Đuôi tệp khai báo",
                    "Định dạng thực tế",
                ),
            };

        if let Some(bf) = selected_bf {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                match lang {
                    Language::En => format!("Broken {} File Inspector", bf.format),
                    Language::Vi => format!("Chi tiết tệp {} bị lỗi", bf.format),
                },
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
                match lang {
                    Language::En => "Extension Mismatch Inspector",
                    Language::Vi => "Chi tiết sai phần mở rộng",
                },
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

    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(mode_bar)
        .child(dupes_card)
        .child(broken_card)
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
}
