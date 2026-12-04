//! Disk & Space Lens view:
//! 1. Space Lens & Tree: responsive clickable Squarified Treemap, breadcrumbs + `..`, `ncdu` size bars & Tree, Hidden Space Insights
//! 2. Large & Old Files: size threshold pills, age filter, multi-select, Deletion Mode + Inspector
//! 3. Duplicates & Hygiene: Exact BLAKE3 vs Perceptual Media (Hamming distance 0..=16, Video switch, cache stats, `[Keep]` guard)
//!    + Empty Dirs & Broken Symlinks + Broken Files & Bad Extensions inspector & caution clean.

use std::borrow::Cow;

use broomie_core::analyzer::{DedupeAction, DiskColorMode};
use broomie_core::{HiddenSpaceInsightGuidance, Language, classify_hidden_space_insight};
use broomie_i18n::tr;
use rune::{Align, Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, Progress, SegmentedControl, Switch, Table,
    TableColumn, TableStyle, Tree, TreeItem,
};

use crate::components::charts::interactive_treemap;
use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, hub_tabs_bar, kv_row, neutral_badge,
    risk_badge, section_card, status_pill,
};
use crate::state::{
    AgeThresholdFilter, DiskSubView, DupesMode, FolderPickTarget, GUI_LARGE_FILE_THRESHOLDS_MB,
    GuiAction, GuiState, format_bytes, format_deletion_mode, format_signed_i128_bytes,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner::render_cloud_storage_card;
use crate::widgets::GuiHost;

const HAMMING_PRESETS: [u32; 5] = [0, 4, 6, 10, 16];

pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;

    let tab_specs: Vec<(&str, bool, GuiAction)> = DiskSubView::ALL
        .iter()
        .map(|&v| {
            (
                tr(lang, v.i18n_key()),
                state.disk_subview == v,
                GuiAction::SetDiskSubView(v),
            )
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
        .child(hub_tabs_bar(
            theme,
            "disk-subview-tabs",
            &tab_specs,
            Some(trailing),
            dispatch,
        ));

    let (win_w, _) = cx.window_size();
    let sidebar_w = state.widgets.sidebar_pane.shown_width();
    let inspector_w = state.widgets.inspector_pane.shown_width();
    let treemap_w = (win_w - sidebar_w - inspector_w - 92.0).clamp(220.0, 960.0);

    let body = match state.disk_subview {
        DiskSubView::SpaceLens => render_space_lens(host, state, theme, treemap_w, dispatch),
        DiskSubView::LargeOld => render_large_old(host, state, theme, dispatch),
        DiskSubView::Duplicates => render_dupes_hygiene(state, theme, dispatch),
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

fn render_space_lens<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    treemap_w: f32,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let mut out = col().w_full().min_w(0.0).min_h(0.0).gap(12.0);

    // Breadcrumbs + `..` parent shortcut
    let mut crumbs = row()
        .key("disk-breadcrumbs")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(
                state
                    .disk_tree
                    .as_ref()
                    .map(|t| t.name.as_str())
                    .unwrap_or("Root"),
            )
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
            .child(text("/").font(k.ty.small).color(k.c.text_faint))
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
    if !state.disk_breadcrumb.is_empty() {
        let parent_depth = state.disk_breadcrumb.len().saturating_sub(1);
        crumbs = crumbs.child(
            Button::new(".. Up")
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

    let color_mode_bar = row()
        .key("disk-color-mode-bar")
        .gap(6.0)
        .center_y()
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

    let active_node = state.active_disk_node();
    let rects = state.disk_treemap_rects(treemap_w, 220.0, 14);
    if let Some(active) = active_node {
        let is_scanning_active =
            state.disk_drill_scanning_path.as_deref() == Some(active.path.as_path());
        let mut treemap_body = col()
            .key("disk-treemap-viewport")
            .w_full()
            .min_w(0.0)
            .gap(6.0);
        if !rects.is_empty() {
            treemap_body = treemap_body.child(interactive_treemap(
                theme,
                &rects,
                treemap_w,
                220.0,
                state.treemap_hovered_path.as_ref(),
                state.disk_color_mode,
                active_node,
                dispatch,
            ));
            if let Some(hovered) = &state.treemap_hovered_path {
                treemap_body = treemap_body.child(
                    text(format!("Hover: {}", hovered.display()))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                );
            }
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
                    Button::new(".. Up")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::NavigateDiskBreadcrumb(parent_depth));
                        })
                        .build(k)
                        .key("disk-treemap-up-btn"),
                );
            }
            treemap_body = treemap_body.child(
                col()
                    .key("disk-treemap-empty-placeholder")
                    .w_full()
                    .min_w(0.0)
                    .padding(16.0)
                    .gap(8.0)
                    .radius(k.radius.md)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(msg)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    )
                    .child(placeholder_actions),
            );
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
            treemap_actions.push(
                Button::new(tr(lang, "space_lens.basket_add"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AddToCollectorBasket {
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
        out = out.child(section_card(
            theme,
            "disk-treemap-card",
            tr(lang, "gui.disk.treemap_title"),
            Some(tr(lang, "gui.disk.treemap_hint").to_string()),
            None,
            None,
            treemap_actions,
            treemap_body,
        ));

        let parent_bytes = active.size_bytes.max(1);
        let mut dirs = col().key("disk-tree-dirs").w_full().min_w(0.0).gap(6.0);
        for (idx, child) in active.children.iter().take(24).enumerate() {
            let p = child.path.clone();
            let p_basket = child.path.clone();
            let child_bytes = child.size_bytes;
            let child_is_dir = child.is_dir;
            let pct = (child.size_bytes as f32 / parent_bytes as f32).clamp(0.0, 1.0);
            let mut item_row = row()
                .key(format!("disk-tree-dir-{idx}"))
                .label(format!(
                    "{} ({}, {:.0}%)",
                    child.name,
                    format_bytes(child.size_bytes),
                    pct * 100.0
                ))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(10.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted);
            if child_is_dir {
                item_row = item_row
                    .role("button")
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DrillIntoDiskPath(p.clone()));
                    });
            }
            dirs = dirs.child(
                item_row
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(3.0)
                            .child(
                                row()
                                    .w_full()
                                    .min_w(0.0)
                                    .gap(8.0)
                                    .center_y()
                                    .child(
                                        text(&child.name)
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base)
                                            .truncate()
                                            .grow(1.0)
                                            .shrink()
                                            .min_w(0.0),
                                    )
                                    .child(
                                        text(format!(
                                            "{} ({:.1}%)",
                                            format_bytes(child.size_bytes),
                                            pct * 100.0
                                        ))
                                        .font(k.ty.mono)
                                        .color(k.c.text_muted),
                                    ),
                            )
                            .child(Progress::new(Some(pct)).build(k)),
                    )
                    .child(
                        Button::new(tr(lang, "space_lens.basket_add"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::AddToCollectorBasket {
                                        path: p_basket.clone(),
                                        size_bytes: child_bytes,
                                        is_dir: child_is_dir,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("disk-stage-basket-{idx}")),
                    ),
            );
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
        } else if !state.widgets.disk_tree_model.is_empty() {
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
                    .h(220.0)
                    .min_h(0.0)
                    .padding(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(tree_el.h(208.0).min_h(0.0)),
            );
        }

        out = out.child(section_card(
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
            dirs,
        ));
    } else if state.hidden_space_insights.is_empty() {
        out = out.child(empty_state(
            theme,
            "disk-empty",
            tr(lang, "nav.section.disk"),
            "Scan a directory to explore Space Lens treemap and directory sizes.",
        ));
    }

    if !state.hidden_space_insights.is_empty() || state.last_hidden_insight_result.is_some() {
        out = out.child(render_hidden_space_insights_card(state, theme, dispatch));
    }

    out = out
        .child(render_volume_breakdown_card(state, theme, dispatch))
        .child(render_package_lens_card(state, theme, dispatch))
        .child(render_collector_basket_card(state, theme, dispatch))
        .child(render_disk_snapshots_panel(state, theme, dispatch))
        .child(render_cloud_storage_card(state, theme, dispatch));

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
            status_row = status_row.child(neutral_badge(theme, format!("Exit {code}")));
        }
        if res.reclaimed_bytes > 0 {
            status_row = status_row.child(neutral_badge(
                theme,
                format!("{} freed", format_bytes(res.reclaimed_bytes)),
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
                            .font(k.ty.mono)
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

    section_card(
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

    let mut body = col().w_full().gap(8.0);
    if let Some(rep) = &state.package_ownership {
        let mut header_badges = row()
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(neutral_badge(
                theme,
                format!(
                    "Manager: {}",
                    rep.package_manager.as_deref().unwrap_or("none")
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
            header_badges = header_badges.child(neutral_badge(theme, "0 files"));
        }
        body = body.child(header_badges);

        if !rep.top_packages.is_empty() {
            let mut pkg_col = col().w_full().gap(4.0).child(
                text(tr(lang, "pkg_lens.packaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, pkg) in rep.top_packages.iter().take(12).enumerate() {
                pkg_col = pkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-pkg-{idx}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, &pkg.manager))
                        .child(
                            text(&pkg.package_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        )
                        .child(spacer())
                        .child(
                            text(format!(
                                "{} files • {}",
                                pkg.file_count,
                                format_bytes(pkg.total_bytes)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                        ),
                );
            }
            body = body.child(pkg_col);
        }

        if !rep.top_unpackaged.is_empty() {
            let mut unpkg_col = col().w_full().gap(4.0).child(
                text(tr(lang, "pkg_lens.unpackaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, entry) in rep.top_unpackaged.iter().take(12).enumerate() {
                unpkg_col = unpkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-unpackaged-{idx}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(
                            text(entry.path.display().to_string())
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0),
                        )
                        .child(
                            text(format_bytes(entry.size_bytes))
                                .font(k.ty.mono)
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

    section_card(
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
    let lang = state.config.lang;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectVolumeSpaceBreakdown);
        })
        .build(k)
        .key("disk-breakdown-refresh-btn");

    let mut body = col().w_full().gap(8.0);
    if let Some(bd) = &state.volume_space_breakdown {
        body = body
            .child(kv_row(
                theme,
                "Mount / Filesystem",
                format!(
                    "{} ({}) • Used {} / {} ({} avail)",
                    bd.mount_point.display(),
                    bd.filesystem,
                    format_bytes(bd.used_bytes),
                    format_bytes(bd.total_bytes),
                    format_bytes(bd.available_bytes)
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
                    "{} ({} snapshot(s))",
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
        for note in &bd.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-breakdown-empty",
            tr(lang, "space_lens.breakdown_title"),
            "Inspect volume space breakdown to reconcile scanned files, purgeable space, and APFS snapshots.",
        ));
    }

    section_card(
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

fn render_collector_basket_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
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
        .key("disk-basket-clear-btn");

    let execute_btn = Button::new(tr(lang, "space_lens.basket_execute"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
        })
        .build(k)
        .key("disk-basket-execute-btn");

    let mut body = col().w_full().gap(6.0);
    if state.collector_basket.is_empty() {
        body = body.child(empty_state(
            theme,
            "disk-basket-empty",
            tr(lang, "space_lens.basket_title"),
            tr(lang, "space_lens.basket_empty"),
        ));
    } else {
        for (idx, item) in state.collector_basket.items().iter().enumerate() {
            let rm_path = item.path.clone();
            body = body.child(
                row()
                    .key(format!("disk-basket-item-{idx}"))
                    .role("group")
                    .label(format!(
                        "{} ({})",
                        item.path.display(),
                        format_bytes(item.size_bytes)
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(neutral_badge(theme, format!("{:?}", item.category)))
                    .child(
                        text(item.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(
                        text(format_bytes(item.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                    )
                    .child(
                        Button::new(tr(lang, "settings.remove_item"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RemoveFromCollectorBasket(rm_path.clone()),
                                );
                            })
                            .build(k)
                            .key(format!("disk-basket-remove-{idx}")),
                    ),
            );
        }
    }

    section_card(
        theme,
        "disk-collector-basket-card",
        tr(lang, "space_lens.basket_title"),
        Some(format!("{count} item(s) • {}", format_bytes(total))),
        Some(k.c.warning.fg),
        None,
        vec![clear_btn, execute_btn],
        body,
    )
}

fn render_disk_snapshots_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let selected_id = state.selected_disk_snapshot().map(|s| s.id.clone());

    let save_btn = Button::new(tr(lang, "snapshot.save"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SaveDiskSnapshot { label: None });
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

    let mut body = col().w_full().gap(8.0);
    if state.disk_snapshots.is_empty() {
        body = body.child(empty_state(
            theme,
            "disk-snapshots-empty",
            tr(lang, "snapshot.list"),
            tr(lang, "snapshot.empty"),
        ));
    } else {
        for (idx, snap) in state.disk_snapshots.iter().take(15).enumerate() {
            let sid_sel = snap.id.clone();
            let sid_diff = snap.id.clone();
            let sid_exp = snap.id.clone();
            let sid_del = snap.id.clone();
            let active = selected_id.as_deref() == Some(snap.id.as_str());
            let title = snap.label.as_deref().unwrap_or(snap.id.as_str());
            body = body.child(
                row()
                    .key(format!("disk-snapshot-row-{idx}"))
                    .role("group")
                    .label(format!(
                        "{title} ({}) • {}",
                        snap.root_path,
                        format_bytes(snap.total_bytes)
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(if active { k.c.layer_02 } else { k.c.layer_01 })
                    .border(
                        1.0,
                        if active {
                            k.c.border_focus
                        } else {
                            k.c.border_muted
                        },
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectDiskSnapshot(Some(sid_sel.clone())));
                    })
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                row()
                                    .gap(6.0)
                                    .center_y()
                                    .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                                    .child(neutral_badge(theme, format_bytes(snap.total_bytes))),
                            )
                            .child(
                                text(format!(
                                    "{} • {} files • {} dirs",
                                    snap.root_path, snap.file_count, snap.dir_count
                                ))
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    )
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
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDeleteDiskSnapshot(sid_del.clone()),
                                );
                            })
                            .build(k)
                            .key(format!("disk-snapshot-delete-btn-{idx}")),
                    ),
            );
        }
    }

    if let Some(diff) = &state.disk_snapshot_diff {
        let mut diff_col = col()
            .key("disk-snapshot-diff-panel")
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                tr(lang, "snapshot.diff"),
                format!(
                    "{} -> {} ({})",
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
                        .gap(8.0)
                        .child(
                            text(&g.relative_path)
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .truncate(),
                        )
                        .child(spacer())
                        .child(
                            text(format_signed_i128_bytes(g.delta_bytes))
                                .font(k.ty.mono)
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
                        .gap(8.0)
                        .child(
                            text(&sh.relative_path)
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .truncate(),
                        )
                        .child(spacer())
                        .child(
                            text(format_signed_i128_bytes(sh.delta_bytes))
                                .font(k.ty.mono)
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

    section_card(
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

fn render_large_old<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;

    let mut threshold_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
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

    let files = state.filtered_large_files();
    let list_col = if files.is_empty() {
        empty_state(
            theme,
            "disk-large-empty",
            tr(lang, "gui.disk.tab_large"),
            "No files match the current size and age filters.",
        )
    } else {
        let theme_cell = theme.clone();
        let accent = k.c.text_accent;
        let table = Table::new(
            |s: &S| &s.gui().widgets.large_files_table,
            |s: &mut S| &mut s.gui_mut().widgets.large_files_table,
            |s: &S| s.gui().filtered_large_files().len(),
            |s: &S, i| {
                s.gui()
                    .filtered_large_files()
                    .get(i)
                    .map(|f| Cow::Owned(f.path.display().to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("sel", "")
                .label("Select")
                .width(36.0)
                .min(36.0)
                .max(36.0)
                .resizable(false),
        )
        .column(TableColumn::new("path", "File Path").flex(2.4).min(180.0))
        .column(
            TableColumn::new("age", "Age")
                .width(84.0)
                .min(64.0)
                .align(Align::End),
        )
        .column(TableColumn::new("risk", "Risk").width(88.0).min(76.0))
        .column(
            TableColumn::new("size", "Size")
                .width(104.0)
                .min(80.0)
                .align(Align::End),
        )
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let entries = s.gui().filtered_large_files();
            let Some(entry) = entries.get(i) else {
                return Cell::text("");
            };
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
                            .build(&theme_cell.kit),
                    )
                }
                "path" => Cell::el(
                    text(entry.path.display().to_string())
                        .key(format!("large-file-{i}"))
                        .font(theme_cell.kit.ty.mono)
                        .color(theme_cell.kit.c.text_base)
                        .truncate(),
                ),
                "age" => Cell::text(format!("{}d", entry.age_days)).muted().mono(),
                "risk" => Cell::el(risk_badge(
                    &theme_cell,
                    broomie_core::cleaners::RiskLevel::Caution,
                )),
                _ => Cell::text(format_bytes(entry.size_bytes))
                    .mono()
                    .color(accent),
            }
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleLargeFile(std::path::PathBuf::from(row_id)),
            );
        })
        .build(host, k);

        let table_h = (files.len() as f32 * 36.0 + 36.0).clamp(180.0, 420.0);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    let large_inspector = files
        .iter()
        .copied()
        .find(|f| state.is_large_file_selected(&f.path))
        .or_else(|| files.first().copied())
        .map(|entry| {
            section_card(
                theme,
                "disk-large-inspector",
                entry
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Large File"),
                None,
                Some(k.c.warning.fg),
                None,
                vec![risk_badge(
                    theme,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(
                        theme,
                        "Path",
                        entry.path.display().to_string(),
                        true,
                    ))
                    .child(kv_row(theme, "Size", format_bytes(entry.size_bytes), true))
                    .child(kv_row(
                        theme,
                        "Age",
                        format!("{} day(s)", entry.age_days),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        "Deletion Mode",
                        format_deletion_mode(state.deletion_mode),
                        false,
                    )),
            )
        });

    let mut out = col()
        .w_full()
        .min_h(0.0)
        .gap(10.0)
        .child(threshold_row)
        .child(clean_bar)
        .child(list_col);
    if let Some(insp) = large_inspector {
        out = out.child(insp);
    }
    out
}

fn render_dupes_hygiene<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;

    let mode_labels: Vec<&str> = DupesMode::ALL
        .iter()
        .map(|m| tr(lang, m.i18n_key()))
        .collect();
    let mode_idx = DupesMode::ALL.iter().position(|&m| m == state.dupes_mode);

    let mode_bar = row()
        .w_full()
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
            let scan_btn = Button::new("Scan Exact BLAKE3")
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
                    for (pi, p) in grp.paths.iter().enumerate() {
                        let p_clone = p.clone();
                        let checked = state.selected_dupe_paths.contains(p);
                        paths_col = paths_col.child(
                            Checkbox::new(checked)
                                .label(format!(
                                    "{}{}",
                                    if pi == 0 { "[Keep] " } else { "" },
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
                        format!("Group ({} wasted)", format_bytes(grp.wasted_bytes)),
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
                    "Scan for byte-identical BLAKE3 duplicate files.",
                )
            };
            if let Some(dedupe) = &state.last_zero_loss_dedupe {
                body = col()
                    .w_full()
                    .gap(6.0)
                    .child(status_pill(
                        theme,
                        format!(
                            "{}: {} ({} ok, {} skipped, {} failed)",
                            tr(lang, "dedupe.reclaimed_zero_loss"),
                            format_bytes(dedupe.total_reclaimed_bytes),
                            dedupe.succeeded_count,
                            dedupe.skipped_unsupported_count,
                            dedupe.failed_count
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
                vec![scan_btn, reflink_btn, hardlink_btn, clean_btn],
                body,
            )
        }
        DupesMode::Media => {
            let scan_btn = Button::new("Scan Media Duplicates")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanMediaDuplicates);
                })
                .build(k)
                .key("disk-media-scan-btn");
            let trash_btn = Button::new("Move Selected to Trash")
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
                            text(format!(
                                "{} groups • {} reclaimable • {} images / {} audio / {} video ({} cache hits)",
                                rep.groups.len(),
                                format_bytes(rep.total_wasted_bytes),
                                rep.scanned_images,
                                rep.scanned_audio,
                                rep.scanned_video,
                                rep.cache_hits
                            ))
                            .key("disk-media-summary")
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                        ),
                );
                if rep.video_skipped_no_ffmpeg {
                    mcol = mcol.child(status_pill(
                        theme,
                        "Video similarity skipped (ffmpeg not found in PATH)",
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
                    for (ii, item) in grp.items.iter().enumerate() {
                        let p = item.path.clone();
                        let sel = state.is_media_duplicate_selected(&p);
                        let keep_tag = if item.is_recommended_keep {
                            "[Keep] "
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
                    "Scan perceptual image/audio/video similarity.",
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
    let hygiene_scan_btn = Button::new("Scan Hygiene")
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

    let broken_scan_btn = Button::new("Scan Broken Files")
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
            format!(
                "{} empty dirs • {} broken symlinks",
                hyg.empty_dirs.len(),
                hyg.broken_symlinks.len()
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
        for dir in hyg.empty_dirs.iter().take(15) {
            let p = dir.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(format!("[Empty Dir] {}", dir.display()))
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
                    .label(format!("[Broken Symlink] {}", sym.display()))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
    }

    if let Some(rep) = &state.broken_files {
        broken_body = broken_body.child(
            text(format!(
                "{} broken • {} mismatched ({} scanned)",
                rep.broken_files.len(),
                rep.bad_extensions.len(),
                rep.scanned_files
            ))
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

        // Inspector detailing structural/magic-byte validation reason for the selected or first entry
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

        if let Some(bf) = selected_bf {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                format!("Broken {} File Inspector", bf.format),
                None,
                Some(k.c.danger.fg),
                None,
                vec![risk_badge(
                    theme,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, "Path", bf.path.display().to_string(), true))
                    .child(kv_row(theme, "Format", &bf.format, true))
                    .child(kv_row(theme, "Structural Reason", &bf.reason, false))
                    .child(kv_row(theme, "Size", format_bytes(bf.size_bytes), true)),
            ));
        } else if let Some(be) = selected_be {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                "Extension Mismatch Inspector",
                None,
                Some(k.c.warning.fg),
                None,
                vec![risk_badge(
                    theme,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, "Path", be.path.display().to_string(), true))
                    .child(kv_row(
                        theme,
                        "Declared Extension",
                        &be.current_extension,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        "Detected Magic Type",
                        &be.detected_extension,
                        true,
                    ))
                    .child(kv_row(theme, "Size", format_bytes(be.size_bytes), true)),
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
        .min_h(0.0)
        .gap(12.0)
        .child(mode_bar)
        .child(dupes_card)
        .child(broken_card)
}
