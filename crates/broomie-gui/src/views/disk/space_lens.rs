use std::sync::Arc;

use broomie_core::Language;
use broomie_core::analyzer::{DiskColorMode, DiskSizeBasis, NodeProvenanceFlags};
use broomie_i18n::{format_date, tr, tr_args, tr_fmt, tr_plural_fmt};
use chrono::Utc;
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, Progress, ScrollBar, SegmentedControl, Switch, TextInput, Tree, TreeItem, glyphs,
};

use crate::components::charts::{interactive_sunburst, interactive_treemap_v3, treemap_tile_color};
use crate::components::filter_bar::{
    filter_trigger_button, is_filter_menu_open, tools_overflow_menu,
};
use crate::components::inspector::{bento_card, neutral_badge, status_pill, unified_empty_state};
use crate::components::skeleton::{skeleton_table_rows, skeleton_treemap};
use crate::state::{
    BasketPathStatus, DiskSortBy, DiskSubView, FolderPickTarget, GUI_LIST_PAGE_SIZE, GuiAction,
    GuiListKind, GuiState, SnapshotExportFormat, SnapshotViewKind, SpaceLensViewMode,
    format_bytes_localized,
};
use crate::theme::BroomieTheme;
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

use super::basket::{format_basket_kind, render_basket_clean_summary_banner};
use super::{flat_file_provenance_flags, render_provenance_badges};

fn render_space_lens_top_strip<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    wide_split: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let is_power = state.ui_mode.is_power();

    let choose_folder_btn = Button::new(tr(lang, "picker.choose_folder"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::PickFolder(FolderPickTarget::DiskRoot));
        })
        .build(k)
        .key("disk-choose-folder-btn");

    let root_label = if state.disk_root.as_os_str().is_empty() {
        tr(lang, "picker.home_root").to_string()
    } else {
        state.disk_root.display().to_string()
    };
    let root_full_a11y = format!("{}: {root_label}", tr(lang, "picker.current_root"));
    let root_display = truncate_middle_for_ui(&root_label, 24);
    let root_pill = row()
        .key("disk-scan-root-pill")
        .role("status")
        .label(root_full_a11y)
        .h(26.0)
        .max_w(180.0)
        .shrink()
        .min_w(0.0)
        .px(8.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_02
        })
        .border(1.0, k.c.border_muted)
        .child(
            text(root_display)
                .font(theme.ty_mono_path)
                .color(k.c.text_muted)
                .truncate()
                .a11y_hidden(),
        );

    let visible_modes: Vec<SpaceLensViewMode> = SpaceLensViewMode::ALL
        .iter()
        .copied()
        .filter(|m| m.visible_in(state.ui_mode.into()))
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

    let bar_fill = if theme.is_high_contrast() {
        k.c.bg_deep
    } else if theme.dark {
        k.c.layer_01.alpha(0.72)
    } else {
        k.c.layer_02
    };
    let bar_border = if theme.is_high_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let mut top_bar = row()
        .key("disk-v3-controls-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(bar_fill)
        .border(1.0, bar_border)
        .child(choose_folder_btn)
        .child(root_pill)
        .child(view_switcher);

    let hidden_modes = SpaceLensViewMode::ALL
        .iter()
        .filter(|m| !m.visible_in(state.ui_mode.into()))
        .count();
    if let Some(power_chip) = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "disk-space-lens-show-power-chip",
        hidden_modes,
        is_power,
        dispatch,
    ) {
        top_bar = top_bar.child(power_chip);
    }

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

    top_bar = top_bar.child(spacer());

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

    let disk_tools_menu = tools_overflow_menu(
        theme,
        "disk-tools-menu",
        "disk-tools-trigger",
        tr(lang, "gui.tools_menu"),
        vec![
            MenuEntry::item(
                MenuItem::new(tr(lang, "gui_m.export.svg_btn"))
                    .a11y_label(tr(lang, "gui_m.export.svg_a11y"))
                    .key("space-lens-export-svg-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExportViewSnapshot {
                                view: SnapshotViewKind::SpaceLens,
                                format: SnapshotExportFormat::Svg,
                            },
                        );
                    }),
            ),
            MenuEntry::item(
                MenuItem::new(tr(lang, "gui_m.export.png_btn"))
                    .a11y_label(tr(lang, "gui_m.export.png_a11y"))
                    .key("space-lens-export-png-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExportViewSnapshot {
                                view: SnapshotViewKind::SpaceLens,
                                format: SnapshotExportFormat::Png,
                            },
                        );
                    }),
            ),
            MenuEntry::Separator,
            MenuEntry::item(
                MenuItem::new(tr(lang, "jobs.run_in_bg"))
                    .key("disk-run-bg-btn")
                    .disabled(!matches!(
                        state.runtime_info.mode,
                        broomie_core::BackendMode::Daemon { .. }
                    ))
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(s, tx, GuiAction::SubmitDiskBackgroundJob);
                    }),
            ),
            MenuEntry::item(
                MenuItem::new(tr(lang, "worktree.reflink_overlay"))
                    .key("disk-reflink-overlay-btn")
                    .checked(state.disk_reflink_overlay_enabled)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(s, tx, GuiAction::ToggleDiskReflinkOverlay);
                    }),
            ),
        ],
        is_filter_menu_open(state, "disk-tools-menu"),
        layer,
        dispatch,
    );
    top_bar = top_bar.child(disk_tools_menu);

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
                format_bytes_localized(lang, vol.used_bytes),
                format_bytes_localized(lang, vol.total_bytes)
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
                text(tr_plural_fmt(
                    lang,
                    "gui_p.disk.fda_unreadable",
                    usize::try_from(extras.permission_denied_count).unwrap_or(usize::MAX),
                    &[],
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
            format_bytes_localized(lang, cell.bytes)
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
            format_bytes_localized(lang, entry.bytes),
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
                        .label(tr(lang, "custom_hook.label_placeholder"))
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
                        .label(tr(lang, "custom_hook.template_placeholder"))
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
pub(super) fn render_space_lens<S: GuiHost>(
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
    let volume_reserve = if state.mounted_volumes.is_empty() {
        0.0
    } else {
        48.0
    };
    let banner_reserve = if state.disk_session_cache.len() > 1 {
        34.0
    } else {
        0.0
    } + if state.disk_reflink_overlay_enabled
        || state
            .disk_tree_extras
            .as_ref()
            .is_some_and(|e| e.reflink_reclaimable_bytes > 0)
    {
        44.0
    } else {
        0.0
    };
    let treemap_h = if wide_split {
        (win_h - 435.0 - volume_reserve - banner_reserve)
            .clamp(240.0, 440.0)
            .floor()
    } else {
        (win_h * 0.18).clamp(108.0, 280.0).floor()
    };

    let mut out = col().w_full().min_w(0.0).min_h(0.0).gap(8.0);
    out = out.child(render_space_lens_top_strip(
        state, theme, lang, wide_split, layer, dispatch,
    ));
    out = out.child(render_space_lens_query_and_rclone_bar(
        state, theme, lang, dispatch,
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
        .unwrap_or_else(|| tr(lang, "gui.disk.root"));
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
                    format_bytes_localized(lang, reflink_reclaimable_bytes),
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
    let is_initial_scanning = active_node.is_none() && state.busy;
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
        (Arc::from([]), Arc::from([]), None)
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
                        let size_str = format_bytes_localized(lang, bytes);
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
                                    tr(lang, "gui_m.disk.cloud_only_tag"),
                                    k.c.info.fg,
                                    k.c.info.bg,
                                    k.c.info.border,
                                )
                                .label(tr_fmt(
                                    lang,
                                    "gui_m.disk.cloud_only_tip",
                                    &[("tip", tr(lang, "space_lens.prov_cloud_placeholder_tip"))],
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
                            format_bytes_localized(lang, ext.total_bytes)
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
                                text(format_bytes_localized(lang, bytes))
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
                                .disabled(state.disk_is_remote_readonly)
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
            let p_ql_hdr = stage_target.0.clone();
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
                    .disabled(target_covered || state.disk_is_remote_readonly)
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
            treemap_actions.push(
                IconButton::new(&glyphs::EYE)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(tr(lang, "gui.disk.quick_look"))
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenQuickLook(p_ql_hdr.clone()));
                    })
                    .build(k)
                    .key("disk-treemap-quick-look-btn"),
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
            let p_ql = child.path.clone();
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
                .disabled(is_covered || state.disk_is_remote_readonly)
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
                .map(|m| format_date(lang, m))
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
                text(format_bytes_localized(lang, child_bytes))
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
                .disabled(state.disk_is_remote_readonly)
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

            let ql_btn = IconButton::new(&glyphs::EYE)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(tr(lang, "gui.disk.quick_look"))
                .disabled(child_prov.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenQuickLook(p_ql.clone()));
                })
                .build(k)
                .key(format!("disk-quick-look-{idx}"));

            let item_row = row()
                .key(format!("disk-tree-dir-{idx}"))
                .role("group")
                .label(format!(
                    "{} ({}, {:.0}%)",
                    child.name,
                    format_bytes_localized(lang, child_bytes),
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
                .child(ql_btn)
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
                format_bytes_localized(lang, state.disk_size_basis.node_bytes(active)),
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

fn render_space_lens_query_and_rclone_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let query_input = TextInput::new(&state.widgets.space_lens_query_edit)
        .placeholder(tr(lang, "space_lens.query_placeholder"))
        .label(tr(lang, "space_lens.query_placeholder"))
        .width(Some(200.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.space_lens_query_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.space_lens_query_edit.text.clone();
            dispatch(s, tx, GuiAction::SetSpaceLensQuery(val));
        })
        .build(k)
        .key("disk-space-lens-query-input");

    let mut bar = row()
        .key("disk-space-lens-query-bar")
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(3.0)
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(query_input);

    if !state.space_lens_query.is_empty() {
        bar = bar.child(
            Button::new(tr(lang, "key.clear"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearSpaceLensQuery);
                })
                .build(k)
                .key("disk-space-lens-query-clear-btn"),
        );
    }

    if let Some(err) = &state.space_lens_query_error {
        bar = bar.child(status_pill(
            theme,
            err.clone(),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ));
    } else if let Some((files, bytes)) = state.space_lens_query_matches {
        bar = bar.child(status_pill(
            theme,
            tr_fmt(
                lang,
                "space_lens.query_matches",
                &[
                    ("files", &files.to_string()),
                    ("bytes", &format_bytes_localized(lang, bytes)),
                ],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let rclone_input = TextInput::new(&state.widgets.rclone_target_edit)
        .placeholder(tr(lang, "gui.disk.rclone_placeholder"))
        .label(tr(lang, "gui.disk.rclone_placeholder"))
        .width(Some(156.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.rclone_target_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.rclone_target_edit.text.clone();
            dispatch(s, tx, GuiAction::SetRcloneTargetInput(val));
        })
        .build(k)
        .key("disk-rclone-target-input");
    let rclone_target_val = state.rclone_target_input.clone();
    let rclone_scan_btn = Button::new(tr(lang, "gui.disk.rclone_scan_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .disabled(rclone_target_val.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanRcloneDisk(rclone_target_val.clone()));
        })
        .build(k)
        .key("disk-rclone-scan-btn");

    bar = bar
        .child(spacer())
        .child(rclone_input)
        .child(rclone_scan_btn);
    if state.disk_is_remote_readonly {
        bar = bar.child(status_pill(
            theme,
            tr(lang, "gui.disk.rclone_readonly_badge"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }
    bar
}
