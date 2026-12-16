use std::borrow::Cow;
use std::path::PathBuf;

use broomie_core::{DeletionMode, Language};
use broomie_i18n::{format_date, tr, tr_args, tr_plural_fmt};
use rune::{Align, El, Tx, col, el, row, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, IconButton, IconButtonVariant, RollingText,
    SortDir, Table, TableColumn, TableStyle, glyphs,
};

use crate::components::celebration::render_section_post_clean_impact;
use crate::components::charts::interactive_bar_chart;
use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, SortMenuOption, active_filter_chips_bar,
    filter_count_label, filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_search_input, filter_segment_track, filter_trigger_button,
    is_filter_menu_open, list_selection_header, sort_menu_control,
};
use crate::components::inspector::{
    StickyActionDock, apply_card_surface, bento_card, deletion_mode_pills_compact, kv_row,
    render_trash_pending_callout, status_pill, unified_empty_state,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::{
    AgeThresholdFilter, GUI_LARGE_FILE_THRESHOLDS_MB, GuiAction, GuiState, LargeFileCategory,
    LargeFileSortBy, format_bytes_localized, format_compact_parent_path,
    is_likely_protected_large_path,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

use super::{
    ICON_TRASH, large_file_category_badge, large_size_bucket_label, localized_deletion_mode,
    sync_disk_local, update_disk_local,
};

/// Floating Glass Sticky Action Dock pinned to the bottom of `DiskSubView::LargeOld`.
/// Preserves `"disk-clean-large-btn"` and routes cleanup directly through `RequestCleanLargeFiles`.
pub fn render_sticky_large_old_dock<S: GuiHost>(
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
        format_bytes_localized(lang, stats.selected_local_bytes),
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

pub(super) fn render_large_old<S: GuiHost>(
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
        format_bytes_localized(lang, stats.selected_local_bytes),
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
        let empty_cta = if state.large_files_size_bucket.is_some() {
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
            Some(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::SPARKLE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshActiveSection);
                    })
                    .build(k)
                    .key("disk-large-empty-scan-cta"),
            )
        };
        unified_empty_state(
            theme,
            "disk-large-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "gui.disk.tab_large"),
            tr(lang, "gui.disk.no_files_match_the_current"),
            empty_cta,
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
                .width(48.0)
                .min(48.0)
                .max(48.0)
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
                            text(format_date(cell_lang, entry.modified_at))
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
                                        &[&format_bytes_localized(cell_lang, entry.size_bytes)],
                                    ))
                                    .font(theme_cell.kit.ty.small)
                                    .color(theme_cell.kit.c.text_muted),
                                ),
                        )
                    } else {
                        Cell::text(format_bytes_localized(cell_lang, entry.local_bytes()))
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
                                format_bytes_localized(lang, entry.local_bytes())
                            },
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "gui.disk.age_field"),
                            tr_plural_fmt(lang, "gui_p.disk.days", entry.age_days as usize, &[]),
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
    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        out = out.child(trash_banner);
    }
    if state.post_clean_trash_pending_bytes > 0
        && let Some(impact) = render_section_post_clean_impact(
            state,
            theme,
            "disk-post-clean-impact",
            state.clean_summary.as_ref(),
            reduced_motion,
            dispatch,
        )
    {
        out = out.child(impact);
    }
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
            let n = v.round().max(0.0) as usize;
            tr_plural_fmt(lang, "gui_p.disk.files", n, &[])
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
                format_bytes_localized(lang, bucket_bytes[idx])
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
