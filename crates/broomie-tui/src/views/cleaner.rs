use broomie_core::cleaners::privacy::OsTraceKind;
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory};
use broomie_core::platform::CloudProvider;
use broomie_core::{DeletionMode, Language, verify_cleanup_plan};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::action::Action;
use crate::app::{
    AppState, CleanerCategoryFilter, CleanerSubView, CleanupSortBy, CleanupSortOsTracesLabelExt,
    CloudSortBy, DomainFilterMode, FocusPane, UiModelLabelExt,
};
use crate::components::widgets::{
    FilterPillSpec, SortBarSpec, checkbox_span_with, compute_viewport_window, display_width,
    format_bytes_for, format_category_label, format_elevation_tool_label, format_method_label,
    fractional_bar, glyphs, render_filter_and_sort_strip, render_inline_search_bar,
    render_sort_options_strip, render_subview_strip, render_windowed_list, risk_badge,
    truncate_display,
};
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[2] Cleaner`: 1-row subview strip (`Items` / `OS Traces` / `Domain Privacy` /
/// `Cloud Storage`), category filter pills including `User Cache`, grouped category list with
/// subtotals, NIST SP 800-88 Rev. 2 shred warning when Shred mode is active, Verified Plan preview,
/// and responsive scrollable Inspector.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(3)])
        .split(area);

    let sub_labels = if area.width < 110 {
        [
            tr(state.language, "tui.cleaner.items"),
            tr(state.language, "tui.cleaner.traces"),
            tr(state.language, "tui.cleaner.domains"),
            tr(state.language, "logs.cat.cloud_placeholder"),
            tr(state.language, "tui.cleaner.external"),
        ]
    } else {
        [
            tr(state.language, "tui.cleaner.items"),
            tr(state.language, "tui.cleaner.os_traces"),
            tr(state.language, "tui_m.cleaner_sub_domain_privacy"),
            tr(state.language, "tui_m.cleaner_sub_cloud_storage"),
            tr(state.language, "tui_m.cleaner_sub_external_long"),
        ]
    };
    let active_idx = match state.cleaner_subview {
        CleanerSubView::Items => 0,
        CleanerSubView::OsTraces => 1,
        CleanerSubView::DomainPrivacy => 2,
        CleanerSubView::CloudStorage => 3,
        CleanerSubView::External => 4,
    };
    let right_badge = match state.cleaner_subview {
        CleanerSubView::Items => {
            if state.cleaner_deletion_mode != DeletionMode::Trash {
                let badge_style = match state.cleaner_deletion_mode {
                    DeletionMode::Shred | DeletionMode::Permanent => palette.pill_danger_style(),
                    DeletionMode::DryRun => palette.pill_accent_style(),
                    DeletionMode::Trash => palette.pill_secondary_style(),
                };
                Some(Span::styled(
                    format!(
                        " [M] {} ",
                        state.deletion_mode_short_label(state.cleaner_deletion_mode)
                    ),
                    badge_style,
                ))
            } else if state.cleaner_category_filter != CleanerCategoryFilter::All {
                Some(Span::styled(
                    format!(
                        " [f] {} ",
                        format_category_filter_label(state.cleaner_category_filter, state.language)
                    ),
                    palette.pill_accent_style(),
                ))
            } else if state.last_cleanup_plan.is_some() {
                Some(Span::styled(
                    format!(" {} ", tr(state.language, "plan.verify_sha256")),
                    palette.pill_success_style(),
                ))
            } else if state.post_clean_trash_pending_bytes > 0 {
                let empty_lbl = tr(state.language, "cleaner.trash_pending_empty_cta");
                Some(Span::styled(
                    format!(
                        " [E] {empty_lbl} ({}) ",
                        format_bytes_for(state.language, state.post_clean_trash_pending_bytes)
                    ),
                    palette.pill_warning_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(" [F] {} ", tr(state.language, "gui.cleaner.clean_safe")),
                    palette.pill_secondary_style(),
                ))
            }
        }
        CleanerSubView::DomainPrivacy => Some(Span::styled(
            format!(
                " [f] {} ",
                format_domain_filter_label(state.domain_filter_mode, state.language)
            ),
            palette.pill_secondary_style(),
        )),
        CleanerSubView::CloudStorage => state.cloud_storage.as_ref().map(|cs| {
            Span::styled(
                format!(
                    " {} ",
                    format_bytes_for(
                        state.language,
                        cs.total_hydrated_bytes.saturating_add(cs.total_cache_bytes)
                    )
                ),
                palette.pill_secondary_style(),
            )
        }),
        CleanerSubView::OsTraces => None,
        CleanerSubView::External => Some(Span::styled(
            state
                .external_volume_root
                .as_ref()
                .map(|r| format!(" [o] {} ", r.display()))
                .unwrap_or_else(|| tr(state.language, "tui.cleaner.o_select_path").to_string()),
            palette.pill_accent_style(),
        )),
    };

    let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
    render_subview_strip(
        frame,
        rows[0],
        &sub_labels,
        active_idx,
        right_badge,
        &palette,
        &mut subview_areas,
    );
    state.subview_bar_areas = subview_areas;

    let body = rows[1];
    let show_split_inspector = state.last_layout_tier.shows_inspector();
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_cleaner_inspector(frame, body, state, true);
        } else {
            render_cleaner_master(frame, body, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(body);

    render_cleaner_master(frame, cols[0], state);
    render_cleaner_inspector(frame, cols[1], state, false);
}

fn render_cleaner_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    match state.cleaner_subview {
        CleanerSubView::Items => render_list_pane(frame, area, state),
        CleanerSubView::OsTraces => render_os_traces_master(frame, area, state),
        CleanerSubView::DomainPrivacy => render_domains_master(frame, area, state),
        CleanerSubView::CloudStorage => render_cloud_master(frame, area, state),
        CleanerSubView::External => render_external_master(frame, area, state),
    }
}

fn render_cleaner_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    match state.cleaner_subview {
        CleanerSubView::Items => render_inspector_pane(frame, area, state, compact_fullscreen),
        CleanerSubView::OsTraces => {
            render_os_traces_inspector(frame, area, state, compact_fullscreen)
        }
        CleanerSubView::DomainPrivacy => {
            render_domains_inspector(frame, area, state, compact_fullscreen)
        }
        CleanerSubView::CloudStorage => {
            render_cloud_inspector(frame, area, state, compact_fullscreen)
        }
        CleanerSubView::External => {
            render_external_inspector(frame, area, state, compact_fullscreen)
        }
    }
}

enum CleanerRowSpec {
    Header {
        cat: CleanerCategory,
        count: usize,
        bytes: u64,
    },
    Item {
        item_idx: usize,
        show_cat_tag: bool,
    },
}

fn render_list_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let fast_cache = state.cleaner_order_cache();
    let total_count = fast_cache
        .as_ref()
        .map_or_else(|| state.cleaner_total_count(), |c| c.cat_total_count);

    let (items_len, sel_count, sel_bytes, max_size, search_row_specs, search_item_to_row) =
        if let Some(cache) = fast_cache.as_ref() {
            let items_len = cache.indices.len();
            let (sel_count, sel_bytes) = state.cleaner_selected_summary();
            if state.cleaner_row_map_gen != cache.epoch
                || state.cleaner_row_map.len() != cache.row_map.len()
            {
                state.cleaner_row_map = cache.row_map.clone();
                state.cleaner_row_map_gen = cache.epoch;
            }
            (items_len, sel_count, sel_bytes, cache.max_size, None, None)
        } else {
            let items = state.cleaner_items();
            let items_len = items.len();
            let mut sel_count = 0usize;
            let mut sel_bytes = 0u64;
            let mut max_size = 1u64;
            for item in &items {
                max_size = max_size.max(item.size_bytes);
                if state.selected_item_ids.contains(&item.id) {
                    sel_count += 1;
                    sel_bytes = sel_bytes.saturating_add(item.size_bytes);
                }
            }

            let mut row_specs: Vec<CleanerRowSpec> = Vec::with_capacity(items_len + 6);
            let mut row_map: Vec<Option<usize>> = Vec::with_capacity(items_len + 6);
            let mut item_to_row: Vec<usize> = vec![0; items_len];

            if state.cleaner_sort_by == CleanupSortBy::Category {
                let categories = if state.cleaner_sort_desc {
                    [
                        CleanerCategory::Remnant,
                        CleanerCategory::Privacy,
                        CleanerCategory::App,
                        CleanerCategory::Browser,
                        CleanerCategory::System,
                    ]
                } else {
                    [
                        CleanerCategory::System,
                        CleanerCategory::Browser,
                        CleanerCategory::App,
                        CleanerCategory::Privacy,
                        CleanerCategory::Remnant,
                    ]
                };
                let mut cursor = 0usize;
                for cat in categories {
                    let start = cursor;
                    while cursor < items_len && items[cursor].category == cat {
                        cursor += 1;
                    }
                    if cursor == start {
                        continue;
                    }
                    let slice = &items[start..cursor];
                    let cat_bytes: u64 = slice
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                    row_specs.push(CleanerRowSpec::Header {
                        cat,
                        count: slice.len(),
                        bytes: cat_bytes,
                    });
                    row_map.push(None);

                    for local_idx in 0..slice.len() {
                        let item_idx = start + local_idx;
                        item_to_row[item_idx] = row_specs.len();
                        row_map.push(Some(item_idx));
                        row_specs.push(CleanerRowSpec::Item {
                            item_idx,
                            show_cat_tag: false,
                        });
                    }
                }
            } else {
                for (item_idx, slot) in item_to_row.iter_mut().enumerate().take(items_len) {
                    *slot = row_specs.len();
                    row_map.push(Some(item_idx));
                    row_specs.push(CleanerRowSpec::Item {
                        item_idx,
                        show_cat_tag: true,
                    });
                }
            }
            drop(items);
            state.cleaner_row_map = row_map;
            state.cleaner_row_map_gen = 0;
            (
                items_len,
                sel_count,
                sel_bytes,
                max_size,
                Some(row_specs),
                Some(item_to_row),
            )
        };

    let cat_filter_lbl =
        format_category_filter_label(state.cleaner_category_filter, state.language);
    let title = format!(
        " {} · [f] {cat_filter_lbl} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "cleaner.items_title"),
        tr(state.language, "cleaner.selected"),
        format_bytes_for(state.language, sel_bytes),
    );
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = list_block.inner(area);
    frame.render_widget(list_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_cleaner_category_filter_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            items_len,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        body_area = chunks[1];
    }

    let mut list_area = if let Some(cs) = &state.cloud_storage
        && (cs.total_hydrated_bytes > 0 || cs.total_dataless_placeholders > 0)
        && body_area.height >= 3
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let cloud_line = Line::from(vec![
            Span::styled(
                format!(" {} ", tr(state.language, "cloud.title")),
                palette.pill_secondary_style(),
            ),
            Span::styled(
                format!(
                    " {} ({}) · {}",
                    format_bytes_for(state.language, cs.total_hydrated_bytes),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.count_files",
                        usize::try_from(cs.total_hydrated_files).unwrap_or(usize::MAX),
                        &[],
                    ),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.cloud_placeholders",
                        usize::try_from(cs.total_dataless_placeholders).unwrap_or(usize::MAX),
                        &[],
                    ),
                ),
                palette.muted_style(),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(cloud_line).style(palette.surface_style()),
            chunks[0],
        );
        body_area = chunks[1];
        body_area
    } else {
        body_area
    };

    if state.post_clean_trash_pending_bytes > 0 && list_area.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(list_area);
        let trash_pending_str =
            format_bytes_for(state.language, state.post_clean_trash_pending_bytes);
        let reminder = tr_fmt(
            state.language,
            "tui.cleaner.moved_to_os_trash_space",
            &[("trash_pending_str", &trash_pending_str)],
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    tr(state.language, "tui_m.cleaner_trash_pill"),
                    palette.pill_warning_style(),
                ),
                Span::styled(reminder, Style::default().fg(palette.warning)),
            ]))
            .style(palette.surface_style()),
            chunks[0],
        );
        list_area = chunks[1];
    }

    if state.cleaner_deletion_mode == DeletionMode::Shred && list_area.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(1)])
            .split(list_area);
        let nist_msg = format!(
            "{} — {}",
            tr(state.language, "delete_mode.shred"),
            tr(state.language, "privacy.nist_ssd_note")
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                nist_msg,
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )))
            .wrap(Wrap { trim: false })
            .style(palette.surface_style()),
            chunks[0],
        );
        list_area = chunks[1];
    }

    let total_rows_check = fast_cache.as_ref().map_or_else(
        || search_row_specs.as_ref().map_or(0, Vec::len),
        |c| c.row_map.len(),
    );
    if items_len == 0 || total_rows_check == 0 {
        state.list_body_area = Rect::default();
        state.cleaner_list_state.select(None);
        let empty_msg = if state.scan_summary.is_none() {
            tr(state.language, "cleaner.no_scan")
        } else {
            tr(state.language, "gui.cleaner.select_safe_empty")
        };
        frame.render_widget(
            Paragraph::new(empty_msg)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        state.list_body_area = list_area;
        let selected_idx = state.cleaner_selected.min(items_len - 1);
        let visual_row = if let Some(cache) = fast_cache.as_ref() {
            cache.item_to_row.get(selected_idx).copied().unwrap_or(0)
        } else {
            search_item_to_row
                .as_ref()
                .and_then(|v| v.get(selected_idx).copied())
                .unwrap_or(0)
        };
        let total_rows = total_rows_check;
        let (start, end) = compute_viewport_window(
            Some(visual_row),
            state.cleaner_list_state.offset(),
            list_area.height as usize,
            total_rows,
        );
        let inner_w = area.width.saturating_sub(2) as usize;
        let content_w = inner_w.saturating_sub(2);
        let grouped_rows: Vec<ListItem<'_>> = if let Some(cache) = fast_cache.as_ref() {
            let summary = state.scan_summary.as_ref();
            (start..end)
                .filter_map(
                    |vis_row| match cache.row_map.get(vis_row).copied().flatten() {
                        Some(item_idx) => summary.and_then(|s| {
                            s.items.get(cache.indices[item_idx]).map(|item| {
                                build_cleaner_row(
                                    item,
                                    max_size,
                                    content_w,
                                    state,
                                    &palette,
                                    cache.show_cat_tag,
                                )
                            })
                        }),
                        None => cache
                            .cat_headers
                            .iter()
                            .find(|(hdr_row, ..)| *hdr_row == vis_row)
                            .map(|(_, cat, count, bytes)| {
                                let header_text = format!(
                                    " {} {} — {} • {}",
                                    g.expanded,
                                    format_category_label(*cat, state.language),
                                    tr_plural_fmt(state.language, "tui_p.count_items", *count, &[]),
                                    format_bytes_for(state.language, *bytes),
                                );
                                ListItem::new(Line::from(Span::styled(
                                    truncate_display(&header_text, inner_w),
                                    Style::default()
                                        .fg(palette.accent_secondary)
                                        .bg(palette.surface)
                                        .add_modifier(Modifier::BOLD),
                                )))
                            }),
                    },
                )
                .collect()
        } else {
            let items = state.cleaner_items();
            let specs = search_row_specs.as_deref().unwrap_or(&[]);
            let built: Vec<ListItem<'_>> = specs[start..end]
                .iter()
                .filter_map(|spec| match *spec {
                    CleanerRowSpec::Header { cat, count, bytes } => {
                        let header_text = format!(
                            " {} {} — {} • {}",
                            g.expanded,
                            format_category_label(cat, state.language),
                            tr_plural_fmt(state.language, "tui_p.count_items", count, &[]),
                            format_bytes_for(state.language, bytes),
                        );
                        Some(ListItem::new(Line::from(Span::styled(
                            truncate_display(&header_text, inner_w),
                            Style::default()
                                .fg(palette.accent_secondary)
                                .bg(palette.surface)
                                .add_modifier(Modifier::BOLD),
                        ))))
                    }
                    CleanerRowSpec::Item {
                        item_idx,
                        show_cat_tag,
                    } => items.get(item_idx).map(|item| {
                        build_cleaner_row(item, max_size, content_w, state, &palette, show_cat_tag)
                    }),
                })
                .collect();
            drop(items);
            built
        };
        render_windowed_list(
            frame,
            list_area,
            grouped_rows,
            start,
            Some(visual_row),
            &mut state.cleaner_list_state,
            palette.highlight_style(),
            "▶ ",
        );
    }
}

fn short_category_tag(cat: CleanerCategory, lang: Language) -> &'static str {
    match cat {
        CleanerCategory::System => tr(lang, "tui.cleaner.sys"),
        CleanerCategory::Browser => tr(lang, "tui.cleaner.brw"),
        CleanerCategory::App => tr(lang, "tui.cleaner.app"),
        CleanerCategory::Privacy => tr(lang, "tui.cleaner.prv"),
        CleanerCategory::Remnant => tr(lang, "tui.cleaner.rem"),
        _ => "",
    }
}

fn build_cleaner_row(
    item: &CleanItem,
    max_size: u64,
    content_w: usize,
    state: &AppState,
    palette: &ThemePalette,
    show_cat_tag: bool,
) -> ListItem<'static> {
    let is_sel = state.selected_item_ids.contains(&item.id);
    let is_locked = item.requires_elevation.is_some();
    let check_span = checkbox_span_with(is_sel, is_locked, state.icon_set, palette);
    let risk = risk_badge(item.risk, state.language, palette);
    let risk_w = risk.width();
    let risk_pad = 10usize.saturating_sub(risk_w);

    let bar_w = if content_w >= 66 {
        8usize
    } else if content_w >= 52 {
        5usize
    } else {
        0usize
    };
    let size_str = format!("{:>9}", format_bytes_for(state.language, item.size_bytes));
    let ratio = if max_size > 0 {
        (item.size_bytes as f64 / max_size as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bar_str = fractional_bar(ratio, bar_w, state.icon_set);
    let right_w = 1 + display_width(&size_str) + if bar_w > 0 { 1 + bar_w } else { 0 };

    let cat_tag = if show_cat_tag && content_w >= 62 {
        short_category_tag(item.category, state.language)
    } else {
        ""
    };
    let cat_tag_w = display_width(cat_tag);
    let active_tag_w = if !item.active_pids.is_empty() { 4 } else { 0 };
    let fixed_left_w = check_span.width() + 10 + 1 + cat_tag_w + active_tag_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_display(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + display_width(&label_trim) + right_w);

    let mut spans = vec![check_span, risk, Span::raw(" ".repeat(risk_pad + 1))];
    if !cat_tag.is_empty() {
        spans.push(Span::styled(cat_tag, Style::default().fg(palette.info)));
    }
    if !item.active_pids.is_empty() {
        spans.push(Span::styled(
            "[!] ",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ));
    }
    spans.push(Span::styled(label_trim, Style::default().fg(palette.fg)));
    if label_pad > 0 {
        spans.push(Span::raw(" ".repeat(label_pad)));
    }
    spans.push(Span::raw(" "));
    spans.push(Span::styled(size_str, palette.muted_style()));
    if bar_w > 0 {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(bar_str, Style::default().fg(palette.accent)));
    }
    ListItem::new(Line::from(spans))
}

fn render_inspector_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let is_focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if is_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(state.language, "cleaner.preview_title"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "cleaner.preview_title"))
    };

    let preview_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let preview_inner = preview_block.inner(area);
    frame.render_widget(preview_block, area);

    if preview_inner.width == 0 || preview_inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(item) = state.cleaner_item_at(state.cleaner_selected) {
        lines.extend([
            Line::from(vec![
                Span::styled("ID: ", palette.muted_style()),
                Span::raw(item.id.clone()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.category")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format_category_label(item.category, state.language),
                    Style::default().fg(palette.info),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.path")),
                    palette.muted_style(),
                ),
                Span::raw(item.path.display().to_string()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.size")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{} ({}: {})",
                        format_bytes_for(state.language, item.size_bytes),
                        tr_plural_fmt(
                            state.language,
                            "tui_p.count_files",
                            usize::try_from(item.file_count).unwrap_or(usize::MAX),
                            &[],
                        ),
                        item.cleaner_id
                    ),
                    Style::default().fg(palette.warning),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.risk")),
                    palette.muted_style(),
                ),
                risk_badge(item.risk, state.language, &palette),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.method")),
                    palette.muted_style(),
                ),
                Span::raw(format_method_label(&item.method, state.language)),
            ]),
        ]);

        if matches!(item.method, CleanMethod::CloudDehydrate) {
            lines.push(Line::from(Span::styled(
                tr(state.language, "cloud.reclaim_local"),
                Style::default().fg(palette.info),
            )));
        } else if matches!(item.method, CleanMethod::NativeRecycleBin) {
            lines.push(Line::from(Span::styled(
                tr(state.language, "cleaner.method.native_recycle_bin"),
                Style::default().fg(palette.info),
            )));
        }

        if let Some(plan) = &item.requires_elevation {
            lines.push(Line::from(Span::styled(
                format!(
                    "{} ({}): {}",
                    tr(state.language, "cleaner.elevation_required"),
                    format_elevation_tool_label(plan.tool),
                    plan.display_command()
                ),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        if !item.active_pids.is_empty() {
            let pids_str = item
                .active_pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(Line::from(Span::styled(
                format!(
                    "{}: PIDs {pids_str}",
                    tr(state.language, "cleaner.active_guard")
                ),
                Style::default().fg(palette.danger),
            )));
        }
        if let Some(notes) = &item.notes {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "cleaner.notes")),
                    palette.muted_style(),
                ),
                Span::raw(notes.clone()),
            ]));
        }
    } else if state.cloud_storage.is_none()
        && state.browser_domains.is_empty()
        && state.last_cleanup_plan.is_none()
        && state.cleaner_deletion_mode != DeletionMode::Shred
        && state.last_explanation.is_none()
        && state.last_emitted_script_path.is_none()
        && state.pup_scan_report.is_none()
    {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            preview_inner,
        );
        return;
    }

    append_shred_sanitization_inspector(&mut lines, state, &palette);
    append_explainer_inspector(&mut lines, state, &palette);
    append_v13_cleaner_inspector(&mut lines, state, &palette);
    append_cleanup_plan_inspector(&mut lines, state, &palette);
    append_cloud_storage_inspector(&mut lines, state, &palette);
    append_browser_domains_inspector(&mut lines, state, &palette);

    super::render_inspector_paragraph(frame, preview_inner, lines, state, None);
}

fn append_shred_sanitization_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if state.cleaner_deletion_mode != DeletionMode::Shred {
        return;
    }
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr_fmt(
            state.language,
            "tui_m.cleaner_shred_nist_title",
            &[("label", tr(state.language, "delete_mode.shred"))],
        ),
        Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        tr(state.language, "privacy.nist_ssd_note"),
        Style::default().fg(palette.warning),
    )));
    if let Some(vol) = &state.last_volume_sanitization {
        let unk = tr(state.language, "tui_m.cleaner_vol_unknown");
        let fs = vol.filesystem.as_deref().unwrap_or(unk);
        let media = match vol.is_ssd {
            Some(true) => "SSD/NVMe",
            Some(false) => "HDD",
            None => unk,
        };
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.cleaner_vol_sanitize_info",
            &[
                ("fs", fs),
                ("media", media),
                ("cow", &vol.is_cow_fs.to_string()),
            ],
        )));
        lines.push(Line::from(vol.nist_guidance.clone()));
    }
}

fn append_explainer_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    if let Some(exp) = &state.last_explanation {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} — {} ", tr(lang, "explainer.title"), exp.title),
                palette.title_style(),
            ),
            Span::styled(
                format!(" {} ", tr(lang, "explainer.offline_badge")),
                palette.pill_accent_style(),
            ),
        ]));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "explainer.purpose_label"),
            exp.summary
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "explainer.safety_tip_label"),
            exp.safety_notes
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!(
                "[N] {}  ·  {}",
                tr(lang, "explainer.explain_btn"),
                tr(lang, "explainer.offline_badge")
            ),
            palette.muted_style(),
        )));
    }
}

fn append_v13_cleaner_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    let hint_line = if state.is_power_mode() {
        format!(
            "[U] {} ({})  ·  [K] {}  ·  [Y] {}  ·  [W] {}  ·  [Z] {}",
            tr(lang, "cleaner.undo_bar_title"),
            state.recovery_undo_sessions.len(),
            tr(lang, "cleaner.emit_script_btn"),
            tr(lang, "winapp2.import_btn"),
            tr(lang, "cleaner.wipe_free_title"),
            tr(lang, "pup.scan_btn"),
        )
    } else {
        format!(
            "[U] {} ({})",
            tr(lang, "cleaner.undo_bar_title"),
            state.recovery_undo_sessions.len(),
        )
    };
    lines.push(Line::from(Span::styled(
        hint_line,
        Style::default().fg(palette.accent),
    )));
    if let Some(path) = &state.last_emitted_script_path {
        lines.push(Line::from(Span::styled(
            crate::i18n::tr_fmt(
                lang,
                "cleaner.emit_script_done",
                &[("path", &path.display().to_string())],
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(imp) = &state.last_winapp2_import {
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.cleaner_winapp2_rules_line",
            &[
                ("title", tr(lang, "winapp2.title")),
                (
                    "rules",
                    &tr_plural_fmt(lang, "tui_p.count_rules", imp.imported_rules.len(), &[]),
                ),
            ],
        )));
    }
    if let Some(pup) = &state.pup_scan_report {
        let findings = tr_plural_fmt(lang, "tui_p.pup_findings_clause", pup.findings.len(), &[]);
        let scanned = tr_plural_fmt(
            lang,
            "tui_p.count_items",
            usize::try_from(pup.scanned_files).unwrap_or(usize::MAX),
            &[],
        );
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.pup_results_summary_join",
            &[("findings", &findings), ("scanned", &scanned)],
        )));
    }
    if let Some(wipe) = &state.last_wipe_free_report {
        let status_line = if wipe.aborted_or_cancelled {
            tr(lang, "cleaner.wipe_free_cancelled").to_string()
        } else {
            tr_fmt(
                lang,
                "cleaner.wipe_free_done",
                &[("bytes", &format_bytes_for(lang, wipe.bytes_written))],
            )
        };
        lines.push(Line::from(Span::styled(
            format!("{status_line} ({})", wipe.target_dir.display()),
            if wipe.aborted_or_cancelled {
                Style::default().fg(palette.warning)
            } else {
                Style::default().fg(palette.success)
            },
        )));
    }
}

fn append_cleanup_plan_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(plan) = &state.last_cleanup_plan else {
        return;
    };
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(state.language, "plan.title"),
        palette.title_style(),
    )));
    let verified = verify_cleanup_plan(plan, None).is_ok();
    let short_sha: String = plan.plan_sha256.chars().take(16).collect();
    if verified {
        lines.push(Line::from(Span::styled(
            format!(
                "{}: sha256:{short_sha}",
                tr(state.language, "plan.verify_sha256")
            ),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(format!(
        "{}: {} ({})",
        tr(state.language, "plan.apply_dry_run"),
        plan.items.len(),
        format_bytes_for(state.language, plan.selected_bytes),
    )));
    let plan_hint = tr(state.language, "tui.cleaner.d_dry_run_plan_g");
    lines.push(Line::from(Span::styled(plan_hint, palette.muted_style())));
    if let Some(ver) = &state.last_plan_verification {
        lines.push(Line::from(Span::styled(
            ver.clone(),
            Style::default().fg(palette.info),
        )));
    }
}

fn format_os_trace_kind(kind: OsTraceKind, lang: Language) -> &'static str {
    match kind {
        OsTraceKind::RecentFilesXbel => tr(lang, "tui.cleaner.recent_files_xbel"),
        OsTraceKind::MacOsRecentItems => tr(lang, "tui.cleaner.macos_recent_items"),
        OsTraceKind::WindowsJumpLists => tr(lang, "tui.cleaner.windows_jump_lists"),
        OsTraceKind::WindowsRecentDocs => tr(lang, "tui.cleaner.windows_recent_docs"),
        OsTraceKind::ShellHistoryAuditNote => tr(lang, "tui.cleaner.shell_history_audit_only"),
    }
}

fn format_category_filter_label(filter: CleanerCategoryFilter, lang: Language) -> &'static str {
    match filter {
        CleanerCategoryFilter::All => tr(lang, "gui.cleaner.cat_all"),
        CleanerCategoryFilter::System => tr(lang, "gui.cleaner.cat_system"),
        CleanerCategoryFilter::UserCache => tr(lang, "gui.cleaner.cat_user_cache"),
        CleanerCategoryFilter::Browser => tr(lang, "gui.cleaner.cat_browser"),
        CleanerCategoryFilter::App => tr(lang, "gui.cleaner.cat_app"),
        CleanerCategoryFilter::Privacy => tr(lang, "gui.cleaner.cat_privacy"),
        CleanerCategoryFilter::Installers => tr(lang, "gui.cleaner.cat_installers"),
    }
}

fn format_domain_filter_label(mode: DomainFilterMode, lang: Language) -> &'static str {
    match mode {
        DomainFilterMode::All => tr(lang, "privacy_domains.filter_all"),
        DomainFilterMode::Protected => tr(lang, "privacy_domains.filter_protected"),
        DomainFilterMode::Unprotected => tr(lang, "privacy_domains.filter_unprotected"),
        DomainFilterMode::SuggestedLogins => tr(lang, "privacy_domains.filter_suggested"),
    }
}

fn render_cleaner_category_filter_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    let filters = [
        CleanerCategoryFilter::All,
        CleanerCategoryFilter::System,
        CleanerCategoryFilter::UserCache,
        CleanerCategoryFilter::Browser,
        CleanerCategoryFilter::App,
        CleanerCategoryFilter::Privacy,
        CleanerCategoryFilter::Installers,
    ];
    let filter_specs: Vec<FilterPillSpec> = filters
        .into_iter()
        .map(|filter| FilterPillSpec {
            label: format_category_filter_label(filter, state.language).to_string(),
            active: filter == state.cleaner_category_filter,
            action: Action::SetCleanerCategoryFilter(filter),
        })
        .collect();
    let sort_spec = SortBarSpec {
        cycle_key: "o",
        sort_label: state.cleaner_sort_by.label(state.language).to_string(),
        desc: state.cleaner_sort_desc,
        cycle_action: Action::CycleCleanupSort,
        toggle_dir_action: Action::ToggleCleanupSortDir,
    };
    let mut action_areas = std::mem::take(&mut state.view_action_areas);
    render_filter_and_sort_strip(
        frame,
        area,
        &filter_specs,
        sort_spec,
        state.language,
        palette,
        &mut action_areas,
    );
    state.view_action_areas = action_areas;
}

fn render_domains_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let filtered = state.filtered_browser_domains();
    let total_count = state.browser_domains.len();
    let row_count = filtered.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({row_count}/{total_count}) · [f] {} ",
        tr(lang, "privacy.domains"),
        format_domain_filter_label(state.domain_filter_mode, lang),
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let filter_specs: Vec<FilterPillSpec> = [
        DomainFilterMode::All,
        DomainFilterMode::Protected,
        DomainFilterMode::Unprotected,
        DomainFilterMode::SuggestedLogins,
    ]
    .into_iter()
    .map(|mode| FilterPillSpec {
        label: format_domain_filter_label(mode, lang).to_string(),
        active: mode == state.domain_filter_mode,
        action: Action::SetDomainFilterMode(mode),
    })
    .collect();
    let domain_sort_spec = SortBarSpec {
        cycle_key: "o",
        sort_label: state.domain_sort_by.label(lang).to_string(),
        desc: state.domain_sort_desc,
        cycle_action: Action::CycleCleanupSort,
        toggle_dir_action: Action::ToggleCleanupSortDir,
    };

    drop(filtered);
    let mut body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_filter_and_sort_strip(
            frame,
            chunks[0],
            &filter_specs,
            domain_sort_spec,
            lang,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        inner
    };

    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            lang,
            &palette,
        );
        body_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.cleaner_domains_list_state.select(None);
        let msg = if state.browser_domains.is_empty() {
            tr(lang, "privacy_domains.empty_hint")
        } else {
            tr(lang, "privacy_domains.no_match")
        };
        frame.render_widget(
            Paragraph::new(msg)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let selected_idx = state.domain_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.cleaner_domains_list_state.offset(),
        body_area.height as usize,
        row_count,
    );
    let filtered = state.filtered_browser_domains();
    let content_w = body_area.width.saturating_sub(2) as usize;
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let is_sel = state.selected_domain_names.contains(&entry.domain);
            let check = checkbox_span_with(is_sel, false, state.icon_set, &palette);
            let badge = if entry.is_allowlisted {
                Span::styled(
                    format!("[{}] ", tr(lang, "privacy_domains.protected")),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )
            } else if entry.is_suggested_login {
                Span::styled(
                    format!("[{}] ", tr(lang, "privacy_domains.suggested")),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    format!("[{}] ", tr(lang, "privacy_domains.unprotected")),
                    palette.muted_style(),
                )
            };
            let right = format!(
                "{} ({}c)",
                format_bytes_for(lang, entry.total_bytes),
                entry.cookie_count
            );
            let fixed = check.width() + badge.width() + display_width(&right) + 2;
            let dom_trim = truncate_display(&entry.domain, content_w.saturating_sub(fixed).max(8));
            let pad = content_w.saturating_sub(fixed + display_width(&dom_trim));
            ListItem::new(Line::from(vec![
                check,
                badge,
                Span::styled(dom_trim, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, palette.muted_style()),
            ]))
        })
        .collect();
    drop(filtered);

    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(selected_idx),
        &mut state.cleaner_domains_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_domains_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(lang, "privacy.domains"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "privacy.domains"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            tr(lang, "privacy_domains.subtitle"),
            palette.muted_style(),
        )),
        Line::from(""),
    ];
    let filtered = state.filtered_browser_domains();
    if let Some(entry) = filtered
        .get(state.domain_selected.min(filtered.len().saturating_sub(1)))
        .copied()
    {
        let status_lbl = if entry.is_allowlisted {
            tr(lang, "privacy_domains.protected")
        } else {
            tr(lang, "privacy_domains.unprotected")
        };
        let status_style = if entry.is_allowlisted {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(palette.warning)
        };
        lines.extend([
            Line::from(Span::styled(entry.domain.clone(), palette.title_style())),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(lang, "privacy.allowlist")),
                    palette.muted_style(),
                ),
                Span::styled(status_lbl, status_style),
            ]),
            Line::from(format!(
                "{}: {} · {}: {}",
                tr(lang, "privacy_domains.cookies"),
                entry.cookie_count,
                tr(lang, "privacy_domains.history"),
                entry.history_count
            )),
            Line::from(format!(
                "{}: {} · {}: {} · {}: {}",
                tr(lang, "privacy_domains.local_storage"),
                format_bytes_for(lang, entry.local_storage_bytes),
                tr(lang, "privacy_domains.indexed_db"),
                format_bytes_for(lang, entry.indexed_db_bytes),
                tr(lang, "privacy_domains.service_worker"),
                format_bytes_for(lang, entry.service_worker_bytes),
            )),
            Line::from(format!(
                "{}: {}",
                tr(lang, "privacy_domains.total_footprint"),
                format_bytes_for(lang, entry.total_bytes)
            )),
        ]);
        if !entry.browsers.is_empty() {
            let browsers_lbl = tr(lang, "tui.cleaner.browsers");
            lines.push(Line::from(format!(
                "{browsers_lbl}: {}",
                entry.browsers.join(", ")
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[u] {}  ·  [c] {}",
                if entry.is_allowlisted {
                    tr(lang, "privacy_domains.unprotect_btn")
                } else {
                    tr(lang, "privacy_domains.protect_btn")
                },
                tr(lang, "privacy_domains.clean_unprotected"),
            ),
            Style::default().fg(palette.info),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "privacy_domains.empty_hint"),
            palette.muted_style(),
        )));
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn render_cloud_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let row_count = {
        let cloud_items = state.cloud_clean_items();
        cloud_items.len()
    };
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(" {} ({row_count}) ", tr(lang, "cloud.title"));
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let cloud_options: Vec<(String, bool, Action)> = CloudSortBy::ALL
            .into_iter()
            .map(|sort| {
                (
                    sort.label(lang).to_string(),
                    sort == state.cloud_sort_by,
                    Action::SetCloudSort(sort),
                )
            })
            .collect();
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_sort_options_strip(
            frame,
            chunks[0],
            "o",
            &cloud_options,
            state.cloud_sort_desc,
            Action::CycleCleanupSort,
            Action::ToggleCleanupSortDir,
            lang,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        inner
    };

    if let Some(cs) = &state.cloud_storage
        && body_area.height >= 4
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(1)])
            .split(body_area);
        let summary_lines = vec![
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(lang, "cloud.hydrated_local")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{} ({})  ",
                        format_bytes_for(lang, cs.total_hydrated_bytes),
                        cs.total_hydrated_files
                    ),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{}: ", tr(lang, "cloud.internal_cache")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!("{}  ", format_bytes_for(lang, cs.total_cache_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(
                    format!(
                        "{}: {}",
                        tr(lang, "cloud.placeholders"),
                        cs.total_dataless_placeholders
                    ),
                    Style::default().fg(palette.success),
                ),
            ]),
            Line::from(Span::styled(
                tr(lang, "cloud.scan_items_hint"),
                palette.muted_style(),
            )),
        ];
        frame.render_widget(Paragraph::new(summary_lines), chunks[0]);
        body_area = chunks[1];
    }

    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            row_count,
            state.icon_set,
            lang,
            &palette,
        );
        body_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.cleaner_cloud_list_state.select(None);
        let empty_msg = if state.cloud_storage.is_none() {
            tr(lang, "cloud.scan_items_hint")
        } else {
            tr(lang, "cloud.empty")
        };
        frame.render_widget(
            Paragraph::new(empty_msg)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let selected_idx = state.cloud_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.cleaner_cloud_list_state.offset(),
        body_area.height as usize,
        row_count,
    );
    let cloud_items = state.cloud_clean_items();
    let content_w = body_area.width.saturating_sub(2) as usize;
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| cloud_items.get(i))
        .map(|item| {
            let is_sel = state.selected_item_ids.contains(&item.id);
            let check = checkbox_span_with(
                is_sel,
                item.requires_elevation.is_some(),
                state.icon_set,
                &palette,
            );
            let badge = if matches!(item.method, CleanMethod::CloudDehydrate) {
                Span::styled(
                    format!("[{}] ", tr(lang, "cloud.status_dehydrate_safe")),
                    Style::default().fg(palette.info),
                )
            } else {
                Span::styled(
                    format!("[{}] ", tr(lang, "cloud.status_local_cache")),
                    Style::default().fg(palette.warning),
                )
            };
            let right = format!("{:>9}", format_bytes_for(lang, item.size_bytes));
            let fixed = check.width() + badge.width() + display_width(&right) + 2;
            let lbl_trim = truncate_display(&item.label, content_w.saturating_sub(fixed).max(8));
            let pad = content_w.saturating_sub(fixed + display_width(&lbl_trim));
            ListItem::new(Line::from(vec![
                check,
                badge,
                Span::styled(lbl_trim, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, palette.muted_style()),
            ]))
        })
        .collect();
    drop(cloud_items);

    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(selected_idx),
        &mut state.cleaner_cloud_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_cloud_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(lang, "cloud.title"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "cloud.title"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            tr(lang, "cloud.subtitle"),
            palette.muted_style(),
        )),
        Line::from(Span::styled(
            tr(lang, "cloud.safety_note"),
            Style::default().fg(palette.info),
        )),
    ];
    let cloud_items = state.cloud_clean_items();
    if let Some(item) = cloud_items
        .get(
            state
                .cloud_selected
                .min(cloud_items.len().saturating_sub(1)),
        )
        .copied()
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            item.label.clone(),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "cleaner.path"),
            item.path.display()
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "cleaner.size"),
            format_bytes_for(lang, item.size_bytes)
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "cleaner.method"),
            format_method_label(&item.method, lang)
        )));
    }
    append_cloud_storage_inspector(&mut lines, state, &palette);
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn render_os_traces_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.os_traces.len();
    let traces = state.filtered_os_traces();
    let row_count = traces.len();
    let total_bytes: u64 = traces
        .iter()
        .fold(0u64, |acc, t| acc.saturating_add(t.size_bytes));
    let title = format!(
        " {} ({row_count}) · {} ",
        tr(state.language, "privacy.os_traces"),
        format_bytes_for(state.language, total_bytes),
    );
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let traces_len = traces.len();
    drop(traces);

    let mut body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let options: Vec<(String, bool, Action)> = CleanupSortBy::ALL
            .into_iter()
            .map(|sort| {
                (
                    sort.label_for_os_traces(state.language).to_string(),
                    sort == state.os_trace_sort_by,
                    Action::SetOsTracesSort(sort),
                )
            })
            .collect();
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_sort_options_strip(
            frame,
            chunks[0],
            "o",
            &options,
            state.os_trace_sort_desc,
            Action::CycleCleanupSort,
            Action::ToggleCleanupSortDir,
            state.language,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        inner
    };

    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        body_area = chunks[1];
    }

    if traces_len == 0 {
        state.list_body_area = Rect::default();
        state.cleaner_os_traces_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let sel = state.os_trace_selected.min(traces_len - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.cleaner_os_traces_list_state.offset(),
        body_area.height as usize,
        traces_len,
    );
    let traces = state.filtered_os_traces();
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| traces.get(i))
        .map(|t| {
            let is_sel = state.selected_os_trace_ids.contains(&t.id);
            let check = checkbox_span_with(is_sel, !t.safe_to_clean, state.icon_set, &palette);
            let tag = if t.safe_to_clean {
                Span::styled(
                    format!("{} ", tr(state.language, "tui.badge.safe")),
                    Style::default().fg(palette.success),
                )
            } else {
                Span::styled(
                    format!("[{}] ", tr(state.language, "tui_m.cleaner_audit_badge")),
                    Style::default().fg(palette.warning),
                )
            };
            ListItem::new(Line::from(vec![
                check,
                tag,
                Span::styled(format!("{} ", t.name), Style::default().fg(palette.fg)),
                Span::styled(
                    format_bytes_for(state.language, t.size_bytes),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();
    drop(traces);

    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(sel),
        &mut state.cleaner_os_traces_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_os_traces_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(state.language, "privacy.os_traces"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "privacy.os_traces"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let traces = state.filtered_os_traces();
    let Some(t) = traces
        .get(state.os_trace_selected.min(traces.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let (lbl_kind, lbl_path, lbl_size, lbl_safe, lbl_note) = (
        tr(state.language, "gui.detail.kind"),
        tr(state.language, "cleaner.path"),
        tr(state.language, "cleaner.size"),
        tr(state.language, "tui.cleaner.safe_to_clean"),
        tr(state.language, "tui.cleaner.note"),
    );
    let safe_val = if t.safe_to_clean {
        tr(state.language, "tools.on")
    } else {
        tr(state.language, "tools.off")
    };
    let lines = vec![
        Line::from(Span::styled(t.name.clone(), palette.title_style())),
        Line::from(format!(
            "{lbl_kind}: {}",
            format_os_trace_kind(t.kind, state.language)
        )),
        Line::from(format!("{lbl_path}: {}", t.path.display())),
        Line::from(format!(
            "{lbl_size}: {}",
            format_bytes_for(state.language, t.size_bytes)
        )),
        Line::from(format!("{lbl_safe}: {safe_val}")),
        Line::from(format!("{lbl_note}: {}", t.note)),
    ];

    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn append_cloud_storage_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(cs) = &state.cloud_storage else {
        return;
    };
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(state.language, "cloud.title"),
        palette.title_style(),
    )));
    if cs.providers.is_empty()
        && cs.total_hydrated_bytes == 0
        && cs.total_dataless_placeholders == 0
    {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cloud.empty"),
            palette.muted_style(),
        )));
        return;
    }
    lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(state.language, "cloud.reclaim_local")),
            palette.muted_style(),
        ),
        Span::styled(
            format!(
                "{} ({}) · {}",
                format_bytes_for(state.language, cs.total_hydrated_bytes),
                tr_plural_fmt(
                    state.language,
                    "tui_p.count_files",
                    usize::try_from(cs.total_hydrated_files).unwrap_or(usize::MAX),
                    &[],
                ),
                tr_plural_fmt(
                    state.language,
                    "tui_p.cloud_placeholders",
                    usize::try_from(cs.total_dataless_placeholders).unwrap_or(usize::MAX),
                    &[],
                ),
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    for p in &cs.providers {
        let name = match p.provider {
            CloudProvider::ICloud => "iCloud Drive",
            CloudProvider::OneDrive => "OneDrive",
            CloudProvider::Dropbox => "Dropbox",
            CloudProvider::GoogleDrive => "Google Drive",
            CloudProvider::Other => tr(state.language, "cloud.title"),
        };
        lines.push(Line::from(vec![
            Span::styled("  • ", palette.muted_style()),
            Span::styled(format!("{name}: "), Style::default().fg(palette.fg)),
            Span::styled(
                format!(
                    "{} ({}, {})",
                    format_bytes_for(state.language, p.hydrated_bytes),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.count_files",
                        usize::try_from(p.hydrated_files).unwrap_or(usize::MAX),
                        &[],
                    ),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.cloud_placeholders",
                        usize::try_from(p.dataless_placeholders).unwrap_or(usize::MAX),
                        &[],
                    ),
                ),
                palette.muted_style(),
            ),
        ]));
    }
}

fn append_browser_domains_inspector(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if state.browser_domains.is_empty() {
        return;
    }
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "privacy.domains"),
            state.browser_domains.len()
        ),
        palette.title_style(),
    )));
    for entry in state.browser_domains.iter().take(6) {
        lines.push(Line::from(vec![
            Span::styled("  • ", palette.muted_style()),
            Span::styled(
                format!("{} ", entry.domain),
                Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "{} ({})",
                    format_bytes_for(state.language, entry.total_bytes),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.count_cookies",
                        usize::try_from(entry.cookie_count).unwrap_or(usize::MAX),
                        &[],
                    )
                ),
                Style::default().fg(palette.info),
            ),
        ]));
        let mut badge_spans = vec![Span::raw("    ")];
        if entry.is_allowlisted {
            badge_spans.push(Span::styled(
                format!("[{}] ", tr(state.language, "privacy.allowlist")),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ));
        } else if entry.is_suggested_login {
            badge_spans.push(Span::styled(
                format!("[{}] ", tr(state.language, "privacy.suggest_logins")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if !entry.browsers.is_empty() {
            badge_spans.push(Span::styled(
                entry.browsers.join(", "),
                palette.muted_style(),
            ));
        }
        if badge_spans.len() > 1 {
            lines.push(Line::from(badge_spans));
        }
    }
    if state.browser_domains.len() > 6 {
        let more_lbl = tr(state.language, "modal.elevate_more");
        lines.push(Line::from(Span::styled(
            format!("  +{} {more_lbl}", state.browser_domains.len() - 6),
            palette.muted_style(),
        )));
    }
}

fn render_external_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.external_volume_items.len();
    let items: Vec<CleanItem> = state
        .filtered_external_volume_items()
        .into_iter()
        .cloned()
        .collect();
    let row_count = items.len();
    let root_lbl = state
        .external_volume_root
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "—".to_string());
    let title = tr_fmt(
        state.language,
        "tui_m.cleaner_external_master_title",
        &[
            ("root", &root_lbl),
            ("count", &row_count.to_string()),
            (
                "mode",
                state.deletion_mode_short_label(state.cleaner_deletion_mode),
            ),
        ],
    );
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let options: Vec<(String, bool, Action)> = CleanupSortBy::ALL
            .into_iter()
            .map(|sort| {
                (
                    sort.label(state.language).to_string(),
                    sort == state.external_sort_by,
                    Action::SetExternalSort(sort),
                )
            })
            .collect();
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_sort_options_strip(
            frame,
            chunks[0],
            "v",
            &options,
            state.external_sort_desc,
            Action::CycleCleanupSort,
            Action::ToggleCleanupSortDir,
            state.language,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        inner
    };

    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        body_area = chunks[1];
    }

    if items.is_empty() {
        state.list_body_area = Rect::default();
        state.external_volume_list_state.select(None);
        let hint = tr(
            state.language,
            "tui.cleaner.external_volume_cleaner_press_o",
        );
        frame.render_widget(
            Paragraph::new(hint)
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let selected_idx = state.external_volume_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.external_volume_list_state.offset(),
        body_area.height as usize,
        row_count,
    );
    let rows: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| items.get(i))
        .map(|item| {
            let checked = state.external_volume_selected_ids.contains(&item.id);
            ListItem::new(Line::from(vec![
                checkbox_span_with(
                    checked,
                    item.requires_elevation.is_some(),
                    state.icon_set,
                    &palette,
                ),
                risk_badge(item.risk, state.language, &palette),
                Span::raw(format!(
                    " {} ({})",
                    item.label,
                    format_bytes_for(state.language, item.size_bytes)
                )),
            ]))
        })
        .collect();
    render_windowed_list(
        frame,
        body_area,
        rows,
        start,
        Some(selected_idx),
        &mut state.external_volume_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_external_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let ext_lbl = tr(state.language, "gui.cleaner.cat_external");
    let title = if compact_fullscreen {
        format!(
            " {ext_lbl} · {} ",
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {ext_lbl} ")
    };
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let items = state.filtered_external_volume_items();
    let root_lbl = tr(state.language, "gui.disk.root");
    let scanned_lbl = tr(state.language, "tui.cleaner.total_scanned");
    let hint_line = tr(state.language, "tui.cleaner.o_select_mount_path_r");
    let mut lines = vec![
        Line::from(format!(
            "{root_lbl}: {}",
            state
                .external_volume_root
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string())
        )),
        Line::from(format!(
            "{scanned_lbl}: {}",
            format_bytes_for(state.language, state.external_volume_total_bytes)
        )),
        Line::from(hint_line),
        Line::from(""),
    ];
    if let Some(item) = items
        .get(
            state
                .external_volume_selected
                .min(items.len().saturating_sub(1)),
        )
        .copied()
    {
        lines.push(Line::from(Span::styled(
            item.label.clone(),
            palette.title_style(),
        )));
        lines.push(Line::from(item.path.display().to_string()));
        lines.push(Line::from(tr_args(
            state.language,
            "tui.cleaner.size_files",
            &[
                &format_bytes_for(state.language, item.size_bytes),
                &item.file_count.to_string(),
            ],
        )));
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}
