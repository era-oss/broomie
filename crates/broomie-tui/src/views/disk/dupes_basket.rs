use std::collections::HashMap;

use broomie_core::analyzer::{AgeMatrixCell, MediaKind, compute_group_media_diff_badges};
use broomie_core::{HiddenSpaceInsightGuidance, Language, classify_hidden_space_insight};
use chrono::{Datelike, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::app::{AppState, DupeListRow, FocusPane, MediaDupeListRow};
use crate::components::widgets::{
    checkbox_span_with, compute_viewport_window, display_width, format_bytes_for, glyphs,
    render_inline_search_bar, render_windowed_list, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

use super::should_show_split_inspector;
use super::space_lens::{
    append_cloud_storage_lines, append_collector_basket_lines, append_disk_snapshots_lines,
    append_hidden_space_insights_lines, append_package_ownership_lines,
    append_volume_space_breakdown_lines, format_large_file_badge, render_space_lens_summary_strip,
};

pub(super) fn render_collector_basket_view(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_basket_inspector(frame, area, state, true);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_basket_master(frame, cols[0], state);
        render_basket_inspector(frame, cols[1], state, false);
    } else {
        render_basket_master(frame, area, state);
    }
}

pub(super) fn render_basket_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let items = state.collector_basket.items();
    let row_count = items.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({} · {}) ",
        tr(lang, "gui.disk.tab_basket"),
        row_count,
        format_bytes_for(lang, state.collector_basket.total_bytes()),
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

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_basket_list_state.select(None);
        let hint = format!(
            "{}\n\n{}",
            tr(lang, "space_lens.basket_empty"),
            tr(lang, "space_lens.basket_empty_hint"),
        );
        frame.render_widget(
            Paragraph::new(hint)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    state.list_body_area = inner;
    let selected = state.disk_basket_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.disk_basket_list_state.offset(),
        inner.height as usize,
        row_count,
    );
    let content_w = inner.width.saturating_sub(2) as usize;
    let list_items: Vec<ListItem<'_>> = items[start..end]
        .iter()
        .map(|item| {
            let (cat_lbl, cat_color) = format_large_file_badge(&item.path, lang, &palette);
            let kind_lbl = if item.is_dir {
                tr(lang, "disk.kind_dir")
            } else {
                tr(lang, "disk.kind_file")
            };
            let cloud_tag = if state.is_basket_item_cloud_placeholder(item) {
                format!(" · {}", tr(lang, "space_lens.basket_badge_cloud_only"))
            } else {
                String::new()
            };
            let right = format!("{:>9}", format_bytes_for(lang, item.size_bytes));
            let badge = format!("[{cat_lbl} · {kind_lbl}{cloud_tag}] ");
            let fixed = display_width(&badge) + display_width(&right) + 2;
            let path_s = truncate_display(
                &item.path.display().to_string(),
                content_w.saturating_sub(fixed).max(8),
            );
            let pad = content_w.saturating_sub(fixed + display_width(&path_s));
            ListItem::new(Line::from(vec![
                Span::styled(badge, Style::default().fg(cat_color)),
                Span::styled(path_s, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, Style::default().fg(palette.warning)),
            ]))
        })
        .collect();

    render_windowed_list(
        frame,
        inner,
        list_items,
        start,
        Some(selected),
        &mut state.disk_basket_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_basket_inspector(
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
            tr(lang, "gui.disk.tab_basket"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "gui.disk.tab_basket"))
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

    let mut lines = Vec::new();
    append_collector_basket_lines(&mut lines, state, &palette);
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "disk.trash_safety_note"),
        Style::default().fg(palette.success),
    )));
    if let Some(item) = state.collector_basket.items().get(
        state
            .disk_basket_selected
            .min(state.collector_basket.len().saturating_sub(1)),
    ) {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "cleaner.path"),
            item.path.display()
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "disk.exact_size"),
            format_bytes_for(lang, item.size_bytes)
        )));
        if state.is_basket_item_cloud_placeholder(item) {
            lines.push(Line::from(Span::styled(
                format!("[{}]", tr(lang, "space_lens.basket_badge_cloud_only")),
                Style::default().fg(palette.info),
            )));
        }
    }
    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_insights_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_insights_inspector(frame, area, state, true);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        render_insights_master(frame, cols[0], state);
        render_insights_inspector(frame, cols[1], state, false);
    } else {
        render_insights_master(frame, area, state);
    }
}

pub(super) fn render_insights_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let row_count = state.hidden_space_insights.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(" {} ({row_count}) ", tr(lang, "disk.hidden_insights_title"));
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

    let list_area = if (state.volume_space_breakdown.is_some() || state.package_ownership.is_some())
        && inner.height >= 4
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_space_lens_summary_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_insights_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "disk.tree_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected = state.disk_insights_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.disk_insights_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let content_w = list_area.width.saturating_sub(2) as usize;
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| state.hidden_space_insights.get(i))
        .map(|ins| {
            let guidance_tag = match classify_hidden_space_insight(ins) {
                HiddenSpaceInsightGuidance::Actionable(_) => {
                    (tr(lang, "tui.disk.clean"), palette.success)
                }
                HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {
                    (tr(lang, "tui.disk.review"), palette.info)
                }
                HiddenSpaceInsightGuidance::ManualOnly { .. } => {
                    (tr(lang, "tui.disk.manual"), palette.warning)
                }
            };
            let right = format!("{:>9}", format_bytes_for(lang, ins.size_bytes));
            let fixed = display_width(guidance_tag.0) + display_width(&right) + 3;
            let lbl = truncate_display(&ins.label, content_w.saturating_sub(fixed).max(8));
            let pad = content_w.saturating_sub(fixed + display_width(&lbl));
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", guidance_tag.0),
                    Style::default()
                        .fg(guidance_tag.1)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(lbl, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, Style::default().fg(palette.warning)),
            ]))
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        items,
        start,
        Some(selected),
        &mut state.disk_insights_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_insights_inspector(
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
            tr(lang, "disk.hidden_insights_title"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "disk.hidden_insights_title"))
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

    let mut lines: Vec<Line<'static>> = Vec::new();
    append_hidden_space_insights_lines(&mut lines, state, &palette);
    append_volume_space_breakdown_lines(&mut lines, state, &palette);
    crate::views::monitor::intel_triggers::append_disk_forecast_lines(&mut lines, state, &palette);
    crate::views::monitor::intel_triggers::append_storage_pools_lines(&mut lines, state, &palette);
    crate::views::monitor::intel_triggers::append_fleet_overview_lines(&mut lines, state, &palette);
    append_package_ownership_lines(&mut lines, state, &palette);
    append_disk_snapshots_lines(&mut lines, state, &palette);
    append_btrfs_compsize_lines(&mut lines, state, &palette);
    append_cloud_storage_lines(&mut lines, state, &palette);
    append_remote_ssh_lines(&mut lines, state, &palette);
    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_duplicates(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let is_compact = !state.last_layout_tier.shows_inspector();
    if is_compact {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_hygiene_pane(frame, area, state, true);
        } else {
            state.hygiene_body_area = Rect::default();
            render_dupes_pane(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    render_dupes_pane(frame, cols[0], state);
    render_hygiene_pane(frame, cols[1], state, false);
}

pub(super) fn render_dupes_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if state.media_dupe_mode {
        render_media_dupes_pane(frame, area, state);
        return;
    }
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_groups = state.duplicates_total_count();
    let matched_groups = state.filtered_duplicate_groups().len();

    // Precompute unselected copy counts per group so protected copy markers are clear
    let mut unselected_counts: HashMap<String, usize> = HashMap::new();
    let mut selected_counts: HashMap<String, usize> = HashMap::new();
    let mut sel_dupe_bytes = 0u64;
    if let Some(report) = &state.duplicates {
        for group in &report.groups {
            let mut unsel = 0usize;
            let mut sel = 0usize;
            for p in &group.paths {
                if state.selected_dupe_paths.contains(p) {
                    sel += 1;
                    sel_dupe_bytes = sel_dupe_bytes.saturating_add(group.file_size);
                } else {
                    unsel += 1;
                }
            }
            unselected_counts.insert(group.hash_hex.clone(), unsel);
            selected_counts.insert(group.hash_hex.clone(), sel);
        }
    }

    let rows = state.flattened_dupe_rows();
    let row_count = rows.len();
    let sel_dupe_count = state.selected_dupe_paths.len();
    let dup_title = if sel_dupe_count > 0 {
        format!(
            " {} ({matched_groups}) · {}: {sel_dupe_count} ({}) ",
            tr(state.language, "disk.duplicates"),
            tr(state.language, "cleaner.selected"),
            format_bytes_for(state.language, sel_dupe_bytes),
        )
    } else {
        format!(
            " {} ({matched_groups}) ",
            tr(state.language, "disk.duplicates")
        )
    };

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let dup_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(dup_title, palette.title_style())));
    let inner = dup_block.inner(area);
    frame.render_widget(dup_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = inner;
    if body_area.height >= 3 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let hint_line = Line::from(vec![
            Span::styled(
                "[f] ",
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_reflink"),
                palette.muted_style(),
            ),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[H] ",
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_hardlink"),
                palette.muted_style(),
            ),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[c] ",
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(tr(state.language, "key.trash"), palette.muted_style()),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[z] ",
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_extent"),
                palette.muted_style(),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(hint_line).style(palette.surface_style()),
            chunks[0],
        );
        body_area = chunks[1];
    }

    let list_area = if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched_groups,
            total_groups,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        body_area
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_dupes_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.dupes_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_dupes_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let list_items: Vec<ListItem<'_>> = rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|row| match row {
            DupeListRow::GroupHeader {
                hash_hex,
                file_size,
                copy_count,
                wasted_bytes,
                first_path,
                expanded,
            } => {
                let arrow = if expanded { g.expanded } else { g.collapsed };
                let short_hash: String = hash_hex.chars().take(10).collect();
                let sel_in_grp = selected_counts.get(&hash_hex).copied().unwrap_or(0);
                let mut spans = vec![
                    Span::styled(
                        format!("{arrow} [{short_hash}] "),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "{} x{copy_count} ({}) ",
                        format_bytes_for(state.language, file_size),
                        format_bytes_for(state.language, wasted_bytes)
                    )),
                ];
                if sel_in_grp > 0 {
                    spans.push(Span::styled(
                        format!("[{sel_in_grp} {}] ", tr(state.language, "disk.sel_short")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    first_path.display().to_string(),
                    palette.muted_style(),
                ));
                ListItem::new(Line::from(spans))
            }
            DupeListRow::FileCopy {
                hash_hex,
                path,
                copy_index,
                ..
            } => {
                let is_sel = state.selected_dupe_paths.contains(&path);
                let unsel_left = unselected_counts.get(&hash_hex).copied().unwrap_or(1);
                let is_protected_keep = !is_sel && (unsel_left <= 1 || copy_index == 0);
                let mut spans = vec![
                    Span::raw("  "),
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                ];
                if is_protected_keep {
                    spans.push(Span::styled(
                        format!("{} ", tr(state.language, "disk.dupe_keep_tag")),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    path.display().to_string(),
                    if is_sel {
                        Style::default().fg(palette.warning)
                    } else {
                        Style::default().fg(palette.fg)
                    },
                ));
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        list_items,
        start,
        Some(selected_idx),
        &mut state.disk_dupes_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn format_media_item_meta(
    item: &broomie_core::analyzer::MediaItem,
    lang: Language,
) -> String {
    let mut parts = Vec::new();
    if item.acoustic_fp.is_some() {
        parts.push(format!("[{}]", tr(lang, "tui.media.acoustic_badge")));
    }
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if item.is_lossless {
        parts.push("lossless".to_string());
    }
    if let Some(bitrate) = item.bitrate {
        parts.push(format!("{bitrate}kbps"));
    }
    if let Some(dur_ms) = item.duration_ms {
        parts.push(format!("{:.1}s", dur_ms as f64 / 1000.0));
    }
    parts.push(format_bytes_for(lang, item.size_bytes));
    parts.join(" · ")
}

pub(super) fn append_age_matrix_lines(
    lines: &mut Vec<Line<'static>>,
    age: &[AgeMatrixCell],
    lang: Language,
    palette: &ThemePalette,
) {
    if age.is_empty() {
        return;
    }
    let now = Utc::now();
    let now_months = now.year() * 12 + now.month() as i32;
    let mut b_lt_30d = (0u64, 0u64);
    let mut b_30_90d = (0u64, 0u64);
    let mut b_90_1y = (0u64, 0u64);
    let mut b_gt_1y = (0u64, 0u64);
    for cell in age {
        let cell_months = cell.year * 12 + cell.month as i32;
        let diff_months = now_months.saturating_sub(cell_months);
        let slot = if diff_months <= 1 {
            &mut b_lt_30d
        } else if diff_months <= 3 {
            &mut b_30_90d
        } else if diff_months <= 12 {
            &mut b_90_1y
        } else {
            &mut b_gt_1y
        };
        slot.0 = slot.0.saturating_add(cell.file_count);
        slot.1 = slot.1.saturating_add(cell.bytes);
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "tui.disk.age_matrix_title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    for (label, (count, bytes)) in [
        ("<30d", b_lt_30d),
        ("30–90d", b_30_90d),
        ("90d–1y", b_90_1y),
        (">1y", b_gt_1y),
    ] {
        lines.push(Line::from(format!(
            "  [{:<6}] {} ({})",
            label,
            format_bytes_for(lang, bytes),
            count
        )));
    }
}

pub(super) fn append_btrfs_compsize_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(rep) = &state.btrfs_compsize_report else {
        return;
    };
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr_fmt(
            state.language,
            "tui_m.disk_btrfs_compsize",
            &[("pct", &format!("{:.1}", rep.compression_ratio * 100.0))],
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(format!(
        "  {} -> {} ({})",
        format_bytes_for(state.language, rep.uncompressed_bytes),
        format_bytes_for(state.language, rep.disk_compressed_bytes),
        rep.target_path.display()
    )));
}

pub(super) fn render_media_dupes_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_groups = state.media_duplicates_total_count();
    let matched_groups = state.filtered_media_duplicate_groups().len();

    let mut unselected_counts: HashMap<String, usize> = HashMap::new();
    let mut selected_counts: HashMap<String, usize> = HashMap::new();
    let mut sel_bytes = 0u64;
    if let Some(report) = &state.media_duplicates {
        for group in &report.groups {
            let mut unsel = 0usize;
            let mut sel = 0usize;
            for item in &group.items {
                if state.media_selected.contains(&item.path) {
                    sel += 1;
                    sel_bytes = sel_bytes.saturating_add(item.size_bytes);
                } else {
                    unsel += 1;
                }
            }
            unselected_counts.insert(group.group_key.clone(), unsel);
            selected_counts.insert(group.group_key.clone(), sel);
        }
    }

    let mut diff_badges_by_key_path: HashMap<(String, std::path::PathBuf), Vec<String>> =
        HashMap::new();
    for group in state.paged_media_duplicate_groups() {
        let group_badges = compute_group_media_diff_badges(group);
        for (item, badges) in group.items.iter().zip(group_badges) {
            if !badges.is_empty() {
                let labels = badges.into_iter().map(|b| b.label().to_string()).collect();
                diff_badges_by_key_path
                    .insert((group.group_key.clone(), item.path.clone()), labels);
            }
        }
    }

    let total_pages = state.media_total_pages();
    let cur_page = state.media_page.min(total_pages.saturating_sub(1)) + 1;
    let rows = state.flattened_media_dupe_rows();
    let row_count = rows.len();
    let sel_count = state.media_selected.len();
    let dup_title = if sel_count > 0 {
        format!(
            " {} ({matched_groups}) · {} {cur_page}/{total_pages} · {}: {sel_count} ({}) ",
            tr(state.language, "disk.media_duplicates"),
            tr(state.language, "disk.media_page_label"),
            tr(state.language, "cleaner.selected"),
            format_bytes_for(state.language, sel_bytes),
        )
    } else {
        format!(
            " {} ({matched_groups}) · {} {cur_page}/{total_pages} ",
            tr(state.language, "disk.media_duplicates"),
            tr(state.language, "disk.media_page_label"),
        )
    };

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let dup_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(dup_title, palette.title_style())));
    let inner = dup_block.inner(area);
    frame.render_widget(dup_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = inner;
    if let Some(report) = &state.media_duplicates
        && body_area.height >= 2
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let mut stats_spans = vec![
            Span::styled(
                format!("IMG:{} ", report.scanned_images),
                Style::default().fg(palette.info),
            ),
            Span::styled(
                format!("AUD:{} ", report.scanned_audio),
                Style::default().fg(palette.accent_secondary),
            ),
            Span::styled(
                format!("VID:{} ", report.scanned_video),
                Style::default().fg(palette.muted_style().fg.unwrap_or(palette.fg_muted)),
            ),
            Span::styled("· ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {} {}",
                    tr(state.language, "disk.cache_hits_label"),
                    report.cache_hits,
                    tr(state.language, "disk.hits_unit"),
                ),
                Style::default().fg(palette.success),
            ),
        ];
        if report.video_skipped_no_ffmpeg {
            stats_spans.push(Span::styled(
                format!(" · {}", tr(state.language, "disk.video_skipped_no_ffmpeg")),
                palette.muted_style(),
            ));
        }
        let strategy_lbl = tr(
            state.language,
            crate::app::media_strategy_i18n_key(state.media_select_strategy),
        );
        stats_spans.push(Span::styled(
            format!(
                " · [a] {} ([A]: {strategy_lbl}) · [ / ] {cur_page}/{total_pages}",
                tr(state.language, "disk.media_select_similars")
            ),
            palette.muted_style(),
        ));
        frame.render_widget(Paragraph::new(Line::from(stats_spans)), chunks[0]);
        body_area = chunks[1];
    }

    let list_area = if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched_groups,
            total_groups,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        body_area
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_media_dupes_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.media_dupes_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected_idx = state.media_cursor.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_media_dupes_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let list_items: Vec<ListItem<'_>> = rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|row| match row {
            MediaDupeListRow::GroupHeader {
                group_key,
                kind,
                max_hamming_distance,
                item_count,
                wasted_bytes,
                expanded,
            } => {
                let arrow = if expanded { g.expanded } else { g.collapsed };
                let kind_tag = match kind {
                    MediaKind::Image => "IMG",
                    MediaKind::Audio => "AUD",
                    MediaKind::Video => "VID",
                };
                let sel_in_grp = selected_counts.get(&group_key).copied().unwrap_or(0);
                let mut spans = vec![
                    Span::styled(
                        format!("{arrow} [{kind_tag}] "),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("d≤{max_hamming_distance} "),
                        Style::default().fg(palette.accent_secondary),
                    ),
                    Span::raw(format!(
                        "x{item_count} ({}) ",
                        format_bytes_for(state.language, wasted_bytes)
                    )),
                ];
                if sel_in_grp > 0 {
                    spans.push(Span::styled(
                        format!("[{sel_in_grp} {}] ", tr(state.language, "disk.sel_short")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(group_key, palette.muted_style()));
                ListItem::new(Line::from(spans))
            }
            MediaDupeListRow::MediaFile { group_key, item } => {
                let is_sel = state.media_selected.contains(&item.path);
                let unsel_left = unselected_counts.get(&group_key).copied().unwrap_or(1);
                let is_protected_keep = !is_sel && (item.is_recommended_keep || unsel_left <= 1);
                let meta_summary = format_media_item_meta(&item, state.language);
                let mut spans = vec![
                    Span::raw("  "),
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                ];
                if is_protected_keep {
                    spans.push(Span::styled(
                        format!("{} ", tr(state.language, "disk.dupe_keep_tag")),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    format!("{meta_summary}  "),
                    palette.muted_style(),
                ));
                if let Some(badges) = diff_badges_by_key_path.get(&(group_key, item.path.clone())) {
                    for badge_lbl in badges {
                        spans.push(Span::styled(
                            format!("[{badge_lbl}] "),
                            Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ));
                    }
                }
                spans.push(Span::styled(
                    item.path.display().to_string(),
                    if is_sel {
                        Style::default().fg(palette.warning)
                    } else {
                        Style::default().fg(palette.fg)
                    },
                ));
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        list_items,
        start,
        Some(selected_idx),
        &mut state.disk_media_dupes_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_hygiene_pane(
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

    let sel_hyg = state.selected_hygiene_paths.len();
    let title = if compact_fullscreen {
        format!(
            " {} ({sel_hyg}) · {} ",
            tr(state.language, "disk.empty_broken"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else if sel_hyg > 0 {
        format!(
            " {} · {}: {sel_hyg} ",
            tr(state.language, "disk.empty_broken"),
            tr(state.language, "cleaner.selected")
        )
    } else {
        format!(" {} ", tr(state.language, "disk.empty_broken"))
    };

    let hyg_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let hyg_inner = hyg_block.inner(area);
    frame.render_widget(hyg_block, area);

    if hyg_inner.width == 0 || hyg_inner.height == 0 {
        state.hygiene_body_area = Rect::default();
        state.hygiene_row_map.clear();
        return;
    }

    let (empty_count, broken_count) = state
        .hygiene
        .as_ref()
        .map(|h| (h.empty_dirs.len(), h.broken_symlinks.len()))
        .unwrap_or((0, 0));
    let (broken_files_count, bad_ext_count) = state
        .broken_files
        .as_ref()
        .map(|b| (b.broken_files.len(), b.bad_extensions.len()))
        .unwrap_or((0, 0));

    let list_area = if state.broken_files.is_some() && hyg_inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(hyg_inner);
        let summary_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {empty_count}",
                    tr(state.language, "disk.empty_dirs_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {broken_count}",
                    tr(state.language, "disk.broken_links_label")
                ),
                Style::default().fg(palette.danger),
            ),
        ]);
        let deep_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {broken_files_count}",
                    tr(state.language, "disk.broken_files_label")
                ),
                Style::default().fg(palette.danger),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {bad_ext_count}",
                    tr(state.language, "disk.bad_exts_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled(
                tr(state.language, "tui.disk.x_clean_broken_bad"),
                palette.muted_style(),
            ),
        ]);
        frame.render_widget(Paragraph::new(summary_line), chunks[0]);
        frame.render_widget(Paragraph::new(deep_line), chunks[1]);
        chunks[2]
    } else if hyg_inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(hyg_inner);
        let summary_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {empty_count}",
                    tr(state.language, "disk.empty_dirs_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {broken_count}",
                    tr(state.language, "disk.broken_links_label")
                ),
                Style::default().fg(palette.danger),
            ),
        ]);
        frame.render_widget(Paragraph::new(summary_line), chunks[0]);
        chunks[1]
    } else {
        hyg_inner
    };

    let hygiene_entries = state.hygiene_entries();
    let broken_files = state.filtered_broken_files();
    let bad_exts = state.filtered_bad_extensions();
    let total_hyg = hygiene_entries.len() + broken_files.len() + bad_exts.len();

    if total_hyg == 0 {
        drop(hygiene_entries);
        drop(broken_files);
        drop(bad_exts);
        state.hygiene_body_area = Rect::default();
        state.hygiene_row_map.clear();
        state.hygiene_list_state.select(None);
        let empty_key = if state.broken_files.is_some() {
            "disk.broken_files_empty"
        } else {
            "disk.hygiene_empty"
        };
        frame.render_widget(
            Paragraph::new(tr(state.language, empty_key))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        let selected_idx = state.hygiene_selected.min(total_hyg - 1);
        let (start, end) = compute_viewport_window(
            Some(selected_idx),
            state.hygiene_list_state.offset(),
            list_area.height as usize,
            total_hyg,
        );
        let mut row_map: Vec<usize> = Vec::with_capacity(total_hyg * 2);
        let mut items: Vec<ListItem<'_>> = Vec::with_capacity(end.saturating_sub(start));
        let mut cur_idx = 0usize;

        for (is_broken, path) in hygiene_entries {
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let is_sel = state.selected_hygiene_paths.contains(path);
                let (tag, tag_color) = if is_broken {
                    (tr(state.language, "disk.broken_link_tag"), palette.danger)
                } else {
                    (tr(state.language, "disk.empty_dir_tag"), palette.warning)
                };
                items.push(ListItem::new(Line::from(vec![
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                    Span::styled(format!("{tag} "), Style::default().fg(tag_color)),
                    Span::styled(path.display().to_string(), Style::default().fg(palette.fg)),
                ])));
            }
            cur_idx += 1;
        }

        for entry in broken_files {
            row_map.push(cur_idx);
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let fmt_tag = entry.format.to_ascii_uppercase();
                let is_sel = state.selected_broken_paths.contains(&entry.path);
                items.push(ListItem::new(vec![
                    Line::from(vec![
                        checkbox_span_with(is_sel, false, state.icon_set, &palette),
                        Span::styled(
                            format!("{} ", tr(state.language, "disk.broken_file_tag")),
                            Style::default()
                                .fg(palette.danger)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("[{fmt_tag}] "),
                            Style::default().fg(palette.accent_secondary),
                        ),
                        Span::styled(
                            format!("{} ", format_bytes_for(state.language, entry.size_bytes)),
                            Style::default().fg(palette.info),
                        ),
                        Span::styled(
                            entry.path.display().to_string(),
                            Style::default().fg(palette.fg),
                        ),
                    ]),
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(entry.reason.clone(), palette.muted_style()),
                    ]),
                ]));
            }
            cur_idx += 1;
        }

        for entry in bad_exts {
            row_map.push(cur_idx);
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let is_sel = state.selected_broken_paths.contains(&entry.path);
                items.push(ListItem::new(vec![
                    Line::from(vec![
                        checkbox_span_with(is_sel, false, state.icon_set, &palette),
                        Span::styled(
                            format!("{} ", tr(state.language, "disk.bad_ext_tag")),
                            Style::default()
                                .fg(palette.warning)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(
                                "{} -> {} ({}) ",
                                entry.current_extension,
                                entry.detected_extension,
                                entry.detected_mime
                            ),
                            Style::default().fg(palette.info),
                        ),
                        Span::styled(
                            format_bytes_for(state.language, entry.size_bytes),
                            palette.muted_style(),
                        ),
                    ]),
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(
                            entry.path.display().to_string(),
                            Style::default().fg(palette.fg),
                        ),
                    ]),
                ]));
            }
            cur_idx += 1;
        }

        state.hygiene_body_area = list_area;
        state.hygiene_row_map = row_map;
        render_windowed_list(
            frame,
            list_area,
            items,
            start,
            Some(selected_idx),
            &mut state.hygiene_list_state,
            palette.highlight_style(),
            "▶ ",
        );
    }
}

pub(super) fn append_remote_ssh_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "[U] {} ({})",
            tr(lang, "homelab.ssh_analyze_title"),
            tr(lang, "homelab.ssh_scan_btn")
        ),
        palette.title_style(),
    )));
    lines.push(Line::from(Span::styled(
        format!("  {}", tr(lang, "homelab.ssh_readonly_note")),
        palette.muted_style(),
    )));
    if let Some(rep) = &state.remote_ssh_report {
        let user_part = rep
            .target
            .user
            .as_deref()
            .map(|u| format!("{u}@"))
            .unwrap_or_default();
        let port_part = rep.target.port.map(|p| format!(":{p}")).unwrap_or_default();
        lines.push(Line::from(Span::styled(
            tr_fmt(
                lang,
                "tui_m.ssh_entries_line",
                &[
                    ("user", &user_part),
                    ("host", &rep.target.host),
                    ("port", &port_part),
                    ("path", &rep.target.remote_path),
                    (
                        "entries",
                        &tr_plural_fmt(
                            lang,
                            "tui_p.count_entries",
                            usize::try_from(rep.entry_count).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                    ("bytes", &format_bytes_for(lang, rep.tree.size_bytes)),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }
}
