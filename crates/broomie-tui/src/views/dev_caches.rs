use broomie_core::cleaners::{CleanItem, CleanerCategory, ProjectActivityStatus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

use crate::app::{AppState, FocusPane};
use crate::components::widgets::{
    activity_badge, checkbox_span_with, format_bytes, format_category_label,
    format_elevation_tool_label, format_method_label, fractional_bar, glyphs,
    render_inline_search_bar, render_scrollable_paragraph, risk_badge,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[3] Dev Caches`: Global Toolchains & AI Caches grouped separately from
/// `$HOME` Project Build Artifacts, with inline `/search`, fractional size bars,
/// and auto-open (`>=136` cols) / toggleable (`w`) Inspector pane.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let term_w = state.last_terminal_width.max(area.width);
    if term_w >= 136 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_list_pane(frame, cols[0], state);
        render_inspector_pane(frame, cols[1], state, false);
    } else if state.focus_pane == FocusPane::Inspector {
        if term_w >= 100 {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
                .split(area);
            render_list_pane(frame, cols[0], state);
            render_inspector_pane(frame, cols[1], state, false);
        } else {
            state.list_body_area = Rect::default();
            render_inspector_pane(frame, area, state, true);
        }
    } else {
        render_list_pane(frame, area, state);
    }
}

fn render_list_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.dev_total_count();

    let (items_len, sel_count, sel_bytes, list_items, row_map, item_to_row) = {
        let items = state.dev_items();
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

        let inner_w = area.width.saturating_sub(2) as usize;
        let content_w = inner_w.saturating_sub(2); // highlight_symbol "▶ "

        let mut list_items = Vec::new();
        let mut row_map: Vec<Option<usize>> = Vec::new();
        let mut item_to_row: Vec<usize> = vec![0; items_len];

        let global_end = items
            .iter()
            .take_while(|i| {
                matches!(
                    i.category,
                    CleanerCategory::DevGlobal | CleanerCategory::AiAgent
                )
            })
            .count();

        let groups = [
            (tr(state.language, "dev.global"), 0usize, global_end),
            (tr(state.language, "dev.projects"), global_end, items_len),
        ];

        for (group_title, start, end) in groups {
            if end <= start {
                continue;
            }
            let slice = &items[start..end];
            let group_bytes: u64 = slice
                .iter()
                .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
            let header_text = format!(
                " {} {} — {} {} • {}",
                g.expanded,
                group_title,
                slice.len(),
                tr(state.language, "dash.items"),
                format_bytes(group_bytes),
            );
            list_items.push(ListItem::new(Line::from(Span::styled(
                truncate_chars(&header_text, inner_w),
                Style::default()
                    .fg(palette.accent_secondary)
                    .bg(palette.surface)
                    .add_modifier(Modifier::BOLD),
            ))));
            row_map.push(None);

            for (local_idx, item) in slice.iter().enumerate() {
                let item_idx = start + local_idx;
                item_to_row[item_idx] = list_items.len();
                row_map.push(Some(item_idx));
                list_items.push(build_dev_row(item, max_size, content_w, state, &palette));
            }
        }

        (
            items_len,
            sel_count,
            sel_bytes,
            list_items,
            row_map,
            item_to_row,
        )
    };
    state.dev_row_map = row_map;

    let title = format!(
        " {} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "dev.title"),
        tr(state.language, "cleaner.selected"),
        format_bytes(sel_bytes),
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

    let list_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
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
        chunks[1]
    } else {
        inner
    };

    if items_len == 0 {
        state.list_body_area = Rect::default();
        state.dev_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        state.list_body_area = list_area;
        let selected_idx = state.dev_selected.min(items_len - 1);
        let visual_row = item_to_row.get(selected_idx).copied().unwrap_or(0);
        let mut list_state = std::mem::take(&mut state.dev_list_state);
        list_state.select(Some(visual_row));
        let list = List::new(list_items)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, list_area, &mut list_state);
        state.dev_list_state = list_state;
    }
}

fn build_dev_row(
    item: &CleanItem,
    max_size: u64,
    content_w: usize,
    state: &AppState,
    palette: &ThemePalette,
) -> ListItem<'static> {
    let is_sel = state.selected_item_ids.contains(&item.id);
    let is_locked = item.requires_elevation.is_some();
    let check_span = checkbox_span_with(is_sel, is_locked, state.icon_set, palette);
    let act_badge = activity_badge(item.activity.as_ref(), state.language, palette);
    let act_w = act_badge.width();
    let act_col_w = 14usize.max(act_w);
    let act_pad = act_col_w.saturating_sub(act_w);

    let show_risk = content_w >= 88;
    let risk_span = if show_risk {
        Some(risk_badge(item.risk, palette))
    } else {
        None
    };
    let risk_col_w = if show_risk { 11 } else { 0 };

    let bar_w = if content_w >= 78 {
        8usize
    } else if content_w >= 64 {
        5usize
    } else {
        0usize
    };
    let size_str = format!("{:>9}", format_bytes(item.size_bytes));
    let ratio = if max_size > 0 {
        (item.size_bytes as f64 / max_size as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bar_str = fractional_bar(ratio, bar_w, state.icon_set);
    let right_w = 1 + size_str.chars().count() + if bar_w > 0 { 1 + bar_w } else { 0 };

    let fixed_left_w = check_span.width() + act_col_w + 1 + risk_col_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_chars(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + label_trim.chars().count() + right_w);

    let mut spans = vec![check_span, act_badge, Span::raw(" ".repeat(act_pad + 1))];
    if let Some(risk) = risk_span {
        let rw = risk.width();
        spans.push(risk);
        spans.push(Span::raw(" ".repeat(11usize.saturating_sub(rw))));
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
            tr(state.language, "dev.inspector_title"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "dev.inspector_title"))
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

    let items = state.dev_items();
    let Some(item) = items
        .get(state.dev_selected.min(items.len().saturating_sub(1)))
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

    let mut lines = vec![
        Line::from(vec![
            Span::styled("ID: ", palette.muted_style()),
            Span::raw(item.id.clone()),
        ]),
        Line::from(vec![
            Span::styled("Cleaner ID: ", palette.muted_style()),
            Span::styled(item.cleaner_id.clone(), Style::default().fg(palette.info)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.category")),
                palette.muted_style(),
            ),
            Span::styled(
                format_category_label(item.category, state.language),
                Style::default().fg(palette.accent_secondary),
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
                    "{} ({} {})",
                    format_bytes(item.size_bytes),
                    item.file_count,
                    tr(state.language, "cleaner.files")
                ),
                Style::default().fg(palette.warning),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.risk")),
                palette.muted_style(),
            ),
            risk_badge(item.risk, &palette),
            Span::raw("  "),
            activity_badge(item.activity.as_ref(), state.language, &palette),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.method")),
                palette.muted_style(),
            ),
            Span::raw(format_method_label(&item.method, state.language)),
        ]),
    ];

    if let Some(activity) = &item.activity {
        match activity {
            ProjectActivityStatus::Stale { idle_days }
            | ProjectActivityStatus::Recent { idle_days } => {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "dev.idle_days")),
                        palette.muted_style(),
                    ),
                    Span::raw(format!("{idle_days}d")),
                ]));
            }
            ProjectActivityStatus::Active { pids } => {
                let pid_str = pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: PIDs {pid_str}",
                        tr(state.language, "cleaner.active_guard")
                    ),
                    Style::default().fg(palette.danger),
                )));
            }
        }
    }

    if !item.active_pids.is_empty() {
        let pid_str = item
            .active_pids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: PIDs {pid_str}",
                tr(state.language, "cleaner.active_guard")
            ),
            Style::default().fg(palette.danger),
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

    if let Some(notes) = &item.notes {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.notes")),
                palette.muted_style(),
            ),
            Span::raw(notes.clone()),
        ]));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}
