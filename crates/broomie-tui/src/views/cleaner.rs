use broomie_core::cleaners::privacy::OsTraceKind;
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory};
use broomie_core::platform::CloudProvider;
use broomie_core::{DeletionMode, Language, verify_cleanup_plan};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

use crate::app::{AppState, CleanerSubView, FocusPane};
use crate::components::widgets::{
    checkbox_span_with, display_width, format_bytes, format_category_label,
    format_elevation_tool_label, format_method_label, fractional_bar, glyphs,
    render_inline_search_bar, render_scrollable_paragraph, render_subview_strip, risk_badge,
    truncate_display,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[2] Cleaner`: 1-row subview strip (`Items` / `OS Traces`), grouped category list
/// with subtotals, NIST SP 800-88 Rev. 2 shred warning when Shred mode is active, Verified Plan
/// preview, and responsive scrollable Inspector.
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

    let sub_labels = [
        tr(state.language, "cleaner.items_title"),
        tr(state.language, "privacy.os_traces"),
    ];
    let active_idx = match state.cleaner_subview {
        CleanerSubView::Items => 0,
        CleanerSubView::OsTraces => 1,
    };
    let right_badge = if state.cleaner_deletion_mode == DeletionMode::Shred {
        Some(Span::styled(
            format!(" [m] {} ", tr(state.language, "delete_mode.shred")),
            palette.pill_danger_style(),
        ))
    } else if state.last_cleanup_plan.is_some() {
        Some(Span::styled(
            format!(" {} ", tr(state.language, "plan.verify_sha256")),
            palette.pill_success_style(),
        ))
    } else {
        None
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
    }
}

fn render_list_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.cleaner_total_count();

    let (items_len, sel_count, sel_bytes, max_size, grouped_rows, row_map, item_to_row) = {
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

        let inner_w = area.width.saturating_sub(2) as usize;
        let content_w = inner_w.saturating_sub(2); // highlight_symbol "▶ "

        let mut list_items = Vec::new();
        let mut row_map: Vec<Option<usize>> = Vec::new();
        let mut item_to_row: Vec<usize> = vec![0; items_len];

        let categories = [
            CleanerCategory::System,
            CleanerCategory::Browser,
            CleanerCategory::App,
            CleanerCategory::Privacy,
        ];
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
            let header_text = format!(
                " {} {} — {} {} • {}",
                g.expanded,
                format_category_label(cat, state.language),
                slice.len(),
                tr(state.language, "dash.items"),
                format_bytes(cat_bytes),
            );
            list_items.push(ListItem::new(Line::from(Span::styled(
                truncate_display(&header_text, inner_w),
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
                list_items.push(build_cleaner_row(
                    item, max_size, content_w, state, &palette,
                ));
            }
        }

        (
            items_len,
            sel_count,
            sel_bytes,
            max_size,
            list_items,
            row_map,
            item_to_row,
        )
    };
    let _ = max_size;
    state.cleaner_row_map = row_map;

    let title = format!(
        " {} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "cleaner.items_title"),
        tr(state.language, "cleaner.selected"),
        format_bytes(sel_bytes),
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

    let mut body_area = if searching && inner.height >= 2 {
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
                    " {} ({} {}) · {} placeholders",
                    format_bytes(cs.total_hydrated_bytes),
                    cs.total_hydrated_files,
                    tr(state.language, "cleaner.files"),
                    cs.total_dataless_placeholders,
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

    if items_len == 0 {
        state.list_body_area = Rect::default();
        state.cleaner_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        state.list_body_area = list_area;
        let selected_idx = state.cleaner_selected.min(items_len - 1);
        let visual_row = item_to_row.get(selected_idx).copied().unwrap_or(0);
        let mut list_state = std::mem::take(&mut state.cleaner_list_state);
        list_state.select(Some(visual_row));
        let list = List::new(grouped_rows)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, list_area, &mut list_state);
        state.cleaner_list_state = list_state;
    }
}

fn build_cleaner_row(
    item: &CleanItem,
    max_size: u64,
    content_w: usize,
    state: &AppState,
    palette: &ThemePalette,
) -> ListItem<'static> {
    let is_sel = state.selected_item_ids.contains(&item.id);
    let is_locked = item.requires_elevation.is_some();
    let check_span = checkbox_span_with(is_sel, is_locked, state.icon_set, palette);
    let risk = risk_badge(item.risk, palette);
    let risk_w = risk.width();
    let risk_pad = 10usize.saturating_sub(risk_w);

    let bar_w = if content_w >= 66 {
        8usize
    } else if content_w >= 52 {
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
    let right_w = 1 + display_width(&size_str) + if bar_w > 0 { 1 + bar_w } else { 0 };

    let active_tag_w = if !item.active_pids.is_empty() { 4 } else { 0 };
    let fixed_left_w = check_span.width() + 10 + 1 + active_tag_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_display(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + display_width(&label_trim) + right_w);

    let mut spans = vec![check_span, risk, Span::raw(" ".repeat(risk_pad + 1))];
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

    let items = state.cleaner_items();
    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(item) = items
        .get(state.cleaner_selected.min(items.len().saturating_sub(1)))
        .copied()
    {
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
                        "{} ({} {}: {})",
                        format_bytes(item.size_bytes),
                        item.file_count,
                        tr(state.language, "cleaner.files"),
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
                risk_badge(item.risk, &palette),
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
    append_cleanup_plan_inspector(&mut lines, state, &palette);
    append_cloud_storage_inspector(&mut lines, state, &palette);
    append_browser_domains_inspector(&mut lines, state, &palette);

    let max_scroll = render_scrollable_paragraph(
        frame,
        preview_inner,
        lines,
        &mut state.inspector_scroll,
        None,
    );
    state.inspector_max_scroll = Some(max_scroll);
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
        format!(
            "{} — NIST SP 800-88 Rev. 2",
            tr(state.language, "delete_mode.shred")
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
        let fs = vol.filesystem.as_deref().unwrap_or("unknown");
        let media = match vol.is_ssd {
            Some(true) => "SSD/NVMe",
            Some(false) => "HDD",
            None => "unknown",
        };
        lines.push(Line::from(format!(
            "Volume: fs={fs}, media={media}, CoW={}",
            vol.is_cow_fs
        )));
        lines.push(Line::from(vol.nist_guidance.clone()));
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
        format_bytes(plan.selected_bytes),
    )));
}

fn format_os_trace_kind(kind: OsTraceKind) -> &'static str {
    match kind {
        OsTraceKind::RecentFilesXbel => "Recent Files (XBEL)",
        OsTraceKind::MacOsRecentItems => "macOS Recent Items",
        OsTraceKind::WindowsJumpLists => "Windows Jump Lists",
        OsTraceKind::WindowsRecentDocs => "Windows Recent Docs",
        OsTraceKind::ShellHistoryAuditNote => "Shell History (Audit Only)",
    }
}

fn render_os_traces_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let traces = state.filtered_os_traces();
    let total_bytes: u64 = traces
        .iter()
        .fold(0u64, |acc, t| acc.saturating_add(t.size_bytes));
    let title = format!(
        " {} ({}) · {} ",
        tr(state.language, "privacy.os_traces"),
        traces.len(),
        format_bytes(total_bytes),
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

    if traces.is_empty() {
        state.list_body_area = Rect::default();
        state.cleaner_os_traces_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = traces
        .iter()
        .map(|t| {
            let is_sel = state.selected_os_trace_ids.contains(&t.id);
            let check = checkbox_span_with(is_sel, !t.safe_to_clean, state.icon_set, &palette);
            let tag = if t.safe_to_clean {
                Span::styled("[Safe] ", Style::default().fg(palette.success))
            } else {
                Span::styled("[Audit] ", Style::default().fg(palette.warning))
            };
            ListItem::new(Line::from(vec![
                check,
                tag,
                Span::styled(format!("{} ", t.name), Style::default().fg(palette.fg)),
                Span::styled(format_bytes(t.size_bytes), palette.muted_style()),
            ]))
        })
        .collect();

    state.list_body_area = inner;
    let sel = state.os_trace_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.cleaner_os_traces_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut list_state);
    state.cleaner_os_traces_list_state = list_state;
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

    let lines = vec![
        Line::from(Span::styled(t.name.clone(), palette.title_style())),
        Line::from(format!("Kind: {}", format_os_trace_kind(t.kind))),
        Line::from(format!("Path: {}", t.path.display())),
        Line::from(format!("Size: {}", format_bytes(t.size_bytes))),
        Line::from(format!("Safe to clean: {}", t.safe_to_clean)),
        Line::from(format!("Note: {}", t.note)),
    ];

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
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
                "{} ({} {}) · {} placeholders",
                format_bytes(cs.total_hydrated_bytes),
                cs.total_hydrated_files,
                tr(state.language, "cleaner.files"),
                cs.total_dataless_placeholders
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
            CloudProvider::Other => "Cloud Storage",
        };
        lines.push(Line::from(vec![
            Span::styled("  • ", palette.muted_style()),
            Span::styled(format!("{name}: "), Style::default().fg(palette.fg)),
            Span::styled(
                format!(
                    "{} ({} files, {} placeholders)",
                    format_bytes(p.hydrated_bytes),
                    p.hydrated_files,
                    p.dataless_placeholders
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
                    "{} ({} cookies)",
                    format_bytes(entry.total_bytes),
                    entry.cookie_count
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
        let more_lbl = match state.language {
            Language::En => "more",
            Language::Vi => "mục nữa",
        };
        lines.push(Line::from(Span::styled(
            format!("  +{} {more_lbl}", state.browser_domains.len() - 6),
            palette.muted_style(),
        )));
    }
}
