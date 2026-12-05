use broomie_core::Language;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, RadarSubView};
use crate::components::widgets::{
    format_bytes, format_rate, format_signed_bytes, fractional_bar, render_inline_search_bar,
    render_scrollable_paragraph, render_subview_strip,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[7] Junk Radar`: 1-row borderless subview strip + Timer badge,
/// inline `/search`, fractional write-rate bars, semantic Growth/Audit coloring,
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

    let sub_labels = [
        tr(state.language, "radar.sub_writers"),
        tr(state.language, "radar.sub_growth"),
        tr(state.language, "radar.sub_audit"),
        tr(state.language, "key.sentinel"),
    ];
    let active_idx = match state.radar_subview {
        RadarSubView::Writers => 0,
        RadarSubView::Growth => 1,
        RadarSubView::Audit => 2,
        RadarSubView::Sentinel => 3,
    };

    let term_w = state.last_terminal_width.max(area.width);
    let timer_lbl = tr(state.language, "radar.timer_label");
    let right_badge = Some(match &state.radar_timer {
        Some(timer) if timer.installed => {
            let label = if term_w >= 115 {
                format!(" {timer_lbl}: ON ({}) ", timer.backend)
            } else {
                format!(" {timer_lbl}: ON ")
            };
            Span::styled(label, palette.pill_success_style())
        }
        Some(timer) => {
            let label = if term_w >= 115 {
                format!(" {timer_lbl}: OFF ({}) ", timer.backend)
            } else {
                format!(" {timer_lbl}: OFF ")
            };
            Span::styled(label, palette.muted_style())
        }
        None => Span::styled(format!(" {timer_lbl}: OFF "), palette.muted_style()),
    });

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

    match state.radar_subview {
        RadarSubView::Writers => render_writers(frame, rows[1], state),
        RadarSubView::Growth => render_growth(frame, rows[1], state),
        RadarSubView::Audit => render_audit(frame, rows[1], state),
        RadarSubView::Sentinel => render_sentinel(frame, rows[1], state),
    }
}

fn should_show_inspector(area: Rect, state: &AppState) -> (bool, bool) {
    let term_w = state.last_terminal_width.max(area.width);
    if term_w >= 136 {
        (true, false)
    } else if state.focus_pane == FocusPane::Inspector {
        if term_w >= 100 {
            (true, false)
        } else {
            (false, true)
        }
    } else {
        (false, false)
    }
}

fn render_writers(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_writers_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_writers_master(frame, cols[0], state);
        render_writers_inspector(frame, cols[1], state, false);
    } else {
        render_writers_master(frame, area, state);
    }
}

fn render_writers_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state
        .junk_report
        .as_ref()
        .map_or(0, |r| r.top_writers.len());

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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.writers")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    if state.junk_report.is_none() {
        state.list_body_area = Rect::default();
        state.radar_writers_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_report"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
        return;
    }

    let writers = state.filtered_writers();
    let matched_count = writers.len();
    let max_peak = writers
        .iter()
        .map(|w| w.peak_rate_bytes_per_sec)
        .fold(1.0_f64, f64::max);

    let bar_w = if inner.width < 68 { 6 } else { 10 };
    let rows: Vec<Row<'_>> = writers
        .iter()
        .map(|w| {
            let ratio = (w.peak_rate_bytes_per_sec / max_peak).clamp(0.0, 1.0);
            let bar = fractional_bar(ratio, bar_w, state.icon_set);
            let bar_color = if ratio >= 0.75 {
                palette.danger
            } else if ratio >= 0.4 {
                palette.warning
            } else {
                palette.info
            };
            let rate_cell = Line::from(vec![
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::raw(" "),
                Span::raw(format_rate(w.peak_rate_bytes_per_sec)),
            ]);
            Row::new(vec![
                Cell::from(w.app_group.clone()),
                Cell::from(w.process_name.clone()),
                Cell::from(format_bytes(w.total_written_bytes)),
                Cell::from(rate_cell),
                Cell::from(w.sample_count.to_string()),
            ])
        })
        .collect();

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    let mut table_state = std::mem::take(&mut state.radar_writers_table_state);
    if rows.is_empty() {
        state.list_body_area = Rect::default();
        table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_report"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        state.radar_writers_table_state = table_state;
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    table_state.select(Some(state.radar_selected.min(rows.len() - 1)));

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Min(14),
            Constraint::Length(12),
            Constraint::Length((bar_w + 13) as u16),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "radar.col_group"),
            tr(state.language, "radar.col_process"),
            tr(state.language, "radar.col_written"),
            tr(state.language, "radar.col_peak_rate"),
            tr(state.language, "radar.col_samples"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, table_area, &mut table_state);
    state.radar_writers_table_state = table_state;
}

fn render_writers_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.inspector_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let writers = state.filtered_writers();
    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    if let Some(w) = writers.get(state.radar_selected.min(writers.len().saturating_sub(1))) {
        let max_peak = writers
            .iter()
            .map(|x| x.peak_rate_bytes_per_sec)
            .fold(1.0_f64, f64::max);
        let ratio = (w.peak_rate_bytes_per_sec / max_peak).clamp(0.0, 1.0);
        lines.extend([
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_app_group")),
                    palette.muted_style(),
                ),
                Span::styled(
                    w.app_group.clone(),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_process")),
                    palette.muted_style(),
                ),
                Span::raw(w.process_name.clone()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_total_write")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format_bytes(w.total_written_bytes),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_peak_rate")),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{}  {}",
                    fractional_bar(ratio, 12, state.icon_set),
                    format_rate(w.peak_rate_bytes_per_sec)
                )),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_samples")),
                    palette.muted_style(),
                ),
                Span::raw(w.sample_count.to_string()),
            ]),
        ]);
        if let Some(report) = &state.junk_report {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_window_start")),
                    palette.muted_style(),
                ),
                Span::raw(report.since.format("%Y-%m-%d %H:%M UTC").to_string()),
            ]));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_generated")),
                    palette.muted_style(),
                ),
                Span::raw(report.generated_at.format("%Y-%m-%d %H:%M UTC").to_string()),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_report"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_growth(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_growth_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_growth_master(frame, cols[0], state);
        render_growth_inspector(frame, cols[1], state, false);
    } else {
        render_growth_master(frame, area, state);
    }
}

fn render_growth_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.junk_report.as_ref().map_or(0, |r| r.dir_growth.len());

    let total_txt = state
        .junk_report
        .as_ref()
        .map(|r| format_signed_bytes(r.total_growth_bytes))
        .unwrap_or_else(|| "—".to_string());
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
        .title(Line::from(Span::styled(
            format!(
                " {} ({}: {total_txt}) ",
                tr(state.language, "radar.growth"),
                tr(state.language, "radar.total_label")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    if state.junk_report.is_none() {
        state.list_body_area = Rect::default();
        state.radar_growth_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_growth"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
        return;
    }

    let growth = state.filtered_growth();
    let matched_count = growth.len();

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if growth.is_empty() {
        state.list_body_area = Rect::default();
        state.radar_growth_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_growth"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        return;
    }

    let rows: Vec<Row<'_>> = growth
        .iter()
        .map(|g| {
            let delta_style = growth_delta_style(g.delta_bytes, &palette);
            Row::new(vec![
                Cell::from(g.category.clone()),
                Cell::from(Span::styled(
                    format_signed_bytes(g.delta_bytes),
                    delta_style,
                )),
                Cell::from(format_bytes(g.baseline_bytes)),
                Cell::from(format_bytes(g.current_bytes)),
                Cell::from(g.dir_path.clone()),
            ])
        })
        .collect();

    let mut table_state = std::mem::take(&mut state.radar_growth_table_state);
    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    table_state.select(Some(state.radar_selected.min(rows.len() - 1)));

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Min(18),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "radar.col_category"),
            tr(state.language, "radar.col_delta"),
            tr(state.language, "radar.col_baseline"),
            tr(state.language, "radar.col_current"),
            tr(state.language, "radar.col_directory"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, table_area, &mut table_state);
    state.radar_growth_table_state = table_state;
}

fn render_growth_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.inspector_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let growth = state.filtered_growth();
    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    if let Some(g) = growth.get(state.radar_selected.min(growth.len().saturating_sub(1))) {
        let delta_style = growth_delta_style(g.delta_bytes, &palette);
        lines.extend([
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_category")),
                    palette.muted_style(),
                ),
                Span::styled(
                    g.category.clone(),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_delta")),
                    palette.muted_style(),
                ),
                Span::styled(format_signed_bytes(g.delta_bytes), delta_style),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_baseline")),
                    palette.muted_style(),
                ),
                Span::raw(format_bytes(g.baseline_bytes)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_current")),
                    palette.muted_style(),
                ),
                Span::raw(format_bytes(g.current_bytes)),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                format!("{}:", tr(state.language, "radar.col_directory")),
                palette.title_style(),
            )),
            Line::from(g.dir_path.clone()),
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_captured")),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{} → {}",
                    g.baseline_at.format("%Y-%m-%d %H:%M"),
                    g.current_at.format("%Y-%m-%d %H:%M")
                )),
            ]),
        ]);
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_growth"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_audit(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_audit_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_audit_master(frame, cols[0], state);
        render_audit_inspector(frame, cols[1], state, false);
    } else {
        render_audit_master(frame, area, state);
    }
}

fn render_audit_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.audit_logs.len();
    let filtered = state.filtered_audit_logs();
    let row_count = filtered.len();

    let rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|log| {
            let outcome_style = audit_outcome_style(&log.outcome, &palette);
            Row::new(vec![
                Cell::from(log.timestamp.format("%Y-%m-%d %H:%M").to_string()),
                Cell::from(log.cleaner_id.clone()),
                Cell::from(log.deletion_mode.clone()),
                Cell::from(Span::styled(log.outcome.clone(), outcome_style)),
                Cell::from(format_bytes(log.size_bytes)),
                Cell::from(log.path.clone()),
            ])
        })
        .collect();
    drop(filtered);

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
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) · [f] {} · [o] {} ",
                tr(state.language, "radar.audit"),
                state.audit_mode_filter.label(state.language),
                state.audit_outcome_filter.label(state.language)
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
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
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.radar_audit_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_audit"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(row_count - 1);

    let mut table_state = std::mem::take(&mut state.radar_audit_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(15),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "radar.col_time"),
            tr(state.language, "radar.col_cleaner"),
            tr(state.language, "radar.col_mode"),
            tr(state.language, "radar.col_outcome"),
            tr(state.language, "radar.col_size"),
            tr(state.language, "radar.col_path"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, table_area, &mut table_state);
    state.radar_audit_table_state = table_state;
}

fn render_audit_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.inspector_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let logs = state.filtered_audit_logs();
    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    if let Some(log) = logs.get(state.radar_selected.min(logs.len().saturating_sub(1))) {
        let outcome_style = audit_outcome_style(&log.outcome, &palette);
        lines.extend([
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_outcome")),
                    palette.muted_style(),
                ),
                Span::styled(log.outcome.clone(), outcome_style),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_cleaner")),
                    palette.muted_style(),
                ),
                Span::styled(log.cleaner_id.clone(), Style::default().fg(palette.accent)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_mode")),
                    palette.muted_style(),
                ),
                Span::raw(log.deletion_mode.clone()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_risk")),
                    palette.muted_style(),
                ),
                Span::raw(log.risk_level.clone()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_size")),
                    palette.muted_style(),
                ),
                Span::raw(format_bytes(log.size_bytes)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_timestamp")),
                    palette.muted_style(),
                ),
                Span::raw(log.timestamp.to_rfc3339()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_session")),
                    palette.muted_style(),
                ),
                Span::raw(log.session_id.clone()),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                format!("{}:", tr(state.language, "radar.field_full_path")),
                palette.title_style(),
            )),
            Line::from(log.path.clone()),
        ]);
        if let Some(err) = &log.error_msg
            && !err.trim().is_empty()
        {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "radar.field_error")),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(Span::styled(
                err.clone(),
                Style::default().fg(palette.danger),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_audit"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_sentinel(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_sentinel_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_sentinel_master(frame, cols[0], state);
        render_sentinel_inspector(frame, cols[1], state, false);
    } else {
        render_sentinel_master(frame, area, state);
    }
}

fn render_sentinel_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.sentinel_events.len();
    let events = state.filtered_sentinel_events();
    let row_count = events.len();

    let rows: Vec<Row<'_>> = events
        .iter()
        .map(|ev| {
            let (ack_lbl, new_lbl) = match state.language {
                Language::En => ("Ack", "New"),
                Language::Vi => ("Đã xem", "Mới"),
            };
            let status_cell = if ev.acknowledged {
                Cell::from(Span::styled(ack_lbl, palette.muted_style()))
            } else {
                Cell::from(Span::styled(
                    new_lbl,
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ))
            };
            Row::new(vec![
                Cell::from(ev.app_name.clone()),
                Cell::from(ev.remnant_count.to_string()),
                Cell::from(format_bytes(ev.remnant_bytes)),
                status_cell,
                Cell::from(ev.trigger_path.clone()),
            ])
        })
        .collect();
    drop(events);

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
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) ",
                tr(state.language, "tools.sentinel_title")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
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
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.radar_sentinel_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "tools.sentinel_events_empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(row_count - 1);
    let mut table_state = std::mem::take(&mut state.radar_sentinel_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(9),
            Constraint::Length(11),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "tools.col_app"),
            tr(state.language, "tools.sentinel_remnants_unit"),
            tr(state.language, "radar.col_size"),
            tr(state.language, "tools.col_state"),
            tr(state.language, "radar.col_path"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, table_area, &mut table_state);
    state.radar_sentinel_table_state = table_state;
}

fn render_sentinel_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.inspector_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    lines.push(Line::from(Span::styled(
        format!(" {} ", tr(state.language, "tools.sentinel_readonly")),
        palette.pill_secondary_style(),
    )));
    if let Some(status) = &state.sentinel_status {
        let (status_lbl, status_style) = if status.service_installed {
            (
                tr(state.language, "tools.sentinel_installed"),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            (
                tr(state.language, "tools.sentinel_off"),
                palette.muted_style(),
            )
        };
        lines.push(Line::from(vec![
            Span::styled(format!("[{status_lbl}] "), status_style),
            Span::styled(status.backend.clone(), Style::default().fg(palette.accent)),
        ]));
        lines.push(Line::from(Span::styled(
            format!(
                "{} {}",
                status.watch_paths.len(),
                tr(state.language, "tools.sentinel_watched")
            ),
            palette.muted_style(),
        )));
    }
    lines.push(Line::from(Span::styled(
        tr(state.language, "tools.sentinel_toggle_hint"),
        Style::default().fg(palette.info),
    )));
    lines.push(Line::from(""));

    let events = state.filtered_sentinel_events();
    if let Some(ev) = events.get(state.radar_selected.min(events.len().saturating_sub(1))) {
        lines.extend([
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.col_app")),
                    palette.muted_style(),
                ),
                Span::styled(
                    ev.app_name.clone(),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.sentinel_remnants_unit")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!("{} ({})", ev.remnant_count, format_bytes(ev.remnant_bytes)),
                    Style::default().fg(palette.warning),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_timestamp")),
                    palette.muted_style(),
                ),
                Span::raw(ev.captured_at.format("%Y-%m-%d %H:%M UTC").to_string()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_full_path")),
                    palette.muted_style(),
                ),
                Span::raw(ev.trigger_path.clone()),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                format!(
                    "[x / c / Enter] {}",
                    tr(state.language, "apps.sentinel_clean_leftovers")
                ),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            )),
        ]);
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "tools.sentinel_events_empty"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn growth_delta_style(delta_bytes: i64, palette: &ThemePalette) -> Style {
    const FIFTY_MIB: i64 = 50 * 1024 * 1024;
    if delta_bytes >= FIFTY_MIB {
        Style::default()
            .fg(palette.danger)
            .add_modifier(Modifier::BOLD)
    } else if delta_bytes > 0 {
        Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD)
    } else if delta_bytes < 0 {
        Style::default().fg(palette.success)
    } else {
        Style::default().fg(palette.fg_muted)
    }
}

fn audit_outcome_style(outcome: &str, palette: &ThemePalette) -> Style {
    match outcome {
        "Deleted" | "Trashed" => Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
        "Skipped" => Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD),
        "Failed" => Style::default()
            .fg(palette.danger)
            .add_modifier(Modifier::BOLD),
        "DryRun" => Style::default()
            .fg(palette.info)
            .add_modifier(Modifier::BOLD),
        _ => Style::default().fg(palette.fg),
    }
}
