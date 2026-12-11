use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, RadarSubView};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, format_rate_for, format_signed_bytes_for,
    fractional_bar, render_inline_search_bar, render_subview_strip, render_windowed_table,
};
use crate::i18n::{format_datetime, tr, tr_fmt, tr_plural_fmt};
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
    let on_lbl = tr(state.language, "tui.agents.on");
    let off_lbl = tr(state.language, "tui.agents.off");
    let right_badge = Some(match &state.radar_timer {
        Some(timer) if timer.installed => {
            let label = if term_w >= 115 {
                format!(" {timer_lbl}: {on_lbl} ({}) ", timer.backend)
            } else {
                format!(" {timer_lbl}: {on_lbl} ")
            };
            Span::styled(label, palette.pill_success_style())
        }
        Some(timer) => {
            let label = if term_w >= 115 {
                format!(" {timer_lbl}: {off_lbl} ({}) ", timer.backend)
            } else {
                format!(" {timer_lbl}: {off_lbl} ")
            };
            Span::styled(label, palette.muted_style())
        }
        None => Span::styled(format!(" {timer_lbl}: {off_lbl} "), palette.muted_style()),
    });

    let mut subview_areas = std::mem::take(&mut state.radar_subview_bar_areas);
    render_subview_strip(
        frame,
        rows[0],
        &sub_labels,
        active_idx,
        right_badge,
        &palette,
        &mut subview_areas,
    );
    state.radar_subview_bar_areas = subview_areas;

    let content_area = if rows[1].height >= 8 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(rows[1]);
        render_causal_forensics_banner(frame, split[0], state, &palette);
        split[1]
    } else {
        rows[1]
    };

    match state.radar_subview {
        RadarSubView::Writers => render_writers(frame, content_area, state),
        RadarSubView::Growth => render_growth(frame, content_area, state),
        RadarSubView::Audit => render_audit(frame, content_area, state),
        RadarSubView::Sentinel => render_sentinel(frame, content_area, state),
    }
}

fn render_causal_forensics_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let lang = state.language;
    let line = if let Some(graph) = &state.causal_forensics {
        let nodes_lbl = tr_plural_fmt(lang, "tui_p.count_nodes", graph.nodes.len(), &[]);
        let spikes_lbl = tr_plural_fmt(lang, "tui_p.count_spikes", graph.spikes.len(), &[]);
        let mut spans = vec![
            Span::styled(
                format!(" {} ", tr(lang, "forensics.tab_label")),
                palette.pill_accent_style(),
            ),
            Span::raw(format!(
                " {nodes_lbl} · {} ({spikes_lbl}) ",
                format_bytes_for(lang, graph.total_attributed_growth_bytes),
            )),
        ];
        if let Some(top_spike) = graph.spikes.first() {
            spans.push(Span::styled(
                format!("│ {} ", top_spike.explanation),
                Style::default().fg(palette.warning),
            ));
        }
        spans.push(Span::styled(
            format!(
                " [F] {} · [K] {}",
                tr(lang, "forensics.build_btn"),
                tr(lang, "tui_m.radar_remediate")
            ),
            palette.muted_style(),
        ));
        Line::from(spans)
    } else {
        Line::from(vec![
            Span::styled(
                format!(" {} ", tr(lang, "forensics.tab_label")),
                palette.muted_style(),
            ),
            Span::raw(format!(
                " {} · [F] {}",
                tr(lang, "forensics.empty"),
                tr(lang, "forensics.build_btn")
            )),
        ])
    };
    frame.render_widget(Paragraph::new(line).style(palette.surface_style()), area);
}

fn append_causal_forensics_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{} ([F] {} · [K] {})",
            tr(lang, "forensics.title"),
            tr(lang, "forensics.build_btn"),
            tr(lang, "tui_m.radar_remediate")
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    let Some(graph) = &state.causal_forensics else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "forensics.empty")),
            palette.muted_style(),
        )));
        return;
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!("  {}: ", tr(lang, "forensics.causal_graph_title")),
            palette.muted_style(),
        ),
        Span::raw(tr_fmt(
            lang,
            "tui_m.forensics_graph_summary",
            &[
                (
                    "nodes",
                    &tr_plural_fmt(lang, "tui_p.count_nodes", graph.nodes.len(), &[]),
                ),
                (
                    "edges",
                    &tr_plural_fmt(lang, "tui_p.count_edges", graph.edges.len(), &[]),
                ),
                (
                    "bytes",
                    &format_bytes_for(lang, graph.total_attributed_growth_bytes),
                ),
                ("hours", &graph.window_hours.to_string()),
            ],
        )),
    ]));
    lines.push(Line::from(Span::styled(
        format!("  {}:", tr(lang, "forensics.spike_timeline_title")),
        palette.muted_style(),
    )));
    if graph.spikes.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("    {}", tr(lang, "forensics.empty")),
            palette.muted_style(),
        )));
        return;
    }
    let selected = state
        .causal_spike_selected
        .min(graph.spikes.len().saturating_sub(1));
    for (idx, spike) in graph.spikes.iter().take(6).enumerate() {
        let marker = if idx == selected { "▶ " } else { "  • " };
        lines.push(Line::from(vec![
            Span::styled(marker.to_string(), Style::default().fg(palette.accent)),
            Span::styled(
                format!(
                    "[{} · {:.0}%] ",
                    format_bytes_for(lang, spike.spike_bytes),
                    spike.confidence * 100.0
                ),
                Style::default().fg(palette.warning),
            ),
            Span::raw(spike.explanation.clone()),
        ]));
        for rem in &spike.remediations {
            let (btn_lbl, rem_detail) = match rem {
                broomie_core::monitor::ForensicsRemediationAction::CleanCachePath {
                    label,
                    estimated_bytes,
                    path,
                } => (
                    tr(lang, "forensics.remediate_cache_btn"),
                    format!(
                        "{label} ({} · {})",
                        format_bytes_for(lang, *estimated_bytes),
                        path.display()
                    ),
                ),
                broomie_core::monitor::ForensicsRemediationAction::ReapOrphanMcp {
                    pid,
                    harness_id,
                    label,
                } => (
                    tr(lang, "forensics.remediate_orphan_btn"),
                    format!("{label} ({harness_id} PID {pid})"),
                ),
                broomie_core::monitor::ForensicsRemediationAction::PruneWorktree {
                    worktree_path,
                    branch,
                    label,
                } => (
                    tr(lang, "forensics.remediate_worktree_btn"),
                    format!(
                        "{label} ({}{})",
                        worktree_path.display(),
                        branch
                            .as_deref()
                            .map(|b| format!(" [{b}]"))
                            .unwrap_or_default()
                    ),
                ),
            };
            lines.push(Line::from(vec![
                Span::raw("      -> "),
                Span::styled(
                    format!("[{btn_lbl}] "),
                    Style::default().fg(palette.success),
                ),
                Span::styled(rem_detail, palette.muted_style()),
            ]));
        }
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

    if matched_count == 0 {
        drop(writers);
        state.list_body_area = Rect::default();
        state.radar_writers_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "radar.empty_report"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        return;
    }

    let list_body_rect = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(matched_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.radar_writers_table_state.offset(),
        list_body_rect.height as usize,
        matched_count,
    );
    let rows: Vec<Row<'_>> = writers[start..end]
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
                Span::raw(format_rate_for(state.language, w.peak_rate_bytes_per_sec)),
            ]);
            Row::new(vec![
                Cell::from(w.app_group.clone()),
                Cell::from(w.process_name.clone()),
                Cell::from(format_bytes_for(state.language, w.total_written_bytes)),
                Cell::from(rate_cell),
                Cell::from(w.sample_count.to_string()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(writers);
    state.list_body_area = list_body_rect;
    let mut table_state = std::mem::take(&mut state.radar_writers_table_state);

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
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut table_state,
    );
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
                    format_bytes_for(state.language, w.total_written_bytes),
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
                    format_rate_for(state.language, w.peak_rate_bytes_per_sec)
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
                Span::raw(format_datetime(state.language, report.since)),
            ]));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_generated")),
                    palette.muted_style(),
                ),
                Span::raw(format_datetime(state.language, report.generated_at)),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_report"),
            palette.muted_style(),
        )));
    }
    append_causal_forensics_lines(&mut lines, state, &palette);

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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
        .map(|r| format_signed_bytes_for(state.language, r.total_growth_bytes))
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

    let list_body_rect = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(matched_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.radar_growth_table_state.offset(),
        list_body_rect.height as usize,
        matched_count,
    );
    let rows: Vec<Row<'_>> = growth[start..end]
        .iter()
        .map(|g| {
            let delta_style = growth_delta_style(g.delta_bytes, &palette);
            Row::new(vec![
                Cell::from(g.category.clone()),
                Cell::from(Span::styled(
                    format_signed_bytes_for(state.language, g.delta_bytes),
                    delta_style,
                )),
                Cell::from(format_bytes_for(state.language, g.baseline_bytes)),
                Cell::from(format_bytes_for(state.language, g.current_bytes)),
                Cell::from(g.dir_path.clone()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(growth);
    state.list_body_area = list_body_rect;
    let mut table_state = std::mem::take(&mut state.radar_growth_table_state);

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
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut table_state,
    );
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
                Span::styled(
                    format_signed_bytes_for(state.language, g.delta_bytes),
                    delta_style,
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_baseline")),
                    palette.muted_style(),
                ),
                Span::raw(format_bytes_for(state.language, g.baseline_bytes)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.col_current")),
                    palette.muted_style(),
                ),
                Span::raw(format_bytes_for(state.language, g.current_bytes)),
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
                    format_datetime(state.language, g.baseline_at),
                    format_datetime(state.language, g.current_at)
                )),
            ]),
        ]);
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_growth"),
            palette.muted_style(),
        )));
    }
    append_causal_forensics_lines(&mut lines, state, &palette);

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let chain_badge = match &state.audit_chain_verification {
        Some(rep) if rep.valid => tr_fmt(
            state.language,
            "tui_m.audit.chain_valid",
            &[("count", &rep.verified_entries.to_string())],
        ),
        Some(rep) => tr_fmt(
            state.language,
            "tui_m.audit.chain_broken",
            &[(
                "id",
                &rep.first_broken_id
                    .map_or_else(|| "?".to_string(), |v| v.to_string()),
            )],
        ),
        None => tr(state.language, "tui_m.audit.verify_chain").to_string(),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) · [f] {} · [o] {} · [V] {chain_badge} · [X] {} ",
                tr(state.language, "radar.audit"),
                state.audit_mode_filter.label(state.language),
                state.audit_outcome_filter.label(state.language),
                tr(state.language, "tui_m.pm.rollback_btn"),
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

    let list_body_rect = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(row_count - 1);

    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.radar_audit_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );
    let rows: Vec<Row<'_>> = filtered[start..end]
        .iter()
        .map(|log| {
            let outcome_style = audit_outcome_style(&log.outcome, &palette);
            Row::new(vec![
                Cell::from(log.timestamp.format("%Y-%m-%d %H:%M").to_string()),
                Cell::from(log.cleaner_id.clone()),
                Cell::from(log.deletion_mode.clone()),
                Cell::from(Span::styled(log.outcome.clone(), outcome_style)),
                Cell::from(format_bytes_for(state.language, log.size_bytes)),
                Cell::from(log.path.clone()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);
    state.list_body_area = list_body_rect;
    let mut table_state = std::mem::take(&mut state.radar_audit_table_state);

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
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut table_state,
    );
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
                Span::raw(format_bytes_for(state.language, log.size_bytes)),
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
        if let Some(id) = log.id
            && let Some(snap) = state.audit_snapshot_refs.get(&id)
        {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        " {}: {:?} ({}) ",
                        tr(state.language, "tui_m.pm.policy_badge"),
                        snap.provider,
                        snap.id
                    ),
                    palette.pill_accent_style(),
                ),
                Span::styled(
                    format!(" [X] {}", tr(state.language, "tui_m.pm.rollback_btn")),
                    Style::default().fg(palette.info),
                ),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "radar.empty_audit"),
            palette.muted_style(),
        )));
    }

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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

    let list_body_rect = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.radar_sentinel_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );
    let ack_lbl = tr(state.language, "tui.radar.ack");
    let new_lbl = tr(state.language, "tui.radar.new");
    let rows: Vec<Row<'_>> = events[start..end]
        .iter()
        .map(|ev| {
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
                Cell::from(format_bytes_for(state.language, ev.remnant_bytes)),
                status_cell,
                Cell::from(ev.trigger_path.clone()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(events);
    state.list_body_area = list_body_rect;
    let mut table_state = std::mem::take(&mut state.radar_sentinel_table_state);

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
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut table_state,
    );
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
                    format!(
                        "{} ({})",
                        ev.remnant_count,
                        format_bytes_for(state.language, ev.remnant_bytes)
                    ),
                    Style::default().fg(palette.warning),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_timestamp")),
                    palette.muted_style(),
                ),
                Span::raw(format_datetime(state.language, ev.captured_at)),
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

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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
