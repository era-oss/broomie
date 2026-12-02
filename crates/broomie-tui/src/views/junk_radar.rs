use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table};

use crate::app::{AppState, RadarSubView};
use crate::components::widgets::{format_bytes, format_rate, format_signed_bytes};
use crate::i18n::tr;

/// Renders `[7] Junk Radar`: Live Top Disk Writers + Historical Directory Growth + Audit History.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(area);

    let sub_tabs = [
        (RadarSubView::Writers, tr(state.language, "radar.writers")),
        (RadarSubView::Growth, tr(state.language, "radar.growth")),
        (RadarSubView::Audit, tr(state.language, "radar.audit")),
    ];
    let sub_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let sub_inner = sub_block.inner(rows[0]);
    let mut sub_spans = Vec::new();
    let mut cursor_x = sub_inner.x;
    state.subview_bar_areas.clear();
    for (idx, (sub, label)) in sub_tabs.into_iter().enumerate() {
        let text = format!(" {label} ");
        let w = text.chars().count() as u16;
        if cursor_x < sub_inner.right() && sub_inner.height > 0 {
            let vis_w = w.min(sub_inner.right().saturating_sub(cursor_x));
            if vis_w > 0 {
                state
                    .subview_bar_areas
                    .push((idx, Rect::new(cursor_x, sub_inner.y, vis_w, 1)));
            }
        }
        cursor_x = cursor_x.saturating_add(w + 2);
        let style = if sub == state.radar_subview {
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        sub_spans.push(Span::styled(text, style));
        sub_spans.push(Span::raw("  "));
    }
    if let Some(timer) = &state.radar_timer {
        sub_spans.push(Span::styled(
            format!(
                "  Timer: {} ({})",
                if timer.installed { "ON" } else { "OFF" },
                timer.backend
            ),
            palette.muted_style(),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(sub_spans)).block(sub_block),
        rows[0],
    );

    match state.radar_subview {
        RadarSubView::Writers => render_writers(frame, rows[1], state),
        RadarSubView::Growth => render_growth(frame, rows[1], state),
        RadarSubView::Audit => render_audit(frame, rows[1], state),
    }

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "radar.hint"),
            palette.muted_style(),
        ))),
        rows[2],
    );
}

fn render_writers(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "radar.writers")),
            palette.title_style(),
        )));

    if state.junk_report.is_none() {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.radar_writers_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new("No Junk Radar report loaded. Press [s] to generate.")
                .style(palette.muted_style()),
            inner,
        );
        return;
    }

    let writers = state.filtered_writers();
    let rows: Vec<Row<'_>> = writers
        .iter()
        .map(|w| {
            Row::new(vec![
                Cell::from(w.app_group.clone()),
                Cell::from(w.process_name.clone()),
                Cell::from(format_bytes(w.total_written_bytes)),
                Cell::from(format_rate(w.peak_rate_bytes_per_sec)),
                Cell::from(w.sample_count.to_string()),
            ])
        })
        .collect();

    let inner = block.inner(area);
    let mut table_state = std::mem::take(&mut state.radar_writers_table_state);
    if rows.is_empty() {
        state.list_body_area = Rect::default();
        table_state.select(None);
    } else {
        state.list_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        table_state.select(Some(state.radar_selected.min(rows.len() - 1)));
    }
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Percentage(28),
            Constraint::Length(14),
            Constraint::Length(16),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec!["Group", "Process", "Written", "Peak Rate", "Samples"])
            .style(palette.title_style()),
    )
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.radar_writers_table_state = table_state;
}

fn render_growth(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let total_txt = state
        .junk_report
        .as_ref()
        .map(|r| format_signed_bytes(r.total_growth_bytes))
        .unwrap_or_else(|| "—".to_string());
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} (Total: {total_txt}) ",
                tr(state.language, "radar.growth")
            ),
            palette.title_style(),
        )));

    if state.junk_report.is_none() {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.radar_growth_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new("No directory growth snapshots recorded yet."),
            inner,
        );
        return;
    }

    let growth = state.filtered_growth();
    let rows: Vec<Row<'_>> = growth
        .iter()
        .map(|g| {
            Row::new(vec![
                Cell::from(g.category.clone()),
                Cell::from(format_signed_bytes(g.delta_bytes)),
                Cell::from(format_bytes(g.baseline_bytes)),
                Cell::from(format_bytes(g.current_bytes)),
                Cell::from(g.dir_path.clone()),
            ])
        })
        .collect();

    let inner = block.inner(area);
    let mut table_state = std::mem::take(&mut state.radar_growth_table_state);
    if rows.is_empty() {
        state.list_body_area = Rect::default();
        table_state.select(None);
    } else {
        state.list_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        table_state.select(Some(state.radar_selected.min(rows.len() - 1)));
    }
    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec![
            "Category",
            "Delta",
            "Baseline",
            "Current",
            "Directory",
        ])
        .style(palette.title_style()),
    )
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.radar_growth_table_state = table_state;
}

fn render_audit(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let rows: Vec<Row<'_>> = state
        .filtered_audit_logs()
        .iter()
        .map(|log| {
            Row::new(vec![
                Cell::from(log.timestamp.format("%Y-%m-%d %H:%M").to_string()),
                Cell::from(log.cleaner_id.clone()),
                Cell::from(log.deletion_mode.clone()),
                Cell::from(log.outcome.clone()),
                Cell::from(format_bytes(log.size_bytes)),
                Cell::from(log.path.clone()),
            ])
        })
        .collect();
    let row_count = rows.len();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ({row_count}) ", tr(state.language, "radar.audit")),
            palette.title_style(),
        )));

    if row_count == 0 {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.radar_audit_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new("No audit records found yet.").style(palette.muted_style()),
            inner,
        );
        return;
    }

    let inner = block.inner(area);
    state.list_body_area = Rect::new(
        inner.x,
        inner.y.saturating_add(1),
        inner.width,
        inner.height.saturating_sub(1),
    );
    let selected_idx = state.radar_selected.min(row_count - 1);

    let mut table_state = std::mem::take(&mut state.radar_audit_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Min(18),
        ],
    )
    .header(
        Row::new(vec!["Time", "Cleaner", "Mode", "Outcome", "Size", "Path"])
            .style(palette.title_style()),
    )
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.radar_audit_table_state = table_state;
}
