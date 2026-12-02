use broomie_core::DiagnosticLevel;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, LogFilter};
use crate::i18n::tr;

/// Renders `[9] Logs`: live diagnostic/error log viewer, filter bar, detail inspector, and bug report copy.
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

    // Top summary + filter pills + log file path bar
    let counts = state.diagnostic_counts();
    let bar_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let bar_inner = bar_block.inner(rows[0]);

    let mut spans = vec![
        Span::styled(
            format!(" Errors: {} ", counts.errors),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("|", palette.muted_style()),
        Span::styled(
            format!(" Warnings: {} ", counts.warnings),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("|", palette.muted_style()),
        Span::styled(
            format!(" Info: {} ", counts.infos),
            Style::default().fg(palette.info),
        ),
        Span::styled("  ", palette.muted_style()),
    ];

    let mut cursor_x = bar_inner.x.saturating_add(
        spans
            .iter()
            .map(|s| s.content.chars().count() as u16)
            .sum::<u16>(),
    );
    state.subview_bar_areas.clear();

    let filters = [
        (
            LogFilter::All,
            format!("[{}]", tr(state.language, "logs.filter_all")),
        ),
        (
            LogFilter::Errors,
            format!("[{}]", tr(state.language, "logs.filter_errors")),
        ),
        (
            LogFilter::Warnings,
            format!("[{}]", tr(state.language, "logs.filter_warnings")),
        ),
    ];

    for (idx, (filter, label)) in filters.into_iter().enumerate() {
        let w = label.chars().count() as u16;
        if cursor_x < bar_inner.right() && bar_inner.height > 0 {
            let vis_w = w.min(bar_inner.right().saturating_sub(cursor_x));
            if vis_w > 0 {
                state
                    .subview_bar_areas
                    .push((idx, Rect::new(cursor_x, bar_inner.y, vis_w, 1)));
            }
        }
        cursor_x = cursor_x.saturating_add(w + 1);
        let style = if filter == state.log_filter {
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        spans.push(Span::styled(label, style));
        spans.push(Span::raw(" "));
    }

    let log_path = state.paths.broomie_log_file();
    spans.push(Span::styled(
        format!("  {}", log_path.display()),
        palette.muted_style(),
    ));

    frame.render_widget(Paragraph::new(Line::from(spans)).block(bar_block), rows[0]);

    // Split master list & detail inspector
    let split_dir = if rows[1].width >= 90 {
        Direction::Horizontal
    } else {
        Direction::Vertical
    };
    let panes = Layout::default()
        .direction(split_dir)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(rows[1]);

    let filtered = state.filtered_diagnostic_logs();
    let row_count = filtered.len();

    let table_rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|entry| {
            let (lvl_badge, lvl_style) = match entry.level {
                DiagnosticLevel::Error => (
                    "[ERR]",
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                DiagnosticLevel::Warn => (
                    "[WARN]",
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
                DiagnosticLevel::Info => ("[INFO]", Style::default().fg(palette.info)),
            };
            let ts = entry.timestamp.format("%H:%M:%S").to_string();
            let one_line_msg = entry.message.replace(['\n', '\r'], " ");
            Row::new(vec![
                Cell::from(Span::styled(lvl_badge, lvl_style)),
                Cell::from(Span::styled(ts, palette.muted_style())),
                Cell::from(entry.source.clone()),
                Cell::from(one_line_msg),
            ])
        })
        .collect();

    let selected_idx = if row_count == 0 {
        0
    } else {
        state.logs_selected.min(row_count - 1)
    };
    let selected_entry = filtered.get(selected_idx).copied().cloned();
    drop(filtered);

    let master_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ({row_count}) ", tr(state.language, "logs.title")),
            palette.title_style(),
        )));

    if row_count == 0 {
        let inner = master_block.inner(panes[0]);
        state.list_body_area = Rect::default();
        state.logs_table_state.select(None);
        frame.render_widget(master_block, panes[0]);
        frame.render_widget(
            Paragraph::new(tr(state.language, "logs.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
    } else {
        let inner = master_block.inner(panes[0]);
        state.list_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        let mut table_state = std::mem::take(&mut state.logs_table_state);
        table_state.select(Some(selected_idx));
        let table = Table::new(
            table_rows,
            [
                Constraint::Length(7),
                Constraint::Length(9),
                Constraint::Length(22),
                Constraint::Min(16),
            ],
        )
        .header(Row::new(vec!["Level", "Time", "Source", "Message"]).style(palette.title_style()))
        .block(master_block)
        .row_highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
        frame.render_stateful_widget(table, panes[0], &mut table_state);
        state.logs_table_state = table_state;
    }

    // Detail inspector pane
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "logs.detail_title")),
            palette.title_style(),
        )));
    let detail_inner = detail_block.inner(panes[1]);
    frame.render_widget(detail_block, panes[1]);

    if let Some(entry) = selected_entry {
        let lvl_style = match entry.level {
            DiagnosticLevel::Error => Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
            DiagnosticLevel::Warn => Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
            DiagnosticLevel::Info => Style::default().fg(palette.info),
        };
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Timestamp: ", palette.muted_style()),
                Span::raw(entry.timestamp.to_rfc3339()),
            ]),
            Line::from(vec![
                Span::styled("Level:     ", palette.muted_style()),
                Span::styled(entry.level.as_str(), lvl_style),
            ]),
            Line::from(vec![
                Span::styled("Source:    ", palette.muted_style()),
                Span::styled(entry.source.clone(), Style::default().fg(palette.accent)),
            ]),
            Line::from(vec![
                Span::styled("Host:      ", palette.muted_style()),
                Span::raw(format!(
                    "{:?} / {} ({:?})",
                    state.profile.os, state.profile.arch, state.profile.privilege
                )),
            ]),
            Line::from(""),
            Line::from(Span::styled("Message:", palette.title_style())),
            Line::from(entry.message.clone()),
        ];

        if let Some(detail) = &entry.detail
            && !detail.trim().is_empty()
        {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Detail:", palette.title_style())));
            for d_line in detail.lines() {
                lines.push(Line::from(d_line.to_string()));
            }
        }

        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }),
            detail_inner,
        );
    } else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "logs.no_selection")).style(palette.muted_style()),
            detail_inner,
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "logs.hint"),
            palette.muted_style(),
        ))),
        rows[2],
    );
}
