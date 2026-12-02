use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, List, ListItem, Paragraph, Row, Table};

use crate::app::{AppState, ToolsSubView};
use crate::components::widgets::format_bytes;
use crate::i18n::{language_name, tr};
use crate::theme::theme_name;

/// Renders `[8] Tools`: Installed Apps & Remnants + Startup Services + Settings (Theme/Lang/Excludes/Idle).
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
        (ToolsSubView::Apps, tr(state.language, "tools.apps")),
        (ToolsSubView::Startup, tr(state.language, "tools.startup")),
        (ToolsSubView::Settings, tr(state.language, "tools.settings")),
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
        let style = if sub == state.tools_subview {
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

    frame.render_widget(
        Paragraph::new(Line::from(sub_spans)).block(sub_block),
        rows[0],
    );

    match state.tools_subview {
        ToolsSubView::Apps => render_apps_and_remnants(frame, rows[1], state),
        ToolsSubView::Startup => render_startup(frame, rows[1], state),
        ToolsSubView::Settings => render_settings(frame, rows[1], state),
    }

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "tools.hint"),
            palette.muted_style(),
        ))),
        rows[2],
    );
}

fn render_apps_and_remnants(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let rows: Vec<Row<'_>> = state
        .filtered_installed_apps()
        .iter()
        .map(|app| {
            Row::new(vec![
                Cell::from(app.name.clone()),
                Cell::from(app.version.clone().unwrap_or_else(|| "—".to_string())),
                Cell::from(format!("{:?}", app.source)),
                Cell::from(
                    app.estimated_size_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ])
        })
        .collect();
    let row_count = rows.len();
    let apps_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" Installed Apps ({row_count}) "),
            palette.title_style(),
        )));

    if row_count == 0 {
        let inner = apps_block.inner(cols[0]);
        state.list_body_area = Rect::default();
        state.tools_apps_table_state.select(None);
        frame.render_widget(apps_block, cols[0]);
        frame.render_widget(
            Paragraph::new("No apps loaded yet. Press [s] to scan.").style(palette.muted_style()),
            inner,
        );
    } else {
        let inner = apps_block.inner(cols[0]);
        state.list_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        let selected_idx = state.tools_selected.min(row_count - 1);
        let mut table_state = std::mem::take(&mut state.tools_apps_table_state);
        table_state.select(Some(selected_idx));
        let table = Table::new(
            rows,
            [
                Constraint::Percentage(40),
                Constraint::Length(12),
                Constraint::Length(14),
                Constraint::Min(10),
            ],
        )
        .header(Row::new(vec!["App", "Version", "Source", "Size"]).style(palette.title_style()))
        .block(apps_block)
        .row_highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
        frame.render_stateful_widget(table, cols[0], &mut table_state);
        state.tools_apps_table_state = table_state;
    }

    let rem_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" App Remnants ({}) ", state.app_remnants.len()),
            palette.title_style(),
        )));
    let items: Vec<ListItem<'_>> = state
        .app_remnants
        .iter()
        .map(|r| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{:?}] ", r.kind),
                    Style::default().fg(palette.warning),
                ),
                Span::raw(format!("{} ", r.app_name)),
                Span::styled(
                    format!("({}) — {}", format_bytes(r.size_bytes), r.path.display()),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();
    let list = List::new(items).block(rem_block);
    frame.render_widget(list, cols[1]);
}

fn render_startup(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let rows: Vec<Row<'_>> = state
        .filtered_startup_entries()
        .iter()
        .map(|entry| {
            let status = if entry.enabled {
                Span::styled("ENABLED", Style::default().fg(palette.success))
            } else {
                Span::styled("DISABLED", Style::default().fg(palette.fg_muted))
            };
            Row::new(vec![
                Cell::from(Line::from(status)),
                Cell::from(format!("{:?}", entry.backend)),
                Cell::from(entry.name.clone()),
                Cell::from(entry.command.clone()),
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
            format!(" {} ({row_count}) ", tr(state.language, "tools.startup")),
            palette.title_style(),
        )));

    if row_count == 0 {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.tools_startup_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new("No startup entries loaded yet. Press [s] to scan.")
                .style(palette.muted_style()),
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
    let selected_idx = state.tools_selected.min(row_count - 1);

    let mut table_state = std::mem::take(&mut state.tools_startup_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Percentage(28),
            Constraint::Min(24),
        ],
    )
    .header(Row::new(vec!["State", "Backend", "Service", "Command"]).style(palette.title_style()))
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.tools_startup_table_state = table_state;
}

fn render_settings(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "tools.settings")),
            palette.title_style(),
        )));

    state.list_body_area = block.inner(area);
    let settings_items = [
        (
            tr(state.language, "tools.theme"),
            theme_name(state.theme_kind).to_string(),
        ),
        (
            tr(state.language, "tools.lang"),
            language_name(state.language).to_string(),
        ),
        (
            tr(state.language, "tools.idle_days"),
            format!("{} days", state.config.idle_days),
        ),
        (
            tr(state.language, "tools.excludes"),
            if state.config.excludes.is_empty() {
                "(none — edit config.toml)".to_string()
            } else {
                format!("{} (config.toml)", state.config.excludes.join(", "))
            },
        ),
        (
            tr(state.language, "tools.whitelist"),
            if state.config.whitelist_domains.is_empty() {
                "(none — edit config.toml)".to_string()
            } else {
                format!(
                    "{} (config.toml)",
                    state.config.whitelist_domains.join(", ")
                )
            },
        ),
    ];

    let items: Vec<ListItem<'_>> = settings_items
        .iter()
        .map(|(k, v)| {
            ListItem::new(Line::from(vec![
                Span::styled(format!("{k:<34}: "), palette.muted_style()),
                Span::styled(
                    v.clone(),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ]))
        })
        .collect();

    let selected_idx = state.settings_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.tools_settings_list_state);
    list_state.select(Some(selected_idx));
    let list = List::new(items)
        .block(block)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, area, &mut list_state);
    state.tools_settings_list_state = list_state;
}
