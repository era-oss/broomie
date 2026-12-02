use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Wrap};

use crate::app::AppState;
use crate::components::widgets::centered_rect;
use crate::i18n::tr;

/// Renders whichever modal or overlay is currently open on top of the active tab.
pub fn render_active_overlays(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if state.show_help {
        render_help_overlay(frame, area, state);
        return;
    }
    if state.command_palette.is_some() {
        render_command_palette(frame, area, state);
        return;
    }
    if state.elevation_modal.is_some() {
        render_elevation_modal(frame, area, state);
        return;
    }
    if state.confirm_modal.is_some() {
        render_confirm_modal(frame, area, state);
    }
}

fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(modal) = &state.confirm_modal else {
        return;
    };
    let palette = state.palette();
    let popup = centered_rect(58, 34, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", modal.title),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(2)])
        .split(inner);

    let body = Paragraph::new(modal.message.clone())
        .wrap(Wrap { trim: false })
        .style(palette.surface_style());
    frame.render_widget(body, chunks[0]);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.confirm_hint"),
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(footer, chunks[1]);
}

fn render_elevation_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(modal) = &state.elevation_modal else {
        return;
    };
    let palette = state.palette();
    let popup = centered_rect(70, 44, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.elevate_title")),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    let cmd = modal.plan.display_command();
    let lines = vec![
        Line::from(vec![
            Span::styled("Target: ", palette.muted_style()),
            Span::styled(
                modal.item.label.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Tool: ", palette.muted_style()),
            Span::styled(
                format!("{:?}", modal.plan.tool),
                Style::default().fg(palette.info),
            ),
        ]),
        Line::from(vec![
            Span::styled("Reason: ", palette.muted_style()),
            Span::raw(modal.plan.description.clone()),
        ]),
        Line::from(""),
        Line::from(Span::styled("Command:", palette.muted_style())),
        Line::from(Span::styled(
            cmd,
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .style(palette.surface_style());
    frame.render_widget(body, chunks[0]);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.elevate_hint"),
        Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(footer, chunks[1]);
}

fn render_command_palette(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(palette_state) = &state.command_palette else {
        return;
    };
    let palette = state.palette();
    let popup = centered_rect(66, 56, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.palette_title")),
            palette.title_style(),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(inner);

    let input_line = Paragraph::new(Line::from(vec![
        Span::styled("> ", Style::default().fg(palette.accent)),
        Span::raw(palette_state.input.value().to_string()),
        Span::styled("_", Style::default().fg(palette.accent)),
    ]));
    frame.render_widget(input_line, chunks[0]);

    let selected_idx = palette_state.selected;
    let filtered = state.filtered_palette_commands();
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .map(|cmd| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<32}", cmd.label),
                    Style::default().fg(palette.fg),
                ),
                Span::styled(format!("  {}", cmd.hint), palette.muted_style()),
            ]))
        })
        .collect();

    if items.is_empty() {
        state.palette_list_state.select(None);
    } else {
        state
            .palette_list_state
            .select(Some(selected_idx.min(items.len() - 1)));
    }
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[1], &mut state.palette_list_state);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.palette_hint"),
        palette.muted_style(),
    )));
    frame.render_widget(footer, chunks[2]);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let popup = centered_rect(76, 72, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.help_title")),
            palette.title_style(),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(1)])
        .split(inner);

    let help_lines = vec![
        Line::from(Span::styled(
            "Global Navigation",
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  1 - 8            Switch directly between all 8 tabs"),
        Line::from("  Tab / Shift+Tab  Next / Previous tab"),
        Line::from("  j / k / Up / Dn  Move selection down / up"),
        Line::from("  h / l / Lt / Rt  Switch subview or collapse/expand"),
        Line::from("  Ctrl+P           Open Command Palette"),
        Line::from("  /                Filter current view items"),
        Line::from("  t / L / S        Cycle Theme / Cycle EN-VI / Save Config"),
        Line::from("  ?                Toggle Help Overlay"),
        Line::from("  q / Ctrl+C       Quit cleanly (restores terminal)"),
        Line::from(""),
        Line::from(Span::styled(
            "Cleaning, Elevation, Radar & Agents",
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  s / r            Scan / Refresh active tab data"),
        Line::from("  Space            Toggle checkbox selection"),
        Line::from("  a                Select Safe / Stale items"),
        Line::from("  c                Confirm & Clean selected items"),
        Line::from("  e / y            Open Elevation Modal / Copy elevation command"),
        Line::from("  Radar [t/i/u]    Take Snapshot / Install Timer / Uninstall Timer"),
        Line::from(
            "  Agents [k/K/z/R] Graceful Kill / Force Tree / Reap Parent / Reap All Orphans",
        ),
        Line::from("  Mouse            Click tabs/rows and scroll lists"),
    ];

    let body = Paragraph::new(help_lines)
        .scroll((state.help_scroll, 0))
        .wrap(Wrap { trim: false })
        .style(palette.surface_style());
    frame.render_widget(body, chunks[0]);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.help_close"),
        Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(footer, chunks[1]);
}
