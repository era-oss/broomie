use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Wrap};

use crate::app::AppState;
use crate::components::widgets::{centered_rect, format_bytes};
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
    let popup = centered_rect(64, 38, area);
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
    let popup = centered_rect(74, 58, area);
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

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(if modal.password_supported { 3 } else { 0 }),
            Constraint::Length(if modal.error_message.is_some() { 2 } else { 0 }),
            Constraint::Length(2),
        ])
        .split(inner);

    let cmd = if modal.elevated_items.len() > 1 {
        modal
            .elevated_items
            .iter()
            .map(|(_, p)| {
                if modal.entering_password {
                    p.display_target_command()
                } else {
                    p.display_command()
                }
            })
            .collect::<Vec<_>>()
            .join(" && ")
    } else if modal.entering_password {
        modal.plan.display_target_command()
    } else {
        modal.plan.display_command()
    };

    let mut lines = Vec::new();
    if modal.items.len() > 1 {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_batch")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(
                    "{} {} ({} {})",
                    modal.items.len(),
                    tr(state.language, "modal.elevate_items_label"),
                    modal.elevated_items.len(),
                    tr(state.language, "modal.elevate_require_admin"),
                ),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        for item in modal.items.iter().take(3) {
            let lock_prefix = if item.requires_elevation.is_some() {
                "🔒 "
            } else {
                ""
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  • {lock_prefix}"),
                    Style::default().fg(palette.warning),
                ),
                Span::raw(format!(
                    "{} ({})",
                    item.label,
                    format_bytes(item.size_bytes)
                )),
            ]));
        }
        if modal.items.len() > 3 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ... +{} {}",
                    modal.items.len() - 3,
                    tr(state.language, "modal.elevate_more")
                ),
                palette.muted_style(),
            )));
        }
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_target")),
                palette.muted_style(),
            ),
            Span::styled(
                modal.item.label.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(state.language, "modal.elevate_tool")),
            palette.muted_style(),
        ),
        Span::styled(
            format!("{:?}", modal.plan.tool),
            Style::default().fg(palette.info),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(state.language, "modal.elevate_reason")),
            palette.muted_style(),
        ),
        Span::raw(modal.plan.description.clone()),
    ]));
    lines.push(Line::from(Span::styled(
        format!("{}:", tr(state.language, "modal.elevate_command")),
        palette.muted_style(),
    )));
    lines.push(Line::from(Span::styled(
        cmd,
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )));
    if !modal.password_supported {
        lines.push(Line::from(Span::styled(
            tr(state.language, "modal.elevate_no_pwd_note"),
            palette.muted_style(),
        )));
    }

    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .style(palette.surface_style());
    frame.render_widget(body, chunks[0]);

    if modal.password_supported && chunks[1].height > 0 {
        let pwd_border = if modal.entering_password && !modal.submitting {
            palette.focused_border_style()
        } else {
            palette.border_style()
        };
        let pwd_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(pwd_border)
            .style(palette.surface_style())
            .title(Line::from(Span::styled(
                format!(" {} ", tr(state.language, "modal.elevate_password_label")),
                if modal.entering_password {
                    palette.title_style()
                } else {
                    palette.muted_style()
                },
            )));
        let pwd_line = if modal.submitting {
            Line::from(Span::styled(
                tr(state.language, "modal.elevate_authenticating"),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ))
        } else if modal.entering_password {
            // Never render plaintext password: only display bullet masks for char count.
            let masked = "•".repeat(modal.password.chars().count());
            Line::from(vec![
                Span::styled(
                    masked,
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "_",
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        } else {
            Line::from(Span::styled(
                tr(state.language, "modal.elevate_options_mode_box"),
                palette.muted_style(),
            ))
        };
        let pwd_widget = Paragraph::new(pwd_line).block(pwd_block);
        frame.render_widget(pwd_widget, chunks[1]);
    }

    if let Some(err) = &modal.error_message
        && chunks[2].height > 0
    {
        let attempt_num = modal.attempts.max(1);
        let err_text = format!(
            "! {} ({} #{}): {err}",
            tr(state.language, "modal.elevate_auth_failed"),
            tr(state.language, "modal.elevate_attempt"),
            attempt_num,
        );
        let err_para = Paragraph::new(Line::from(Span::styled(
            err_text,
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )))
        .wrap(Wrap { trim: false });
        frame.render_widget(err_para, chunks[2]);
    }

    let hint_key = if modal.submitting {
        "modal.elevate_submitting_hint"
    } else if modal.entering_password {
        "modal.elevate_password_hint"
    } else if modal.password_supported {
        "modal.elevate_options_hint"
    } else {
        "modal.elevate_hint"
    };
    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, hint_key),
        Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
    )))
    .wrap(Wrap { trim: false });
    frame.render_widget(footer, chunks[3]);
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
        Line::from("  1 - 9            Switch directly between all 9 tabs (9: Logs)"),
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
        Line::from(
            "  Space            Toggle selection (including [🔒] admin items for batch clean)",
        ),
        Line::from("  a                Select Safe / Stale non-admin items"),
        Line::from(
            "  c                Confirm & Clean selected items (prompts password if admin needed)",
        ),
        Line::from(
            "  e / y            Open Elevation Modal (focused item) / Copy elevation command",
        ),
        Line::from(
            "  Elevation Modal  [Enter] Submit sudo pwd  [Tab] Options  [Ctrl+U] Clear  [Ctrl+E] Native  [Ctrl+Y] Copy",
        ),
        Line::from("  Radar [t/i/u]    Take Snapshot / Install Timer / Uninstall Timer"),
        Line::from(
            "  Agents [k/K/z/R] Graceful Kill / Force Tree / Reap Parent / Reap All Orphans",
        ),
        Line::from(
            "  Disk Large/Old   [Space] Select  [c] Move to Trash  [m] Cycle size threshold",
        ),
        Line::from(
            "  Logs & Toasts    [h/l/f] Filter  [y] Copy Bug Report  [x] Clear  [d] Dismiss Toasts",
        ),
        Line::from("  Mouse            Click tabs/rows/toasts and scroll lists"),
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
