use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Wrap};

use crate::app::{AppState, ConfirmAction, TabId};
use crate::components::widgets::{
    format_bytes, format_elevation_tool_label, glyphs, wrapped_line_count,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders whichever modal or overlay is currently open on top of a dimmed backdrop scrim.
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

fn apply_backdrop_scrim(frame: &mut Frame<'_>, area: Rect, palette: &ThemePalette) {
    let buf = frame.buffer_mut();
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            let cell = &mut buf[(x, y)];
            cell.set_fg(palette.fg_muted);
            cell.set_bg(palette.scrim);
            cell.modifier.insert(Modifier::DIM);
        }
    }
}

fn adaptive_modal_rect(area: Rect, percent_x: u16, percent_y: u16, min_w: u16, min_h: u16) -> Rect {
    if area.width == 0 || area.height == 0 {
        return Rect::default();
    }
    let max_w = if area.width > 4 {
        area.width.saturating_sub(2)
    } else {
        area.width
    };
    let max_h = if area.height > 4 {
        area.height.saturating_sub(2)
    } else {
        area.height
    };
    let w = ((area.width as u32 * percent_x as u32) / 100) as u16;
    let h = ((area.height as u32 * percent_y as u32) / 100) as u16;
    let width = w.max(min_w).min(max_w).max(1);
    let height = h.max(min_h).min(max_h).max(1);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect::new(x, y, width, height)
}

fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(modal) = &state.confirm_modal else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = if matches!(
        modal.action,
        ConfirmAction::ApplyOptimization(_) | ConfirmAction::ApplyUpdate
    ) {
        adaptive_modal_rect(area, 74, 58, 56, 12)
    } else {
        adaptive_modal_rect(area, 64, 42, 54, 10)
    };
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", modal.title),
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
        .constraints([Constraint::Min(2), Constraint::Length(2)])
        .split(inner);

    let body = Paragraph::new(modal.message.clone())
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    let footer_line = Line::from(vec![
        Span::styled(
            format!(" {} ", tr(state.language, "modal.btn_confirm")),
            palette.pill_success_style(),
        ),
        Span::raw("  "),
        Span::styled(
            format!(" {} ", tr(state.language, "modal.btn_cancel")),
            palette.pill_secondary_style(),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(footer_line)
            .wrap(Wrap { trim: false })
            .style(palette.elevated_surface_style()),
        chunks[1],
    );
}

fn render_elevation_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(modal) = &state.elevation_modal else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 76, 64, 72, 18);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.elevated_surface_style())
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

    let pwd_h: u16 = if modal.password_supported {
        if inner.height >= 9 { 3 } else { 1 }
    } else {
        0
    };
    let err_h: u16 = if modal.error_message.is_some() {
        if inner.height >= 12 { 2 } else { 1 }
    } else {
        0
    };
    let footer_h: u16 = if inner.height >= 11 { 2 } else { 1 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(pwd_h),
            Constraint::Length(err_h),
            Constraint::Length(footer_h),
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

    let compact_summary = chunks[0].height <= 6;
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
        let g = glyphs(state.icon_set);
        let max_items = if compact_summary { 1 } else { 3 };
        for item in modal.items.iter().take(max_items) {
            let lock_prefix = if item.requires_elevation.is_some() {
                format!("{} ", g.lock)
            } else {
                String::new()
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
        if modal.items.len() > max_items {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ... +{} {}",
                    modal.items.len() - max_items,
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

    let tool_label = format_elevation_tool_label(modal.plan.tool);
    if compact_summary {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_tool")),
                palette.muted_style(),
            ),
            Span::styled(tool_label, Style::default().fg(palette.info)),
            Span::styled(" · ", palette.muted_style()),
            Span::raw(modal.plan.description.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_command")),
                palette.muted_style(),
            ),
            Span::styled(
                cmd,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_tool")),
                palette.muted_style(),
            ),
            Span::styled(tool_label, Style::default().fg(palette.info)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_reason")),
                palette.muted_style(),
            ),
            Span::raw(modal.plan.description.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_command")),
                palette.muted_style(),
            ),
            Span::styled(
                cmd,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }
    if !modal.password_supported {
        lines.push(Line::from(Span::styled(
            tr(state.language, "modal.elevate_no_pwd_note"),
            palette.muted_style(),
        )));
    }

    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    if modal.password_supported && chunks[1].height > 0 {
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
                    Style::default()
                        .fg(palette.surface_fg())
                        .add_modifier(Modifier::BOLD),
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

        if chunks[1].height >= 3 {
            let pwd_border = if modal.entering_password && !modal.submitting {
                palette.focused_border_style()
            } else {
                palette.border_style()
            };
            let pwd_block = Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(pwd_border)
                .style(palette.elevated_surface_style())
                .title(Line::from(Span::styled(
                    format!(" {} ", tr(state.language, "modal.elevate_password_label")),
                    if modal.entering_password {
                        palette.title_style()
                    } else {
                        palette.muted_style()
                    },
                )));
            let pwd_widget = Paragraph::new(pwd_line)
                .block(pwd_block)
                .style(palette.elevated_surface_style());
            frame.render_widget(pwd_widget, chunks[1]);
        } else {
            let inline_pwd = Line::from(
                [
                    vec![Span::styled(
                        format!("{}: ", tr(state.language, "modal.elevate_password_label")),
                        palette.title_style(),
                    )],
                    pwd_line.spans,
                ]
                .concat(),
            );
            frame.render_widget(
                Paragraph::new(inline_pwd).style(palette.elevated_surface_style()),
                chunks[1],
            );
        }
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
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
        frame.render_widget(err_para, chunks[2]);
    }

    let footer_line = if modal.submitting {
        Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.elevate_submitting_hint")),
            palette.pill_warning_style(),
        ))
    } else if modal.entering_password {
        Line::from(vec![
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_unlock")),
                palette.pill_success_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_options")),
                palette.pill_secondary_style(),
            ),
            Span::raw(" "),
            Span::styled(
                tr(state.language, "modal.elevate_password_hint"),
                palette.muted_style(),
            ),
        ])
    } else if modal.password_supported {
        Line::from(vec![
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_elevate_run")),
                palette.pill_accent_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_copy_cmd")),
                palette.pill_secondary_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_password")),
                palette.pill_success_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_close")),
                palette.muted_style(),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_elevate_run")),
                palette.pill_accent_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_copy_cmd")),
                palette.pill_secondary_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(state.language, "modal.pill_close")),
                palette.muted_style(),
            ),
        ])
    };
    frame.render_widget(
        Paragraph::new(footer_line)
            .wrap(Wrap { trim: false })
            .style(palette.elevated_surface_style()),
        chunks[3],
    );
}

fn render_command_palette(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(palette_state) = &state.command_palette else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 66, 56, 56, 12);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.palette_title")),
            palette.title_style(),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(2),
            Constraint::Length(1),
        ])
        .split(inner);

    let input_line = Paragraph::new(Line::from(vec![
        Span::styled("> ", Style::default().fg(palette.accent)),
        Span::styled(
            palette_state.input.value().to_string(),
            Style::default().fg(palette.surface_fg()),
        ),
        Span::styled("_", Style::default().fg(palette.accent)),
    ]))
    .style(palette.elevated_surface_style());
    frame.render_widget(input_line, chunks[0]);

    let selected_idx = palette_state.selected;
    let filtered = state.filtered_palette_commands();
    let label_w = inner.width.saturating_sub(12).clamp(16, 36) as usize;
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .map(|cmd| {
            let mut spans = vec![Span::styled(
                format!("{:<w$}", cmd.label, w = label_w),
                Style::default().fg(palette.surface_fg()),
            )];
            if !cmd.hint.is_empty() {
                spans.push(Span::styled(
                    format!(" [{}] ", cmd.hint),
                    palette.pill_secondary_style(),
                ));
            }
            ListItem::new(Line::from(spans))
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
        .style(palette.elevated_surface_style())
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[1], &mut state.palette_list_state);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.palette_hint"),
        palette.muted_style(),
    )))
    .style(palette.elevated_surface_style());
    frame.render_widget(footer, chunks[2]);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 78, 76, 68, 16);
    frame.render_widget(Clear, popup);

    let active_tab_name = tr(state.language, state.active_tab.i18n_key());
    let active_tab_line = match state.active_tab {
        TabId::Dashboard => tr(state.language, "help.tab_dashboard"),
        TabId::Cleaner => tr(state.language, "help.tab_cleaner"),
        TabId::DevCaches => tr(state.language, "help.tab_dev"),
        TabId::Disk => tr(state.language, "help.tab_disk"),
        TabId::Monitor => tr(state.language, "help.tab_monitor"),
        TabId::Agents => tr(state.language, "help.tab_agents"),
        TabId::JunkRadar => tr(state.language, "help.tab_radar"),
        TabId::Tools => tr(state.language, "help.tab_tools"),
        TabId::Logs => tr(state.language, "help.tab_logs"),
        TabId::Update => tr(state.language, "help.tab_update"),
        TabId::Recovery => match state.language {
            broomie_core::Language::En => {
                "  [/]  Subview  [u] 1-Click Undo  [Space/c] Select/Export  [s/m/p] Scan/Mode/Preview"
            }
            broomie_core::Language::Vi => {
                "  [/]  Mục  [u] Hoàn tác 1 chạm  [Space/c] Chọn/Xuất  [s/m/p] Quét/Chế độ/Xem trước"
            }
        },
    };

    let help_lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {active_tab_name}",
                tr(state.language, "help.sec_active_tab")
            ),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(active_tab_line),
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "help.sec_global"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(tr(state.language, "help.nav_tabs")),
        Line::from(tr(state.language, "help.nav_cycle")),
        Line::from(tr(state.language, "help.nav_move")),
        Line::from(tr(state.language, "help.nav_subview")),
        Line::from(tr(state.language, "help.nav_focus")),
        Line::from(tr(state.language, "help.nav_palette")),
        Line::from(tr(state.language, "help.nav_search")),
        Line::from(tr(state.language, "help.nav_prefs")),
        Line::from(tr(state.language, "help.nav_help")),
        Line::from(tr(state.language, "help.nav_quit")),
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "help.sec_ops"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(tr(state.language, "help.ops_scan")),
        Line::from(tr(state.language, "help.ops_select")),
        Line::from(tr(state.language, "help.ops_safe")),
        Line::from(tr(state.language, "help.ops_clean")),
        Line::from(tr(state.language, "help.ops_elevate")),
        Line::from(tr(state.language, "help.ops_elev_modal")),
        Line::from(tr(state.language, "help.ops_monitor")),
        Line::from(tr(state.language, "help.ops_radar")),
        Line::from(tr(state.language, "help.ops_agents")),
        Line::from(tr(state.language, "help.ops_disk")),
        Line::from(tr(state.language, "help.ops_logs")),
        Line::from(tr(state.language, "help.ops_mouse")),
    ];

    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2);
    let body_h = inner_h.saturating_sub(1) as usize;
    let total_lines = wrapped_line_count(&help_lines, inner_w);
    let max_scroll = total_lines
        .saturating_sub(body_h.max(1))
        .min(u16::MAX as usize) as u16;
    state.help_max_scroll = Some(max_scroll);
    state.help_scroll = state.help_scroll.min(max_scroll);
    let scroll = state.help_scroll as usize;
    let start_line = scroll.saturating_add(1).min(total_lines.max(1));
    let end_line = scroll.saturating_add(body_h.max(1)).min(total_lines);

    let title = format!(
        " {} ({} {start_line}–{end_line} / {total_lines}) ",
        tr(state.language, "modal.help_title"),
        tr(state.language, "help.lines_label"),
    );

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(1)])
        .split(inner);

    let body = Paragraph::new(help_lines)
        .scroll((state.help_scroll, 0))
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    let footer = Paragraph::new(Line::from(vec![Span::styled(
        format!(" {} ", tr(state.language, "modal.help_close")),
        palette.pill_success_style(),
    )]))
    .style(palette.elevated_surface_style());
    frame.render_widget(footer, chunks[1]);
}
