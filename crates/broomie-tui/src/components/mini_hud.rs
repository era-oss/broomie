use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};
use throbber_widgets_tui::{BRAILLE_SIX, Throbber, WhichUse};

use crate::app::{AppState, StatusLevel, TabId};
use crate::components::widgets::format_bytes;
use crate::i18n::tr;
use crate::theme::{ThemePalette, theme_name};

/// Renders the persistent header (app title + 9 tab buttons + throbber/search indicator).
pub fn render_header(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_type(BorderType::Plain)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 {
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    // Top row: brand + platform + theme + busy throbber / search box
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(28)])
        .split(rows[0]);

    let brand_line = Line::from(vec![
        Span::styled(
            " broomie ",
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(
                "{} ({}) · {}",
                state.profile.hostname,
                state.profile.arch,
                theme_name(state.theme_kind)
            ),
            palette.muted_style(),
        ),
    ]);
    frame.render_widget(Paragraph::new(brand_line), top_cols[0]);

    if state.search_active {
        let filter_text = format!("/{}_", state.search_input.value());
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                filter_text,
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ))),
            top_cols[1],
        );
    } else if state.is_busy {
        let label = state
            .busy_label
            .clone()
            .unwrap_or_else(|| tr(state.language, "status.scanning").to_string());
        let throbber = Throbber::default()
            .label(label)
            .style(Style::default().fg(palette.info))
            .throbber_style(
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )
            .throbber_set(BRAILLE_SIX)
            .use_type(WhichUse::Spin);
        frame.render_stateful_widget(throbber, top_cols[1], &mut state.throbber_state);
    } else if !state.search_input.value().is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!("Filter: {}", state.search_input.value()),
                Style::default().fg(palette.info),
            ))),
            top_cols[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                tr(state.language, "status.ready"),
                palette.muted_style(),
            ))),
            top_cols[1],
        );
    }

    // Second row: clickable 1-9 tab bar (responsive to narrow widths such as 80 cols)
    state.tab_bar_areas.clear();
    let available_width = rows[1].width;
    let logs_badge = if state.unread_error_count > 0 {
        format!("({})", state.unread_error_count)
    } else {
        String::new()
    };
    let full_labels: Vec<String> = TabId::ALL
        .iter()
        .map(|t| {
            let suffix = if *t == TabId::Logs {
                logs_badge.as_str()
            } else {
                ""
            };
            format!(
                " [{}] {}{} ",
                t.index() + 1,
                tr(state.language, t.i18n_key()),
                suffix
            )
        })
        .collect();
    let full_total: usize = full_labels.iter().map(|s| s.chars().count() + 1).sum();
    let tight_labels: Vec<String> = TabId::ALL
        .iter()
        .map(|t| {
            let suffix = if *t == TabId::Logs {
                logs_badge.as_str()
            } else {
                ""
            };
            format!("{}:{}{}", t.index() + 1, compact_tab_label(*t), suffix)
        })
        .collect();
    let tight_total: usize = tight_labels.iter().map(|s| s.chars().count() + 1).sum();

    let (labels, sep) = if available_width >= 105 && full_total <= available_width as usize {
        (full_labels, " ")
    } else if available_width >= 105
        && full_labels.iter().map(|s| s.chars().count()).sum::<usize>() <= available_width as usize
    {
        (full_labels, "")
    } else if tight_total <= available_width as usize {
        (tight_labels, " ")
    } else {
        (tight_labels, "")
    };

    let mut tab_spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x = rows[1].x;
    let max_x = rows[1].right();
    for (tab, text) in TabId::ALL.into_iter().zip(labels) {
        if cursor_x >= max_x {
            break;
        }
        let char_w = text.chars().count() as u16;
        let visible_w = char_w.min(max_x.saturating_sub(cursor_x));
        if visible_w == 0 {
            break;
        }
        let tab_rect = Rect::new(cursor_x, rows[1].y, visible_w, 1);
        state.tab_bar_areas.push((tab, tab_rect));
        cursor_x = cursor_x.saturating_add(char_w + sep.len() as u16);

        let style = if tab == state.active_tab {
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.accent)
                .add_modifier(Modifier::BOLD)
        } else if tab == TabId::Logs && state.unread_error_count > 0 {
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(palette.fg_muted)
        };
        tab_spans.push(Span::styled(text, style));
        if !sep.is_empty() {
            tab_spans.push(Span::raw(sep));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(tab_spans)), rows[1]);
}

fn compact_tab_label(tab: TabId) -> &'static str {
    match tab {
        TabId::Dashboard => "Dash",
        TabId::Cleaner => "Clean",
        TabId::DevCaches => "Dev",
        TabId::Disk => "Disk",
        TabId::Monitor => "Mon",
        TabId::Agents => "Agent",
        TabId::JunkRadar => "Radar",
        TabId::Tools => "Tools",
        TabId::Logs => "Logs",
    }
}

/// Renders the persistent footer Mini-HUD (`CPU % | RAM | Net ↓↑ | Disk Free | Orphan Badge`)
/// plus active status banner and keybind hints.
pub fn render_mini_hud(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::TOP)
        .border_type(BorderType::Plain)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 {
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    let hud_line = build_mini_hud_line(state, &palette);
    frame.render_widget(Paragraph::new(hud_line), rows[0]);

    let bottom_line = if let Some(banner) = &state.status_banner {
        let color = match banner.level {
            StatusLevel::Info => palette.info,
            StatusLevel::Success => palette.success,
            StatusLevel::Warning => palette.warning,
            StatusLevel::Error => palette.danger,
        };
        Line::from(vec![
            Span::styled(" ● ", Style::default().fg(color)),
            Span::styled(banner.message.clone(), Style::default().fg(color)),
        ])
    } else {
        Line::from(Span::styled(
            tr(state.language, "hud.help_hint"),
            palette.muted_style(),
        ))
    };
    frame.render_widget(Paragraph::new(bottom_line), rows[1]);
}

fn build_mini_hud_line(state: &AppState, palette: &ThemePalette) -> Line<'static> {
    let (cpu_str, ram_str, net_str, disk_str) = if let Some(res) = &state.resources {
        let cpu = format!("{:.1}%", res.cpu_total_percent);
        let ram = format!(
            "{}/{}",
            format_bytes(res.mem_used_bytes),
            format_bytes(res.mem_total_bytes)
        );
        let net = format!(
            "↓{} ↑{}",
            format_bytes(res.net_rx_bytes_per_sec as u64),
            format_bytes(res.net_tx_bytes_per_sec as u64)
        );
        let free = res
            .disks
            .first()
            .map(|d| format_bytes(d.available_bytes))
            .unwrap_or_else(|| "—".to_string());
        (cpu, ram, net, free)
    } else {
        (
            "—".to_string(),
            "—".to_string(),
            "↓— ↑—".to_string(),
            "—".to_string(),
        )
    };

    let anomalies = state
        .agents
        .as_ref()
        .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
        .unwrap_or(0);

    let orphan_span = if anomalies > 0 {
        Span::styled(
            format!(" {}: {anomalies} ", tr(state.language, "hud.orphans")),
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(
                " {}: {} ",
                tr(state.language, "hud.orphans"),
                tr(state.language, "hud.clean")
            ),
            Style::default().fg(palette.success),
        )
    };

    Line::from(vec![
        Span::styled(
            format!(" {}: ", tr(state.language, "hud.cpu")),
            palette.muted_style(),
        ),
        Span::styled(
            cpu_str,
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | ", palette.muted_style()),
        Span::styled(
            format!("{}: ", tr(state.language, "hud.ram")),
            palette.muted_style(),
        ),
        Span::styled(ram_str, Style::default().fg(palette.info)),
        Span::styled(" | ", palette.muted_style()),
        Span::styled(
            format!("{}: ", tr(state.language, "hud.net")),
            palette.muted_style(),
        ),
        Span::styled(net_str, Style::default().fg(palette.accent_secondary)),
        Span::styled(" | ", palette.muted_style()),
        Span::styled(
            format!("{}: ", tr(state.language, "hud.disk_free")),
            palette.muted_style(),
        ),
        Span::styled(disk_str, Style::default().fg(palette.success)),
        Span::styled(" | ", palette.muted_style()),
        orphan_span,
    ])
}
