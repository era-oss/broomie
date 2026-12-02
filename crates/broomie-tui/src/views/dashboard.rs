use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Gauge, Paragraph, Wrap};

use crate::app::AppState;
use crate::components::widgets::{format_bytes, format_rate, render_sparkline_card};
use crate::i18n::tr;

/// Renders `[1] Dashboard`: Disk overview, Reclaimable Junk, CPU/RAM/Net mini-cards,
/// Agent anomaly badge, and Quick Smart Scan prompt.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Min(5),
        ])
        .split(area);

    // Top row: Disk Overview | Reclaimable Junk
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    render_disk_overview(frame, top_cols[0], state);
    render_reclaimable_summary(frame, top_cols[1], state);

    // Middle row: CPU mini-card | RAM/Swap | Net mini-card
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(rows[1]);

    let cpu_summary = state
        .resources
        .as_ref()
        .map(|r| format!("{:.1}%  (Load {:.2})", r.cpu_total_percent, r.load_avg[0]))
        .unwrap_or_else(|| "Sampling...".to_string());
    render_sparkline_card(
        frame,
        mid_cols[0],
        &format!(
            "{} ({})",
            tr(state.language, "dash.telemetry"),
            tr(state.language, "hud.cpu")
        ),
        &cpu_summary,
        &state.cpu_history,
        palette.accent,
        &palette,
    );

    render_ram_card(frame, mid_cols[1], state);

    let net_summary = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "↓ {}  ↑ {}",
                format_rate(r.net_rx_bytes_per_sec),
                format_rate(r.net_tx_bytes_per_sec)
            )
        })
        .unwrap_or_else(|| "↓ —  ↑ —".to_string());
    render_sparkline_card(
        frame,
        mid_cols[2],
        tr(state.language, "hud.net"),
        &net_summary,
        &state.net_rx_history,
        palette.accent_secondary,
        &palette,
    );

    // Bottom row: Agent anomaly badge + Quick Actions
    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[2]);

    render_agent_health_card(frame, bot_cols[0], state);
    render_quick_actions_card(frame, bot_cols[1], state);
}

fn render_disk_overview(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.overview")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 2 {
        return;
    }

    let (label, ratio) = if let Some(res) = &state.resources
        && let Some(disk) = res.disks.first()
    {
        let used = disk.total_bytes.saturating_sub(disk.available_bytes);
        let r = if disk.total_bytes > 0 {
            (used as f64 / disk.total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let txt = format!(
            "{} — {} free of {} (R: {} W: {})",
            disk.mount_point.display(),
            format_bytes(disk.available_bytes),
            format_bytes(disk.total_bytes),
            format_rate(disk.read_bytes_per_sec),
            format_rate(disk.write_bytes_per_sec),
        );
        (txt, r)
    } else {
        (
            format!(
                "OS: {:?} ({}) · Privilege: {:?}",
                state.profile.os, state.profile.arch, state.profile.privilege
            ),
            0.0,
        )
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Min(0),
        ])
        .split(inner);

    frame.render_widget(Paragraph::new(label), chunks[0]);
    let gauge = Gauge::default()
        .gauge_style(Style::default().fg(palette.accent).bg(palette.surface))
        .ratio(ratio);
    frame.render_widget(gauge, chunks[1]);
}

fn render_reclaimable_summary(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.reclaimable")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = if let Some(summary) = &state.scan_summary {
        let sel_bytes: u64 = summary
            .items
            .iter()
            .filter(|i| state.selected_item_ids.contains(&i.id))
            .map(|i| i.size_bytes)
            .sum();
        let locked_count = summary
            .items
            .iter()
            .filter(|i| i.requires_elevation.is_some())
            .count();
        vec![
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.total_found")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{} ({} items)",
                        format_bytes(summary.total_bytes),
                        summary.items.len()
                    ),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.selected_clean")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format_bytes(sel_bytes),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  ·  Locked: {locked_count}"),
                    palette.muted_style(),
                ),
            ]),
            Line::from(Span::styled(
                format!(
                    "Profile: {:?} ({} ms)",
                    summary.profile, summary.duration_ms
                ),
                palette.muted_style(),
            )),
        ]
    } else {
        vec![Line::from(tr(state.language, "cleaner.no_scan"))]
    };

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_ram_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "hud.ram")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 2 {
        return;
    }

    let (text, ratio) = if let Some(res) = &state.resources {
        let r = if res.mem_total_bytes > 0 {
            (res.mem_used_bytes as f64 / res.mem_total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let t = format!(
            "{} / {}  (Swap: {})",
            format_bytes(res.mem_used_bytes),
            format_bytes(res.mem_total_bytes),
            format_bytes(res.swap_used_bytes),
        );
        (t, r)
    } else {
        ("Sampling...".to_string(), 0.0)
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Min(0),
        ])
        .split(inner);
    frame.render_widget(Paragraph::new(text), chunks[0]);
    let gauge = Gauge::default()
        .gauge_style(Style::default().fg(palette.info).bg(palette.surface))
        .ratio(ratio);
    frame.render_widget(gauge, chunks[1]);
}

fn render_agent_health_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.agent_health")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = if let Some(agents) = &state.agents {
        let anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
        let badge_style = if anomalies > 0 {
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        };
        vec![
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.active_agents")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!("{} / {}", agents.active_count, agents.total_agents),
                    Style::default().fg(palette.success),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.anomalies")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{anomalies} (Z:{} O:{} R:{})",
                        agents.zombie_count, agents.orphan_count, agents.runaway_count
                    ),
                    badge_style,
                ),
            ]),
        ]
    } else {
        vec![Line::from(tr(state.language, "agents.empty"))]
    };

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_quick_actions_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.quick_actions")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = vec![
        Line::from(Span::styled(
            tr(state.language, "dash.smart_scan"),
            Style::default().fg(palette.fg),
        )),
        Line::from(Span::styled(
            format!(
                "Toolchains: {} | PkgMgrs: {}",
                state.profile.toolchains.len(),
                state.profile.package_managers.len()
            ),
            palette.muted_style(),
        )),
    ];
    if let Some(clean) = &state.last_clean_summary {
        lines.push(Line::from(Span::styled(
            format!(
                "Last Clean ({:?}): freed {} ({} ok, {} skipped)",
                clean.mode,
                format_bytes(clean.freed_bytes),
                clean.succeeded_count,
                clean.skipped_count
            ),
            Style::default().fg(palette.success),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}
