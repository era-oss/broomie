use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, BorderType, Borders, Cell, Gauge, Paragraph, Row, Table,
};

use crate::app::AppState;
use crate::components::widgets::{format_bytes, format_rate, render_sparkline_card};
use crate::i18n::tr;

/// Renders `[5] Monitor`: Live total + per-core CPU bars/sparklines, RAM/Swap,
/// Network RX/TX, Disk space & I/O R/W, best-effort CPU/GPU Temp, Top Processes.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .split(area);

    // Top: CPU Total + Per-Core BarChart | RAM & Swap + Temps
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[0]);

    render_cpu_panel(frame, top_cols[0], state);
    render_mem_temp_panel(frame, top_cols[1], state);

    // Middle: Network RX/TX sparkline | Disk space & I/O
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    let net_label = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "↓ {} (total {}) | ↑ {} (total {})",
                format_rate(r.net_rx_bytes_per_sec),
                format_bytes(r.net_total_rx_bytes),
                format_rate(r.net_tx_bytes_per_sec),
                format_bytes(r.net_total_tx_bytes),
            )
        })
        .unwrap_or_else(|| "Sampling network...".to_string());
    render_sparkline_card(
        frame,
        mid_cols[0],
        tr(state.language, "monitor.network"),
        &net_label,
        &state.net_rx_history,
        palette.accent_secondary,
        &palette,
    );

    render_disk_io_panel(frame, mid_cols[1], state);

    // Bottom: Top Processes Table
    render_top_processes(frame, rows[2], state);

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "monitor.refresh_hint"),
            palette.muted_style(),
        ))),
        rows[3],
    );
}

fn render_cpu_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let title = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                " {} — {:.1}% ({} cores) ",
                tr(state.language, "monitor.cpu_cores"),
                r.cpu_total_percent,
                r.cpu_per_core.len()
            )
        })
        .unwrap_or_else(|| format!(" {} ", tr(state.language, "monitor.cpu_cores")));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(res) = &state.resources else {
        frame.render_widget(Paragraph::new("Sampling CPU..."), inner);
        return;
    };

    let bars: Vec<Bar<'_>> = res
        .cpu_per_core
        .iter()
        .take(16)
        .enumerate()
        .map(|(idx, &pct)| {
            let val = pct.clamp(0.0, 100.0).round() as u64;
            let color = if val >= 85 {
                palette.danger
            } else if val >= 60 {
                palette.warning
            } else {
                palette.accent
            };
            Bar::default()
                .label(Line::from(format!("C{idx}")))
                .value(val)
                .style(Style::default().fg(color))
        })
        .collect();

    let chart = BarChart::default()
        .data(BarGroup::default().bars(&bars))
        .bar_width(4)
        .bar_gap(1)
        .max(100);
    frame.render_widget(chart, inner);
}

fn render_mem_temp_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} · {} ",
                tr(state.language, "monitor.memory"),
                tr(state.language, "monitor.temps")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(res) = &state.resources else {
        frame.render_widget(Paragraph::new("Sampling memory & sensors..."), inner);
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);

    let ram_ratio = if res.mem_total_bytes > 0 {
        (res.mem_used_bytes as f64 / res.mem_total_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let ram_gauge = Gauge::default()
        .label(format!(
            "RAM {} / {} (Avail {})",
            format_bytes(res.mem_used_bytes),
            format_bytes(res.mem_total_bytes),
            format_bytes(res.mem_available_bytes),
        ))
        .gauge_style(Style::default().fg(palette.info).bg(palette.surface))
        .ratio(ram_ratio);
    frame.render_widget(ram_gauge, chunks[0]);

    let swap_ratio = if res.swap_total_bytes > 0 {
        (res.swap_used_bytes as f64 / res.swap_total_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let swap_gauge = Gauge::default()
        .label(format!(
            "Swap {} / {}",
            format_bytes(res.swap_used_bytes),
            format_bytes(res.swap_total_bytes),
        ))
        .gauge_style(Style::default().fg(palette.warning).bg(palette.surface))
        .ratio(swap_ratio);
    frame.render_widget(swap_gauge, chunks[1]);

    let cpu_temp = res
        .cpu_temp_celsius
        .map(|t| format!("{t:.1}°C"))
        .unwrap_or_else(|| "N/A".to_string());
    let gpu_temp = res
        .gpu_temp_celsius
        .map(|t| format!("{t:.1}°C"))
        .unwrap_or_else(|| "N/A".to_string());
    let gpu_use = res
        .gpu_usage_percent
        .map(|u| format!("{u:.0}%"))
        .unwrap_or_else(|| "N/A".to_string());

    frame.render_widget(
        Paragraph::new(format!(
            "CPU Temp: {cpu_temp}  |  GPU: {gpu_temp} ({gpu_use})  |  Load: {:.2} {:.2} {:.2}",
            res.load_avg[0], res.load_avg[1], res.load_avg[2]
        )),
        chunks[2],
    );
}

fn render_disk_io_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            " Disk Space & I/O ",
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(res) = &state.resources else {
        return;
    };

    let lines: Vec<Line<'_>> = res
        .disks
        .iter()
        .take(4)
        .map(|d| {
            Line::from(format!(
                "{} ({})  Free: {} / {}  R:{} W:{}",
                d.mount_point.display(),
                d.name,
                format_bytes(d.available_bytes),
                format_bytes(d.total_bytes),
                format_rate(d.read_bytes_per_sec),
                format_rate(d.write_bytes_per_sec),
            ))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_top_processes(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "monitor.processes")),
            palette.title_style(),
        )));

    let Some(res) = &state.resources else {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(Paragraph::new("No process telemetry yet."), inner);
        return;
    };
    let _ = res;

    let rows: Vec<Row<'_>> = state
        .filtered_top_processes()
        .into_iter()
        .map(|p| {
            Row::new(vec![
                Cell::from(p.pid.to_string()),
                Cell::from(p.name.clone()),
                Cell::from(format!("{:.1}%", p.cpu_percent)),
                Cell::from(format_bytes(p.mem_bytes)),
                Cell::from(format_rate(p.disk_write_bytes_per_sec)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Percentage(35),
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(vec!["PID", "Process", "CPU%", "Memory", "Disk Write"])
            .style(palette.title_style()),
    )
    .block(block);
    frame.render_widget(table, area);
}
