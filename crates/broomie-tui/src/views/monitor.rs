use broomie_core::Language;
use broomie_core::monitor::{
    BatteryHealth, DiskSmartHealth, HealthGrade, SmartHealthGrade, SmartPredictiveReport,
    SmartProtocol, SmartTrendDelta,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Gauge, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, ProcessSort};
use crate::components::widgets::{
    LayoutTier, format_bytes, format_compact_bytes, format_health_grade_label, format_rate,
    fractional_bar, glyphs, health_grade_style, render_inline_search_bar,
    render_scrollable_paragraph, render_sparkline_card, truncate_display,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[5] Monitor`: `80×24`-safe vertical layout with multi-column CPU core meters,
/// RAM/Swap/Sensors, Network sparkline, Disk Space & I/O bars, and scrollable/sortable Top Processes.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let show_header = area.height >= 16;

    if state.last_layout_tier == LayoutTier::Compact && state.focus_pane == FocusPane::Inspector {
        state.list_body_area = Rect::default();
        if show_header {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(3)])
                .split(area);
            render_health_header(frame, rows[0], state);
            render_compact_hw_net_detail(frame, rows[1], state);
        } else {
            render_compact_hw_net_detail(frame, area, state);
        }
        return;
    }

    let (top_h, mid_h, min_proc_h) = if area.height < 26 {
        (6u16, 5u16, 6u16)
    } else {
        (8u16, 6u16, 8u16)
    };

    let (header_opt, top_area, mid_area, bot_area) = if show_header {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(top_h),
                Constraint::Length(mid_h),
                Constraint::Min(min_proc_h),
            ])
            .split(area);
        (Some(rows[0]), rows[1], rows[2], rows[3])
    } else {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(top_h),
                Constraint::Length(mid_h),
                Constraint::Min(min_proc_h),
            ])
            .split(area);
        (None, rows[0], rows[1], rows[2])
    };

    if let Some(header_area) = header_opt {
        render_health_header(frame, header_area, state);
    }

    // Top: CPU Total + Per-Core Meter Grid | RAM & Swap + Temps
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
        .split(top_area);

    render_cpu_panel(frame, top_cols[0], state);
    render_mem_temp_panel(frame, top_cols[1], state);

    // Middle: Network RX/TX sparkline | Disk space & I/O
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(mid_area);

    let net_label = state
        .resources
        .as_ref()
        .map(|r| {
            if mid_cols[0].width < 46 {
                format!(
                    "↓{} ↑{}",
                    format_rate(r.net_rx_bytes_per_sec),
                    format_rate(r.net_tx_bytes_per_sec),
                )
            } else {
                format!(
                    "↓ {} ({}) | ↑ {} ({})",
                    format_rate(r.net_rx_bytes_per_sec),
                    format_compact_bytes(r.net_total_rx_bytes),
                    format_rate(r.net_tx_bytes_per_sec),
                    format_compact_bytes(r.net_total_tx_bytes),
                )
            }
        })
        .unwrap_or_else(|| tr(state.language, "dash.sampling").to_string());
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

    // Bottom: Scrollable & Sortable Top Processes Table (+ Top Networked Processes when space permits)
    let show_net_procs = state.last_layout_tier.shows_inspector()
        && (bot_area.width >= 115 || bot_area.height >= 11);
    if show_net_procs {
        if bot_area.width >= 115 {
            let bot_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
                .split(bot_area);
            render_top_processes(frame, bot_cols[0], state);
            render_networked_processes(frame, bot_cols[1], state);
        } else {
            let net_h = if bot_area.height >= 15 { 7u16 } else { 5u16 };
            let bot_rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(6), Constraint::Length(net_h)])
                .split(bot_area);
            render_top_processes(frame, bot_rows[0], state);
            render_networked_processes(frame, bot_rows[1], state);
        }
    } else {
        render_top_processes(frame, bot_area, state);
    }
}

fn render_health_header(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let palette = state.palette();
    let mut spans = Vec::new();
    if let Some(health) = state.system_health_score() {
        let grade_lbl = format_health_grade_label(health.grade, state.language);
        let h_style = health_grade_style(health.grade, &palette);
        spans.push(Span::styled(
            format!(" {}: ", tr(state.language, "health.label")),
            palette.muted_style(),
        ));
        spans.push(Span::styled(
            format!("{}/100 ({grade_lbl})", health.score),
            h_style,
        ));
        if let Some(failing) = state
            .predictive_smart_reports
            .iter()
            .find(|r| r.grade == SmartHealthGrade::Failing || r.recommend_image_first)
        {
            let g = glyphs(state.icon_set);
            spans.push(Span::styled("  │  ", palette.subtle_border_style()));
            let used_w: usize = spans.iter().map(Span::width).sum();
            let avail = (area.width as usize).saturating_sub(used_w + 1);
            let alert = truncate_display(
                &format!(
                    "{} {}: {} — {}",
                    g.warn,
                    failing.device_id,
                    tr(state.language, "smart.failing"),
                    tr(state.language, "smart.image_first_cta")
                ),
                avail,
            );
            spans.push(Span::styled(
                alert,
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            ));
        } else if let Some(warn) = health.warnings.first() {
            let g = glyphs(state.icon_set);
            let warn_style = if health.grade == HealthGrade::Critical {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(palette.warning)
            };
            spans.push(Span::styled("  │  ", palette.subtle_border_style()));
            let used_w: usize = spans.iter().map(Span::width).sum();
            let avail = (area.width as usize).saturating_sub(used_w + 1);
            let warn_trim = truncate_display(&format!("{} {warn}", g.warn), avail);
            spans.push(Span::styled(warn_trim, warn_style));
        } else {
            spans.push(Span::styled("  │  ", palette.subtle_border_style()));
            let used_w: usize = spans.iter().map(Span::width).sum();
            let avail = (area.width as usize).saturating_sub(used_w + 1);
            let hint_trim = truncate_display(tr(state.language, "monitor.refresh_hint"), avail);
            spans.push(Span::styled(hint_trim, palette.muted_style()));
        }
    } else {
        spans.push(Span::styled(
            format!(
                " {}: —  │  {}",
                tr(state.language, "health.label"),
                tr(state.language, "dash.sampling")
            ),
            palette.muted_style(),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.base_style()),
        area,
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

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(res) = &state.resources else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "dash.sampling")).style(palette.muted_style()),
            inner,
        );
        return;
    };

    if res.cpu_per_core.is_empty() {
        frame.render_widget(
            Paragraph::new(format!(
                "{}: {:.1}%",
                tr(state.language, "monitor.cpu_total"),
                res.cpu_total_percent
            ))
            .style(Style::default().fg(palette.accent)),
            inner,
        );
        return;
    }

    let num_cols: usize = if area.width < 52 || inner.width < 42 {
        2
    } else if inner.width >= 76 {
        4
    } else {
        3
    };
    let visible_rows = inner.height as usize;
    let total_cores = res.cpu_per_core.len();
    let total_slots = num_cols * visible_rows;
    let needs_summary = total_cores > total_slots;

    let display_count = if needs_summary {
        if visible_rows >= 2 {
            (visible_rows - 1) * num_cols
        } else {
            num_cols.saturating_sub(1)
        }
    } else {
        total_cores
    };

    let gap_w = if num_cols > 1 { 1usize } else { 0usize };
    let total_gaps = gap_w * num_cols.saturating_sub(1);
    let col_w = (inner.width as usize)
        .saturating_sub(total_gaps)
        .checked_div(num_cols)
        .unwrap_or(0);
    if col_w < 8 {
        frame.render_widget(
            Paragraph::new(format!(
                "CPU {:.1}% ({total_cores}c)",
                res.cpu_total_percent
            ))
            .style(Style::default().fg(palette.accent)),
            inner,
        );
        return;
    }

    let idx_w = if total_cores >= 100 {
        4usize
    } else if total_cores >= 10 {
        3usize
    } else {
        2usize
    };
    let pct_w = 4usize; // e.g. "100%" or " 42%"
    let bar_w = col_w.saturating_sub(idx_w + 1 + 1 + pct_w).clamp(3, 12);

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(visible_rows);
    let rows_to_draw = if needs_summary && visible_rows >= 2 {
        visible_rows - 1
    } else {
        visible_rows
    };

    for r in 0..rows_to_draw {
        let mut spans: Vec<Span<'static>> = Vec::new();
        for c in 0..num_cols {
            let core_idx = r * num_cols + c;
            if c > 0 {
                spans.push(Span::raw(" "));
            }
            if core_idx < display_count {
                let pct = res.cpu_per_core[core_idx].clamp(0.0, 100.0);
                let val = pct.round() as u64;
                let color = if val >= 85 {
                    palette.danger
                } else if val >= 60 {
                    palette.warning
                } else {
                    palette.accent
                };
                let bar = fractional_bar(f64::from(pct) / 100.0, bar_w, state.icon_set);
                let label = format!("C{core_idx:<w$}", w = idx_w - 1);
                let pct_str = format!("{val:>3}%");
                let cell_used = idx_w + 1 + bar_w + 1 + pct_w;
                let pad = col_w.saturating_sub(cell_used);

                spans.push(Span::styled(label, palette.muted_style()));
                spans.push(Span::raw(" "));
                spans.push(Span::styled(bar, Style::default().fg(color)));
                spans.push(Span::raw(" "));
                spans.push(Span::styled(
                    pct_str,
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ));
                if pad > 0 {
                    spans.push(Span::raw(" ".repeat(pad)));
                }
            } else if needs_summary && visible_rows == 1 && c == num_cols - 1 {
                let rem = &res.cpu_per_core[display_count..];
                let avg = rem.iter().copied().sum::<f32>() / rem.len().max(1) as f32;
                let txt = truncate_display(&format!("+{}c ~{:.0}%", rem.len(), avg), col_w);
                spans.push(Span::styled(txt, palette.muted_style()));
            } else {
                spans.push(Span::raw(" ".repeat(col_w)));
            }
        }
        lines.push(Line::from(spans));
    }

    if needs_summary && visible_rows >= 2 {
        let rem = &res.cpu_per_core[display_count..];
        let avg = rem.iter().copied().sum::<f32>() / rem.len().max(1) as f32;
        let max_v = rem.iter().copied().fold(0.0f32, f32::max);
        let summary = truncate_display(
            &format!(
                "+{} {} ({} {:.0}%, {} {:.0}%)",
                rem.len(),
                tr(state.language, "monitor.more_cores_fmt"),
                tr(state.language, "monitor.avg_short"),
                avg,
                tr(state.language, "monitor.max_short"),
                max_v
            ),
            inner.width as usize,
        );
        lines.push(Line::from(Span::styled(summary, palette.muted_style())));
    }

    frame.render_widget(Paragraph::new(lines), inner);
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

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(res) = &state.resources else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "dash.sampling")).style(palette.muted_style()),
            inner,
        );
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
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
    let ram_label = if inner.width < 36 {
        format!(
            "RAM {}/{}",
            format_compact_bytes(res.mem_used_bytes),
            format_compact_bytes(res.mem_total_bytes),
        )
    } else {
        format!(
            "RAM {} / {} ({} {})",
            format_bytes(res.mem_used_bytes),
            format_bytes(res.mem_total_bytes),
            tr(state.language, "monitor.avail_short"),
            format_bytes(res.mem_available_bytes),
        )
    };
    let ram_gauge = Gauge::default()
        .label(ram_label)
        .gauge_style(Style::default().fg(palette.info).bg(palette.surface))
        .ratio(ram_ratio);
    frame.render_widget(ram_gauge, chunks[0]);

    if chunks.len() > 1 && chunks[1].height > 0 {
        let swap_ratio = if res.swap_total_bytes > 0 {
            (res.swap_used_bytes as f64 / res.swap_total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let swap_label = if inner.width < 36 {
            format!(
                "Swap {}/{}",
                format_compact_bytes(res.swap_used_bytes),
                format_compact_bytes(res.swap_total_bytes),
            )
        } else {
            format!(
                "Swap {} / {}",
                format_bytes(res.swap_used_bytes),
                format_bytes(res.swap_total_bytes),
            )
        };
        let swap_gauge = Gauge::default()
            .label(swap_label)
            .gauge_style(Style::default().fg(palette.warning).bg(palette.surface))
            .ratio(swap_ratio);
        frame.render_widget(swap_gauge, chunks[1]);
    }

    if chunks.len() > 2 && chunks[2].height > 0 {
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

        let text = if inner.width < 40 {
            format!(
                "CPU {cpu_temp} · GPU {gpu_temp} | {} {:.2} {:.2}",
                tr(state.language, "monitor.load_label"),
                res.load_avg[0],
                res.load_avg[1]
            )
        } else {
            format!(
                "CPU: {cpu_temp}  |  GPU: {gpu_temp} ({gpu_use})  |  {}: {:.2} {:.2} {:.2}",
                tr(state.language, "monitor.load_label"),
                res.load_avg[0],
                res.load_avg[1],
                res.load_avg[2]
            )
        };
        let mut sensor_lines = vec![Line::from(Span::styled(
            text,
            Style::default().fg(palette.fg),
        ))];
        if state.last_layout_tier.shows_inspector()
            && chunks[2].height >= 2
            && let Some(hw) = &state.hardware_health
            && let Some(bat) = &hw.battery
        {
            sensor_lines.push(format_battery_line(bat, state.language, &palette));
        }
        frame.render_widget(
            Paragraph::new(sensor_lines)
                .wrap(Wrap { trim: true })
                .style(palette.base_style()),
            chunks[2],
        );
    }
}

fn format_battery_line(
    bat: &BatteryHealth,
    lang: Language,
    palette: &ThemePalette,
) -> Line<'static> {
    if !bat.present {
        return Line::from(vec![
            Span::styled(
                format!("{} ", tr(lang, "monitor.bat_label")),
                palette.muted_style(),
            ),
            Span::styled(tr(lang, "monitor.bat_none"), palette.muted_style()),
        ]);
    }
    let pct_str = bat
        .percent
        .map(|p| format!("{p:.0}%"))
        .unwrap_or_else(|| "—".to_string());
    let mut details = Vec::new();
    if let Some(cap) = bat.max_capacity_percent {
        details.push(format!("{cap:.0}% {}", tr(lang, "monitor.cap_short")));
    }
    if let Some(cyc) = bat.cycle_count {
        details.push(format!("{cyc} {}", tr(lang, "monitor.cyc_short")));
    }
    let chg = if bat.charging {
        format!(" [{}]", tr(lang, "monitor.charging_short"))
    } else {
        String::new()
    };
    let detail_part = if details.is_empty() {
        String::new()
    } else {
        format!(" ({})", details.join(", "))
    };
    let bat_color = if bat.percent.is_some_and(|p| p < 15.0)
        || bat.max_capacity_percent.is_some_and(|c| c < 60.0)
    {
        palette.danger
    } else if bat.max_capacity_percent.is_some_and(|c| c < 75.0) {
        palette.warning
    } else {
        palette.success
    };
    Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "monitor.bat_label")),
            palette.muted_style(),
        ),
        Span::styled(
            format!("{pct_str}{chg}{detail_part}"),
            Style::default().fg(bat_color),
        ),
    ])
}

fn format_smart_grade(
    grade: SmartHealthGrade,
    lang: Language,
    palette: &ThemePalette,
) -> (&'static str, Style) {
    match grade {
        SmartHealthGrade::Healthy => (
            tr(lang, "smart.healthy"),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        SmartHealthGrade::Warning => (
            tr(lang, "smart.warning"),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        SmartHealthGrade::Failing => (
            tr(lang, "smart.failing"),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), palette.muted_style()),
    }
}

fn format_smart_protocol(proto: SmartProtocol) -> &'static str {
    match proto {
        SmartProtocol::Nvme => "NVMe",
        SmartProtocol::Sata => "SATA",
        SmartProtocol::Sas => "SAS",
        SmartProtocol::Unknown => "Unknown",
    }
}

fn format_predictive_smart_sectors(report: &SmartPredictiveReport) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(v) = report.reallocated_sectors {
        parts.push(format!("Realloc:{v}"));
    }
    if let Some(v) = report.reported_uncorrect {
        parts.push(format!("Uncorr:{v}"));
    }
    if let Some(v) = report.command_timeouts {
        parts.push(format!("CmdTO:{v}"));
    }
    if let Some(v) = report.pending_sectors {
        parts.push(format!("Pend:{v}"));
    }
    if let Some(v) = report.uncorrectable_sectors {
        parts.push(format!("OffUncorr:{v}"));
    }
    if let Some(v) = report.nvme_available_spare {
        parts.push(format!("Spare:{v}%"));
    }
    if let Some(v) = report.nvme_media_errors {
        parts.push(format!("MediaErr:{v}"));
    }
    if let Some(v) = report.nvme_critical_warning
        && v > 0
    {
        parts.push(format!("CritWarn:0x{v:02x}"));
    }
    parts
}

fn format_predictive_smart_compact_line(
    report: &SmartPredictiveReport,
    trend: Option<&SmartTrendDelta>,
    lang: Language,
    palette: &ThemePalette,
) -> Line<'static> {
    let (grade_lbl, grade_style) = format_smart_grade(report.grade, lang, palette);
    let mut extra = format_predictive_smart_sectors(report);
    if let Some(t) = report.temperature_c {
        extra.push(format!("{t}°C"));
    }
    if let Some(w) = report.wear_percent {
        extra.push(format!("{w}% {}", tr(lang, "monitor.smart_wear")));
    }
    let mut spans = vec![
        Span::styled(
            format!("{} {}: ", tr(lang, "monitor.smart_label"), report.device_id),
            palette.muted_style(),
        ),
        Span::styled(format!("[{grade_lbl}]"), grade_style),
    ];
    if !extra.is_empty() {
        spans.push(Span::styled(
            format!(" {}", extra.join(" ")),
            palette.muted_style(),
        ));
    }
    if let Some(trd) = trend
        && trd.worsening
    {
        spans.push(Span::styled(
            format!(" ({})", trd.summary),
            Style::default().fg(palette.warning),
        ));
    }
    if report.recommend_image_first {
        spans.push(Span::styled(
            format!(" · {}", tr(lang, "smart.image_first_cta")),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ));
    }
    Line::from(spans)
}

fn format_smart_disk_line(
    disk: &DiskSmartHealth,
    lang: Language,
    palette: &ThemePalette,
) -> Line<'static> {
    let is_failing = disk.healthy == Some(false) || disk.wear_percent_used.is_some_and(|w| w >= 95);
    let is_elevated = disk.wear_percent_used.is_some_and(|w| w >= 80);
    let (status_txt, status_style) = if is_failing {
        (
            tr(lang, "monitor.smart_failing"),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )
    } else if is_elevated {
        (
            tr(lang, "health.warning"),
            Style::default().fg(palette.warning),
        )
    } else if disk.healthy == Some(true) {
        (
            tr(lang, "health.healthy"),
            Style::default().fg(palette.success),
        )
    } else {
        (tr(lang, "monitor.smart_unknown"), palette.muted_style())
    };

    let mut details = Vec::new();
    if let Some(wear) = disk.wear_percent_used {
        details.push(format!("{wear}% {}", tr(lang, "monitor.smart_wear")));
    }
    if let Some(temp) = disk.temperature_celsius {
        details.push(format!("{temp:.0}°C"));
    }
    let detail_str = if details.is_empty() {
        String::new()
    } else {
        format!(" ({})", details.join(", "))
    };

    Line::from(vec![
        Span::styled(
            format!("{} {}: ", tr(lang, "monitor.smart_label"), disk.device),
            palette.muted_style(),
        ),
        Span::styled(status_txt, status_style),
        Span::styled(detail_str, palette.muted_style()),
    ])
}

fn render_disk_io_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "monitor.disk_io")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let pred_reports = if state.last_layout_tier.shows_inspector() {
        state.predictive_smart_reports.as_slice()
    } else {
        &[]
    };
    let smart_disks = if state.last_layout_tier.shows_inspector() {
        state
            .hardware_health
            .as_ref()
            .map(|hw| hw.smart_disks.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };

    let mut ordered_pred: Vec<(usize, &SmartPredictiveReport)> =
        pred_reports.iter().enumerate().collect();
    ordered_pred.sort_by_key(|(_, r)| match r.grade {
        SmartHealthGrade::Failing => 0u8,
        SmartHealthGrade::Warning => 1,
        SmartHealthGrade::Healthy => 2,
        SmartHealthGrade::Unknown => 3,
    });

    let avail_h = inner.height as usize;
    let disk_count = state.resources.as_ref().map_or(0, |r| r.disks.len());
    let total_smart_lines = smart_disks.len() + ordered_pred.len();
    let smart_slots = if total_smart_lines == 0 {
        0
    } else if disk_count > 0 {
        total_smart_lines.min(avail_h.saturating_sub(disk_count.min(2)).max(1))
    } else {
        total_smart_lines.min(avail_h)
    };
    let max_disk_rows = avail_h.saturating_sub(smart_slots);
    let bar_w = if inner.width < 42 { 6 } else { 10 };

    let mut lines: Vec<Line<'_>> = if let Some(res) = &state.resources {
        res.disks
            .iter()
            .take(max_disk_rows)
            .map(|d| {
                let total = d.total_bytes.max(1);
                let used = d.total_bytes.saturating_sub(d.available_bytes);
                let ratio = (used as f64 / total as f64).clamp(0.0, 1.0);
                let pct = (ratio * 100.0).round() as u64;
                let bar_color = if ratio >= 0.9 {
                    palette.danger
                } else if ratio >= 0.75 {
                    palette.warning
                } else {
                    palette.success
                };
                let bar = fractional_bar(ratio, bar_w, state.icon_set);
                let mount_str = truncate_display(&d.mount_point.display().to_string(), 10);
                let rw = format!(
                    "R:{} W:{}",
                    format_compact_bytes(d.read_bytes_per_sec as u64),
                    format_compact_bytes(d.write_bytes_per_sec as u64),
                );
                let space = if inner.width < 42 {
                    format!(
                        "{} {}",
                        format_compact_bytes(d.available_bytes),
                        tr(state.language, "monitor.free_short")
                    )
                } else {
                    format!(
                        "{pct:>3}% ({}/{})",
                        format_compact_bytes(d.available_bytes),
                        format_compact_bytes(d.total_bytes)
                    )
                };

                Line::from(vec![
                    Span::styled(format!("{mount_str} "), Style::default().fg(palette.fg)),
                    Span::styled(bar, Style::default().fg(bar_color)),
                    Span::raw(" "),
                    Span::styled(space, Style::default().fg(palette.info)),
                    Span::raw(" "),
                    Span::styled(rw, palette.muted_style()),
                ])
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut remaining_smart = smart_slots;
    for disk in smart_disks {
        if remaining_smart == 0 {
            break;
        }
        lines.push(format_smart_disk_line(disk, state.language, &palette));
        remaining_smart -= 1;
    }
    for (idx, report) in ordered_pred {
        if remaining_smart == 0 {
            break;
        }
        lines.push(format_predictive_smart_compact_line(
            report,
            state.predictive_smart_trends.get(idx),
            state.language,
            &palette,
        ));
        remaining_smart -= 1;
    }

    if !lines.is_empty() {
        frame.render_widget(Paragraph::new(lines), inner);
    }
}

fn render_networked_processes(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let title = format!(
        " {} ({}) ",
        tr(state.language, "monitor.net_procs_title"),
        state.process_network.len()
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if state.process_network.is_empty() {
        frame.render_widget(
            Paragraph::new(tr(state.language, "monitor.net_procs_empty"))
                .style(palette.muted_style()),
            inner,
        );
        return;
    }

    let lines: Vec<Line<'static>> = state
        .process_network
        .iter()
        .take(inner.height as usize)
        .map(|p| {
            let udp_part = if p.udp_sockets > 0 {
                format!(" · {} udp", p.udp_sockets)
            } else {
                String::new()
            };
            let listen_style = if p.tcp_listen > 0 {
                Style::default().fg(palette.success)
            } else {
                palette.muted_style()
            };
            Line::from(vec![
                Span::styled(format!("{:>6} ", p.pid), palette.muted_style()),
                Span::styled(
                    format!("{}: ", p.process_name),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "{} {}",
                        p.tcp_established,
                        tr(state.language, "monitor.est_short")
                    ),
                    Style::default().fg(palette.info),
                ),
                Span::styled(" / ", palette.muted_style()),
                Span::styled(
                    format!(
                        "{} {}",
                        p.tcp_listen,
                        tr(state.language, "monitor.listen_short")
                    ),
                    listen_style,
                ),
                Span::styled(udp_part, palette.muted_style()),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_compact_hw_net_detail(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let title = format!(
        " {} · {} ",
        tr(state.language, "monitor.hw_net_title"),
        tr(state.language, "cleaner.back_list_hint")
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(Span::styled(
        tr(state.language, "cleaner.back_list_hint"),
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));

    // 1. Hardware Health & Battery
    lines.push(Line::from(Span::styled(
        tr(state.language, "monitor.hw_section"),
        palette.title_style(),
    )));
    if let Some(hw) = &state.hardware_health {
        if let Some(bat) = &hw.battery {
            lines.push(format_battery_line(bat, state.language, &palette));
            if !bat.detail.is_empty() {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(bat.detail.clone(), palette.muted_style()),
                ]));
            }
        } else {
            lines.push(Line::from(Span::styled(
                tr(state.language, "monitor.no_battery"),
                palette.muted_style(),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "monitor.no_battery"),
            palette.muted_style(),
        )));
    }
    lines.push(Line::from(""));

    // 2. Disk S.M.A.R.T. & Storage
    lines.push(Line::from(Span::styled(
        if !state.predictive_smart_reports.is_empty() {
            tr(state.language, "smart.title")
        } else {
            tr(state.language, "monitor.smart_section")
        },
        palette.title_style(),
    )));
    let smart_disks = state
        .hardware_health
        .as_ref()
        .map(|hw| hw.smart_disks.as_slice())
        .unwrap_or(&[]);
    if !state.predictive_smart_reports.is_empty() {
        for (idx, report) in state.predictive_smart_reports.iter().enumerate() {
            let (grade_lbl, grade_style) =
                format_smart_grade(report.grade, state.language, &palette);
            lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        "{} [{}] ",
                        report.device_id,
                        format_smart_protocol(report.protocol)
                    ),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("[{grade_lbl}]"), grade_style),
                Span::styled(format!(" {}", report.model), palette.muted_style()),
            ]));
            let mut metrics = format_predictive_smart_sectors(report);
            if let Some(temp) = report.temperature_c {
                metrics.push(format!("{temp}°C"));
            }
            if let Some(wear) = report.wear_percent {
                metrics.push(format!(
                    "{wear}% {}",
                    tr(state.language, "monitor.smart_wear")
                ));
            }
            if !metrics.is_empty() {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(metrics.join(" · "), palette.muted_style()),
                ]));
            }
            if let Some(trend) = state.predictive_smart_trends.get(idx) {
                let trend_style = if trend.worsening {
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD)
                } else {
                    palette.muted_style()
                };
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(trend.summary.clone(), trend_style),
                ]));
            }
            for reason in &report.reasons {
                lines.push(Line::from(vec![
                    Span::raw("  • "),
                    Span::styled(reason.clone(), Style::default().fg(palette.warning)),
                ]));
            }
            if report.recommend_image_first {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        format!(
                            "{} — {}",
                            tr(state.language, "smart.image_first_cta"),
                            tr(state.language, "smart.gate_blocked")
                        ),
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
        }
    } else if smart_disks.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "monitor.no_smart_disks"),
            palette.muted_style(),
        )));
    } else {
        for disk in smart_disks {
            lines.push(format_smart_disk_line(disk, state.language, &palette));
            let mut extra_parts = Vec::new();
            if let Some(model) = &disk.model {
                extra_parts.push(model.clone());
            }
            if let Some(poh) = disk.power_on_hours {
                extra_parts.push(format!("{poh} {}", tr(state.language, "monitor.poh_short")));
            }
            if let Some(tbw) = disk.data_units_written_tb {
                extra_parts.push(format!(
                    "{tbw:.1} {}",
                    tr(state.language, "monitor.tbw_short")
                ));
            }
            if !extra_parts.is_empty() {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(extra_parts.join(" · "), palette.muted_style()),
                ]));
            }
        }
    }
    if let Some(res) = &state.resources {
        for d in &res.disks {
            let total = d.total_bytes.max(1);
            let used = d.total_bytes.saturating_sub(d.available_bytes);
            let pct = ((used as f64 / total as f64).clamp(0.0, 1.0) * 100.0).round() as u64;
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {} ", d.mount_point.display()),
                    Style::default().fg(palette.fg),
                ),
                Span::styled(
                    format!(
                        "{pct}% ({} {} / {}) · R:{} W:{}",
                        format_compact_bytes(d.available_bytes),
                        tr(state.language, "monitor.free_short"),
                        format_compact_bytes(d.total_bytes),
                        format_compact_bytes(d.read_bytes_per_sec as u64),
                        format_compact_bytes(d.write_bytes_per_sec as u64),
                    ),
                    palette.muted_style(),
                ),
            ]));
        }
    }
    lines.push(Line::from(""));

    // 3. Top Networked Processes
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "monitor.net_procs_title"),
            state.process_network.len()
        ),
        palette.title_style(),
    )));
    if state.process_network.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "monitor.net_procs_empty"),
            palette.muted_style(),
        )));
    } else {
        for p in &state.process_network {
            let udp_part = if p.udp_sockets > 0 {
                format!(" · {} udp", p.udp_sockets)
            } else {
                String::new()
            };
            let listen_style = if p.tcp_listen > 0 {
                Style::default().fg(palette.success)
            } else {
                palette.muted_style()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{:>6} ", p.pid), palette.muted_style()),
                Span::styled(
                    format!("{}: ", p.process_name),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "{} {}",
                        p.tcp_established,
                        tr(state.language, "monitor.est_short")
                    ),
                    Style::default().fg(palette.info),
                ),
                Span::styled(" / ", palette.muted_style()),
                Span::styled(
                    format!(
                        "{} {}",
                        p.tcp_listen,
                        tr(state.language, "monitor.listen_short")
                    ),
                    listen_style,
                ),
                Span::styled(udp_part, palette.muted_style()),
            ]));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_top_processes(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.top_processes_total_count();
    let procs = state.filtered_top_processes();
    let row_count = procs.len();

    let title = format!(
        " {} ({row_count}) ",
        tr(state.language, "monitor.processes")
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));

    if state.resources.is_none() {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.monitor_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(tr(state.language, "monitor.no_telemetry")).style(palette.muted_style()),
            inner,
        );
        return;
    }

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

    let rows: Vec<Row<'_>> = procs
        .into_iter()
        .map(|p| {
            let cpu_style = if p.cpu_percent >= 80.0 {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else if p.cpu_percent >= 40.0 {
                Style::default().fg(palette.warning)
            } else {
                Style::default().fg(palette.fg)
            };
            Row::new(vec![
                Cell::from(p.pid.to_string()),
                Cell::from(p.name.clone()),
                Cell::from(Span::styled(format!("{:.1}%", p.cpu_percent), cpu_style)),
                Cell::from(format_bytes(p.mem_bytes)),
                Cell::from(format_rate(p.disk_write_bytes_per_sec)),
            ])
        })
        .collect();

    let mut table_state = std::mem::take(&mut state.monitor_table_state);
    if rows.is_empty() {
        state.list_body_area = Rect::default();
        table_state.select(None);
    } else {
        state.list_body_area = Rect::new(
            table_area.x,
            table_area.y.saturating_add(1),
            table_area.width,
            table_area.height.saturating_sub(1),
        );
        let selected_idx = state.monitor_selected.min(rows.len() - 1);
        table_state.select(Some(selected_idx));
    }

    let active_hdr_style = Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
    let pid_hdr = if state.process_sort == ProcessSort::Pid {
        Cell::from(Span::styled("PID ▲", active_hdr_style))
    } else {
        Cell::from(Span::styled("PID", palette.title_style()))
    };
    let cpu_hdr = if state.process_sort == ProcessSort::Cpu {
        Cell::from(Span::styled("CPU ▼", active_hdr_style))
    } else {
        Cell::from(Span::styled("CPU%", palette.title_style()))
    };
    let ram_hdr = if state.process_sort == ProcessSort::Memory {
        Cell::from(Span::styled("RAM ▼", active_hdr_style))
    } else {
        Cell::from(Span::styled("RAM", palette.title_style()))
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(14),
            Constraint::Length(9),
            Constraint::Length(12),
            Constraint::Length(14),
        ],
    )
    .header(Row::new(vec![
        pid_hdr,
        Cell::from(Span::styled(
            tr(state.language, "monitor.col_process"),
            palette.title_style(),
        )),
        cpu_hdr,
        ram_hdr,
        Cell::from(Span::styled(
            tr(state.language, "monitor.col_disk_write"),
            palette.title_style(),
        )),
    ]))
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");

    frame.render_stateful_widget(table, table_area, &mut table_state);
    state.monitor_table_state = table_state;
}
