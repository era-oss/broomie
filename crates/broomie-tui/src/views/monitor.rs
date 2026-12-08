use broomie_core::Language;
use broomie_core::monitor::{
    BandwidthCaptureMode, BatteryHealth, BootPhaseKind, DiskSmartHealth, HealthGrade,
    PsiResourceMetrics, SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartTrendDelta,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Line as CanvasLine};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Gauge, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, MonitorSubView, ProcessSort, clamp_index};
use crate::components::widgets::{
    LayoutTier, compute_viewport_window, format_bytes, format_compact_bytes,
    format_health_grade_label, format_rate, fractional_bar, glyphs, health_grade_style,
    render_inline_search_bar, render_scrollable_paragraph, render_subview_strip,
    render_windowed_table, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_pick};
use crate::theme::ThemePalette;

/// Renders `[5] Monitor`: `80×24`-safe vertical layout with multi-column CPU core meters,
/// RAM/Swap/Sensors, Network sparkline, Disk Space & I/O bars, and scrollable/sortable Top Processes.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let show_subview_strip = state.monitor_subview != MonitorSubView::Overview || area.height >= 12;
    let body_area = if show_subview_strip {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        let (lbl_overview, lbl_bw, lbl_sensors, lbl_boot, lbl_net_intel, lbl_triggers, lbl_radar) =
            if area.width >= 150 {
                (
                    tr_pick(state.language, "Overview", "Tổng quan"),
                    tr(state.language, "telemetry.bandwidth.title"),
                    tr(state.language, "telemetry.sensors.title"),
                    tr(state.language, "telemetry.boot.title"),
                    tr(state.language, "net_tm.title"),
                    tr(state.language, "triggers.tab_label"),
                    tr(state.language, "tab.junk_radar"),
                )
            } else {
                (
                    tr_pick(state.language, "Overview", "Tổng quan"),
                    tr_pick(state.language, "Bandwidth", "Băng thông"),
                    tr_pick(state.language, "Sensors", "Cảm biến"),
                    tr_pick(state.language, "Boot", "Khởi động"),
                    tr_pick(state.language, "Net", "Mạng"),
                    tr(state.language, "triggers.tab_label"),
                    tr(state.language, "tab.short.junk_radar"),
                )
            };
        let visible = MonitorSubView::visible_list(state.ui_mode());
        let sub_labels: Vec<&str> = visible
            .iter()
            .map(|s| match s {
                MonitorSubView::Overview => lbl_overview,
                MonitorSubView::Bandwidth => lbl_bw,
                MonitorSubView::Sensors => lbl_sensors,
                MonitorSubView::Boot => lbl_boot,
                MonitorSubView::NetworkIntel => lbl_net_intel,
                MonitorSubView::TriggersLocks => lbl_triggers,
                MonitorSubView::JunkRadar => lbl_radar,
            })
            .collect();
        let active_idx = visible
            .iter()
            .position(|&s| s == state.monitor_subview)
            .unwrap_or(0);
        let right_badge = if state.monitor_preset_mode {
            Some(Span::styled(
                format!(" {} ", tr(state.language, "monitor.preset_mode_banner")),
                palette.pill_warning_style(),
            ))
        } else {
            match state.monitor_subview {
                MonitorSubView::Overview => {
                    let mode_lbl = if state.monitor_app_groups_mode {
                        tr(state.language, "app_group.view_apps")
                    } else {
                        tr(state.language, "app_group.view_processes")
                    };
                    Some(Span::styled(
                        format!(" #{} · {mode_lbl} ", state.active_monitor_preset),
                        palette.pill_secondary_style(),
                    ))
                }
                MonitorSubView::Bandwidth => state.process_bandwidth.as_ref().map(|bw| {
                    let mode_lbl = match bw.capture_mode {
                        BandwidthCaptureMode::KernelZeroDriver => {
                            tr(state.language, "telemetry.bandwidth.zero_driver")
                        }
                        BandwidthCaptureMode::LinuxPacketCapNetRaw => {
                            tr(state.language, "telemetry.bandwidth.cap_net_raw")
                        }
                        BandwidthCaptureMode::Unavailable => {
                            tr_pick(state.language, "Unavailable", "Không khả dụng")
                        }
                    };
                    Span::styled(format!(" {mode_lbl} "), palette.pill_secondary_style())
                }),
                MonitorSubView::NetworkIntel => {
                    if state.config.network_silent_mode {
                        Some(Span::styled(
                            format!(" {} ", tr(state.language, "anomalies.suppressed_badge")),
                            palette.pill_warning_style(),
                        ))
                    } else {
                        None
                    }
                }
                MonitorSubView::TriggersLocks => {
                    let badge = if state.config.probalance_policy.enabled {
                        let cnt = state
                            .last_probalance_report
                            .as_ref()
                            .map_or(0, |r| r.outcomes.len());
                        tr_fmt(
                            state.language,
                            "probalance.status_active",
                            &[("count", &cnt.to_string())],
                        )
                    } else {
                        tr(state.language, "probalance.status_off").to_string()
                    };
                    Some(Span::styled(
                        format!(" {badge} "),
                        if state.config.probalance_policy.enabled {
                            palette.pill_success_style()
                        } else {
                            palette.pill_secondary_style()
                        },
                    ))
                }
                _ => None,
            }
        };
        let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
        render_subview_strip(
            frame,
            rows[0],
            &sub_labels,
            active_idx,
            right_badge,
            &palette,
            &mut subview_areas,
        );
        state.subview_bar_areas = subview_areas;
        rows[1]
    } else {
        area
    };

    match state.monitor_subview {
        MonitorSubView::Overview => render_overview(frame, body_area, state),
        MonitorSubView::Bandwidth => render_bandwidth_view(frame, body_area, state),
        MonitorSubView::Sensors => render_sensors_view(frame, body_area, state),
        MonitorSubView::Boot => render_boot_view(frame, body_area, state),
        MonitorSubView::NetworkIntel => render_network_intel_view(frame, body_area, state),
        MonitorSubView::TriggersLocks => render_triggers_locks_view(frame, body_area, state),
        MonitorSubView::JunkRadar => crate::views::junk_radar::render(frame, body_area, state),
    }
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

    let (top_h, mid_h, min_proc_h) = if area.height < 25 {
        (6u16, 5u16, 6u16)
    } else if area.height == 25 {
        (8u16, 5u16, 6u16)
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

    let net_rx_label = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "↓ {} ({})",
                format_rate(r.net_rx_bytes_per_sec),
                format_compact_bytes(r.net_total_rx_bytes),
            )
        })
        .unwrap_or_else(|| tr(state.language, "dash.sampling").to_string());
    let net_tx_label = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "↑ {} ({})",
                format_rate(r.net_tx_bytes_per_sec),
                format_compact_bytes(r.net_total_tx_bytes),
            )
        })
        .unwrap_or_else(|| tr(state.language, "dash.sampling").to_string());
    if mid_cols[0].height >= 6 {
        let net_split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(mid_cols[0]);
        render_braille_history_card(
            frame,
            net_split[0],
            &format!("{} RX ↓", tr(state.language, "monitor.network")),
            &net_rx_label,
            &state.net_rx_history,
            None,
            palette.accent_secondary,
            &palette,
        );
        render_braille_history_card(
            frame,
            net_split[1],
            &format!("{} TX ↑", tr(state.language, "monitor.network")),
            &net_tx_label,
            &state.net_tx_history,
            None,
            palette.info,
            &palette,
        );
    } else {
        let net_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(mid_cols[0]);
        render_braille_history_card(
            frame,
            net_cols[0],
            "RX ↓",
            &net_rx_label,
            &state.net_rx_history,
            None,
            palette.accent_secondary,
            &palette,
        );
        render_braille_history_card(
            frame,
            net_cols[1],
            "TX ↑",
            &net_tx_label,
            &state.net_tx_history,
            None,
            palette.info,
            &palette,
        );
    }

    render_disk_io_panel(frame, mid_cols[1], state);

    // Bottom: Scrollable & Sortable Top Processes (or Aggregated Apps) + Top Networked Processes
    let show_net_procs = state.last_layout_tier.shows_inspector()
        && (bot_area.width >= 115 || bot_area.height >= 11);
    if show_net_procs {
        if bot_area.width >= 115 {
            let bot_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
                .split(bot_area);
            if state.monitor_app_groups_mode {
                render_aggregated_apps(frame, bot_cols[0], state);
            } else {
                render_top_processes(frame, bot_cols[0], state);
            }
            render_networked_processes(frame, bot_cols[1], state);
        } else {
            let net_h = if bot_area.height >= 15 { 7u16 } else { 5u16 };
            let bot_rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(6), Constraint::Length(net_h)])
                .split(bot_area);
            if state.monitor_app_groups_mode {
                render_aggregated_apps(frame, bot_rows[0], state);
            } else {
                render_top_processes(frame, bot_rows[0], state);
            }
            render_networked_processes(frame, bot_rows[1], state);
        }
    } else if state.monitor_app_groups_mode {
        render_aggregated_apps(frame, bot_area, state);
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
    if state.resources.is_some() {
        let live_lbl = tr_pick(state.language, " ● LIVE ", " ● TRỰC TIẾP ");
        spans.push(Span::styled(live_lbl, palette.pill_success_style()));
        spans.push(Span::raw(" "));
    }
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
        if let Some((dev, _prev, new_grade, _reasons)) = state.smart_transition_alerts.last() {
            let g = glyphs(state.icon_set);
            let grade_lbl = match new_grade {
                SmartHealthGrade::Healthy => tr(state.language, "smart.healthy"),
                SmartHealthGrade::Warning => tr(state.language, "smart.warning"),
                SmartHealthGrade::Failing => tr(state.language, "smart.failing"),
                SmartHealthGrade::Unknown => tr(state.language, "monitor.smart_unknown"),
            };
            spans.push(Span::styled("  │  ", palette.subtle_border_style()));
            let used_w: usize = spans.iter().map(Span::width).sum();
            let avail = (area.width as usize).saturating_sub(used_w + 1);
            let alert = truncate_display(
                &format!(
                    "{} {} [G]",
                    g.warn,
                    tr_fmt(
                        state.language,
                        "evac.alert_banner",
                        &[("device", dev), ("grade", grade_lbl)],
                    )
                ),
                avail,
            );
            spans.push(Span::styled(
                alert,
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            ));
        } else if let Some(failing) = state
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
                    "{} {}: {} — [G] {}",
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
    let cores_unit = tr_pick(state.language, "cores", "nhân");
    let title = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                " {} — {:.1}% ({} {cores_unit}) ",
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

    let (inner, braille_cpu_area) = if inner.height >= 4 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(2), Constraint::Length(2)])
            .split(inner);
        (split[0], Some(split[1]))
    } else {
        (inner, None)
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
        if let Some(graph_area) = braille_cpu_area {
            render_braille_canvas(
                frame,
                graph_area,
                &state.cpu_history,
                Some(100.0),
                palette.accent,
            );
        }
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
    if let Some(graph_area) = braille_cpu_area {
        render_braille_canvas(
            frame,
            graph_area,
            &state.cpu_history,
            Some(100.0),
            palette.accent,
        );
    }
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
        let inner_w = chunks[2].width.max(1);
        let text_rows: u16 = sensor_lines
            .iter()
            .map(|l| {
                let w = l.width() as u16;
                w.max(1).div_ceil(inner_w)
            })
            .sum::<u16>()
            .clamp(1, chunks[2].height);
        if chunks[2].height > text_rows {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(text_rows), Constraint::Min(1)])
                .split(chunks[2]);
            frame.render_widget(
                Paragraph::new(sensor_lines)
                    .wrap(Wrap { trim: true })
                    .style(palette.base_style()),
                split[0],
            );
            render_braille_canvas(
                frame,
                split[1],
                &state.mem_history,
                Some(100.0),
                palette.info,
            );
        } else {
            frame.render_widget(
                Paragraph::new(sensor_lines)
                    .wrap(Wrap { trim: true })
                    .style(palette.base_style()),
                chunks[2],
            );
        }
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
        lines.push(Line::from(Span::styled(
            tr(state.language, "bluetooth.batteries_title"),
            palette.title_style(),
        )));
        if hw.bluetooth_batteries.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("  {}", tr(state.language, "bluetooth.empty")),
                palette.muted_style(),
            )));
        } else {
            for bt in &hw.bluetooth_batteries {
                let pct = bt
                    .battery_percent
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "—".to_string());
                let chg = match bt.charging {
                    Some(true) => " ⚡",
                    _ => "",
                };
                lines.push(Line::from(format!(
                    "  {} ({}) · {pct}{chg}",
                    bt.name, bt.kind
                )));
            }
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

    append_energy_impact_lines(&mut lines, state, &palette);
    append_smart_story_and_homelab_lines(&mut lines, state, &palette);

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

    let (list_body_rect, start, end, selected_opt) = if row_count == 0 {
        (Rect::default(), 0, 0, None)
    } else {
        let body_area = Rect::new(
            table_area.x,
            table_area.y.saturating_add(1),
            table_area.width,
            table_area.height.saturating_sub(1),
        );
        let selected_idx = state.monitor_selected.min(row_count - 1);
        let (s, e) = compute_viewport_window(
            Some(selected_idx),
            state.monitor_table_state.offset(),
            body_area.height as usize,
            row_count,
        );
        (body_area, s, e, Some(selected_idx))
    };

    let rows: Vec<Row<'_>> = procs[start..end]
        .iter()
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
            let pwr_suffix = p
                .energy_impact_score
                .map(|s| format!(" · {s:.1}"))
                .unwrap_or_default();
            Row::new(vec![
                Cell::from(p.pid.to_string()),
                Cell::from(p.name.clone()),
                Cell::from(Span::styled(
                    format!("{:.1}%{pwr_suffix}", p.cpu_percent),
                    cpu_style,
                )),
                Cell::from(format_bytes(p.mem_bytes)),
                Cell::from(format_rate(p.disk_write_bytes_per_sec)),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(procs);
    state.list_body_area = list_body_rect;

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

    let mut table_state = std::mem::take(&mut state.monitor_table_state);
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        selected_opt,
        &mut table_state,
    );
    state.monitor_table_state = table_state;
}

fn render_bandwidth_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split && state.focus_pane == FocusPane::Inspector {
        state.list_body_area = Rect::default();
        render_bandwidth_hosts_panel(frame, area, state, true);
        return;
    }

    let (procs_area, hosts_area_opt) = if show_split {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else if area.height >= 18 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(6)])
            .split(area);
        (rows[0], Some(rows[1]))
    } else {
        (area, None)
    };

    let mode_lbl = state
        .process_bandwidth
        .as_ref()
        .map(|bw| match bw.capture_mode {
            BandwidthCaptureMode::KernelZeroDriver => tr(lang, "telemetry.bandwidth.zero_driver"),
            BandwidthCaptureMode::LinuxPacketCapNetRaw => {
                tr(lang, "telemetry.bandwidth.cap_net_raw")
            }
            BandwidthCaptureMode::Unavailable => tr_pick(lang, "Unavailable", "Không khả dụng"),
        })
        .unwrap_or("—");
    let total_str = state
        .process_bandwidth
        .as_ref()
        .map(|bw| {
            format!(
                "↓{} ↑{}",
                format_rate(bw.total_rx_bytes_per_sec as f64),
                format_rate(bw.total_tx_bytes_per_sec as f64)
            )
        })
        .unwrap_or_default();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(vec![
            Span::styled(
                format!(" {} ", tr(lang, "telemetry.bandwidth.title")),
                palette.title_style(),
            ),
            Span::styled(format!(" {mode_lbl} "), palette.pill_secondary_style()),
            Span::raw(" "),
            Span::styled(total_str, Style::default().fg(palette.info)),
        ]));
    let inner = block.inner(procs_area);
    frame.render_widget(block, procs_area);

    if inner.width > 0 && inner.height > 0 {
        let searching = state.search_active || !state.search_input.value().is_empty();
        let total_count = state
            .process_bandwidth
            .as_ref()
            .map_or(0, |b| b.processes.len());
        let procs = state.filtered_bandwidth_processes();
        let row_count = procs.len();

        let mut body_area = inner;
        if let Some(note) = state
            .process_bandwidth
            .as_ref()
            .and_then(|b| b.fallback_note.as_deref())
            && body_area.height >= 4
        {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(2)])
                .split(body_area);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    truncate_display(note, chunks[0].width as usize),
                    Style::default().fg(palette.warning),
                ))),
                chunks[0],
            );
            body_area = chunks[1];
        }
        if searching && body_area.height >= 2 {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(1)])
                .split(body_area);
            render_inline_search_bar(
                frame,
                chunks[0],
                state.search_input.value(),
                state.search_active,
                row_count,
                total_count,
                state.icon_set,
                lang,
                &palette,
            );
            body_area = chunks[1];
        }

        if row_count == 0 {
            state.list_body_area = Rect::default();
            state.monitor_bandwidth_table_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(lang, "telemetry.bandwidth.empty"))
                    .style(palette.muted_style())
                    .wrap(Wrap { trim: false }),
                body_area,
            );
        } else {
            let list_body_rect = Rect::new(
                body_area.x,
                body_area.y.saturating_add(1),
                body_area.width,
                body_area.height.saturating_sub(1),
            );
            let selected = state.bandwidth_selected.min(row_count - 1);
            let (start, end) = compute_viewport_window(
                Some(selected),
                state.monitor_bandwidth_table_state.offset(),
                list_body_rect.height as usize,
                row_count,
            );
            let rows: Vec<Row<'_>> = procs[start..end]
                .iter()
                .map(|p| {
                    Row::new(vec![
                        Cell::from(p.pid.to_string()),
                        Cell::from(p.process_name.clone()),
                        Cell::from(format_rate(p.rx_bytes_per_sec as f64)),
                        Cell::from(format_rate(p.tx_bytes_per_sec as f64)),
                        Cell::from(p.active_sockets.to_string()),
                    ])
                })
                .collect();
            let materialized_count = rows.len();
            drop(procs);
            state.list_body_area = list_body_rect;

            let table = Table::new(
                rows,
                [
                    Constraint::Length(7),
                    Constraint::Min(12),
                    Constraint::Length(12),
                    Constraint::Length(12),
                    Constraint::Length(6),
                ],
            )
            .header(
                Row::new(vec![
                    "PID",
                    tr(lang, "monitor.col_process"),
                    "RX/s",
                    "TX/s",
                    "Sock",
                ])
                .style(palette.title_style()),
            )
            .row_highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
            let mut ts = std::mem::take(&mut state.monitor_bandwidth_table_state);
            render_windowed_table(
                frame,
                body_area,
                table,
                materialized_count,
                start,
                Some(selected),
                &mut ts,
            );
            state.monitor_bandwidth_table_state = ts;
        }
    } else {
        state.list_body_area = Rect::default();
    }

    if let Some(hosts_area) = hosts_area_opt {
        render_bandwidth_hosts_panel(frame, hosts_area, state, false);
    }
}

fn render_bandwidth_hosts_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "telemetry.bandwidth.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    if let Some(bw) = &state.process_bandwidth {
        let mode_lbl = match bw.capture_mode {
            BandwidthCaptureMode::KernelZeroDriver => tr(lang, "telemetry.bandwidth.zero_driver"),
            BandwidthCaptureMode::LinuxPacketCapNetRaw => {
                tr(lang, "telemetry.bandwidth.cap_net_raw")
            }
            BandwidthCaptureMode::Unavailable => tr_pick(lang, "Unavailable", "Không khả dụng"),
        };
        lines.push(Line::from(Span::styled(
            format!(" {mode_lbl} "),
            palette.pill_secondary_style(),
        )));
        let procs = state.filtered_bandwidth_processes();
        if let Some(proc_entry) = procs
            .get(state.bandwidth_selected.min(procs.len().saturating_sub(1)))
            .copied()
        {
            lines.push(Line::from(Span::styled(
                format!("{} (PID {})", proc_entry.process_name, proc_entry.pid),
                palette.title_style(),
            )));
            lines.push(Line::from(tr_fmt(
                lang,
                "tui.monitor.bw_total",
                &[
                    ("rx", &format_bytes(proc_entry.rx_bytes_total)),
                    ("tx", &format_bytes(proc_entry.tx_bytes_total)),
                    ("sockets", &proc_entry.active_sockets.to_string()),
                ],
            )));
            for h in &proc_entry.top_hosts {
                let port = h.remote_port.map(|p| format!(":{p}")).unwrap_or_default();
                lines.push(Line::from(format!(
                    "  • {}{port}  ↓{} ↑{} ({} {})",
                    h.remote_host,
                    format_rate(h.rx_bytes_per_sec as f64),
                    format_rate(h.tx_bytes_per_sec as f64),
                    h.connections,
                    tr(lang, "tui.monitor.bw_conn"),
                )));
            }
            lines.push(Line::from(""));
        }
        if !bw.top_remote_hosts.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "monitor.top_remote_hosts"),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for h in bw.top_remote_hosts.iter().take(8) {
                let port = h.remote_port.map(|p| format!(":{p}")).unwrap_or_default();
                lines.push(Line::from(format!(
                    "  • {}{port}  ↓{} ↑{}",
                    h.remote_host,
                    format_rate(h.rx_bytes_per_sec as f64),
                    format_rate(h.tx_bytes_per_sec as f64),
                )));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.bandwidth.empty"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn format_psi_line(label: &str, psi: &PsiResourceMetrics, palette: &ThemePalette) -> Line<'static> {
    let some_str = psi
        .some
        .as_ref()
        .map(|s| {
            format!(
                "some avg10={:.2} avg60={:.2} avg300={:.2}",
                s.avg10, s.avg60, s.avg300
            )
        })
        .unwrap_or_else(|| "some —".to_string());
    let full_str = psi
        .full
        .as_ref()
        .map(|f| {
            format!(
                " | full avg10={:.2} avg60={:.2} avg300={:.2}",
                f.avg10, f.avg60, f.avg300
            )
        })
        .unwrap_or_default();
    Line::from(vec![
        Span::styled(
            format!("  {label:<7} "),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("{some_str}{full_str}")),
    ])
}

fn render_sensors_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    let palette = state.palette();
    let lang = state.language;
    let focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "telemetry.sensors.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(snap) = &state.deep_sensors {
        if let Some(apple) = &snap.apple_silicon {
            lines.push(Line::from(Span::styled(
                tr(lang, "telemetry.sensors.apple_silicon"),
                palette.title_style(),
            )));
            if let Some(soc) = &apple.soc_model {
                lines.push(Line::from(format!("  SoC: {soc}")));
            }
            let mut pwr = Vec::new();
            if let Some(w) = apple.cpu_power_watts {
                pwr.push(format!("CPU {w:.1}W"));
            }
            if let Some(w) = apple.gpu_power_watts {
                pwr.push(format!("GPU {w:.1}W"));
            }
            if let Some(w) = apple.ane_power_watts {
                pwr.push(format!("ANE {w:.1}W"));
            }
            if let Some(w) = apple.package_power_watts {
                pwr.push(format!("Pkg {w:.1}W"));
            }
            if !pwr.is_empty() {
                lines.push(Line::from(format!(
                    "  {}: {}",
                    tr(lang, "tui.monitor.power"),
                    pwr.join(" · ")
                )));
            }
            if apple.memory_pressure_level.is_some() || apple.memory_free_percent.is_some() {
                lines.push(Line::from(format!(
                    "  {}",
                    tr_fmt(
                        lang,
                        "tui.monitor.mem_pressure_fmt",
                        &[
                            (
                                "level",
                                apple.memory_pressure_level.as_deref().unwrap_or("—"),
                            ),
                            (
                                "free",
                                &format!("{:.0}", apple.memory_free_percent.unwrap_or(0.0)),
                            ),
                        ],
                    )
                )));
            }
            for tz in &apple.thermal_zones {
                lines.push(Line::from(format!("  {}: {:.1}°C", tz.label, tz.celsius)));
            }
            lines.push(Line::from(""));
        }

        if let Some(psi) = &snap.linux_psi {
            lines.push(Line::from(Span::styled(
                tr(lang, "telemetry.sensors.linux_psi"),
                palette.title_style(),
            )));
            if let Some(cpu) = &psi.cpu {
                lines.push(format_psi_line("cpu", cpu, &palette));
            }
            if let Some(io) = &psi.io {
                lines.push(format_psi_line("io", io, &palette));
            }
            if let Some(mem) = &psi.memory {
                lines.push(format_psi_line("memory", mem, &palette));
            }
            lines.push(Line::from(""));
        }

        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.sensors.gpu_vram"),
            palette.title_style(),
        )));
        if snap.gpus.is_empty() {
            lines.push(Line::from(Span::styled("  —", palette.muted_style())));
        } else {
            for gpu in &snap.gpus {
                let busy = gpu
                    .busy_percent
                    .map(|b| format!("{b:.0}%"))
                    .unwrap_or_else(|| "—".to_string());
                let vram = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                    (Some(u), Some(t)) => format!("{} / {}", format_bytes(u), format_bytes(t)),
                    (Some(u), None) => format_bytes(u),
                    _ => "—".to_string(),
                };
                let temp = gpu
                    .temp_celsius
                    .map(|t| format!(" · {t:.1}°C"))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "  {} ({}) — {}: {busy} · VRAM: {vram}{temp}",
                    gpu.card,
                    gpu.vendor,
                    tr(lang, "tui.monitor.busy_label"),
                )));
            }
        }
        for pg in &snap.process_gpu_usage {
            lines.push(Line::from(format!(
                "    PID {:>6} {} [{} / {}] VRAM: {} · GTT: {}",
                pg.pid,
                pg.process_name,
                pg.driver,
                pg.engine,
                format_bytes(pg.vram_bytes),
                format_bytes(pg.gtt_bytes)
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "npu.title"),
            palette.title_style(),
        )));
        if let Some(npu) = snap.npu.as_ref().filter(|n| n.available) {
            let vendor = npu.vendor.as_deref().unwrap_or("—");
            let model = npu.model.as_deref().unwrap_or("—");
            let driver = npu.driver.as_deref().unwrap_or("—");
            let util = npu
                .utilization_percent
                .map(|u| format!("{u:.1}%"))
                .unwrap_or_else(|| "—".to_string());
            let power = npu
                .power_watts
                .map(|p| format!("{p:.1} W"))
                .unwrap_or_else(|| "—".to_string());
            let mem = npu
                .memory_used_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "—".to_string());
            lines.push(Line::from(format!(
                "  {}: {vendor} · {}: {model} · {}: {driver}",
                tr(lang, "npu.vendor"),
                tr(lang, "npu.model"),
                tr(lang, "npu.driver")
            )));
            lines.push(Line::from(format!(
                "  {}: {util} · {}: {power} · {}: {mem}",
                tr(lang, "npu.utilization"),
                tr(lang, "npu.power"),
                tr(lang, "npu.memory")
            )));
        } else {
            lines.push(Line::from(Span::styled(
                format!("  {}", tr(lang, "npu.unavailable")),
                palette.muted_style(),
            )));
        }
        for note in &snap.notes {
            lines.push(Line::from(Span::styled(
                format!("• {note}"),
                palette.muted_style(),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "dash.sampling"),
            palette.muted_style(),
        )));
    }

    append_bluetooth_batteries_lines(&mut lines, state, &palette);
    append_energy_impact_lines(&mut lines, state, &palette);
    append_smart_story_and_homelab_lines(&mut lines, state, &palette);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_boot_phase_kind(kind: BootPhaseKind) -> &'static str {
    match kind {
        BootPhaseKind::Firmware => "Firmware",
        BootPhaseKind::Bootloader => "Loader",
        BootPhaseKind::Kernel => "Kernel",
        BootPhaseKind::Initrd => "Initrd",
        BootPhaseKind::Userspace => "Userspace",
        BootPhaseKind::Service => "Service",
        BootPhaseKind::Graphical => "Graphical",
        BootPhaseKind::Other => "Other",
    }
}

fn render_boot_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    let palette = state.palette();
    let lang = state.language;
    let focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "telemetry.boot.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    let Some(report) = &state.boot_profile else {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.boot.empty"),
            palette.muted_style(),
        )));
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
        return;
    };

    if report.total_boot_ms == 0 && report.phases.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.boot.empty"),
            palette.muted_style(),
        )));
        for note in &report.notes {
            lines.push(Line::from(Span::styled(
                format!("• {note}"),
                palette.muted_style(),
            )));
        }
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
        return;
    }

    lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(lang, "telemetry.boot.total")),
            palette.muted_style(),
        ),
        Span::styled(
            format!(
                "{:.2}s ({} ms)",
                report.total_boot_ms as f64 / 1000.0,
                report.total_boot_ms
            ),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  [{}]", report.platform), palette.muted_style()),
    ]));
    lines.push(Line::from(""));

    let total_ms = report.total_boot_ms.max(1);
    let gantt_w = (inner.width as usize).saturating_sub(32).clamp(10, 44);
    for span in &report.phases {
        let start_cols =
            ((span.start_ms as f64 / total_ms as f64) * gantt_w as f64).round() as usize;
        let len_cols = ((span.duration_ms as f64 / total_ms as f64) * gantt_w as f64)
            .ceil()
            .max(1.0) as usize;
        let pad_left = start_cols.min(gantt_w.saturating_sub(1));
        let bar_len = len_cols.min(gantt_w.saturating_sub(pad_left)).max(1);
        let pad_right = gantt_w.saturating_sub(pad_left + bar_len);
        let bar_color = match span.kind {
            BootPhaseKind::Firmware | BootPhaseKind::Bootloader => palette.info,
            BootPhaseKind::Kernel | BootPhaseKind::Initrd => palette.warning,
            BootPhaseKind::Userspace | BootPhaseKind::Graphical => palette.accent,
            BootPhaseKind::Service | BootPhaseKind::Other => palette.success,
        };
        let label = format!("{:<10}", truncate_display(&span.name, 10));
        let stage_tag = format_boot_phase_kind(span.kind);
        lines.push(Line::from(vec![
            Span::styled(format!(" {label} "), Style::default().fg(palette.fg)),
            Span::styled("·".repeat(pad_left), palette.subtle_border_style()),
            Span::styled("█".repeat(bar_len), Style::default().fg(bar_color)),
            Span::styled("·".repeat(pad_right), palette.subtle_border_style()),
            Span::styled(
                format!(" {:>5}ms ({stage_tag})", span.duration_ms),
                palette.muted_style(),
            ),
        ]));
    }
    lines.push(Line::from(""));

    if !report.slowest_services.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.boot.slowest"),
            palette.title_style(),
        )));
        for svc in report.slowest_services.iter().take(10) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {:>6}ms ", svc.duration_ms),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(svc.name.clone()),
            ]));
        }
    }
    if !report.critical_chain.is_empty() {
        lines.push(Line::from(""));
        for chain in report.critical_chain.iter().take(6) {
            lines.push(Line::from(Span::styled(
                format!("  {chain}"),
                palette.muted_style(),
            )));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_braille_canvas(
    frame: &mut Frame<'_>,
    area: Rect,
    history: &[u64],
    fixed_max_y: Option<f64>,
    line_color: Color,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let samples: Vec<f64> = if history.is_empty() {
        vec![0.0, 0.0]
    } else if history.len() == 1 {
        vec![history[0] as f64, history[0] as f64]
    } else {
        history.iter().map(|&v| v as f64).collect()
    };
    let max_y =
        fixed_max_y.unwrap_or_else(|| samples.iter().copied().fold(1.0f64, f64::max).max(1.0));
    let max_x = (samples.len().saturating_sub(1)).max(1) as f64;
    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([0.0, max_y])
        .paint(|ctx| {
            for (idx, win) in samples.windows(2).enumerate() {
                ctx.draw(&CanvasLine {
                    x1: idx as f64,
                    y1: win[0].clamp(0.0, max_y),
                    x2: (idx + 1) as f64,
                    y2: win[1].clamp(0.0, max_y),
                    color: line_color,
                });
            }
        });
    frame.render_widget(canvas, area);
}

fn render_braille_history_card(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    subtitle: &str,
    history: &[u64],
    fixed_max_y: Option<f64>,
    line_color: Color,
    palette: &ThemePalette,
) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let full_title = format!(" {title}: {subtitle} ");
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            truncate_display(&full_title, area.width.saturating_sub(2) as usize),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    render_braille_canvas(frame, inner, history, fixed_max_y, line_color);
}

fn render_aggregated_apps(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let apps = state.filtered_aggregated_apps();
    let total_count = state.aggregated_apps.len();
    let row_count = apps.len();

    let title = format!(
        " {} ({row_count}) · [g] {} · [b] {} ",
        tr(lang, "app_group.view_apps"),
        tr(lang, "app_group.view_processes"),
        tr(lang, "app_group.toggle_bg_services"),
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
            lang,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if apps.is_empty() {
        state.list_body_area = Rect::default();
        state.monitor_apps_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "app_group.empty")).style(palette.muted_style()),
            table_area,
        );
        return;
    }

    let selected = clamp_index(state.aggregated_apps_selected, row_count);
    let list_body_rect = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.monitor_apps_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );
    let rows: Vec<Row<'_>> = apps[start..end]
        .iter()
        .map(|g| {
            let badge = if g.is_background_service {
                tr(lang, "app_group.badge_bg_service")
            } else {
                tr(lang, "app_group.badge_app")
            };
            Row::new(vec![
                Cell::from(g.display_name.clone()),
                Cell::from(badge.to_string()),
                Cell::from(g.process_count.to_string()),
                Cell::from(format!("{:.1}%", g.total_cpu_percent)),
                Cell::from(format_bytes(g.total_memory_bytes)),
                Cell::from(format!(
                    "↓{} ↑{}",
                    format_compact_bytes(g.total_net_rx_bytes_per_sec),
                    format_compact_bytes(g.total_net_tx_bytes_per_sec)
                )),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(apps);
    state.list_body_area = list_body_rect;

    let table = Table::new(
        rows,
        [
            Constraint::Min(18),
            Constraint::Length(14),
            Constraint::Length(5),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(13),
        ],
    )
    .header(
        Row::new(vec![
            tr(lang, "app_group.view_apps"),
            tr(lang, "monitor.col_process"),
            tr(lang, "tui.monitor.col_procs"),
            "CPU%",
            "RAM",
            tr(lang, "tui.monitor.col_net"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    let mut ts = std::mem::take(&mut state.monitor_apps_table_state);
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected),
        &mut ts,
    );
    state.monitor_apps_table_state = ts;
}

fn render_network_intel_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    let palette = state.palette();
    let lang = state.language;
    let cols = if area.width >= 96 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area)
    };

    let tm_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "net_tm.title")),
            palette.title_style(),
        )));
    let tm_inner = tm_block.inner(cols[0]);
    frame.render_widget(tm_block, cols[0]);
    if tm_inner.width > 0 && tm_inner.height > 0 {
        let mut lines = vec![
            Line::from(Span::styled(
                tr(lang, "net_tm.subtitle"),
                palette.muted_style(),
            )),
            Line::from(tr_fmt(
                lang,
                "tui.monitor.window_hours",
                &[("hours", &state.network_timeline_hours.to_string())],
            )),
        ];
        if let Some(tm) = &state.network_timeline {
            lines.push(Line::from(Span::styled(
                tr_fmt(
                    lang,
                    "net_tm.total_traffic",
                    &[
                        ("rx", &format_bytes(tm.total_rx_bytes)),
                        ("tx", &format_bytes(tm.total_tx_bytes)),
                    ],
                ),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            if let Some(bucket) = tm.buckets.get(clamp_index(
                state.network_timeline_scrub_idx,
                tm.buckets.len(),
            )) {
                lines.push(Line::from(format!(
                    "{}: {} ↓{} ↑{} ({} {})",
                    tr(lang, "net_tm.scrub_label"),
                    bucket.bucket_start.format("%m-%d %H:%M"),
                    format_compact_bytes(bucket.rx_bytes),
                    format_compact_bytes(bucket.tx_bytes),
                    bucket.flow_count,
                    tr(lang, "tui.monitor.flows_label"),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(lang, "net_tm.top_apps"),
                palette.title_style(),
            )));
            if tm.top_apps.is_empty() {
                lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.empty"),
                    palette.muted_style(),
                )));
            } else {
                for app in tm.top_apps.iter().take(6) {
                    lines.push(Line::from(format!(
                        "  {} ({}) — ↓{} ↑{}",
                        app.app_group,
                        app.process_name,
                        format_bytes(app.rx_bytes),
                        format_bytes(app.tx_bytes)
                    )));
                }
            }
            if !tm.top_countries.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.by_country"),
                    palette.title_style(),
                )));
                for c in tm.top_countries.iter().take(5) {
                    lines.push(Line::from(format!(
                        "  {} — {}",
                        c.country_code,
                        format_bytes(c.total_bytes)
                    )));
                }
            }
            if !tm.top_asns.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.by_asn"),
                    palette.title_style(),
                )));
                for a in tm.top_asns.iter().take(5) {
                    lines.push(Line::from(format!(
                        "  AS{} {} — {}",
                        a.asn
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                        a.asn_org,
                        format_bytes(a.total_bytes)
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                tr(lang, "net_tm.empty"),
                palette.muted_style(),
            )));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[U] {} · [K] {}",
                tr(lang, "ecmp.title"),
                tr(lang, "prometheus.title")
            ),
            palette.title_style(),
        )));
        if let Some(ecmp) = &state.ecmp_report {
            lines.push(Line::from(format!(
                "  {}",
                tr_fmt(
                    lang,
                    "tui.monitor.ecmp_summary",
                    &[
                        ("label", tr(lang, "ecmp.target")),
                        ("target", &ecmp.target),
                        ("flows", &ecmp.flows_probed.to_string()),
                        ("paths", &ecmp.distinct_path_count.to_string()),
                    ],
                )
            )));
            if ecmp.ecmp_detected {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {}",
                        tr_fmt(
                            lang,
                            "ecmp.divergent_paths",
                            &[("paths", &ecmp.distinct_path_count.to_string())],
                        )
                    ),
                    Style::default().fg(palette.warning),
                )));
            }
        } else {
            lines.push(Line::from(Span::styled(
                format!("  {}", tr(lang, "ecmp.empty")),
                palette.muted_style(),
            )));
        }
        if let Some(metrics) = &state.prometheus_metrics_preview {
            lines.push(Line::from(Span::styled(
                format!(
                    "  {}: {}",
                    tr(lang, "prometheus.title"),
                    tr_fmt(
                        lang,
                        "tui.monitor.lines_count",
                        &[("count", &metrics.lines().count().to_string())],
                    )
                ),
                Style::default().fg(palette.info),
            )));
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            tm_inner,
        );
    }

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(cols[1]);

    let anom_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({}) ",
                tr(lang, "anomalies.title"),
                state.network_anomalies.len()
            ),
            palette.title_style(),
        )));
    let anom_inner = anom_block.inner(right_rows[0]);
    frame.render_widget(anom_block, right_rows[0]);
    if anom_inner.width > 0 && anom_inner.height > 0 {
        let mut lines = vec![Line::from(vec![
            Span::styled(
                format!("[B] {}: ", tr(lang, "anomalies.silent_mode_toggle")),
                palette.muted_style(),
            ),
            Span::styled(
                if state.config.network_silent_mode {
                    tr(lang, "anomalies.suppressed_badge")
                } else {
                    tr(lang, "triggers.enable_toggle")
                },
                Style::default().fg(palette.accent),
            ),
        ])];
        if state.network_anomalies.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "anomalies.empty"),
                palette.muted_style(),
            )));
        } else {
            for alert in state.network_anomalies.iter().take(10) {
                lines.push(Line::from(format!("• {} — {}", alert.title, alert.detail)));
            }
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            anom_inner,
        );
    }

    let pcap_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "pcap.title")),
            palette.title_style(),
        )));
    let pcap_inner = pcap_block.inner(right_rows[1]);
    frame.render_widget(pcap_block, right_rows[1]);
    if pcap_inner.width > 0 && pcap_inner.height > 0 {
        let mut lines = vec![Line::from(format!(
            "[v] {}  ·  [V] {}",
            tr(lang, "pcap.export_btn"),
            tr(lang, "pcap.inspect_btn")
        ))];
        if let Some((path, count, bytes)) = &state.last_pcap_export {
            lines.push(Line::from(tr_fmt(
                lang,
                "pcap.exported_status",
                &[
                    ("count", &count.to_string()),
                    ("bytes", &format_bytes(*bytes)),
                    ("path", &path.display().to_string()),
                ],
            )));
        } else if let Some(rep) = &state.last_pcap_inspect {
            lines.push(Line::from(format!(
                "{} · {} pkts · {}",
                rep.magic,
                rep.packet_count,
                format_bytes(rep.total_bytes)
            )));
        } else {
            lines.push(Line::from(Span::styled(
                tr(lang, "pcap.empty"),
                palette.muted_style(),
            )));
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            pcap_inner,
        );
    }
}

fn render_triggers_locks_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    let palette = state.palette();
    let lang = state.language;
    let cols = if area.width >= 96 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area)
    };

    let left_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(cols[0]);

    let trig_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({}) ",
                tr(lang, "triggers.title"),
                state.trigger_rules.len()
            ),
            palette.title_style(),
        )));
    let trig_inner = trig_block.inner(left_rows[0]);
    frame.render_widget(trig_block, left_rows[0]);
    if trig_inner.width > 0 && trig_inner.height > 0 {
        let mut lines = vec![Line::from(format!(
            "[n] {}  ·  [x] {}  ·  [e] {}",
            tr(lang, "triggers.add_btn"),
            tr(lang, "triggers.delete_btn"),
            tr(lang, "triggers.evaluate_btn")
        ))];
        if state.trigger_rules.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "triggers.empty"),
                palette.muted_style(),
            )));
        } else {
            for r in state.trigger_rules.iter().take(8) {
                lines.push(Line::from(format!(
                    "• {} ({} {} {}) -> {}",
                    r.name, r.metric, r.comparator, r.threshold_value, r.action_kind
                )));
            }
        }
        if !state.trigger_alerts.is_empty() {
            lines.push(Line::from(""));
            for alert in state.trigger_alerts.iter().rev().take(3) {
                lines.push(Line::from(Span::styled(
                    format!(
                        "! {} ({:.1} / {:.1}) · {}",
                        alert.rule_name,
                        alert.observed_value,
                        alert.threshold_value,
                        alert.triggered_at.format("%H:%M:%S")
                    ),
                    Style::default().fg(palette.warning),
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            trig_inner,
        );
    }

    let pb_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "probalance.title")),
            palette.title_style(),
        )));
    let pb_inner = pb_block.inner(left_rows[1]);
    frame.render_widget(pb_block, left_rows[1]);
    if pb_inner.width > 0 && pb_inner.height > 0 {
        let pb_status = if state.config.probalance_policy.enabled {
            let cnt = state
                .last_probalance_report
                .as_ref()
                .map_or(0, |r| r.outcomes.len());
            tr_fmt(
                lang,
                "probalance.status_active",
                &[("count", &cnt.to_string())],
            )
        } else {
            tr(lang, "probalance.status_off").to_string()
        };
        let mut lines = vec![
            Line::from(format!(
                "[B] {}: {pb_status}  ·  [P] {}",
                tr(lang, "probalance.toggle_label"),
                tr(lang, "probalance.run_pass_btn")
            )),
            Line::from(Span::styled(
                tr(lang, "probalance.safety_note"),
                palette.muted_style(),
            )),
        ];
        if let Some(rep) = &state.last_probalance_report {
            for out in rep.outcomes.iter().take(4) {
                let nice_str = out
                    .applied_nice
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".to_string());
                lines.push(Line::from(format!(
                    "  PID {} {} -> nice {nice_str} ({})",
                    out.pid, out.process_name, out.note
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            pb_inner,
        );
    }

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(cols[1]);

    let sleep_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({}) ",
                tr(lang, "sleep.title"),
                state.app_sleep_states.len()
            ),
            palette.title_style(),
        )));
    let sleep_inner = sleep_block.inner(right_rows[0]);
    frame.render_widget(sleep_block, right_rows[0]);
    if sleep_inner.width > 0 && sleep_inner.height > 0 {
        let mut lines = vec![Line::from(format!(
            "[z] {}  ·  [u] {}",
            tr(lang, "sleep.sleep_btn"),
            tr(lang, "sleep.wake_btn")
        ))];
        if state.app_sleep_states.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "sleep.empty"),
                palette.muted_style(),
            )));
        } else {
            for s in state.app_sleep_states.iter().take(6) {
                let st_lbl = if s.state == "sleeping" {
                    tr(lang, "sleep.status_sleeping")
                } else {
                    tr(lang, "sleep.status_awake")
                };
                lines.push(Line::from(format!(
                    "• {} [{st_lbl}] · {}",
                    s.display_name,
                    tr_fmt(
                        lang,
                        "sleep.ram_reclaimed",
                        &[("bytes", &format_bytes(s.estimated_ram_bytes))],
                    )
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            sleep_inner,
        );
    }

    let lock_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "locks.title")),
            palette.title_style(),
        )));
    let lock_inner = lock_block.inner(right_rows[1]);
    frame.render_widget(lock_block, right_rows[1]);
    if lock_inner.width > 0 && lock_inner.height > 0 {
        let mut lines = vec![Line::from(format!("[F] {}", tr(lang, "locks.inspect_btn")))];
        if let Some(rep) = &state.file_lock_report {
            let scope_badge = if rep.used_helper {
                tr(lang, "locks.badge_helper")
            } else {
                tr(lang, "locks.badge_userspace")
            };
            lines.push(Line::from(Span::styled(
                scope_badge,
                palette.pill_secondary_style(),
            )));
            if rep.holders.is_empty() {
                lines.push(Line::from(Span::styled(
                    tr(lang, "locks.no_locks_found"),
                    palette.muted_style(),
                )));
            } else {
                for h in rep.holders.iter().take(8) {
                    lines.push(Line::from(format!(
                        "  {} {} [{} · {}] {}",
                        h.pid,
                        h.process_name,
                        h.fd_or_handle,
                        h.access_mode,
                        h.matched_path.display()
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                tr(lang, "locks.no_locks_found"),
                palette.muted_style(),
            )));
        }
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            lock_inner,
        );
    }
}

fn append_bluetooth_batteries_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "bluetooth.batteries_title"),
        palette.title_style(),
    )));
    let bt_devs = state
        .hardware_health
        .as_ref()
        .map(|h| h.bluetooth_batteries.as_slice())
        .unwrap_or(&[]);
    if bt_devs.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "bluetooth.empty")),
            palette.muted_style(),
        )));
    } else {
        for bt in bt_devs {
            let pct = bt
                .battery_percent
                .map(|p| format!("{p}%"))
                .unwrap_or_else(|| "—".to_string());
            let chg = if bt.charging == Some(true) {
                " ⚡"
            } else {
                ""
            };
            lines.push(Line::from(format!(
                "  {} ({}) · {pct}{chg}",
                bt.name, bt.kind
            )));
        }
    }
}

fn append_energy_impact_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "energy.title"),
        palette.title_style(),
    )));
    let energy = state
        .resources
        .as_ref()
        .map(|r| r.process_energy.as_slice())
        .unwrap_or(&[]);
    if energy.is_empty() {
        lines.push(Line::from(Span::styled("  —", palette.muted_style())));
    } else {
        for pe in energy.iter().take(6) {
            let score_str = tr_fmt(
                lang,
                "energy.score",
                &[("score", &format!("{:.1}", pe.power_score))],
            );
            let wake_str = tr_fmt(
                lang,
                "energy.wakeups",
                &[("rate", &format!("{:.0}", pe.wakeups_per_sec))],
            );
            lines.push(Line::from(format!(
                "  {:>6} {} · {score_str} · {wake_str}",
                pe.pid, pe.name
            )));
        }
    }
}

fn append_smart_story_and_homelab_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} [m] · {} [E]",
            tr(lang, "smart_story.title"),
            tr(lang, "rma.export_btn")
        ),
        palette.title_style(),
    )));
    for story in state.smart_stories.iter().take(4) {
        lines.push(Line::from(format!(
            "  {} ({}) — {}: {}",
            story.device_id,
            story.model,
            tr(lang, "smart_story.lifetime_left"),
            story.estimated_lifetime_label
        )));
        lines.push(Line::from(Span::styled(
            format!("    {}", story.summary_story),
            palette.muted_style(),
        )));
    }
    if let Some(bench) = &state.ssd_benchmark_report {
        let trim_lbl = match bench.trim_supported {
            Some(true) => tr(lang, "smart_story.trim_supported"),
            Some(false) => tr(lang, "smart_story.trim_unsupported"),
            None => bench.trim_detail.as_str(),
        };
        lines.push(Line::from(format!(
            "  {}: {} ({trim_lbl})",
            tr(lang, "smart_story.trim_check_btn"),
            bench.device_id
        )));
        if let Some(skip) = &bench.benchmark_skipped_reason {
            lines.push(Line::from(Span::styled(
                format!(
                    "  {} ({skip})",
                    tr(lang, "smart_story.bench_blocked_failing")
                ),
                Style::default().fg(palette.warning),
            )));
        }
    }
    if let Some((path, _count)) = &state.last_rma_bundle {
        let path_str = path.display().to_string();
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(lang, "rma.export_done", &[("path", &path_str)])
            ),
            Style::default().fg(palette.success),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "[K] {} ({}) · [H/A] {}",
            tr(lang, "prometheus.title"),
            tr(lang, "prometheus.opt_in_note"),
            tr(lang, "homelab.remote_upgrade_title")
        ),
        palette.title_style(),
    )));
    if let Some(metrics) = &state.prometheus_metrics_preview {
        for mline in metrics.lines().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  {mline}"),
                palette.muted_style(),
            )));
        }
    }
    if let Some(plan) = &state.remote_upgrade_plan {
        lines.push(Line::from(format!(
            "  {}: {} hosts",
            tr(lang, "homelab.remote_upgrade_title"),
            plan.hosts.len()
        )));
    } else if let Some(rep) = &state.remote_upgrade_report {
        lines.push(Line::from(format!(
            "  {}: {}/{}",
            tr(lang, "homelab.remote_upgrade_title"),
            rep.succeeded_hosts,
            rep.total_hosts
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "homelab.remote_empty")),
            palette.muted_style(),
        )));
    }
}
