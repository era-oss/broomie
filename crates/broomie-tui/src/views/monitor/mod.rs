use broomie_core::Language;
use broomie_core::monitor::{
    BandwidthCaptureMode, BatteryHealth, DiskSmartHealth, EnrichedRemoteEndpoint, HealthGrade,
    SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartTrendDelta,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Gauge, Paragraph, Wrap};

use crate::app::{AppState, FocusPane, MonitorSubView, windowed_history_u64};
use crate::components::widgets::{
    LayoutTier, format_bytes_for, format_compact_bytes, format_health_grade_label, format_rate_for,
    fractional_bar, glyphs, health_grade_style, render_subview_strip, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[5] Monitor`: `80×24`-safe vertical layout with multi-column CPU core meters,
mod details;
pub(crate) mod intel_triggers;

use details::{
    render_aggregated_apps, render_braille_canvas, render_braille_history_card,
    render_compact_hw_net_detail, render_top_processes,
};
use intel_triggers::{
    append_bluetooth_batteries_lines, append_energy_impact_lines,
    append_smart_story_and_homelab_lines,
};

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
        let (lbl_overview, lbl_processes, lbl_hardware, lbl_network, lbl_automation) = (
            tr(state.language, "nav.group.overview"),
            tr(state.language, "monitor.tab.processes"),
            if area.width >= 115 {
                tr(state.language, "gui.state.hardware_sensors")
            } else {
                tr(state.language, "tui.monitor.sensors")
            },
            tr(state.language, "monitor.tab.network"),
            if area.width >= 115 {
                tr(state.language, "monitor.tab.automation_boot")
            } else {
                tr(state.language, "triggers.tab_label")
            },
        );
        let visible = MonitorSubView::visible_list(state.ui_mode());
        let sub_labels: Vec<&str> = visible
            .iter()
            .map(|s| match s {
                MonitorSubView::Overview => lbl_overview,
                MonitorSubView::Processes => lbl_processes,
                MonitorSubView::Hardware => lbl_hardware,
                MonitorSubView::Network => lbl_network,
                MonitorSubView::Automation => lbl_automation,
            })
            .collect();
        let active_idx = visible
            .iter()
            .position(|&s| s == state.monitor_subview)
            .unwrap_or(0);
        let live_pill = if state.monitor_paused {
            format!("⏸ {}", tr(state.language, "gui.monitor.paused"))
        } else {
            format!(
                "{} · {}",
                state.monitor_cadence.label(),
                state.monitor_window.label()
            )
        };
        let right_badge = if state.monitor_preset_mode {
            Some(Span::styled(
                format!(" {} ", tr(state.language, "monitor.preset_mode_banner")),
                palette.pill_warning_style(),
            ))
        } else if state.monitor_paused {
            Some(Span::styled(
                format!(" {live_pill} "),
                palette.pill_warning_style(),
            ))
        } else {
            match state.monitor_subview {
                MonitorSubView::Overview => {
                    let mode_lbl = match state.process_view_mode {
                        crate::app::ProcessViewMode::Flat => {
                            tr(state.language, "monitor.view_flat")
                        }
                        crate::app::ProcessViewMode::Tree => {
                            tr(state.language, "monitor.view_tree")
                        }
                        crate::app::ProcessViewMode::GroupedApps => {
                            tr(state.language, "app_group.view_apps")
                        }
                    };
                    Some(Span::styled(
                        format!(
                            " #{} · {mode_lbl} · {live_pill} ",
                            state.active_monitor_preset
                        ),
                        palette.pill_secondary_style(),
                    ))
                }
                MonitorSubView::Processes => {
                    let mode_lbl = match state.process_view_mode {
                        crate::app::ProcessViewMode::Flat => {
                            tr(state.language, "monitor.view_flat")
                        }
                        crate::app::ProcessViewMode::Tree => {
                            tr(state.language, "monitor.view_tree")
                        }
                        crate::app::ProcessViewMode::GroupedApps => {
                            tr(state.language, "app_group.view_apps")
                        }
                    };
                    let filter_lbl = tr(state.language, state.process_quick_filter.label_key());
                    Some(Span::styled(
                        format!(" {mode_lbl} · {filter_lbl} · {live_pill} "),
                        palette.pill_secondary_style(),
                    ))
                }
                MonitorSubView::Hardware => state.deep_sensors.as_ref().map(|ds| {
                    let (t_lbl, t_style) = match ds.thermal_throttle {
                        broomie_core::monitor::ThermalThrottleState::Critical => (
                            tr(state.language, "monitor.throttle.critical"),
                            palette.pill_warning_style(),
                        ),
                        broomie_core::monitor::ThermalThrottleState::Serious => (
                            tr(state.language, "monitor.throttle.serious"),
                            palette.pill_warning_style(),
                        ),
                        _ => (
                            tr(state.language, "monitor.throttle.nominal"),
                            palette.pill_secondary_style(),
                        ),
                    };
                    Span::styled(format!(" {t_lbl} "), t_style)
                }),
                MonitorSubView::Network => {
                    if state.config.network_silent_mode {
                        Some(Span::styled(
                            format!(" {} ", tr(state.language, "anomalies.suppressed_badge")),
                            palette.pill_warning_style(),
                        ))
                    } else {
                        state.process_bandwidth.as_ref().map(|bw| {
                            let mode_lbl = match bw.capture_mode {
                                BandwidthCaptureMode::KernelZeroDriver => {
                                    tr(state.language, "telemetry.bandwidth.zero_driver")
                                }
                                BandwidthCaptureMode::LinuxPacketCapNetRaw => {
                                    tr(state.language, "telemetry.bandwidth.cap_net_raw")
                                }
                                BandwidthCaptureMode::Unavailable => {
                                    tr(state.language, "helper.status_unavailable")
                                }
                            };
                            Span::styled(format!(" {mode_lbl} "), palette.pill_secondary_style())
                        })
                    }
                }
                MonitorSubView::Automation => {
                    let badge = if state.config.probalance_policy.enabled {
                        let cnt = state
                            .last_probalance_report
                            .as_ref()
                            .map_or(0, |r| r.outcomes.len());
                        tr_plural_fmt(state.language, "tui_p.probalance_status_active", cnt, &[])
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
        MonitorSubView::Processes => details::render_processes_view(frame, body_area, state),
        MonitorSubView::Hardware => details::render_hardware_view(frame, body_area, state),
        MonitorSubView::Network => details::render_network_view(frame, body_area, state),
        MonitorSubView::Automation => {
            intel_triggers::render_automation_view(frame, body_area, state)
        }
    }
}

pub(super) fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

    let spacious_charts = area.width >= 115 && area.height >= 28;
    let (top_h, mid_h, min_proc_h) = if area.height < 25 {
        (6u16, 5u16, 6u16)
    } else if area.height == 25 {
        (8u16, 5u16, 6u16)
    } else if spacious_charts {
        let top_rows = if area.height >= 33 { 9u16 } else { 8u16 };
        (top_rows, 10u16, 7u16)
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

    if area.width >= 115 && area.height >= 28 {
        let win = state.monitor_window;
        let disk_r_hist = windowed_history_u64(&state.disk_read_history, win);
        let disk_w_hist = windowed_history_u64(&state.disk_write_history, win);
        let net_rx_hist = windowed_history_u64(&state.net_rx_history, win);
        let net_tx_hist = windowed_history_u64(&state.net_tx_history, win);
        let gpu_hist = windowed_history_u64(&state.gpu_history, win);
        let cpu_t_hist = windowed_history_u64(&state.cpu_temp_history, win);
        let gpu_t_hist = windowed_history_u64(&state.gpu_temp_history, win);

        let disk_r_mb = state.resources.as_ref().map_or(0.0, |r| {
            r.disks.iter().map(|d| d.read_bytes_per_sec).sum::<f64>() / 1_048_576.0
        });
        let disk_w_mb = state.resources.as_ref().map_or(0.0, |r| {
            r.disks.iter().map(|d| d.write_bytes_per_sec).sum::<f64>() / 1_048_576.0
        });
        let net_rx_lbl = state.resources.as_ref().map_or_else(
            || "—".to_string(),
            |r| {
                format!(
                    "↓{} ↑{}",
                    format_rate_for(state.language, r.net_rx_bytes_per_sec),
                    format_rate_for(state.language, r.net_tx_bytes_per_sec)
                )
            },
        );
        let gpu_lbl = state
            .resources
            .as_ref()
            .and_then(|r| r.gpu_usage_percent)
            .map_or_else(|| "—".to_string(), |g| format!("{g:.0}%"));
        let therm_lbl = state.resources.as_ref().map_or_else(
            || "—".to_string(),
            |r| {
                let c = r
                    .cpu_temp_celsius
                    .map_or_else(|| "—".to_string(), |v| format!("{v:.1}°C"));
                let g = r
                    .gpu_temp_celsius
                    .map_or_else(|| "—".to_string(), |v| format!("{v:.1}°C"));
                format!("CPU {c} / GPU {g}")
            },
        );

        let chart_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(mid_area);
        let row1_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chart_rows[0]);
        let row2_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chart_rows[1]);

        details::render_braille_dual_history_card(
            frame,
            row1_cols[0],
            &format!(
                "{} ({})",
                tr(state.language, "monitor.chart.disk_io"),
                state.monitor_window.label()
            ),
            &format!("R {disk_r_mb:.1} / W {disk_w_mb:.1} MB/s"),
            (disk_r_hist, palette.accent),
            Some((disk_w_hist, palette.warning)),
            None,
            &palette,
        );
        details::render_braille_dual_history_card(
            frame,
            row1_cols[1],
            &format!(
                "{} RX/TX ({})",
                tr(state.language, "monitor.network"),
                state.monitor_window.label()
            ),
            &net_rx_lbl,
            (net_rx_hist, palette.accent_secondary),
            Some((net_tx_hist, palette.info)),
            None,
            &palette,
        );
        details::render_braille_history_card(
            frame,
            row2_cols[0],
            &format!(
                "{} ({})",
                tr(state.language, "monitor.chart.gpu"),
                state.monitor_window.label()
            ),
            &gpu_lbl,
            gpu_hist,
            Some(100.0),
            palette.accent,
            &palette,
        );
        details::render_braille_dual_history_card(
            frame,
            row2_cols[1],
            &format!(
                "{} ({})",
                tr(state.language, "monitor.chart.thermals"),
                state.monitor_window.label()
            ),
            &therm_lbl,
            (cpu_t_hist, palette.warning),
            Some((gpu_t_hist, palette.danger)),
            Some(105.0),
            &palette,
        );
    } else {
        // Middle: Network RX/TX sparkline | Disk space & I/O
        let mid_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(mid_area);
        let win = state.monitor_window;
        let net_rx_hist = windowed_history_u64(&state.net_rx_history, win);
        let net_tx_hist = windowed_history_u64(&state.net_tx_history, win);

        let net_rx_label = state
            .resources
            .as_ref()
            .map(|r| {
                format!(
                    "↓ {} ({})",
                    format_rate_for(state.language, r.net_rx_bytes_per_sec),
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
                    format_rate_for(state.language, r.net_tx_bytes_per_sec),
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
                net_rx_hist,
                None,
                palette.accent_secondary,
                &palette,
            );
            render_braille_history_card(
                frame,
                net_split[1],
                &format!("{} TX ↑", tr(state.language, "monitor.network")),
                &net_tx_label,
                net_tx_hist,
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
                net_rx_hist,
                None,
                palette.accent_secondary,
                &palette,
            );
            render_braille_history_card(
                frame,
                net_cols[1],
                "TX ↑",
                &net_tx_label,
                net_tx_hist,
                None,
                palette.info,
                &palette,
            );
        }

        render_disk_io_panel(frame, mid_cols[1], state);
    }

    // Bottom: Scrollable & Sortable Top Processes (or Aggregated Apps) + SMART/Disk or Top Networked Processes
    let show_net_procs = state.last_layout_tier.shows_inspector()
        && (bot_area.width >= 115 || bot_area.height >= 11);
    if show_net_procs {
        if bot_area.width >= 115 {
            if spacious_charts {
                if bot_area.height >= 10 {
                    let bot_cols = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                        .split(bot_area);
                    if state.monitor_app_groups_mode {
                        render_aggregated_apps(frame, bot_cols[0], state);
                    } else {
                        render_top_processes(frame, bot_cols[0], state);
                    }
                    let right_stack = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                        .split(bot_cols[1]);
                    render_disk_io_panel(frame, right_stack[0], state);
                    render_networked_processes(frame, right_stack[1], state);
                } else {
                    let bot_cols = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([
                            Constraint::Percentage(44),
                            Constraint::Percentage(29),
                            Constraint::Percentage(27),
                        ])
                        .split(bot_area);
                    if state.monitor_app_groups_mode {
                        render_aggregated_apps(frame, bot_cols[0], state);
                    } else {
                        render_top_processes(frame, bot_cols[0], state);
                    }
                    render_disk_io_panel(frame, bot_cols[1], state);
                    render_networked_processes(frame, bot_cols[2], state);
                }
            } else {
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
            }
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

pub(super) fn render_health_header(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let palette = state.palette();
    let mut spans = Vec::new();
    if state.resources.is_some() {
        let (live_lbl, live_style) = if state.monitor_paused {
            (
                format!("⏸ {}", tr(state.language, "gui.monitor.paused")),
                palette.pill_warning_style(),
            )
        } else {
            (
                format!(
                    "{} {}",
                    tr(state.language, "tui.monitor.live"),
                    state.monitor_cadence.label()
                ),
                palette.pill_success_style(),
            )
        };
        spans.push(Span::styled(live_lbl, live_style));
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
        if let Some(bat) = state
            .hardware_health
            .as_ref()
            .and_then(|hw| hw.battery.as_ref())
            .filter(|b| b.present)
        {
            let pct = bat
                .percent
                .map(|p| format!("{p:.0}%"))
                .unwrap_or_else(|| "—".to_string());
            let mut bat_parts = vec![pct];
            if let Some(pw) = bat.power_watts {
                bat_parts.push(format!("{pw:+.1}W"));
            }
            if let Some(mins) = bat.time_remaining_mins {
                let h = mins / 60;
                let m = mins % 60;
                if h > 0 {
                    bat_parts.push(format!("{h}h{m:02}m"));
                } else {
                    bat_parts.push(format!("{m}m"));
                }
            }
            spans.push(Span::styled(
                format!(" 🔋{}", bat_parts.join("·")),
                Style::default().fg(palette.info),
            ));
        }
        // Inline threshold KPIs + jump hints (Wave 5B)
        let mut ctas: Vec<(&'static str, String, Style)> = Vec::new();
        if let Some(res) = state.resources.as_ref() {
            if res.swap_total_bytes > 0 {
                let swap_pct = (res.swap_used_bytes as f64 / res.swap_total_bytes as f64) * 100.0;
                if swap_pct >= 50.0 {
                    ctas.push((
                        "Processes",
                        format!("⚠ Swap {swap_pct:.0}%→[Processes]"),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
            }
            let disk_mb: f64 = res
                .disks
                .iter()
                .map(|d| d.read_bytes_per_sec + d.write_bytes_per_sec)
                .sum::<f64>()
                / 1_048_576.0;
            if disk_mb >= 50.0 {
                ctas.push((
                    "Radar",
                    format!("⚠ Disk {disk_mb:.0}MB/s→[Radar]"),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            let hot_cpu = res.cpu_temp_celsius.is_some_and(|t| t >= 85.0);
            let hot_gpu = res.gpu_temp_celsius.is_some_and(|t| t >= 85.0);
            if hot_cpu || hot_gpu {
                ctas.push((
                    "Hardware",
                    "🔥 Temp≥85°C→[HW]".to_string(),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ));
            }
        }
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
        } else if !ctas.is_empty() {
            spans.push(Span::styled("  │  ", palette.subtle_border_style()));
            let used_w: usize = spans.iter().map(Span::width).sum();
            let avail = (area.width as usize).saturating_sub(used_w + 1);
            let joined: String = ctas
                .iter()
                .map(|(_, s, _)| s.as_str())
                .collect::<Vec<_>>()
                .join(" · ");
            let trimmed = truncate_display(&joined, avail);
            spans.push(Span::styled(trimmed, ctas[0].2));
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
            let hint_text = state
                .resources
                .as_ref()
                .and_then(|r| format_system_spec_line(r, state.language))
                .map(|spec| format!("{spec} · {}", tr(state.language, "monitor.refresh_hint")))
                .unwrap_or_else(|| tr(state.language, "monitor.refresh_hint").to_string());
            let hint_trim = truncate_display(&hint_text, avail);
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

pub(super) fn format_compact_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        format!("{secs}s")
    }
}

pub(super) fn format_system_spec_line(
    res: &broomie_core::monitor::ResourceSnapshot,
    lang: Language,
) -> Option<String> {
    let spec = res.hardware_spec.as_ref()?;
    let cores = if spec.p_cores > 0 || spec.e_cores > 0 {
        format!(
            "{}c ({}P/{}E)",
            spec.logical_cores, spec.p_cores, spec.e_cores
        )
    } else {
        format!("{}c", spec.logical_cores)
    };
    let os = spec.os_version.as_deref().unwrap_or(std::env::consts::OS);
    Some(format!(
        "{} · {cores} · {} · {os} · {}: {}",
        spec.cpu_brand,
        format_bytes_for(lang, spec.total_memory_bytes),
        tr(lang, "monitor.inspector_uptime"),
        format_compact_uptime(spec.uptime_secs),
    ))
}

pub(super) fn format_enriched_remote_summary(ep: &EnrichedRemoteEndpoint) -> String {
    let mut tags: Vec<String> = Vec::new();
    if let Some(svc) = &ep.service_name {
        tags.push(svc.clone());
    }
    if let Some(cc) = &ep.country_code {
        tags.push(cc.clone());
    }
    if let Some(asn) = ep.asn {
        tags.push(format!("AS{asn}"));
    }
    if tags.is_empty() {
        ep.endpoint.clone()
    } else {
        format!("{} [{}]", ep.endpoint, tags.join(" · "))
    }
}

pub(super) fn render_cpu_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let cores_unit = tr(state.language, "tui.monitor.cores");
    let title = state
        .resources
        .as_ref()
        .map(|r| {
            let mut cluster_suffix = String::new();
            let mut p_sum = 0.0f32;
            let mut p_cnt = 0usize;
            let mut e_sum = 0.0f32;
            let mut e_cnt = 0usize;
            for (idx, kind) in r.cpu_core_clusters.iter().enumerate() {
                let util = r.cpu_per_core.get(idx).copied().unwrap_or(0.0);
                match kind {
                    broomie_core::monitor::CoreClusterKind::Performance => {
                        p_sum += util;
                        p_cnt += 1;
                    }
                    broomie_core::monitor::CoreClusterKind::Efficiency => {
                        e_sum += util;
                        e_cnt += 1;
                    }
                    broomie_core::monitor::CoreClusterKind::Standard => {}
                }
            }
            if p_cnt > 0 {
                cluster_suffix.push_str(&format!(" · P({p_cnt}):{:.0}%", p_sum / p_cnt as f32));
            }
            if e_cnt > 0 {
                cluster_suffix.push_str(&format!(" · E({e_cnt}):{:.0}%", e_sum / e_cnt as f32));
            }
            format!(
                " {} — {:.1}% ({} {cores_unit}{cluster_suffix}) ",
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
            let cpu_hist = windowed_history_u64(&state.cpu_history, state.monitor_window);
            render_braille_canvas(frame, graph_area, cpu_hist, Some(100.0), palette.accent);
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
        let cpu_hist = windowed_history_u64(&state.cpu_history, state.monitor_window);
        render_braille_canvas(frame, graph_area, cpu_hist, Some(100.0), palette.accent);
    }
}

pub(super) fn render_mem_temp_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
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
            format_bytes_for(state.language, res.mem_used_bytes),
            format_bytes_for(state.language, res.mem_total_bytes),
            tr(state.language, "monitor.avail_short"),
            format_bytes_for(state.language, res.mem_available_bytes),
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
                format_bytes_for(state.language, res.swap_used_bytes),
                format_bytes_for(state.language, res.swap_total_bytes),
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
        if chunks[2].height >= 3
            && let Some(mc) = &res.memory_composition
        {
            let act_s = format_compact_bytes(mc.active_bytes);
            let wir_s = format_compact_bytes(mc.wired_bytes);
            let cmp_s = format_compact_bytes(mc.compressed_bytes);
            let cch_s = format_compact_bytes(mc.cached_reclaimable_bytes);
            let free_s = format_compact_bytes(mc.free_bytes);
            let paging = if mc.page_ins_per_sec.is_some() || mc.swap_ins_per_sec.is_some() {
                format!(
                    " · pg {:.0}/{:.0}/s sw {:.0}/{:.0}/s",
                    mc.page_ins_per_sec.unwrap_or(0.0),
                    mc.page_outs_per_sec.unwrap_or(0.0),
                    mc.swap_ins_per_sec.unwrap_or(0.0),
                    mc.swap_outs_per_sec.unwrap_or(0.0),
                )
            } else {
                String::new()
            };
            sensor_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "monitor.mem_comp.title")),
                    palette.muted_style(),
                ),
                Span::styled(format!("Act {act_s} "), Style::default().fg(palette.accent)),
                Span::styled(
                    format!("Wir {wir_s} "),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(format!("Cmp {cmp_s} "), Style::default().fg(palette.danger)),
                Span::styled(format!("Cch {cch_s} "), Style::default().fg(palette.info)),
                Span::styled(format!("Free {free_s}{paging}"), palette.muted_style()),
            ]));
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
            let mem_hist = windowed_history_u64(&state.mem_history, state.monitor_window);
            render_braille_canvas(frame, split[1], mem_hist, Some(100.0), palette.info);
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

pub(super) fn format_battery_line(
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
    if let Some(pw) = bat.power_watts {
        details.push(format!("{pw:+.1}W"));
    }
    if let Some(mins) = bat.time_remaining_mins {
        let h = mins / 60;
        let m = mins % 60;
        if h > 0 {
            details.push(format!("{h}h{m:02}m"));
        } else {
            details.push(format!("{m}m"));
        }
    }
    if let Some(ad_w) = bat.adapter_watts {
        details.push(format!("AC {ad_w}W"));
    }
    if let Some(tc) = bat.temp_celsius {
        details.push(format!("{tc:.1}°C"));
    }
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

pub(super) fn format_smart_grade(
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

pub(super) fn format_smart_protocol(proto: SmartProtocol, lang: Language) -> &'static str {
    match proto {
        SmartProtocol::Nvme => "NVMe",
        SmartProtocol::Sata => "SATA",
        SmartProtocol::Sas => "SAS",
        SmartProtocol::Unknown => tr(lang, "monitor.smart_unknown"),
    }
}

pub(super) fn format_predictive_smart_sectors(report: &SmartPredictiveReport) -> Vec<String> {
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

pub(super) fn format_predictive_smart_compact_line(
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

pub(super) fn format_smart_disk_line(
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

pub(super) fn render_disk_io_panel(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let runway_suffix = state
        .disk_forecast
        .as_ref()
        .and_then(|f| f.min_days_remaining)
        .map(|d| {
            format!(
                " · {}",
                tr_fmt(
                    state.language,
                    "monitor.disk_runway_pill",
                    &[("days", &(d.round().max(0.0) as u64).to_string())],
                )
            )
        })
        .unwrap_or_default();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {}{} ",
                tr(state.language, "monitor.disk_io"),
                runway_suffix
            ),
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

    if lines.len() < avail_h
        && let Some(fc) = &state.disk_forecast
    {
        if let (Some(mount), Some(days)) = (&fc.soonest_exhaustion_mount, fc.min_days_remaining) {
            lines.push(Line::from(Span::styled(
                truncate_display(
                    &format!(
                        "[D] {}",
                        tr_fmt(
                            state.language,
                            "tui_m.forecast.soonest",
                            &[("mount", mount), ("days", &format!("{days:.1}"))],
                        )
                    ),
                    inner.width as usize,
                ),
                Style::default().fg(if days <= 7.0 {
                    palette.danger
                } else {
                    palette.warning
                }),
            )));
        } else if !fc.volumes.is_empty() {
            lines.push(Line::from(Span::styled(
                truncate_display(
                    &format!("[D] {}", tr(state.language, "tui_m.forecast.stable")),
                    inner.width as usize,
                ),
                palette.muted_style(),
            )));
        }
    }

    if !lines.is_empty() {
        frame.render_widget(Paragraph::new(lines), inner);
    }
}

pub(super) fn render_networked_processes(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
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
            let remote_part = p
                .enriched_remotes
                .first()
                .map(|ep| format!(" · {}", format_enriched_remote_summary(ep)))
                .unwrap_or_default();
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
                Span::styled(format!("{udp_part}{remote_part}"), palette.muted_style()),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}
