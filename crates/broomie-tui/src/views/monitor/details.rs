use broomie_core::Language;
use broomie_core::monitor::{BandwidthCaptureMode, BootPhaseKind, PsiResourceMetrics};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Line as CanvasLine};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, ProcessSort, clamp_index};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, format_compact_bytes, format_rate_for,
    render_inline_search_bar, render_windowed_table, truncate_display,
};
use crate::i18n::{tr, tr_fmt};
use crate::theme::ThemePalette;

/// Renders `[5] Monitor`: `80×24`-safe vertical layout with multi-column CPU core meters,
use super::{
    append_bluetooth_batteries_lines, append_energy_impact_lines,
    append_smart_story_and_homelab_lines, format_battery_line, format_predictive_smart_sectors,
    format_smart_disk_line, format_smart_grade, format_smart_protocol,
};

pub(super) fn render_compact_hw_net_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
) {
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
        state.inspector_max_scroll = Some(0);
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
                        format_smart_protocol(report.protocol, state.language)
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_top_processes(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                Cell::from(format_bytes_for(state.language, p.mem_bytes)),
                Cell::from(format_rate_for(state.language, p.disk_write_bytes_per_sec)),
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

pub(super) fn render_bandwidth_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            BandwidthCaptureMode::Unavailable => tr(lang, "helper.status_unavailable"),
        })
        .unwrap_or("—");
    let total_str = state
        .process_bandwidth
        .as_ref()
        .map(|bw| {
            format!(
                "↓{} ↑{}",
                format_rate_for(lang, bw.total_rx_bytes_per_sec as f64),
                format_rate_for(lang, bw.total_tx_bytes_per_sec as f64)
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
                        Cell::from(format_rate_for(lang, p.rx_bytes_per_sec as f64)),
                        Cell::from(format_rate_for(lang, p.tx_bytes_per_sec as f64)),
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

pub(super) fn render_bandwidth_hosts_panel(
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
        state.inspector_max_scroll = Some(0);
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
            BandwidthCaptureMode::Unavailable => tr(lang, "helper.status_unavailable"),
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
                    ("rx", &format_bytes_for(lang, proc_entry.rx_bytes_total)),
                    ("tx", &format_bytes_for(lang, proc_entry.tx_bytes_total)),
                    ("sockets", &proc_entry.active_sockets.to_string()),
                ],
            )));
            for h in &proc_entry.top_hosts {
                let port = h.remote_port.map(|p| format!(":{p}")).unwrap_or_default();
                lines.push(Line::from(format!(
                    "  • {}{port}  ↓{} ↑{} ({} {})",
                    h.remote_host,
                    format_rate_for(lang, h.rx_bytes_per_sec as f64),
                    format_rate_for(lang, h.tx_bytes_per_sec as f64),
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
                    format_rate_for(lang, h.rx_bytes_per_sec as f64),
                    format_rate_for(lang, h.tx_bytes_per_sec as f64),
                )));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.bandwidth.empty"),
            palette.muted_style(),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_psi_line(
    label: &str,
    psi: &PsiResourceMetrics,
    palette: &ThemePalette,
) -> Line<'static> {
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

pub(super) fn render_sensors_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        state.inspector_max_scroll = Some(0);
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
                    (Some(u), Some(t)) => {
                        format!(
                            "{} / {}",
                            format_bytes_for(lang, u),
                            format_bytes_for(lang, t)
                        )
                    }
                    (Some(u), None) => format_bytes_for(lang, u),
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
                format_bytes_for(lang, pg.vram_bytes),
                format_bytes_for(lang, pg.gtt_bytes)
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
                .map(|b| format_bytes_for(lang, b))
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_boot_phase_kind(kind: BootPhaseKind, lang: Language) -> &'static str {
    match kind {
        BootPhaseKind::Firmware => tr(lang, "tui_m.boot_phase_firmware"),
        BootPhaseKind::Bootloader => tr(lang, "tui_m.boot_phase_loader"),
        BootPhaseKind::Kernel => tr(lang, "tui_m.boot_phase_kernel"),
        BootPhaseKind::Initrd => tr(lang, "tui_m.boot_phase_initrd"),
        BootPhaseKind::Userspace => tr(lang, "tui_m.boot_phase_userspace"),
        BootPhaseKind::Service => tr(lang, "tui_m.boot_phase_service"),
        BootPhaseKind::Graphical => tr(lang, "tui_m.boot_phase_graphical"),
        BootPhaseKind::Other => tr(lang, "tui_m.boot_phase_other"),
    }
}

pub(super) fn render_boot_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        state.inspector_max_scroll = Some(0);
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    let Some(report) = &state.boot_profile else {
        lines.push(Line::from(Span::styled(
            tr(lang, "telemetry.boot.empty"),
            palette.muted_style(),
        )));
        crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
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
        crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
        return;
    }

    lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(lang, "telemetry.boot.total")),
            palette.muted_style(),
        ),
        Span::styled(
            tr_fmt(
                lang,
                "tui_m.monitor_boot_total_ms",
                &[
                    (
                        "secs",
                        &format!("{:.2}", report.total_boot_ms as f64 / 1000.0),
                    ),
                    ("ms", &report.total_boot_ms.to_string()),
                ],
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
        let stage_tag = format_boot_phase_kind(span.kind, lang);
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_braille_canvas(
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

pub(super) fn render_braille_history_card(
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

pub(super) fn render_aggregated_apps(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                Cell::from(format_bytes_for(lang, g.total_memory_bytes)),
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
