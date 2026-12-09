use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, format_compact_bytes, render_windowed_list,
};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[5] Monitor -> Network Intel` (timeline buckets + anomaly alerts).
pub(super) fn render_network_intel_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    state.network_anomaly_body_area = Rect::default();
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

    let tm_border_style = if !state.network_anomaly_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let tm_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(tm_border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "net_tm.title")),
            palette.title_style(),
        )));
    let tm_inner = tm_block.inner(cols[0]);
    frame.render_widget(tm_block, cols[0]);
    if tm_inner.width > 0 && tm_inner.height > 0 {
        let mut header_lines = vec![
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
        let bucket_len = state
            .network_timeline
            .as_ref()
            .map_or(0, |tm| tm.buckets.len());

        if let Some(tm) = &state.network_timeline {
            header_lines.push(Line::from(Span::styled(
                tr_fmt(
                    lang,
                    "net_tm.total_traffic",
                    &[
                        ("rx", &format_bytes_for(lang, tm.total_rx_bytes)),
                        ("tx", &format_bytes_for(lang, tm.total_tx_bytes)),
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
                header_lines.push(Line::from(format!(
                    "{}: {} ↓{} ↑{} ({} {})",
                    tr(lang, "net_tm.scrub_label"),
                    bucket.bucket_start.format("%m-%d %H:%M"),
                    format_compact_bytes(bucket.rx_bytes),
                    format_compact_bytes(bucket.tx_bytes),
                    bucket.flow_count,
                    tr(lang, "tui.monitor.flows_label"),
                )));
            }
        } else {
            header_lines.push(Line::from(Span::styled(
                tr(lang, "net_tm.empty"),
                palette.muted_style(),
            )));
        }

        let mut footer_lines: Vec<Line<'static>> = Vec::new();
        if let Some(tm) = &state.network_timeline {
            footer_lines.push(Line::from(""));
            footer_lines.push(Line::from(Span::styled(
                tr(lang, "net_tm.top_apps"),
                palette.title_style(),
            )));
            if tm.top_apps.is_empty() {
                footer_lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.empty"),
                    palette.muted_style(),
                )));
            } else {
                for app in tm.top_apps.iter().take(6) {
                    footer_lines.push(Line::from(format!(
                        "  {} ({}) — ↓{} ↑{}",
                        app.app_group,
                        app.process_name,
                        format_bytes_for(lang, app.rx_bytes),
                        format_bytes_for(lang, app.tx_bytes)
                    )));
                }
            }
            if !tm.top_countries.is_empty() {
                footer_lines.push(Line::from(""));
                footer_lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.by_country"),
                    palette.title_style(),
                )));
                for c in tm.top_countries.iter().take(5) {
                    footer_lines.push(Line::from(format!(
                        "  {} — {}",
                        c.country_code,
                        format_bytes_for(lang, c.total_bytes)
                    )));
                }
            }
            if !tm.top_asns.is_empty() {
                footer_lines.push(Line::from(""));
                footer_lines.push(Line::from(Span::styled(
                    tr(lang, "net_tm.by_asn"),
                    palette.title_style(),
                )));
                for a in tm.top_asns.iter().take(5) {
                    footer_lines.push(Line::from(format!(
                        "  AS{} {} — {}",
                        a.asn
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                        a.asn_org,
                        format_bytes_for(lang, a.total_bytes)
                    )));
                }
            }
        }
        footer_lines.push(Line::from(""));
        footer_lines.push(Line::from(Span::styled(
            format!(
                "[U] {} · [K] {}",
                tr(lang, "ecmp.title"),
                tr(lang, "prometheus.title")
            ),
            palette.title_style(),
        )));
        if let Some(ecmp) = &state.ecmp_report {
            footer_lines.push(Line::from(format!(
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
                footer_lines.push(Line::from(Span::styled(
                    format!(
                        "  {}",
                        tr_plural_fmt(
                            lang,
                            "tui_p.ecmp_divergent_paths",
                            ecmp.distinct_path_count,
                            &[],
                        )
                    ),
                    Style::default().fg(palette.warning),
                )));
            }
        } else {
            footer_lines.push(Line::from(Span::styled(
                format!("  {}", tr(lang, "ecmp.empty")),
                palette.muted_style(),
            )));
        }
        if let Some(metrics) = &state.prometheus_metrics_preview {
            footer_lines.push(Line::from(Span::styled(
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

        if bucket_len > 0 && tm_inner.height >= 7 {
            let hdr_h = (header_lines.len() as u16).min(tm_inner.height.saturating_sub(3));
            let list_h = (tm_inner.height.saturating_sub(hdr_h) / 2).clamp(2, 6);
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(hdr_h),
                    Constraint::Length(list_h),
                    Constraint::Min(1),
                ])
                .split(tm_inner);
            frame.render_widget(
                Paragraph::new(header_lines)
                    .wrap(Wrap { trim: false })
                    .style(palette.base_style()),
                chunks[0],
            );
            state.list_body_area = chunks[1];
            let sel = clamp_index(state.network_timeline_scrub_idx, bucket_len);
            let (start, end) = compute_viewport_window(
                Some(sel),
                state.network_timeline_list_state.offset(),
                chunks[1].height as usize,
                bucket_len,
            );
            let flows_lbl = tr(lang, "tui.monitor.flows_label");
            let bucket_items: Vec<ListItem<'_>> = state
                .network_timeline
                .as_ref()
                .map(|tm| {
                    (start..end)
                        .filter_map(|i| tm.buckets.get(i))
                        .map(|b| {
                            ListItem::new(Line::from(format!(
                                "{}  ↓{} ↑{} ({} {})",
                                b.bucket_start.format("%m-%d %H:%M"),
                                format_compact_bytes(b.rx_bytes),
                                format_compact_bytes(b.tx_bytes),
                                b.flow_count,
                                flows_lbl
                            )))
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_windowed_list(
                frame,
                chunks[1],
                bucket_items,
                start,
                Some(sel),
                &mut state.network_timeline_list_state,
                palette.highlight_style(),
                "▶ ",
            );
            frame.render_widget(
                Paragraph::new(footer_lines)
                    .wrap(Wrap { trim: false })
                    .style(palette.base_style()),
                chunks[2],
            );
        } else {
            state.network_timeline_list_state.select(None);
            header_lines.extend(footer_lines);
            frame.render_widget(
                Paragraph::new(header_lines)
                    .wrap(Wrap { trim: false })
                    .style(palette.base_style()),
                tm_inner,
            );
        }
    }

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(cols[1]);

    let anom_border_style = if state.network_anomaly_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let anom_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(anom_border_style)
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
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(anom_inner);
        let hdr = Line::from(vec![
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
        ]);
        frame.render_widget(Paragraph::new(hdr), chunks[0]);
        if state.network_anomalies.is_empty() {
            state.network_anomaly_list_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(lang, "anomalies.empty"))
                    .wrap(Wrap { trim: false })
                    .style(palette.muted_style()),
                chunks[1],
            );
        } else {
            state.network_anomaly_body_area = chunks[1];
            let total = state.network_anomalies.len();
            let sel = clamp_index(state.network_anomaly_selected, total);
            let (start, end) = compute_viewport_window(
                Some(sel),
                state.network_anomaly_list_state.offset(),
                chunks[1].height as usize,
                total,
            );
            let items: Vec<ListItem<'_>> = (start..end)
                .filter_map(|i| state.network_anomalies.get(i))
                .map(|alert| {
                    ListItem::new(Line::from(format!("• {} — {}", alert.title, alert.detail)))
                })
                .collect();
            render_windowed_list(
                frame,
                chunks[1],
                items,
                start,
                Some(sel),
                &mut state.network_anomaly_list_state,
                palette.highlight_style(),
                "▶ ",
            );
        }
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
            lines.push(Line::from(tr_plural_fmt(
                lang,
                "tui_p.pcap_exported_status",
                *count,
                &[
                    ("bytes", &format_bytes_for(lang, *bytes)),
                    ("path", &path.display().to_string()),
                ],
            )));
        } else if let Some(rep) = &state.last_pcap_inspect {
            lines.push(Line::from(tr_fmt(
                lang,
                "tui_m.monitor_pcap_inspect_summary",
                &[
                    ("magic", &rep.magic),
                    (
                        "pkts",
                        &tr_plural_fmt(lang, "tui_p.count_packets", rep.packet_count, &[]),
                    ),
                    ("bytes", &format_bytes_for(lang, rep.total_bytes)),
                ],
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

pub(super) fn render_triggers_locks_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.list_body_area = Rect::default();
    state.sleep_body_area = Rect::default();
    state.locks_body_area = Rect::default();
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

    let trig_border = if state.triggers_locks_focus == 0 {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let trig_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(trig_border)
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
        let alert_rows = if trig_inner.height >= 6 && !state.trigger_alerts.is_empty() {
            (state.trigger_alerts.len().min(3) as u16).saturating_add(1)
        } else {
            0
        };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(alert_rows),
            ])
            .split(trig_inner);
        frame.render_widget(
            Paragraph::new(Line::from(format!(
                "[n] {}  ·  [x] {}  ·  [e] {}",
                tr(lang, "triggers.add_btn"),
                tr(lang, "triggers.delete_btn"),
                tr(lang, "triggers.evaluate_btn")
            ))),
            chunks[0],
        );
        if state.trigger_rules.is_empty() {
            state.trigger_rules_list_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(lang, "triggers.empty"))
                    .wrap(Wrap { trim: false })
                    .style(palette.muted_style()),
                chunks[1],
            );
        } else {
            state.list_body_area = chunks[1];
            let total = state.trigger_rules.len();
            let sel = clamp_index(state.trigger_rule_selected, total);
            let (start, end) = compute_viewport_window(
                Some(sel),
                state.trigger_rules_list_state.offset(),
                chunks[1].height as usize,
                total,
            );
            let items: Vec<ListItem<'_>> = (start..end)
                .filter_map(|i| state.trigger_rules.get(i))
                .map(|r| {
                    ListItem::new(Line::from(format!(
                        "• {} ({} {} {}) -> {}",
                        r.name, r.metric, r.comparator, r.threshold_value, r.action_kind
                    )))
                })
                .collect();
            render_windowed_list(
                frame,
                chunks[1],
                items,
                start,
                Some(sel),
                &mut state.trigger_rules_list_state,
                palette.highlight_style(),
                "▶ ",
            );
        }
        if alert_rows > 0 {
            let mut alert_lines = vec![Line::from("")];
            for alert in state.trigger_alerts.iter().rev().take(3) {
                alert_lines.push(Line::from(Span::styled(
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
            frame.render_widget(Paragraph::new(alert_lines), chunks[2]);
        }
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
            tr_plural_fmt(lang, "tui_p.probalance_status_active", cnt, &[])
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
                lines.push(Line::from(tr_fmt(
                    lang,
                    "tui_m.monitor_probalance_nice_row",
                    &[
                        ("pid", &out.pid.to_string()),
                        ("name", &out.process_name),
                        ("nice", &nice_str),
                        ("note", &out.note),
                    ],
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

    let sleep_border = if state.triggers_locks_focus == 1 {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let sleep_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(sleep_border)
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
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(sleep_inner);
        frame.render_widget(
            Paragraph::new(Line::from(format!(
                "[z] {}  ·  [u] {}",
                tr(lang, "sleep.sleep_btn"),
                tr(lang, "sleep.wake_btn")
            ))),
            chunks[0],
        );
        if state.app_sleep_states.is_empty() {
            state.app_sleep_list_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(lang, "sleep.empty"))
                    .wrap(Wrap { trim: false })
                    .style(palette.muted_style()),
                chunks[1],
            );
        } else {
            state.sleep_body_area = chunks[1];
            let total = state.app_sleep_states.len();
            let sel = clamp_index(state.app_sleep_selected, total);
            let (start, end) = compute_viewport_window(
                Some(sel),
                state.app_sleep_list_state.offset(),
                chunks[1].height as usize,
                total,
            );
            let items: Vec<ListItem<'_>> = (start..end)
                .filter_map(|i| state.app_sleep_states.get(i))
                .map(|s| {
                    let st_lbl = if s.state == "sleeping" {
                        tr(lang, "sleep.status_sleeping")
                    } else {
                        tr(lang, "sleep.status_awake")
                    };
                    ListItem::new(Line::from(format!(
                        "• {} [{st_lbl}] · {}",
                        s.display_name,
                        tr_fmt(
                            lang,
                            "sleep.ram_reclaimed",
                            &[("bytes", &format_bytes_for(lang, s.estimated_ram_bytes))],
                        )
                    )))
                })
                .collect();
            render_windowed_list(
                frame,
                chunks[1],
                items,
                start,
                Some(sel),
                &mut state.app_sleep_list_state,
                palette.highlight_style(),
                "▶ ",
            );
        }
    }

    let lock_border = if state.triggers_locks_focus == 2 {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let lock_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(lock_border)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "locks.title")),
            palette.title_style(),
        )));
    let lock_inner = lock_block.inner(right_rows[1]);
    frame.render_widget(lock_block, right_rows[1]);
    if lock_inner.width > 0 && lock_inner.height > 0 {
        let mut hdr_lines = vec![Line::from(format!("[F] {}", tr(lang, "locks.inspect_btn")))];
        if let Some(rep) = &state.file_lock_report {
            let scope_badge = if rep.used_helper {
                tr(lang, "locks.badge_helper")
            } else {
                tr(lang, "locks.badge_userspace")
            };
            hdr_lines.push(Line::from(Span::styled(
                scope_badge,
                palette.pill_secondary_style(),
            )));
        }
        let hdr_h = hdr_lines.len() as u16;
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(hdr_h), Constraint::Min(1)])
            .split(lock_inner);
        frame.render_widget(Paragraph::new(hdr_lines), chunks[0]);
        let holder_len = state
            .file_lock_report
            .as_ref()
            .map_or(0, |r| r.holders.len());
        if holder_len == 0 {
            state.file_lock_list_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(lang, "locks.no_locks_found"))
                    .wrap(Wrap { trim: false })
                    .style(palette.muted_style()),
                chunks[1],
            );
        } else {
            state.locks_body_area = chunks[1];
            let sel = clamp_index(state.file_lock_selected, holder_len);
            let (start, end) = compute_viewport_window(
                Some(sel),
                state.file_lock_list_state.offset(),
                chunks[1].height as usize,
                holder_len,
            );
            let items: Vec<ListItem<'_>> = state
                .file_lock_report
                .as_ref()
                .map(|rep| {
                    (start..end)
                        .filter_map(|i| rep.holders.get(i))
                        .map(|h| {
                            ListItem::new(Line::from(format!(
                                "  {} {} [{} · {}] {}",
                                h.pid,
                                h.process_name,
                                h.fd_or_handle,
                                h.access_mode,
                                h.matched_path.display()
                            )))
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_windowed_list(
                frame,
                chunks[1],
                items,
                start,
                Some(sel),
                &mut state.file_lock_list_state,
                palette.highlight_style(),
                "▶ ",
            );
        }
    }
}

pub(super) fn append_bluetooth_batteries_lines(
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

pub(super) fn append_energy_impact_lines(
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

pub(super) fn append_smart_story_and_homelab_lines(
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
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.monitor_remote_upgrade_hosts",
            &[
                ("title", tr(lang, "homelab.remote_upgrade_title")),
                (
                    "hosts",
                    &tr_plural_fmt(lang, "tui_p.count_hosts", plan.hosts.len(), &[]),
                ),
            ],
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
