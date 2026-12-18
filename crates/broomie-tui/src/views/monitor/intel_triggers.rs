use broomie_core::Language;
use broomie_core::analyzer::FleetTransportMode;
use broomie_core::monitor::{ForecastConfidence, PoolStatus, TriggerMetric};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, format_compact_bytes, format_rate_for,
    render_windowed_list,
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
            if ecmp.is_single_hop_fallback() {
                footer_lines.push(Line::from(Span::styled(
                    format!(
                        "  {} ({})",
                        tr(lang, "ecmp.status_fallback"),
                        ecmp.tool_used
                    ),
                    Style::default().fg(palette.warning),
                )));
            } else if ecmp.ecmp_detected {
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
            for hop in ecmp.hops.iter().take(4) {
                let spark = broomie_core::monitor::render_rtt_sparkline_ascii(&hop.rtt_samples_ms);
                let jitter = hop
                    .jitter_ms
                    .map(|j| format!(" ±{j:.1}ms"))
                    .unwrap_or_default();
                let avg = hop
                    .avg_rtt_ms
                    .map(|a| format!("{a:.1}ms"))
                    .unwrap_or_else(|| "—".to_string());
                let resp = hop.responders.first().map(String::as_str).unwrap_or("*");
                footer_lines.push(Line::from(Span::styled(
                    format!("    TTL {:>2} {resp} {avg}{jitter} {spark}", hop.hop_ttl),
                    palette.muted_style(),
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
        let wifi_lan_txt = state
            .network_context
            .as_ref()
            .map(|ctx| {
                let ssid = ctx
                    .wifi
                    .iter()
                    .find(|w| w.is_connected)
                    .or_else(|| ctx.wifi.first())
                    .map(|w| w.ssid.as_str())
                    .unwrap_or("—");
                format!(" · Wi-Fi: {ssid} · LAN: {}", ctx.lan_neighbors.len())
            })
            .unwrap_or_default();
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
            Span::styled(wifi_lan_txt, Style::default().fg(palette.info)),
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

pub(super) fn render_automation_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                    let metric_lbl = format_trigger_metric_label(lang, &r.metric);
                    ListItem::new(Line::from(format!(
                        "• {} ({metric_lbl} {} {}) -> {}",
                        r.name, r.comparator, r.threshold_value, r.action_kind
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
                let metric_lbl = format_trigger_metric_label(lang, alert.metric.as_str());
                alert_lines.push(Line::from(Span::styled(
                    format!(
                        "! {} [{metric_lbl}] ({:.1} / {:.1}) · {}",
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
        // Alert Sinks + [W] Test Send summary
        let sink_cnt = state.config.alert_sinks.len();
        let first_sink = state
            .config
            .alert_sinks
            .first()
            .map(|s| format!("{} ({})", s.kind_name(), s.redacted_target()))
            .unwrap_or_else(|| tr(lang, "alert_sinks.empty").to_string());
        let sink_test_txt = state
            .alert_sink_tests
            .as_ref()
            .map(|(res, _)| {
                let ok = res.iter().filter(|r| r.succeeded).count();
                format!(" · {ok}/{} OK", res.len())
            })
            .unwrap_or_default();
        lines.push(Line::from(Span::styled(
            format!(
                "[W] {} ({sink_cnt}): {first_sink}{sink_test_txt}",
                tr(lang, "alert_sinks.test_btn")
            ),
            Style::default().fg(palette.info),
        )));
        // OTLP Exporter + [O] Test Push summary
        let otlp_status = if state.config.otlp.enabled {
            tr(lang, "otlp.status_enabled")
        } else {
            tr(lang, "otlp.status_disabled")
        };
        let otlp_ep = if state.config.otlp.endpoint.trim().is_empty() {
            "—".to_string()
        } else {
            broomie_core::monitor::redact_url_for_display(&state.config.otlp.endpoint)
        };
        let otlp_receipt = state
            .otlp_last_push
            .as_ref()
            .map(|r| format!(" · {}", r.message))
            .unwrap_or_default();
        lines.push(Line::from(Span::styled(
            format!(
                "[O] {} [{otlp_status}] {otlp_ep}{otlp_receipt}",
                tr(lang, "otlp.push_now_btn")
            ),
            Style::default().fg(palette.accent),
        )));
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
        if !state.automation_timeline.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "automation.timeline_title"),
                palette.title_style(),
            )));
            for ev in state.automation_timeline.iter().rev().take(3) {
                lines.push(Line::from(format!(
                    "  {} [{}] {} — {}",
                    ev.timestamp.format("%H:%M:%S"),
                    ev.kind,
                    ev.title,
                    ev.detail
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

    let has_boot = state.boot_profile.is_some();
    let boot_only_all = has_boot
        && state.trigger_rules.is_empty()
        && state.app_sleep_states.is_empty()
        && state.file_lock_report.is_none()
        && area.height < 26;
    if boot_only_all {
        super::details::render_boot_view(frame, area, state);
        return;
    }
    let right_rows = if has_boot {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(30),
                Constraint::Percentage(34),
                Constraint::Percentage(36),
            ])
            .split(cols[1])
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(cols[1])
    };
    if has_boot && right_rows.len() > 2 {
        super::details::render_boot_view(frame, right_rows[2], state);
    }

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
                "  {:>6} {} · {score_str} · CPU {:.1}% · {wake_str} · Disk {}",
                pe.pid,
                pe.name,
                pe.cpu_percent,
                format_rate_for(lang, pe.disk_io_bytes_per_sec)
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
            "{} [m] · {} [B] · {} [E]",
            tr(lang, "smart_story.title"),
            tr(lang, "smart_story.run_bench_btn"),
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
        if let Some(mb_s) = bench.sequential_read_mb_per_sec {
            lines.push(Line::from(Span::styled(
                format!("  {}: {mb_s:.1} MB/s", tr(lang, "smart_story.read_speed")),
                Style::default().fg(palette.success),
            )));
        }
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

    append_disk_forecast_lines(lines, state, palette);
    append_storage_pools_lines(lines, state, palette);
    append_fleet_overview_lines(lines, state, palette);
}

fn format_trigger_metric_label(lang: Language, raw: &str) -> String {
    match TriggerMetric::from_str_id(raw) {
        Some(TriggerMetric::DiskDaysRemaining) => {
            tr(lang, "tui_m.triggers.disk_days_remaining").to_string()
        }
        Some(TriggerMetric::CpuPercent) => tr(lang, "triggers.metric_cpu_percent").to_string(),
        Some(TriggerMetric::RamPercent) => tr(lang, "triggers.metric_ram_percent").to_string(),
        Some(TriggerMetric::SwapPercent) => tr(lang, "triggers.metric_swap_percent").to_string(),
        Some(TriggerMetric::DiskFreeGib) => tr(lang, "triggers.metric_disk_free_gib").to_string(),
        Some(TriggerMetric::NvmeTempCelsius) => tr(lang, "triggers.metric_nvme_temp_c").to_string(),
        _ => raw.to_string(),
    }
}

pub(crate) fn append_disk_forecast_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("[D] {}", tr(lang, "tui_m.forecast.title")),
        palette.title_style(),
    )));
    let Some(report) = &state.disk_forecast else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "tui_m.forecast.empty")),
            palette.muted_style(),
        )));
        return;
    };
    if let (Some(mount), Some(days)) = (&report.soonest_exhaustion_mount, report.min_days_remaining)
    {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(
                    lang,
                    "tui_m.forecast.soonest",
                    &[("mount", mount), ("days", &format!("{days:.1}"))],
                )
            ),
            Style::default().fg(if days <= 7.0 {
                palette.danger
            } else {
                palette.warning
            }),
        )));
    }
    let fallback_reclaim_bytes = state
        .smart_care_report
        .as_ref()
        .map(|r| r.safe_reclaimable_bytes)
        .or_else(|| state.scan_summary.as_ref().map(|s| s.total_bytes))
        .unwrap_or(0);
    for vol in report.volumes.iter().take(4) {
        let conf_lbl = match vol.confidence {
            ForecastConfidence::High => tr(lang, "tui_m.forecast.conf_high"),
            ForecastConfidence::Medium => tr(lang, "tui_m.forecast.conf_medium"),
            ForecastConfidence::Low => tr(lang, "tui_m.forecast.conf_low"),
        };
        let eta_lbl = vol
            .days_remaining
            .filter(|d| d.is_finite())
            .map(|d| {
                tr_fmt(
                    lang,
                    "tui_m.forecast.eta_days",
                    &[("days", &format!("{d:.1}"))],
                )
            })
            .unwrap_or_else(|| tr(lang, "tui_m.forecast.stable").to_string());
        let rate_str = if vol.daily_growth_bytes >= 0.0 {
            format!(
                "+{}/d",
                format_bytes_for(lang, vol.daily_growth_bytes.round() as u64)
            )
        } else {
            format!(
                "-{}/d",
                format_bytes_for(lang, (-vol.daily_growth_bytes).round() as u64)
            )
        };
        lines.push(Line::from(format!(
            "  {} [{conf_lbl}] · {eta_lbl} ({rate_str}, {} free)",
            vol.mount_point,
            format_bytes_for(lang, vol.free_bytes),
        )));
        let buy_est = vol.buy_days_reclaim_estimate.clone().or_else(|| {
            (fallback_reclaim_bytes > 0).then(|| vol.estimate_buy_days(fallback_reclaim_bytes))
        });
        if let Some(est) = buy_est
            && let Some(extra) = est.extra_days_gained
            && extra > 0.0
        {
            lines.push(Line::from(Span::styled(
                format!(
                    "    ↳ {}",
                    tr_fmt(
                        lang,
                        "tui_m.forecast.buy_days",
                        &[
                            ("days", &format!("{extra:.1}")),
                            (
                                "bytes",
                                &format_bytes_for(lang, est.candidate_reclaim_bytes)
                            ),
                        ],
                    )
                ),
                Style::default().fg(palette.success),
            )));
        }
        if !vol.top_culprits.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("    {}:", tr(lang, "tui_m.forecast.culprits")),
                palette.muted_style(),
            )));
            for culprit in vol.top_culprits.iter().take(3) {
                let share = culprit
                    .share_of_growth_percent
                    .map(|s| format!(" ({s:.0}%)"))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "      • {} [{}] +{}/d{share}",
                    culprit.dir_path,
                    culprit.category,
                    format_bytes_for(lang, culprit.daily_growth_bytes.max(0.0).round() as u64),
                )));
            }
        }
    }
}

pub(crate) fn append_storage_pools_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("[Z] {}", tr(lang, "tui_m.pools.title")),
        palette.title_style(),
    )));
    let Some(report) = &state.pool_health else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "tui_m.pools.empty")),
            palette.muted_style(),
        )));
        return;
    };
    if report.pools.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "tui_m.pools.empty")),
            palette.muted_style(),
        )));
    }
    for pool in &report.pools {
        let cap_pct = if pool.total_bytes > 0 {
            (pool.used_bytes as f64 / pool.total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let status_color = match pool.status {
            PoolStatus::Online => palette.success,
            PoolStatus::Degraded | PoolStatus::Unknown => palette.warning,
            PoolStatus::Faulted | PoolStatus::Offline | PoolStatus::Unavailable => palette.danger,
        };
        let scrub_str = if pool.scrub_in_progress {
            tr(lang, "tui_m.pools.scrub_active").to_string()
        } else if let Some(days) = pool.scrub_age_days {
            tr_fmt(
                lang,
                "tui_m.pools.scrub_days",
                &[("days", &format!("{days:.0}"))],
            )
        } else {
            "—".to_string()
        };
        lines.push(Line::from(vec![
            Span::raw(format!("  {} [{}] ", pool.name, pool.kind.as_str())),
            Span::styled(
                format!("[{}]", pool.status.as_str()),
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " · {cap_pct:.1}% ({} / {}) · {scrub_str}",
                format_bytes_for(lang, pool.used_bytes),
                format_bytes_for(lang, pool.total_bytes),
            )),
        ]));
        if pool.total_errors() > 0 {
            lines.push(Line::from(Span::styled(
                format!(
                    "    ! R:{} W:{} C:{}",
                    pool.read_errors, pool.write_errors, pool.checksum_errors
                ),
                Style::default().fg(palette.warning),
            )));
        }
        for warn in &pool.warnings {
            lines.push(Line::from(Span::styled(
                format!("    ! {warn}"),
                Style::default().fg(palette.warning),
            )));
        }
    }
    if let Some(arc) = &report.zfs_arc {
        lines.push(Line::from(format!(
            "  {}",
            tr_fmt(
                lang,
                "tui_m.pools.arc_stats",
                &[
                    ("hit", &format!("{:.1}", arc.hit_ratio_percent)),
                    ("size", &format_bytes_for(lang, arc.size_bytes)),
                ],
            )
        )));
    }
    if !report.retention_advisories.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {}:", tr(lang, "tui_m.pools.advisories")),
            palette.muted_style(),
        )));
        for adv in &report.retention_advisories {
            lines.push(Line::from(format!(
                "    • {} ({} snaps · {}): {}",
                adv.pool_name, adv.snapshot_count, adv.recommended_policy, adv.summary
            )));
        }
    }
    for note in report.notes.iter().take(3) {
        lines.push(Line::from(Span::styled(
            format!("  • {note}"),
            palette.muted_style(),
        )));
    }
}

pub(crate) fn append_fleet_overview_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("[Y/Q] {}", tr(lang, "tui_m.fleet.title")),
        palette.title_style(),
    )));
    if let Some(report) = &state.fleet_status {
        lines.push(Line::from(format!(
            "  {}",
            tr_fmt(
                lang,
                "tui_m.fleet.summary",
                &[
                    ("reachable", &report.reachable_hosts.to_string()),
                    ("total", &report.total_hosts.to_string()),
                    ("json", &report.structured_json_hosts.to_string()),
                    ("agentless", &report.agentless_fallback_hosts.to_string()),
                ],
            )
        )));
        for node in &report.nodes {
            let mode_lbl = match node.transport_mode {
                FleetTransportMode::StructuredJson => tr(lang, "tui_m.fleet.mode_json"),
                FleetTransportMode::AgentlessFallback => tr(lang, "tui_m.fleet.mode_agentless"),
            };
            let health_str = node
                .health_score
                .map(|s| format!(" · {s}/100"))
                .unwrap_or_default();
            let eta_str = node
                .disk_etas
                .iter()
                .filter_map(|e| e.days_remaining.map(|d| (e.mount_point.as_str(), d)))
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(m, d)| format!(" · {m} ~{d:.1}d"))
                .unwrap_or_default();
            let smart_zfs_str = node
                .smart_zfs
                .as_ref()
                .map(|sz| {
                    format!(
                        " · SMART {}/{} ZFS {}/{}",
                        sz.smart_healthy_disks,
                        sz.smart_healthy_disks + sz.smart_failing_disks,
                        sz.zfs_pools_online,
                        sz.zfs_pools_online + sz.zfs_pools_degraded
                    )
                })
                .unwrap_or_default();
            let backup_str = node
                .backup_freshness
                .as_ref()
                .map(|bk| {
                    let lbl = if bk.is_stale {
                        tr(lang, "tui_m.fleet.backup_stale")
                    } else {
                        tr(lang, "tui_m.fleet.backup_fresh")
                    };
                    format!(" · {lbl}")
                })
                .unwrap_or_default();
            let prop_cnt = if node.proposals.is_empty() {
                String::new()
            } else {
                format!(" · {} proposals", node.proposals.len())
            };
            lines.push(Line::from(format!(
                "  • {} [{mode_lbl}]{health_str}{eta_str}{smart_zfs_str}{backup_str}{prop_cnt}",
                node.host_id,
            )));
            if let Some(err) = &node.error {
                lines.push(Line::from(Span::styled(
                    format!("    ! {err}"),
                    Style::default().fg(palette.warning),
                )));
            }
        }
    } else if state.fleet_proposals.is_none() {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "tui_m.fleet.empty")),
            palette.muted_style(),
        )));
    }
    if let Some(props) = &state.fleet_proposals {
        lines.push(Line::from(format!(
            "  {}",
            tr_fmt(
                lang,
                "tui_m.fleet.proposals_title",
                &[("count", &props.proposals.len().to_string())],
            )
        )));
        for p in props.proposals.iter().take(5) {
            lines.push(Line::from(format!(
                "    • [{}] {} ({}) · {}",
                p.host_id,
                p.proposal.summary,
                format_bytes_for(lang, p.proposal.total_reclaim_bytes),
                p.proposal.uri
            )));
        }
    }
}
