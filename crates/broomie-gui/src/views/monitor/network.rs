use super::*;

pub(super) fn render_network_processes(
    theme: &BroomieTheme,
    lang: Language,
    procs: &[ProcessSocketSummary],
) -> El {
    let k = &theme.kit;
    let mut net_col = col().w_full().gap(6.0);
    if procs.is_empty() {
        net_col = net_col.child(
            text(tr(lang, "monitor.net_procs_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, np) in procs.iter().enumerate() {
            let ports_str = if np.local_ports.is_empty() {
                "—".to_string()
            } else {
                np.local_ports
                    .iter()
                    .take(6)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let remotes_str = if np.remote_endpoints.is_empty() {
                "—".to_string()
            } else if np.remote_endpoints.len() > 3 {
                format!(
                    "{} (+{})",
                    np.remote_endpoints[..3].join(", "),
                    np.remote_endpoints.len() - 3
                )
            } else {
                np.remote_endpoints.join(", ")
            };

            net_col = net_col.child(
                col()
                    .key(format!("net-proc-{i}"))
                    .role("group")
                    .label(format!(
                        "{} (PID {}) — TCP {} est / {} listen • UDP {}",
                        np.process_name, np.pid, np.tcp_established, np.tcp_listen, np.udp_sockets
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .child(
                                text(format!("PID {}", np.pid))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                            )
                            .child(
                                text(&np.process_name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base),
                            )
                            .child(spacer())
                            .child(
                                text(format!(
                                    "TCP {} {} / {} {}  •  UDP {}",
                                    np.tcp_established,
                                    tr(lang, "monitor.est_short"),
                                    np.tcp_listen,
                                    tr(lang, "monitor.listen_short"),
                                    np.udp_sockets
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_accent),
                            ),
                    )
                    .child(
                        text(format!(
                            "{}: ports [{ports_str}]  •  remote [{remotes_str}]",
                            tr(lang, "gui.monitor.col_ports")
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                    ),
            );
        }
    }

    section_card(
        theme,
        "monitor-process-network",
        tr(lang, "monitor.net_procs_title"),
        None,
        None,
        None,
        vec![],
        net_col,
    )
}

pub(super) fn render_bandwidth_section<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    snap: Option<&ProcessBandwidthSnapshot>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshProcessBandwidth);
        })
        .build(k)
        .key("monitor-bandwidth-refresh-btn");

    let mut body = col().w_full().gap(8.0);
    if let Some(bw) = snap {
        let (mode_label, mode_role) = match bw.capture_mode {
            BandwidthCaptureMode::KernelZeroDriver => {
                (tr(lang, "telemetry.bandwidth.zero_driver"), k.c.success)
            }
            BandwidthCaptureMode::LinuxPacketCapNetRaw => {
                (tr(lang, "telemetry.bandwidth.cap_net_raw"), k.c.info)
            }
            BandwidthCaptureMode::Unavailable => {
                (tr(lang, "gui_m.monitor.bw_unavailable"), k.c.warning)
            }
        };

        body = body.child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    status_pill(
                        theme,
                        mode_label,
                        mode_role.fg,
                        mode_role.bg,
                        mode_role.border,
                    )
                    .key("monitor-bandwidth-mode-badge"),
                )
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.monitor.total_rx",
                        &[(
                            "rate",
                            &format_rate_localized(lang, bw.total_rx_bytes_per_sec as f64),
                        )],
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.monitor.total_tx",
                        &[(
                            "rate",
                            &format_rate_localized(lang, bw.total_tx_bytes_per_sec as f64),
                        )],
                    ),
                )),
        );

        if let Some(note) = &bw.fallback_note {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }

        if bw.processes.is_empty() {
            body = body.child(
                text(tr(lang, "telemetry.bandwidth.empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (i, proc_bw) in bw.processes.iter().take(15).enumerate() {
                let hosts = if proc_bw.top_hosts.is_empty() {
                    "—".to_string()
                } else {
                    proc_bw
                        .top_hosts
                        .iter()
                        .take(3)
                        .map(|h| match h.remote_port {
                            Some(port) => format!("{}:{port}", h.remote_host),
                            None => h.remote_host.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                body = body.child(
                    row()
                        .key(format!("bw-proc-{i}"))
                        .role("group")
                        .label(format!(
                            "{} (PID {}) RX {} TX {}",
                            proc_bw.process_name,
                            proc_bw.pid,
                            format_rate_localized(lang, proc_bw.rx_bytes_per_sec as f64),
                            format_rate_localized(lang, proc_bw.tx_bytes_per_sec as f64)
                        ))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(
                            text(format!("PID {}", proc_bw.pid))
                                .font(k.ty.mono)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(&proc_bw.process_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(
                            theme,
                            tr_plural_fmt(
                                lang,
                                "gui_p.monitor.sockets",
                                proc_bw.active_sockets,
                                &[],
                            ),
                        ))
                        .child(
                            text(hosts)
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .grow(1.0)
                                .truncate(),
                        )
                        .child(
                            text(format!(
                                "RX {} • TX {}",
                                format_rate_localized(lang, proc_bw.rx_bytes_per_sec as f64),
                                format_rate_localized(lang, proc_bw.tx_bytes_per_sec as f64)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                        ),
                );
            }
        }

        if !bw.top_remote_hosts.is_empty() {
            let host_summary: Vec<String> = bw
                .top_remote_hosts
                .iter()
                .take(5)
                .map(|h| {
                    format!(
                        "{} (RX {}, TX {})",
                        h.remote_host,
                        format_rate_localized(lang, h.rx_bytes_per_sec as f64),
                        format_rate_localized(lang, h.tx_bytes_per_sec as f64)
                    )
                })
                .collect();
            body = body.child(kv_row(
                theme,
                tr(lang, "monitor.top_remote_hosts"),
                host_summary.join(" • "),
                true,
            ));
        }
    } else {
        body = body.child(empty_state(
            theme,
            "monitor-bandwidth-empty",
            tr(lang, "telemetry.bandwidth.title"),
            tr(lang, "telemetry.bandwidth.empty"),
        ));
    }

    section_card(
        theme,
        "monitor-bandwidth-section",
        tr(lang, "telemetry.bandwidth.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(super) fn render_network_anomalies_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let silent_switch = Switch::new(state.config.network_silent_mode)
        .label(tr(lang, "anomalies.silent_mode_toggle"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleNetworkSilentMode);
        })
        .build(k)
        .key("net-silent-mode-switch");

    let scan_btn = Button::new(tr(lang, "anomalies.scan_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshNetworkAnomalies);
        })
        .build(k)
        .key("net-anomalies-scan-btn");

    let mut body = col().w_full().gap(8.0).child(
        text(tr(lang, "anomalies.silent_mode_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap(),
    );

    if state.network_anomalies.is_empty() {
        body = body.child(
            text(tr(lang, "anomalies.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, a) in state.network_anomalies.iter().take(20).enumerate() {
            let kind_key = match a.kind {
                NetworkAnomalyKind::FirstSeenBinaryOutbound => "anomalies.first_seen_binary",
                NetworkAnomalyKind::WifiEvilTwinOrDowngrade => "anomalies.evil_twin",
                NetworkAnomalyKind::NewLanDevice => "anomalies.new_lan_device",
            };
            let sev_color = match a.severity {
                AlertSeverity::Critical => k.c.danger,
                AlertSeverity::Warning => k.c.warning,
                AlertSeverity::Info => k.c.info,
            };
            let mut hdr = row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(status_pill(
                    theme,
                    tr(lang, kind_key),
                    sev_color.fg,
                    sev_color.bg,
                    sev_color.border,
                ))
                .child(text(&a.title).font(k.ty.small_medium).color(k.c.text_base));
            if a.suppressed_by_silent_mode {
                hdr = hdr.child(neutral_badge(theme, tr(lang, "anomalies.suppressed_badge")));
            }
            body = body.child(
                col()
                    .key(format!("net-anomaly-{i}"))
                    .w_full()
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(hdr)
                    .child(
                        text(&a.detail)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap(),
                    ),
            );
        }
    }

    section_card(
        theme,
        "monitor-net-anomalies-card",
        tr(lang, "anomalies.title"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![silent_switch, scan_btn],
        body,
    )
}

pub(super) fn render_network_time_machine_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let windows = [
        (24i64, tr(lang, "net_tm.window_24h")),
        (168i64, tr(lang, "net_tm.window_7d")),
        (720i64, tr(lang, "net_tm.window_30d")),
    ];
    let win_labels: Vec<&str> = windows.iter().map(|(_, lbl)| *lbl).collect();
    let win_idx = windows
        .iter()
        .position(|(h, _)| *h == state.net_tm_since_hours);

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshNetworkTimeMachine);
        })
        .build(k)
        .key("net-tm-refresh-btn");

    let filters_row = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&win_labels, win_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&(hours, _)) = windows.get(idx) {
                        dispatch(s, tx, GuiAction::SetNetworkTimeMachineWindow(hours));
                    }
                })
                .build(k)
                .key("net-tm-window-select"),
        )
        .child(
            el().w(180.0).child(
                TextInput::new(&state.v13_edits.net_tm_process)
                    .placeholder(tr(lang, "net_tm.filter_process"))
                    .label(tr(lang, "net_tm.filter_process"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.net_tm_process)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.net_tm_process.text.clone();
                        dispatch(s, tx, GuiAction::SetNetworkTimeMachineProcessFilter(v));
                    })
                    .build(k)
                    .key("net-tm-process-filter"),
            ),
        )
        .child(
            el().w(140.0).child(
                TextInput::new(&state.v13_edits.net_tm_country)
                    .placeholder(tr(lang, "net_tm.filter_country"))
                    .label(tr(lang, "net_tm.filter_country"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.net_tm_country)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.net_tm_country.text.clone();
                        dispatch(s, tx, GuiAction::SetNetworkTimeMachineCountryFilter(v));
                    })
                    .build(k)
                    .key("net-tm-country-filter"),
            ),
        );

    let mut body = col().w_full().gap(10.0).child(filters_row);

    if let Some(tm) = &state.network_timeline {
        body = body.child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "net_tm.total_traffic",
                        &[
                            ("rx", &format_bytes_localized(lang, tm.total_rx_bytes)),
                            ("tx", &format_bytes_localized(lang, tm.total_tx_bytes)),
                        ],
                    ),
                )),
        );

        if !tm.buckets.is_empty() {
            let mut scrub = row().w_full().gap(4.0).flex_wrap().center_y().child(
                text(tr(lang, "net_tm.scrub_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            let step = (tm.buckets.len() / 16).max(1);
            for (bi, bucket) in tm.buckets.iter().enumerate().step_by(step) {
                let selected = state.net_tm_bucket_idx == Some(bi);
                scrub = scrub.child(
                    Button::new(format_bytes_localized(lang, bucket.total_bytes))
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetNetworkTimeMachineBucket(Some(bi)));
                        })
                        .build(k)
                        .key(format!("net-tm-bucket-{bi}")),
                );
            }
            body = body.child(scrub);
        }

        let mut breakdown = col().w_full().gap(6.0);
        if !tm.top_apps.is_empty() {
            breakdown = breakdown.child(
                text(tr(lang, "net_tm.top_apps"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
            for app in tm.top_apps.iter().take(6) {
                breakdown = breakdown.child(kv_row(
                    theme,
                    &app.process_name,
                    format!(
                        "↓{} · ↑{}",
                        format_bytes_localized(lang, app.rx_bytes),
                        format_bytes_localized(lang, app.tx_bytes)
                    ),
                    true,
                ));
            }
        }
        if !tm.top_countries.is_empty() {
            breakdown = breakdown.child(
                text(tr(lang, "net_tm.by_country"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
            for c in tm.top_countries.iter().take(6) {
                breakdown = breakdown.child(kv_row(
                    theme,
                    &c.country_code,
                    format_bytes_localized(lang, c.total_bytes),
                    true,
                ));
            }
        }
        if !tm.top_asns.is_empty() {
            breakdown = breakdown.child(
                text(tr(lang, "net_tm.by_asn"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
            for asn in tm.top_asns.iter().take(6) {
                let asn_lbl = match asn.asn {
                    Some(n) => format!("AS{n} {}", asn.asn_org),
                    None => asn.asn_org.clone(),
                };
                breakdown = breakdown.child(kv_row(
                    theme,
                    &asn_lbl,
                    format_bytes_localized(lang, asn.total_bytes),
                    true,
                ));
            }
        }
        if let Some(catalog) = cached_services_catalog()
            && !state.process_network.is_empty()
        {
            let mut svc_list = Vec::new();
            for np in &state.process_network {
                for &port in &np.local_ports {
                    if let Some(entry) = catalog.lookup_any_proto(port) {
                        svc_list.push(format!(":{port} {}", entry.service));
                    }
                    if svc_list.len() >= 8 {
                        break;
                    }
                }
                if svc_list.len() >= 8 {
                    break;
                }
            }
            if !svc_list.is_empty() {
                breakdown = breakdown.child(kv_row(
                    theme,
                    tr(lang, "net_tm.by_service"),
                    svc_list.join(" · "),
                    true,
                ));
            }
        }
        body = body.child(breakdown);
    } else {
        body = body.child(
            text(tr(lang, "net_tm.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    section_card(
        theme,
        "monitor-net-tm-card",
        tr(lang, "net_tm.title"),
        Some(tr(lang, "net_tm.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(super) fn render_pcap_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let export_btn = Button::new(tr(lang, "pcap.export_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportNetworkPcap {
                    out_path: None,
                    max_packets: 10_000,
                },
            );
        })
        .build(k)
        .key("monitor-pcap-export-btn");

    let inspect_btn = Button::new(tr(lang, "pcap.inspect_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::NetworkPcapInspectFile),
            );
        })
        .build(k)
        .key("monitor-pcap-inspect-btn");

    let mut body = col().w_full().gap(6.0).child(
        text(tr_fmt(
            lang,
            "pcap.max_bounds_note",
            &[("max_packets", "10000"), ("max_mib", "16")],
        ))
        .font(k.ty.small)
        .color(k.c.text_muted)
        .wrap(),
    );

    if let Some((path, count, bytes)) = state.last_pcap_export.as_deref() {
        body = body.child(
            text(tr_plural_fmt(
                lang,
                "gui_p.monitor.pcap_exported",
                *count,
                &[
                    ("bytes", &format_bytes_localized(lang, *bytes)),
                    ("path", &path.display().to_string()),
                ],
            ))
            .font(k.ty.small_medium)
            .color(k.c.success.fg)
            .wrap(),
        );
    }

    if let Some(rep) = &state.last_pcap_inspect {
        body = body.child(kv_row(
            theme,
            tr(lang, "monitor.pcap.header_label"),
            format!(
                "{} v{}.{} snap={} link={} pkts={} ({})",
                rep.magic,
                rep.version_major,
                rep.version_minor,
                rep.snaplen,
                rep.linktype,
                rep.packet_count,
                format_bytes_localized(lang, rep.total_bytes),
            ),
            true,
        ));
        for (pi, pkt) in rep.packets.iter().take(15).enumerate() {
            let line = format!(
                "{}:{} -> {}:{} ({}, {}B)",
                pkt.src_ip.as_deref().unwrap_or("?"),
                pkt.src_port.map(|p| p.to_string()).unwrap_or_default(),
                pkt.dst_ip.as_deref().unwrap_or("?"),
                pkt.dst_port.map(|p| p.to_string()).unwrap_or_default(),
                pkt.protocol.as_deref().unwrap_or("raw"),
                pkt.incl_len,
            );
            body = body.child(
                text(line)
                    .key(format!("pcap-pkt-{pi}"))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        }
    } else if state.last_pcap_export.is_none() {
        body = body.child(
            text(tr(lang, "pcap.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    section_card(
        theme,
        "monitor-pcap-card",
        tr(lang, "pcap.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![export_btn, inspect_btn],
        body,
    )
}

pub(super) fn render_ecmp_traceroute_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut body = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(200.0).child(
                    TextInput::new(&state.v14_edits.ecmp_target)
                        .placeholder("Target IP or host (e.g. 1.1.1.1)")
                        .label("ECMP target IP or host")
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.ecmp_target)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.ecmp_target.text.clone();
                            dispatch(s, tx, GuiAction::SetEcmpTargetHost(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunEcmpTraceroute);
                        })
                        .build(k)
                        .key("monitor-ecmp-target-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "ecmp.run_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.ecmp_target_host.trim().is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunEcmpTraceroute);
                    })
                    .build(k)
                    .key("monitor-ecmp-run-btn"),
            ),
    );

    if let Some(rep) = &state.ecmp_report {
        body = body.child(
            row()
                .key("monitor-ecmp-summary")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(status_pill(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.monitor.ecmp_paths",
                        rep.distinct_path_count,
                        &[],
                    ),
                    if rep.ecmp_detected {
                        k.c.warning.fg
                    } else {
                        k.c.success.fg
                    },
                    if rep.ecmp_detected {
                        k.c.warning.bg
                    } else {
                        k.c.success.bg
                    },
                    if rep.ecmp_detected {
                        k.c.warning.border
                    } else {
                        k.c.success.border
                    },
                ))
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.monitor.tool_flows",
                        rep.flows_probed,
                        &[("tool", &rep.tool_used)],
                    ),
                )),
        );
        for (hi, hop) in rep.hops.iter().take(12).enumerate() {
            let ips = hop.responders.join(", ");
            body = body.child(
                kv_row(
                    theme,
                    &format!("TTL {}", hop.hop_ttl),
                    ips,
                    hop.is_divergent,
                )
                .key(format!("monitor-ecmp-hop-{hi}")),
            );
        }
    }

    section_card(
        theme,
        "monitor-ecmp-card",
        tr(lang, "ecmp.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
