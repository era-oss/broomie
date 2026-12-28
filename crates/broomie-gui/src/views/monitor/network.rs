use std::borrow::Cow;
use std::collections::BTreeMap;
use std::rc::Rc;

use broomie_core::monitor::{
    AlertSeverity, BandwidthCaptureMode, DnsTransportPosture, EnrichedRemoteEndpoint,
    ListeningPortEntry, ListeningPortExposure, NetworkAnomalyKind, NetworkGroupBy,
    SocketConnectionRow, classify_listening_port_exposure, group_socket_connections,
    render_rtt_sparkline_ascii,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{Align, El, Tx, col, el, row, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, Switch, Table, TableColumn, TableStyle, TextInput,
};

use super::*;
use crate::components::charts::BroomieBarChart;
use crate::components::filter_bar::{FilterSegmentOption, filter_segment_track};
use crate::components::inspector::{
    MetricTile, MetricTileSize, bento_card, callout_banner, empty_state, kv_row, neutral_badge,
    section_card, status_pill,
};
use crate::state::{FilePickTarget, NetworkSubTab, SocketStateFilter};

pub(super) fn render_network_subview<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let visible_tabs = NetworkSubTab::visible_list(state.ui_mode);
    let active_tab = if visible_tabs.contains(&state.network_subtab) {
        state.network_subtab
    } else {
        NetworkSubTab::LiveTrafficPorts
    };

    let mut root = col()
        .key("monitor-network-root")
        .w_full()
        .min_w(0.0)
        .gap(12.0);
    if visible_tabs.len() > 1 {
        let tab_opts: Vec<FilterSegmentOption> = visible_tabs
            .into_iter()
            .map(|tab| FilterSegmentOption {
                key: format!("monitor-net-tab-{}", tab.key_slug()),
                label: tr(lang, tab.i18n_key()).to_string(),
                count: None,
                dot_color: None,
                active: active_tab == tab,
                action: GuiAction::SetNetworkSubTab(tab),
            })
            .collect();
        root = root.child(filter_segment_track(
            theme,
            "monitor-net-subtab-track",
            tr(lang, "monitor.tab.network"),
            tab_opts,
            dispatch,
        ));
    } else {
        let hidden_net = NetworkSubTab::ALL.len().saturating_sub(visible_tabs.len());
        if let Some(power_chip) = crate::components::inspector::show_power_tools_chip(
            theme,
            lang,
            "monitor-net-show-power-chip",
            hidden_net,
            state.ui_mode.is_power(),
            dispatch,
        ) {
            root = root.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .child(power_chip),
            );
        }
    }

    match active_tab {
        NetworkSubTab::LiveTrafficPorts => {
            if state.resources.is_none()
                && state.process_bandwidth.is_none()
                && state.process_network.is_empty()
                && (state.busy || state.active_slot_count > 0)
            {
                root = root.child(skeleton_table_rows(
                    theme,
                    lang,
                    "monitor-net-skeleton",
                    4,
                    reduced_motion,
                ));
            } else {
                root = root.child(render_live_traffic_ports(
                    host, state, theme, lang, dispatch,
                ));
            }
        }
        NetworkSubTab::TimeMachine => {
            root = root.child(render_network_time_machine_section(
                state, theme, lang, dispatch,
            ));
        }
        NetworkSubTab::SecurityAnomalies => {
            root = root
                .child(render_network_anomalies_section(
                    state, theme, lang, dispatch,
                ))
                .child(render_lan_neighbors_section(state, theme, lang, dispatch));
        }
        NetworkSubTab::Diagnostics => {
            root = root
                .child(render_pcap_section(host, state, theme, lang, dispatch))
                .child(render_ecmp_traceroute_section(state, theme, lang, dispatch));
        }
    }

    let _ = k;
    root
}

struct MergedNetRow {
    pid: Option<u32>,
    name: String,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
    sockets_label: String,
    remote_hint: Option<String>,
}

fn render_live_traffic_ports<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let bw = state.process_bandwidth.as_ref();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshProcessBandwidth);
        })
        .build(k)
        .key("monitor-bandwidth-refresh-btn");

    let (mode_lbl, mode_tone) = match bw.map(|b| b.capture_mode) {
        Some(BandwidthCaptureMode::KernelZeroDriver) => {
            (tr(lang, "telemetry.bandwidth.zero_driver"), k.c.success)
        }
        _ => (tr(lang, "gui_m.monitor.bw_unavailable"), k.c.warning),
    };
    let mode_badge = status_pill(
        theme,
        mode_lbl,
        mode_tone.fg,
        mode_tone.bg,
        mode_tone.border,
    )
    .key("monitor-bandwidth-mode-badge");

    let rx_total = bw
        .map(|b| format_rate_localized(lang, b.total_rx_bytes_per_sec as f64))
        .unwrap_or_else(|| "—".to_string());
    let tx_total = bw
        .map(|b| format_rate_localized(lang, b.total_tx_bytes_per_sec as f64))
        .unwrap_or_else(|| "—".to_string());

    // Merge bandwidth entries + socket summaries cleanly by PID/name.
    let mut by_key: BTreeMap<(u32, &str), MergedNetRow> = BTreeMap::new();
    if let Some(snap) = bw {
        for entry in &snap.processes {
            let key = (entry.pid, entry.process_name.as_str());
            let first_host = entry.top_hosts.first();
            let remote_hint = first_host.map(|h| {
                let svc_tag = h
                    .remote_port
                    .and_then(|port| cached_services_catalog()?.lookup(port, "tcp"))
                    .map(|svc| svc.service.as_str());
                match (h.remote_port, svc_tag) {
                    (Some(p), Some(tag)) => format!("{}:{p} [{tag}]", h.remote_host),
                    (Some(p), None) => format!("{}:{p}", h.remote_host),
                    (None, Some(tag)) => format!("{} [{tag}]", h.remote_host),
                    (None, None) => h.remote_host.clone(),
                }
            });
            by_key.insert(
                key,
                MergedNetRow {
                    pid: Some(entry.pid),
                    name: entry.process_name.clone(),
                    rx_bps: Some(entry.rx_bytes_per_sec),
                    tx_bps: Some(entry.tx_bytes_per_sec),
                    sockets_label: tr_plural_fmt(
                        lang,
                        "gui_p.monitor.sockets",
                        entry.active_sockets,
                        &[],
                    )
                    .to_string(),
                    remote_hint,
                },
            );
        }
    }
    for np in &state.process_network {
        let sock_summary = format!(
            "TCP {} {} · {} {} · {} UDP",
            np.tcp_established,
            tr(lang, "monitor.est_short"),
            np.tcp_listen,
            tr(lang, "monitor.listen_short"),
            np.udp_sockets
        );
        let key = (np.pid, np.process_name.as_str());
        let remote = np
            .enriched_remotes
            .first()
            .map(format_enriched_socket_hint)
            .or_else(|| np.remote_endpoints.first().cloned())
            .or_else(|| np.local_ports.first().map(|p| format!(":{p}")));
        match by_key.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut occupied) => {
                let existing = occupied.get_mut();
                existing.sockets_label = sock_summary;
                if (existing.remote_hint.is_none() || !np.enriched_remotes.is_empty())
                    && let Some(r) = remote
                {
                    existing.remote_hint = Some(r);
                }
            }
            std::collections::btree_map::Entry::Vacant(vacant) => {
                vacant.insert(MergedNetRow {
                    pid: Some(np.pid),
                    name: np.process_name.clone(),
                    rx_bps: None,
                    tx_bps: None,
                    sockets_label: sock_summary,
                    remote_hint: remote,
                });
            }
        }
    }

    let mut rows: Vec<MergedNetRow> = by_key.into_values().collect();
    if rows.len() > 1 {
        rows.sort_by(|a, b| {
            let a_bw = a.rx_bps.unwrap_or(0) + a.tx_bps.unwrap_or(0);
            let b_bw = b.rx_bps.unwrap_or(0) + b.tx_bps.unwrap_or(0);
            b_bw.cmp(&a_bw).then_with(|| a.name.cmp(&b.name))
        });
    }

    let active_wifi = state.network_context.as_ref().and_then(|ctx| {
        ctx.wifi
            .iter()
            .find(|w| w.is_connected)
            .or_else(|| ctx.wifi.first())
    });
    let (wifi_val, wifi_detail) = if let Some(wifi) = active_wifi {
        let mut parts: Vec<String> = Vec::new();
        if let Some(dbm) = wifi.signal_dbm {
            parts.push(format!("{dbm} dBm"));
        }
        if let Some(ch) = wifi.channel {
            parts.push(format!("ch {ch}"));
        }
        if let Some(sec) = &wifi.security {
            parts.push(sec.clone());
        }
        (
            wifi.ssid.clone(),
            if parts.is_empty() {
                wifi.interface
                    .clone()
                    .unwrap_or_else(|| "Wi-Fi".to_string())
            } else {
                parts.join(" · ")
            },
        )
    } else {
        (
            tr(lang, "network.wifi_disconnected").to_string(),
            state
                .network_context
                .as_ref()
                .map(|ctx| {
                    format!(
                        "{}: {}",
                        tr(lang, "network.lan_neighbors_title"),
                        ctx.lan_neighbors.len()
                    )
                })
                .unwrap_or_else(|| "—".to_string()),
        )
    };

    let summary_strip = el()
        .w_full()
        .min_w(0.0)
        .auto_fit_columns(160.0)
        .gap(10.0)
        .child(
            MetricTile::new(
                "monitor-net-kpi-rx",
                tr(lang, "monitor.col_rx"),
                rx_total.clone(),
            )
            .detail(tr_fmt(
                lang,
                "gui_m.monitor.total_rx",
                &[("rate", &rx_total)],
            ))
            .accent(theme.chart_palette[0])
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-net-kpi-tx",
                tr(lang, "monitor.col_tx"),
                tx_total.clone(),
            )
            .detail(tr_fmt(
                lang,
                "gui_m.monitor.total_tx",
                &[("rate", &tx_total)],
            ))
            .accent(theme.chart_palette[1])
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-net-kpi-procs",
                tr(lang, "monitor.net_procs_title"),
                rows.len().to_string(),
            )
            .detail(mode_lbl)
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-net-kpi-wifi",
                tr(lang, "network.wifi_title"),
                wifi_val,
            )
            .detail(wifi_detail)
            .accent(k.c.info.fg)
            .size(MetricTileSize::Compact)
            .build(theme),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(summary_strip);

    if let Some(snap) = bw
        && let Some(note) = &snap.fallback_note
    {
        body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
    }

    if rows.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-net-empty",
            tr(lang, "monitor.net_procs_title"),
            tr(lang, "monitor.net_procs_empty"),
        ));
    } else {
        let rows_rc = Rc::new(rows);
        let len_r = Rc::clone(&rows_rc);
        let id_r = Rc::clone(&rows_rc);
        let cell_r = Rc::clone(&rows_rc);
        let theme_cell = crate::app::clone_theme_arc(theme);

        let table = Table::new(
            |s: &S| &s.gui().widgets.network_procs_table,
            |s: &mut S| &mut s.gui_mut().widgets.network_procs_table,
            move |_| len_r.len(),
            move |_, i| {
                id_r.get(i)
                    .and_then(|r| r.pid.map(|p| Cow::Owned(p.to_string())))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("process", tr(lang, "monitor.col_process"))
                .flex(1.8)
                .min(120.0),
        )
        .column(
            TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                .width(58.0)
                .min(50.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("rx", tr(lang, "monitor.col_rx"))
                .width(76.0)
                .min(64.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("tx", tr(lang, "monitor.col_tx"))
                .width(76.0)
                .min(64.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("sockets", tr(lang, "gui.monitor.col_ports"))
                .flex(1.8)
                .min(140.0),
        )
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_wide(true)
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let lang = s.gui().active_lang();
            let Some(item) = cell_r.get(i) else {
                return Cell::text("");
            };
            match col_id {
                "process" => Cell::el(
                    row()
                        .key(format!("bw-proc-{i}"))
                        .w_full()
                        .min_w(0.0)
                        .center_y()
                        .child(
                            text(&item.name)
                                .key(format!("net-proc-{i}"))
                                .font(theme_cell.kit.ty.small_medium)
                                .color(theme_cell.kit.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        ),
                ),
                "pid" => Cell::text(
                    item.pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                )
                .muted()
                .mono(),
                "rx" => Cell::text(
                    item.rx_bps
                        .map(|v| format_rate_localized(lang, v as f64))
                        .unwrap_or_else(|| "—".to_string()),
                )
                .mono(),
                "tx" => Cell::text(
                    item.tx_bps
                        .map(|v| format_rate_localized(lang, v as f64))
                        .unwrap_or_else(|| "—".to_string()),
                )
                .mono(),
                _ => {
                    let mut sock_txt = item.sockets_label.clone();
                    if let Some(ref rem) = item.remote_hint {
                        sock_txt.push_str(&format!(" · {rem}"));
                    }
                    Cell::el(
                        text(sock_txt)
                            .font(theme_cell.ty_mono_num)
                            .color(theme_cell.kit.c.text_muted)
                            .truncate()
                            .w_full(),
                    )
                }
            }
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            if let Ok(pid) = row_id.parse::<u32>() {
                dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
            }
        })
        .build(host, k);

        let table_h = (rows_rc.len() as f32 * 36.0 + 38.0).clamp(180.0, 440.0);
        body = body.child(
            el().w_full()
                .min_w(0.0)
                .h(table_h)
                .radius(k.radius.sm)
                .border(1.0, k.c.border_weak)
                .child(table.h_full()),
        );
    }

    let procs_card = section_card(
        theme,
        "monitor-process-network",
        tr(lang, "monitor.net_procs_title"),
        Some(tr(lang, "telemetry.bandwidth.title").to_string()),
        Some(theme.chart_palette[0]),
        None,
        vec![mode_badge, refresh_btn],
        body,
    );

    let mut stack = col()
        .key("monitor-live-traffic-ports-stack")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(render_network_interfaces_card(state, theme, lang, dispatch));
    if let Some(dns_card) = render_dns_posture_card(state, theme, lang) {
        stack = stack.child(dns_card);
    }
    stack
        .child(procs_card)
        .child(render_dev_listening_ports_card(
            host, state, theme, lang, dispatch,
        ))
        .child(render_socket_connections_card(
            host, state, theme, lang, dispatch,
        ))
}

fn render_dns_posture_card(state: &GuiState, theme: &BroomieTheme, lang: Language) -> Option<El> {
    let report = state
        .network_context
        .as_ref()
        .and_then(|ctx| ctx.dns_posture.as_ref())?;
    if report.resolvers.is_empty() {
        return None;
    }
    let k = &theme.kit;
    let overall_tone = if report.overall_encrypted {
        k.c.success
    } else if report.plaintext_count > 0 {
        k.c.warning
    } else {
        k.c.info
    };
    let overall_lbl = if report.overall_encrypted {
        tr(lang, "network.dns_posture.encrypted")
    } else if report.plaintext_count > 0 {
        tr(lang, "network.dns_posture.plaintext")
    } else {
        tr(lang, "network.dns_posture.stub")
    };

    let mut body = col().w_full().min_w(0.0).gap(6.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .child(
                status_pill(
                    theme,
                    overall_lbl,
                    overall_tone.fg,
                    overall_tone.bg,
                    overall_tone.border,
                )
                .key("monitor-dns-posture-overall"),
            )
            .child(
                text(&report.summary)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
    );

    for (idx, r) in report.resolvers.iter().take(6).enumerate() {
        let (lbl, tone) = match r.posture {
            DnsTransportPosture::EncryptedDoH
            | DnsTransportPosture::EncryptedDoT
            | DnsTransportPosture::EncryptedDoQ => {
                (tr(lang, "network.dns_posture.encrypted"), k.c.success)
            }
            DnsTransportPosture::PlaintextUdp53 => {
                (tr(lang, "network.dns_posture.plaintext"), k.c.warning)
            }
            _ => (tr(lang, "network.dns_posture.stub"), k.c.info),
        };
        let mut meta: Vec<String> = Vec::new();
        if let Some(p) = &r.provider_hint {
            meta.push(p.clone());
        }
        if let Some(cc) = &r.country_code {
            meta.push(cc.clone());
        }
        if let Some(asn) = &r.asn_org {
            meta.push(asn.clone());
        }
        body = body.child(
            row()
                .key(format!("monitor-dns-resolver-{idx}"))
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(
                    text(format!("{}:{}", r.address, r.port))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(theme, lbl, tone.fg, tone.bg, tone.border))
                .child(
                    text(meta.join(" · "))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );
    }

    Some(section_card(
        theme,
        "monitor-dns-posture-card",
        tr(lang, "network.dns_posture.title"),
        None,
        Some(overall_tone.fg),
        None,
        Vec::new(),
        body,
    ))
}

fn render_network_interfaces_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SampleNetworkContext);
        })
        .build(k)
        .key("monitor-net-interfaces-refresh");

    let interfaces = state
        .network_context
        .as_ref()
        .map(|ctx| ctx.interfaces.as_slice())
        .unwrap_or(&[]);

    let body = if interfaces.is_empty() {
        empty_state(
            theme,
            "monitor-net-interfaces-empty",
            tr(lang, "network.interfaces_title"),
            tr(lang, "network.interfaces_empty"),
        )
    } else {
        let mut grid = el().w_full().min_w(0.0).auto_fit_columns(250.0).gap(10.0);
        for (idx, iface) in interfaces.iter().take(8).enumerate() {
            let status_color = if iface.is_up {
                k.c.success
            } else {
                k.c.warning
            };
            let status_txt = if iface.is_up { "UP" } else { "DOWN" };
            let mut card_col = col()
                .key(format!("monitor-net-iface-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(&iface.name)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(if iface.is_wifi {
                            neutral_badge(theme, "Wi-Fi")
                        } else {
                            el().size(0.0, 0.0)
                        })
                        .child(status_pill(
                            theme,
                            status_txt,
                            status_color.fg,
                            status_color.bg,
                            status_color.border,
                        )),
                );
            if let Some(ip4) = &iface.ipv4 {
                card_col = card_col.child(kv_row(theme, "IPv4", ip4, true));
            }
            if let Some(ip6) = &iface.ipv6 {
                card_col = card_col.child(kv_row(theme, "IPv6", ip6, true));
            }
            if let Some(gw) = &iface.gateway {
                card_col = card_col.child(kv_row(theme, tr(lang, "network.col_gateway"), gw, true));
            }
            if !iface.dns_servers.is_empty() {
                card_col = card_col.child(kv_row(
                    theme,
                    tr(lang, "network.col_dns"),
                    iface.dns_servers.join(", "),
                    true,
                ));
            }
            if let Some(mbps) = iface.link_speed_mbps {
                card_col = card_col.child(kv_row(
                    theme,
                    tr(lang, "network.link_speed"),
                    format!("{mbps} Mbps"),
                    true,
                ));
            }
            grid = grid.child(card_col);
        }
        grid
    };

    section_card(
        theme,
        "monitor-net-interfaces-card",
        tr(lang, "network.interfaces_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn listening_port_url(lp: &ListeningPortEntry) -> String {
    let host = if lp.is_loopback
        || lp.bind_addr == "0.0.0.0"
        || lp.bind_addr == "::"
        || lp.bind_addr == "*"
    {
        "localhost".to_string()
    } else if lp.bind_addr.contains(':') && !lp.bind_addr.starts_with('[') {
        format!("[{}]", lp.bind_addr)
    } else {
        lp.bind_addr.clone()
    };
    let scheme = if lp.port == 443 || lp.port == 8443 {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host}:{}", lp.port)
}

fn render_dev_listening_ports_card<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let q = state.dev_ports_filter.trim().to_ascii_lowercase();
    let ports: Vec<ListeningPortEntry> = state
        .socket_inspection
        .as_ref()
        .map(|s| {
            s.listening_ports
                .iter()
                .filter(|lp| {
                    q.is_empty()
                        || lp.port.to_string().contains(&q)
                        || lp.process_name.to_ascii_lowercase().contains(&q)
                        || lp.bind_addr.to_ascii_lowercase().contains(&q)
                        || lp
                            .service
                            .as_ref()
                            .is_some_and(|svc| svc.to_ascii_lowercase().contains(&q))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let search_input = el().w(220.0).shrink().min_w(140.0).child(
        TextInput::new(&state.v13_edits.dev_ports_filter)
            .placeholder(tr(lang, "network.ports_filter_hint"))
            .label(tr(lang, "network.ports_filter_hint"))
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.dev_ports_filter)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let v = s.gui().v13_edits.dev_ports_filter.text.clone();
                dispatch(s, tx, GuiAction::SetDevPortsFilter(v));
            })
            .build(k)
            .key("monitor-dev-ports-filter-input"),
    );

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshSocketInspection);
        })
        .build(k)
        .key("monitor-dev-ports-refresh");

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(search_input);
    if ports.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-dev-ports-empty",
            tr(lang, "network.listening_ports_title"),
            tr(lang, "network.listening_ports_empty"),
        ));
    } else {
        let rows_rc = Rc::new(ports);
        let ts_exposures_rc = Rc::new(
            state
                .network_context
                .as_ref()
                .map(|ctx| ctx.tailscale_exposures.clone())
                .unwrap_or_default(),
        );
        let len_r = Rc::clone(&rows_rc);
        let id_r = Rc::clone(&rows_rc);
        let cell_r = Rc::clone(&rows_rc);
        let ts_cell = Rc::clone(&ts_exposures_rc);
        let theme_cell = crate::app::clone_theme_arc(theme);

        let table = Table::new(
            |s: &S| &s.gui().widgets.dev_ports_table,
            |s: &mut S| &mut s.gui_mut().widgets.dev_ports_table,
            move |_| len_r.len(),
            move |_, i| {
                id_r.get(i)
                    .map(|lp| Cow::Owned(format!("{}:{}:{}", lp.pid, lp.protocol, lp.port)))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("port", tr(lang, "network.col_port"))
                .width(84.0)
                .min(72.0),
        )
        .column(
            TableColumn::new("service", tr(lang, "network.col_service"))
                .width(92.0)
                .min(76.0),
        )
        .column(
            TableColumn::new("process", tr(lang, "monitor.col_process"))
                .flex(1.2)
                .min(100.0),
        )
        .column(
            TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                .width(56.0)
                .min(50.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("bind", tr(lang, "network.col_bind"))
                .width(100.0)
                .min(84.0),
        )
        .column(
            TableColumn::new("exposure", tr(lang, "network.col_exposure"))
                .width(122.0)
                .min(100.0),
        )
        .column(
            TableColumn::new("actions", tr(lang, "network.col_actions"))
                .width(268.0)
                .min(268.0),
        )
        .style(TableStyle {
            row_height: 38.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_wide(true)
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let gui = s.gui();
            let lang = gui.active_lang();
            let k_c = &theme_cell.kit;
            let Some(lp) = cell_r.get(i) else {
                return Cell::text("");
            };
            match col_id {
                "port" => Cell::text(format!(":{}/{}", lp.port, lp.protocol)).mono(),
                "service" => Cell::text(lp.service.as_deref().unwrap_or("—")).muted(),
                "process" => Cell::el(
                    text(&lp.process_name)
                        .key(format!("dev-port-proc-{i}"))
                        .font(k_c.ty.small_medium)
                        .color(k_c.c.text_base)
                        .truncate()
                        .w_full(),
                ),
                "pid" => Cell::text(lp.pid.to_string()).muted().mono(),
                "bind" => Cell::el(
                    text(&lp.bind_addr)
                        .font(theme_cell.ty_mono_num)
                        .color(k_c.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
                "exposure" => {
                    let exposure = classify_listening_port_exposure(lp, &ts_cell);
                    let (lbl, tone) = match exposure {
                        ListeningPortExposure::Loopback => {
                            (tr(lang, "network.exposure.loopback"), k_c.c.success)
                        }
                        ListeningPortExposure::LanAllInterfaces => {
                            (tr(lang, "network.exposure.lan"), k_c.c.warning)
                        }
                        ListeningPortExposure::TailscaleServe => {
                            (tr(lang, "network.exposure.ts_serve"), k_c.c.info)
                        }
                        ListeningPortExposure::PublicFunnel => {
                            (tr(lang, "network.exposure.ts_funnel"), k_c.c.danger)
                        }
                    };
                    Cell::el(
                        status_pill(&theme_cell, lbl, tone.fg, tone.bg, tone.border)
                            .key(format!("dev-port-exposure-{i}")),
                    )
                }
                _ => {
                    let url = listening_port_url(lp);
                    let copy_toast = url.clone();
                    let port_num = lp.port;
                    let stop_pid = lp.pid;
                    let stop_name = lp.process_name.clone();
                    let protected_or_ro = gui.backend_read_only
                        || gui
                            .monitor_process_protected_reason(lp.pid, &lp.process_name)
                            .is_some();
                    Cell::el(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(4.0)
                            .center_y()
                            .child(
                                Button::new(tr(lang, "network.copy_url"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::CopyText {
                                                text: url.clone(),
                                                toast_message: copy_toast.clone(),
                                            },
                                        );
                                    })
                                    .build(k_c)
                                    .key(format!("dev-port-copy-{i}")),
                            )
                            .child(
                                Button::new(format!(":{port_num}"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Mini)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::JumpToProcessPortFilter(port_num),
                                        );
                                    })
                                    .build(k_c)
                                    .key(format!("dev-port-jump-{i}")),
                            )
                            .child(
                                Button::new(tr(lang, "network.safe_stop"))
                                    .variant(ButtonVariant::Danger)
                                    .control_size(ControlSize::Mini)
                                    .disabled(protected_or_ro)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::RequestQuitMonitorProcess {
                                                pid: stop_pid,
                                                name: stop_name.clone(),
                                                force: false,
                                            },
                                        );
                                    })
                                    .build(k_c)
                                    .key(format!("dev-port-stop-{i}")),
                            ),
                    )
                }
            }
        })
        .build(host, k);

        let table_h = (rows_rc.len() as f32 * 38.0 + 38.0).clamp(160.0, 360.0);
        body = body.child(
            el().w_full()
                .min_w(0.0)
                .h(table_h)
                .radius(k.radius.sm)
                .border(1.0, k.c.border_weak)
                .child(table.h_full()),
        );
    }

    section_card(
        theme,
        "monitor-dev-listening-ports-card",
        tr(lang, "network.listening_ports_title"),
        None,
        Some(theme.chart_palette[1]),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_socket_connections_card<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let conns: Vec<SocketConnectionRow> = state
        .socket_inspection
        .as_ref()
        .map(|s| {
            s.connections
                .iter()
                .filter(|c| match state.socket_state_filter {
                    SocketStateFilter::All => true,
                    SocketStateFilter::Listen => c.state.eq_ignore_ascii_case("LISTEN"),
                    SocketStateFilter::Established => c.state.eq_ignore_ascii_case("ESTABLISHED"),
                })
                .take(120)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let state_opts: Vec<FilterSegmentOption> = SocketStateFilter::ALL
        .iter()
        .map(|&f| FilterSegmentOption {
            key: format!("monitor-sock-state-{}", f.key_slug()),
            label: tr(lang, f.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.socket_state_filter == f,
            action: GuiAction::SetSocketStateFilter(f),
        })
        .collect();
    let state_track = filter_segment_track(
        theme,
        "monitor-sock-state-track",
        tr(lang, "network.sockets_title"),
        state_opts,
        dispatch,
    );

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshSocketInspection);
        })
        .build(k)
        .key("monitor-sockets-refresh");

    let group_opts: Vec<FilterSegmentOption> = NetworkGroupBy::ALL
        .iter()
        .map(|&gb| {
            let lbl_key = match gb {
                NetworkGroupBy::App => "network.group.app",
                NetworkGroupBy::Domain => "network.group.domain",
                NetworkGroupBy::Asn => "network.group.asn",
                NetworkGroupBy::Country => "network.group.country",
            };
            FilterSegmentOption {
                key: format!("monitor-sock-group-{}", gb.key_slug()),
                label: tr(lang, lbl_key).to_string(),
                count: None,
                dot_color: None,
                active: state.network_group_by == gb,
                action: GuiAction::SetNetworkGroupBy(gb),
            }
        })
        .collect();
    let group_track = filter_segment_track(
        theme,
        "monitor-sock-group-track",
        tr(lang, "network.group.title"),
        group_opts,
        dispatch,
    );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(state_track)
            .child(group_track),
    );
    if let Some(sock_snap) = state.socket_inspection.as_ref()
        && !sock_snap.connections.is_empty()
    {
        let grouped = group_socket_connections(
            sock_snap,
            state.process_bandwidth.as_ref(),
            state.network_group_by,
        );
        let mut group_bar = row()
            .key("monitor-sock-groups-summary")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink();
        for (gi, g) in grouped.iter().take(6).enumerate() {
            group_bar = group_bar.child(
                neutral_badge(theme, format!("{} ({})", g.group_label, g.connection_count))
                    .key(format!("monitor-sock-group-pill-{gi}")),
            );
        }
        body = body.child(group_bar);
    }
    if conns.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-sockets-empty",
            tr(lang, "network.sockets_title"),
            tr(lang, "network.sockets_empty"),
        ));
    } else {
        let rows_rc = Rc::new(conns);
        let len_r = Rc::clone(&rows_rc);
        let id_r = Rc::clone(&rows_rc);
        let cell_r = Rc::clone(&rows_rc);
        let theme_cell = crate::app::clone_theme_arc(theme);

        let table = Table::new(
            |s: &S| &s.gui().widgets.socket_connections_table,
            |s: &mut S| &mut s.gui_mut().widgets.socket_connections_table,
            move |_| len_r.len(),
            move |_, i| {
                id_r.get(i)
                    .map(|c| Cow::Owned(c.pid.to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("proto", tr(lang, "network.col_proto"))
                .width(58.0)
                .min(50.0),
        )
        .column(
            TableColumn::new("state", tr(lang, "network.col_state"))
                .width(102.0)
                .min(86.0),
        )
        .column(
            TableColumn::new("process", tr(lang, "monitor.col_process"))
                .flex(1.2)
                .min(100.0),
        )
        .column(
            TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                .width(56.0)
                .min(50.0)
                .align(Align::End),
        )
        .column(
            TableColumn::new("local", tr(lang, "network.col_local"))
                .flex(1.2)
                .min(115.0),
        )
        .column(
            TableColumn::new("remote", tr(lang, "network.col_remote"))
                .flex(1.5)
                .min(140.0),
        )
        .style(TableStyle {
            row_height: 34.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_wide(true)
        .scroll_bar(true)
        .cell(move |_s: &S, i, col_id| {
            let k_c = &theme_cell.kit;
            let Some(c) = cell_r.get(i) else {
                return Cell::text("");
            };
            match col_id {
                "proto" => Cell::text(c.protocol.to_ascii_uppercase()).mono(),
                "state" => {
                    let fg = if c.state.eq_ignore_ascii_case("LISTEN") {
                        k_c.c.info.fg
                    } else if c.state.eq_ignore_ascii_case("ESTABLISHED") {
                        k_c.c.success.fg
                    } else {
                        k_c.c.text_muted
                    };
                    Cell::text(&c.state).mono().color(fg)
                }
                "process" => Cell::el(
                    text(&c.process_name)
                        .font(k_c.ty.small_medium)
                        .color(k_c.c.text_base)
                        .truncate()
                        .w_full(),
                ),
                "pid" => Cell::text(c.pid.to_string()).muted().mono(),
                "local" => Cell::el(
                    text(format!("{}:{}", c.local_addr, c.local_port))
                        .font(theme_cell.ty_mono_num)
                        .color(k_c.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
                _ => {
                    let remote_base = match (&c.remote_addr, c.remote_port) {
                        (Some(addr), Some(port)) => format!("{addr}:{port}"),
                        (Some(addr), None) => addr.clone(),
                        _ => "—".to_string(),
                    };
                    let mut tags: Vec<&str> = Vec::new();
                    if let Some(svc) = c.service.as_deref() {
                        tags.push(svc);
                    }
                    if let Some(cc) = c.country_code.as_deref() {
                        tags.push(cc);
                    }
                    if let Some(asn) = c.asn_org.as_deref() {
                        tags.push(asn);
                    }
                    let remote_label = if tags.is_empty() {
                        remote_base
                    } else {
                        format!("{remote_base} [{}]", tags.join(" · "))
                    };
                    Cell::el(
                        text(remote_label)
                            .key(format!("sock-remote-{i}"))
                            .font(theme_cell.ty_mono_num)
                            .color(k_c.c.text_muted)
                            .truncate()
                            .w_full(),
                    )
                }
            }
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            if let Ok(pid) = row_id.parse::<u32>() {
                dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
            }
        })
        .build(host, k);

        let table_h = (rows_rc.len() as f32 * 34.0 + 38.0).clamp(160.0, 360.0);
        body = body.child(
            el().w_full()
                .min_w(0.0)
                .h(table_h)
                .radius(k.radius.sm)
                .border(1.0, k.c.border_weak)
                .child(table.h_full()),
        );
    }

    section_card(
        theme,
        "monitor-sockets-card",
        tr(lang, "network.sockets_title"),
        None,
        Some(theme.chart_palette[2]),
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshNetworkAnomalies);
        })
        .build(k)
        .key("net-anomalies-scan-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        text(tr(lang, "anomalies.silent_mode_desc"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap(),
    );

    if state.network_anomalies.is_empty() {
        body = body.child(empty_state(
            theme,
            "net-anomalies-empty",
            tr(lang, "anomalies.title"),
            tr(lang, "anomalies.empty"),
        ));
    } else {
        for (i, alert) in state.network_anomalies.iter().enumerate() {
            let kind_key = match alert.kind {
                NetworkAnomalyKind::FirstSeenBinaryOutbound => "anomalies.first_seen_binary",
                NetworkAnomalyKind::WifiEvilTwinOrDowngrade => "anomalies.evil_twin",
                NetworkAnomalyKind::NewLanDevice => "anomalies.new_lan_device",
            };
            let sev_color = match alert.severity {
                AlertSeverity::Critical => k.c.danger,
                AlertSeverity::Warning => k.c.warning,
                AlertSeverity::Info => k.c.info,
            };
            let mut hdr = row()
                .w_full()
                .min_w(0.0)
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
                .child(
                    text(&alert.title)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                );
            if alert.suppressed_by_silent_mode {
                hdr = hdr.child(neutral_badge(theme, tr(lang, "anomalies.suppressed_badge")));
            }
            let mut card = col()
                .key(format!("net-anomaly-{i}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .padding(10.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(hdr)
                .child(
                    text(&alert.detail)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            if let Some(ep) = &alert.remote_endpoint {
                card = card.child(kv_row(theme, "Endpoint", ep, true));
            }
            if let Some(bin) = &alert.binary_path {
                card = card.child(kv_row(theme, "Binary", bin.display().to_string(), true));
            }
            body = body.child(card);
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
    let win_opts: Vec<FilterSegmentOption> = windows
        .iter()
        .map(|&(hours, lbl)| FilterSegmentOption {
            key: format!("net-tm-win-{hours}"),
            label: lbl.to_string(),
            count: None,
            dot_color: None,
            active: state.net_tm_since_hours == hours,
            action: GuiAction::SetNetworkTimeMachineWindow(hours),
        })
        .collect();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshNetworkTimeMachine);
        })
        .build(k)
        .key("net-tm-refresh-btn");

    let filters_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(filter_segment_track(
            theme,
            "net-tm-window-select",
            tr(lang, "net_tm.title"),
            win_opts,
            dispatch,
        ))
        .child(
            el().w(160.0).shrink().min_w(110.0).child(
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
            el().w(140.0).shrink().min_w(100.0).child(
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

    let mut body = col().w_full().min_w(0.0).gap(12.0).child(filters_row);

    if let Some(tm) = state.network_timeline.as_deref() {
        let total_rx_str = format_bytes_localized(lang, tm.total_rx_bytes);
        let total_tx_str = format_bytes_localized(lang, tm.total_tx_bytes);

        body = body.child(
            text(tr_fmt(
                lang,
                "net_tm.total_traffic",
                &[("rx", &total_rx_str), ("tx", &total_tx_str)],
            ))
            .font(theme.ty_mono_num)
            .color(k.c.text_base),
        );

        if !tm.buckets.is_empty() {
            let bucket_slice: Vec<_> = tm
                .buckets
                .iter()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let chart_bars: Vec<(String, f32)> = bucket_slice
                .iter()
                .map(|b| {
                    let lbl = b.bucket_start.format("%H:%M").to_string();
                    let mb = (b.total_bytes as f64 / (1024.0 * 1024.0)) as f32;
                    (lbl, mb)
                })
                .collect();
            body = body.child(
                BroomieBarChart::new("net-tm-timeline-chart")
                    .label(tr(lang, "net_tm.scrub_label"))
                    .bars(chart_bars)
                    .height(150.0)
                    .color(theme.chart_palette[0])
                    .build(theme),
            );
        }

        let mut bento = el().w_full().min_w(0.0).auto_fit_columns(250.0).gap(10.0);

        if !tm.top_apps.is_empty() {
            let mut apps_col = col().w_full().min_w(0.0).gap(6.0);
            for a in tm.top_apps.iter().take(5) {
                apps_col = apps_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(&a.process_name)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes_localized(lang, a.total_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted),
                        ),
                );
            }
            bento = bento.child(bento_card(
                theme,
                "net-tm-top-apps-card",
                tr(lang, "net_tm.top_apps"),
                None,
                Some(theme.chart_palette[0]),
                None,
                Vec::new(),
                apps_col,
            ));
        }

        if !tm.top_countries.is_empty() {
            let mut c_col = col().w_full().min_w(0.0).gap(6.0);
            for c in tm.top_countries.iter().take(5) {
                c_col = c_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(&c.country_code)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes_localized(lang, c.total_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted),
                        ),
                );
            }
            bento = bento.child(bento_card(
                theme,
                "net-tm-countries-card",
                tr(lang, "net_tm.by_country"),
                None,
                Some(theme.chart_palette[1]),
                None,
                Vec::new(),
                c_col,
            ));
        }

        if !tm.top_asns.is_empty() {
            let mut asn_col = col().w_full().min_w(0.0).gap(6.0);
            for asn in tm.top_asns.iter().take(5) {
                asn_col = asn_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(&asn.asn_org)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes_localized(lang, asn.total_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted),
                        ),
                );
            }
            bento = bento.child(bento_card(
                theme,
                "net-tm-asn-card",
                tr(lang, "net_tm.by_asn"),
                None,
                Some(theme.chart_palette[2]),
                None,
                Vec::new(),
                asn_col,
            ));
        }

        if let Some(cat) = cached_services_catalog()
            && !state.process_network.is_empty()
        {
            let mut seen_services = Vec::new();
            for np in &state.process_network {
                for &port in &np.local_ports {
                    if let Some(svc) = cat.lookup(port, "tcp").or_else(|| cat.lookup(port, "udp"))
                        && !seen_services.contains(&svc.service)
                    {
                        seen_services.push(svc.service.clone());
                    }
                }
            }
            if !seen_services.is_empty() {
                let svc_list: Vec<String> = seen_services.into_iter().take(10).collect();
                bento = bento.child(bento_card(
                    theme,
                    "net-tm-services-card",
                    tr(lang, "net_tm.by_service"),
                    None,
                    Some(theme.chart_palette[3]),
                    None,
                    Vec::new(),
                    text(svc_list.join(" · "))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .wrap(),
                ));
            }
        }

        body = body.child(bento);
    } else {
        body = body.child(empty_state(
            theme,
            "net-tm-empty",
            tr(lang, "net_tm.title"),
            tr(lang, "net_tm.empty"),
        ));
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
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let export_btn = Button::new(tr(lang, "pcap.export_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press(move |s: &mut S, tx: &mut Tx| {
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::NetworkPcapInspectFile),
            );
        })
        .build(k)
        .key("monitor-pcap-inspect-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        text(tr_fmt(
            lang,
            "pcap.max_bounds_note",
            &[("max_packets", "10,000"), ("max_mib", "16")],
        ))
        .font(k.ty.small)
        .color(k.c.text_muted)
        .wrap()
        .w_full()
        .min_w(0.0),
    );

    if let Some(boxed) = &state.last_pcap_export {
        let (ref path, count, bytes) = **boxed;
        let bytes_str = format_bytes_localized(lang, bytes);
        body = body.child(
            text(tr_plural_fmt(
                lang,
                "gui_p.monitor.pcap_exported",
                count,
                &[("bytes", &bytes_str), ("path", &path.display().to_string())],
            ))
            .font(theme.ty_mono_path)
            .color(k.c.success.fg)
            .wrap_anywhere(),
        );
    }

    if let Some(insp) = &state.last_pcap_inspect {
        body = body.child(kv_row(
            theme,
            tr(lang, "monitor.pcap.header_label"),
            format!(
                "{} v{}.{} · snap {} · link {} · {} pkts ({})",
                insp.magic,
                insp.version_major,
                insp.version_minor,
                insp.snaplen,
                insp.linktype,
                insp.packet_count,
                format_bytes_localized(lang, insp.total_bytes),
            ),
            true,
        ));
        if !insp.packets.is_empty() {
            let pkt_count = insp.packets.len().min(60);
            let theme_cell = crate::app::clone_theme_arc(theme);

            let table = Table::new(
                |s: &S| &s.gui().widgets.pcap_packets_table,
                |s: &mut S| &mut s.gui_mut().widgets.pcap_packets_table,
                |s: &S| {
                    s.gui()
                        .last_pcap_inspect
                        .as_ref()
                        .map_or(0, |i| i.packets.len().min(60))
                },
                move |_, i| Cow::Owned(i.to_string()),
            )
            .column(
                TableColumn::new("time", tr(lang, "monitor.col_time"))
                    .width(96.0)
                    .min(82.0),
            )
            .column(
                TableColumn::new("proto", tr(lang, "monitor.col_proto"))
                    .width(60.0)
                    .min(52.0),
            )
            .column(
                TableColumn::new("src", tr(lang, "monitor.col_source"))
                    .flex(1.2)
                    .min(115.0),
            )
            .column(
                TableColumn::new("dst", tr(lang, "monitor.col_dest"))
                    .flex(1.2)
                    .min(115.0),
            )
            .column(
                TableColumn::new("len", tr(lang, "monitor.col_len"))
                    .width(62.0)
                    .min(52.0)
                    .align(Align::End),
            )
            .style(TableStyle {
                row_height: 32.0,
                ..TableStyle::from_kit(k)
            })
            .scroll_wide(true)
            .scroll_bar(true)
            .cell(move |s: &S, i, col_id| {
                let Some(pkt) = s
                    .gui()
                    .last_pcap_inspect
                    .as_ref()
                    .and_then(|insp| insp.packets.get(i))
                else {
                    return Cell::text("");
                };
                match col_id {
                    "time" => Cell::el(
                        text(format!("{}.{:06}", pkt.ts_sec, pkt.ts_usec))
                            .key(format!("pcap-pkt-{i}"))
                            .font(theme_cell.ty_mono_num)
                            .color(theme_cell.kit.c.text_muted),
                    ),
                    "proto" => Cell::text(pkt.protocol.as_deref().unwrap_or("?")).mono(),
                    "src" => {
                        let s = match (pkt.src_ip.as_deref(), pkt.src_port) {
                            (Some(ip), Some(p)) => format!("{ip}:{p}"),
                            (Some(ip), None) => ip.to_string(),
                            _ => "?".to_string(),
                        };
                        Cell::el(text(s).font(theme_cell.ty_mono_num).truncate().w_full())
                    }
                    "dst" => {
                        let d = match (pkt.dst_ip.as_deref(), pkt.dst_port) {
                            (Some(ip), Some(p)) => format!("{ip}:{p}"),
                            (Some(ip), None) => ip.to_string(),
                            _ => "?".to_string(),
                        };
                        Cell::el(text(d).font(theme_cell.ty_mono_num).truncate().w_full())
                    }
                    _ => Cell::text(format!("{}B", pkt.incl_len)).mono(),
                }
            })
            .build(host, k);

            let table_h = (pkt_count as f32 * 32.0 + 38.0).clamp(150.0, 280.0);
            body = body.child(
                el().w_full()
                    .min_w(0.0)
                    .h(table_h)
                    .radius(k.radius.sm)
                    .border(1.0, k.c.border_weak)
                    .child(table.h_full()),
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
    let controls = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().w(200.0).shrink().min_w(130.0).child(
                TextInput::new(&state.v14_edits.ecmp_target)
                    .placeholder(tr(lang, "ecmp.target_placeholder"))
                    .label(tr(lang, "ecmp.target"))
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunEcmpTraceroute);
                })
                .build(k)
                .key("monitor-ecmp-run-btn"),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(controls);

    if let Some(rep) = &state.ecmp_report {
        let sum_tone = if rep.ecmp_detected || rep.is_single_hop_fallback() {
            k.c.warning
        } else {
            k.c.success
        };
        let summary_prefix = if rep.is_single_hop_fallback() {
            tr(lang, "ecmp.status_fallback").to_string()
        } else {
            tr_plural_fmt(
                lang,
                "gui_p.monitor.ecmp_paths",
                rep.distinct_path_count,
                &[],
            )
            .to_string()
        };
        body = body.child(callout_banner(
            theme,
            "monitor-ecmp-summary",
            &rep.target,
            format!(
                "{summary_prefix} · {}",
                tr_plural_fmt(
                    lang,
                    "gui_p.monitor.tool_flows",
                    rep.flows_probed,
                    &[("tool", &rep.tool_used)],
                ),
            ),
            sum_tone.fg,
            sum_tone.bg,
            sum_tone.border,
            Vec::new(),
        ));

        for note in &rep.notes {
            body = body.child(
                text(note)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        for (hi, hop) in rep.hops.iter().enumerate() {
            let responders = if hop.responders.is_empty() {
                "*".to_string()
            } else {
                hop.responders.join(", ")
            };
            let spark = render_rtt_sparkline_ascii(&hop.rtt_samples_ms);
            let jitter_suffix = hop
                .jitter_ms
                .map(|j| format!(" · {} ±{j:.1}ms", tr(lang, "ecmp.jitter_label")))
                .unwrap_or_default();
            let rtt = match (hop.min_rtt_ms, hop.avg_rtt_ms) {
                (Some(mn), Some(av)) => {
                    if spark.is_empty() {
                        format!("{mn:.1}/{av:.1} ms{jitter_suffix}")
                    } else {
                        format!("{mn:.1}/{av:.1} ms{jitter_suffix} {spark}")
                    }
                }
                _ => "—".to_string(),
            };
            let (pill_lbl, pill_tone) = if rep.is_single_hop_fallback() {
                (tr(lang, "ecmp.status_fallback"), k.c.warning)
            } else if hop.is_divergent {
                (tr(lang, "ecmp.status_divergent"), k.c.warning)
            } else {
                (tr(lang, "ecmp.status_single"), k.c.success)
            };

            body = body.child(
                row()
                    .key(format!("monitor-ecmp-hop-{hi}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .padding(8.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, format!("TTL {}", hop.hop_ttl)))
                    .child(
                        text(responders.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .help_when_truncated(responders),
                    )
                    .child(status_pill(
                        theme,
                        pill_lbl,
                        pill_tone.fg,
                        pill_tone.bg,
                        pill_tone.border,
                    ))
                    .child(
                        text(rtt)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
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
        vec![],
        body,
    )
}

fn format_enriched_socket_hint(ep: &EnrichedRemoteEndpoint) -> String {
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

fn render_lan_neighbors_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SampleNetworkContext);
        })
        .build(k)
        .key("net-lan-neighbors-refresh-btn");

    let neighbors = state
        .network_context
        .as_ref()
        .map(|ctx| ctx.lan_neighbors.as_slice())
        .unwrap_or(&[]);

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if neighbors.is_empty() {
        body = body.child(empty_state(
            theme,
            "net-lan-neighbors-empty",
            tr(lang, "network.lan_neighbors_title"),
            tr(lang, "network.lan_neighbors_empty"),
        ));
    } else {
        for (ni, nb) in neighbors.iter().take(24).enumerate() {
            let mut r = row()
                .key(format!("net-lan-neighbor-{ni}"))
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .py(6.0)
                .px(10.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .center_y()
                .flex_wrap()
                .child(
                    text(&nb.ip)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(90.0),
                )
                .child(
                    text(&nb.mac)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                );
            if let Some(iface) = &nb.interface {
                r = r.child(neutral_badge(theme, iface));
            }
            if let Some(st) = &nb.state {
                r = r.child(neutral_badge(theme, st));
            }
            body = body.child(r);
        }
    }

    let title = format!(
        "{} ({})",
        tr(lang, "network.lan_neighbors_title"),
        neighbors.len()
    );
    section_card(
        theme,
        "monitor-net-lan-neighbors-card",
        title,
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}
