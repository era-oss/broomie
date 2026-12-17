use broomie_core::monitor::{EnrichedRemoteEndpoint, MonitorExportFormat};
use broomie_core::{ExplainerKind, Language};
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Collapsible, ControlSize};

use crate::components::charts::interactive_sparkline_chart;
use crate::components::filter_bar::{FilterSegmentOption, filter_segment_track};
use crate::components::inspector::{
    MetricTile, MetricTileSize, copyable_command_box_localized, empty_state, kv_row, kv_stacked,
    neutral_badge, status_pill,
};
use crate::state::{
    GuiAction, GuiState, MonitorInspectorSection, ProcessSparklineMetric, format_bytes_localized,
    format_elapsed_secs_localized, format_rate_localized,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the right-hand Deep Process Inspector for `GuiSection::Monitor`.
pub(super) fn render_monitor_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let Some(pid) = state.selected_process_pid else {
        let export_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "monitor.export_json_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExportMonitorSnapshot {
                                format: MonitorExportFormat::Json,
                            },
                        );
                    })
                    .build(k)
                    .key("monitor-inspector-export-json"),
            )
            .child(
                Button::new(tr(lang, "monitor.export_md_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExportMonitorSnapshot {
                                format: MonitorExportFormat::Markdown,
                            },
                        );
                    })
                    .build(k)
                    .key("monitor-inspector-export-md"),
            );

        return col()
            .key("monitor-inspector-empty-root")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(empty_state(
                theme,
                "monitor-inspector-empty",
                tr(lang, "monitor.inspector_empty_title"),
                tr(lang, "monitor.inspector_empty_desc"),
            ))
            .child(export_row);
    };

    let base_entry = state
        .resources
        .as_ref()
        .and_then(|r| r.top_processes.iter().find(|p| p.pid == pid));
    let detail = state
        .selected_process_detail
        .as_ref()
        .filter(|d| d.pid == pid);

    let name = detail
        .map(|d| d.name.clone())
        .or_else(|| base_entry.map(|p| p.name.clone()))
        .unwrap_or_else(|| format!("PID {pid}"));
    let cpu_pct = detail
        .map(|d| d.cpu_percent)
        .or_else(|| base_entry.map(|p| p.cpu_percent))
        .unwrap_or(0.0);
    let mem_bytes = detail
        .map(|d| d.mem_bytes)
        .or_else(|| base_entry.map(|p| p.mem_bytes))
        .unwrap_or(0);
    let protected_reason = state.monitor_process_protected_reason(pid, &name);
    let protected_or_ro = state.backend_read_only || protected_reason.is_some();

    let is_pinned = state.is_process_pinned(pid, &name);
    let mut sticky_header = row()
        .key("monitor-inspector-sticky-header")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y();
    if is_pinned {
        sticky_header = sticky_header.child(text("★").font(theme.ty_section).color(k.c.warning.fg));
    }
    sticky_header = sticky_header
        .child(
            text(&name)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .help_when_truncated(name.clone()),
        )
        .child(neutral_badge(theme, format!("PID {pid}")));
    if let Some(reason) = &protected_reason {
        sticky_header = sticky_header.child(
            status_pill(
                theme,
                tr(lang, "monitor.protected_pid_badge"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .label(reason.clone())
            .key("monitor-inspector-protected-badge"),
        );
    }

    let sleep_record = state.app_sleep_states.iter().find(|st| {
        serde_json::from_str::<Vec<u32>>(&st.suspended_pids_json)
            .is_ok_and(|pids| pids.contains(&pid))
            || st.app_id == name
            || st.display_name == name
    });
    let is_sleeping = sleep_record.is_some_and(|st| st.state == "sleeping");
    let sleep_btn = if is_sleeping {
        let wake_id = sleep_record
            .map(|st| st.app_id.clone())
            .unwrap_or_else(|| name.clone());
        Button::new(tr(lang, "sleep.wake_btn"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(state.backend_read_only)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::WakeApp(wake_id.clone()));
            })
            .build(k)
            .key("monitor-inspector-wake-btn")
    } else {
        let app_id = name.clone();
        let slp_name = name.clone();
        Button::new(tr(lang, "sleep.sleep_btn"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(protected_or_ro)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestSleepApp {
                        app_id: app_id.clone(),
                        display_name: slp_name.clone(),
                        pids: vec![pid],
                        unit_names: Vec::new(),
                    },
                );
            })
            .build(k)
            .key("monitor-inspector-sleep-btn")
    };

    let quit_name = name.clone();
    let kill_name = name.clone();
    let fk_name = name.clone();
    let exp_name = name.clone();
    let pin_name = name.clone();
    let lock_path = detail.and_then(|d| {
        d.exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| d.cwd.as_ref().map(|p| p.display().to_string()))
    });

    let cmdline_joined = detail.map(|d| {
        if d.cmdline.is_empty() {
            d.exe_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| d.name.clone())
        } else {
            d.cmdline.join(" ")
        }
    });

    let is_agent_pid = state.flattened_agents().iter().any(|a| a.pid == pid);
    let mut primary_actions = row()
        .key("monitor-inspector-actions")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .child(
            Button::new(tr(
                lang,
                if is_pinned {
                    "monitor.unpin_btn"
                } else {
                    "monitor.pin_btn"
                },
            ))
            .variant(if is_pinned {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::TogglePinMonitorProcess {
                        pid,
                        name: pin_name.clone(),
                    },
                );
            })
            .build(k)
            .key("monitor-inspector-pin-btn"),
        )
        .child(
            Button::new(tr(lang, "monitor.quit_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(protected_or_ro)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestQuitMonitorProcess {
                            pid,
                            name: quit_name.clone(),
                            force: false,
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-quit-btn"),
        );
    if is_agent_pid {
        primary_actions = primary_actions.child(
            Button::new(tr(lang, "gui.deeplink.open_in_agents"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::navigate_with_context(
                            crate::state::GuiSection::Agents,
                            crate::state::GuiNavContext::default()
                                .with_pid(pid)
                                .with_subview(crate::state::GuiSubViewTarget::Agents(
                                    crate::state::AgentsSubView::LiveTree,
                                )),
                        ),
                    );
                })
                .build(k)
                .key("monitor-inspector-open-agent-btn"),
        );
    }
    primary_actions = primary_actions
        .child(
            Button::new(tr(lang, "monitor.force_kill_btn"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(protected_or_ro)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestQuitMonitorProcess {
                            pid,
                            name: kill_name.clone(),
                            force: true,
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-force-kill-btn"),
        )
        .child(sleep_btn)
        .child(
            Button::new(tr(lang, "app_group.action_renice"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(protected_or_ro)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SafeRenicePid { pid, nice: 10 });
                })
                .build(k)
                .key("monitor-inspector-renice-btn"),
        )
        .child(
            Button::new(tr(lang, "app_group.action_locks"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::JumpToFileLocksmithWithProcess {
                            pid,
                            name: fk_name.clone(),
                            path: lock_path.clone(),
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-locks-btn"),
        )
        .child(
            Button::new(tr(lang, "app_group.action_explain"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExplainEntity {
                            kind: ExplainerKind::Process,
                            identifier: exp_name.clone(),
                            detail: None,
                            use_ai_fallback: false,
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-explain-btn"),
        )
        .child(
            Button::new(tr(lang, "monitor.copy_pid_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: pid.to_string(),
                            toast_message: format!("PID {pid}"),
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-copy-pid-btn"),
        );

    if let Some(copy_cmd) = cmdline_joined.clone() {
        primary_actions = primary_actions.child(
            Button::new(tr(lang, "monitor.copy_cmd_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: copy_cmd.clone(),
                            toast_message: tr(s.gui().active_lang(), "monitor.copy_cmd_btn")
                                .to_string(),
                        },
                    );
                })
                .build(k)
                .key("monitor-inspector-copy-cmd-btn"),
        );
    }

    let threads_fds_val = detail
        .map(|d| {
            format!(
                "{} / {}",
                d.thread_count
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                d.open_fd_count
                    .map(|f| f.to_string())
                    .unwrap_or_else(|| "—".to_string())
            )
        })
        .unwrap_or_else(|| "—".to_string());

    let energy_entry = state
        .resources
        .as_ref()
        .and_then(|r| r.process_energy.iter().find(|e| e.pid == pid));
    let energy_score = base_entry
        .and_then(|p| p.energy_impact_score)
        .or_else(|| energy_entry.map(|e| e.power_score));
    let energy_val = energy_score
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "—".to_string());

    let kpi_grid = el()
        .w_full()
        .min_w(0.0)
        .auto_fit_columns(120.0)
        .gap(8.0)
        .child(
            MetricTile::new("monitor-inspector-kpi-cpu", "CPU", format!("{cpu_pct:.1}%"))
                .size(MetricTileSize::Compact)
                .accent(theme.chart_palette[0])
                .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-inspector-kpi-ram",
                "RAM",
                format_bytes_localized(lang, mem_bytes),
            )
            .size(MetricTileSize::Compact)
            .accent(theme.chart_palette[1])
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-inspector-kpi-threads",
                tr(lang, "monitor.inspector_threads_fds"),
                threads_fds_val,
            )
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-inspector-kpi-energy",
                tr(lang, "monitor.col_energy"),
                energy_val,
            )
            .size(MetricTileSize::Compact)
            .accent(theme.chart_palette[2])
            .build(theme),
        );

    let mut root = col()
        .key("monitor-process-inspector")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(sticky_header)
        .child(primary_actions)
        .child(kpi_grid);

    if !state.selected_process_cpu_history.is_empty() {
        let metric_track = filter_segment_track(
            theme,
            "monitor-inspector-spark-metric",
            tr(lang, "monitor.inspector_live_sparkline"),
            vec![
                FilterSegmentOption {
                    key: "monitor-inspector-spark-opt-cpu".to_string(),
                    label: "CPU".to_string(),
                    count: None,
                    dot_color: None,
                    active: state.process_sparkline_metric == ProcessSparklineMetric::Cpu,
                    action: GuiAction::SetProcessSparklineMetric(ProcessSparklineMetric::Cpu),
                },
                FilterSegmentOption {
                    key: "monitor-inspector-spark-opt-ram".to_string(),
                    label: "RAM".to_string(),
                    count: None,
                    dot_color: None,
                    active: state.process_sparkline_metric == ProcessSparklineMetric::Ram,
                    action: GuiAction::SetProcessSparklineMetric(ProcessSparklineMetric::Ram),
                },
            ],
            dispatch,
        );
        let spark = match state.process_sparkline_metric {
            ProcessSparklineMetric::Cpu => interactive_sparkline_chart(
                theme,
                "monitor-inspector-cpu-spark",
                "CPU %",
                &[(
                    "CPU",
                    &state.selected_process_cpu_history,
                    theme.chart_palette[0],
                )],
                48.0,
                Some((0.0, 100.0)),
                None,
                "%",
                None,
                |_s: &mut S, _idx| {},
            ),
            ProcessSparklineMetric::Ram => interactive_sparkline_chart(
                theme,
                "monitor-inspector-ram-spark",
                "RAM (MiB)",
                &[(
                    "RAM",
                    &state.selected_process_ram_history,
                    theme.chart_palette[3],
                )],
                48.0,
                None,
                None,
                " MiB",
                None,
                |_s: &mut S, _idx| {},
            ),
        };
        root = root
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(tr(lang, "monitor.inspector_live_sparkline"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(metric_track),
            )
            .child(spark);
    }

    if let Some(d) = detail {
        let exe_str = d
            .exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".to_string());
        let cwd_str = d
            .cwd
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".to_string());
        let ppid_str = d
            .ppid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "—".to_string());
        let user_str = d.user.as_deref().unwrap_or("—");

        root = root
            .child(kv_row(theme, "PPID", ppid_str, true))
            .child(kv_row(
                theme,
                tr(lang, "monitor.inspector_user"),
                user_str,
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.inspector_uptime"),
                format_elapsed_secs_localized(lang, d.uptime_secs),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.disk_io"),
                format!(
                    "R {} / W {}",
                    format_rate_localized(lang, d.disk_read_bytes_per_sec),
                    format_rate_localized(lang, d.disk_write_bytes_per_sec)
                ),
                true,
            ));
        if let Some(e) = energy_entry {
            root = root.child(kv_row(
                theme,
                tr(lang, "energy.title"),
                tr_fmt(
                    lang,
                    "energy.wakeups",
                    &[("rate", &format!("{:.0}", e.wakeups_per_sec))],
                ),
                true,
            ));
        }

        let port_count = d.listening_ports.len() + d.remote_endpoints.len();
        let ports_str = if d.listening_ports.is_empty() {
            "—".to_string()
        } else {
            d.listening_ports
                .iter()
                .map(|p| format!(":{p}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let remotes_str = if d.remote_endpoints.is_empty() {
            "—".to_string()
        } else {
            d.remote_endpoints
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };

        let remotes_el = if d.enriched_remotes.is_empty() {
            kv_stacked(
                theme,
                tr(lang, "monitor.inspector_remotes"),
                remotes_str,
                true,
            )
        } else {
            let mut list_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(tr(lang, "monitor.inspector_remotes"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (ei, ep) in d.enriched_remotes.iter().take(6).enumerate() {
                let mut ep_row = row()
                    .key(format!("monitor-inspector-enriched-ep-{ei}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(&ep.endpoint)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .wrap_anywhere()
                            .shrink()
                            .min_w(0.0),
                    );
                if let Some(svc) = &ep.service_name {
                    ep_row = ep_row.child(neutral_badge(theme, svc));
                }
                if let Some(geo_asn) = format_geo_asn_badge(ep) {
                    ep_row = ep_row.child(status_pill(
                        theme,
                        geo_asn,
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ));
                }
                list_col = list_col.child(ep_row);
            }
            list_col
        };

        let mut ports_body = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_stacked(
                theme,
                tr(lang, "gui.monitor.col_ports"),
                ports_str,
                true,
            ))
            .child(remotes_el);
        if let Some(&first_port) = d.listening_ports.first() {
            let local_url = format!("http://localhost:{first_port}");
            ports_body = ports_body.child(
                Button::new(format!("{} {local_url}", tr(lang, "key.copy")))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                text: local_url.clone(),
                                toast_message: local_url.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("monitor-inspector-copy-localhost-url"),
            );
        }

        let ports_collapsible = Collapsible::new(
            tr(lang, "monitor.inspector_ports_section"),
            state.monitor_inspector_sections.ports,
        )
        .arrow_always()
        .arrow_end()
        .control_size(ControlSize::Small)
        .trailing(neutral_badge(theme, port_count.to_string()))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleMonitorInspectorSection(MonitorInspectorSection::Ports),
            );
        })
        .child(ports_body)
        .build(k)
        .key("monitor-inspector-ports-collapsible");

        let paths_body = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_stacked(
                theme,
                tr(lang, "monitor.inspector_exe"),
                exe_str,
                true,
            ))
            .child(kv_stacked(
                theme,
                tr(lang, "monitor.inspector_cwd"),
                cwd_str,
                true,
            ));
        let paths_collapsible = Collapsible::new(
            tr(lang, "monitor.inspector_paths_section"),
            state.monitor_inspector_sections.paths,
        )
        .arrow_always()
        .arrow_end()
        .control_size(ControlSize::Small)
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleMonitorInspectorSection(MonitorInspectorSection::Paths),
            );
        })
        .child(paths_body)
        .build(k)
        .key("monitor-inspector-paths-collapsible");

        let cmd_text = cmdline_joined.unwrap_or_else(|| "—".to_string());
        let cmd_body = copyable_command_box_localized(
            theme,
            lang,
            "monitor-inspector-cmdline",
            &cmd_text,
            tr(lang, "monitor.copy_cmd_btn"),
            dispatch,
        );
        let cmd_collapsible = Collapsible::new(
            tr(lang, "monitor.inspector_cmdline"),
            state.monitor_inspector_sections.cmdline,
        )
        .arrow_always()
        .arrow_end()
        .control_size(ControlSize::Small)
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleMonitorInspectorSection(MonitorInspectorSection::Cmdline),
            );
        })
        .child(cmd_body)
        .build(k)
        .key("monitor-inspector-cmdline-collapsible");

        root = root
            .child(ports_collapsible)
            .child(paths_collapsible)
            .child(cmd_collapsible);
    } else {
        root = root.child(
            text(tr(lang, "monitor.inspector_loading"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    root
}

fn format_geo_asn_badge(ep: &EnrichedRemoteEndpoint) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(cc) = &ep.country_code {
        parts.push(cc.clone());
    }
    if let Some(asn) = ep.asn {
        parts.push(format!("AS{asn}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}
