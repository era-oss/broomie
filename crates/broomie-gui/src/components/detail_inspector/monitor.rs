use broomie_core::Language;
use broomie_core::monitor::MonitorExportFormat;
use broomie_i18n::tr;
use rune::{El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::components::charts::interactive_sparkline_chart;
use crate::components::inspector::{empty_state, kv_row, neutral_badge, status_pill};
use crate::state::{
    GuiAction, GuiState, format_bytes_localized, format_elapsed_secs_localized,
    format_rate_localized,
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

    let mut header_row = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&name)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate(),
        )
        .child(neutral_badge(theme, format!("PID {pid}")));
    if let Some(reason) = &protected_reason {
        header_row = header_row.child(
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

    let mut root = col()
        .key("monitor-process-inspector")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(header_row)
        .child(kv_row(theme, "CPU", format!("{cpu_pct:.1}%"), true))
        .child(kv_row(
            theme,
            "RAM",
            format_bytes_localized(lang, mem_bytes),
            true,
        ));

    if !state.selected_process_cpu_history.is_empty() {
        root = root
            .child(
                text(tr(lang, "monitor.inspector_live_sparkline"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(interactive_sparkline_chart(
                theme,
                "monitor-inspector-cpu-spark",
                "CPU %",
                &[(
                    "CPU",
                    &state.selected_process_cpu_history,
                    theme.chart_palette[0],
                )],
                64.0,
                Some((0.0, 100.0)),
                None,
                "%",
                None,
                |_s: &mut S, _idx| {},
            ))
            .child(interactive_sparkline_chart(
                theme,
                "monitor-inspector-ram-spark",
                "RAM (MiB)",
                &[(
                    "RAM",
                    &state.selected_process_ram_history,
                    theme.chart_palette[3],
                )],
                64.0,
                None,
                None,
                " MiB",
                None,
                |_s: &mut S, _idx| {},
            ));
    }

    let quit_name = name.clone();
    let kill_name = name.clone();
    let quit_kill_row = row()
        .w_full()
        .gap(6.0)
        .flex_wrap()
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
        )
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
        );

    if let Some(d) = detail {
        let cmdline_joined = if d.cmdline.is_empty() {
            d.exe_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| d.name.clone())
        } else {
            d.cmdline.join(" ")
        };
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
        let threads_str = d
            .thread_count
            .map(|t| t.to_string())
            .unwrap_or_else(|| "—".to_string());
        let fds_str = d
            .open_fd_count
            .map(|f| f.to_string())
            .unwrap_or_else(|| "—".to_string());
        let ports_str = if d.listening_ports.is_empty() {
            "—".to_string()
        } else {
            d.listening_ports
                .iter()
                .map(|p| p.to_string())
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
                tr(lang, "monitor.inspector_threads_fds"),
                format!("{threads_str} / {fds_str}"),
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
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.inspector_exe"),
                exe_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.inspector_cwd"),
                cwd_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.monitor.col_ports"),
                ports_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.inspector_remotes"),
                remotes_str,
                true,
            ))
            .child(
                text(tr(lang, "monitor.inspector_cmdline"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                text(&cmdline_joined)
                    .key("monitor-inspector-cmdline")
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap(),
            );

        let sleep_record = state.app_sleep_states.iter().find(|st| {
            serde_json::from_str::<Vec<u32>>(&st.suspended_pids_json)
                .is_ok_and(|pids| pids.contains(&pid))
                || st.app_id == name
                || st.display_name == name
        });
        let is_sleeping = sleep_record.is_some_and(|st| st.state == "sleeping");
        let fk_name = name.clone();
        let copy_cmd_text = cmdline_joined.clone();
        let lock_path = d
            .exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| d.cwd.as_ref().map(|p| p.display().to_string()));
        let slp_name = name.clone();

        let sleep_btn = if is_sleeping {
            let wake_id = sleep_record
                .map(|st| st.app_id.clone())
                .unwrap_or_else(|| slp_name.clone());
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
            let app_id = slp_name.clone();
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

        root = root
            .child(spacer().h(4.0))
            .child(quit_kill_row)
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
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
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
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
                    )
                    .child(
                        Button::new(tr(lang, "monitor.copy_cmd_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        text: copy_cmd_text.clone(),
                                        toast_message: tr(
                                            s.gui().active_lang(),
                                            "monitor.copy_cmd_btn",
                                        )
                                        .to_string(),
                                    },
                                );
                            })
                            .build(k)
                            .key("monitor-inspector-copy-cmd-btn"),
                    ),
            );
    } else {
        let fk_name = name.clone();
        root = root
            .child(
                text(tr(lang, "monitor.inspector_loading"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            )
            .child(quit_kill_row)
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
                                path: None,
                            },
                        );
                    })
                    .build(k)
                    .key("monitor-inspector-locks-btn"),
            );
    }

    root
}
