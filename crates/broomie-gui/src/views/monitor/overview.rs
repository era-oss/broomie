use super::*;

pub(super) fn render_system_spec_strip(
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
    key_prefix: &str,
) -> Option<El> {
    let spec = res.hardware_spec.as_ref()?;
    let k = &theme.kit;
    let cores_label = if spec.p_cores > 0 || spec.e_cores > 0 {
        tr_fmt(
            lang,
            "monitor.spec_cores_pe",
            &[
                ("logical", &spec.logical_cores.to_string()),
                ("p", &spec.p_cores.to_string()),
                ("e", &spec.e_cores.to_string()),
            ],
        )
    } else {
        tr_fmt(
            lang,
            "monitor.spec_cores_plain",
            &[("logical", &spec.logical_cores.to_string())],
        )
    };
    let os_label = match (&spec.os_version, &spec.kernel_version) {
        (Some(os), Some(kern)) if !kern.is_empty() => format!("{os} ({kern})"),
        (Some(os), _) => os.clone(),
        (None, Some(kern)) => kern.clone(),
        (None, None) => std::env::consts::OS.to_string(),
    };
    let uptime_label = format!(
        "{}: {}",
        tr(lang, "monitor.inspector_uptime"),
        format_elapsed_secs_localized(lang, spec.uptime_secs)
    );
    let ram_label = format!(
        "RAM {}",
        format_bytes_localized(lang, spec.total_memory_bytes)
    );

    let strip = row()
        .key(key_prefix.to_string())
        .w_full()
        .min_w(0.0)
        .py(8.0)
        .px(12.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&spec.cpu_brand)
                .key(format!("{key_prefix}-cpu"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(120.0),
        )
        .child(neutral_badge(theme, cores_label).key(format!("{key_prefix}-cores")))
        .child(neutral_badge(theme, ram_label).key(format!("{key_prefix}-ram")))
        .child(
            text(os_label)
                .key(format!("{key_prefix}-os"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            status_pill(
                theme,
                uptime_label,
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key(format!("{key_prefix}-uptime")),
        );

    Some(apply_card_surface(strip, theme, k.radius.md))
}

pub(super) fn render_summary_strip<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
    health: Option<&SystemHealthScore>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mem_frac = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64);
    let swap_frac = safe_fraction(res.swap_used_bytes as f64, res.swap_total_bytes as f64);
    let swap_high = swap_frac >= 0.50;
    let mem_pressure_high = state
        .deep_sensors
        .as_ref()
        .and_then(|d| d.apple_silicon.as_ref())
        .and_then(|a| a.memory_pressure_level.as_deref())
        .is_some_and(|lvl| {
            matches!(
                lvl.to_ascii_lowercase().as_str(),
                "warning" | "warn" | "critical" | "high"
            )
        });
    let total_disk_mbs: f64 = res
        .disks
        .iter()
        .map(|d| (d.read_bytes_per_sec + d.write_bytes_per_sec) / (1024.0 * 1024.0))
        .sum();
    let disk_io_high = total_disk_mbs >= 50.0;
    let smart_alert = state.predictive_smart_reports.iter().any(|r| {
        matches!(
            r.grade,
            SmartHealthGrade::Warning | SmartHealthGrade::Failing
        )
    }) || state
        .hardware_health
        .as_ref()
        .is_some_and(|hw| hw.smart_disks.iter().any(|d| d.healthy == Some(false)));
    let temp_high = res.cpu_temp_celsius.is_some_and(|c| c > 85.0)
        || res.gpu_temp_celsius.is_some_and(|c| c > 85.0);

    let cpu_card = apply_card_surface(
        col()
            .key("monitor-cpu")
            .grow(1.0)
            .min_w(190.0)
            .padding(12.0)
            .gap(6.0)
            .child(crate::components::inspector::labeled_progress_bar(
                theme,
                "monitor-cpu-bar",
                "CPU",
                format!("{:.1}%", res.cpu_total_percent),
                Some((res.cpu_total_percent / 100.0).clamp(0.0, 1.0)),
                None,
            ))
            .child(
                text(format!(
                    "{}: {:.2} / {:.2} / {:.2}",
                    tr(lang, "monitor.load_label"),
                    res.load_avg[0],
                    res.load_avg[1],
                    res.load_avg[2]
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            ),
        theme,
        k.radius.md,
    );

    let mut ram_inner = col()
        .key("monitor-ram")
        .grow(1.0)
        .min_w(235.0)
        .padding(12.0)
        .gap(6.0)
        .child(render_status_progress(
            theme,
            "monitor-ram-bar",
            format!(
                "RAM {} / {}",
                format_bytes_localized(lang, res.mem_used_bytes),
                format_bytes_localized(lang, res.mem_total_bytes)
            ),
            mem_frac,
            StatusBarKind::Memory,
            8.0,
        ))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!(
                        "{}: {}",
                        tr(lang, "monitor.avail_short"),
                        format_bytes_localized(lang, res.mem_available_bytes)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate(),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "monitor.cta.inspect_ram"))
                        .variant(if swap_high || mem_pressure_high {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::MonitorJumpProcessesByRam);
                        })
                        .build(k)
                        .key("monitor-cta-swap-ram"),
                ),
        );
    if swap_high || mem_pressure_high {
        ram_inner = ram_inner.child(
            status_pill(
                theme,
                tr_fmt(
                    lang,
                    "monitor.kpi.swap_warn",
                    &[("pct", &format!("{:.0}", swap_frac * 100.0))],
                ),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("monitor-kpi-swap-alert"),
        );
    }
    if let Some(comp) = res.memory_composition.as_ref()
        && (comp.page_ins_per_sec.is_some() || comp.swap_ins_per_sec.is_some())
    {
        let p_in = comp.page_ins_per_sec.unwrap_or(0.0);
        let p_out = comp.page_outs_per_sec.unwrap_or(0.0);
        let s_in = comp.swap_ins_per_sec.unwrap_or(0.0);
        let s_out = comp.swap_outs_per_sec.unwrap_or(0.0);
        ram_inner = ram_inner.child(
            text(format!(
                "{}: {p_in:.0}/{p_out:.0}/s · swap {s_in:.0}/{s_out:.0}/s",
                tr(lang, "monitor.paging_rates")
            ))
            .key("monitor-overview-paging-rates")
            .font(theme.ty_mono_num)
            .color(k.c.text_muted)
            .truncate()
            .w_full(),
        );
    }
    let ram_card = apply_card_surface(ram_inner, theme, k.radius.md);

    let mut disk_kpi_col = col()
        .key("monitor-kpi-disk-io")
        .grow(1.0)
        .min_w(190.0)
        .padding(12.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "monitor.kpi.disk_io"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "monitor.cta.junk_radar"))
                        .variant(if disk_io_high {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
                        })
                        .build(k)
                        .key("monitor-cta-disk-io"),
                ),
        )
        .child(
            text(format!("{total_disk_mbs:.1} MB/s"))
                .font(theme.ty_mono_num)
                .color(if disk_io_high {
                    k.c.warning.fg
                } else {
                    k.c.text_base
                })
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    if disk_io_high {
        disk_kpi_col = disk_kpi_col.child(
            status_pill(
                theme,
                tr(lang, "monitor.kpi.disk_io_high"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("monitor-kpi-disk-alert"),
        );
    }
    if let Some(days) = state
        .disk_forecast
        .as_ref()
        .and_then(|f| f.min_days_remaining)
    {
        let days_whole = days.round().max(0.0) as u64;
        disk_kpi_col = disk_kpi_col.child(
            Button::new(tr_fmt(
                lang,
                "monitor.disk_runway_pill",
                &[("days", &days_whole.to_string())],
            ))
            .variant(if days <= 14.0 {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::SetMonitorSubView(MonitorSubView::Hardware),
                );
                dispatch(
                    s,
                    tx,
                    GuiAction::SetHardwareSubTab(HardwareSubTab::StorageSmart),
                );
            })
            .build(k)
            .key("monitor-kpi-disk-runway-pill"),
        );
    }
    let disk_kpi_card = apply_card_surface(disk_kpi_col, theme, k.radius.md);

    let hw_warn = smart_alert || temp_high;
    let peak_temp = res
        .cpu_temp_celsius
        .into_iter()
        .chain(res.gpu_temp_celsius)
        .reduce(f32::max);
    let mut hw_kpi_col = col()
        .key("monitor-kpi-thermals")
        .grow(1.0)
        .min_w(190.0)
        .padding(12.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "monitor.kpi.health_thermal"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "monitor.cta.hardware"))
                        .variant(if hw_warn {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetMonitorSubView(MonitorSubView::Hardware),
                            );
                        })
                        .build(k)
                        .key("monitor-cta-hw-thermals"),
                ),
        )
        .child(
            text(format!(
                "{} • {}",
                health
                    .map(|h| format!("{}/100", h.score))
                    .unwrap_or_else(|| "—".to_string()),
                peak_temp
                    .map(|c| format!("{c:.1}°C"))
                    .unwrap_or_else(|| "—".to_string())
            ))
            .key("monitor-health")
            .font(theme.ty_mono_num)
            .color(if hw_warn {
                k.c.danger.fg
            } else {
                k.c.text_base
            })
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    if hw_warn {
        hw_kpi_col = hw_kpi_col.child(
            status_pill(
                theme,
                tr(lang, "monitor.kpi.hw_warning"),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            )
            .key("monitor-kpi-hw-alert"),
        );
    }
    let hw_kpi_card = apply_card_surface(hw_kpi_col, theme, k.radius.md);

    row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .child(cpu_card)
        .child(ram_card)
        .child(disk_kpi_card)
        .child(hw_kpi_card)
}

pub(super) fn render_charts_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let step_ms = state.monitor_cadence.millis();
    let cpu_series = windowed_monitor_series(&state.cpu_history, state.monitor_window);
    let mem_series = windowed_monitor_series(&state.mem_history, state.monitor_window);
    let disk_r_series = windowed_monitor_series(&state.disk_read_history, state.monitor_window);
    let disk_w_series = windowed_monitor_series(&state.disk_write_history, state.monitor_window);
    let net_rx_series = windowed_monitor_series(&state.net_rx_history, state.monitor_window);
    let net_tx_series = windowed_monitor_series(&state.net_tx_history, state.monitor_window);
    let gpu_series = windowed_monitor_series(&state.gpu_history, state.monitor_window);
    let cpu_temp_series = windowed_monitor_series(&state.cpu_temp_history, state.monitor_window);
    let gpu_temp_series = windowed_monitor_series(&state.gpu_temp_history, state.monitor_window);

    let peak_idx = |series: &std::collections::VecDeque<f32>| -> Option<usize> {
        series
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.total_cmp(b))
            .map(|(idx, _)| idx)
    };
    let cpu_click_idx = state
        .monitor_cpu_chart_hover
        .filter(|&i| i < cpu_series.len())
        .or_else(|| peak_idx(&cpu_series));
    let mem_click_idx = state
        .monitor_mem_chart_hover
        .filter(|&i| i < mem_series.len())
        .or_else(|| peak_idx(&mem_series));
    let disk_click_idx = state
        .monitor_disk_chart_hover
        .filter(|&i| i < disk_r_series.len().max(disk_w_series.len()))
        .or_else(|| {
            (0..disk_r_series.len().max(disk_w_series.len())).max_by(|&a, &b| {
                let va = disk_r_series.get(a).copied().unwrap_or(0.0)
                    + disk_w_series.get(a).copied().unwrap_or(0.0);
                let vb = disk_r_series.get(b).copied().unwrap_or(0.0)
                    + disk_w_series.get(b).copied().unwrap_or(0.0);
                va.total_cmp(&vb)
            })
        });
    let net_click_idx = state
        .monitor_net_chart_hover
        .filter(|&i| i < net_rx_series.len().max(net_tx_series.len()))
        .or_else(|| {
            (0..net_rx_series.len().max(net_tx_series.len())).max_by(|&a, &b| {
                let va = net_rx_series.get(a).copied().unwrap_or(0.0)
                    + net_tx_series.get(a).copied().unwrap_or(0.0);
                let vb = net_rx_series.get(b).copied().unwrap_or(0.0)
                    + net_tx_series.get(b).copied().unwrap_or(0.0);
                va.total_cmp(&vb)
            })
        });
    let has_replay = !state.process_replay_ring.is_empty();

    let cpu_len = cpu_series.len();
    let cpu_readout = if let Some(idx) = state.monitor_cpu_chart_hover.filter(|&i| i < cpu_len) {
        format!(
            "{} · CPU {:.1}%",
            sample_time_label(lang, idx, cpu_len, step_ms),
            cpu_series[idx]
        )
    } else {
        format!(
            "{}: {:.1}% ({} • {} {})",
            tr(lang, "monitor.cpu_total"),
            res.cpu_total_percent,
            state.monitor_window.label(),
            cpu_len,
            tr(lang, "gui.monitor.samples")
        )
    };

    let mem_len = mem_series.len();
    let mem_pct = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64) * 100.0;
    let mem_readout = if let Some(idx) = state.monitor_mem_chart_hover.filter(|&i| i < mem_len) {
        format!(
            "{} · RAM {:.1}%",
            sample_time_label(lang, idx, mem_len, step_ms),
            mem_series[idx]
        )
    } else {
        format!(
            "{:.1}% · {} / {}",
            mem_pct,
            format_bytes_localized(lang, res.mem_used_bytes),
            format_bytes_localized(lang, res.mem_total_bytes)
        )
    };
    let mem_chart_title = tr(lang, "gui.monitor.memory_usage");

    let disk_len = disk_r_series.len().max(disk_w_series.len());
    let disk_read_mbs: f64 = res
        .disks
        .iter()
        .map(|d| d.read_bytes_per_sec / (1024.0 * 1024.0))
        .sum();
    let disk_write_mbs: f64 = res
        .disks
        .iter()
        .map(|d| d.write_bytes_per_sec / (1024.0 * 1024.0))
        .sum();
    let disk_readout = if let Some(idx) = state.monitor_disk_chart_hover.filter(|&i| i < disk_len) {
        format!(
            "{} · R {:.1} · W {:.1} MB/s",
            sample_time_label(lang, idx, disk_len, step_ms),
            disk_r_series.get(idx).copied().unwrap_or(0.0),
            disk_w_series.get(idx).copied().unwrap_or(0.0),
        )
    } else {
        format!("R {disk_read_mbs:.1} MB/s  •  W {disk_write_mbs:.1} MB/s")
    };

    let net_len = net_rx_series.len().max(net_tx_series.len());
    let net_readout = if let Some(idx) = state.monitor_net_chart_hover.filter(|&i| i < net_len) {
        format!(
            "{} · RX {:.1} KiB/s · TX {:.1} KiB/s",
            sample_time_label(lang, idx, net_len, step_ms),
            net_rx_series.get(idx).copied().unwrap_or(0.0),
            net_tx_series.get(idx).copied().unwrap_or(0.0)
        )
    } else {
        format!(
            "RX {}  •  TX {}",
            format_rate_localized(lang, res.net_rx_bytes_per_sec),
            format_rate_localized(lang, res.net_tx_bytes_per_sec),
        )
    };

    let gpu_len = gpu_series.len();
    let gpu_readout = if let Some(idx) = state.monitor_gpu_chart_hover.filter(|&i| i < gpu_len) {
        format!(
            "{} · GPU {:.1}%",
            sample_time_label(lang, idx, gpu_len, step_ms),
            gpu_series[idx]
        )
    } else {
        res.gpu_usage_percent
            .map(|pct| format!("{pct:.1}% ({})", state.monitor_window.label()))
            .unwrap_or_else(|| "—".to_string())
    };

    let therm_len = cpu_temp_series.len().max(gpu_temp_series.len());
    let therm_readout = if let Some(idx) = state
        .monitor_thermals_chart_hover
        .filter(|&i| i < therm_len)
    {
        format!(
            "{} · CPU {:.1}°C · GPU {:.1}°C",
            sample_time_label(lang, idx, therm_len, step_ms),
            cpu_temp_series.get(idx).copied().unwrap_or(0.0),
            gpu_temp_series.get(idx).copied().unwrap_or(0.0),
        )
    } else {
        format!(
            "CPU {}  •  GPU {}",
            res.cpu_temp_celsius
                .map(|c| format!("{c:.1}°C"))
                .unwrap_or_else(|| "—".to_string()),
            res.gpu_temp_celsius
                .map(|c| format!("{c:.1}°C"))
                .unwrap_or_else(|| "—".to_string()),
        )
    };

    let make_clickable_chart =
        |chart_el: El, chart_kind: &'static str, fallback_idx: Option<usize>| -> El {
            if has_replay && let Some(idx) = fallback_idx {
                el().w_full()
                    .min_w(0.0)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let hovered = match chart_kind {
                            "CPU" => s.gui().monitor_cpu_chart_hover,
                            "RAM" => s.gui().monitor_mem_chart_hover,
                            "Disk" => s.gui().monitor_disk_chart_hover,
                            "Net" => s.gui().monitor_net_chart_hover,
                            _ => None,
                        };
                        dispatch(
                            s,
                            tx,
                            GuiAction::SelectTelemetrySpike {
                                chart: chart_kind,
                                window_idx: hovered.unwrap_or(idx),
                            },
                        );
                    })
                    .child(chart_el)
            } else {
                chart_el
            }
        };

    let make_spike_btn =
        |key: &str, chart_kind: &'static str, fallback_idx: Option<usize>| -> Option<El> {
            if !(has_replay && fallback_idx.is_some()) {
                return None;
            }
            let idx = fallback_idx?;
            Some(
                Button::new(tr(lang, "monitor.spike.inspect_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SelectTelemetrySpike {
                                chart: chart_kind,
                                window_idx: idx,
                            },
                        );
                    })
                    .build(k)
                    .key(key.to_string()),
            )
        };

    col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .child(chart_card(
                    theme,
                    "monitor-cpu-chart",
                    tr(lang, "gui.monitor.cpu_chart"),
                    cpu_readout,
                    state.monitor_cpu_chart_hover.is_some(),
                    theme.chart_palette[0],
                    make_spike_btn("monitor-cpu-spike-btn", "CPU", cpu_click_idx),
                    make_clickable_chart(
                        interactive_sparkline_chart(
                            theme,
                            "cpu-spark",
                            tr(lang, "gui.monitor.cpu_chart"),
                            &[("CPU", &cpu_series, theme.chart_palette[0])],
                            130.0,
                            Some((0.0, 100.0)),
                            None,
                            "%",
                            state.monitor_cpu_chart_hover,
                            |s: &mut S, idx| {
                                s.gui_mut().monitor_cpu_chart_hover = idx;
                            },
                        ),
                        "CPU",
                        cpu_click_idx,
                    ),
                ))
                .child(chart_card(
                    theme,
                    "monitor-mem-chart",
                    mem_chart_title,
                    mem_readout,
                    state.monitor_mem_chart_hover.is_some(),
                    theme.chart_palette[3],
                    make_spike_btn("monitor-mem-spike-btn", "RAM", mem_click_idx),
                    make_clickable_chart(
                        interactive_sparkline_chart(
                            theme,
                            "mem-spark",
                            mem_chart_title,
                            &[("RAM", &mem_series, theme.chart_palette[3])],
                            130.0,
                            Some((0.0, 100.0)),
                            None,
                            "%",
                            state.monitor_mem_chart_hover,
                            |s: &mut S, idx| {
                                s.gui_mut().monitor_mem_chart_hover = idx;
                            },
                        ),
                        "RAM",
                        mem_click_idx,
                    ),
                ))
                .child(chart_card(
                    theme,
                    "monitor-disk-chart",
                    tr(lang, "monitor.chart.disk_io"),
                    disk_readout,
                    state.monitor_disk_chart_hover.is_some(),
                    theme.chart_palette[4],
                    make_spike_btn("monitor-disk-spike-btn", "Disk", disk_click_idx),
                    make_clickable_chart(
                        interactive_sparkline_chart(
                            theme,
                            "disk-spark",
                            tr(lang, "monitor.chart.disk_io"),
                            &[
                                ("R", &disk_r_series, theme.chart_palette[4]),
                                ("W", &disk_w_series, theme.chart_palette[5]),
                            ],
                            130.0,
                            None,
                            None,
                            " MB/s",
                            state.monitor_disk_chart_hover,
                            |s: &mut S, idx| {
                                s.gui_mut().monitor_disk_chart_hover = idx;
                            },
                        ),
                        "Disk",
                        disk_click_idx,
                    ),
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .child(chart_card(
                    theme,
                    "monitor-net-chart",
                    tr(lang, "gui.monitor.net_chart"),
                    net_readout,
                    state.monitor_net_chart_hover.is_some(),
                    theme.chart_palette[1],
                    make_spike_btn("monitor-net-spike-btn", "Net", net_click_idx),
                    make_clickable_chart(
                        interactive_sparkline_chart(
                            theme,
                            "net-spark",
                            tr(lang, "gui.monitor.net_chart"),
                            &[
                                ("RX", &net_rx_series, theme.chart_palette[1]),
                                ("TX", &net_tx_series, theme.chart_palette[2]),
                            ],
                            130.0,
                            None,
                            None,
                            " KiB/s",
                            state.monitor_net_chart_hover,
                            |s: &mut S, idx| {
                                s.gui_mut().monitor_net_chart_hover = idx;
                            },
                        ),
                        "Net",
                        net_click_idx,
                    ),
                ))
                .child(chart_card(
                    theme,
                    "monitor-gpu-chart",
                    tr(lang, "monitor.chart.gpu"),
                    gpu_readout,
                    state.monitor_gpu_chart_hover.is_some(),
                    theme.chart_palette[2],
                    None,
                    interactive_sparkline_chart(
                        theme,
                        "gpu-spark",
                        tr(lang, "monitor.chart.gpu"),
                        &[("GPU", &gpu_series, theme.chart_palette[2])],
                        130.0,
                        Some((0.0, 100.0)),
                        None,
                        "%",
                        state.monitor_gpu_chart_hover,
                        |s: &mut S, idx| {
                            s.gui_mut().monitor_gpu_chart_hover = idx;
                        },
                    ),
                ))
                .child(chart_card(
                    theme,
                    "monitor-thermals-chart",
                    tr(lang, "monitor.chart.thermals"),
                    therm_readout,
                    state.monitor_thermals_chart_hover.is_some(),
                    k.c.warning.fg,
                    None,
                    interactive_sparkline_chart(
                        theme,
                        "thermals-spark",
                        tr(lang, "monitor.chart.thermals"),
                        &[
                            ("CPU °C", &cpu_temp_series, k.c.warning.fg),
                            ("GPU °C", &gpu_temp_series, k.c.danger.fg),
                        ],
                        130.0,
                        Some((0.0, 110.0)),
                        None,
                        " °C",
                        state.monitor_thermals_chart_hover,
                        |s: &mut S, idx| {
                            s.gui_mut().monitor_thermals_chart_hover = idx;
                        },
                    ),
                )),
        )
}

#[allow(clippy::too_many_arguments)]
fn chart_card(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    readout: String,
    is_hovered: bool,
    accent: Color,
    trailing_action: Option<El>,
    chart: El,
) -> El {
    let k = &theme.kit;
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(el().size(7.0, 7.0).radius(3.5).fill(accent).a11y_hidden())
        .child(
            text(title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        );
    if let Some(btn) = trailing_action {
        header = header.child(btn);
    }
    let card = col()
        .key(key.to_string())
        .grow(1.0)
        .min_w(260.0)
        .padding(12.0)
        .gap(6.0)
        .child(header)
        .child(
            text(readout)
                .key(format!("{key}-readout"))
                .font(theme.ty_mono_num)
                .color(if is_hovered { accent } else { k.c.text_muted })
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chart);
    apply_card_surface(card, theme, k.radius.md)
}

/// Renders Click-a-Spike Process Replay inspector card whenever a historical spike is selected.
pub(super) fn render_spike_replay_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let ts_ms = state.selected_spike_timestamp_ms?;
    let replay = state.process_replay_ring.resolve_by_timestamp_ms(ts_ms)?;
    let k = &theme.kit;
    let ts_label = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(replay.captured_at_ms)
        .map(|dt| dt.format("%H:%M:%S UTC").to_string())
        .unwrap_or_else(|| replay.captured_at_ms.to_string());
    let src_tag = state.selected_spike_source.unwrap_or("CPU");

    let jump_btn = Button::new(tr(lang, "monitor.spike.jump_forensics"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Mini)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::JumpSpikeToCausalForensics);
        })
        .build(k)
        .key("monitor-spike-jump-forensics-btn");
    let clear_btn = Button::new(tr(lang, "monitor.spike.clear_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearTelemetrySpike);
        })
        .build(k)
        .key("monitor-spike-clear-btn");

    let mut body = col().w_full().min_w(0.0).gap(6.0).child(
        text(format!(
            "{src_tag} @ {ts_label} · CPU {:.1}% · RAM {:.1}% · Disk R {:.1}/W {:.1} MB/s · Net {:.0}/{:.0} KiB/s",
            replay.cpu_total_percent,
            replay.mem_used_percent,
            replay.disk_read_mbs,
            replay.disk_write_mbs,
            replay.net_rx_kib_s,
            replay.net_tx_kib_s,
        ))
        .key("monitor-spike-replay-summary")
        .font(theme.ty_mono_num)
        .color(k.c.text_muted)
        .wrap()
        .w_full()
        .min_w(0.0),
    );

    if replay.processes.is_empty() {
        body = body.child(
            text(tr(lang, "monitor.spike.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, proc_entry) in replay.processes.iter().take(8).enumerate() {
            body = body.child(
                row()
                    .key(format!("monitor-spike-proc-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .py(4.0)
                    .px(8.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, format!("PID {}", proc_entry.pid)))
                    .child(
                        text(&proc_entry.name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(format!(
                            "{:.1}% · {}",
                            proc_entry.cpu_pct,
                            format_bytes_localized(lang, proc_entry.mem_bytes)
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    ),
            );
        }
    }

    Some(section_card(
        theme,
        "monitor-spike-replay-card",
        tr(lang, "monitor.spike.title"),
        None,
        Some(theme.chart_palette[0]),
        None,
        vec![jump_btn, clear_btn],
        body,
    ))
}

/// Renders compact rolling MAD anomaly badges and active Camera/Mic privacy indicators on Overview.
pub(super) fn render_media_and_mad_strip(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
) -> Option<El> {
    let k = &theme.kit;
    let active_anomalies: Vec<&broomie_core::monitor::MadAnomalyScore> = state
        .mad_anomalies
        .iter()
        .filter(|a| a.severity != broomie_core::monitor::MadAnomalySeverity::Normal)
        .collect();
    let media_active = state
        .camera_mic
        .as_ref()
        .is_some_and(|m| m.camera_active || m.mic_active);
    if active_anomalies.is_empty() && !media_active {
        return None;
    }

    let mut strip = row()
        .key("monitor-overview-mad-media-strip")
        .w_full()
        .min_w(0.0)
        .py(8.0)
        .px(12.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink();

    for (idx, a) in active_anomalies.iter().enumerate() {
        let tone = match a.severity {
            broomie_core::monitor::MadAnomalySeverity::Critical => k.c.danger,
            _ => k.c.warning,
        };
        strip = strip.child(
            status_pill(
                theme,
                format!(
                    "{}: {} (z={:.1})",
                    tr(lang, "monitor.mad.badge"),
                    a.metric,
                    a.modified_z
                ),
                tone.fg,
                tone.bg,
                tone.border,
            )
            .key(format!("monitor-mad-pill-{idx}")),
        );
    }

    if let Some(media) = state.camera_mic.as_ref() {
        if media.camera_active {
            let procs: Vec<&str> = media
                .active_accesses
                .iter()
                .filter(|x| x.kind == broomie_core::monitor::MediaDeviceKind::Camera)
                .map(|x| x.process_name.as_str())
                .take(2)
                .collect();
            strip = strip.child(
                status_pill(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "monitor.media.camera_active"),
                        procs.join(", ")
                    ),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                )
                .key("monitor-overview-camera-pill"),
            );
        }
        if media.mic_active {
            let procs: Vec<&str> = media
                .active_accesses
                .iter()
                .filter(|x| x.kind == broomie_core::monitor::MediaDeviceKind::Microphone)
                .map(|x| x.process_name.as_str())
                .take(2)
                .collect();
            strip = strip.child(
                status_pill(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "monitor.media.mic_active"),
                        procs.join(", ")
                    ),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )
                .key("monitor-overview-mic-pill"),
            );
        }
    }

    Some(apply_card_surface(strip, theme, k.radius.md))
}

fn render_memory_composition_bar(
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
) -> El {
    let k = &theme.kit;
    let comp = res.memory_composition.as_ref();
    let (active, wired, compressed, cached, free, total) = if let Some(c) = comp {
        let sum = c
            .active_bytes
            .saturating_add(c.wired_bytes)
            .saturating_add(c.compressed_bytes)
            .saturating_add(c.cached_reclaimable_bytes)
            .saturating_add(c.free_bytes)
            .max(res.mem_total_bytes)
            .max(1);
        (
            c.active_bytes,
            c.wired_bytes,
            c.compressed_bytes,
            c.cached_reclaimable_bytes,
            c.free_bytes,
            sum,
        )
    } else {
        (
            res.mem_used_bytes,
            0,
            0,
            0,
            res.mem_available_bytes,
            res.mem_total_bytes.max(1),
        )
    };

    let segments = [
        (
            tr(lang, "monitor.mem_comp.active"),
            active,
            theme.chart_palette[0],
        ),
        (
            tr(lang, "monitor.mem_comp.wired"),
            wired,
            theme.chart_palette[5],
        ),
        (
            tr(lang, "monitor.mem_comp.compressed"),
            compressed,
            k.c.warning.fg,
        ),
        (
            tr(lang, "monitor.mem_comp.cached"),
            cached,
            theme.chart_palette[1],
        ),
        (tr(lang, "monitor.mem_comp.free"), free, k.c.layer_03),
    ];

    let mut stacked_bar = row()
        .key("monitor-memory-composition-bar")
        .w_full()
        .h(12.0)
        .radius(6.0)
        .gap(1.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak);
    let mut legend_row = row().w_full().gap(10.0).flex_wrap();
    for (label, bytes, color) in segments {
        if bytes > 0 {
            let weight = (bytes as f32 / total as f32).max(0.01);
            stacked_bar = stacked_bar.child(el().h_full().grow(weight).fill(color));
        }
        legend_row = legend_row.child(
            row()
                .gap(4.0)
                .center_y()
                .child(el().size(8.0, 8.0).radius(4.0).fill(color))
                .child(
                    text(format!("{label}: {}", format_bytes_localized(lang, bytes)))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                ),
        );
    }
    if res.swap_used_bytes > 0 {
        legend_row = legend_row.child(neutral_badge(
            theme,
            format!(
                "Swap: {}",
                format_bytes_localized(lang, res.swap_used_bytes)
            ),
        ));
    }
    if let Some(c) = comp
        && (c.page_ins_per_sec.is_some() || c.swap_ins_per_sec.is_some())
    {
        legend_row = legend_row.child(neutral_badge(
            theme,
            format!(
                "pg {:.0}/{:.0}/s · sw {:.0}/{:.0}/s",
                c.page_ins_per_sec.unwrap_or(0.0),
                c.page_outs_per_sec.unwrap_or(0.0),
                c.swap_ins_per_sec.unwrap_or(0.0),
                c.swap_outs_per_sec.unwrap_or(0.0),
            ),
        ));
    }

    col()
        .w_full()
        .gap(6.0)
        .child(
            text(tr(lang, "monitor.mem_comp.title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(stacked_bar)
        .child(legend_row)
}

pub(super) fn render_compute_memory_thermals<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
    _dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let mut cluster_pills = row().w_full().gap(8.0).flex_wrap();
    if !res.cpu_core_clusters.is_empty() && res.cpu_core_clusters.len() == res.cpu_per_core.len() {
        for (kind, label_key, accent) in [
            (
                CoreClusterKind::Performance,
                "monitor.cluster.p_cores",
                theme.chart_palette[0],
            ),
            (
                CoreClusterKind::Efficiency,
                "monitor.cluster.e_cores",
                theme.chart_palette[1],
            ),
            (
                CoreClusterKind::Standard,
                "monitor.cluster.std_cores",
                theme.chart_palette[2],
            ),
        ] {
            let vals: Vec<f32> = res
                .cpu_per_core
                .iter()
                .zip(res.cpu_core_clusters.iter())
                .filter_map(|(&pct, &ck)| (ck == kind).then_some(pct))
                .collect();
            if !vals.is_empty() {
                let avg = vals.iter().sum::<f32>() / vals.len() as f32;
                let max = vals.iter().copied().fold(0.0_f32, f32::max);
                cluster_pills = cluster_pills.child(
                    status_pill(
                        theme,
                        format!(
                            "{} ({}): {:.0}% avg • {:.0}% max",
                            tr(lang, label_key),
                            vals.len(),
                            avg,
                            max
                        ),
                        accent,
                        k.c.layer_02,
                        accent.alpha(0.4),
                    )
                    .key(format!("monitor-cluster-{kind:?}")),
                );
            }
        }
    }

    let cores_body =
        if res.cpu_per_core.is_empty() {
            text(tr(lang, "gui.monitor.no_per_core"))
                .font(k.ty.small)
                .color(k.c.text_muted)
        } else {
            col().w_full().gap(8.0).child(cluster_pills).child(
                render_cpu_core_equalizer_interactive(
                    theme,
                    "monitor-cpu-equalizer",
                    &res.cpu_per_core,
                    76.0,
                    state.monitor_cpu_core_hover,
                    |s: &mut S, idx| {
                        s.gui_mut().monitor_cpu_core_hover = idx;
                    },
                ),
            )
        };

    let cores_card = section_card(
        theme,
        "monitor-per-core-card",
        tr(lang, "gui.monitor.per_core"),
        Some(format!(
            "{} • {}: {:.2}, {:.2}, {:.2}",
            tr_plural_fmt(
                lang,
                "gui_p.monitor.logical_cores",
                res.cpu_per_core.len(),
                &[]
            ),
            tr(lang, "monitor.load_label"),
            res.load_avg[0],
            res.load_avg[1],
            res.load_avg[2]
        )),
        Some(theme.chart_palette[0]),
        None,
        vec![],
        cores_body,
    );

    let ram_frac = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64);
    let swap_frac = safe_fraction(res.swap_used_bytes as f64, res.swap_total_bytes as f64);
    let mem_body = col()
        .w_full()
        .gap(8.0)
        .child(render_status_progress(
            theme,
            "monitor-memory-ram-bar",
            format!(
                "RAM: {} / {}",
                format_bytes_localized(lang, res.mem_used_bytes),
                format_bytes_localized(lang, res.mem_total_bytes)
            ),
            ram_frac,
            StatusBarKind::Memory,
            10.0,
        ))
        .child(if res.swap_total_bytes > 0 {
            render_status_progress(
                theme,
                "monitor-memory-swap-bar",
                format!(
                    "Swap: {} / {}",
                    format_bytes_localized(lang, res.swap_used_bytes),
                    format_bytes_localized(lang, res.swap_total_bytes)
                ),
                swap_frac,
                StatusBarKind::Swap,
                10.0,
            )
        } else {
            text(tr(lang, "gui.monitor.swap_unconfigured"))
                .font(k.ty.small)
                .color(k.c.text_muted)
        })
        .child(render_memory_composition_bar(theme, lang, res))
        .child(kv_row(
            theme,
            tr(lang, "monitor.avail_short"),
            format_bytes_localized(lang, res.mem_available_bytes),
            true,
        ));

    let mem_card = section_card(
        theme,
        "monitor-memory-card",
        tr(lang, "monitor.memory"),
        None,
        Some(theme.chart_palette[1]),
        None,
        vec![],
        mem_body,
    );

    let mut therm_col = col()
        .w_full()
        .gap(8.0)
        .child(kv_row(
            theme,
            tr(lang, "gui.monitor.cpu_temp"),
            res.cpu_temp_celsius
                .map(|c| format!("{c:.1} °C"))
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.monitor.gpu_temp"),
            res.gpu_temp_celsius
                .map(|c| format!("{c:.1} °C"))
                .unwrap_or_else(|| "—".to_string()),
            true,
        ));
    if let Some(gpu_pct) = res.gpu_usage_percent {
        therm_col = therm_col.child(crate::components::inspector::labeled_progress_bar(
            theme,
            "monitor-overview-gpu-bar",
            tr(lang, "gui.monitor.gpu_load"),
            format!("{gpu_pct:.1}%"),
            Some((gpu_pct / 100.0).clamp(0.0, 1.0)),
            None,
        ));
    } else {
        therm_col = therm_col.child(kv_row(theme, tr(lang, "gui.monitor.gpu_load"), "—", true));
    }

    let therm_card = section_card(
        theme,
        "monitor-thermals-gpu-card",
        tr(lang, "monitor.temps"),
        None,
        Some(theme.chart_palette[2]),
        None,
        vec![],
        therm_col,
    );

    col().w_full().gap(12.0).child(cores_card).child(
        row()
            .w_full()
            .gap(12.0)
            .flex_wrap()
            .child(el().grow(1.0).min_w(280.0).child(mem_card))
            .child(el().grow(1.0).min_w(260.0).child(therm_card)),
    )
}

pub(super) fn render_hot_processes_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let hot = state.top_hot_processes(5);
    let view_all_btn = Button::new(tr(lang, "monitor.hot_view_all"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SetMonitorSubView(MonitorSubView::Processes),
            );
        })
        .build(k)
        .key("monitor-hot-view-all-btn");

    let mut body = col().w_full().gap(6.0);
    if hot.is_empty() {
        body = body.child(
            text(tr(lang, "monitor.no_telemetry"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (idx, p) in hot.iter().enumerate() {
            let pid = p.pid;
            let btn = Button::new(tr(lang, "monitor.inspect_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMonitorSubView(MonitorSubView::Processes),
                    );
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                })
                .build(k)
                .key(format!("monitor-hot-inspect-{idx}"));

            body = body.child(
                row()
                    .key(format!("monitor-hot-proc-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        text(format!("PID {}", p.pid))
                            .font(k.ty.mono)
                            .color(k.c.text_muted),
                    )
                    .child(
                        text(&p.name)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(
                        text(format!("{:.1}%", p.cpu_percent))
                            .font(theme.ty_mono_num)
                            .color(if p.cpu_percent >= 50.0 {
                                k.c.warning.fg
                            } else {
                                k.c.text_base
                            }),
                    )
                    .child(
                        text(format_bytes_localized(lang, p.mem_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_muted),
                    )
                    .child(btn),
            );
        }
    }

    section_card(
        theme,
        "monitor-top-hot-processes",
        tr(lang, "monitor.hot_processes_title"),
        None,
        Some(theme.chart_palette[0]),
        None,
        vec![view_all_btn],
        body,
    )
}

pub(super) fn render_disks_section(
    theme: &BroomieTheme,
    lang: Language,
    disks: &[DiskStats],
) -> El {
    let k = &theme.kit;
    let mut disks_col = col().w_full().gap(8.0);
    if disks.is_empty() {
        disks_col = disks_col.child(
            text(tr(lang, "gui.monitor.no_disks"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }
    for (i, d) in disks.iter().enumerate() {
        let used = d.total_bytes.saturating_sub(d.available_bytes);
        let used_frac = safe_fraction(used as f64, d.total_bytes as f64);
        disks_col = disks_col.child(
            col()
                .key(format!("disk-{i}"))
                .role("group")
                .label(format!(
                    "{} ({}) — {} {} / {} • R {} W {}",
                    d.name,
                    d.mount_point.display(),
                    format_bytes_localized(lang, d.available_bytes),
                    tr(lang, "monitor.free_short"),
                    format_bytes_localized(lang, d.total_bytes),
                    format_rate_localized(lang, d.read_bytes_per_sec),
                    format_rate_localized(lang, d.write_bytes_per_sec)
                ))
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(&d.name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(d.mount_point.display().to_string())
                                .font(k.ty.mono)
                                .color(k.c.text_faint)
                                .truncate_middle()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format!(
                                "R {}  •  W {}",
                                format_rate_localized(lang, d.read_bytes_per_sec),
                                format_rate_localized(lang, d.write_bytes_per_sec)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                        ),
                )
                .child(render_status_progress(
                    theme,
                    &format!("monitor-disk-bar-{i}"),
                    format!(
                        "{} {} / {}",
                        format_bytes_localized(lang, d.available_bytes),
                        tr(lang, "monitor.free_short"),
                        format_bytes_localized(lang, d.total_bytes)
                    ),
                    used_frac,
                    StatusBarKind::DiskSpace,
                    10.0,
                )),
        );
    }

    section_card(
        theme,
        "monitor-disks-card",
        tr(lang, "monitor.disk_io"),
        None,
        None,
        None,
        vec![],
        disks_col,
    )
}
