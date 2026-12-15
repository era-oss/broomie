use super::*;

pub(super) fn render_hardware_health(
    theme: &BroomieTheme,
    lang: Language,
    hw: &HardwareHealthSnapshot,
) -> El {
    let k = &theme.kit;
    let mut hw_col = col().w_full().gap(10.0);

    if let Some(bat) = &hw.battery {
        let mut bat_box = col()
            .key("monitor-hardware-battery")
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(kv_row(
                theme,
                tr(lang, "gui.monitor.battery"),
                &bat.detail,
                false,
            ));

        if bat.present {
            if let Some(pct) = bat.percent {
                bat_box = bat_box.child(
                    Progress::new(Some((pct / 100.0).clamp(0.0, 1.0)))
                        .label(format!(
                            "{}: {pct:.0}%{}",
                            tr(lang, "monitor.bat_label"),
                            if bat.charging {
                                format!(" ({})", tr(lang, "monitor.charging_short"))
                            } else {
                                String::new()
                            }
                        ))
                        .show_value()
                        .build(k),
                );
            }
            let meta = format!(
                "{}: {}  •  {}: {}",
                tr(lang, "monitor.cap_short"),
                bat.max_capacity_percent
                    .map(|c| format!("{c:.1}%"))
                    .unwrap_or_else(|| "—".to_string()),
                tr(lang, "monitor.cyc_short"),
                bat.cycle_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "—".to_string())
            );
            bat_box = bat_box.child(text(meta).font(k.ty.small).color(k.c.text_muted));
        }
        hw_col = hw_col.child(bat_box);
    } else {
        hw_col = hw_col.child(
            text(tr(lang, "monitor.no_battery"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    if hw.smart_disks.is_empty() {
        hw_col = hw_col.child(
            text(tr(lang, "monitor.no_smart_disks"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, disk) in hw.smart_disks.iter().enumerate() {
            hw_col = hw_col.child(render_smart_disk_row(theme, lang, i, disk));
        }
    }

    // Bluetooth Device Batteries
    let mut bt_col = col()
        .key("monitor-bluetooth-batteries")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .child(
            text(tr(lang, "bluetooth.batteries_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        );
    if hw.bluetooth_batteries.is_empty() {
        bt_col = bt_col.child(
            text(tr(lang, "bluetooth.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (bi, bt) in hw.bluetooth_batteries.iter().enumerate() {
            let pct_lbl = bt
                .battery_percent
                .map(|p| format!("{p}%"))
                .unwrap_or_else(|| "—".to_string());
            let charging_lbl = if bt.charging == Some(true) {
                format!(" ({})", tr(lang, "monitor.charging_short"))
            } else {
                String::new()
            };
            bt_col = bt_col.child(
                kv_row(
                    theme,
                    &format!("{} ({})", bt.name, bt.kind),
                    format!("{pct_lbl}{charging_lbl}"),
                    false,
                )
                .key(format!("monitor-bt-battery-{bi}")),
            );
        }
    }
    hw_col = hw_col.child(bt_col);

    section_card(
        theme,
        "monitor-hardware-health",
        tr(lang, "monitor.hw_section"),
        Some(tr(lang, "monitor.smart_section").to_string()),
        None,
        None,
        vec![],
        hw_col,
    )
}

fn render_smart_disk_row(
    theme: &BroomieTheme,
    lang: Language,
    idx: usize,
    disk: &DiskSmartHealth,
) -> El {
    let k = &theme.kit;
    let temp = disk
        .temperature_celsius
        .map(|t| format!("{t:.0}°C"))
        .unwrap_or_else(|| "—".to_string());
    let (health_txt, role) = match disk.healthy {
        Some(true) => (tr(lang, "gui.monitor.smart_healthy"), k.c.success),
        Some(false) => (tr(lang, "monitor.smart_failing"), k.c.danger),
        None => (tr(lang, "monitor.smart_unknown"), k.c.warning),
    };
    let wear = disk
        .wear_percent_used
        .map(|w| format!("{w}% {}", tr(lang, "monitor.smart_wear")))
        .unwrap_or_else(|| "—".to_string());
    let poh = disk
        .power_on_hours
        .map(|h| format!("{h}h {}", tr(lang, "monitor.poh_short")))
        .unwrap_or_else(|| "—".to_string());
    let tbw = disk
        .data_units_written_tb
        .map(|tb| format!("{tb:.1} TB {}", tr(lang, "monitor.tbw_short")))
        .unwrap_or_else(|| "—".to_string());

    col()
        .key(format!("monitor-smart-disk-{idx}"))
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(el().grow(1.0).child(kv_row(
                    theme,
                    &disk.device,
                    format!(
                        "{} • {} • {temp}",
                        disk.model
                            .as_deref()
                            .unwrap_or(tr(lang, "gui.monitor.storage_fallback")),
                        disk.detail,
                    ),
                    false,
                )))
                .child(status_pill(
                    theme,
                    health_txt,
                    role.fg,
                    role.bg,
                    role.border,
                )),
        )
        .child(
            text(format!(
                "{}: {wear}  •  {temp}  •  {poh}  •  {tbw}",
                tr(lang, "monitor.smart_label")
            ))
            .font(k.ty.mono)
            .color(k.c.text_muted),
        )
}

pub(super) fn render_predictive_smart_section<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    reports: &[SmartPredictiveReport],
    trends: &[SmartTrendDelta],
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SamplePredictiveSmart);
        })
        .build(k)
        .key("monitor-predictive-smart-refresh-btn");

    let mut cards_col = col().w_full().gap(8.0);
    for (idx, rep) in reports.iter().enumerate() {
        let trend =
            crate::state::recovery::match_smart_trend_for_report(rep, idx, reports.len(), trends);
        let (grade_lbl, grade_role) = match rep.grade {
            SmartHealthGrade::Healthy => (tr(lang, "smart.healthy"), k.c.success),
            SmartHealthGrade::Warning => (tr(lang, "smart.warning"), k.c.warning),
            SmartHealthGrade::Failing => (tr(lang, "smart.failing"), k.c.danger),
            SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), k.c.info),
        };
        let proto_lbl = match rep.protocol {
            SmartProtocol::Nvme => "NVMe",
            SmartProtocol::Sata => "SATA",
            SmartProtocol::Sas => "SAS",
            SmartProtocol::Unknown => "Unknown",
        };

        let mut header_row = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(format!("{} ({})", rep.device_id, rep.model))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            )
            .child(neutral_badge(theme, proto_lbl))
            .child(
                status_pill(
                    theme,
                    grade_lbl,
                    grade_role.fg,
                    grade_role.bg,
                    grade_role.border,
                )
                .key(format!("monitor-smart-grade-{idx}")),
            );
        if let Some(temp) = rep.temperature_c {
            header_row = header_row.child(neutral_badge(theme, format!("{temp}°C")));
        }
        if let Some(wear) = rep.wear_percent {
            header_row = header_row.child(neutral_badge(
                theme,
                format!("{wear}% {}", tr(lang, "monitor.smart_wear")),
            ));
        }
        if let Some(tr_delta) = trend
            && tr_delta.worsening
        {
            header_row = header_row.child(
                status_pill(
                    theme,
                    &tr_delta.summary,
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                )
                .key(format!("monitor-smart-trend-{idx}")),
            );
        }

        let mut card_col = col()
            .key(format!("monitor-predictive-smart-card-{idx}"))
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(
                1.0,
                if rep.grade == SmartHealthGrade::Failing {
                    k.c.danger.border
                } else {
                    k.c.border_muted
                },
            )
            .child(header_row);

        let has_ata = rep.protocol == SmartProtocol::Sata
            || rep.protocol == SmartProtocol::Sas
            || rep.reallocated_sectors.is_some()
            || rep.reported_uncorrect.is_some()
            || rep.command_timeouts.is_some()
            || rep.pending_sectors.is_some()
            || rep.uncorrectable_sectors.is_some();
        if has_ata {
            let fmt_opt = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "—".into());
            card_col = card_col.child(
                text(format!(
                    "ATA Backblaze Sectors — ID5 Realloc: {} • ID187 Uncorr: {} • ID188 Timeout: {} • ID197 Pending: {} • ID198 Offline: {}",
                    fmt_opt(rep.reallocated_sectors),
                    fmt_opt(rep.reported_uncorrect),
                    fmt_opt(rep.command_timeouts),
                    fmt_opt(rep.pending_sectors),
                    fmt_opt(rep.uncorrectable_sectors),
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap(),
            );
        }

        let has_nvme = rep.protocol == SmartProtocol::Nvme
            || rep.nvme_available_spare.is_some()
            || rep.nvme_media_errors.is_some()
            || rep.nvme_critical_warning.is_some();
        if has_nvme {
            let spare = rep
                .nvme_available_spare
                .map(|s| format!("{s}%"))
                .unwrap_or_else(|| "—".into());
            let media = rep
                .nvme_media_errors
                .map(|m| m.to_string())
                .unwrap_or_else(|| "—".into());
            let crit = rep
                .nvme_critical_warning
                .map(|c| format!("0x{c:02x}"))
                .unwrap_or_else(|| "—".into());
            card_col = card_col.child(
                text(format!(
                    "NVMe Health — Available Spare: {spare} • Media Errors: {media} • Critical Warning: {crit}"
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap(),
            );
        }

        if let Some(tr_delta) = trend
            && !tr_delta.worsening
        {
            card_col = card_col.child(
                text(&tr_delta.summary)
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        }

        if !rep.reasons.is_empty() {
            card_col = card_col.child(
                text(rep.reasons.join(" • "))
                    .font(k.ty.small)
                    .color(if rep.grade == SmartHealthGrade::Failing {
                        k.c.danger.fg
                    } else {
                        k.c.warning.fg
                    })
                    .wrap(),
            );
        }

        if rep.recommend_image_first {
            card_col = card_col.child(
                row().w_full().gap(8.0).center_y().child(
                    Button::new(tr(lang, "smart.image_first_cta"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoverySubTab(RecoverySubTab::Imaging));
                            dispatch(s, tx, GuiAction::Navigate(GuiSection::Recovery));
                        })
                        .build(k)
                        .key(format!("monitor-smart-image-first-{idx}")),
                ),
            );
        }

        cards_col = cards_col.child(card_col);
    }

    section_card(
        theme,
        "monitor-predictive-smart-section",
        tr(lang, "smart.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        cards_col,
    )
}

fn render_psi_row(theme: &BroomieTheme, label: &str, psi: &PsiResourceMetrics) -> El {
    let k = &theme.kit;
    let some_10 = psi.some.as_ref().map_or(0.0, |m| m.avg10);
    let full_10 = psi.full.as_ref().map_or(0.0, |m| m.avg10);
    let some_txt = psi
        .some
        .as_ref()
        .map(|m| format!("some {:.1}%/{:.1}%/{:.1}%", m.avg10, m.avg60, m.avg300))
        .unwrap_or_else(|| "some —".to_string());
    let full_txt = psi
        .full
        .as_ref()
        .map(|m| format!("full {:.1}%/{:.1}%/{:.1}%", m.avg10, m.avg60, m.avg300))
        .unwrap_or_else(|| "full —".to_string());
    col().w_full().gap(4.0).child(
        Progress::new(Some((some_10.max(full_10) / 100.0).clamp(0.0, 1.0)))
            .label(format!("{label}: {some_txt} • {full_txt}"))
            .show_value()
            .build(k),
    )
}

pub(super) fn render_deep_sensors_section<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    snap: Option<&DeepSensorsSnapshot>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDeepSensors);
        })
        .build(k)
        .key("monitor-sensors-refresh-btn");

    let mut body = col().w_full().gap(10.0);
    if let Some(ds) = snap {
        if let Some(apple) = &ds.apple_silicon {
            let mut acol = col()
                .key("monitor-sensors-apple-silicon")
                .w_full()
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    text(tr(lang, "telemetry.sensors.apple_silicon"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                );
            if let Some(soc) = &apple.soc_model {
                acol = acol.child(kv_row(theme, "SoC", soc, false));
            }
            let fmt_w = |v: Option<f32>| {
                v.map(|w| format!("{w:.1}W"))
                    .unwrap_or_else(|| "—".to_string())
            };
            let fmt_c = |v: Option<f32>| {
                v.map(|c| format!("{c:.1}°C"))
                    .unwrap_or_else(|| "—".to_string())
            };
            acol = acol.child(kv_row(
                theme,
                tr(lang, "monitor.sensors.power_label"),
                format!(
                    "{} / {} / {} / {}",
                    fmt_w(apple.cpu_power_watts),
                    fmt_w(apple.gpu_power_watts),
                    fmt_w(apple.ane_power_watts),
                    fmt_w(apple.package_power_watts)
                ),
                true,
            ));
            acol = acol.child(kv_row(
                theme,
                tr(lang, "monitor.sensors.thermals_label"),
                format!(
                    "{} / {} / {}",
                    fmt_c(apple.cpu_temp_celsius),
                    fmt_c(apple.gpu_temp_celsius),
                    fmt_c(apple.nvme_temp_celsius)
                ),
                true,
            ));
            if apple.memory_pressure_level.is_some() || apple.memory_free_percent.is_some() {
                acol = acol.child(kv_row(
                    theme,
                    tr(lang, "monitor.sensors.mem_pressure"),
                    tr_fmt(
                        lang,
                        "monitor.sensors.mem_pressure_val",
                        &[
                            (
                                "level",
                                apple
                                    .memory_pressure_level
                                    .as_deref()
                                    .unwrap_or(tr(lang, "monitor.smart_unknown")),
                            ),
                            (
                                "free",
                                &apple
                                    .memory_free_percent
                                    .map(|p| format!("{p:.1}%"))
                                    .unwrap_or_else(|| "—".to_string()),
                            ),
                        ],
                    ),
                    true,
                ));
            }
            body = body.child(acol);
        }

        if let Some(psi) = &ds.linux_psi {
            let mut pcol = col()
                .key("monitor-sensors-linux-psi")
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    text(tr(lang, "telemetry.sensors.linux_psi"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                );
            if let Some(cpu) = &psi.cpu {
                pcol = pcol.child(render_psi_row(theme, "CPU PSI", cpu));
            }
            if let Some(io) = &psi.io {
                pcol = pcol.child(render_psi_row(theme, "I/O PSI", io));
            }
            if let Some(mem) = &psi.memory {
                pcol = pcol.child(render_psi_row(theme, "Memory PSI", mem));
            }
            body = body.child(pcol);
        }

        // Cooling Fans, Thermal Throttling Pressure & Fanless Hint
        let (throttle_key, throttle_fg, throttle_bg, throttle_border) = match ds.thermal_throttle {
            ThermalThrottleState::Nominal => (
                "monitor.throttle.nominal",
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            ),
            ThermalThrottleState::Fair => (
                "monitor.throttle.fair",
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ),
            ThermalThrottleState::Serious => (
                "monitor.throttle.serious",
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            ),
            ThermalThrottleState::Critical => (
                "monitor.throttle.critical",
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            ),
            ThermalThrottleState::Unknown => (
                "monitor.throttle.unknown",
                k.c.text_muted,
                k.c.layer_02,
                k.c.border_weak,
            ),
        };
        let mut fcol = col()
            .key("monitor-sensors-fans-thermals")
            .w_full()
            .padding(8.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(tr(lang, "monitor.fans_title"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base),
                    )
                    .child(spacer())
                    .child(
                        status_pill(
                            theme,
                            tr(lang, throttle_key),
                            throttle_fg,
                            throttle_bg,
                            throttle_border,
                        )
                        .key("monitor-thermal-throttle-badge"),
                    ),
            );
        if ds.fans.is_empty() {
            if ds.fanless_hint {
                fcol = fcol.child(
                    status_pill(
                        theme,
                        tr(lang, "monitor.fanless_hint"),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )
                    .key("monitor-sensors-fanless-hint"),
                );
            } else {
                fcol = fcol.child(
                    text(tr(lang, "monitor.fans_empty"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                );
            }
        } else {
            for (fi, fan) in ds.fans.iter().enumerate() {
                let pct_frac = fan
                    .percent
                    .map(|p| (p / 100.0).clamp(0.0, 1.0))
                    .or_else(|| {
                        fan.max_rpm
                            .filter(|&m| m > 0)
                            .map(|m| (fan.rpm as f32 / m as f32).clamp(0.0, 1.0))
                    });
                let target_txt = fan
                    .target_rpm
                    .map(|t| format!(" • target {t} RPM"))
                    .unwrap_or_default();
                let pct_txt = fan
                    .percent
                    .map(|p| format!(" ({p:.0}%)"))
                    .unwrap_or_default();
                fcol = fcol.child(
                    col()
                        .key(format!("fan-sensor-{fi}"))
                        .w_full()
                        .gap(3.0)
                        .child(
                            Progress::new(pct_frac)
                                .label(format!(
                                    "{}: {} RPM{}{}",
                                    fan.label, fan.rpm, pct_txt, target_txt
                                ))
                                .show_value()
                                .build(k),
                        ),
                );
            }
        }
        body = body.child(fcol);

        let mut gcol = col()
            .key("monitor-sensors-gpu-vram")
            .w_full()
            .padding(8.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                text(tr(lang, "telemetry.sensors.gpu_vram"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
        if ds.gpus.is_empty() && ds.process_gpu_usage.is_empty() {
            gcol = gcol.child(
                text(tr(lang, "monitor.sensors.no_gpu"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (gi, gpu) in ds.gpus.iter().enumerate() {
                let vram_frac = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                    (Some(used), Some(total)) if total > 0 => {
                        Some((used as f32 / total as f32).clamp(0.0, 1.0))
                    }
                    _ => gpu.busy_percent.map(|b| (b / 100.0).clamp(0.0, 1.0)),
                };
                let vram_label = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                    (Some(u), Some(t)) => format!(
                        "VRAM {} / {}",
                        format_bytes_localized(lang, u),
                        format_bytes_localized(lang, t)
                    ),
                    (Some(u), None) => format!("VRAM {}", format_bytes_localized(lang, u)),
                    _ => "VRAM —".to_string(),
                };
                let busy_txt = gpu
                    .busy_percent
                    .map(|b| {
                        tr_fmt(
                            lang,
                            "gui_m.monitor.gpu_busy",
                            &[("pct", &format!("{b:.0}"))],
                        )
                    })
                    .unwrap_or_else(|| tr(lang, "gui_m.monitor.gpu_busy_na").to_string());
                let temp_txt = gpu
                    .temp_celsius
                    .map(|c| format!("{c:.0}°C"))
                    .unwrap_or_else(|| "—".to_string());
                let mut extras: Vec<String> = Vec::new();
                if let Some(p) = gpu.fan_percent {
                    extras.push(format!("Fan {p}%"));
                } else if let Some(rpm) = gpu.fan_rpm {
                    extras.push(format!("Fan {rpm} RPM"));
                }
                if let Some(clk) = gpu.core_clock_mhz {
                    extras.push(format!("Core {clk} MHz"));
                }
                if let Some(mclk) = gpu.mem_clock_mhz {
                    extras.push(format!("Mem {mclk} MHz"));
                }
                if let Some(w) = gpu.power_watts {
                    extras.push(format!("{w:.1}W"));
                }
                let extras_suffix = if extras.is_empty() {
                    String::new()
                } else {
                    format!(" • {}", extras.join(" • "))
                };
                gcol = gcol.child(
                    col()
                        .key(format!("gpu-device-{gi}"))
                        .w_full()
                        .gap(3.0)
                        .child(
                        Progress::new(vram_frac)
                            .label(format!(
                                "{} ({}) • {vram_label} • {busy_txt} • {temp_txt}{extras_suffix}",
                                gpu.card, gpu.vendor
                            ))
                            .show_value()
                            .build(k),
                    ),
                );
            }
            for (pi, pg) in ds.process_gpu_usage.iter().take(10).enumerate() {
                gcol = gcol.child(
                    row()
                        .key(format!("gpu-proc-{pi}"))
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(format!("PID {}", pg.pid))
                                .font(k.ty.mono)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(&pg.process_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(theme, format!("{}/{}", pg.driver, pg.engine)))
                        .child(spacer())
                        .child(
                            text(format!(
                                "VRAM {} • GTT {}",
                                format_bytes_localized(lang, pg.vram_bytes),
                                format_bytes_localized(lang, pg.gtt_bytes)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                        ),
                );
            }
        }
        body = body.child(gcol);

        let mut npu_col = col()
            .key("monitor-sensors-npu")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                text(tr(lang, "npu.title"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
        if let Some(npu) = &ds.npu
            && npu.available
        {
            if let Some(v) = &npu.vendor {
                npu_col = npu_col.child(kv_row(theme, tr(lang, "npu.vendor"), v, false));
            }
            if let Some(m) = &npu.model {
                npu_col = npu_col.child(kv_row(theme, tr(lang, "npu.model"), m, false));
            }
            if let Some(drv) = &npu.driver {
                npu_col = npu_col.child(kv_row(theme, tr(lang, "npu.driver"), drv, true));
            }
            if let Some(pct) = npu.utilization_percent {
                npu_col = npu_col.child(
                    Progress::new(Some((pct / 100.0).clamp(0.0, 1.0)))
                        .label(format!("{}: {pct:.1}%", tr(lang, "npu.utilization")))
                        .show_value()
                        .build(k),
                );
            }
            if let Some(watts) = npu.power_watts {
                npu_col = npu_col.child(kv_row(
                    theme,
                    tr(lang, "npu.power"),
                    format!("{watts:.2} W"),
                    true,
                ));
            }
            if let Some(mem) = npu.memory_used_bytes {
                npu_col = npu_col.child(kv_row(
                    theme,
                    tr(lang, "npu.memory"),
                    format_bytes_localized(lang, mem),
                    true,
                ));
            }
            if let Some(note) = &npu.note {
                npu_col = npu_col.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
            }
        } else {
            npu_col = npu_col.child(
                text(tr(lang, "npu.unavailable"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        }
        body = body.child(npu_col);
    } else {
        body = body.child(empty_state(
            theme,
            "monitor-sensors-empty",
            tr(lang, "telemetry.sensors.title"),
            tr(lang, "monitor.sensors.empty_desc"),
        ));
    }

    section_card(
        theme,
        "monitor-sensors-section",
        tr(lang, "telemetry.sensors.title"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(crate) fn render_disk_forecast_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ForecastDiskExhaustion);
        })
        .build(k)
        .key("monitor-forecast-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    let Some(report) = &state.disk_forecast else {
        body = body.child(
            text(tr(lang, "gui_m.forecast.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
        return section_card(
            theme,
            "monitor-disk-forecast-card",
            tr(lang, "gui_m.forecast.title"),
            Some(tr(lang, "gui_m.forecast.subtitle").to_string()),
            Some(k.c.info.fg),
            None,
            vec![refresh_btn],
            body,
        );
    };

    if let (Some(mount), Some(days)) = (&report.soonest_exhaustion_mount, report.min_days_remaining)
    {
        let tone = if days <= 7.0 { k.c.danger } else { k.c.warning };
        body = body.child(callout_banner(
            theme,
            "monitor-forecast-soonest",
            tr(lang, "gui_m.forecast.title"),
            tr_fmt(
                lang,
                "gui_m.forecast.soonest",
                &[("mount", mount), ("days", &format_decimal(lang, days, 1))],
            ),
            tone.fg,
            tone.bg,
            tone.border,
            Vec::new(),
        ));
    }

    let fallback_reclaim_bytes = state
        .smart_care_report
        .as_ref()
        .map(|r| r.safe_reclaimable_bytes)
        .or_else(|| state.scan_summary.as_ref().map(|s| s.total_bytes))
        .unwrap_or(0);

    for (vidx, vol) in report.volumes.iter().take(4).enumerate() {
        let conf_lbl = match vol.confidence {
            ForecastConfidence::High => tr(lang, "gui_m.forecast.conf_high"),
            ForecastConfidence::Medium => tr(lang, "gui_m.forecast.conf_medium"),
            ForecastConfidence::Low => tr(lang, "gui_m.forecast.conf_low"),
        };
        let conf_tone = match vol.confidence {
            ForecastConfidence::High => k.c.success,
            ForecastConfidence::Medium => k.c.info,
            ForecastConfidence::Low => k.c.warning,
        };
        let eta_lbl = vol
            .days_remaining
            .filter(|d| d.is_finite())
            .map(|d| {
                tr_fmt(
                    lang,
                    "gui_m.forecast.eta_days",
                    &[("days", &format_decimal(lang, d, 1))],
                )
            })
            .unwrap_or_else(|| tr(lang, "gui_m.forecast.stable").to_string());
        let rate_str = if vol.daily_growth_bytes >= 0.0 {
            format!(
                "+{}/d",
                format_bytes_localized(lang, vol.daily_growth_bytes.round() as u64)
            )
        } else {
            format!(
                "-{}/d",
                format_bytes_localized(lang, (-vol.daily_growth_bytes).round() as u64)
            )
        };

        let mut vcol = col()
            .key(format!("monitor-forecast-vol-{vidx}"))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        text(&vol.mount_point)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base),
                    )
                    .child(status_pill(
                        theme,
                        conf_lbl,
                        conf_tone.fg,
                        conf_tone.bg,
                        conf_tone.border,
                    ))
                    .child(neutral_badge(theme, eta_lbl))
                    .child(spacer())
                    .child(
                        text(format!(
                            "{rate_str} • {} {}",
                            format_bytes_localized(lang, vol.free_bytes),
                            tr(lang, "monitor.free_short"),
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted),
                    ),
            );

        let buy_est = vol.buy_days_reclaim_estimate.clone().or_else(|| {
            (fallback_reclaim_bytes > 0).then(|| vol.estimate_buy_days(fallback_reclaim_bytes))
        });
        if let Some(est) = buy_est
            && let Some(extra) = est.extra_days_gained
            && extra > 0.0
        {
            vcol = vcol.child(
                text(tr_fmt(
                    lang,
                    "gui_m.forecast.buy_days",
                    &[
                        ("days", &format_decimal(lang, extra, 1)),
                        (
                            "bytes",
                            &format_bytes_localized(lang, est.candidate_reclaim_bytes),
                        ),
                    ],
                ))
                .font(k.ty.small)
                .color(k.c.success.fg)
                .wrap(),
            );
        }

        if !vol.top_culprits.is_empty() {
            vcol = vcol.child(
                text(tr(lang, "gui_m.forecast.culprits"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
            for (cidx, c) in vol.top_culprits.iter().take(3).enumerate() {
                let share = c
                    .share_of_growth_percent
                    .map(|s| format!(" ({s:.0}%)"))
                    .unwrap_or_default();
                vcol = vcol.child(
                    kv_row(
                        theme,
                        &c.dir_path,
                        format!(
                            "{} • +{}/d{share}",
                            c.category,
                            format_bytes_localized(
                                lang,
                                c.daily_growth_bytes.max(0.0).round() as u64,
                            ),
                        ),
                        true,
                    )
                    .key(format!("forecast-culprit-{vidx}-{cidx}")),
                );
            }
        }
        body = body.child(vcol);
    }

    section_card(
        theme,
        "monitor-disk-forecast-card",
        tr(lang, "gui_m.forecast.title"),
        Some(tr(lang, "gui_m.forecast.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(crate) fn render_storage_pools_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectStoragePools);
        })
        .build(k)
        .key("monitor-pools-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    let Some(report) = &state.pool_health else {
        body = body.child(
            text(tr(lang, "gui_m.pools.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
        return section_card(
            theme,
            "monitor-storage-pools-card",
            tr(lang, "gui_m.pools.title"),
            Some(tr(lang, "gui_m.pools.subtitle").to_string()),
            Some(k.c.info.fg),
            None,
            vec![refresh_btn],
            body,
        );
    };

    if report.pools.is_empty() {
        body = body.child(
            text(tr(lang, "gui_m.pools.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    for (pidx, pool) in report.pools.iter().enumerate() {
        let cap_pct = if pool.total_bytes > 0 {
            (pool.used_bytes as f64 / pool.total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let status_tone = match pool.status {
            PoolStatus::Online => k.c.success,
            PoolStatus::Degraded | PoolStatus::Unknown => k.c.warning,
            PoolStatus::Faulted | PoolStatus::Offline | PoolStatus::Unavailable => k.c.danger,
        };
        let scrub_lbl = if pool.scrub_in_progress {
            tr(lang, "gui_m.pools.scrub_active").to_string()
        } else if let Some(days) = pool.scrub_age_days {
            tr_fmt(
                lang,
                "gui_m.pools.scrub_days",
                &[("days", &format_decimal(lang, days, 0))],
            )
        } else {
            "—".to_string()
        };

        let mut pcol = col()
            .key(format!("monitor-pool-{pidx}"))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        text(&pool.name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base),
                    )
                    .child(neutral_badge(theme, pool.kind.as_str()))
                    .child(status_pill(
                        theme,
                        pool.status.as_str(),
                        status_tone.fg,
                        status_tone.bg,
                        status_tone.border,
                    ))
                    .child(spacer())
                    .child(
                        text(format!(
                            "{:.1}% ({} / {}) • {scrub_lbl}",
                            cap_pct,
                            format_bytes_localized(lang, pool.used_bytes),
                            format_bytes_localized(lang, pool.total_bytes),
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted),
                    ),
            );
        if pool.total_errors() > 0 {
            pcol = pcol.child(
                text(format!(
                    "R:{} W:{} C:{}",
                    pool.read_errors, pool.write_errors, pool.checksum_errors
                ))
                .font(k.ty.small)
                .color(k.c.warning.fg),
            );
        }
        for warn in &pool.warnings {
            pcol = pcol.child(text(warn).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        body = body.child(pcol);
    }

    if let Some(arc) = &report.zfs_arc {
        body = body.child(kv_row(
            theme,
            tr(lang, "gui_m.pools.arc_label"),
            tr_fmt(
                lang,
                "gui_m.pools.arc_stats",
                &[
                    ("hit", &format_decimal(lang, arc.hit_ratio_percent, 1)),
                    ("size", &format_bytes_localized(lang, arc.size_bytes)),
                ],
            ),
            true,
        ));
    }

    if !report.retention_advisories.is_empty() {
        body = body.child(
            text(tr(lang, "gui_m.pools.advisories"))
                .font(k.ty.small_medium)
                .color(k.c.info.fg),
        );
        for (aidx, adv) in report.retention_advisories.iter().enumerate() {
            body = body.child(
                kv_row(
                    theme,
                    &adv.pool_name,
                    format!(
                        "{} snaps • {} — {}",
                        adv.snapshot_count, adv.recommended_policy, adv.summary
                    ),
                    true,
                )
                .key(format!("pool-advisory-{aidx}")),
            );
        }
    }

    for note in report.notes.iter().take(3) {
        body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
    }

    section_card(
        theme,
        "monitor-storage-pools-card",
        tr(lang, "gui_m.pools.title"),
        Some(tr(lang, "gui_m.pools.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}
