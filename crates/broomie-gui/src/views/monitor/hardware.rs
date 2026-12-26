use std::borrow::Cow;
use std::collections::HashSet;

use broomie_core::monitor::{
    DiskSmartHealth, SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartStoryReport,
    SmartTrendDelta, ThermalThrottleState, build_smart_story_report,
};
use broomie_core::recovery::SurfaceLatencyBucket;
use broomie_i18n::{format_decimal, format_number, tr, tr_fmt};
use rune::{Align, Color, El, Tx, col, el, row, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, Table, TableColumn, TableStyle, TextInput,
};

use super::*;
use crate::components::filter_bar::{FilterSegmentOption, filter_segment_track};
use crate::components::inspector::{
    InteractiveRow, MetricTile, MetricTileSize, apply_card_surface, callout_banner, empty_state,
    kv_row, labeled_progress_bar, neutral_badge, section_card, status_pill,
};
use crate::state::{
    FilePickTarget, GuiNavContext, GuiSection, GuiSubViewTarget, HardwareSubTab, RecoverySubTab,
    RmaExportFormat, format_bytes_localized,
};

pub(super) fn render_hardware_subview<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut root = col()
        .key("monitor-hardware-root")
        .w_full()
        .min_w(0.0)
        .gap(12.0);
    if let Some(res) = state.resources.as_ref()
        && let Some(spec_strip) =
            super::overview::render_system_spec_strip(theme, lang, res, "monitor-hw-spec")
    {
        root = root.child(spec_strip);
    }
    root = root
        .child(render_summary_strip(state, theme, lang))
        .child(render_camera_mic_indicator_card(state, theme, lang));

    let tab_opts: Vec<FilterSegmentOption> = HardwareSubTab::ALL
        .iter()
        .map(|&tab| FilterSegmentOption {
            key: format!("monitor-hw-tab-{}", tab.key_slug()),
            label: tr(lang, tab.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.hardware_subtab == tab,
            action: GuiAction::SetHardwareSubTab(tab),
        })
        .collect();
    let subtab_track = filter_segment_track(
        theme,
        "monitor-hw-subtab-track",
        tr(lang, "gui.state.hardware_sensors"),
        tab_opts,
        dispatch,
    );
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDeepSensors);
        })
        .build(k)
        .key("monitor-sensors-refresh-btn");

    root = root.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(subtab_track)
            .child(el().grow(1.0).shrink().min_w(0.0))
            .child(refresh_btn),
    );

    match state.hardware_subtab {
        HardwareSubTab::PowerThermals => {
            root = root.child(render_power_thermals_tab(
                state,
                theme,
                lang,
                reduced_motion,
                dispatch,
            ));
        }
        HardwareSubTab::GpuNpu => {
            root = root.child(render_gpu_npu_tab(host, state, theme, lang, dispatch));
        }
        HardwareSubTab::StorageSmart => {
            root = root
                .child(render_storage_smart_tab(state, theme, lang, dispatch))
                .child(render_disk_forecast_section(state, theme, lang, dispatch))
                .child(render_storage_pools_section(state, theme, lang, dispatch));
        }
    }

    root
}

fn render_camera_mic_indicator_card(state: &GuiState, theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if let Some(media) = &state.camera_mic
        && !media.active_accesses.is_empty()
    {
        for (idx, item) in media.active_accesses.iter().take(6).enumerate() {
            let (kind_lbl, tone) = match item.kind {
                broomie_core::monitor::MediaDeviceKind::Camera => {
                    (tr(lang, "monitor.media.camera_active"), k.c.danger)
                }
                broomie_core::monitor::MediaDeviceKind::Microphone => {
                    (tr(lang, "monitor.media.mic_active"), k.c.warning)
                }
            };
            let pid_suffix = item.pid.map(|p| format!(" (PID {p})")).unwrap_or_default();
            body = body.child(
                row()
                    .key(format!("monitor-hw-media-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .child(status_pill(theme, kind_lbl, tone.fg, tone.bg, tone.border))
                    .child(
                        text(format!("{}{pid_suffix}", item.process_name))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(&item.device_label)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
    } else {
        body = body.child(
            text(tr(lang, "monitor.media.idle"))
                .key("monitor-hw-media-idle")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    section_card(
        theme,
        "monitor-hw-camera-mic-card",
        tr(lang, "monitor.media.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_summary_strip(state: &GuiState, theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let hw = state.hardware_health.as_ref();
    let ds = state.deep_sensors.as_ref();
    let res = state.resources.as_ref();

    let (bat_val, bat_detail, bat_accent) = match hw.and_then(|h| h.battery.as_ref()) {
        Some(b) if b.present => {
            let pct = b
                .percent
                .map(|p| format!("{p:.0}%"))
                .unwrap_or_else(|| "—".to_string());
            let mut det_parts: Vec<String> = Vec::new();
            if let Some(pw) = b.power_watts {
                det_parts.push(format!("{pw:+.1} W"));
            }
            if let Some(mins) = b.time_remaining_mins {
                det_parts.push(format_battery_eta(mins));
            }
            if det_parts.is_empty() {
                det_parts.push(if b.charging {
                    tr(lang, "monitor.charging_short").to_string()
                } else {
                    b.detail.clone()
                });
            }
            let bt_count = hw.map_or(0, |h| h.bluetooth_batteries.len());
            if bt_count > 0 {
                det_parts.push(format!("{bt_count} BT"));
            }
            let det = det_parts.join(" · ");
            let accent = if b.percent.is_some_and(|p| p < 20.0 && !b.charging) {
                k.c.warning.fg
            } else {
                k.c.success.fg
            };
            (pct, det, accent)
        }
        _ => (
            "—".to_string(),
            tr(lang, "monitor.no_battery").to_string(),
            k.c.text_muted,
        ),
    };

    let throttle = ds.map(|d| d.thermal_throttle).unwrap_or_default();
    let (throttle_lbl, throttle_color) = thermal_throttle_badge(k, throttle);
    let peak_temp = res
        .and_then(|r| {
            r.cpu_temp_celsius
                .into_iter()
                .chain(r.gpu_temp_celsius)
                .reduce(f32::max)
        })
        .map(|c| format!("{c:.1} °C"))
        .unwrap_or_else(|| "—".to_string());

    let (fan_val, fan_det) = match ds {
        Some(d) if !d.fans.is_empty() => {
            let peak_rpm = d.fans.iter().map(|f| f.rpm).max().unwrap_or(0);
            (
                format!("{peak_rpm} RPM"),
                format!("{} {}", d.fans.len(), tr(lang, "monitor.fans_title")),
            )
        }
        Some(d) if d.fanless_hint => (
            "0 RPM".to_string(),
            tr(lang, "monitor.fanless_hint").to_string(),
        ),
        _ => ("—".to_string(), tr(lang, "monitor.fans_empty").to_string()),
    };

    let total_drives = state
        .predictive_smart_reports
        .len()
        .max(hw.map_or(0, |h| h.smart_disks.len()));
    let bad_drives = state
        .predictive_smart_reports
        .iter()
        .filter(|r| {
            matches!(
                r.grade,
                SmartHealthGrade::Warning | SmartHealthGrade::Failing
            )
        })
        .count()
        + hw.map_or(0, |h| {
            h.smart_disks
                .iter()
                .filter(|d| d.healthy == Some(false))
                .count()
        });
    let (drive_val, drive_det, drive_accent) = if total_drives == 0 {
        (
            "—".to_string(),
            tr(lang, "monitor.no_smart_disks").to_string(),
            k.c.text_muted,
        )
    } else if bad_drives > 0 {
        (
            format!("{total_drives}"),
            tr(lang, "smart.warning").to_string(),
            k.c.danger.fg,
        )
    } else {
        (
            format!("{total_drives}"),
            tr(lang, "smart.healthy").to_string(),
            k.c.success.fg,
        )
    };

    el().key("monitor-hw-summary-strip")
        .w_full()
        .min_w(0.0)
        .auto_fit_columns(165.0)
        .gap(10.0)
        .child(
            MetricTile::new(
                "monitor-hw-summary-battery",
                tr(lang, "monitor.bat_label"),
                bat_val,
            )
            .detail(bat_detail)
            .accent(bat_accent)
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-hw-summary-thermal",
                tr(lang, "monitor.temps"),
                peak_temp,
            )
            .detail(tr(lang, throttle_lbl))
            .accent(throttle_color)
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-hw-summary-fans",
                tr(lang, "monitor.fans_title"),
                fan_val,
            )
            .detail(fan_det)
            .size(MetricTileSize::Compact)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "monitor-hw-summary-drives",
                tr(lang, "monitor.hw_summary.drives"),
                drive_val,
            )
            .detail(drive_det)
            .accent(drive_accent)
            .size(MetricTileSize::Compact)
            .build(theme),
        )
}

fn thermal_throttle_badge(k: &rune_kit::Kit, state: ThermalThrottleState) -> (&'static str, Color) {
    match state {
        ThermalThrottleState::Nominal => ("monitor.throttle.nominal", k.c.success.fg),
        ThermalThrottleState::Fair => ("monitor.throttle.fair", k.c.info.fg),
        ThermalThrottleState::Serious => ("monitor.throttle.serious", k.c.warning.fg),
        ThermalThrottleState::Critical => ("monitor.throttle.critical", k.c.danger.fg),
        ThermalThrottleState::Unknown => ("monitor.throttle.unknown", k.c.text_muted),
    }
}

fn render_power_thermals_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let hw = state.hardware_health.as_ref();
    let ds = state.deep_sensors.as_ref();

    if hw.is_none() && ds.is_none() && state.busy {
        return skeleton_kpi_row(theme, lang, "monitor-hw-skeleton", 3, reduced_motion);
    }

    let mut cards: Vec<El> = Vec::new();

    // Card 1: SoC Power & Thermals
    if let Some(apple) = ds.and_then(|d| d.apple_silicon.as_ref()) {
        let mut soc_body = col().w_full().min_w(0.0).gap(8.0);
        if let Some(model) = &apple.soc_model {
            soc_body = soc_body.child(neutral_badge(theme, model));
        }
        let fmt_w = |w: Option<f32>| {
            w.map(|v| format!("{v:.2} W"))
                .unwrap_or_else(|| "—".to_string())
        };
        soc_body = soc_body.child(
            el().w_full()
                .min_w(0.0)
                .auto_fit_columns(115.0)
                .gap(8.0)
                .child(
                    MetricTile::new(
                        "monitor-soc-pkg-w",
                        tr(lang, "monitor.sensors.power_label"),
                        fmt_w(apple.package_power_watts),
                    )
                    .detail("Package")
                    .size(MetricTileSize::Compact)
                    .build(theme),
                )
                .child(
                    MetricTile::new("monitor-soc-cpu-w", "CPU W", fmt_w(apple.cpu_power_watts))
                        .size(MetricTileSize::Compact)
                        .build(theme),
                )
                .child(
                    MetricTile::new("monitor-soc-gpu-w", "GPU W", fmt_w(apple.gpu_power_watts))
                        .size(MetricTileSize::Compact)
                        .build(theme),
                )
                .child(
                    MetricTile::new("monitor-soc-ane-w", "ANE W", fmt_w(apple.ane_power_watts))
                        .size(MetricTileSize::Compact)
                        .build(theme),
                ),
        );
        let fmt_c = |c: Option<f32>| {
            c.map(|v| format!("{v:.1} °C"))
                .unwrap_or_else(|| "—".to_string())
        };
        soc_body = soc_body
            .child(kv_row(
                theme,
                tr(lang, "monitor.sensors.thermals_label"),
                format!(
                    "CPU {} · GPU {}",
                    fmt_c(apple.cpu_temp_celsius),
                    fmt_c(apple.gpu_temp_celsius)
                ),
                true,
            ))
            .child(kv_row(
                theme,
                "NVMe Temp",
                fmt_c(apple.nvme_temp_celsius),
                true,
            ));
        for tz in apple.thermal_zones.iter().take(6) {
            soc_body = soc_body.child(kv_row(
                theme,
                &tz.label,
                format!("{:.1} °C", tz.celsius),
                true,
            ));
        }
        cards.push(section_card(
            theme,
            "monitor-sensors-apple-silicon",
            tr(lang, "telemetry.sensors.apple_silicon"),
            None,
            Some(theme.chart_palette[0]),
            None,
            vec![],
            soc_body,
        ));
    }

    // Card 2: Fans & Pressure (PSI / macOS Memory Pressure)
    let mut fans_psi_body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(d) = ds {
        let (throttle_key, throttle_fg) = thermal_throttle_badge(k, d.thermal_throttle);
        let throttle_pill = status_pill(
            theme,
            tr(lang, throttle_key),
            throttle_fg,
            k.c.layer_02,
            k.c.border_weak,
        )
        .key("monitor-thermal-throttle-badge");
        fans_psi_body = fans_psi_body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "monitor.fans_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(throttle_pill),
        );
        if d.fans.is_empty() {
            if d.fanless_hint {
                fans_psi_body = fans_psi_body.child(callout_banner(
                    theme,
                    "monitor-sensors-fanless-hint",
                    tr(lang, "monitor.fans_title"),
                    tr(lang, "monitor.fanless_hint"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                    Vec::new(),
                ));
            } else {
                fans_psi_body = fans_psi_body.child(
                    text(tr(lang, "monitor.fans_empty"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                );
            }
        } else {
            for (fi, fan) in d.fans.iter().take(6).enumerate() {
                let frac = fan
                    .percent
                    .map(|p| (p / 100.0).clamp(0.0, 1.0))
                    .or_else(|| {
                        fan.max_rpm
                            .filter(|&m| m > 0)
                            .map(|m| (fan.rpm as f32 / m as f32).clamp(0.0, 1.0))
                    });
                fans_psi_body = fans_psi_body.child(labeled_progress_bar(
                    theme,
                    &format!("fan-sensor-{fi}"),
                    &fan.label,
                    format!("{} RPM", fan.rpm),
                    frac,
                    Some(theme.chart_palette[2]),
                ));
            }
        }
        if let Some(apple) = &d.apple_silicon
            && (apple.memory_pressure_level.is_some() || apple.memory_free_percent.is_some())
        {
            let lvl = apple
                .memory_pressure_level
                .as_deref()
                .unwrap_or(tr(lang, "monitor.smart_unknown"));
            let free = apple.memory_free_percent.unwrap_or(100.0).clamp(0.0, 100.0);
            fans_psi_body = fans_psi_body.child(labeled_progress_bar(
                theme,
                "monitor-macos-mem-pressure",
                tr(lang, "monitor.sensors.mem_pressure"),
                tr_fmt(
                    lang,
                    "monitor.sensors.mem_pressure_val",
                    &[("level", lvl), ("pct", &format!("{free:.1}"))],
                ),
                Some(((100.0_f32 - free) / 100.0).clamp(0.0, 1.0)),
                Some(theme.chart_palette[1]),
            ));
        }
        if let Some(psi) = &d.linux_psi {
            let mut psi_col = col()
                .key("monitor-sensors-linux-psi")
                .w_full()
                .min_w(0.0)
                .gap(6.0);
            for (idx, (label, metric)) in [
                ("CPU PSI", &psi.cpu),
                ("I/O PSI", &psi.io),
                ("Memory PSI", &psi.memory),
            ]
            .into_iter()
            .enumerate()
            {
                let avg10 = metric
                    .as_ref()
                    .and_then(|m| m.some.as_ref())
                    .map(|s| s.avg10);
                let avg60 = metric
                    .as_ref()
                    .and_then(|m| m.some.as_ref())
                    .map(|s| s.avg60);
                let readout = match (avg10, avg60) {
                    (Some(a10), Some(a60)) => format!("{a10:.1}% · {a60:.1}%"),
                    _ => "—".to_string(),
                };
                psi_col = psi_col.child(labeled_progress_bar(
                    theme,
                    &format!("monitor-psi-bar-{idx}"),
                    label,
                    readout,
                    avg10.map(|v| (v / 100.0).clamp(0.0, 1.0)),
                    Some(theme.chart_palette[3]),
                ));
            }
            fans_psi_body = fans_psi_body.child(psi_col);
        }
        if let Some(comp) = state
            .resources
            .as_ref()
            .and_then(|r| r.memory_composition.as_ref())
            && (comp.page_ins_per_sec.is_some() || comp.swap_ins_per_sec.is_some())
        {
            fans_psi_body = fans_psi_body.child(kv_row(
                theme,
                tr(lang, "monitor.paging_rates"),
                format!(
                    "{:.0}/{:.0}/s · sw {:.0}/{:.0}/s",
                    comp.page_ins_per_sec.unwrap_or(0.0),
                    comp.page_outs_per_sec.unwrap_or(0.0),
                    comp.swap_ins_per_sec.unwrap_or(0.0),
                    comp.swap_outs_per_sec.unwrap_or(0.0),
                ),
                true,
            ));
        }
    } else {
        fans_psi_body = fans_psi_body.child(
            text(tr(lang, "monitor.sensors.empty_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }
    cards.push(section_card(
        theme,
        "monitor-sensors-fans-thermals",
        tr(lang, "telemetry.sensors.linux_psi"),
        None,
        Some(theme.chart_palette[2]),
        None,
        vec![],
        fans_psi_body,
    ));

    // Card 3: Battery & Bluetooth
    let mut bat_body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(bat) = hw.and_then(|h| h.battery.as_ref())
        && bat.present
    {
        let pct_str = bat
            .percent
            .map(|p| format!("{p:.0}%"))
            .unwrap_or_else(|| "—".to_string());
        let charge_suffix = if bat.charging {
            format!(" ({})", tr(lang, "monitor.charging_short"))
        } else {
            String::new()
        };
        let mut bat_summary = col()
            .key("monitor-hardware-battery")
            .w_full()
            .min_w(0.0)
            .gap(6.0);
        if let Some(pct) = bat.percent {
            bat_summary = bat_summary.child(labeled_progress_bar(
                theme,
                "monitor-hw-battery-bar",
                tr(lang, "monitor.bat_label"),
                format!("{pct_str}{charge_suffix}"),
                Some((pct / 100.0).clamp(0.0, 1.0)),
                Some(if pct < 20.0 && !bat.charging {
                    k.c.warning.fg
                } else {
                    k.c.success.fg
                }),
            ));
        }
        bat_summary = bat_summary
            .child(kv_row(
                theme,
                tr(lang, "monitor.bat_label"),
                format!("{pct_str}{charge_suffix}"),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.monitor.battery"),
                &bat.detail,
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.cap_short"),
                bat.max_capacity_percent
                    .map(|c| format!("{c:.1}%"))
                    .unwrap_or_else(|| "—".to_string()),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "monitor.cyc_short"),
                bat.cycle_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                true,
            ));
        if let Some(pw) = bat.power_watts {
            bat_summary = bat_summary.child(kv_row(
                theme,
                tr(lang, "monitor.bat_power_rate"),
                format!("{pw:+.1} W"),
                true,
            ));
        }
        if let Some(mins) = bat.time_remaining_mins {
            bat_summary = bat_summary.child(kv_row(
                theme,
                tr(lang, "monitor.bat_time_remaining"),
                format_battery_eta(mins),
                true,
            ));
        }
        if let Some(ad_w) = bat.adapter_watts {
            bat_summary = bat_summary.child(kv_row(
                theme,
                tr(lang, "monitor.bat_adapter_watts"),
                format!("{ad_w} W"),
                true,
            ));
        }
        if let Some(tc) = bat.temp_celsius {
            bat_summary = bat_summary.child(kv_row(
                theme,
                tr(lang, "monitor.bat_temp"),
                format!("{tc:.1} °C"),
                true,
            ));
        }
        bat_body = bat_body.child(bat_summary);
    } else {
        bat_body = bat_body.child(
            text(tr(lang, "monitor.no_battery"))
                .key("monitor-hardware-battery")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    let mut bt_col = col()
        .key("monitor-bluetooth-batteries")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            text(tr(lang, "bluetooth.batteries_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        );
    let bt_devices = hw.map(|h| h.bluetooth_batteries.as_slice()).unwrap_or(&[]);
    if bt_devices.is_empty() {
        bt_col = bt_col.child(
            text(tr(lang, "bluetooth.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (bi, dev) in bt_devices.iter().enumerate() {
            let pct_label = dev
                .battery_percent
                .map(|p| format!("{p}%"))
                .unwrap_or_else(|| "—".to_string());
            let charging_label = if dev.charging == Some(true) {
                format!(" ({})", tr(lang, "monitor.charging_short"))
            } else {
                String::new()
            };
            bt_col = bt_col.child(
                row()
                    .key(format!("monitor-bt-battery-{bi}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(&dev.name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(neutral_badge(theme, &dev.kind))
                    .child(
                        text(format!("{pct_label}{charging_label}"))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted),
                    ),
            );
        }
    }
    bat_body = bat_body.child(bt_col);

    cards.push(section_card(
        theme,
        "monitor-hardware-health",
        tr(lang, "monitor.hw_section"),
        None,
        Some(k.c.success.fg),
        None,
        vec![],
        bat_body,
    ));

    cards.push(render_energy_culprits_card(state, theme, lang, dispatch));
    cards.push(render_sleep_blockers_card(state, theme, lang, dispatch));

    let mut grid = el()
        .key("monitor-sensors-section")
        .w_full()
        .min_w(0.0)
        .auto_fit_columns(270.0)
        .gap(12.0);
    for c in cards {
        grid = grid.child(c);
    }
    grid
}

fn format_battery_eta(mins: u32) -> String {
    let h = mins / 60;
    let m = mins % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else {
        format!("{m}m")
    }
}

fn render_sleep_blockers_card<S: GuiHost>(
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
            dispatch(s, tx, GuiAction::RefreshSleepBlockers);
        })
        .build(k)
        .key("monitor-sleep-blockers-refresh");

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if state.sleep_blockers.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-sleep-blockers-empty",
            tr(lang, "monitor.sleep_blockers.title"),
            tr(lang, "monitor.sleep_blockers.empty"),
        ));
    } else {
        for (idx, blocker) in state.sleep_blockers.iter().take(12).enumerate() {
            let pid_opt = blocker.pid;
            let mut top_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(&blocker.process_name)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(60.0),
                )
                .child(neutral_badge(theme, &blocker.assertion_type));
            if let Some(dur) = blocker.duration_secs {
                top_row = top_row.child(
                    text(format_elapsed_secs_localized(lang, dur))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted),
                );
            }
            let row_body = col().w_full().min_w(0.0).gap(2.0).child(top_row).child(
                text(&blocker.reason)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
            let item = InteractiveRow::new(
                format!("monitor-sleep-blocker-{idx}"),
                blocker.process_name.clone(),
                row_body,
            );
            let built = if let Some(pid) = pid_opt {
                item.trailing(neutral_badge(theme, format!("PID {pid}")))
                    .build_clickable(theme, GuiAction::SelectMonitorProcess(Some(pid)), dispatch)
            } else {
                item.build(theme)
            };
            body = body.child(built);
        }
    }

    section_card(
        theme,
        "monitor-sleep-blockers-card",
        tr(lang, "monitor.sleep_blockers.title"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_gpu_npu_tab<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let ds = state.deep_sensors.as_ref();
    let mut col_root = col().w_full().min_w(0.0).gap(12.0);

    // GPU Devices & Processes
    let mut gpu_body = col().w_full().min_w(0.0).gap(10.0);
    let gpus = ds.map(|d| d.gpus.as_slice()).unwrap_or(&[]);
    let gpu_procs = ds.map(|d| d.process_gpu_usage.as_slice()).unwrap_or(&[]);

    if gpus.is_empty() && gpu_procs.is_empty() {
        gpu_body = gpu_body.child(empty_state(
            theme,
            "monitor-gpu-empty",
            tr(lang, "telemetry.sensors.gpu_vram"),
            tr(lang, "monitor.sensors.no_gpu"),
        ));
    } else {
        for (gi, gpu) in gpus.iter().enumerate() {
            let mut dev_col = col().w_full().min_w(0.0).gap(8.0);
            let mut specs: Vec<String> = Vec::new();
            if let Some(t) = gpu.temp_celsius {
                specs.push(format!("{t:.1} °C"));
            }
            if let Some(w) = gpu.power_watts {
                specs.push(format!("{w:.1} W"));
            }
            if let Some(clk) = gpu.core_clock_mhz {
                specs.push(format!("{clk} MHz"));
            }
            if let Some(rpm) = gpu.fan_rpm {
                specs.push(format!("{rpm} RPM"));
            }

            dev_col = dev_col.child(
                text(format!("{} · {}", gpu.vendor, gpu.card))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );
            if !specs.is_empty() {
                dev_col = dev_col.child(
                    text(specs.join(" · "))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }

            if let (Some(used), Some(total)) = (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                let frac = safe_fraction(used as f64, total.max(1) as f64);
                dev_col = dev_col.child(labeled_progress_bar(
                    theme,
                    &format!("gpu-vram-bar-{gi}"),
                    "VRAM",
                    format!(
                        "{} / {}",
                        format_bytes_localized(lang, used),
                        format_bytes_localized(lang, total)
                    ),
                    Some(frac),
                    Some(theme.chart_palette[0]),
                ));
            }
            let busy_readout = gpu
                .busy_percent
                .map(|b| {
                    tr_fmt(
                        lang,
                        "gui_m.monitor.gpu_busy",
                        &[("pct", &format!("{b:.1}"))],
                    )
                })
                .unwrap_or_else(|| tr(lang, "gui_m.monitor.gpu_busy_na").to_string());
            dev_col = dev_col.child(labeled_progress_bar(
                theme,
                &format!("gpu-busy-bar-{gi}"),
                tr(lang, "monitor.gpu_engine_busy"),
                busy_readout,
                gpu.busy_percent.map(|b| (b / 100.0).clamp(0.0, 1.0)),
                Some(theme.chart_palette[2]),
            ));

            gpu_body = gpu_body.child(
                apply_card_surface(dev_col.padding(12.0), theme, k.radius.sm)
                    .key(format!("gpu-device-{gi}")),
            );
        }

        if !gpu_procs.is_empty() {
            let version = state.deep_sensors_version;
            let procs_arc: std::sync::Arc<Vec<broomie_core::monitor::ProcessGpuUsage>> = {
                let mut guard = state
                    .widgets
                    .gpu_procs_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((cached_ver, cached)) = guard.as_ref()
                    && *cached_ver == version
                {
                    std::sync::Arc::clone(cached)
                } else {
                    let next = std::sync::Arc::new(gpu_procs.to_vec());
                    *guard = Some((version, std::sync::Arc::clone(&next)));
                    next
                }
            };
            let len_p = procs_arc.clone();
            let id_p = procs_arc.clone();
            let cell_p = procs_arc.clone();
            let theme_cell = crate::app::clone_theme_arc(theme);

            let table = Table::new(
                |s: &S| &s.gui().widgets.gpu_procs_table,
                |s: &mut S| &mut s.gui_mut().widgets.gpu_procs_table,
                move |_| len_p.len(),
                move |_, i| {
                    id_p.get(i)
                        .map(|p| Cow::Owned(p.pid.to_string()))
                        .unwrap_or(Cow::Borrowed(""))
                },
            )
            .column(
                TableColumn::new("process", tr(lang, "monitor.col_process"))
                    .flex(2.0)
                    .min(130.0),
            )
            .column(
                TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                    .width(64.0)
                    .min(54.0)
                    .align(Align::End),
            )
            .column(
                TableColumn::new("driver", tr(lang, "monitor.col_driver"))
                    .width(110.0)
                    .min(90.0),
            )
            .column(
                TableColumn::new("vram", tr(lang, "monitor.col_vram"))
                    .width(86.0)
                    .min(72.0)
                    .align(Align::End),
            )
            .column(
                TableColumn::new("gtt", tr(lang, "monitor.col_gtt"))
                    .width(86.0)
                    .min(72.0)
                    .align(Align::End),
            )
            .style(TableStyle {
                row_height: 34.0,
                ..TableStyle::from_kit(k)
            })
            .scroll_wide(true)
            .scroll_bar(true)
            .cell(move |s: &S, i, col_id| {
                let lang = s.gui().active_lang();
                let Some(gp) = cell_p.get(i) else {
                    return Cell::text("");
                };
                match col_id {
                    "process" => Cell::el(
                        text(&gp.process_name)
                            .key(format!("gpu-proc-{i}"))
                            .font(theme_cell.kit.ty.small_medium)
                            .color(theme_cell.kit.c.text_base)
                            .truncate(),
                    ),
                    "pid" => Cell::text(gp.pid.to_string()).muted().mono(),
                    "driver" => Cell::text(format!("{}/{}", gp.driver, gp.engine)).muted(),
                    "vram" => Cell::text(format_bytes_localized(lang, gp.vram_bytes)).mono(),
                    _ => Cell::text(format_bytes_localized(lang, gp.gtt_bytes))
                        .muted()
                        .mono(),
                }
            })
            .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
                if let Ok(pid) = row_id.parse::<u32>() {
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                }
            })
            .build(host, k);

            let table_h = (gpu_procs.len() as f32 * 34.0 + 38.0).clamp(150.0, 320.0);
            gpu_body = gpu_body.child(
                el().w_full()
                    .min_w(0.0)
                    .h(table_h)
                    .radius(k.radius.sm)
                    .border(1.0, k.c.border_weak)
                    .child(table.h_full()),
            );
        }
    }

    col_root = col_root.child(section_card(
        theme,
        "monitor-sensors-gpu-vram",
        tr(lang, "telemetry.sensors.gpu_vram"),
        None,
        Some(theme.chart_palette[0]),
        None,
        vec![],
        gpu_body,
    ));

    // NPU / ANE Card
    let mut npu_col = col().w_full().min_w(0.0).gap(8.0);
    if let Some(npu) = ds.and_then(|d| d.npu.as_ref())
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
            npu_col = npu_col.child(labeled_progress_bar(
                theme,
                "monitor-npu-util-bar",
                tr(lang, "npu.utilization"),
                format!("{pct:.1}%"),
                Some((pct / 100.0).clamp(0.0, 1.0)),
                Some(theme.chart_palette[3]),
            ));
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
                .color(k.c.text_muted),
        );
    }

    col_root.child(section_card(
        theme,
        "monitor-sensors-npu",
        tr(lang, "npu.title"),
        None,
        Some(theme.chart_palette[3]),
        None,
        vec![],
        npu_col,
    ))
}

struct UnifiedDrive<'a> {
    idx: usize,
    device_id: String,
    smart_disk: Option<&'a DiskSmartHealth>,
    predictive: Option<&'a SmartPredictiveReport>,
    trend: Option<&'a SmartTrendDelta>,
    story: Option<SmartStoryReport>,
}

fn render_storage_smart_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let smart_disks = state
        .hardware_health
        .as_ref()
        .map(|h| h.smart_disks.as_slice())
        .unwrap_or(&[]);
    let reports = &state.predictive_smart_reports;
    let trends = &state.predictive_smart_trends;

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SamplePredictiveSmart);
        })
        .build(k)
        .key("monitor-predictive-smart-refresh-btn");
    let trim_btn = Button::new(tr(lang, "smart_story.trim_check_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: false,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("monitor-smart-trim-btn");
    let bench_btn = Button::new(tr(lang, "smart_story.run_bench_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: true,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("monitor-smart-bench-btn");
    let rma_btn = Button::new(tr(lang, "rma.export_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::RmaBundleSaveFile),
            );
        })
        .build(k)
        .key("monitor-smart-rma-btn");
    let history_btn = Button::new(tr(lang, "monitor.smart.history_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::QuerySmartHistory { device_id: None });
        })
        .build(k)
        .key("monitor-smart-history-btn");

    let mut seen: HashSet<String> = HashSet::new();
    let mut drives: Vec<UnifiedDrive<'_>> = Vec::new();
    for (idx, disk) in smart_disks.iter().enumerate() {
        seen.insert(disk.device.clone());
        let pred_idx = reports.iter().position(|r| r.device_id == disk.device);
        let pred = pred_idx.map(|pi| &reports[pi]);
        let trend = pred_idx.and_then(|pi| trends.get(pi));
        let story = state
            .smart_stories
            .iter()
            .find(|s| s.device_id == disk.device)
            .cloned()
            .or_else(|| pred.map(build_smart_story_report));
        drives.push(UnifiedDrive {
            idx,
            device_id: disk.device.clone(),
            smart_disk: Some(disk),
            predictive: pred,
            trend,
            story,
        });
    }
    for (pi, rep) in reports.iter().enumerate() {
        if seen.contains(&rep.device_id) {
            continue;
        }
        seen.insert(rep.device_id.clone());
        let idx = drives.len();
        let story = state
            .smart_stories
            .iter()
            .find(|s| s.device_id == rep.device_id)
            .cloned()
            .or_else(|| Some(build_smart_story_report(rep)));
        drives.push(UnifiedDrive {
            idx,
            device_id: rep.device_id.clone(),
            smart_disk: None,
            predictive: Some(rep),
            trend: trends.get(pi),
            story,
        });
    }

    let mut body = col()
        .key("monitor-predictive-smart-section")
        .w_full()
        .min_w(0.0)
        .gap(10.0);

    let mut rma_fmt_row = row()
        .key("disk-rma-format-row")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "rma.export_btn"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for fmt_opt in RmaExportFormat::ALL {
        let active = state.rma_export_format == fmt_opt;
        rma_fmt_row = rma_fmt_row.child(
            Button::new(fmt_opt.label())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRmaExportFormat(fmt_opt));
                })
                .build(k)
                .key(format!("disk-rma-fmt-{}", fmt_opt.extension())),
        );
    }
    rma_fmt_row = rma_fmt_row.child(history_btn);
    body = body.child(rma_fmt_row);
    body = body.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                el().w(240.0).shrink().min_w(0.0).child(
                    TextInput::new(&state.v14_edits.surface_scan_source)
                        .placeholder(tr(lang, "monitor.smart.surface_placeholder"))
                        .label(tr(lang, "monitor.smart.surface_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.surface_scan_source)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.surface_scan_source.text.clone();
                            dispatch(s, tx, GuiAction::SetSurfaceScanSourceDraft(val));
                        })
                        .build(k)
                        .key("monitor-smart-surface-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "monitor.smart.surface_scan_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let draft = s
                            .gui()
                            .v14_edits
                            .surface_scan_source
                            .text
                            .trim()
                            .to_string();
                        let fallback = s
                            .gui()
                            .hardware_health
                            .as_ref()
                            .and_then(|h| h.smart_disks.first())
                            .map(|d| d.device.clone())
                            .unwrap_or_else(|| "/dev/nvme0n1".to_string());
                        let source_path = std::path::PathBuf::from(if draft.is_empty() {
                            fallback
                        } else {
                            draft
                        });
                        dispatch(s, tx, GuiAction::RunSmartSurfaceScan { source_path });
                    })
                    .build(k)
                    .key("monitor-smart-surface-scan-btn"),
            ),
    );
    if let Some((out_path, dev_cnt)) = state.last_rma_bundle.as_deref() {
        let rma = tr_fmt(
            lang,
            "rma.export_done",
            &[("path", &out_path.display().to_string())],
        );
        body = body.child(
            status_pill(
                theme,
                broomie_i18n::tr_plural_fmt(
                    lang,
                    "gui_p.disk.drives_parens",
                    *dev_cnt,
                    &[("rma", &rma)],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("disk-rma-exported-pill"),
        );
    }

    if drives.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-smart-empty",
            tr(lang, "smart.title"),
            tr(lang, "monitor.no_smart_disks"),
        ));
    } else {
        for drv in drives {
            let idx = drv.idx;
            let title_model = drv
                .smart_disk
                .and_then(|d| d.model.clone())
                .or_else(|| drv.predictive.map(|p| p.model.clone()))
                .unwrap_or_else(|| tr(lang, "gui.monitor.storage_fallback").to_string());

            let (grade_lbl, grade_tone) = if let Some(rep) = drv.predictive {
                match rep.grade {
                    SmartHealthGrade::Healthy => (tr(lang, "smart.healthy"), k.c.success),
                    SmartHealthGrade::Warning => (tr(lang, "smart.warning"), k.c.warning),
                    SmartHealthGrade::Failing => (tr(lang, "smart.failing"), k.c.danger),
                    SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), k.c.info),
                }
            } else {
                match drv.smart_disk.and_then(|d| d.healthy) {
                    Some(true) => (tr(lang, "gui.monitor.smart_healthy"), k.c.success),
                    Some(false) => (tr(lang, "monitor.smart_failing"), k.c.danger),
                    None => (tr(lang, "monitor.smart_unknown"), k.c.warning),
                }
            };

            let mut hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(format!("{} ({title_model})", drv.device_id))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                );
            if let Some(rep) = drv.predictive {
                let proto_lbl = match rep.protocol {
                    SmartProtocol::Nvme => "NVMe",
                    SmartProtocol::Sata => "SATA",
                    SmartProtocol::Sas => "SAS",
                    SmartProtocol::Unknown => "SMART",
                };
                hdr = hdr.child(neutral_badge(theme, proto_lbl));
            }
            hdr = hdr.child(
                status_pill(
                    theme,
                    grade_lbl,
                    grade_tone.fg,
                    grade_tone.bg,
                    grade_tone.border,
                )
                .key(format!("monitor-smart-grade-{idx}")),
            );

            let mut card_col = col()
                .key(format!("monitor-smart-disk-{idx}"))
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(hdr);

            let wear = drv
                .predictive
                .and_then(|p| p.wear_percent)
                .or_else(|| drv.smart_disk.and_then(|d| d.wear_percent_used));
            if let Some(w) = wear {
                card_col = card_col.child(labeled_progress_bar(
                    theme,
                    &format!("monitor-smart-wear-bar-{idx}"),
                    tr(lang, "monitor.smart_wear"),
                    format!("{w}%"),
                    Some((w as f32 / 100.0).clamp(0.0, 1.0)),
                    Some(if w >= 85 {
                        k.c.danger.fg
                    } else if w >= 60 {
                        k.c.warning.fg
                    } else {
                        k.c.success.fg
                    }),
                ));
            }

            let temp_str = drv
                .predictive
                .and_then(|p| p.temperature_c.map(|t| format!("{t} °C")))
                .or_else(|| {
                    drv.smart_disk
                        .and_then(|d| d.temperature_celsius.map(|t| format!("{t:.0} °C")))
                })
                .unwrap_or_else(|| "—".to_string());
            let poh_str = drv
                .predictive
                .and_then(|p| p.power_on_hours)
                .or_else(|| drv.smart_disk.and_then(|d| d.power_on_hours))
                .map(|h| format!("{h}h {}", tr(lang, "monitor.poh_short")))
                .unwrap_or_else(|| "—".to_string());
            let tbw_str = drv
                .predictive
                .and_then(|p| p.data_units_written_tb)
                .or_else(|| drv.smart_disk.and_then(|d| d.data_units_written_tb))
                .map(|tb| format!("{tb:.1} TB {}", tr(lang, "monitor.tbw_short")))
                .unwrap_or_else(|| "—".to_string());

            card_col = card_col.child(kv_row(
                theme,
                tr(lang, "monitor.smart_label"),
                format!("{temp_str} · {poh_str} · {tbw_str}"),
                true,
            ));

            if let Some(d) = drv.smart_disk
                && !d.detail.trim().is_empty()
            {
                card_col = card_col.child(
                    text(&d.detail)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            }

            if let Some(rep) = drv.predictive {
                let mut pred_col = col()
                    .key(format!("monitor-predictive-smart-card-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(4.0);
                if let Some(trend) = drv.trend {
                    let trend_color = if trend.worsening {
                        k.c.danger.fg
                    } else {
                        k.c.text_muted
                    };
                    pred_col = pred_col.child(
                        text(&trend.summary)
                            .key(format!("monitor-smart-trend-{idx}"))
                            .font(k.ty.small)
                            .color(trend_color)
                            .wrap(),
                    );
                }
                for rsn in &rep.reasons {
                    pred_col = pred_col.child(
                        text(format!("• {rsn}"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap(),
                    );
                }
                if rep.recommend_image_first {
                    pred_col = pred_col.child(
                        Button::new(tr(lang, "smart.image_first_cta"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::navigate_with_context(
                                        GuiSection::Recovery,
                                        GuiNavContext::default()
                                            .with_subview(GuiSubViewTarget::Recovery(
                                                RecoverySubTab::Imaging,
                                            ))
                                            .with_evacuation(),
                                    ),
                                );
                            })
                            .build(k)
                            .key(format!("monitor-smart-image-first-{idx}")),
                    );
                }
                card_col = card_col.child(pred_col);
            }

            if let Some(story) = drv.story {
                let lifetime_label = story
                    .estimated_lifetime_left_days
                    .map(|days| {
                        broomie_i18n::tr_plural_fmt(
                            lang,
                            "gui_p.disk.lifetime_days",
                            usize::try_from(days).unwrap_or(usize::MAX),
                            &[],
                        )
                    })
                    .unwrap_or_else(|| story.estimated_lifetime_label.clone());
                card_col = card_col.child(kv_row(
                    theme,
                    tr(lang, "smart_story.title"),
                    format!("{} ({lifetime_label})", story.summary_story),
                    false,
                ));
                for attr in story.attributes.iter().take(4) {
                    card_col = card_col.child(kv_row(
                        theme,
                        &attr.name,
                        format!("{} — {}", attr.raw_value, attr.plain_english_meaning),
                        false,
                    ));
                }
            }

            let mut matched_bench = false;
            if let Some(bench) = state.ssd_benchmark_report.as_deref()
                && bench.device_id == drv.device_id
            {
                matched_bench = true;
                card_col = append_ssd_benchmark_rows(card_col, theme, lang, bench);
            }

            if let Some(vel) = state
                .smart_degradation_velocities
                .iter()
                .find(|v| v.device_id == drv.device_id)
            {
                let wear_rate = vel
                    .wear_velocity_pct_per_30d
                    .map(|r| format!("{r:.2}"))
                    .unwrap_or_else(|| "0.00".to_string());
                let eta_str = vel
                    .estimated_remaining_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "—".to_string());
                card_col = card_col.child(kv_row(
                    theme,
                    tr(lang, "monitor.smart.velocity_label"),
                    tr_fmt(
                        lang,
                        "monitor.smart.velocity_fmt",
                        &[
                            ("samples", &vel.sample_count.to_string()),
                            ("days", &format!("{:.0}", vel.span_days)),
                            ("wear_rate", &wear_rate),
                            ("eta", &eta_str),
                        ],
                    ),
                    false,
                ));
            }

            if let Some(ext) = state
                .smart_extended_diagnostics
                .iter()
                .find(|e| e.device_id == drv.device_id)
            {
                card_col = card_col.child(kv_row(
                    theme,
                    tr(lang, "monitor.smart.extended_label"),
                    tr_fmt(
                        lang,
                        "monitor.smart.extended_fmt",
                        &[
                            ("errors", &ext.error_log.total_errors.to_string()),
                            ("tests", &ext.self_test_log.len().to_string()),
                        ],
                    ),
                    false,
                ));
                if let Some(ref bridge) = ext.usb_bridge
                    && bridge.detected
                {
                    card_col = card_col.child(
                        text(tr_fmt(
                            lang,
                            "monitor.smart.usb_bridge_hint",
                            &[(
                                "flag",
                                bridge.remediation_flag.as_deref().unwrap_or("-d sat"),
                            )],
                        ))
                        .font(k.ty.small)
                        .color(k.c.warning.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    );
                }
            }

            body = body.child(apply_card_surface(
                card_col.padding(12.0),
                theme,
                k.radius.sm,
            ));
            let _ = matched_bench;
        }
    }

    if let Some(surf) = state.smart_surface_scan_report.as_deref() {
        let mut heat_row = row()
            .key("monitor-smart-surface-heatmap-strip")
            .w_full()
            .min_w(0.0)
            .gap(2.0)
            .flex_wrap()
            .shrink();
        for (bidx, bin) in surf.bins.iter().take(64).enumerate() {
            let color = match bin.bucket {
                SurfaceLatencyBucket::Healthy => k.c.success.fg,
                SurfaceLatencyBucket::Moderate => k.c.info.fg,
                SurfaceLatencyBucket::SlowWeak => k.c.warning.fg,
                SurfaceLatencyBucket::Critical => k.c.danger.fg,
            };
            heat_row = heat_row.child(
                el().key(format!("surface-bin-{bidx}"))
                    .w(8.0)
                    .h(14.0)
                    .radius(2.0)
                    .fill(color),
            );
        }
        body = body.child(apply_card_surface(
            col()
                .key("monitor-smart-surface-scan-card")
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .padding(12.0)
                .child(
                    text(tr(lang, "monitor.smart.surface_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr_fmt(
                        lang,
                        "monitor.smart.surface_summary",
                        &[
                            ("scanned", &format_bytes_localized(lang, surf.scanned_bytes)),
                            ("total", &format_bytes_localized(lang, surf.source_bytes)),
                            ("max_ms", &format!("{:.1}", surf.max_latency_ms)),
                            ("p95_ms", &format!("{:.1}", surf.p95_latency_ms)),
                            ("pauses", &surf.thermal_pauses.to_string()),
                        ],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                )
                .child(
                    text(tr_fmt(
                        lang,
                        "monitor.smart.surface_buckets",
                        &[
                            ("healthy", &surf.healthy_bins.to_string()),
                            ("moderate", &surf.moderate_bins.to_string()),
                            ("slow", &surf.slow_weak_bins.to_string()),
                            ("critical", &surf.critical_bins.to_string()),
                        ],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                )
                .child(heat_row),
            theme,
            k.radius.sm,
        ));
    }

    if let Some(bench) = state.ssd_benchmark_report.as_deref() {
        let already_shown = state
            .hardware_health
            .as_ref()
            .is_some_and(|h| h.smart_disks.iter().any(|d| d.device == bench.device_id))
            || state
                .predictive_smart_reports
                .iter()
                .any(|r| r.device_id == bench.device_id);
        if !already_shown {
            let bench_col = append_ssd_benchmark_rows(
                col()
                    .key("monitor-smart-bench-standalone")
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .child(
                        text(&bench.device_id)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .w_full(),
                    ),
                theme,
                lang,
                bench,
            );
            body = body.child(apply_card_surface(
                bench_col.padding(12.0),
                theme,
                k.radius.sm,
            ));
        }
    }

    section_card(
        theme,
        "monitor-smart-drives-card",
        tr(lang, "smart.title"),
        Some(tr(lang, "monitor.smart_section").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn, trim_btn, bench_btn, rma_btn],
        body,
    )
}

fn render_energy_culprits_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let culprits = state
        .resources
        .as_ref()
        .map(|r| r.process_energy.as_slice())
        .unwrap_or(&[]);
    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if culprits.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-energy-empty",
            tr(lang, "energy.title"),
            tr(lang, "energy.empty"),
        ));
    } else {
        for (i, entry) in culprits.iter().take(6).enumerate() {
            let (tier_lbl, tier_tone) = match entry.impact_tier {
                EnergyImpactTier::VeryHigh => (tr(lang, "energy.tier.very_high"), k.c.danger),
                EnergyImpactTier::High => (tr(lang, "energy.tier.high"), k.c.warning),
                EnergyImpactTier::Moderate => (tr(lang, "energy.tier.moderate"), k.c.info),
                EnergyImpactTier::Low => (tr(lang, "energy.tier.low"), k.c.success),
            };
            let score_txt = tr_fmt(
                lang,
                "energy.score",
                &[("score", &format!("{:.1}", entry.power_score))],
            );
            let wake_txt = tr_fmt(
                lang,
                "energy.wakeups",
                &[("rate", &format!("{:.0}", entry.wakeups_per_sec))],
            );
            let detail_line = format!(
                "{score_txt} · CPU {:.1}% · {wake_txt} · Disk {}",
                entry.cpu_percent,
                format_rate_localized(lang, entry.disk_io_bytes_per_sec),
            );
            let row_body = col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(&entry.name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format!("PID {}", entry.pid))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted),
                        )
                        .child(status_pill(
                            theme,
                            tier_lbl,
                            tier_tone.fg,
                            tier_tone.bg,
                            tier_tone.border,
                        )),
                )
                .child(
                    text(detail_line)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            let pid = entry.pid;
            let row_label = format!("{} (PID {pid})", entry.name);
            let inspect_btn = Button::new(tr(lang, "monitor.inspect_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                })
                .build(k)
                .key(format!("monitor-energy-inspect-{i}"));
            body = body.child(
                InteractiveRow::new(format!("monitor-energy-row-{i}"), row_label, row_body)
                    .selected(state.selected_process_pid == Some(pid))
                    .hover_action(inspect_btn)
                    .build(theme),
            );
        }
    }

    section_card(
        theme,
        "monitor-energy-culprits-card",
        tr(lang, "energy.title"),
        None,
        Some(theme.chart_palette[2]),
        None,
        vec![],
        body,
    )
}

fn append_ssd_benchmark_rows(
    mut card_col: El,
    theme: &BroomieTheme,
    lang: Language,
    bench: &broomie_core::monitor::SsdTrimAndBenchmarkReport,
) -> El {
    let trim_s = match bench.trim_supported {
        Some(true) => tr(lang, "smart_story.trim_supported"),
        Some(false) => tr(lang, "smart_story.trim_unsupported"),
        None => "TRIM ?",
    };
    card_col = card_col.child(kv_row(
        theme,
        tr(lang, "smart_story.trim_supported"),
        format!("{trim_s} — {}", bench.trim_detail),
        false,
    ));
    if let Some(mb_s) = bench.sequential_read_mb_per_sec {
        let write_str = bench
            .sequential_write_mb_per_sec
            .map(|w| {
                tr_fmt(
                    lang,
                    "gui_m.disk.bench_write",
                    &[("rate", &format_decimal(lang, w, 1))],
                )
            })
            .unwrap_or_default();
        card_col = card_col.child(kv_row(
            theme,
            tr(lang, "smart_story.read_speed"),
            tr_fmt(
                lang,
                "gui_m.disk.bench_read",
                &[
                    ("rate", &format_decimal(lang, mb_s, 1)),
                    ("write", &write_str),
                ],
            ),
            true,
        ));
    }
    if let Some(reason) = &bench.benchmark_skipped_reason {
        card_col = card_col.child(kv_row(
            theme,
            tr(lang, "smart_story.bench_skipped"),
            reason,
            false,
        ));
    }
    card_col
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ForecastDiskExhaustion);
        })
        .build(k)
        .key("monitor-forecast-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(10.0);
    let Some(report) = state.disk_forecast.as_deref() else {
        body = body.child(
            text(tr(lang, "gui_m.forecast.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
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

    if let (Some(mount), Some(days)) = (
        report.soonest_exhaustion_mount.as_deref(),
        report.min_days_remaining,
    ) {
        let banner_tone = if days <= 14.0 {
            k.c.danger
        } else {
            k.c.warning
        };
        body = body.child(callout_banner(
            theme,
            "monitor-forecast-banner",
            tr(lang, "gui_m.forecast.title"),
            tr_fmt(
                lang,
                "gui_m.forecast.soonest",
                &[("mount", mount), ("days", &format_decimal(lang, days, 1))],
            ),
            banner_tone.fg,
            banner_tone.bg,
            banner_tone.border,
            Vec::new(),
        ));
    }

    for (vidx, vol) in report.volumes.iter().enumerate() {
        let conf_lbl = match vol.confidence {
            ForecastConfidence::High => tr(lang, "gui_m.forecast.conf_high"),
            ForecastConfidence::Medium => tr(lang, "gui_m.forecast.conf_medium"),
            ForecastConfidence::Low => tr(lang, "gui_m.forecast.conf_low"),
        };
        let (eta_str, eta_tone) = match vol.days_remaining {
            Some(d) => {
                let tone = if d <= 14.0 {
                    k.c.danger
                } else if d <= 45.0 {
                    k.c.warning
                } else {
                    k.c.info
                };
                (
                    tr_fmt(
                        lang,
                        "gui_m.forecast.eta_days",
                        &[("days", &format_decimal(lang, d, 1))],
                    ),
                    tone,
                )
            }
            None => (tr(lang, "gui_m.forecast.stable").to_string(), k.c.success),
        };
        let rate_str = if vol.daily_growth_bytes >= 0.0 {
            format!(
                "+{}/d",
                format_bytes_localized(lang, vol.daily_growth_bytes.round() as u64)
            )
        } else {
            format!(
                "-{}/d",
                format_bytes_localized(lang, vol.daily_growth_bytes.abs().round() as u64)
            )
        };
        let used_frac = if vol.total_bytes > 0 {
            (vol.used_bytes as f64 / vol.total_bytes as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        let mut vcol = col()
            .key(format!("monitor-forecast-vol-{vidx}"))
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(&vol.mount_point)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(neutral_badge(theme, conf_lbl))
                    .child(status_pill(
                        theme,
                        eta_str,
                        eta_tone.fg,
                        eta_tone.bg,
                        eta_tone.border,
                    )),
            )
            .child(labeled_progress_bar(
                theme,
                &format!("monitor-forecast-bar-{vidx}"),
                format!("{} · {rate_str}", tr(lang, "monitor.free_short")),
                format!(
                    "{} / {}",
                    format_bytes_localized(lang, vol.free_bytes),
                    format_bytes_localized(lang, vol.total_bytes)
                ),
                Some(used_frac),
                Some(eta_tone.fg),
            ));

        if let Some(buy) = &vol.buy_days_reclaim_estimate
            && let Some(extra_d) = buy.extra_days_gained
        {
            vcol = vcol.child(
                text(tr_fmt(
                    lang,
                    "gui_m.forecast.buy_days",
                    &[
                        (
                            "bytes",
                            &format_bytes_localized(lang, buy.candidate_reclaim_bytes),
                        ),
                        ("days", &format_decimal(lang, extra_d, 1)),
                    ],
                ))
                .font(k.ty.small_medium)
                .color(k.c.success.fg)
                .wrap(),
            );
        }

        if !vol.top_culprits.is_empty() {
            vcol = vcol.child(
                text(tr(lang, "gui_m.forecast.culprits"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (cidx, c) in vol.top_culprits.iter().take(3).enumerate() {
                let rate_lbl = if c.daily_growth_bytes >= 0.0 {
                    format!(
                        "+{}/d",
                        format_bytes_localized(lang, c.daily_growth_bytes.round() as u64)
                    )
                } else {
                    format_bytes_localized(lang, c.current_bytes)
                };
                vcol = vcol.child(
                    col()
                        .key(format!("forecast-culprit-{vidx}-{cidx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(2.0)
                        .padding(6.0)
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .center_y()
                                .child(
                                    text(&c.dir_path)
                                        .font(theme.ty_mono_path)
                                        .color(k.c.text_base)
                                        .truncate_middle()
                                        .grow(1.0)
                                        .shrink()
                                        .min_w(0.0)
                                        .help_when_truncated(c.dir_path.clone()),
                                )
                                .child(neutral_badge(theme, &c.category)),
                        )
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .center_y()
                                .flex_wrap()
                                .shrink()
                                .child(
                                    text(format!(
                                        "{} · {rate_lbl}",
                                        format_bytes_localized(lang, c.current_bytes)
                                    ))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                                )
                                .child({
                                    let dir_p = std::path::PathBuf::from(&c.dir_path);
                                    Button::new(tr(lang, "gui.deeplink.open_space_lens"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Mini)
                                        .on_press(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::navigate_with_context(
                                                    GuiSection::Disk,
                                                    GuiNavContext::default()
                                                        .with_path(dir_p.clone()),
                                                ),
                                            );
                                        })
                                        .build(k)
                                        .key(format!("forecast-culprit-lens-{vidx}-{cidx}"))
                                })
                                .child({
                                    let dir_p = std::path::PathBuf::from(&c.dir_path);
                                    let cat_lower = c.category.to_ascii_lowercase();
                                    let target_sec = if cat_lower.contains("dev")
                                        || cat_lower.contains("docker")
                                        || cat_lower.contains("ai")
                                        || cat_lower.contains("cargo")
                                        || cat_lower.contains("npm")
                                    {
                                        GuiSection::DevCaches
                                    } else {
                                        GuiSection::Cleaner
                                    };
                                    Button::new(tr(lang, "gui.deeplink.filter_in_cleaner"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Mini)
                                        .on_press(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::navigate_with_context(
                                                    target_sec,
                                                    GuiNavContext::default()
                                                        .with_path(dir_p.clone()),
                                                ),
                                            );
                                        })
                                        .build(k)
                                        .key(format!("forecast-culprit-clean-{vidx}-{cidx}"))
                                }),
                        ),
                );
            }
        }

        body = body.child(apply_card_surface(vcol.padding(10.0), theme, k.radius.sm));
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectStoragePools);
        })
        .build(k)
        .key("monitor-pools-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    let Some(report) = state.pool_health.as_deref() else {
        body = body.child(
            text(tr(lang, "gui_m.pools.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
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
                .color(k.c.text_muted),
        );
    }

    for (pidx, pool) in report.pools.iter().enumerate() {
        let status_tone = match pool.status {
            PoolStatus::Online => k.c.success,
            PoolStatus::Degraded | PoolStatus::Unknown => k.c.warning,
            PoolStatus::Faulted | PoolStatus::Offline | PoolStatus::Unavailable => k.c.danger,
        };
        let scrub_txt = if pool.scrub_in_progress {
            tr(lang, "gui_m.pools.scrub_active").to_string()
        } else if let Some(days) = pool.scrub_age_days {
            tr_fmt(
                lang,
                "gui_m.pools.scrub_days",
                &[("days", &format_decimal(lang, days, 1))],
            )
        } else {
            "—".to_string()
        };
        let used_frac = if pool.total_bytes > 0 {
            (pool.used_bytes as f64 / pool.total_bytes as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        let mut pcol = col()
            .key(format!("monitor-pool-{pidx}"))
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(&pool.name)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(neutral_badge(theme, pool.kind.as_str()))
                    .child(status_pill(
                        theme,
                        pool.status.as_str(),
                        status_tone.fg,
                        status_tone.bg,
                        status_tone.border,
                    )),
            )
            .child(labeled_progress_bar(
                theme,
                &format!("monitor-pool-bar-{pidx}"),
                format!(
                    "{} · {} errors · {scrub_txt}",
                    format_bytes_localized(lang, pool.free_bytes),
                    format_number(lang, pool.total_errors()),
                ),
                format!(
                    "{} / {}",
                    format_bytes_localized(lang, pool.used_bytes),
                    format_bytes_localized(lang, pool.total_bytes)
                ),
                Some(used_frac),
                Some(status_tone.fg),
            ));

        for warn in &pool.warnings {
            pcol = pcol.child(
                text(format!("• {warn}"))
                    .font(k.ty.small)
                    .color(k.c.warning.fg)
                    .wrap(),
            );
        }
        body = body.child(apply_card_surface(pcol.padding(10.0), theme, k.radius.sm));
    }

    if let Some(arc) = &report.zfs_arc {
        let max_str = arc
            .max_bytes
            .map(|m| format_bytes_localized(lang, m))
            .unwrap_or_else(|| "—".to_string());
        body = body.child(kv_row(
            theme,
            tr(lang, "gui_m.pools.arc_label"),
            tr_fmt(
                lang,
                "gui_m.pools.arc_stats",
                &[
                    ("size", &format_bytes_localized(lang, arc.size_bytes)),
                    ("max", &max_str),
                    ("hit", &format_decimal(lang, arc.hit_ratio_percent, 1)),
                ],
            ),
            true,
        ));
    }

    if !report.retention_advisories.is_empty() {
        body = body.child(
            text(tr(lang, "gui_m.pools.advisories"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        );
        for (aidx, adv) in report.retention_advisories.iter().take(6).enumerate() {
            body = body.child(callout_banner(
                theme,
                &format!("pool-advisory-{aidx}"),
                &adv.pool_name,
                &adv.summary,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }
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
