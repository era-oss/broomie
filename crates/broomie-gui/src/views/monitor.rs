//! Live Monitor 2.0 view: unified live status pulse, interactive CPU/Memory/Network
//! `LineChart`s with tabular hover readouts, Compact Per-Core CPU Thermal Equalizer,
//! skeleton loading placeholders, Memory & Swap, Thermals & GPU, Disks & I/O,
//! Hardware S.M.A.R.T. + Battery, Top Processes, and Active Network Processes.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_core::monitor::{
    AlertSeverity, BandwidthCaptureMode, BootPhaseKind, BootProfileReport, DeepSensorsSnapshot,
    DiskSmartHealth, DiskStats, EnergyImpactTier, ForecastConfidence, HardwareHealthSnapshot,
    HealthGrade, NetworkAnomalyKind, PoolStatus, ProcessBandwidthSnapshot, ProcessSocketSummary,
    PsiResourceMetrics, ResourceSnapshot, ServicePortCatalog, SmartHealthGrade,
    SmartPredictiveReport, SmartProtocol, SmartTrendDelta, SystemHealthScore, TriggerActionKind,
    TriggerComparator, TriggerMetric,
};
use broomie_core::{ExplainerKind, Language};
use broomie_i18n::{format_decimal, format_number, tr, tr_fmt, tr_plural_fmt};
use rune::{Align, Color, Cx, El, LoopSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, Progress, ProgressMetrics, SegmentedControl, SortDir,
    Switch, Table, TableColumn, TableStyle, TextInput, glyphs,
};

use crate::components::charts::{
    interactive_sparkline_chart, render_cpu_core_equalizer_interactive,
};
use crate::components::inspector::{
    HubTabItem, apply_card_surface, callout_banner, empty_state, hub_tabs_bar_with_badges, kv_row,
    neutral_badge, section_card, status_pill, unified_empty_state,
};
use crate::components::skeleton::{skeleton_kpi_row, skeleton_table_rows};
use crate::state::{
    FilePickTarget, GuiAction, GuiListKind, GuiSection, GuiState, MonitorSubView, ProcessSort,
    RecoverySubTab, SnapshotExportFormat, SnapshotViewKind, format_boot_phase_kind,
    format_bytes_localized, format_rate_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

static SERVICES_PORT_CATALOG: OnceLock<Option<ServicePortCatalog>> = OnceLock::new();

fn cached_services_catalog() -> Option<&'static ServicePortCatalog> {
    SERVICES_PORT_CATALOG
        .get_or_init(|| ServicePortCatalog::embedded().ok())
        .as_ref()
}

fn localized_health_grade(lang: Language, grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => tr(lang, "gui.dash.health_grade_healthy"),
        HealthGrade::Fair => tr(lang, "gui.dash.health_grade_fair"),
        HealthGrade::Warning => tr(lang, "gui.dash.health_grade_warning"),
        HealthGrade::Critical => tr(lang, "gui.dash.health_grade_critical"),
    }
}

fn sample_time_label(lang: Language, idx: usize, len: usize) -> String {
    if len == 0 || idx + 1 >= len {
        tr(lang, "gui.monitor.now").to_string()
    } else {
        tr_fmt(
            lang,
            "gui_m.monitor.sample_ago_s",
            &[("secs", &((len - 1 - idx) * 2).to_string())],
        )
    }
}

/// Renders the Live System Monitor view organized into 4 focused sub-tabs.
pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();
    let health = state.health_score();
    let controls = render_controls_bar(
        state,
        theme,
        lang,
        health.as_ref(),
        reduced_motion,
        dispatch,
    );

    let proc_count = state
        .resources
        .as_ref()
        .map(|r| r.top_processes.len())
        .unwrap_or(0);
    let smart_alert_count = state
        .predictive_smart_reports
        .iter()
        .filter(|r| {
            matches!(
                r.grade,
                SmartHealthGrade::Warning | SmartHealthGrade::Failing
            )
        })
        .count();
    let net_proc_count = state.process_network.len();

    let sub_tabs: Vec<HubTabItem<'_>> = MonitorSubView::ALL
        .iter()
        .copied()
        .filter(|sv| sv.visible_in(state.ui_mode))
        .map(|sv| {
            let mut item = HubTabItem::new(
                sv.label(lang),
                state.monitor_subview == sv,
                GuiAction::SetMonitorSubView(sv),
            );
            match sv {
                MonitorSubView::Processes if proc_count > 0 => {
                    item = item.badge(proc_count.to_string());
                }
                MonitorSubView::Hardware if smart_alert_count > 0 => {
                    item = item
                        .badge(format!("{smart_alert_count}!"))
                        .badge_color(k.c.danger.fg);
                }
                MonitorSubView::NetworkBoot if net_proc_count > 0 => {
                    item = item.badge(net_proc_count.to_string());
                }
                _ => {}
            }
            item
        })
        .collect();

    let tab_bar = hub_tabs_bar_with_badges(
        theme,
        "monitor-subview-tabs",
        &sub_tabs,
        None,
        reduced_motion,
        dispatch,
    );

    let is_initial_loading =
        state.resources.is_none() && (state.busy || state.active_slot_count > 0);

    let mut root_col = col()
        .key("view-monitor")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(tab_bar)
        .child(controls);

    match state.monitor_subview {
        MonitorSubView::Overview => {
            if let Some(res) = &state.resources {
                root_col = root_col
                    .child(render_summary_strip(theme, lang, res, health.as_ref()))
                    .child(render_charts_row::<S>(state, theme, lang, res))
                    .child(render_compute_memory_thermals::<S>(state, theme, lang, res))
                    .child(render_disks_section(theme, lang, &res.disks))
                    .child(render_disk_forecast_section(state, theme, lang, dispatch));
            } else if is_initial_loading {
                root_col = root_col
                    .child(skeleton_kpi_row(
                        theme,
                        lang,
                        "monitor-skeleton-kpi",
                        4,
                        reduced_motion,
                    ))
                    .child(skeleton_table_rows(
                        theme,
                        lang,
                        "monitor-skeleton-rows",
                        4,
                        reduced_motion,
                    ));
            } else {
                let cta = Button::new(tr(lang, "gui.monitor.refresh_now"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshMonitorNow);
                    })
                    .build(k);
                root_col = root_col.child(unified_empty_state(
                    theme,
                    "monitor-empty",
                    &glyphs::SPARKLE,
                    Some(k.c.info.fg),
                    tr(lang, "nav.section.monitor"),
                    tr(lang, "monitor.no_telemetry"),
                    Some(cta),
                ));
            }
        }
        MonitorSubView::Processes => {
            root_col = root_col.child(render_processes_mode_bar(state, theme, lang, dispatch));
            if state.ui_mode.is_power()
                && (state.triggers_modal_open || !state.trigger_alerts.is_empty())
            {
                root_col = root_col.child(render_triggers_panel(state, theme, lang, dispatch));
            }
            if let Some(exp) = &state.last_explanation {
                root_col = root_col.child(render_explainer_card(theme, lang, exp));
            }
            if state.monitor_apps_view {
                root_col =
                    root_col.child(render_aggregated_apps_section(state, theme, lang, dispatch));
            } else if state.resources.is_some() {
                root_col =
                    root_col.child(render_processes_section(host, state, theme, lang, dispatch));
            } else if is_initial_loading {
                root_col = root_col.child(skeleton_table_rows(
                    theme,
                    lang,
                    "monitor-procs-skeleton",
                    6,
                    reduced_motion,
                ));
            } else {
                let cta = Button::new(tr(lang, "gui.monitor.refresh_now"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshMonitorNow);
                    })
                    .build(k);
                root_col = root_col.child(unified_empty_state(
                    theme,
                    "monitor-empty",
                    &glyphs::SPARKLE,
                    Some(k.c.info.fg),
                    tr(lang, "monitor.processes"),
                    tr(lang, "monitor.no_telemetry"),
                    Some(cta),
                ));
            }
            if state.ui_mode.is_power() {
                root_col =
                    root_col.child(render_file_locksmith_section(state, theme, lang, dispatch));
            }
            root_col = root_col
                .child(render_app_sleep_section(state, theme, lang, dispatch))
                .child(render_bandwidth_section(
                    theme,
                    lang,
                    state.process_bandwidth.as_ref(),
                    dispatch,
                ));
        }
        MonitorSubView::Hardware => {
            if let Some(hw) = &state.hardware_health {
                root_col = root_col.child(render_hardware_health(theme, lang, hw));
            } else if is_initial_loading {
                root_col = root_col.child(skeleton_kpi_row(
                    theme,
                    lang,
                    "monitor-hw-skeleton",
                    3,
                    reduced_motion,
                ));
            }
            if state.ui_mode.is_power() {
                if !state.predictive_smart_reports.is_empty() {
                    root_col = root_col.child(render_predictive_smart_section(
                        theme,
                        lang,
                        &state.predictive_smart_reports,
                        &state.predictive_smart_trends,
                        dispatch,
                    ));
                }
                root_col =
                    root_col.child(render_storage_pools_section(state, theme, lang, dispatch));
                root_col = root_col.child(render_deep_sensors_section(
                    theme,
                    lang,
                    state.deep_sensors.as_ref(),
                    dispatch,
                ));
            } else {
                root_col =
                    root_col.child(render_storage_pools_section(state, theme, lang, dispatch));
            }
        }
        MonitorSubView::NetworkBoot => {
            root_col = root_col
                .child(render_network_anomalies_section(
                    state, theme, lang, dispatch,
                ))
                .child(render_ecmp_traceroute_section(state, theme, lang, dispatch))
                .child(render_prometheus_metrics_section(
                    state, theme, lang, dispatch,
                ))
                .child(crate::views::disk::render_fleet_overview_card(
                    state, theme, dispatch,
                ))
                .child(render_network_time_machine_section(
                    state, theme, lang, dispatch,
                ))
                .child(render_pcap_section(state, theme, lang, dispatch));
            if !state.process_network.is_empty() || state.resources.is_some() {
                root_col = root_col.child(render_network_processes(
                    theme,
                    lang,
                    &state.process_network,
                ));
            } else if is_initial_loading {
                root_col = root_col.child(skeleton_table_rows(
                    theme,
                    lang,
                    "monitor-net-skeleton",
                    4,
                    reduced_motion,
                ));
            }
            root_col = root_col.child(render_boot_profile_section(
                theme,
                lang,
                state.boot_profile.as_ref(),
                dispatch,
            ));
        }
    }

    root_col
}

fn render_controls_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    // Unified Live Status Pill with a single pulsing dot (no duplicate Live badges).
    let live_dot_color = if state.monitor_live {
        k.c.success.fg
    } else {
        k.c.text_faint
    };
    let mut status_dot = el()
        .key("monitor-live-dot")
        .size(7.0, 7.0)
        .radius(3.5)
        .fill(live_dot_color)
        .a11y_hidden();
    if state.monitor_live && !reduced_motion && !theme.is_high_contrast() {
        status_dot = status_dot.looping(LoopSpec::opacity(1.6, 0.0, 0.35, 1.0));
    }
    let live_status_text = if state.monitor_live {
        tr(lang, "gui.monitor.live_2s")
    } else {
        tr(lang, "gui.monitor.paused")
    };
    let live_pill = row()
        .key("monitor-live-pill")
        .role("status")
        .label(live_status_text)
        .h(24.0)
        .px(9.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(if state.monitor_live {
            k.c.success.bg
        } else {
            k.c.layer_02
        })
        .border(
            1.0,
            if state.monitor_live {
                k.c.success.border
            } else {
                k.c.border_muted
            },
        )
        .child(status_dot)
        .child(
            text(live_status_text)
                .font(k.ty.small_medium)
                .color(if state.monitor_live {
                    k.c.success.fg
                } else {
                    k.c.text_muted
                })
                .a11y_hidden(),
        );

    let live_switch = Switch::new(state.monitor_live)
        .label(tr(lang, "gui.monitor.auto_poll"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleMonitorLive);
        })
        .build(k)
        .key("monitor-live-switch");

    let health_label = health
        .map(|h| {
            format!(
                "{} {}/100 ({})",
                tr(lang, "hud.health"),
                h.score,
                localized_health_grade(lang, h.grade)
            )
        })
        .unwrap_or_else(|| format!("{} —", tr(lang, "hud.health")));
    let health_color = health
        .map(|h| theme.health_color(h.grade))
        .unwrap_or(k.c.info.fg);
    let health_pill = status_pill(
        theme,
        health_label,
        health_color,
        k.c.layer_02,
        health_color.alpha(0.45),
    )
    .key("monitor-health");

    let export_svg_btn = Button::new(tr(lang, "gui_m.export.svg_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportViewSnapshot {
                    view: SnapshotViewKind::Monitor,
                    format: SnapshotExportFormat::Svg,
                },
            );
        })
        .build(k)
        .label(tr(lang, "gui_m.export.svg_a11y"))
        .key("monitor-export-svg-btn");

    let export_png_btn = Button::new(tr(lang, "gui_m.export.png_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportViewSnapshot {
                    view: SnapshotViewKind::Monitor,
                    format: SnapshotExportFormat::Png,
                },
            );
        })
        .build(k)
        .label(tr(lang, "gui_m.export.png_a11y"))
        .key("monitor-export-png-btn");

    let mut bar = row()
        .key("monitor-controls")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(live_pill)
        .child(live_switch)
        .child(health_pill)
        .child(export_svg_btn)
        .child(export_png_btn);

    if state.monitor_subview == MonitorSubView::Processes {
        let sort_labels: Vec<&str> = ProcessSort::ALL
            .iter()
            .map(|s| {
                let full = tr(lang, s.i18n_key());
                full.split_once(": ")
                    .or_else(|| full.split_once('：'))
                    .map(|(_, short)| short.trim())
                    .unwrap_or(full)
            })
            .collect();
        let sort_idx = ProcessSort::ALL
            .iter()
            .position(|&s| s == state.process_sort);
        bar = bar.child(spacer()).child(
            SegmentedControl::new(&sort_labels, sort_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&ps) = ProcessSort::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetProcessSort(ps));
                    }
                })
                .build(k)
                .key("monitor-sort-control"),
        );
    }
    apply_card_surface(bar, theme, k.radius.md)
}

fn render_summary_strip(
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
    _health: Option<&SystemHealthScore>,
) -> El {
    let k = &theme.kit;
    let mem_frac = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64);

    let cpu_card = apply_card_surface(
        col()
            .key("monitor-cpu")
            .grow(1.0)
            .min_w(200.0)
            .padding(12.0)
            .gap(6.0)
            .child(
                Progress::new(Some((res.cpu_total_percent / 100.0).clamp(0.0, 1.0)))
                    .label(format!("CPU {:.1}%", res.cpu_total_percent))
                    .show_value()
                    .build(k),
            )
            .child(
                text(format!(
                    "{}: {:.2} / {:.2} / {:.2}",
                    tr(lang, "monitor.load_label"),
                    res.load_avg[0],
                    res.load_avg[1],
                    res.load_avg[2]
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
            ),
        theme,
        k.radius.md,
    );

    let ram_card = apply_card_surface(
        col()
            .key("monitor-ram")
            .grow(1.0)
            .min_w(200.0)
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
                text(format!(
                    "{}: {}",
                    tr(lang, "monitor.avail_short"),
                    format_bytes_localized(lang, res.mem_available_bytes)
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate(),
            ),
        theme,
        k.radius.md,
    );

    row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .child(cpu_card)
        .child(ram_card)
}

fn render_charts_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
) -> El {
    let cpu_len = state.cpu_history.len();
    let cpu_readout = if let Some(idx) = state.monitor_cpu_chart_hover.filter(|&i| i < cpu_len) {
        let val = state.cpu_history[idx];
        format!(
            "{} · CPU {:.1}%",
            sample_time_label(lang, idx, cpu_len),
            val
        )
    } else {
        format!(
            "{}: {:.1}% ({} {})",
            tr(lang, "monitor.cpu_total"),
            res.cpu_total_percent,
            cpu_len,
            tr(lang, "gui.monitor.samples")
        )
    };

    let mem_len = state.mem_history.len();
    let mem_pct = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64) * 100.0;
    let mem_readout = if let Some(idx) = state.monitor_mem_chart_hover.filter(|&i| i < mem_len) {
        let val = state.mem_history[idx];
        format!(
            "{} · RAM {:.1}%",
            sample_time_label(lang, idx, mem_len),
            val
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

    let net_len = state.net_rx_history.len().max(state.net_tx_history.len());
    let net_readout = if let Some(idx) = state.monitor_net_chart_hover.filter(|&i| i < net_len) {
        let rx_kib = state.net_rx_history.get(idx).copied().unwrap_or(0.0);
        let tx_kib = state.net_tx_history.get(idx).copied().unwrap_or(0.0);
        format!(
            "{} · RX {:.1} KiB/s · TX {:.1} KiB/s",
            sample_time_label(lang, idx, net_len),
            rx_kib,
            tx_kib
        )
    } else {
        format!(
            "RX {}  •  TX {}",
            format_rate_localized(lang, res.net_rx_bytes_per_sec),
            format_rate_localized(lang, res.net_tx_bytes_per_sec),
        )
    };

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
            interactive_sparkline_chart(
                theme,
                "cpu-spark",
                tr(lang, "gui.monitor.cpu_chart"),
                &[("CPU", &state.cpu_history, theme.chart_palette[0])],
                140.0,
                Some((0.0, 100.0)),
                None,
                "%",
                state.monitor_cpu_chart_hover,
                |s: &mut S, idx| {
                    s.gui_mut().monitor_cpu_chart_hover = idx;
                },
            ),
        ))
        .child(chart_card(
            theme,
            "monitor-mem-chart",
            mem_chart_title,
            mem_readout,
            state.monitor_mem_chart_hover.is_some(),
            theme.chart_palette[3],
            interactive_sparkline_chart(
                theme,
                "mem-spark",
                mem_chart_title,
                &[("RAM", &state.mem_history, theme.chart_palette[3])],
                140.0,
                Some((0.0, 100.0)),
                None,
                "%",
                state.monitor_mem_chart_hover,
                |s: &mut S, idx| {
                    s.gui_mut().monitor_mem_chart_hover = idx;
                },
            ),
        ))
        .child(chart_card(
            theme,
            "monitor-net-chart",
            tr(lang, "gui.monitor.net_chart"),
            net_readout,
            state.monitor_net_chart_hover.is_some(),
            theme.chart_palette[1],
            interactive_sparkline_chart(
                theme,
                "net-spark",
                tr(lang, "gui.monitor.net_chart"),
                &[
                    ("RX", &state.net_rx_history, theme.chart_palette[1]),
                    ("TX", &state.net_tx_history, theme.chart_palette[2]),
                ],
                140.0,
                None,
                None,
                " KiB/s",
                state.monitor_net_chart_hover,
                |s: &mut S, idx| {
                    s.gui_mut().monitor_net_chart_hover = idx;
                },
            ),
        ))
}

fn chart_card(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    readout: String,
    is_hovered: bool,
    accent: Color,
    chart: El,
) -> El {
    let k = &theme.kit;
    let card = col()
        .key(key.to_string())
        .grow(1.0)
        .min_w(260.0)
        .padding(12.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(el().size(7.0, 7.0).radius(3.5).fill(accent).a11y_hidden())
                .child(
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate(),
                ),
        )
        .child(
            text(readout)
                .key(format!("{key}-readout"))
                .font(theme.ty_mono_num)
                .color(if is_hovered { accent } else { k.c.text_muted })
                .truncate(),
        )
        .child(chart);
    apply_card_surface(card, theme, k.radius.md)
}

fn render_compute_memory_thermals<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    res: &ResourceSnapshot,
) -> El {
    let k = &theme.kit;

    // Compact Per-Core CPU Thermal Equalizer replacing the bulky 32-box grid.
    let cores_body = if res.cpu_per_core.is_empty() {
        text(tr(lang, "gui.monitor.no_per_core"))
            .font(k.ty.small)
            .color(k.c.text_muted)
    } else {
        render_cpu_core_equalizer_interactive(
            theme,
            "monitor-cpu-equalizer",
            &res.cpu_per_core,
            76.0,
            state.monitor_cpu_core_hover,
            |s: &mut S, idx| {
                s.gui_mut().monitor_cpu_core_hover = idx;
            },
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

    // Memory & Swap + Thermals & GPU side by side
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
        therm_col = therm_col.child(
            Progress::new(Some((gpu_pct / 100.0).clamp(0.0, 1.0)))
                .label(format!(
                    "{} {gpu_pct:.1}%",
                    tr(lang, "gui.monitor.gpu_load")
                ))
                .show_value()
                .build(k),
        );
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

fn render_disks_section(theme: &BroomieTheme, lang: Language, disks: &[DiskStats]) -> El {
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
                        .gap(8.0)
                        .center_y()
                        .child(text(&d.name).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(
                            text(d.mount_point.display().to_string())
                                .font(k.ty.mono)
                                .color(k.c.text_faint)
                                .truncate(),
                        )
                        .child(spacer())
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

fn render_processes_section<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let procs_len = state.sorted_processes_len();

    let body = if procs_len == 0 {
        text(tr(lang, "monitor.no_telemetry"))
            .font(k.ty.body)
            .color(k.c.text_muted)
    } else {
        let theme_cell = theme.clone();
        let table = Table::new(
            |s: &S| &s.gui().widgets.processes_table,
            |s: &mut S| &mut s.gui_mut().widgets.processes_table,
            |s: &S| s.gui().sorted_processes_len(),
            |s: &S, i| {
                s.gui()
                    .sorted_process_at(i)
                    .map(|p| Cow::Owned(p.pid.to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                .width(76.0)
                .min(60.0)
                .sortable(),
        )
        .column(
            TableColumn::new("name", tr(lang, "monitor.col_process"))
                .flex(2.2)
                .min(160.0)
                .sortable(),
        )
        .column(
            TableColumn::new("cpu", tr(lang, "gui.monitor.col_cpu"))
                .width(108.0)
                .min(84.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("ram", tr(lang, "gui.monitor.col_ram"))
                .width(104.0)
                .min(80.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("disk", tr(lang, "monitor.col_disk_write"))
                .width(116.0)
                .min(90.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("energy", tr(lang, "energy.title"))
                .width(104.0)
                .min(82.0)
                .align(Align::End)
                .sortable(),
        )
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let gui = s.gui();
            let lang = gui.active_lang();
            let Some(p) = gui.sorted_process_at(i) else {
                return Cell::text("");
            };
            match col_id {
                "pid" => Cell::text(p.pid.to_string()).muted().mono(),
                "name" => Cell::el(
                    text(&p.name)
                        .key(format!("proc-{i}"))
                        .font(theme_cell.kit.ty.small)
                        .color(theme_cell.kit.c.text_base)
                        .truncate(),
                ),
                "cpu" => Cell::text(format!("{:.1}%", p.cpu_percent)).mono().color(
                    if p.cpu_percent >= 50.0 {
                        theme_cell.kit.c.warning.fg
                    } else {
                        theme_cell.kit.c.text_base
                    },
                ),
                "ram" => Cell::text(format_bytes_localized(lang, p.mem_bytes)).mono(),
                "energy" => {
                    let entry = gui
                        .resources
                        .as_ref()
                        .and_then(|r| r.process_energy.iter().find(|e| e.pid == p.pid));
                    match entry {
                        Some(e) => {
                            let fg = match e.impact_tier {
                                EnergyImpactTier::High | EnergyImpactTier::VeryHigh => {
                                    theme_cell.kit.c.danger.fg
                                }
                                EnergyImpactTier::Moderate => theme_cell.kit.c.warning.fg,
                                EnergyImpactTier::Low => theme_cell.kit.c.text_muted,
                            };
                            Cell::text(format!("{:.1}", e.power_score)).mono().color(fg)
                        }
                        None => Cell::text("—").muted().mono(),
                    }
                }
                _ => Cell::text(format_rate_localized(lang, p.disk_write_bytes_per_sec))
                    .muted()
                    .mono(),
            }
        })
        .on_sort(move |s: &mut S, col_id: &str, _dir: SortDir, tx: &mut Tx| {
            let sort = match col_id {
                "pid" => ProcessSort::Pid,
                "name" => ProcessSort::Name,
                "ram" => ProcessSort::Ram,
                "disk" => ProcessSort::DiskWrite,
                "energy" => ProcessSort::EnergyImpact,
                "net" => ProcessSort::Network,
                _ => ProcessSort::Cpu,
            };
            dispatch(s, tx, GuiAction::SetProcessSort(sort));
        })
        .build(host, k);

        let table_h = (procs_len as f32 * 36.0 + 38.0).clamp(180.0, 420.0);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.sm)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    let filter_note = if state.search_query.trim().is_empty() {
        format!("{} {}", tr(lang, "gui.monitor.showing_procs"), procs_len)
    } else {
        format!(
            "{} \"{}\" ({} {})",
            tr(lang, "gui.monitor.filtered_procs"),
            state.search_query.trim(),
            procs_len,
            tr(lang, "gui.monitor.matches_suffix")
        )
    };

    section_card(
        theme,
        "monitor-procs-card",
        tr(lang, "monitor.processes"),
        Some(filter_note),
        None,
        None,
        vec![],
        body,
    )
}

fn render_hardware_health(theme: &BroomieTheme, lang: Language, hw: &HardwareHealthSnapshot) -> El {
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

fn render_predictive_smart_section<S: GuiHost>(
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

fn render_network_processes(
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

fn render_bandwidth_section<S: GuiHost>(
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

fn render_deep_sensors_section<S: GuiHost>(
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
                gcol = gcol.child(
                    col()
                        .key(format!("gpu-device-{gi}"))
                        .w_full()
                        .gap(3.0)
                        .child(
                            Progress::new(vram_frac)
                                .label(format!(
                                    "{} ({}) • {vram_label} • {busy_txt} • {temp_txt}",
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

fn format_boot_ms(lang: Language, ms: u64) -> String {
    if ms >= 1000 {
        tr_fmt(
            lang,
            "gui_m.monitor.boot_sec_ms",
            &[
                ("sec", &format_decimal(lang, ms as f64 / 1000.0, 2)),
                ("ms", &format_number(lang, ms)),
            ],
        )
    } else {
        format!("{} ms", format_number(lang, ms))
    }
}

fn render_boot_profile_section<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    report: Option<&BootProfileReport>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshBootProfile);
        })
        .build(k)
        .key("monitor-boot-refresh-btn");

    let mut body = col().w_full().gap(8.0);
    if let Some(rep) = report
        && (rep.total_boot_ms > 0 || !rep.phases.is_empty() || !rep.slowest_services.is_empty())
    {
        let mut summary_row = row().w_full().gap(8.0).flex_wrap().center_y().child(
            neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "telemetry.boot.total"),
                    format_boot_ms(lang, rep.total_boot_ms)
                ),
            )
            .key("monitor-boot-total-badge"),
        );
        if let Some(fw) = rep.firmware_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_firmware",
                    &[("dur", &format_boot_ms(lang, fw))],
                ),
            ));
        }
        if let Some(ld) = rep.loader_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_loader",
                    &[("dur", &format_boot_ms(lang, ld))],
                ),
            ));
        }
        if let Some(kn) = rep.kernel_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_kernel",
                    &[("dur", &format_boot_ms(lang, kn))],
                ),
            ));
        }
        if let Some(us) = rep.userspace_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_userspace",
                    &[("dur", &format_boot_ms(lang, us))],
                ),
            ));
        }
        body = body.child(summary_row);

        let total_ms = rep.total_boot_ms.max(1) as f32;
        for (idx, span) in rep.phases.iter().enumerate() {
            let start_frac = (span.start_ms as f32 / total_ms).clamp(0.0, 0.96);
            let dur_frac = (span.duration_ms as f32 / total_ms).clamp(0.02, 1.0 - start_frac);
            let tail_frac = (1.0 - start_frac - dur_frac).max(0.0);
            let bar_color = match span.kind {
                BootPhaseKind::Firmware | BootPhaseKind::Bootloader => k.c.info.fg,
                BootPhaseKind::Kernel | BootPhaseKind::Initrd => k.c.warning.fg,
                BootPhaseKind::Userspace | BootPhaseKind::Graphical => k.c.success.fg,
                BootPhaseKind::Service if span.is_critical_path => k.c.danger.fg,
                BootPhaseKind::Service | BootPhaseKind::Other => theme.chart_palette[0],
            };
            let mut gantt_track = row().w_full().h(12.0).radius(3.0).fill(k.c.layer_03);
            if start_frac > 0.005 {
                gantt_track = gantt_track.child(el().grow(start_frac).h(12.0));
            }
            gantt_track = gantt_track.child(
                el().key(format!("boot-gantt-bar-{idx}"))
                    .grow(dur_frac)
                    .h(12.0)
                    .radius(3.0)
                    .fill(bar_color),
            );
            if tail_frac > 0.005 {
                gantt_track = gantt_track.child(el().grow(tail_frac).h(12.0));
            }
            body = body.child(
                col()
                    .key(format!("boot-gantt-phase-{idx}"))
                    .w_full()
                    .padding(6.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(&span.name)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(neutral_badge(
                                theme,
                                format_boot_phase_kind(span.kind, lang),
                            ))
                            .child(spacer())
                            .child(
                                text(format!(
                                    "+{} • {}",
                                    format_boot_ms(lang, span.start_ms),
                                    format_boot_ms(lang, span.duration_ms)
                                ))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                            ),
                    )
                    .child(gantt_track),
            );
        }

        if !rep.slowest_services.is_empty() {
            let mut svc_col = col().key("monitor-boot-slowest").w_full().gap(4.0).child(
                text(tr(lang, "telemetry.boot.slowest"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
            for (si, svc) in rep.slowest_services.iter().take(10).enumerate() {
                svc_col = svc_col.child(
                    row()
                        .key(format!("boot-slowest-svc-{si}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(text(&svc.name).font(k.ty.mono).color(k.c.text_base))
                        .child(spacer())
                        .child(
                            text(format_boot_ms(lang, svc.duration_ms))
                                .font(k.ty.mono)
                                .color(if svc.is_critical_path {
                                    k.c.danger.fg
                                } else {
                                    k.c.text_muted
                                }),
                        ),
                );
            }
            body = body.child(svc_col);
        }
    } else {
        body = body.child(empty_state(
            theme,
            "monitor-boot-empty",
            tr(lang, "telemetry.boot.title"),
            tr(lang, "telemetry.boot.empty"),
        ));
    }

    section_card(
        theme,
        "monitor-boot-section",
        tr(lang, "telemetry.boot.title"),
        None,
        Some(k.c.success.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_processes_mode_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let labels = [
        tr(lang, "app_group.view_processes"),
        tr(lang, "app_group.view_apps"),
    ];
    let mode_idx = Some(usize::from(state.monitor_apps_view));
    let mut bar = row()
        .key("monitor-processes-mode-bar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(
            SegmentedControl::new(&labels, mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMonitorAppsView(idx == 1));
                })
                .build(k)
                .key("monitor-apps-view-toggle"),
        )
        .child(
            Switch::new(state.monitor_show_bg_services)
                .label(tr(lang, "app_group.toggle_bg_services"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMonitorShowBgServices);
                })
                .build(k)
                .key("monitor-show-bg-services"),
        )
        .child(
            el().w(220.0).shrink().min_w(140.0).child(
                TextInput::new(&state.v13_edits.monitor_port_filter)
                    .placeholder(tr(lang, "monitor.port_filter_hint"))
                    .label(tr(lang, "monitor.port_filter_hint"))
                    .leading_icon(&glyphs::SEARCH)
                    .clear_button()
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.monitor_port_filter)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let q = s.gui().v13_edits.monitor_port_filter.text.clone();
                        dispatch(s, tx, GuiAction::SetMonitorPortFilter(q));
                    })
                    .build(k)
                    .key("monitor-port-filter-input"),
            ),
        );
    if state.ui_mode.is_power() {
        bar = bar.child(spacer()).child(
            Button::new(tr(lang, "triggers.title"))
                .variant(if state.triggers_modal_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let open = !s.gui().triggers_modal_open;
                    dispatch(s, tx, GuiAction::ToggleTriggersModal(open));
                })
                .build(k)
                .key("monitor-triggers-toggle-btn"),
        );
    }
    apply_card_surface(bar, theme, k.radius.md)
}

fn render_aggregated_apps_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let q = state.monitor_port_filter.trim().to_ascii_lowercase();
    let filtered: Vec<&broomie_core::monitor::AggregatedAppGroup> = state
        .aggregated_apps
        .iter()
        .filter(|g| state.monitor_show_bg_services || !g.is_background_service)
        .filter(|g| {
            q.is_empty()
                || g.display_name.to_ascii_lowercase().contains(&q)
                || g.group_id.to_ascii_lowercase().contains(&q)
        })
        .collect();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshAggregatedApps);
        })
        .build(k)
        .key("monitor-app-groups-refresh");

    let mut body = col().w_full().gap(8.0);
    if filtered.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-app-groups-empty",
            tr(lang, "app_group.view_apps"),
            tr(lang, "app_group.empty"),
        ));
    } else {
        let (start, end, pager) = pagination_bar_with_page_size(
            theme,
            "monitor-app-groups",
            GuiListKind::MonitorAppGroups,
            filtered.len(),
            25,
            state,
            dispatch,
        );
        for (idx, grp) in filtered[start..end].iter().enumerate() {
            let primary_pid = grp.pids.first().copied();
            let app_id = grp.group_id.clone();
            let display = grp.display_name.clone();
            let pids = grp.pids.clone();
            let is_sleeping = state
                .app_sleep_states
                .iter()
                .any(|st| st.app_id == grp.group_id && st.state == "sleeping");
            let kind_badge = tr(
                lang,
                if grp.is_background_service {
                    "app_group.badge_bg_service"
                } else {
                    "app_group.badge_app"
                },
            );
            let mut actions_row = row().gap(6.0).flex_wrap().center_y();
            let exp_name = display.clone();
            actions_row = actions_row.child(
                Button::new(tr(lang, "app_group.action_explain"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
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
                    .key(format!("app-group-explain-{idx}")),
            );
            if let Some(pid) = primary_pid {
                let lock_name = display.clone();
                actions_row = actions_row
                    .child(
                        Button::new(tr(lang, "app_group.action_locks"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                let p = PathBuf::from(format!("/proc/{pid}"));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetFileLockInspectPath(lock_name.clone()),
                                );
                                dispatch(s, tx, GuiAction::InspectFileLocks(vec![p]));
                            })
                            .build(k)
                            .key(format!("app-group-locks-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "app_group.action_renice"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SafeRenicePid { pid, nice: 10 });
                            })
                            .build(k)
                            .key(format!("app-group-renice-{idx}")),
                    );
            }
            if is_sleeping {
                let wake_id = app_id.clone();
                actions_row = actions_row.child(
                    Button::new(tr(lang, "sleep.wake_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::WakeApp(wake_id.clone()));
                        })
                        .build(k)
                        .key(format!("app-group-wake-{idx}")),
                );
            } else if !pids.is_empty() {
                let slp_id = app_id.clone();
                let slp_name = display.clone();
                let slp_pids = pids.clone();
                actions_row = actions_row.child(
                    Button::new(tr(lang, "sleep.sleep_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestSleepApp {
                                    app_id: slp_id.clone(),
                                    display_name: slp_name.clone(),
                                    pids: slp_pids.clone(),
                                    unit_names: Vec::new(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("app-group-sleep-{idx}")),
                );
            }
            if let Some(pid) = primary_pid {
                actions_row = actions_row.child(
                    Button::new(tr(lang, "tray.popover.kill_btn"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::KillProcessPid(pid));
                        })
                        .build(k)
                        .key(format!("app-group-kill-{idx}")),
                );
            }

            let card = col()
                .key(format!("app-group-row-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(&grp.display_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .grow(1.0),
                        )
                        .child(neutral_badge(theme, kind_badge))
                        .child(neutral_badge(
                            theme,
                            tr_plural_fmt(
                                lang,
                                "gui_p.monitor.procs_count",
                                grp.process_count,
                                &[],
                            ),
                        ))
                        .child(neutral_badge(
                            theme,
                            tr_fmt(
                                lang,
                                "app_group.badge_cpu",
                                &[("pct", &format!("{:.1}", grp.total_cpu_percent))],
                            ),
                        ))
                        .child(neutral_badge(
                            theme,
                            tr_fmt(
                                lang,
                                "app_group.badge_ram",
                                &[(
                                    "bytes",
                                    &format_bytes_localized(lang, grp.total_memory_bytes),
                                )],
                            ),
                        )),
                )
                .child(actions_row);
            body = body.child(card);
        }
        if let Some(pager_el) = pager {
            body = body.child(pager_el);
        }
    }

    section_card(
        theme,
        "monitor-app-groups-card",
        tr(lang, "app_group.view_apps"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_explainer_card(
    theme: &BroomieTheme,
    lang: Language,
    exp: &broomie_core::PlainEnglishExplanation,
) -> El {
    let k = &theme.kit;
    let source_badge = if exp.used_network {
        tr(lang, "explainer.ai_opt_in_badge")
    } else {
        tr(lang, "explainer.offline_badge")
    };
    let mut body = col()
        .w_full()
        .gap(6.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(text(&exp.title).font(k.ty.ui_medium).color(k.c.text_base))
                .child(neutral_badge(theme, &exp.category))
                .child(neutral_badge(theme, source_badge)),
        )
        .child(kv_row(
            theme,
            tr(lang, "explainer.purpose_label"),
            &exp.summary,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "explainer.safety_tip_label"),
            &exp.safety_notes,
            false,
        ));
    if let Some(ai) = &exp.ai_note {
        body = body.child(text(ai).font(k.ty.small).color(k.c.text_muted).wrap());
    }
    section_card(
        theme,
        "monitor-explainer-card",
        tr(lang, "explainer.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![],
        body,
    )
}

fn render_file_locksmith_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let query_bar = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            el().grow(1.0).min_w(200.0).child(
                TextInput::new(&state.v13_edits.file_lock_path)
                    .placeholder(tr(lang, "locks.path_placeholder"))
                    .label(tr(lang, "locks.path_placeholder"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.file_lock_path)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v13_edits.file_lock_path.text.clone();
                        dispatch(s, tx, GuiAction::SetFileLockInspectPath(val));
                    })
                    .build(k)
                    .key("monitor-locksmith-path-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "locks.inspect_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let raw = s.gui().file_lock_inspect_path.trim().to_string();
                    if !raw.is_empty() {
                        dispatch(s, tx, GuiAction::InspectFileLocks(vec![PathBuf::from(raw)]));
                    }
                })
                .build(k)
                .key("monitor-locksmith-inspect-btn"),
        );

    let mut body = col().w_full().gap(8.0).child(query_bar);
    if let Some(rep) = &state.file_lock_report {
        body = body.child(row().w_full().gap(8.0).center_y().child(neutral_badge(
            theme,
            tr(
                lang,
                if rep.used_helper {
                    "locks.badge_helper"
                } else {
                    "locks.badge_userspace"
                },
            ),
        )));
        if rep.partial_permission_warning.is_some() {
            body = body.child(callout_banner(
                theme,
                "monitor-locksmith-perm-warn",
                tr(lang, "locks.title"),
                tr(lang, "locks.partial_permission_warn"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }
        if rep.holders.is_empty() {
            body = body.child(
                text(tr(lang, "locks.no_locks_found"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (i, h) in rep.holders.iter().take(40).enumerate() {
                body = body.child(
                    row()
                        .key(format!("lock-holder-{i}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, format!("PID {}", h.pid)))
                        .child(
                            text(&h.process_name)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(theme, &h.fd_or_handle))
                        .child(neutral_badge(theme, &h.access_mode))
                        .child(
                            text(h.matched_path.display().to_string())
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0),
                        ),
                );
            }
        }
    }

    section_card(
        theme,
        "monitor-locksmith-card",
        tr(lang, "locks.title"),
        Some(tr(lang, "locks.subtitle").to_string()),
        Some(k.c.warning.fg),
        None,
        vec![],
        body,
    )
}

fn render_app_sleep_section<S: GuiHost>(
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
            dispatch(s, tx, GuiAction::RefreshAppSleepStates);
        })
        .build(k)
        .key("monitor-app-sleep-refresh");

    let mut body = col().w_full().gap(6.0);
    if state.app_sleep_states.is_empty() {
        body = body.child(
            text(tr(lang, "sleep.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, rec) in state.app_sleep_states.iter().enumerate() {
            let is_sleeping = rec.state == "sleeping";
            let status_txt = tr(
                lang,
                if is_sleeping {
                    "sleep.status_sleeping"
                } else {
                    "sleep.status_awake"
                },
            );
            let app_id = rec.app_id.clone();
            let mut r = row()
                .key(format!("app-sleep-row-{i}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(
                    text(&rec.display_name)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .grow(1.0),
                )
                .child(neutral_badge(theme, status_txt))
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "sleep.ram_reclaimed",
                        &[(
                            "bytes",
                            &format_bytes_localized(lang, rec.estimated_ram_bytes),
                        )],
                    ),
                ));
            if is_sleeping {
                r = r.child(
                    Button::new(tr(lang, "sleep.wake_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::WakeApp(app_id.clone()));
                        })
                        .build(k)
                        .key(format!("app-sleep-wake-{i}")),
                );
            }
            body = body.child(r);
        }
    }

    section_card(
        theme,
        "monitor-app-sleep-card",
        tr(lang, "sleep.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_triggers_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let eval_btn = Button::new(tr(lang, "triggers.evaluate_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::EvaluateTriggersNow);
        })
        .build(k)
        .key("triggers-eval-btn");

    let mut body = col().w_full().gap(8.0);
    for (i, alert) in state.trigger_alerts.iter().rev().take(5).enumerate() {
        let metric_lbl = format_trigger_metric_label(lang, alert.metric.as_str());
        body = body.child(callout_banner(
            theme,
            &format!("trigger-alert-{i}"),
            tr(lang, "triggers.title"),
            tr_fmt(
                lang,
                "triggers.alert_banner",
                &[
                    ("name", &alert.rule_name),
                    ("metric", &metric_lbl),
                    ("value", &format!("{:.1}", alert.observed_value)),
                ],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if state.triggers_modal_open {
        let metric_labels = [
            tr(lang, "triggers.metric_cpu_percent"),
            tr(lang, "triggers.metric_ram_percent"),
            tr(lang, "triggers.metric_swap_percent"),
            tr(lang, "triggers.metric_disk_free_gib"),
            tr(lang, "gui_m.triggers.metric_disk_days_remaining"),
            tr(lang, "triggers.metric_nvme_temp_c"),
        ];
        let metrics = [
            TriggerMetric::CpuPercent,
            TriggerMetric::RamPercent,
            TriggerMetric::SwapPercent,
            TriggerMetric::DiskFreeGib,
            TriggerMetric::DiskDaysRemaining,
            TriggerMetric::NvmeTempCelsius,
        ];
        let metric_idx = metrics
            .iter()
            .position(|&m| m == state.trigger_draft.metric);
        let cmp_labels = [
            tr(lang, "triggers.comparator_gt"),
            tr(lang, "triggers.comparator_gte"),
            tr(lang, "triggers.comparator_lt"),
            tr(lang, "triggers.comparator_lte"),
        ];
        let cmps = [
            TriggerComparator::Gt,
            TriggerComparator::Gte,
            TriggerComparator::Lt,
            TriggerComparator::Lte,
        ];
        let cmp_idx = cmps
            .iter()
            .position(|&c| c == state.trigger_draft.comparator);
        let act_labels = [
            tr(lang, "triggers.action_os_notification"),
            tr(lang, "triggers.action_dry_run_clean"),
            tr(lang, "triggers.action_probalance_restrain"),
            tr(lang, "triggers.action_hook"),
        ];
        let acts = [
            TriggerActionKind::OsNotification,
            TriggerActionKind::DryRunCleanPreview,
            TriggerActionKind::ProBalanceRestrain,
            TriggerActionKind::Hook,
        ];
        let act_idx = acts
            .iter()
            .position(|&a| a == state.trigger_draft.action_kind);

        body = body.child(
            col()
                .key("triggers-builder")
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            el().w(180.0).child(
                                TextInput::new(&state.v13_edits.trigger_name)
                                    .placeholder(tr(lang, "triggers.rule_name"))
                                    .label(tr(lang, "triggers.rule_name"))
                                    .width(None)
                                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_name)
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_name.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftName(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-name"),
                            ),
                        )
                        .child(
                            el().w(90.0).child(
                                TextInput::new(&state.v13_edits.trigger_threshold)
                                    .placeholder(tr(lang, "triggers.threshold_label"))
                                    .label(tr(lang, "triggers.threshold_label"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_threshold
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_threshold.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftThreshold(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-threshold"),
                            ),
                        )
                        .child(
                            el().w(90.0).child(
                                TextInput::new(&state.v13_edits.trigger_sustained)
                                    .placeholder(tr(lang, "triggers.sustained_secs"))
                                    .label(tr(lang, "triggers.sustained_secs"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_sustained
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_sustained.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftSustainedSecs(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-sustained"),
                            ),
                        )
                        .child(
                            el().w(95.0).child(
                                TextInput::new(&state.v13_edits.trigger_cooldown)
                                    .placeholder(tr(lang, "triggers.cooldown_secs"))
                                    .label(tr(lang, "triggers.cooldown_secs"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_cooldown
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_cooldown.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftCooldownSecs(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-cooldown"),
                            ),
                        )
                        .child(
                            el().w(180.0).child(
                                TextInput::new(&state.v13_edits.trigger_target)
                                    .placeholder(tr(lang, "triggers.action_target"))
                                    .label(tr(lang, "triggers.action_target"))
                                    .width(None)
                                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_target)
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_target.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftActionTarget(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-target"),
                            ),
                        )
                        .child(
                            Button::new(tr(lang, "triggers.save_btn"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SaveTriggerRuleDraft);
                                })
                                .build(k)
                                .key("trigger-save-rule-btn"),
                        ),
                )
                .child(
                    SegmentedControl::new(&metric_labels, metric_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&m) = metrics.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftMetric(m));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-metric"),
                )
                .child(
                    SegmentedControl::new(&cmp_labels, cmp_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&c) = cmps.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftComparator(c));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-cmp"),
                )
                .child(
                    SegmentedControl::new(&act_labels, act_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&a) = acts.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftActionKind(a));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-action"),
                )
                .child(
                    text(tr(lang, "triggers.hook_allowlist_note"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );

        if state.trigger_rules.is_empty() {
            body = body.child(
                text(tr(lang, "triggers.empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (i, r) in state.trigger_rules.iter().enumerate() {
                let id = r.id.clone();
                let metric_lbl = format_trigger_metric_label(lang, &r.metric);
                body = body.child(
                    row()
                        .key(format!("trigger-rule-{i}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(text(&r.name).font(k.ty.small_medium).color(k.c.text_base))
                        .child(neutral_badge(
                            theme,
                            format!("{metric_lbl} {} {}", r.comparator, r.threshold_value),
                        ))
                        .child(neutral_badge(theme, &r.action_kind))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "triggers.delete_btn"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DeleteTriggerRule(id.clone()));
                                })
                                .build(k)
                                .key(format!("trigger-delete-{i}")),
                        ),
                );
            }
        }
    }

    section_card(
        theme,
        "monitor-triggers-card",
        tr(lang, "triggers.title"),
        Some(tr(lang, "triggers.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![eval_btn],
        body,
    )
}

fn render_network_anomalies_section<S: GuiHost>(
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

fn render_network_time_machine_section<S: GuiHost>(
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

fn render_pcap_section<S: GuiHost>(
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

fn render_ecmp_traceroute_section<S: GuiHost>(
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

fn render_prometheus_metrics_section<S: GuiHost>(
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
                text(tr(lang, "prometheus.bind_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                el().w(180.0).child(
                    TextInput::new(&state.v14_edits.prometheus_bind)
                        .placeholder("127.0.0.1:9100")
                        .label("Prometheus bind address")
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.prometheus_bind)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.prometheus_bind.text.clone();
                            dispatch(s, tx, GuiAction::SetPrometheusBindDraft(val));
                        })
                        .build(k)
                        .key("monitor-prometheus-bind-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "settings.save"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyPrometheusBindSetting);
                    })
                    .build(k)
                    .key("monitor-prometheus-apply-btn"),
            )
            .child(
                Button::new(tr(lang, "prometheus.preview_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RenderPrometheusMetrics);
                    })
                    .build(k)
                    .key("monitor-prometheus-preview-btn"),
            ),
    );

    if let Some(metrics_text) = &state.prometheus_metrics_text {
        let snippet: String = metrics_text.lines().take(12).collect::<Vec<_>>().join("\n");
        body = body.child(
            el().key("monitor-prometheus-preview-box")
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(snippet)
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    section_card(
        theme,
        "monitor-prometheus-card",
        tr(lang, "prometheus.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn safe_fraction(part: f64, total: f64) -> f32 {
    if total <= 0.0 {
        0.0
    } else {
        (part / total).clamp(0.0, 1.0) as f32
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatusBarKind {
    Memory,
    Swap,
    DiskSpace,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct StatusBarStyle {
    pub fill: Color,
    pub track: Color,
    pub track_border: Color,
    pub value_text: Color,
    pub height: f32,
}

fn mix_oklab(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let (a, b) = (a.to_oklab(), b.to_oklab());
    Color::from_oklab(std::array::from_fn(|i| a[i] + (b[i] - a[i]) * t))
}

fn contrast_ratio(a: Color, b: Color) -> f32 {
    let (la, lb) = (a.luminance(), b.luminance());
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

fn ensure_contrast_toward(
    base: Color,
    target: Color,
    surface_a: Color,
    surface_b: Color,
    min_ratio: f32,
) -> Color {
    if contrast_ratio(base, surface_a) >= min_ratio && contrast_ratio(base, surface_b) >= min_ratio
    {
        return base;
    }
    let (mut low, mut high) = (0.0_f32, 1.0_f32);
    for _ in 0..16 {
        let mid = (low + high) * 0.5;
        let cand = mix_oklab(base, target, mid);
        if contrast_ratio(cand, surface_a) >= min_ratio
            && contrast_ratio(cand, surface_b) >= min_ratio
        {
            high = mid;
        } else {
            low = mid;
        }
    }
    mix_oklab(base, target, high)
}

fn rgb_srgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

/// Computes vivid, accessible fill/track/border/value colors for Memory, Swap, and Disk Space
/// status bars across both dark and light themes with semantic warning/critical thresholds.
pub(crate) fn status_bar_style(
    theme: &BroomieTheme,
    kind: StatusBarKind,
    used_fraction: f32,
    height: f32,
) -> StatusBarStyle {
    let k = &theme.kit;
    let frac = if used_fraction.is_finite() {
        used_fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };

    // Deepen light-mode warning/success slightly so non-text fill bars exceed 3:1 contrast on
    // bright recessed tracks while remaining faithful to the active theme palette.
    let warn_fill = if theme.dark {
        k.c.warning.fg
    } else {
        mix_oklab(k.c.warning.fg, Color::BLACK, 0.16)
    };
    let disk_ok_fill = if theme.dark {
        k.c.success.fg
    } else {
        mix_oklab(k.c.success.fg, Color::BLACK, 0.12)
    };
    let swap_ok_fill = if theme.dark {
        theme.chart_palette[5]
    } else {
        rgb_srgb(124, 58, 237)
    };

    let fill = match kind {
        StatusBarKind::Memory => {
            if frac >= 0.90 {
                k.c.danger.fg
            } else if frac >= 0.75 {
                warn_fill
            } else {
                k.c.info.fg
            }
        }
        StatusBarKind::Swap => {
            if frac >= 0.85 {
                k.c.danger.fg
            } else if frac >= 0.60 {
                warn_fill
            } else {
                swap_ok_fill
            }
        }
        StatusBarKind::DiskSpace => {
            if frac >= 0.90 {
                k.c.danger.fg
            } else if frac >= 0.75 {
                warn_fill
            } else {
                disk_ok_fill
            }
        }
    };

    // Keep track background clearly distinct from both card surfaces (`layer_01`) and nested
    // row surfaces (`layer_02`) across dark and light themes.
    let track = if theme.dark {
        let sunken = mix_oklab(k.c.bg_base, Color::BLACK, 0.25);
        mix_oklab(sunken, fill, 0.10)
    } else {
        mix_oklab(k.c.bg_base, fill, 0.05)
    };
    let track_border = if theme.dark {
        mix_oklab(k.c.layer_03, fill, 0.34)
    } else {
        mix_oklab(k.c.border_strong, fill, 0.32)
    };
    let raw_value_text = if theme.dark {
        mix_oklab(fill, k.c.text_base, 0.35)
    } else {
        mix_oklab(fill, k.c.text_base, 0.45)
    };
    let value_text = ensure_contrast_toward(
        raw_value_text,
        k.c.text_base,
        k.c.layer_01,
        k.c.layer_02,
        4.5,
    );

    StatusBarStyle {
        fill,
        track,
        track_border,
        value_text,
        height,
    }
}

fn render_status_progress(
    theme: &BroomieTheme,
    key: &str,
    label: String,
    used_fraction: f32,
    kind: StatusBarKind,
    height: f32,
) -> El {
    let frac = if used_fraction.is_finite() {
        used_fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let style = status_bar_style(theme, kind, frac, height);
    let mut bar_kit = theme.kit.clone();
    bar_kit.c.border_active = style.fill;
    bar_kit.c.surface_base = style.track;
    bar_kit.c.border_weak = style.track_border;
    bar_kit.c.text_weak = style.value_text;
    bar_kit.metrics.progress = Some(ProgressMetrics {
        height: style.height,
        border_width: 1.0,
        fill_radius: 999.0,
    });

    Progress::new(Some(frac))
        .label(label)
        .show_value()
        .build(&bar_kit)
        .key(key.to_string())
}

fn format_trigger_metric_label(lang: Language, raw: &str) -> String {
    match TriggerMetric::from_str_id(raw) {
        Some(TriggerMetric::DiskDaysRemaining) => {
            tr(lang, "gui_m.triggers.metric_disk_days_remaining").to_string()
        }
        Some(TriggerMetric::CpuPercent) => tr(lang, "triggers.metric_cpu_percent").to_string(),
        Some(TriggerMetric::RamPercent) => tr(lang, "triggers.metric_ram_percent").to_string(),
        Some(TriggerMetric::SwapPercent) => tr(lang, "triggers.metric_swap_percent").to_string(),
        Some(TriggerMetric::DiskFreeGib) => tr(lang, "triggers.metric_disk_free_gib").to_string(),
        Some(TriggerMetric::NvmeTempCelsius) => tr(lang, "triggers.metric_nvme_temp_c").to_string(),
        _ => raw.to_string(),
    }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::GuiAdapter;
    use broomie_core::{CoreBackend, MockCoreBackend, ThemeKind};
    use rune::{Env, Runtime};

    fn all_theme_variants() -> Vec<(&'static str, BroomieTheme)> {
        vec![
            (
                "Adaptive-Light",
                BroomieTheme::resolve(ThemeKind::Adaptive, false),
            ),
            (
                "Adaptive-Dark",
                BroomieTheme::resolve(ThemeKind::Adaptive, true),
            ),
            (
                "Catppuccin",
                BroomieTheme::resolve(ThemeKind::Catppuccin, true),
            ),
            (
                "TokyoNight",
                BroomieTheme::resolve(ThemeKind::TokyoNight, true),
            ),
            ("Gruvbox", BroomieTheme::resolve(ThemeKind::Gruvbox, true)),
            ("Dracula", BroomieTheme::resolve(ThemeKind::Dracula, true)),
            ("Nord", BroomieTheme::resolve(ThemeKind::Nord, true)),
            (
                "HighContrast",
                BroomieTheme::resolve(ThemeKind::HighContrast, true),
            ),
        ]
    }

    #[test]
    fn status_bar_styles_have_distinct_hues_and_accessible_contrast_across_all_themes() {
        for (name, theme) in all_theme_variants() {
            let k = &theme.kit;
            let mem_ok = status_bar_style(&theme, StatusBarKind::Memory, 0.42, 10.0);
            let swap_ok = status_bar_style(&theme, StatusBarKind::Swap, 0.15, 10.0);
            let disk_ok = status_bar_style(&theme, StatusBarKind::DiskSpace, 0.59, 10.0);

            assert_ne!(
                mem_ok.fill.hex(),
                swap_ok.fill.hex(),
                "{name}: memory and swap bars should have distinct normal hues"
            );
            assert_ne!(
                mem_ok.fill.hex(),
                disk_ok.fill.hex(),
                "{name}: memory and disk bars should have distinct normal hues"
            );
            assert_ne!(
                swap_ok.fill.hex(),
                disk_ok.fill.hex(),
                "{name}: swap and disk bars should have distinct normal hues"
            );

            for (kind, frac) in [
                (StatusBarKind::Memory, 0.0),
                (StatusBarKind::Memory, 0.42),
                (StatusBarKind::Memory, 0.78),
                (StatusBarKind::Memory, 0.94),
                (StatusBarKind::Swap, 0.03),
                (StatusBarKind::Swap, 0.65),
                (StatusBarKind::Swap, 0.90),
                (StatusBarKind::DiskSpace, 0.59),
                (StatusBarKind::DiskSpace, 0.80),
                (StatusBarKind::DiskSpace, 0.95),
            ] {
                let st = status_bar_style(&theme, kind, frac, 10.0);
                let fill_vs_track = contrast_ratio(st.fill, st.track);
                assert!(
                    fill_vs_track >= 3.0,
                    "{name} {kind:?}@{frac}: fill {} vs track {} contrast {fill_vs_track:.2} < 3.0",
                    st.fill.hex(),
                    st.track.hex(),
                );
                assert_ne!(
                    st.track.hex(),
                    k.c.layer_01.hex(),
                    "{name} {kind:?}@{frac}: track should not blend into layer_01"
                );
                assert_ne!(
                    st.track.hex(),
                    k.c.layer_02.hex(),
                    "{name} {kind:?}@{frac}: track should not blend into layer_02"
                );
                let val_vs_l1 = contrast_ratio(st.value_text, k.c.layer_01);
                let val_vs_l2 = contrast_ratio(st.value_text, k.c.layer_02);
                assert!(
                    val_vs_l1 >= 4.5 && val_vs_l2 >= 4.5,
                    "{name} {kind:?}@{frac}: value_text {} contrast (l1={val_vs_l1:.2}, l2={val_vs_l2:.2}) < 4.5",
                    st.value_text.hex(),
                );
            }
        }
    }

    #[test]
    fn status_bar_thresholds_and_edge_inputs() {
        let dark = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        let mem_normal = status_bar_style(&dark, StatusBarKind::Memory, 0.74, 10.0);
        let mem_warn = status_bar_style(&dark, StatusBarKind::Memory, 0.75, 10.0);
        let mem_crit = status_bar_style(&dark, StatusBarKind::Memory, 0.90, 10.0);
        assert_eq!(mem_normal.fill, dark.kit.c.info.fg);
        assert_eq!(mem_warn.fill, dark.kit.c.warning.fg);
        assert_eq!(mem_crit.fill, dark.kit.c.danger.fg);

        let swap_normal = status_bar_style(&dark, StatusBarKind::Swap, 0.59, 10.0);
        let swap_warn = status_bar_style(&dark, StatusBarKind::Swap, 0.60, 10.0);
        let swap_crit = status_bar_style(&dark, StatusBarKind::Swap, 0.85, 10.0);
        assert_eq!(swap_normal.fill, dark.chart_palette[5]);
        assert_eq!(swap_warn.fill, dark.kit.c.warning.fg);
        assert_eq!(swap_crit.fill, dark.kit.c.danger.fg);

        let disk_normal = status_bar_style(&dark, StatusBarKind::DiskSpace, 0.74, 10.0);
        let disk_warn = status_bar_style(&dark, StatusBarKind::DiskSpace, 0.75, 10.0);
        let disk_crit = status_bar_style(&dark, StatusBarKind::DiskSpace, 0.90, 10.0);
        assert_eq!(disk_normal.fill, dark.kit.c.success.fg);
        assert_eq!(disk_warn.fill, dark.kit.c.warning.fg);
        assert_eq!(disk_crit.fill, dark.kit.c.danger.fg);

        let nan_style = status_bar_style(&dark, StatusBarKind::Memory, f32::NAN, 10.0);
        assert_eq!(nan_style.fill, mem_normal.fill);
        let clamped_high = status_bar_style(&dark, StatusBarKind::DiskSpace, 1.8, 10.0);
        assert_eq!(clamped_high.fill, disk_crit.fill);
    }

    #[tokio::test]
    async fn monitor_overview_renders_vivid_memory_swap_and_disk_progress_bars()
    -> Result<(), String> {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::Monitor)
            .await
            .map_err(|e| format!("refresh monitor failed: {e}"))?;
        state.section = GuiSection::Monitor;
        state.monitor_subview = MonitorSubView::Overview;

        let res = state
            .resources
            .as_ref()
            .ok_or_else(|| "missing mock resources".to_string())?;
        let ram_frac = safe_fraction(res.mem_used_bytes as f64, res.mem_total_bytes as f64);
        let swap_frac = safe_fraction(res.swap_used_bytes as f64, res.swap_total_bytes as f64);
        let disk = res
            .disks
            .first()
            .ok_or_else(|| "missing mock disk".to_string())?;
        let disk_used = disk.total_bytes.saturating_sub(disk.available_bytes);
        let disk_frac = safe_fraction(disk_used as f64, disk.total_bytes as f64);

        for dark in [true, false] {
            let theme = BroomieTheme::resolve(ThemeKind::Adaptive, dark);
            let mut rt = Runtime::new(
                state.clone(),
                crate::view_gui,
                (1280.0, 1400.0),
                Env::new(dark, 1.0),
            );
            rt.frame(0.0);
            rt.frame(0.05);

            let elements = rt.elements();
            for (key, kind, frac, height) in [
                ("monitor-ram-bar", StatusBarKind::Memory, ram_frac, 8.0),
                (
                    "monitor-memory-ram-bar",
                    StatusBarKind::Memory,
                    ram_frac,
                    10.0,
                ),
                (
                    "monitor-memory-swap-bar",
                    StatusBarKind::Swap,
                    swap_frac,
                    10.0,
                ),
                (
                    "monitor-disk-bar-0",
                    StatusBarKind::DiskSpace,
                    disk_frac,
                    10.0,
                ),
            ] {
                let expected = status_bar_style(&theme, kind, frac, height);
                let bar = elements
                    .iter()
                    .find(|el| el.key.as_deref() == Some(key))
                    .ok_or_else(|| format!("missing `{key}` in dark={dark}"))?;
                assert_eq!(
                    bar.role, "progressbar",
                    "{key} should have progressbar role"
                );

                let track = elements
                    .iter()
                    .find(|el| el.key.as_deref() == Some("track") && el.path.starts_with(&bar.path))
                    .ok_or_else(|| format!("missing track for `{key}` in dark={dark}"))?;
                assert_eq!(track.fill.hex(), expected.track.hex(), "{key} track fill");
                assert!(
                    (track.rect[3] - expected.height).abs() < 0.1,
                    "{key} height"
                );

                let fill = elements
                    .iter()
                    .find(|el| el.key.as_deref() == Some("fill") && el.path.starts_with(&bar.path))
                    .ok_or_else(|| format!("missing fill for `{key}` in dark={dark}"))?;
                assert_eq!(fill.fill.hex(), expected.fill.hex(), "{key} bar fill");
                assert_ne!(
                    fill.fill.hex(),
                    theme.kit.c.border_active.hex(),
                    "{key} should not fall back to neutral grey border_active"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn monitor_sort_control_only_renders_on_processes_and_refresh_btn_removed() {
        use crate::state::GuiUiMode;

        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        state.ui_mode = GuiUiMode::Power;
        state.section = GuiSection::Monitor;

        for (subview, expect_sort) in [
            (MonitorSubView::Overview, false),
            (MonitorSubView::Processes, true),
            (MonitorSubView::Hardware, false),
            (MonitorSubView::NetworkBoot, false),
        ] {
            let mut st = state.clone();
            st.monitor_subview = subview;
            let mut rt = Runtime::new(st, crate::view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            assert!(rt.find("monitor-refresh-btn").is_none());
            assert_eq!(
                rt.find("monitor-sort-control").is_some(),
                expect_sort,
                "unexpected monitor-sort-control state on {subview:?}"
            );
        }
    }
}
