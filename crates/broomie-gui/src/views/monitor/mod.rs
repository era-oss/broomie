//! Live Monitor 2.0 view: unified 5-sub-tab System Monitor (`Overview`, `Processes`,
//! `Hardware & Sensors`, `Network`, `Automation & Boot`), interactive 900-sample windowed
//! telemetry charts, Per-Core CPU Cluster Heatmap, Memory Composition bar, Collapsible Process
//! Tree & Deep Process Inspector integration, Cooling Fans / Thermal Throttle / GPU sensors,
//! and 1-click JSON/Markdown snapshot export.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_core::monitor::{
    AlertSeverity, BandwidthCaptureMode, BootPhaseKind, BootProfileReport, CoreClusterKind,
    DeepSensorsSnapshot, DiskSmartHealth, DiskStats, EnergyImpactTier, ForecastConfidence,
    HardwareHealthSnapshot, HealthGrade, MonitorExportFormat, NetworkAnomalyKind, PoolStatus,
    ProcessBandwidthSnapshot, ProcessSocketSummary, PsiResourceMetrics, ResourceSnapshot,
    ServicePortCatalog, SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartTrendDelta,
    SystemHealthScore, ThermalThrottleState, TriggerActionKind, TriggerComparator, TriggerMetric,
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
    FilePickTarget, GuiAction, GuiListKind, GuiSection, GuiState, MonitorPreset,
    MonitorRefreshCadence, MonitorSubView, MonitorTimeWindow, ProcessQuickFilter, ProcessSort,
    ProcessViewMode, RecoverySubTab, SnapshotExportFormat, SnapshotViewKind, SortDirection,
    format_boot_phase_kind, format_bytes_localized, format_rate_localized, windowed_monitor_series,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

static SERVICES_PORT_CATALOG: OnceLock<Option<ServicePortCatalog>> = OnceLock::new();

mod automation;
mod hardware;
mod network;
mod overview;
mod processes;

pub(crate) use hardware::{render_disk_forecast_section, render_storage_pools_section};

pub(super) fn cached_services_catalog() -> Option<&'static ServicePortCatalog> {
    SERVICES_PORT_CATALOG
        .get_or_init(|| ServicePortCatalog::embedded().ok())
        .as_ref()
}

pub(super) fn localized_health_grade(lang: Language, grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => tr(lang, "gui.dash.health_grade_healthy"),
        HealthGrade::Fair => tr(lang, "gui.dash.health_grade_fair"),
        HealthGrade::Warning => tr(lang, "gui.dash.health_grade_warning"),
        HealthGrade::Critical => tr(lang, "gui.dash.health_grade_critical"),
    }
}

pub(super) fn sample_time_label(lang: Language, idx: usize, len: usize, step_ms: u64) -> String {
    if len == 0 || idx + 1 >= len {
        tr(lang, "gui.monitor.now").to_string()
    } else {
        let secs = (((len - 1 - idx) as u64).saturating_mul(step_ms.max(500))) / 1000;
        tr_fmt(
            lang,
            "gui_m.monitor.sample_ago_s",
            &[("secs", &secs.max(1).to_string())],
        )
    }
}

/// Renders the unified 5-sub-tab System Monitor workspace.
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
    let alert_count = state.trigger_alerts.len();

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
                MonitorSubView::Network if net_proc_count > 0 => {
                    item = item.badge(net_proc_count.to_string());
                }
                MonitorSubView::Automation if alert_count > 0 => {
                    item = item
                        .badge(format!("{alert_count}!"))
                        .badge_color(k.c.warning.fg);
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
                    .child(overview::render_summary_strip::<S>(
                        state,
                        theme,
                        lang,
                        res,
                        health.as_ref(),
                        dispatch,
                    ))
                    .child(overview::render_charts_row::<S>(state, theme, lang, res))
                    .child(overview::render_compute_memory_thermals::<S>(
                        state, theme, lang, res, dispatch,
                    ))
                    .child(overview::render_hot_processes_card::<S>(
                        state, theme, lang, dispatch,
                    ))
                    .child(overview::render_disks_section(theme, lang, &res.disks))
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
            root_col = root_col.child(processes::render_processes_mode_bar(
                state, theme, lang, dispatch,
            ));
            if let Some(exp) = &state.last_explanation {
                root_col = root_col.child(render_explainer_card(theme, lang, exp));
            }
            if state.monitor_apps_view || state.process_view_mode == ProcessViewMode::GroupedApps {
                root_col = root_col.child(processes::render_aggregated_apps_section(
                    state, theme, lang, dispatch,
                ));
            } else if state.resources.is_some() {
                if state.process_view_mode == ProcessViewMode::Tree {
                    root_col = root_col.child(processes::render_process_tree_section(
                        state, theme, lang, dispatch,
                    ));
                } else {
                    root_col = root_col.child(processes::render_processes_section(
                        host, state, theme, lang, dispatch,
                    ));
                }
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
        }
        MonitorSubView::Hardware => {
            if let Some(hw) = &state.hardware_health {
                root_col = root_col.child(hardware::render_hardware_health(theme, lang, hw));
            } else if is_initial_loading {
                root_col = root_col.child(skeleton_kpi_row(
                    theme,
                    lang,
                    "monitor-hw-skeleton",
                    3,
                    reduced_motion,
                ));
            }
            if state.ui_mode.is_power() && !state.predictive_smart_reports.is_empty() {
                root_col = root_col.child(hardware::render_predictive_smart_section(
                    theme,
                    lang,
                    &state.predictive_smart_reports,
                    &state.predictive_smart_trends,
                    dispatch,
                ));
            }
            root_col = root_col
                .child(render_storage_pools_section(state, theme, lang, dispatch))
                .child(hardware::render_deep_sensors_section(
                    theme,
                    lang,
                    state.deep_sensors.as_ref(),
                    dispatch,
                ));
        }
        MonitorSubView::Network => {
            root_col = root_col.child(network::render_bandwidth_section(
                theme,
                lang,
                state.process_bandwidth.as_ref(),
                dispatch,
            ));
            if !state.process_network.is_empty() || state.resources.is_some() {
                root_col = root_col.child(network::render_network_processes(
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
            if state.ui_mode.is_power() {
                root_col = root_col
                    .child(network::render_network_anomalies_section(
                        state, theme, lang, dispatch,
                    ))
                    .child(network::render_network_time_machine_section(
                        state, theme, lang, dispatch,
                    ))
                    .child(network::render_pcap_section(state, theme, lang, dispatch))
                    .child(network::render_ecmp_traceroute_section(
                        state, theme, lang, dispatch,
                    ));
            }
        }
        MonitorSubView::Automation => {
            root_col = root_col
                .child(automation::render_triggers_panel(
                    state, theme, lang, dispatch,
                ))
                .child(crate::views::optimize::render_probalance_card(
                    state, theme, lang, dispatch,
                ))
                .child(automation::render_file_locksmith_section(
                    state, theme, lang, dispatch,
                ))
                .child(automation::render_app_sleep_section(
                    state, theme, lang, dispatch,
                ))
                .child(automation::render_boot_profile_section(
                    theme,
                    lang,
                    state.boot_profile.as_ref(),
                    dispatch,
                ))
                .child(automation::render_prometheus_metrics_section(
                    state, theme, lang, dispatch,
                ))
                .child(crate::views::disk::render_fleet_overview_card(
                    state, theme, dispatch,
                ));
        }
    }

    root_col
}

pub(super) fn render_controls_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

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
        tr_fmt(
            lang,
            "gui.monitor.live_cadence",
            &[("cadence", state.monitor_cadence.label())],
        )
    } else {
        tr(lang, "gui.monitor.paused").to_string()
    };
    let live_pill = row()
        .key("monitor-live-pill")
        .role("status")
        .label(live_status_text.clone())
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

    let cadence_labels: Vec<&str> = MonitorRefreshCadence::ALL
        .iter()
        .map(|c| c.label())
        .collect();
    let cadence_idx = MonitorRefreshCadence::ALL
        .iter()
        .position(|&c| c == state.monitor_cadence);
    let cadence_control = SegmentedControl::new(&cadence_labels, cadence_idx)
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&cad) = MonitorRefreshCadence::ALL.get(idx) {
                dispatch(s, tx, GuiAction::SetMonitorRefreshCadence(cad));
            }
        })
        .build(k)
        .key("monitor-cadence-control");

    let window_labels: Vec<&str> = MonitorTimeWindow::ALL.iter().map(|w| w.label()).collect();
    let window_idx = MonitorTimeWindow::ALL
        .iter()
        .position(|&w| w == state.monitor_window);
    let window_control = SegmentedControl::new(&window_labels, window_idx)
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&win) = MonitorTimeWindow::ALL.get(idx) {
                dispatch(s, tx, GuiAction::SetMonitorTimeWindow(win));
            }
        })
        .build(k)
        .key("monitor-window-control");

    let preset_labels = [
        tr(lang, "monitor.preset.dev_heavy"),
        tr(lang, "monitor.preset.network_debug"),
        tr(lang, "monitor.preset.thermal_battery"),
        tr(lang, "monitor.preset.compact"),
    ];
    let preset_idx = state
        .active_monitor_preset
        .and_then(|p| MonitorPreset::ALL.iter().position(|&cand| cand == p));
    let preset_control = SegmentedControl::new(&preset_labels, preset_idx)
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&preset) = MonitorPreset::ALL.get(idx) {
                dispatch(s, tx, GuiAction::ApplyMonitorPreset(preset));
            }
        })
        .build(k)
        .key("monitor-preset-control");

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

    let export_json_btn = Button::new(tr(lang, "monitor.export_json_btn"))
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
        .key("monitor-export-json-btn");

    let export_md_btn = Button::new(tr(lang, "monitor.export_md_btn"))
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
        .key("monitor-export-md-btn");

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
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(live_pill)
        .child(live_switch)
        .child(cadence_control)
        .child(window_control)
        .child(preset_control)
        .child(health_pill)
        .child(export_json_btn)
        .child(export_md_btn)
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
        let dir_label = match state.process_sort_dir {
            SortDirection::Asc => tr(lang, "monitor.sort_dir_asc"),
            SortDirection::Desc => tr(lang, "monitor.sort_dir_desc"),
        };
        let dir_btn = Button::new(dir_label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleProcessSortDirection);
            })
            .build(k)
            .key("monitor-sort-dir-btn");

        bar = bar
            .child(spacer())
            .child(
                SegmentedControl::new(&sort_labels, sort_idx)
                    .fit()
                    .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                        if let Some(&ps) = ProcessSort::ALL.get(idx) {
                            dispatch(s, tx, GuiAction::SetProcessSort(ps));
                        }
                    })
                    .build(k)
                    .key("monitor-sort-control"),
            )
            .child(dir_btn);
    }
    apply_card_surface(bar, theme, k.radius.md)
}

pub(super) fn render_explainer_card(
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

pub(super) fn safe_fraction(part: f64, total: f64) -> f32 {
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

pub(super) fn render_status_progress(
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

pub(super) fn format_trigger_metric_label(lang: Language, raw: &str) -> String {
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
            (MonitorSubView::Network, false),
            (MonitorSubView::Automation, false),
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
            assert_eq!(
                rt.find("monitor-sort-dir-btn").is_some(),
                expect_sort,
                "unexpected monitor-sort-dir-btn state on {subview:?}"
            );
        }
    }
}
