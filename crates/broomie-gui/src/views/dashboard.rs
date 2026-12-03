//! Dashboard view: Health Score radial gauge + 5-factor breakdown + hardware alerts,
//! Smart Care 1-Click, KPI metrics + live sparklines & category breakdown, Quick Actions,
//! Start with System, and Environment & Safety summary.

use std::collections::HashMap;

use broomie_core::AutoStartMode;
use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::HealthGrade;
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, SegmentedControl, glyphs};

use crate::components::charts::{health_radial_gauge, sparkline_chart};
use crate::components::inspector::{kv_row, metric_tile, section_card, status_pill};
use crate::state::{
    GuiAction, GuiSection, GuiState, format_autostart_backend, format_autostart_mode, format_bytes,
    format_cleaner_category, format_deletion_mode, format_os, format_privilege_level, format_rate,
    format_runtime_mode_badge, format_scan_profile, format_signed_bytes,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn format_health_grade(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => "Healthy",
        HealthGrade::Fair => "Fair",
        HealthGrade::Warning => "Warning",
        HealthGrade::Critical => "Critical",
    }
}

fn collect_hardware_warnings(state: &GuiState) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(hw) = &state.hardware_health else {
        return warnings;
    };
    if let Some(bat) = &hw.battery
        && let Some(hp) = bat.max_capacity_percent
        && hp < 75.0
    {
        warnings.push(format!("Battery capacity degraded ({hp:.1}%)"));
    }
    for disk in &hw.smart_disks {
        if disk.healthy == Some(false) {
            warnings.push(format!("SMART failure predicted on {}", disk.device));
        } else if disk.wear_percent_used.is_some_and(|w| w >= 80) {
            warnings.push(format!(
                "High SSD wear on {} ({}% used)",
                disk.device,
                disk.wear_percent_used.unwrap_or(0)
            ));
        } else if disk.temperature_celsius.is_some_and(|t| t >= 70.0) {
            warnings.push(format!(
                "Elevated drive temperature on {} ({:.0}°C)",
                disk.device,
                disk.temperature_celsius.unwrap_or(0.0)
            ));
        }
    }
    warnings
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let health = state.health_score();

    // 1. Top KPI Row
    let reclaimable_text = state
        .scan_summary
        .as_ref()
        .map(|s| format_bytes(s.total_bytes))
        .unwrap_or_else(|| "Not scanned".to_string());
    let reclaimable_detail = state
        .scan_summary
        .as_ref()
        .map(|s| {
            format!(
                "{} item(s) • {} selected",
                s.items.len(),
                format_bytes(s.selected_bytes)
            )
        })
        .unwrap_or_else(|| "Click Refresh to scan".to_string());

    let health_value = health
        .as_ref()
        .map(|h| format!("{}/100", h.score))
        .unwrap_or_else(|| "—".to_string());
    let health_detail = health
        .as_ref()
        .map(|h| format!("Health: {} ({})", h.score, format_health_grade(h.grade)))
        .unwrap_or_else(|| "Waiting for telemetry".to_string());

    let (cpu_ram_val, cpu_ram_detail) = state
        .resources
        .as_ref()
        .map(|r| {
            (
                format!("CPU {:.1}%", r.cpu_total_percent),
                format!(
                    "RAM {} / {} • Net ↓{}/↑{}",
                    format_bytes(r.mem_used_bytes),
                    format_bytes(r.mem_total_bytes),
                    format_rate(r.net_rx_bytes_per_sec),
                    format_rate(r.net_tx_bytes_per_sec)
                ),
            )
        })
        .unwrap_or_else(|| ("—".to_string(), "No sample".to_string()));

    let (agents_val, agents_detail) = state
        .agents
        .as_ref()
        .map(|a| {
            let anomalies = a.zombie_count + a.orphan_count + a.runaway_count;
            (
                format!("{} agents", a.total_agents),
                format!("{} active, {anomalies} anomalies", a.active_count),
            )
        })
        .unwrap_or_else(|| ("0 agents".to_string(), "Not scanned".to_string()));

    let (junk_val, junk_detail) = state
        .junk_report
        .as_ref()
        .map(|j| {
            (
                format_signed_bytes(j.total_growth_bytes),
                format!("{} tracked dirs", j.dir_growth.len()),
            )
        })
        .unwrap_or_else(|| ("0 B".to_string(), "No snapshot diff".to_string()));

    let metrics_row = row()
        .key("dashboard-metrics")
        .w_full()
        .gap(10.0)
        .flex_wrap()
        .child(metric_tile(
            theme,
            "metric-reclaimable",
            tr(lang, "dash.reclaimable"),
            reclaimable_text,
            reclaimable_detail,
            Some(k.c.text_accent),
        ))
        .child(metric_tile(
            theme,
            "metric-health",
            tr(lang, "gui.dash.health_score"),
            health_value,
            health_detail,
            health.as_ref().map(|h| theme.health_color(h.grade)),
        ))
        .child(metric_tile(
            theme,
            "metric-cpu-ram",
            "CPU / RAM",
            cpu_ram_val,
            cpu_ram_detail,
            None,
        ))
        .child(metric_tile(
            theme,
            "metric-agents",
            tr(lang, "dash.agent_health"),
            agents_val,
            agents_detail,
            None,
        ))
        .child(metric_tile(
            theme,
            "metric-junk-growth",
            "Junk Growth",
            junk_val,
            junk_detail,
            None,
        ));

    // 2. Health Radial Gauge + 5-Factor Breakdown + Hardware Warnings
    let mut factors_col = col().grow(1.0).gap(6.0);
    if let Some(h) = &health {
        for factor in &h.factors {
            let ratio = if factor.max_score == 0 {
                0.0
            } else {
                (factor.score as f32 / factor.max_score as f32).clamp(0.0, 1.0)
            };
            factors_col = factors_col
                .child(kv_row(
                    theme,
                    &factor.name,
                    format!("{}/{} ({})", factor.score, factor.max_score, factor.detail),
                    false,
                ))
                .child(Progress::new(Some(ratio)).build(k));
        }
    } else {
        factors_col = factors_col.child(
            text("Run telemetry sample to inspect health breakdown.")
                .font(k.ty.body)
                .color(k.c.text_muted),
        );
    }

    let warnings = collect_hardware_warnings(state);
    if !warnings.is_empty() {
        let mut warn_box = col()
            .key("dashboard-hardware-warnings")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.warning.bg)
            .border(1.0, k.c.warning.border)
            .child(
                text(tr(lang, "gui.dash.hardware_warnings"))
                    .font(k.ty.small_medium)
                    .color(k.c.warning.fg),
            );
        for w in warnings {
            warn_box = warn_box.child(text(w).font(k.ty.small).color(k.c.text_base).wrap());
        }
        factors_col = factors_col.child(warn_box);
    }

    let health_badge = health
        .as_ref()
        .map(|h| {
            let fg = theme.health_color(h.grade);
            let (bg, border) = match h.grade {
                HealthGrade::Healthy => (k.c.success.bg, k.c.success.border),
                HealthGrade::Fair => (k.c.info.bg, k.c.info.border),
                HealthGrade::Warning => (k.c.warning.bg, k.c.warning.border),
                HealthGrade::Critical => (k.c.danger.bg, k.c.danger.border),
            };
            status_pill(theme, format_health_grade(h.grade), fg, bg, border)
        })
        .into_iter()
        .collect::<Vec<_>>();

    let health_card = section_card(
        theme,
        "dashboard-health-card",
        tr(lang, "gui.dash.health_score"),
        Some(tr(lang, "gui.dash.health_factors").to_string()),
        health.as_ref().map(|h| theme.health_color(h.grade)),
        Some(&glyphs::SPARKLE),
        health_badge,
        row()
            .w_full()
            .gap(16.0)
            .items_start()
            .flex_wrap()
            .child(health_radial_gauge(theme, health.as_ref()))
            .child(factors_col),
    );

    // 3. Smart Care 1-Click Card
    let smart_scan_btn = Button::new(tr(lang, "gui.dash.smart_care_scan"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareScan);
        })
        .build(k)
        .key("dashboard-smart-care-scan-btn");

    let smart_preview_btn = Button::new(tr(lang, "gui.dash.smart_care_preview"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .disabled(state.smart_care_report.is_none())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCarePreviewDryRun);
        })
        .build(k)
        .key("dashboard-smart-care-preview-btn");

    let smart_apply_btn = Button::new(tr(lang, "gui.dash.smart_care_run"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Regular)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareRunSafeFixes);
        })
        .build(k)
        .key("dashboard-smart-care-apply-btn");

    let mut smart_body = if let Some(report) = &state.smart_care_report {
        let pre_score = report
            .pre_health
            .as_ref()
            .map(|h| format!("{}/100", h.score))
            .unwrap_or_else(|| "—".to_string());
        let summary_line = format!(
            "{} • Skipped non-safe: {} • Optimizations: {} • Pre Health Score: {pre_score}",
            format_bytes(report.safe_reclaimable_bytes),
            report.skipped_non_safe_count,
            report.optimizations.recommendations.len(),
        );
        col()
            .gap(6.0)
            .child(kv_row(theme, "Smart Care", summary_line, true))
            .child(kv_row(
                theme,
                "Safe Items",
                format!(
                    "{} item(s) ({})",
                    report.safe_clean_items.len(),
                    format_bytes(report.safe_reclaimable_bytes)
                ),
                true,
            ))
    } else {
        col().child(
            text(tr(lang, "gui.dash.smart_care_desc"))
                .font(k.ty.body)
                .color(k.c.text_muted)
                .wrap(),
        )
    };

    if let Some(res) = &state.last_smart_care_result {
        let pre = state
            .smart_care_report
            .as_ref()
            .and_then(|r| r.pre_health.as_ref())
            .map(|h| h.score.to_string())
            .unwrap_or_else(|| "—".to_string());
        let post = res
            .post_health
            .as_ref()
            .map(|h| h.score.to_string())
            .unwrap_or_else(|| "—".to_string());
        let result_line = format!(
            "Pre {pre}/100 -> Post {post}/100 • Freed: {} ({} succeeded, {} skipped, {} failed)",
            format_bytes(res.clean_summary.freed_bytes),
            res.clean_summary.succeeded_count,
            res.clean_summary.skipped_count,
            res.clean_summary.failed_count,
        );
        smart_body = smart_body.child(kv_row(
            theme,
            tr(lang, "gui.dash.score_delta"),
            result_line,
            true,
        ));
    }

    let smart_care_card = section_card(
        theme,
        "dashboard-smart-care-card",
        tr(lang, "dash.smart_care_label"),
        Some(tr(lang, "gui.dash.smart_care_desc").to_string()),
        Some(k.c.bg_accent),
        Some(&glyphs::SPARKLE),
        vec![smart_scan_btn, smart_preview_btn, smart_apply_btn],
        smart_body,
    );

    // 4. Mini Live CPU Sparkline + Category Reclaimable Breakdown
    let cpu_spark_card = section_card(
        theme,
        "dashboard-live-sparkline",
        tr(lang, "dash.telemetry"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "nav.section.monitor"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                })
                .build(k),
        ],
        row()
            .w_full()
            .gap(12.0)
            .flex_wrap()
            .child(el().grow(1.0).min_w(240.0).child(sparkline_chart(
                theme,
                "dash-cpu-spark",
                "CPU %",
                &[("CPU", &state.cpu_history, theme.chart_palette[0])],
                120.0,
                Some((0.0, 100.0)),
                "%",
            )))
            .child(el().grow(1.0).min_w(240.0).child(sparkline_chart(
                theme,
                "dash-net-spark",
                "Network KiB/s",
                &[
                    ("RX", &state.net_rx_history, theme.chart_palette[1]),
                    ("TX", &state.net_tx_history, theme.chart_palette[2]),
                ],
                120.0,
                None,
                " KiB/s",
            ))),
    );

    let mut by_cat: HashMap<CleanerCategory, u64> = HashMap::new();
    if let Some(scan) = &state.scan_summary {
        for item in &scan.items {
            *by_cat.entry(item.category).or_insert(0) += item.size_bytes;
        }
    }
    let total_scan_bytes = state
        .scan_summary
        .as_ref()
        .map(|s| s.total_bytes.max(1))
        .unwrap_or(1);

    let mut cat_col = col().w_full().gap(6.0);
    if by_cat.is_empty() {
        cat_col = cat_col.child(
            text("Run Quick Scan or Dev Scan to populate category reclaimable breakdown.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        let mut entries: Vec<(CleanerCategory, u64)> = by_cat.into_iter().collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (cat, bytes) in entries {
            let ratio = (bytes as f32 / total_scan_bytes as f32).clamp(0.0, 1.0);
            cat_col = cat_col.child(
                col()
                    .w_full()
                    .gap(3.0)
                    .child(kv_row(
                        theme,
                        format_cleaner_category(cat),
                        format!("{} ({:.0}%)", format_bytes(bytes), ratio * 100.0),
                        true,
                    ))
                    .child(Progress::new(Some(ratio)).build(k)),
            );
        }
    }

    let breakdown_card = section_card(
        theme,
        "dashboard-category-breakdown",
        tr(lang, "dash.reclaimable"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "nav.section.cleaner"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Cleaner));
                })
                .build(k),
        ],
        cat_col,
    );

    // 5. Quick Actions bar
    let mut quick_actions = row()
        .key("dashboard-quick-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(tr(lang, "dash.action_quick_scan"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Cleaner));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "dash.action_dev_scan"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::DevCaches));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "dash.action_disk"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Disk));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "dash.action_agents"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Agents));
                })
                .build(k),
        );

    if state.unread_error_count > 0 {
        quick_actions = quick_actions.child(
            Button::new(format!(
                "{} ({})",
                tr(lang, "nav.section.logs"),
                state.unread_error_count
            ))
            .variant(ButtonVariant::Danger)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(GuiSection::Logs));
            })
            .build(k),
        );
    }

    let quick_card = section_card(
        theme,
        "dashboard-quick-actions-card",
        tr(lang, "dash.quick_actions"),
        None,
        None,
        None,
        vec![],
        quick_actions,
    );

    // 6. Start with System card
    let auto_enabled = state
        .auto_start_status
        .as_ref()
        .map(|a| a.enabled)
        .unwrap_or(state.config.start_with_system);
    let auto_pill_label = if auto_enabled { "Enabled" } else { "Disabled" };
    let auto_pill = status_pill(
        theme,
        auto_pill_label,
        if auto_enabled {
            k.c.success.fg
        } else {
            k.c.text_muted
        },
        if auto_enabled {
            k.c.success.bg
        } else {
            k.c.layer_02
        },
        if auto_enabled {
            k.c.success.border
        } else {
            k.c.border_base
        },
    )
    .key("dashboard-autostart-pill");

    let auto_toggle_btn = Button::new(if auto_enabled { "Disable" } else { "Enable" })
        .variant(if auto_enabled {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleAutoStart);
        })
        .build(k)
        .key("dashboard-autostart-toggle");

    let mode_options = [
        AutoStartMode::Daemon,
        AutoStartMode::Gui,
        AutoStartMode::Sentinel,
    ];
    let mode_labels = [
        tr(lang, "gui.dash.autostart_daemon"),
        tr(lang, "gui.dash.autostart_gui"),
        tr(lang, "gui.dash.autostart_sentinel"),
    ];
    let current_mode = state
        .auto_start_status
        .as_ref()
        .map(|s| s.mode)
        .unwrap_or(state.selected_autostart_mode);
    let mode_idx = mode_options.iter().position(|&m| m == current_mode);

    let auto_desc = state
        .auto_start_status
        .as_ref()
        .map(|st| {
            format!(
                "Start with System: {} • {} • {} • {}",
                if st.enabled { "Enabled" } else { "Disabled" },
                format_autostart_backend(st.backend),
                format_autostart_mode(st.mode),
                st.location
            )
        })
        .unwrap_or_else(|| "Start with System configuration".to_string());

    let autostart_card = section_card(
        theme,
        "dashboard-autostart-card",
        tr(lang, "tools.start_with_system"),
        Some(auto_desc.clone()),
        None,
        None,
        vec![auto_pill, auto_toggle_btn],
        col()
            .w_full()
            .gap(8.0)
            .child(kv_row(theme, "Start with System", auto_desc, false))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(
                        text(tr(lang, "gui.dash.autostart_mode"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(
                        SegmentedControl::new(&mode_labels, mode_idx)
                            .fit()
                            .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                                if let Some(&m) = mode_options.get(idx) {
                                    dispatch(s, tx, GuiAction::SetAutoStartMode(m));
                                }
                            })
                            .build(k),
                    ),
            ),
    );

    // 7. Environment & Safety Summary
    let env_card = section_card(
        theme,
        "dashboard-env-card",
        tr(lang, "gui.dash.env_summary"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "nav.section.settings"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Settings));
                })
                .build(k),
        ],
        col()
            .gap(6.0)
            .child(kv_row(theme, "OS", format_os(&state.profile.os), false))
            .child(kv_row(theme, "Architecture", &state.profile.arch, true))
            .child(kv_row(
                theme,
                "Privilege",
                format_privilege_level(state.profile.privilege),
                false,
            ))
            .child(kv_row(
                theme,
                "Runtime",
                format_runtime_mode_badge(&state.runtime_info.mode),
                false,
            ))
            .child(kv_row(
                theme,
                "Default Deletion",
                format_deletion_mode(state.deletion_mode),
                false,
            ))
            .child(kv_row(
                theme,
                "Default Profile",
                format_scan_profile(state.config.default_profile),
                false,
            )),
    );

    col()
        .key("view-dashboard")
        .w_full()
        .gap(14.0)
        .child(metrics_row)
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .flex_wrap()
                .child(el().grow(1.0).min_w(340.0).child(health_card))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(340.0)
                        .gap(12.0)
                        .child(smart_care_card)
                        .child(autostart_card),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .flex_wrap()
                .child(el().grow(1.0).min_w(340.0).child(cpu_spark_card))
                .child(el().grow(1.0).min_w(340.0).child(breakdown_card)),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .flex_wrap()
                .child(el().grow(1.0).min_w(340.0).child(quick_card))
                .child(el().grow(1.0).min_w(340.0).child(env_card)),
        )
}
