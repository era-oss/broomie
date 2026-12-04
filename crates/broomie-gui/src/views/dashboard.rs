//! Home (Dashboard) view: Calm single-viewport Bento Overview.
//!
//! Layout:
//! - Contextual Alert Strip (only shown when Low-Disk, Smart Care Deferred, Hardware Warning, or
//!   Duplicate MCP Storm alerts are active)
//! - Top Hero Bento Row: Health Score Radial Ring + 5-Factor Breakdown (Left) and Smart Care
//!   1-Click Hero Card + Top Reclaimable Categories (Right)
//! - Middle KPI Row: 4 large-number (`22px`) KPI tiles
//! - Bottom Bento Row: Space-Reclaimed Analytics (7d/30d/90d) + Live CPU & Network Sparklines

use std::collections::HashMap;

use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::{HealthGrade, SmartCareDeferReason};
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, glyphs};

use crate::components::charts::{health_radial_gauge, sparkline_chart};
use crate::components::inspector::{
    bento_card, callout_banner, empty_state, kv_row, metric_tile, neutral_badge, status_pill,
};
use crate::state::{
    GuiAction, GuiSection, GuiState, format_bytes, format_cleaner_category, format_rate,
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
    let lang = state.active_lang();
    let health = state.health_score();

    // 1. Contextual Alert Strip (rendered ONLY when alerts are active)
    let mut context_banners = Vec::new();
    if let Some(ctx) = &state.smart_care_context {
        if !ctx.low_disk_alerts.is_empty() {
            let details: Vec<String> = ctx
                .low_disk_alerts
                .iter()
                .map(|a| {
                    format!(
                        "{}: {:.1}% free ({} / {}, threshold <= {}%)",
                        a.mount_point,
                        a.free_percent,
                        format_bytes(a.available_bytes),
                        format_bytes(a.total_bytes),
                        a.threshold_percent,
                    )
                })
                .collect();
            context_banners.push(callout_banner(
                theme,
                "dashboard-low-disk-alert-banner",
                tr(lang, "smart_care.low_disk_alert"),
                details.join(" · "),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
                vec![
                    Button::new(tr(lang, "nav.section.disk"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::Navigate(GuiSection::Disk));
                        })
                        .build(k),
                ],
            ));
        }
        if !ctx.should_run && !ctx.defer_reasons.is_empty() {
            let details: Vec<String> = ctx
                .defer_reasons
                .iter()
                .map(|reason| match reason {
                    SmartCareDeferReason::OnBattery { percent } => match percent {
                        Some(p) => format!("{} ({p:.0}%)", tr(lang, "smart_care.defer_battery")),
                        None => tr(lang, "smart_care.defer_battery").to_string(),
                    },
                    SmartCareDeferReason::QuietHours {
                        current_hour,
                        start_hour,
                        end_hour,
                    } => format!(
                        "{} ({current_hour:02}:00 in {start_hour:02}:00–{end_hour:02}:00)",
                        tr(lang, "smart_care.defer_quiet_hours")
                    ),
                    SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => format!(
                        "{} ({count}: {})",
                        tr(lang, "smart_care.defer_active_agents"),
                        harnesses.join(", ")
                    ),
                })
                .collect();
            context_banners.push(callout_banner(
                theme,
                "dashboard-smart-care-deferred-banner",
                tr(lang, "smart_care.context_deferred"),
                details.join(" · "),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                vec![],
            ));
        }
    }

    if let Some(agents) = &state.agents
        && !agents.duplicate_mcp_alerts.is_empty()
    {
        context_banners.push(callout_banner(
            theme,
            "dashboard-mcp-storm-banner",
            tr(lang, "agents.duplicate_mcp_storm"),
            format!(
                "{} duplicate MCP server group(s) detected.",
                agents.duplicate_mcp_alerts.len()
            ),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
            vec![
                Button::new(tr(lang, "nav.section.agents"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Agents));
                    })
                    .build(k),
            ],
        ));
    }

    let hw_warnings = collect_hardware_warnings(state);
    if !hw_warnings.is_empty() {
        context_banners.push(callout_banner(
            theme,
            "dashboard-hardware-warnings",
            tr(lang, "gui.dash.hardware_warnings"),
            hw_warnings.join(" · "),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            vec![],
        ));
    }

    // 2. Top Hero Bento Row — Health Score (Left) + Smart Care 1-Click (Right)
    let mut factors_col = col().grow(1.0).shrink().min_w(180.0).gap(8.0);
    if let Some(h) = &health {
        for factor in &h.factors {
            let ratio = if factor.max_score == 0 {
                0.0
            } else {
                (factor.score as f32 / factor.max_score as f32).clamp(0.0, 1.0)
            };
            factors_col = factors_col.child(
                col()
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
                                text(&factor.name)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0),
                            )
                            .child(
                                text(format!("{}/{}", factor.score, factor.max_score))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                            ),
                    )
                    .child(Progress::new(Some(ratio)).build(k))
                    .child(
                        text(&factor.detail)
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
    } else {
        factors_col = factors_col.child(
            text("Run telemetry sample to inspect health breakdown.")
                .font(k.ty.body)
                .color(k.c.text_muted)
                .wrap(),
        );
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

    let health_card = bento_card(
        theme,
        "dashboard-health-card",
        tr(lang, "gui.dash.health_score"),
        Some(tr(lang, "gui.dash.health_factors").to_string()),
        health.as_ref().map(|h| theme.health_color(h.grade)),
        Some(&glyphs::SPARKLE),
        health_badge,
        row()
            .w_full()
            .min_w(0.0)
            .gap(18.0)
            .items_start()
            .flex_wrap()
            .child(health_radial_gauge(theme, health.as_ref()))
            .child(factors_col),
    );

    // Smart Care Hero Card (single clean description, wrap-safe CTAs inside body so title never clips)
    let smart_apply_btn = Button::new(tr(lang, "gui.dash.smart_care_run"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Regular)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareRunSafeFixes);
        })
        .build(k)
        .key("dashboard-smart-care-apply-btn");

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

    let mut smart_body = col().w_full().min_w(0.0).gap(12.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(smart_apply_btn)
            .child(smart_scan_btn)
            .child(smart_preview_btn),
    );

    if let Some(report) = &state.smart_care_report {
        let pre_score = report
            .pre_health
            .as_ref()
            .map(|h| format!("{}/100", h.score))
            .unwrap_or_else(|| "—".to_string());
        smart_body = smart_body
            .child(kv_row(
                theme,
                "Safe Reclaimable",
                format!(
                    "{} ({} item(s))",
                    format_bytes(report.safe_reclaimable_bytes),
                    report.safe_clean_items.len()
                ),
                true,
            ))
            .child(kv_row(
                theme,
                "Summary",
                format!(
                    "Skipped non-safe: {} · Optimizations: {} · Health: {pre_score}",
                    report.skipped_non_safe_count,
                    report.optimizations.recommendations.len()
                ),
                false,
            ));
    }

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
        smart_body = smart_body.child(kv_row(
            theme,
            tr(lang, "gui.dash.score_delta"),
            format!(
                "Pre {pre}/100 → Post {post}/100 · Freed {} ({} ok, {} skip, {} err)",
                format_bytes(res.clean_summary.freed_bytes),
                res.clean_summary.succeeded_count,
                res.clean_summary.skipped_count,
                res.clean_summary.failed_count,
            ),
            true,
        ));
    }

    // Compact top reclaimable breakdown pills right inside the Smart Care card
    let mut by_cat: HashMap<CleanerCategory, u64> = HashMap::new();
    if let Some(scan) = &state.scan_summary {
        for item in &scan.items {
            *by_cat.entry(item.category).or_insert(0) += item.size_bytes;
        }
    }
    if !by_cat.is_empty() {
        let mut entries: Vec<(CleanerCategory, u64)> = by_cat.into_iter().collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.1));
        let mut cat_pills = row()
            .key("dashboard-category-breakdown")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y();
        for (cat, bytes) in entries.into_iter().take(4) {
            cat_pills = cat_pills.child(neutral_badge(
                theme,
                format!("{}: {}", format_cleaner_category(cat), format_bytes(bytes)),
            ));
        }
        smart_body = smart_body.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .pt(4.0)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(
                            text(tr(lang, "dash.reclaimable"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "nav.section.cleaner"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Cleaner));
                                })
                                .build(k),
                        ),
                )
                .child(cat_pills),
        );
    }

    let smart_care_card = bento_card(
        theme,
        "dashboard-smart-care-card",
        tr(lang, "dash.smart_care_label"),
        Some(tr(lang, "gui.dash.smart_care_desc").to_string()),
        Some(k.c.text_accent),
        Some(&glyphs::SPARKLE),
        vec![],
        smart_body,
    );

    let hero_row = row()
        .key("dashboard-hero-row")
        .w_full()
        .min_w(0.0)
        .gap(14.0)
        .items_start()
        .flex_wrap()
        .child(el().grow(1.0).shrink().min_w(320.0).child(health_card))
        .child(el().grow(1.0).shrink().min_w(320.0).child(smart_care_card));

    // 3. Middle Row: 4 Crisp Large-Number KPI Tiles
    let reclaimable_text = state
        .scan_summary
        .as_ref()
        .map(|s| format_bytes(s.total_bytes))
        .unwrap_or_else(|| "—".to_string());
    let reclaimable_detail = state
        .scan_summary
        .as_ref()
        .map(|s| {
            format!(
                "{} item(s) · {} selected",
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
        .map(|h| format_health_grade(h.grade).to_string())
        .unwrap_or_else(|| "Waiting for telemetry".to_string());

    let (agents_val, agents_detail, agents_accent) = state
        .agents
        .as_ref()
        .map(|a| {
            let anomalies = a.zombie_count + a.orphan_count + a.runaway_count;
            (
                format!("{} agents", a.total_agents),
                format!("{} active · {anomalies} anomalies", a.active_count),
                if anomalies > 0 {
                    Some(k.c.warning.fg)
                } else {
                    Some(k.c.success.fg)
                },
            )
        })
        .unwrap_or_else(|| ("0 agents".to_string(), "Not scanned".to_string(), None));

    let (cpu_ram_val, cpu_ram_detail) = state
        .resources
        .as_ref()
        .map(|r| {
            (
                format!("{:.1}% CPU", r.cpu_total_percent),
                format!(
                    "RAM {} / {} · ↓{}",
                    format_bytes(r.mem_used_bytes),
                    format_bytes(r.mem_total_bytes),
                    format_rate(r.net_rx_bytes_per_sec)
                ),
            )
        })
        .unwrap_or_else(|| ("—".to_string(), "No sample".to_string()));

    let metrics_row = row()
        .key("dashboard-metrics")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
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
            "metric-agents",
            tr(lang, "dash.agent_health"),
            agents_val,
            agents_detail,
            agents_accent,
        ))
        .child(metric_tile(
            theme,
            "metric-cpu-ram",
            "CPU & Memory",
            cpu_ram_val,
            cpu_ram_detail,
            None,
        ));

    // 4. Bottom 2-Column Row: Space-Reclaimed Analytics (Left) + Live Telemetry Sparklines (Right)
    let active_analytics_days = state
        .space_reclaimed_analytics
        .as_ref()
        .map_or(30, |a| a.days);
    let mut analytics_actions = Vec::new();
    for &days in &[7i64, 30, 90] {
        analytics_actions.push(
            Button::new(format!("{days}d"))
                .variant(if active_analytics_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshSpaceReclaimedAnalytics { days });
                })
                .build(k)
                .key(format!("dashboard-analytics-{days}d-btn")),
        );
    }

    let mut analytics_body = col().w_full().min_w(0.0).gap(10.0);
    if let Some(analytics) = &state.space_reclaimed_analytics {
        if analytics.total_bytes == 0 && analytics.daily.is_empty() {
            analytics_body = analytics_body.child(empty_state(
                theme,
                "dashboard-analytics-empty",
                tr(lang, "analytics.title"),
                tr(lang, "analytics.empty"),
            ));
        } else {
            analytics_body = analytics_body.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format_bytes(analytics.total_bytes))
                            .font(theme.ty_kpi)
                            .color(k.c.text_accent),
                    )
                    .child(
                        text(format!(
                            "{} item(s) over {}d",
                            analytics.total_items, analytics.days
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    ),
            );

            if !analytics.daily.is_empty() {
                let max_daily = analytics
                    .daily
                    .iter()
                    .map(|d| d.bytes)
                    .max()
                    .unwrap_or(1)
                    .max(1);
                let mut daily_col = col()
                    .key("dashboard-analytics-daily-chart")
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0);
                for (idx, bucket) in analytics.daily.iter().rev().take(6).rev().enumerate() {
                    let ratio = (bucket.bytes as f32 / max_daily as f32).clamp(0.0, 1.0);
                    daily_col = daily_col.child(
                        row()
                            .key(format!("dashboard-analytics-day-{idx}"))
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(&bucket.date)
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted)
                                    .w(82.0),
                            )
                            .child(
                                el().grow(1.0)
                                    .shrink()
                                    .min_w(40.0)
                                    .child(Progress::new(Some(ratio)).build(k)),
                            )
                            .child(
                                text(format_bytes(bucket.bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_accent),
                            ),
                    );
                }
                analytics_body = analytics_body.child(daily_col);
            }

            if !analytics.by_cleaner.is_empty() {
                let mut cat_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();
                for bucket in analytics.by_cleaner.iter().take(4) {
                    cat_row = cat_row.child(neutral_badge(
                        theme,
                        format!("{}: {}", bucket.cleaner_id, format_bytes(bucket.bytes)),
                    ));
                }
                analytics_body = analytics_body.child(cat_row);
            }
        }
    } else {
        analytics_body = analytics_body.child(empty_state(
            theme,
            "dashboard-analytics-empty",
            tr(lang, "analytics.title"),
            tr(lang, "analytics.empty"),
        ));
    }

    let analytics_card = bento_card(
        theme,
        "dashboard-analytics-card",
        tr(lang, "analytics.title"),
        Some(tr(lang, "analytics.daily_trend").to_string()),
        Some(k.c.text_accent),
        None,
        analytics_actions,
        analytics_body,
    );

    let cpu_spark_card = bento_card(
        theme,
        "dashboard-live-sparkline",
        tr(lang, "dash.telemetry"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "nav.section.monitor"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                })
                .build(k),
        ],
        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .child(el().grow(1.0).shrink().min_w(190.0).child(sparkline_chart(
                theme,
                "dash-cpu-spark",
                "CPU %",
                &[("CPU", &state.cpu_history, theme.chart_palette[0])],
                110.0,
                Some((0.0, 100.0)),
                "%",
            )))
            .child(el().grow(1.0).shrink().min_w(190.0).child(sparkline_chart(
                theme,
                "dash-net-spark",
                "Network KiB/s",
                &[
                    ("RX", &state.net_rx_history, theme.chart_palette[1]),
                    ("TX", &state.net_tx_history, theme.chart_palette[2]),
                ],
                110.0,
                None,
                " KiB/s",
            ))),
    );

    let bottom_row = row()
        .key("dashboard-bottom-row")
        .w_full()
        .min_w(0.0)
        .gap(14.0)
        .items_start()
        .flex_wrap()
        .child(el().grow(1.0).shrink().min_w(320.0).child(analytics_card))
        .child(el().grow(1.0).shrink().min_w(320.0).child(cpu_spark_card));

    let mut root = col()
        .key("view-dashboard")
        .w_full()
        .max_w(1200.0)
        .min_w(0.0)
        .gap(14.0);
    for banner in context_banners {
        root = root.child(banner);
    }
    root.child(hero_row).child(metrics_row).child(bottom_row)
}
