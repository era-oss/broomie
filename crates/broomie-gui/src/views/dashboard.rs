//! Home (Dashboard) 2.0 view: Full-width responsive Bento command center.
//!
//! Layout:
//! - Contextual Alert Strip (Low-Disk, Smart Care Deferred, Duplicate MCP Storm, Hardware Warnings)
//! - Post-Clean Impact Card (developer-focused live cleanup celebration with RollingText & Undo)
//! - Top Hero Bento Row (50/50 equal height on wide, stacked full-width on narrow):
//!   - System Health Ring 2.0 (`render_health_ring` + `RollingText`) & 5 semantic factor bars
//!   - Smart Care 1-Click Hero Card (`bento_card_hero`) + Safe Reclaimable breakdown
//! - Middle KPI Strip (4 clickable `MetricTile` cards on wide, balanced 2x2 grid on narrow):
//!   - Reclaimable · Disk Free · Coding Agents · CPU & Memory (tabular numerals `'tnum' 1`)
//! - Storage & Quick Actions Bento Row (Mounted Volumes + Dev/Sys Split, 6 Quick Jump tiles)
//! - Bottom Bento Row: Space-Reclaimed `BroomieBarChart` (`interactive_bar_chart` + hover readout)
//!   or Zero-Data Guided Card (`unified_empty_state`) + Live CPU & Network Sparklines

use std::collections::HashMap;

use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::{HealthGrade, SmartCareDeferReason, SystemHealthScore};
use broomie_core::{DeletionMode, Language};
use broomie_i18n::{format_decimal, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{
    Color, Cx, El, Icon, LineCap, Shape, TextStyle, Tx, canvas_with, col, el, icon, row, spacer,
    text,
};
use rune_kit::{Button, ButtonSkin, ButtonVariant, ControlSize, RollingText, State, glyphs};

use crate::components::celebration::{
    PostCleanImpact, render_post_clean_impact_card, should_show_post_clean_impact,
};
use crate::components::charts::{
    interactive_bar_chart, render_health_ring_localized, sparkline_chart,
};
use crate::components::inspector::{
    apply_card_surface, bento_card, bento_card_hero, callout_banner, metric_tile_v2, neutral_badge,
    status_pill,
};
use crate::state::{
    AgentsSubView, GuiAction, GuiSection, GuiState, SnapshotExportFormat, SnapshotViewKind,
    format_bytes_localized, format_cleaner_category_localized, format_deletion_mode_localized,
    format_rate_localized,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner::empty_state_card;
use crate::views::monitor::{StatusBarKind, status_bar_style};
use crate::widgets::GuiHost;

fn is_dev_category(category: CleanerCategory) -> bool {
    matches!(
        category,
        CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
    )
}

fn format_health_grade(lang: Language, grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => tr(lang, "gui.dash.health_grade_healthy"),
        HealthGrade::Fair => tr(lang, "gui.dash.health_grade_fair"),
        HealthGrade::Warning => tr(lang, "gui.dash.health_grade_warning"),
        HealthGrade::Critical => tr(lang, "gui.dash.health_grade_critical"),
    }
}

fn localized_health_factor_name(lang: Language, name: &str) -> String {
    match name {
        "CPU" => "CPU".to_string(),
        "Memory & Swap" => tr(lang, "gui.dash.factor.mem_swap").to_string(),
        "Disk Space" => tr(lang, "gui.dash.factor.disk_space").to_string(),
        "Thermals" => tr(lang, "gui.dash.factor.thermals").to_string(),
        "System Stability" => tr(lang, "gui.dash.factor.stability").to_string(),
        other => other.to_string(),
    }
}

fn localized_health_factor_detail(lang: Language, detail: &str) -> String {
    match detail {
        "Memory telemetry unavailable" => tr(lang, "gui.dash.factor.no_mem").to_string(),
        "No physical disks detected" => tr(lang, "gui.dash.factor.no_disks").to_string(),
        "Sensor unavailable" => tr(lang, "gui.dash.factor.no_sensor").to_string(),
        "No agent anomalies, normal I/O" => tr(lang, "gui.dash.factor.healthy_io").to_string(),
        other => {
            if let Some((pct, load)) = other.split_once("% usage, load ") {
                tr_fmt(
                    lang,
                    "gui_m.dash.factor_cpu_load",
                    &[("pct", pct), ("load", load)],
                )
            } else if let Some(mem) = other.strip_suffix(", no swap") {
                tr_fmt(lang, "gui_m.dash.factor_no_swap", &[("mem", mem)])
            } else if let Some((pct, rest)) = other.split_once("% used (")
                && let Some(free) = rest.strip_suffix(" GiB free)")
            {
                tr_fmt(
                    lang,
                    "gui_m.dash.factor_disk_free",
                    &[("pct", pct), ("free", free)],
                )
            } else if let Some((count_s, rest)) = other
                .split_once(" agent anomalies, ")
                .or_else(|| other.split_once(" agent anomaly, "))
            {
                let count = count_s.trim().parse::<usize>().unwrap_or(1);
                tr_plural_fmt(
                    lang,
                    "gui_p.dash.factor_agent_anomalies",
                    count,
                    &[("rest", rest)],
                )
            } else {
                other.to_string()
            }
        }
    }
}

fn build_progress_bar(
    ratio: f32,
    height: f32,
    fill_color: Color,
    track_color: Color,
    track_border: Color,
) -> El {
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let track = row()
        .key("track")
        .w_full()
        .h(height)
        .radius(999.0)
        .fill(track_color)
        .border(1.0, track_border)
        .clip_soft(0.0)
        .child(
            el().key("fill")
                .h_full()
                .radius(999.0)
                .fill(fill_color)
                .w_frac(clamped),
        );
    col()
        .role("progressbar")
        .w_full()
        .gap(4.0)
        .range_value((f64::from(clamped) * 1e4).round() / 1e4, 0.0, 1.0)
        .a11y_value(format!("{}%", (clamped * 100.0).round()))
        .child(track.a11y_hidden())
}

fn colored_progress(theme: &BroomieTheme, ratio: f32, fill: Color, height: f32) -> El {
    let k = &theme.kit;
    let track_color = if theme.is_high_contrast() {
        k.c.bg_deep
    } else if theme.dark {
        k.c.bg_base.mix(fill, 0.10)
    } else {
        k.c.bg_base.mix(fill, 0.08)
    };
    let track_border = if theme.is_high_contrast() {
        k.c.border_base
    } else {
        k.c.border_weak.mix(fill, 0.32)
    };
    build_progress_bar(ratio, height, fill, track_color, track_border)
}

fn collect_hardware_warnings(state: &GuiState, lang: Language) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(hw) = &state.hardware_health else {
        return warnings;
    };
    if let Some(bat) = &hw.battery
        && let Some(hp) = bat.max_capacity_percent
        && hp < 75.0
    {
        warnings.push(tr_fmt(
            lang,
            "gui.dash.battery_capacity_degraded",
            &[("hp", &format!("{hp:.1}"))],
        ));
    }
    for disk in &hw.smart_disks {
        if disk.healthy == Some(false) {
            warnings.push(tr_args(
                lang,
                "gui.dash.smart_failure_predicted_on",
                &[&disk.device],
            ));
        } else if disk.wear_percent_used.is_some_and(|w| w >= 80) {
            let w = disk.wear_percent_used.unwrap_or(0);
            warnings.push(tr_fmt(
                lang,
                "gui.dash.high_ssd_wear_on_used",
                &[("0", &disk.device), ("w", &w.to_string())],
            ));
        } else if disk.temperature_celsius.is_some_and(|t| t >= 70.0) {
            let t = disk.temperature_celsius.unwrap_or(0.0);
            warnings.push(tr_fmt(
                lang,
                "gui.dash.elevated_drive_temperature_on_c",
                &[("0", &disk.device), ("t", &format!("{t:.0}"))],
            ));
        }
    }
    warnings
}

fn render_context_banners<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Vec<El> {
    let k = &theme.kit;
    let mut banners = Vec::new();
    if let Some(ctx) = &state.smart_care_context {
        if !ctx.low_disk_alerts.is_empty() {
            let details: Vec<String> = ctx
                .low_disk_alerts
                .iter()
                .map(|a| {
                    tr_args(
                        lang,
                        "gui.dash.free_threshold",
                        &[
                            &a.mount_point,
                            &format!("{:.1}", a.free_percent),
                            &format_bytes_localized(lang, a.available_bytes),
                            &format_bytes_localized(lang, a.total_bytes),
                            &a.threshold_percent.to_string(),
                        ],
                    )
                })
                .collect();
            banners.push(callout_banner(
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        "{} ({current_hour:02}:00 / {start_hour:02}:00–{end_hour:02}:00)",
                        tr(lang, "smart_care.defer_quiet_hours")
                    ),
                    SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => format!(
                        "{} ({count}: {})",
                        tr(lang, "smart_care.defer_active_agents"),
                        harnesses.join(", ")
                    ),
                })
                .collect();
            banners.push(callout_banner(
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
        let count = agents.duplicate_mcp_alerts.len();
        banners.push(callout_banner(
            theme,
            "dashboard-mcp-storm-banner",
            tr(lang, "agents.duplicate_mcp_storm"),
            tr_plural_fmt(lang, "gui_p.dash.dup_mcp_groups", count, &[]),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
            vec![
                Button::new(tr(lang, "nav.section.agents"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Agents));
                    })
                    .build(k),
            ],
        ));
    }

    if let Some(banner) =
        crate::views::recovery::backup_audit::render_rollback_alert_banner(state, theme, dispatch)
    {
        banners.push(banner);
    }

    if let Some(rep) = &state.backup_health
        && let Some(warn) = rep.pre_clean_warning.as_deref()
    {
        banners.push(callout_banner(
            theme,
            "dashboard-backup-stale-warning",
            tr(lang, "gui_m.backup.pre_clean_warn_title"),
            warn.to_string(),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    let hw_warnings = collect_hardware_warnings(state, lang);
    if !hw_warnings.is_empty() {
        banners.push(callout_banner(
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
    banners
}

fn render_dashboard_impact_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.post_clean_impact_dismissed {
        return None;
    }
    let smart_summary = state
        .last_smart_care_result
        .as_ref()
        .map(|r| &r.clean_summary)
        .filter(|s| should_show_post_clean_impact(s));
    let summary = smart_summary.or_else(|| {
        state
            .clean_summary
            .as_ref()
            .filter(|s| should_show_post_clean_impact(s))
    })?;

    let before_score = state.last_health_score_before_clean.or_else(|| {
        state
            .smart_care_report
            .as_ref()
            .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
    });
    let after_score = state
        .last_smart_care_result
        .as_ref()
        .and_then(|r| r.post_health.as_ref().map(|h| h.score))
        .or_else(|| health.map(|h| h.score));
    let can_undo_trash = summary.mode == DeletionMode::Trash
        && !summary.session_id.is_empty()
        && summary.trashed_totals().0 > 0;

    render_post_clean_impact_card(
        theme,
        lang,
        "dashboard-post-clean-impact",
        &PostCleanImpact {
            summary,
            health_delta: before_score.zip(after_score),
            can_undo_trash,
            reduced_motion,
        },
        GuiAction::DismissPostCleanImpact,
        dispatch,
    )
}

fn render_health_card<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    health: Option<&SystemHealthScore>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut factors_col = col().grow(1.0).shrink().min_w(160.0).gap(7.0);
    if let Some(h) = health {
        for factor in &h.factors {
            let ratio = if factor.max_score == 0 {
                0.0
            } else {
                (factor.score as f32 / factor.max_score as f32).clamp(0.0, 1.0)
            };
            let fill = if ratio >= 0.80 {
                k.c.success.fg
            } else if ratio >= 0.60 {
                k.c.info.fg
            } else if ratio >= 0.40 {
                k.c.warning.fg
            } else {
                k.c.danger.fg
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
                                text(localized_health_factor_name(lang, &factor.name))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0),
                            )
                            .child(
                                text(format!("{}/{}", factor.score, factor.max_score))
                                    .font(theme.ty_mono_num)
                                    .color(fill),
                            ),
                    )
                    .child(colored_progress(theme, ratio, fill, 5.0))
                    .child(
                        text(localized_health_factor_detail(lang, &factor.detail))
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
    } else {
        factors_col = factors_col.child(
            text(tr(lang, "gui.dash.telemetry_pending"))
                .font(k.ty.body)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    let mut health_actions: Vec<El> = health
        .map(|h| {
            let fg = theme.health_color(h.grade);
            let (bg, border) = match h.grade {
                HealthGrade::Healthy => (k.c.success.bg, k.c.success.border),
                HealthGrade::Fair => (k.c.info.bg, k.c.info.border),
                HealthGrade::Warning => (k.c.warning.bg, k.c.warning.border),
                HealthGrade::Critical => (k.c.danger.bg, k.c.danger.border),
            };
            status_pill(theme, format_health_grade(lang, h.grade), fg, bg, border)
        })
        .into_iter()
        .collect();
    health_actions.push(
        Button::new(tr(lang, "gui_m.export.svg_btn"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ExportViewSnapshot {
                        view: SnapshotViewKind::Dashboard,
                        format: SnapshotExportFormat::Svg,
                    },
                );
            })
            .build(k)
            .label(tr(lang, "gui_m.export.svg_a11y"))
            .key("dashboard-export-svg-btn"),
    );
    health_actions.push(
        Button::new(tr(lang, "gui_m.export.png_btn"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ExportViewSnapshot {
                        view: SnapshotViewKind::Dashboard,
                        format: SnapshotExportFormat::Png,
                    },
                );
            })
            .build(k)
            .label(tr(lang, "gui_m.export.png_a11y"))
            .key("dashboard-export-png-btn"),
    );

    bento_card_hero(
        theme,
        "dashboard-health-card",
        tr(lang, "gui.dash.health_score"),
        Some(tr(lang, "gui.dash.health_factors").to_string()),
        health.map(|h| theme.health_color(h.grade)),
        Some(&glyphs::SPARKLE),
        health_actions,
        row()
            .w_full()
            .min_w(0.0)
            .gap(16.0)
            .items_start()
            .flex_wrap()
            .child(render_health_ring_localized(
                theme,
                lang,
                health,
                reduced_motion,
            ))
            .child(factors_col),
    )
}

fn push_arc_segment(
    mut shape: Shape,
    cx: f32,
    cy: f32,
    radius: f32,
    start_frac: f32,
    span_frac: f32,
    stroke: f32,
    color: Color,
) -> Shape {
    if span_frac <= 0.002 {
        return shape;
    }
    let start_angle = -std::f32::consts::FRAC_PI_2 + start_frac * std::f32::consts::TAU;
    let sweep = span_frac.min(1.0) * std::f32::consts::TAU;
    let steps = ((48.0 * span_frac).ceil() as usize).max(3);
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = start_angle + (i as f32 / steps as f32) * sweep;
        pts.push([cx + radius * a.cos(), cy + radius * a.sin()]);
    }
    shape = shape.stroke_with(pts, false, stroke, LineCap::Butt, color);
    shape
}

fn storage_footprint_donut(
    theme: &BroomieTheme,
    free_pct: f32,
    free_label: &str,
    segments: Vec<(f32, Color)>,
    a11y_label: String,
    size: f32,
) -> El {
    let k = &theme.kit;
    let stroke = (size * 0.10).clamp(5.0, 10.0);
    let radius = (size * 0.5 - stroke * 0.55).max(16.0);
    let inner_diam = (radius - stroke * 0.5).max(0.0) * 2.0;
    let track = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        k.c.layer_03
    };
    let ring = canvas_with(move |canvas_size: [f32; 2], _scale: f32| {
        let cx = canvas_size[0] * 0.5;
        let cy = canvas_size[1] * 0.5;
        let r = (canvas_size[0].min(canvas_size[1]) * 0.5 - stroke * 0.55).max(16.0);
        let mut bg_pts = Vec::with_capacity(65);
        for i in 0..=64 {
            let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / 64.0) * std::f32::consts::TAU;
            bg_pts.push([cx + r * a.cos(), cy + r * a.sin()]);
        }
        let mut shape = Shape::new().stroke_with(bg_pts, true, stroke, LineCap::Round, track);
        let mut cursor = 0.0_f32;
        for (frac, color) in &segments {
            if *frac > 0.004 && cursor < 0.998 {
                let clamped = (*frac).min(1.0 - cursor);
                shape = push_arc_segment(shape, cx, cy, r, cursor, clamped, stroke, *color);
                cursor += clamped;
            }
        }
        shape
    })
    .size(size, size);

    let safe_pct = if free_pct.is_finite() {
        free_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    // Compact tile rings (< 84pt) only have room for a single centered percentage;
    // stacking `ty_kpi` (20px) + caption overflows the hole and collides with the arc.
    let center_label = if size >= 84.0 {
        col()
            .absolute(0.0, 0.0)
            .size(size, size)
            .center()
            .gap(1.0)
            .a11y_hidden()
            .child(
                text(format!("{safe_pct:.0}%"))
                    .font(theme.ty_kpi)
                    .color(k.c.text_base),
            )
            .child(text(free_label).font(k.ty.small).color(k.c.text_muted))
    } else {
        let pct_size = (inner_diam * 0.255).clamp(9.5, 11.5);
        let pct_style = TextStyle {
            size: pct_size,
            weight: 600.0,
            line_height: (pct_size * 1.15).round(),
            tracking: -0.2,
            variations: "",
            features: "'tnum' 1",
            ..k.ty.small_medium
        };
        col()
            .absolute(0.0, 0.0)
            .size(size, size)
            .center()
            .a11y_hidden()
            .child(
                text(format!("{safe_pct:.0}%"))
                    .font(pct_style)
                    .color(k.c.text_base),
            )
    };

    el().size(size, size)
        .shrink_by(0.0)
        .role("img")
        .label(a11y_label)
        .child(ring)
        .child(center_label)
}

fn render_smart_care_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let smart_apply_btn = Button::new(tr(lang, "gui.dash.smart_care_run"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Regular)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareRunSafeFixes);
        })
        .build(k)
        .key("dashboard-smart-care-apply-btn");

    let smart_scan_btn = Button::new(tr(lang, "gui.dash.smart_care_scan"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareScan);
        })
        .build(k)
        .key("dashboard-smart-care-scan-btn");

    let smart_preview_btn = Button::new(tr(lang, "gui.dash.smart_care_preview"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .disabled(state.smart_care_report.is_none())
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCarePreviewDryRun);
        })
        .build(k)
        .key("dashboard-smart-care-preview-btn");

    let mut smart_body = col().w_full().min_w(0.0).gap(10.0);

    // Hero reclaimable pulse with RollingText when scan or Smart Care data is available.
    let hero_bytes = state
        .smart_care_report
        .as_ref()
        .map(|r| r.safe_reclaimable_bytes)
        .or_else(|| state.scan_summary.as_ref().map(|s| s.total_bytes))
        .unwrap_or(0);
    if hero_bytes > 0 {
        let pulse_caption = if let Some(rep) = &state.smart_care_report {
            tr_plural_fmt(
                lang,
                "gui_p.dash.safe_items_ready",
                rep.safe_clean_items.len(),
                &[],
            )
        } else if let Some(scan) = &state.scan_summary {
            tr_plural_fmt(lang, "gui_p.dash.scanned_items", scan.items.len(), &[])
        } else {
            String::new()
        };
        smart_body = smart_body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(
                    RollingText::new(
                        "dash-hero-reclaimable-rolling",
                        format_bytes_localized(lang, hero_bytes),
                    )
                    .font(theme.ty_hero)
                    .color(k.c.text_accent)
                    .duration(0.45)
                    .reduced_motion(reduced_motion)
                    .build(k),
                )
                .child(neutral_badge(theme, pulse_caption)),
        );
    }

    smart_body = smart_body.child(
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
        let (health_val, health_sub, health_accent) =
            if let Some(res) = &state.last_smart_care_result {
                let pre = report
                    .pre_health
                    .as_ref()
                    .map(|h| h.score.to_string())
                    .unwrap_or_else(|| "—".to_string());
                let post = res
                    .post_health
                    .as_ref()
                    .map(|h| h.score.to_string())
                    .unwrap_or_else(|| "—".to_string());
                (
                    format!("{pre} → {post}"),
                    tr_fmt(
                        lang,
                        "gui.dash.pre_100_post_100_freed",
                        &[
                            ("pre", &pre),
                            ("post", &post),
                            (
                                "0",
                                &format_bytes_localized(lang, res.clean_summary.freed_bytes),
                            ),
                            ("1", &res.clean_summary.succeeded_count.to_string()),
                            ("2", &res.clean_summary.skipped_count.to_string()),
                            ("3", &res.clean_summary.failed_count.to_string()),
                        ],
                    ),
                    k.c.success.fg,
                )
            } else {
                (
                    pre_score,
                    tr(lang, "gui.dash.health_score").to_string(),
                    k.c.text_base,
                )
            };
        let summary_text = tr_fmt(
            lang,
            "gui.dash.skipped_non_safe_optimizations_health",
            &[
                ("0", &report.skipped_non_safe_count.to_string()),
                ("1", &report.optimizations.recommendations.len().to_string()),
                (
                    "pre_score",
                    &report
                        .pre_health
                        .as_ref()
                        .map(|h| format!("{}/100", h.score))
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ],
        );
        // Review strip: one compact line per signal (safe fixes · health · needs review),
        // so the hero card keeps the same height as the unscanned state.
        let peek_chip = |label: String, value: String, color: Color| {
            row()
                .role("group")
                .label(format!("{label}: {value}"))
                .shrink()
                .min_w(0.0)
                .gap(5.0)
                .center_y()
                .child(
                    text(label)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(value)
                        .font(theme.ty_mono_num)
                        .color(color)
                        .shrink_by(0.0),
                )
        };
        let peek = row()
            .key("dashboard-smart-care-stats-grid")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(peek_chip(
                tr(lang, "gui.dash.peek_safe_fixes").to_string(),
                tr_plural_fmt(
                    lang,
                    "gui_p.dash.items_size",
                    report.safe_clean_items.len(),
                    &[(
                        "bytes",
                        &format_bytes_localized(lang, report.safe_reclaimable_bytes),
                    )],
                ),
                k.c.text_accent,
            ))
            .child(peek_chip(
                tr(lang, "gui.dash.peek_health_delta").to_string(),
                format!("{health_val} · {health_sub}"),
                health_accent,
            ))
            .child(peek_chip(
                tr(lang, "gui.dash.peek_needs_review").to_string(),
                summary_text,
                k.c.info.fg,
            ));
        smart_body = smart_body.child(peek);
    } else if !state.smart_care_scanning {
        let steps_raw = tr(lang, "gui.dash.1_scan_safe_junk_2");
        let step_parts: Vec<&str> = steps_raw
            .split('→')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let mut step_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for (idx, part) in step_parts.iter().enumerate() {
            let label = part
                .trim_start_matches(|c: char| c.is_ascii_digit() || c == '.')
                .trim();
            step_row = step_row.child(
                row()
                    .shrink()
                    .min_w(0.0)
                    .px(8.0)
                    .py(4.0)
                    .gap(5.0)
                    .center_y()
                    .radius(999.0)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_weak)
                    .child(
                        el().size(16.0, 16.0)
                            .radius(8.0)
                            .shrink_by(0.0)
                            .center()
                            .fill(k.c.text_accent.alpha(0.16))
                            .child(
                                text((idx + 1).to_string())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_accent),
                            ),
                    )
                    .child(
                        text(label)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
        smart_body = smart_body.child(
            col()
                .key("dashboard-smart-care-unscanned-hint")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(10.0)
                .gap(7.0)
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(step_row)
                .child(
                    text(tr(lang, "gui.dash.smart_care_unscanned_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    if let Some(fc) = &state.disk_forecast
        && let (Some(mount), Some(days)) = (&fc.soonest_exhaustion_mount, fc.min_days_remaining)
    {
        let mut fc_summary = tr_fmt(
            lang,
            "gui_m.forecast.soonest",
            &[("mount", mount), ("days", &format_decimal(lang, days, 1))],
        );
        if hero_bytes > 0
            && let Some(vol) = fc.volumes.iter().find(|v| v.mount_point == *mount)
        {
            let est = vol
                .buy_days_reclaim_estimate
                .clone()
                .unwrap_or_else(|| vol.estimate_buy_days(hero_bytes));
            if let Some(extra) = est.extra_days_gained
                && extra > 0.0
            {
                let buy_txt = tr_fmt(
                    lang,
                    "gui_m.forecast.buy_days",
                    &[
                        ("days", &format_decimal(lang, extra, 1)),
                        (
                            "bytes",
                            &format_bytes_localized(lang, est.candidate_reclaim_bytes),
                        ),
                    ],
                );
                fc_summary = format!("{fc_summary} • {buy_txt}");
            }
        }
        smart_body = smart_body.child(
            row()
                .w_full()
                .min_w(0.0)
                .radius(k.radius.md)
                .fill(k.c.warning.bg)
                .border(1.0, k.c.warning.border)
                .child(el().w(3.0).radius(2.0).fill(k.c.warning.fg).a11y_hidden())
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .px(10.0)
                        .py(6.0)
                        .gap(1.0)
                        .child(
                            text(tr(lang, "gui_m.forecast.title"))
                                .font(k.ty.small_medium)
                                .color(k.c.warning.fg)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            text(fc_summary)
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        );
    }

    // Reclaimable breakdown + proportional bar + quick Clean Safe Items CTA
    let mut by_cat: HashMap<CleanerCategory, u64> = HashMap::new();
    if let Some(scan) = &state.scan_summary {
        for item in &scan.items {
            *by_cat.entry(item.category).or_insert(0) += item.size_bytes;
        }
    }
    let clean_safe_btn = Button::new(tr(lang, "gui.cleaner.clean_safe"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanSafeItems);
        })
        .build(k)
        .key("dashboard-clean-safe-btn");

    let mut quick_cleaner_col = col().w_full().min_w(0.0).gap(8.0).pt(4.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                text(tr(lang, "dash.reclaimable"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(spacer())
            .child(clean_safe_btn)
            .child(
                Button::new(tr(lang, "nav.section.cleaner"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Cleaner));
                    })
                    .build(k),
            ),
    );
    if !by_cat.is_empty() {
        let mut entries: Vec<(CleanerCategory, u64)> = by_cat.into_iter().collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.1));
        let total_cat_bytes: u64 = entries.iter().map(|(_, b)| *b).sum::<u64>().max(1);

        let mut seg_bar = row()
            .w_full()
            .h(10.0)
            .gap(2.0)
            .radius(5.0)
            .continuous_corners()
            .clip_soft(0.0)
            .fill(k.c.layer_02);
        let mut cat_pills = row()
            .key("dashboard-category-breakdown")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for (idx, (cat, bytes)) in entries.into_iter().take(4).enumerate() {
            let color = theme.chart_palette[idx % theme.chart_palette.len()];
            let target_section = if is_dev_category(cat) {
                GuiSection::DevCaches
            } else {
                GuiSection::Cleaner
            };
            let share_pct = (bytes as f64 / total_cat_bytes as f64) * 100.0;
            let pill_label = format!(
                "{}: {} ({share_pct:.0}%)",
                format_cleaner_category_localized(lang, cat),
                format_bytes_localized(lang, bytes)
            );
            seg_bar = seg_bar.child(
                el().grow((bytes as f32).max(1.0))
                    .min_w(4.0)
                    .h(10.0)
                    .radius(3.0)
                    .fill(color),
            );
            cat_pills = cat_pills.child(
                row()
                    .role("button")
                    .label(pill_label.clone())
                    .shrink()
                    .min_w(0.0)
                    .px(8.0)
                    .py(3.5)
                    .gap(5.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .continuous_corners()
                    .fill(k.c.layer_02)
                    .hover_fill(k.c.layer_03)
                    .border(1.0, k.c.border_weak)
                    .hover_border(color.alpha(0.55))
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(target_section));
                    })
                    .child(
                        el().size(7.0, 7.0)
                            .radius(3.5)
                            .shrink_by(0.0)
                            .fill(color)
                            .a11y_hidden(),
                    )
                    .child(
                        text(pill_label)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
        quick_cleaner_col = quick_cleaner_col.child(seg_bar).child(cat_pills);
    }
    smart_body = smart_body.child(quick_cleaner_col);

    // Actionable Deletion Mode pill anchored cleanly inside Smart Care card
    // (static OS/runtime/autostart badges live in About).
    let mode_label = format_deletion_mode_localized(lang, state.deletion_mode);
    let mode_pill_text = format!("{}: {mode_label}", tr(lang, "delete_mode.label"));
    let deletion_mode_pill = row()
        .key("dashboard-deletion-mode-pill")
        .role("button")
        .label(mode_pill_text.clone())
        .focusable(true)
        .h(22.0)
        .px(8.0)
        .gap(5.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_02)
        .hover_fill(k.c.layer_03)
        .border(1.0, k.c.border_weak)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::OpenSettingsTab(crate::state::SettingsTab::CleaningVault),
            );
        })
        .child(
            text(mode_pill_text)
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .a11y_hidden(),
        );
    smart_body = smart_body.child(
        row()
            .w_full()
            .min_w(0.0)
            .pt(6.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(deletion_mode_pill),
    );

    let (status_text, status_role) = if state.smart_care_applying {
        (tr(lang, "gui.dash.smart_status_applying"), k.c.info)
    } else if state.smart_care_scanning {
        (tr(lang, "gui.dash.smart_status_scanning"), k.c.info)
    } else if state
        .smart_care_context
        .as_ref()
        .is_some_and(|c| !c.should_run)
    {
        (tr(lang, "gui.dash.smart_status_deferred"), k.c.warning)
    } else if state.smart_care_report.is_some() {
        (tr(lang, "gui.dash.smart_status_report"), k.c.success)
    } else {
        (tr(lang, "gui.dash.smart_status_ready"), k.c.success)
    };

    bento_card_hero(
        theme,
        "dashboard-smart-care-card",
        tr(lang, "dash.smart_care_label"),
        Some(tr(lang, "gui.dash.smart_care_desc").to_string()),
        Some(k.c.text_accent),
        Some(&glyphs::SPARKLE),
        vec![status_pill(
            theme,
            status_text,
            status_role.fg,
            status_role.bg,
            status_role.border,
        )],
        smart_body,
    )
}

fn render_metrics_grid<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    is_wide_2col: bool,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    // Tile 1: Reclaimable -> Cleaner
    let (reclaimable_text, reclaimable_detail, reclaimable_ratio, reclaimable_delta) = state
        .scan_summary
        .as_ref()
        .map(|s| {
            let ratio = if s.total_bytes == 0 {
                0.0
            } else {
                (s.selected_bytes as f32 / s.total_bytes as f32).clamp(0.0, 1.0)
            };
            (
                format_bytes_localized(lang, s.total_bytes),
                tr_plural_fmt(
                    lang,
                    "gui_p.dash.items_selected",
                    s.items.len(),
                    &[("bytes", &format_bytes_localized(lang, s.selected_bytes))],
                ),
                ratio,
                Some((
                    format!("{} {}", s.items.len(), tr(lang, "dash.items")),
                    k.c.text_accent,
                )),
            )
        })
        .unwrap_or_else(|| {
            (
                "—".to_string(),
                tr(lang, "gui.dash.no_scan_yet").to_string(),
                0.0,
                None,
            )
        });

    let mut tile_reclaimable = metric_tile_v2(
        "metric-reclaimable",
        tr(lang, "dash.reclaimable"),
        reclaimable_text,
    )
    .detail(reclaimable_detail)
    .accent(k.c.text_accent)
    .icon(&glyphs::SPARKLE)
    .rolling(true)
    .reduced_motion(reduced_motion)
    .progress(reclaimable_ratio, k.c.text_accent);
    if let Some((delta_lbl, delta_col)) = reclaimable_delta {
        tile_reclaimable = tile_reclaimable.delta(delta_lbl, delta_col);
    }
    let tile_reclaimable = tile_reclaimable
        .build_clickable(theme, GuiAction::Navigate(GuiSection::Cleaner), dispatch)
        .min_w(0.0)
        .w_full()
        .h_full();

    // Tile 2: Disk Free (segmented capacity ring: free vs used-with-junk, plus junk callout) -> Disk
    let disk_free_title = tr(lang, "gui.dash.disk_free");
    let junk_here = state
        .scan_summary
        .as_ref()
        .map_or(0u64, |scan| scan.items.iter().map(|i| i.size_bytes).sum());
    let tile_disk_free = {
        let (disk_val, mount_label, cap_line, free_frac, disk_accent, junk_frac, badge_opt) = state
            .resources
            .as_ref()
            .and_then(|r| r.disks.first())
            .map(|d| {
                let used = d.total_bytes.saturating_sub(d.available_bytes);
                let used_frac = if d.total_bytes == 0 {
                    1.0
                } else {
                    (used as f64 / d.total_bytes as f64).clamp(0.0, 1.0) as f32
                };
                let free_frac = (1.0 - used_frac).clamp(0.0, 1.0);
                let free_pct = free_frac * 100.0;
                let style = status_bar_style(theme, StatusBarKind::DiskSpace, used_frac, 5.0);
                let mount = d.mount_point.display().to_string();
                let junk_frac = if d.total_bytes == 0 {
                    0.0
                } else {
                    (junk_here.min(used) as f64 / d.total_bytes as f64).clamp(0.0, 1.0) as f32
                };
                let badge = tr_fmt(
                    lang,
                    "gui.dash.free",
                    &[("free_pct", &format!("{free_pct:.0}"))],
                );
                (
                    format_bytes_localized(lang, d.available_bytes),
                    mount,
                    if junk_here > 0 {
                        format!(
                            "{} {} / {} · {} {}",
                            tr(lang, "gui.dash.used_short"),
                            format_bytes_localized(lang, used),
                            format_bytes_localized(lang, d.total_bytes),
                            tr(lang, "gui.dash.reclaimable_junk_caption"),
                            format_bytes_localized(lang, junk_here.min(used)),
                        )
                    } else {
                        format!(
                            "{} {} / {}",
                            tr(lang, "gui.dash.used_short"),
                            format_bytes_localized(lang, used),
                            format_bytes_localized(lang, d.total_bytes)
                        )
                    },
                    free_frac,
                    style.fill,
                    junk_frac,
                    Some((badge, style.fill)),
                )
            })
            .unwrap_or_else(|| {
                (
                    "—".to_string(),
                    tr(lang, "gui.dash.no_volumes").to_string(),
                    String::new(),
                    0.0,
                    k.c.success.fg,
                    0.0,
                    None,
                )
            });

        // Ring: free (success) · reclaimable junk (accent, subset of used) · other used (muted).
        // When no volume is loaded (`badge_opt.is_none()`), leave segments empty so only the track draws.
        let segments = if badge_opt.is_some() {
            let used_frac_total = (1.0 - free_frac).clamp(0.0, 1.0);
            let junk_other = junk_frac.clamp(0.0, used_frac_total);
            let other_used = (used_frac_total - junk_other).clamp(0.0, 1.0);
            vec![
                (free_frac, disk_accent),
                (junk_other, k.c.text_accent),
                (other_used, k.c.text_faint.alpha(0.55)),
            ]
        } else {
            Vec::new()
        };
        let ring = storage_footprint_donut(
            theme,
            free_frac * 100.0,
            tr(lang, "gui.dash.free_short"),
            segments,
            format!("{disk_free_title}: {disk_val}"),
            54.0,
        );

        let mut header_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .child(
                icon(&glyphs::FOLDER, 13.0)
                    .color(disk_accent)
                    .shrink_by(0.0)
                    .a11y_hidden(),
            )
            .child(
                text(disk_free_title)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
            );
        if let Some((badge_lbl, badge_color)) = badge_opt {
            header_row = header_row.child(
                el().h(18.0)
                    .px(6.0)
                    .center()
                    .shrink_by(0.0)
                    .radius(k.radius.sm)
                    .continuous_corners()
                    .fill(badge_color.alpha(if theme.dark { 0.14 } else { 0.12 }))
                    .border(1.0, badge_color.alpha(0.32))
                    .child(text(badge_lbl).font(theme.ty_mono_num).color(badge_color)),
            );
        }

        let value_body = row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        RollingText::new("metric-health-rolling", disk_val.clone())
                            .font(theme.ty_kpi)
                            .color(k.c.text_base)
                            .duration(0.35)
                            .reduced_motion(reduced_motion)
                            .build(k),
                    )
                    .child(
                        text(format!("{mount_label} · {cap_line}"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(ring);

        // Capacity split: free · reclaimable junk · other used (matches the ring's colors).
        let junk_frac_bar = junk_frac.min(1.0 - free_frac).clamp(0.0, 1.0);
        let other_bar = (1.0 - free_frac - junk_frac_bar).clamp(0.0, 1.0);
        let mut capacity_bar = row()
            .key("metric-health-progress")
            .w_full()
            .min_w(0.0)
            .h(6.0)
            .gap(2.0)
            .radius(3.0)
            .continuous_corners()
            .fill(if theme.is_high_contrast() {
                k.c.bg_deep
            } else {
                k.c.layer_03
            })
            .a11y_hidden();
        for (frac, color) in [
            (free_frac, disk_accent),
            (junk_frac_bar, k.c.text_accent),
            (other_bar, k.c.text_faint.alpha(0.45)),
        ] {
            if frac > 0.004 {
                capacity_bar =
                    capacity_bar.child(el().grow(frac).min_w(3.0).h_full().radius(3.0).fill(color));
            }
        }

        let base = col()
            .key("metric-health")
            .role("button")
            .label(format!("{disk_free_title}: {disk_val}"))
            .focusable(true)
            .grow(1.0)
            .min_w(0.0)
            .w_full()
            .h_full()
            .padding(12.0)
            .gap(7.0)
            .child(header_row)
            .child(value_body)
            .child(capacity_bar);
        let mut styled = apply_card_surface(base, theme, k.radius.lg)
            .hover_border(if theme.is_high_contrast() {
                k.c.border_strong
            } else {
                disk_accent.alpha(0.55)
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(GuiSection::Disk));
            });
        if !reduced_motion {
            styled = styled.press_scale(0.985);
        }
        styled
    };

    // Tile 3: Coding Agents -> Agents
    let (agents_val, agents_detail, agents_ratio, agents_accent, agents_delta) = state
        .agents
        .as_ref()
        .map(|a| {
            let anomalies = a.zombie_count + a.orphan_count + a.runaway_count;
            let color = if anomalies > 0 {
                k.c.warning.fg
            } else {
                k.c.success.fg
            };
            let ratio = if a.total_agents == 0 {
                0.0
            } else {
                (a.active_count as f32 / a.total_agents as f32).clamp(0.0, 1.0)
            };
            (
                tr_args(lang, "gui.dash.agents", &[&a.total_agents.to_string()]),
                tr_fmt(
                    lang,
                    "gui.dash.active_anomalies",
                    &[
                        ("0", &a.active_count.to_string()),
                        ("anomalies", &anomalies.to_string()),
                    ],
                ),
                ratio,
                color,
                Some((
                    if anomalies > 0 {
                        format!("{anomalies}!")
                    } else {
                        tr_args(lang, "gui.dash.ok", &[&a.active_count.to_string()])
                    },
                    color,
                )),
            )
        })
        .unwrap_or_else(|| {
            (
                tr(lang, "gui.dash.0_agents").to_string(),
                tr(lang, "gui.dash.not_scanned").to_string(),
                0.0,
                k.c.text_muted,
                None,
            )
        });

    let mut tile_agents =
        metric_tile_v2("metric-agents", tr(lang, "dash.agent_health"), agents_val)
            .detail(agents_detail)
            .accent(agents_accent)
            .icon(&glyphs::CHECK)
            .reduced_motion(reduced_motion)
            .progress(agents_ratio, agents_accent);
    if let Some((delta_lbl, delta_col)) = agents_delta {
        tile_agents = tile_agents.delta(delta_lbl, delta_col);
    }
    let tile_agents = tile_agents
        .build_clickable(theme, GuiAction::Navigate(GuiSection::Agents), dispatch)
        .min_w(0.0)
        .w_full()
        .h_full();

    // Tile 4: CPU & Memory -> Monitor
    let (cpu_ram_val, cpu_ram_detail, mem_ratio, mem_color, cpu_delta) = state
        .resources
        .as_ref()
        .map(|r| {
            let mem_frac = if r.mem_total_bytes == 0 {
                0.0
            } else {
                (r.mem_used_bytes as f64 / r.mem_total_bytes as f64).clamp(0.0, 1.0) as f32
            };
            let style = status_bar_style(theme, StatusBarKind::Memory, mem_frac, 5.0);
            (
                format!("{:.1}% CPU", r.cpu_total_percent),
                format!(
                    "RAM {} / {} · ↓{}",
                    format_bytes_localized(lang, r.mem_used_bytes),
                    format_bytes_localized(lang, r.mem_total_bytes),
                    format_rate_localized(lang, r.net_rx_bytes_per_sec)
                ),
                mem_frac,
                style.fill,
                Some((format!("{:.0}% RAM", mem_frac * 100.0), style.fill)),
            )
        })
        .unwrap_or_else(|| {
            (
                "—".to_string(),
                tr(lang, "gui.dash.no_sample").to_string(),
                0.0,
                k.c.info.fg,
                None,
            )
        });

    let mut tile_cpu_ram = metric_tile_v2(
        "metric-cpu-ram",
        tr(lang, "gui.dash.cpu_mem_title"),
        cpu_ram_val,
    )
    .detail(cpu_ram_detail)
    .accent(k.c.text_base)
    .icon(&glyphs::CLOCK)
    .reduced_motion(reduced_motion)
    .progress(mem_ratio, mem_color);
    if let Some((delta_lbl, delta_col)) = cpu_delta {
        tile_cpu_ram = tile_cpu_ram.delta(delta_lbl, delta_col);
    }
    let tile_cpu_ram = tile_cpu_ram
        .build_clickable(theme, GuiAction::Navigate(GuiSection::Monitor), dispatch)
        .min_w(0.0)
        .w_full()
        .h_full();

    if is_wide_2col {
        row()
            .key("dashboard-metrics")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .items_stretch()
            .child(el().grow(1.0).shrink().min_w(0.0).child(tile_reclaimable))
            .child(el().grow(1.0).shrink().min_w(0.0).child(tile_disk_free))
            .child(el().grow(1.0).shrink().min_w(0.0).child(tile_agents))
            .child(el().grow(1.0).shrink().min_w(0.0).child(tile_cpu_ram))
    } else {
        col()
            .key("dashboard-metrics")
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .items_stretch()
                    .child(el().grow(1.0).shrink().min_w(0.0).child(tile_reclaimable))
                    .child(el().grow(1.0).shrink().min_w(0.0).child(tile_disk_free)),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(10.0)
                    .items_stretch()
                    .child(el().grow(1.0).shrink().min_w(0.0).child(tile_agents))
                    .child(el().grow(1.0).shrink().min_w(0.0).child(tile_cpu_ram)),
            )
    }
}

fn render_storage_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // Junk caveat totals split by domain (developer artifacts vs system/app junk).
    let (dev_bytes, sys_bytes) = state.scan_summary.as_ref().map_or((0u64, 0u64), |scan| {
        let mut dev = 0u64;
        let mut sys = 0u64;
        for item in &scan.items {
            if is_dev_category(item.category) {
                dev += item.size_bytes;
            } else {
                sys += item.size_bytes;
            }
        }
        (dev, sys)
    });
    let total_junk_bytes = dev_bytes.saturating_add(sys_bytes);
    let scan_item_count = state
        .scan_summary
        .as_ref()
        .map_or(0, |scan| scan.items.len());
    let sys_color = k.c.text_accent;
    let dev_color = k.c.info.fg;
    let primary_total_bytes = state
        .resources
        .as_ref()
        .and_then(|r| r.disks.first())
        .map(|d| d.total_bytes)
        .unwrap_or(0);

    // 1. Per-volume utilization rows: a large `used / total` readout with a stacked share bar.
    if let Some(res) = &state.resources
        && !res.disks.is_empty()
    {
        for (idx, disk) in res.disks.iter().enumerate().take(3) {
            let total = disk.total_bytes.max(1);
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let used_frac = (used as f64 / total as f64).clamp(0.0, 1.0) as f32;
            let free_frac = (1.0 - used_frac).clamp(0.0, 1.0);
            let style = status_bar_style(theme, StatusBarKind::DiskSpace, used_frac, 8.0);
            let mount = disk.mount_point.display().to_string();
            let free_pct = free_frac * 100.0;

            // Primary volume also shows how much of its used space is reclaimable junk.
            let junk_share_of_used = if idx == 0 && used > 0 {
                total_junk_bytes.min(used) as f32 / used as f32
            } else {
                0.0
            };

            let mut bar = row()
                .w_full()
                .min_w(0.0)
                .h(12.0)
                .gap(2.0)
                .radius(6.0)
                .continuous_corners()
                .fill(k.c.layer_03)
                .a11y_hidden();
            if junk_share_of_used > 0.004 {
                let junk_part = used_frac * junk_share_of_used.clamp(0.0, 1.0);
                bar = bar.child(
                    el().grow(junk_part)
                        .min_w(4.0)
                        .h_full()
                        .radius(5.0)
                        .fill(sys_color.alpha(0.85)),
                );
                bar = bar.child(
                    el().grow((used_frac - junk_part).max(0.0))
                        .min_w(0.0)
                        .h_full()
                        .radius(5.0)
                        .fill(style.fill),
                );
            } else if used_frac > 0.004 {
                bar = bar.child(
                    el().grow(used_frac)
                        .min_w(4.0)
                        .h_full()
                        .radius(5.0)
                        .fill(style.fill),
                );
            }
            if free_frac > 0.004 {
                bar = bar.child(
                    el().grow(free_frac)
                        .min_w(4.0)
                        .h_full()
                        .radius(5.0)
                        .fill(k.c.success.fg.alpha(0.35)),
                );
            }

            let summary = format!(
                "{} · {} · {}",
                tr_fmt(
                    lang,
                    "gui.dash.volume_headline",
                    &[
                        ("free", &format_bytes_localized(lang, disk.available_bytes)),
                        ("pct", &format!("{free_pct:.0}")),
                    ],
                ),
                tr_fmt(
                    lang,
                    "gui.dash.volume_used_of",
                    &[
                        ("used", &format_bytes_localized(lang, used)),
                        ("total", &format_bytes_localized(lang, disk.total_bytes)),
                    ],
                ),
                disk.name.clone()
            );

            body = body.child(
                col()
                    .key(format!("dashboard-disk-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(6.0)
                    .gap(4.0)
                    .radius(k.radius.md)
                    .continuous_corners()
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .center_y()
                            .child(
                                icon(&glyphs::FOLDER, 12.0)
                                    .color(style.fill)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(mount)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(
                                text(summary)
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0),
                            ),
                    )
                    .child(bar),
            );
        }
    } else {
        body = body.child(
            text(tr(lang, "gui.dash.no_volumes"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // 2. Junk composition: reclaimable total + share of volume, then the two domains as tiles.
    let junk_denom = total_junk_bytes.max(1) as f64;
    let sys_share = if total_junk_bytes == 0 {
        0.0
    } else {
        (sys_bytes as f64 / junk_denom) * 100.0
    };
    let dev_share = if total_junk_bytes == 0 {
        0.0
    } else {
        (dev_bytes as f64 / junk_denom) * 100.0
    };
    let junk_pct_of_volume = if primary_total_bytes > 0 && total_junk_bytes > 0 {
        format!(
            "{:.1}%",
            (total_junk_bytes as f64 / primary_total_bytes as f64) * 100.0
        )
    } else {
        String::new()
    };

    let mut junk_bar = row()
        .w_full()
        .min_w(0.0)
        .h(8.0)
        .gap(2.0)
        .radius(4.0)
        .continuous_corners()
        .fill(k.c.layer_03)
        .a11y_hidden();
    if total_junk_bytes > 0 {
        if sys_bytes > 0 {
            junk_bar = junk_bar.child(
                el().grow(sys_bytes as f32)
                    .min_w(4.0)
                    .h_full()
                    .radius(4.0)
                    .fill(sys_color),
            );
        }
        if dev_bytes > 0 {
            junk_bar = junk_bar.child(
                el().grow(dev_bytes as f32)
                    .min_w(4.0)
                    .h_full()
                    .radius(4.0)
                    .fill(dev_color),
            );
        }
    }

    let domain_tile = |label: &str, bytes: u64, share: f64, color: Color, target: GuiSection| {
        col()
            .role("button")
            .label(format!("{label}: {}", format_bytes_localized(lang, bytes)))
            .focusable(true)
            .grow(1.0)
            .shrink()
            .min_w(140.0)
            .px(10.0)
            .py(6.0)
            .gap(4.0)
            .radius(k.radius.md)
            .continuous_corners()
            .fill(k.c.layer_02)
            .hover_fill(k.c.layer_03)
            .border(1.0, k.c.border_weak)
            .hover_border(color.alpha(0.55))
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(target));
            })
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        el().size(7.0, 7.0)
                            .radius(3.5)
                            .shrink_by(0.0)
                            .fill(color)
                            .a11y_hidden(),
                    )
                    .child(
                        text(label)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(
                        text(format_bytes_localized(lang, bytes))
                            .font(theme.ty_mono_num)
                            .color(color)
                            .shrink_by(0.0),
                    )
                    .child(
                        text(format!("{share:.0}%"))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_faint)
                            .shrink_by(0.0),
                    ),
            )
    };

    body = body.child(
        col()
            .w_full()
            .min_w(0.0)
            .pt(2.0)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        text(tr(lang, "gui.dash.reclaimable_now"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(
                        text(tr_plural_fmt(
                            lang,
                            "gui_p.dash.items_size",
                            scan_item_count,
                            &[("bytes", &format_bytes_localized(lang, total_junk_bytes))],
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child({
                        if junk_pct_of_volume.is_empty() {
                            el().size(0.0, 0.0).a11y_hidden()
                        } else {
                            row()
                                .h(18.0)
                                .px(6.0)
                                .center_y()
                                .shrink_by(0.0)
                                .radius(k.radius.sm)
                                .continuous_corners()
                                .fill(k.c.layer_02)
                                .border(1.0, k.c.border_weak)
                                .child(
                                    text(tr_fmt(
                                        lang,
                                        "gui.dash.volume_share",
                                        &[("pct", &junk_pct_of_volume)],
                                    ))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted),
                                )
                        }
                    }),
            )
            .child(junk_bar)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .child(domain_tile(
                        tr(lang, "gui.dash.sys_footprint"),
                        sys_bytes,
                        sys_share,
                        sys_color,
                        GuiSection::Cleaner,
                    ))
                    .child(domain_tile(
                        tr(lang, "gui.dash.dev_footprint"),
                        dev_bytes,
                        dev_share,
                        dev_color,
                        GuiSection::DevCaches,
                    )),
            ),
    );

    // 3. Headroom forecast line, when the monitor has one for this volume.
    if let Some(fc) = &state.disk_forecast
        && let (Some(mount), Some(days)) = (&fc.soonest_exhaustion_mount, fc.min_days_remaining)
    {
        let mut est = tr_fmt(
            lang,
            "gui_m.forecast.soonest",
            &[("mount", mount), ("days", &format_decimal(lang, days, 1))],
        );
        if total_junk_bytes > 0
            && let Some(vol) = fc.volumes.iter().find(|v| v.mount_point == *mount)
            && let Some(extra) = vol
                .buy_days_reclaim_estimate
                .clone()
                .unwrap_or_else(|| vol.estimate_buy_days(total_junk_bytes))
                .extra_days_gained
            && extra > 0.0
        {
            est = format!(
                "{est} · {}",
                tr_fmt(
                    lang,
                    "gui_m.forecast.buy_days",
                    &[
                        ("days", &format_decimal(lang, extra, 1)),
                        ("bytes", &format_bytes_localized(lang, total_junk_bytes)),
                    ],
                )
            );
        }
        body = body.child(callout_banner(
            theme,
            "dashboard-storage-forecast",
            tr(lang, "gui_m.forecast.title"),
            est,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            vec![],
        ));
    }

    bento_card(
        theme,
        "dashboard-storage-card",
        tr(lang, "gui.dash.storage_health"),
        Some(tr(lang, "gui.dash.storage_health_desc").to_string()),
        Some(k.c.success.fg),
        Some(&glyphs::FOLDER),
        vec![
            Button::new(tr(lang, "nav.section.disk"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Disk));
                })
                .build(k)
                .key("dashboard-goto-disk-btn"),
        ],
        body,
    )
}

#[allow(clippy::too_many_arguments)]
fn quick_jump_tile<S: GuiHost>(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    meta: String,
    ic: &'static Icon,
    accent: Color,
    target: GuiSection,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let base_skin = ButtonSkin::for_variant(k, ButtonVariant::Outline);
    let skin = ButtonSkin {
        fill: k.c.layer_02,
        ring: Some((1.0, k.c.border_weak)),
        hover: k.on(k.c.hover, k.c.layer_02),
        pressed: k.on(k.c.pressed, k.c.layer_02),
        ..base_skin
    };

    let mut tile = row()
        .key(key.to_string())
        .role("button")
        .label(format!("{title} ({meta})"))
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(7.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.md)
        .continuous_corners()
        .hover_border(if theme.is_high_contrast() {
            k.c.border_strong
        } else {
            accent.alpha(0.5)
        })
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(target));
        })
        .child(
            el().size(24.0, 24.0)
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(k.c.layer_01)
                .center()
                .child(icon(ic, 13.0).color(accent))
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(title)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(meta)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            icon(&glyphs::CHEVRON_RIGHT, 12.0)
                .color(k.c.text_faint)
                .a11y_hidden(),
        );
    if !reduced_motion {
        tile = tile.press_scale(0.985);
    }
    skin.paint(k, tile, State::Rest, true)
}

fn render_quick_actions_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let cleaner_meta = state
        .scan_summary
        .as_ref()
        .map(|s| format_bytes_localized(lang, s.total_bytes))
        .unwrap_or_else(|| tr(lang, "gui.dash.not_scanned").to_string());

    let dev_bytes: u64 = state
        .scan_summary
        .as_ref()
        .map(|s| {
            s.items
                .iter()
                .filter(|i| is_dev_category(i.category))
                .map(|i| i.size_bytes)
                .sum()
        })
        .unwrap_or(0);
    let dev_meta = if dev_bytes > 0 {
        format_bytes_localized(lang, dev_bytes)
    } else {
        tr(lang, "gui.dash.not_scanned").to_string()
    };

    let disk_meta = state
        .resources
        .as_ref()
        .and_then(|r| r.disks.first())
        .map(|d| {
            format!(
                "{} {}",
                format_bytes_localized(lang, d.available_bytes),
                tr(lang, "gui.dash.free_short")
            )
        })
        .unwrap_or_else(|| tr(lang, "nav.section.disk").to_string());

    let monitor_meta = state
        .resources
        .as_ref()
        .map(|r| format!("{:.1}% CPU", r.cpu_total_percent))
        .unwrap_or_else(|| tr(lang, "gui.dash.no_sample").to_string());

    let agents_meta = state
        .agents
        .as_ref()
        .map(|a| {
            tr_args(
                lang,
                "gui.dash.active",
                &[&a.active_count.to_string(), &a.total_agents.to_string()],
            )
        })
        .unwrap_or_else(|| tr(lang, "gui.dash.not_scanned").to_string());

    let opt_meta = state
        .optimizations
        .as_ref()
        .map(|o| tr_plural_fmt(lang, "gui_p.dash.recs", o.recommendations.len(), &[]))
        .unwrap_or_else(|| tr(lang, "gui.dash.23_rules").to_string());

    let rows = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-cleaner",
                    tr(lang, "nav.section.cleaner"),
                    cleaner_meta,
                    &glyphs::SPARKLE,
                    k.c.text_accent,
                    GuiSection::Cleaner,
                    reduced_motion,
                    dispatch,
                )))
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-dev",
                    tr(lang, "nav.section.dev_caches"),
                    dev_meta,
                    &glyphs::FILE_CODE,
                    k.c.info.fg,
                    GuiSection::DevCaches,
                    reduced_motion,
                    dispatch,
                ))),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-disk",
                    tr(lang, "nav.section.disk"),
                    disk_meta,
                    &glyphs::FOLDER,
                    k.c.success.fg,
                    GuiSection::Disk,
                    reduced_motion,
                    dispatch,
                )))
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-monitor",
                    tr(lang, "nav.section.monitor"),
                    monitor_meta,
                    &glyphs::CLOCK,
                    theme.chart_palette[0],
                    GuiSection::Monitor,
                    reduced_motion,
                    dispatch,
                ))),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-agents",
                    tr(lang, "nav.section.agents"),
                    agents_meta,
                    &glyphs::CHECK,
                    k.c.warning.fg,
                    GuiSection::Agents,
                    reduced_motion,
                    dispatch,
                )))
                .child(el().grow(1.0).shrink().min_w(0.0).child(quick_jump_tile(
                    theme,
                    "dashboard-quick-jump-optimize",
                    tr(lang, "nav.section.optimize"),
                    opt_meta,
                    &glyphs::ARROW_RIGHT,
                    theme.chart_palette[4 % theme.chart_palette.len()],
                    GuiSection::Optimize,
                    reduced_motion,
                    dispatch,
                ))),
        );

    let trailing = if state.unread_error_count > 0 {
        vec![
            Button::new(format!(
                "{} ({})",
                tr(lang, "nav.section.logs"),
                state.unread_error_count
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::Navigate(GuiSection::Logs));
            })
            .build(k),
        ]
    } else {
        vec![
            Button::new(tr(lang, "nav.section.settings"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Settings));
                })
                .build(k),
        ]
    };

    bento_card(
        theme,
        "dashboard-actions-card",
        tr(lang, "dash.quick_actions"),
        Some(tr(lang, "gui.dash.quick_actions_desc").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::ARROW_RIGHT),
        trailing,
        rows,
    )
}

fn short_date_label(date: &str) -> String {
    let bytes = date.as_bytes();
    if bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && let Some(slice) = date.get(5..10)
    {
        slice.to_string()
    } else {
        date.to_string()
    }
}

fn render_analytics_zero_data_card<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let cta = Button::new(tr(lang, "gui.dash.smart_care_scan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .icon(&glyphs::SPARKLE)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SmartCareScan);
        })
        .build(k)
        .key("dashboard-analytics-scan-cta");

    let desc = tr(lang, "gui.dash.no_reclaimed_space_recorded_yet");

    empty_state_card(
        theme,
        "dashboard-analytics-empty",
        &glyphs::SPARKLE,
        Some(k.c.text_accent),
        tr(lang, "analytics.title"),
        desc,
        Some(cta),
    )
}

struct AnalyticsChartPoint {
    label: String,
    full_date: String,
    bytes: u64,
}

fn bucket_analytics_daily(
    daily: &[broomie_core::storage::DailyReclaimedBucket],
    active_days: i64,
) -> Vec<AnalyticsChartPoint> {
    if active_days >= 90 && daily.len() > 30 {
        // Bucket 90d series into weekly bars (~13 buckets) so trends remain legible.
        return daily
            .chunks(7)
            .map(|chunk| {
                let first = &chunk[0].date;
                let last = &chunk[chunk.len() - 1].date;
                let bytes = chunk.iter().map(|b| b.bytes).sum();
                let full_date = if first == last {
                    first.clone()
                } else {
                    format!("{first}–{last}")
                };
                AnalyticsChartPoint {
                    label: short_date_label(first),
                    full_date,
                    bytes,
                }
            })
            .collect();
    }
    daily
        .iter()
        .rev()
        .take(30)
        .rev()
        .map(|b| AnalyticsChartPoint {
            label: short_date_label(&b.date),
            full_date: b.date.clone(),
            bytes: b.bytes,
        })
        .collect()
}

fn render_analytics_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let active_analytics_days = state
        .space_reclaimed_analytics
        .as_ref()
        .map_or(30, |a| a.days);
    let mut analytics_actions = Vec::new();
    for &days in &[7i64, 30, 90] {
        analytics_actions.push(
            Button::new(tr_fmt(lang, "gui.dash.d", &[("days", &days.to_string())]))
                .variant(if active_analytics_days == days {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshSpaceReclaimedAnalytics { days });
                })
                .build(k)
                .key(format!("dashboard-analytics-{days}d-btn")),
        );
    }

    let mut analytics_body = col().w_full().min_w(0.0).gap(10.0);
    if let Some(analytics) = &state.space_reclaimed_analytics {
        if analytics.total_bytes == 0 && analytics.daily.is_empty() {
            analytics_body =
                analytics_body.child(render_analytics_zero_data_card(theme, lang, dispatch));
        } else {
            let window = bucket_analytics_daily(&analytics.daily, active_analytics_days);
            let hovered_bucket = state.dashboard_chart_hover.and_then(|idx| window.get(idx));

            let readout_el = if let Some(b) = hovered_bucket {
                status_pill(
                    theme,
                    format!(
                        "{} · {}",
                        b.full_date,
                        format_bytes_localized(lang, b.bytes)
                    ),
                    k.c.text_accent,
                    k.c.info.bg,
                    k.c.info.border,
                )
                .key("dashboard-analytics-hover-readout")
            } else {
                neutral_badge(theme, tr(lang, "gui.dash.hover_bar_for_daily_detail"))
                    .key("dashboard-analytics-hover-readout")
            };

            analytics_body = analytics_body.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        RollingText::new(
                            "dashboard-analytics-total-rolling",
                            format_bytes_localized(lang, analytics.total_bytes),
                        )
                        .font(theme.ty_kpi)
                        .color(k.c.text_accent)
                        .duration(0.42)
                        .reduced_motion(reduced_motion)
                        .build(k),
                    )
                    .child(
                        text(tr_plural_fmt(
                            lang,
                            "gui_p.dash.items_over_days",
                            analytics.total_items as usize,
                            &[("days", &analytics.days.to_string())],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    )
                    .child(spacer())
                    .child(readout_el),
            );

            if !window.is_empty() {
                let bars: Vec<(String, f32)> = window
                    .iter()
                    .map(|b| (b.label.clone(), b.bytes as f32))
                    .collect();

                let bar_chart_el = interactive_bar_chart(
                    theme,
                    "dashboard-analytics-barchart",
                    tr(lang, "analytics.daily_trend"),
                    &bars,
                    false,
                    128.0,
                    Some(k.c.text_accent),
                    state.dashboard_chart_hover,
                    move |v| format_bytes_localized(lang, v.max(0.0) as u64),
                    move |s: &mut S, idx: Option<usize>| {
                        s.gui_mut().dashboard_chart_hover = idx;
                    },
                );

                // Interactive day/week legend strip preserving `dashboard-analytics-day-{idx}` keys.
                let mut day_strip = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();
                for (idx, bucket) in window.iter().enumerate() {
                    let active = state.dashboard_chart_hover == Some(idx);
                    let lbl = format!(
                        "{}: {}",
                        bucket.label,
                        format_bytes_localized(lang, bucket.bytes)
                    );
                    day_strip = day_strip.child(
                        row()
                            .key(format!("dashboard-analytics-day-{idx}"))
                            .role("button")
                            .label(format!(
                                "{}: {}",
                                bucket.full_date,
                                format_bytes_localized(lang, bucket.bytes)
                            ))
                            .px(7.0)
                            .py(3.0)
                            .gap(4.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .continuous_corners()
                            .fill(if active { k.c.info.bg } else { k.c.layer_02 })
                            .hover_fill(k.c.layer_03)
                            .border(
                                1.0,
                                if active {
                                    k.c.info.border
                                } else {
                                    k.c.border_weak
                                },
                            )
                            .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetDashboardChartHover(if inside {
                                        Some(idx)
                                    } else {
                                        None
                                    }),
                                );
                            })
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                let next = if s.gui().dashboard_chart_hover == Some(idx) {
                                    None
                                } else {
                                    Some(idx)
                                };
                                dispatch(s, tx, GuiAction::SetDashboardChartHover(next));
                            })
                            .child(text(lbl).font(theme.ty_mono_num).color(if active {
                                k.c.text_accent
                            } else {
                                k.c.text_muted
                            })),
                    );
                }

                analytics_body = analytics_body.child(
                    col()
                        .key("dashboard-analytics-daily-chart")
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(bar_chart_el)
                        .child(day_strip),
                );
            }

            if !analytics.by_cleaner.is_empty() {
                let mut cat_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();
                for bucket in analytics.by_cleaner.iter().take(4) {
                    cat_row = cat_row.child(neutral_badge(
                        theme,
                        format!(
                            "{}: {}",
                            bucket.cleaner_id,
                            format_bytes_localized(lang, bucket.bytes)
                        ),
                    ));
                }
                analytics_body = analytics_body.child(cat_row);
            }
        }
    } else {
        analytics_body =
            analytics_body.child(render_analytics_zero_data_card(theme, lang, dispatch));
    }

    bento_card(
        theme,
        "dashboard-analytics-card",
        tr(lang, "analytics.title"),
        Some(tr(lang, "analytics.daily_trend").to_string()),
        Some(k.c.text_accent),
        None,
        analytics_actions,
        analytics_body,
    )
}

fn render_telemetry_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let subtitle = state.resources.as_ref().map(|r| {
        tr_args(
            lang,
            "gui.dash.cpu_load",
            &[
                &format!("{:.1}", r.cpu_total_percent),
                &format!("{:.2}", r.load_avg[0]),
                &format_rate_localized(lang, r.net_rx_bytes_per_sec),
                &format_rate_localized(lang, r.net_tx_bytes_per_sec),
            ],
        )
    });

    let net_label = tr(lang, "gui.dash.network_kib_s");

    bento_card(
        theme,
        "dashboard-live-sparkline",
        tr(lang, "dash.telemetry"),
        subtitle,
        Some(theme.chart_palette[0]),
        None,
        vec![
            Button::new(tr(lang, "nav.section.monitor"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                })
                .build(k),
        ],
        row()
            .w_full()
            .min_w(0.0)
            .gap(14.0)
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
                net_label,
                &[
                    ("RX", &state.net_rx_history, theme.chart_palette[1]),
                    ("TX", &state.net_tx_history, theme.chart_palette[2]),
                ],
                110.0,
                None,
                " KiB/s",
            ))),
    )
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();
    let health = state.health_score();
    let reduced_motion = cx.is_reduced_motion();
    let (win_w, _win_h) = cx.window_size();
    let sidebar_w = state.widgets.sidebar_pane.shown_width();
    // SplitView frame_inset (16pt total) + main-scroll horizontal padding (40pt total).
    let avail_w = (win_w - sidebar_w - 56.0).max(300.0);
    let is_wide_2col = avail_w >= 760.0;

    let context_banners = render_context_banners(state, theme, lang, dispatch);
    let impact_card = render_dashboard_impact_card(
        state,
        theme,
        lang,
        health.as_ref(),
        reduced_motion,
        dispatch,
    );
    let health_card = render_health_card(theme, lang, health.as_ref(), reduced_motion, dispatch);
    let smart_care_card = render_smart_care_card(state, theme, lang, reduced_motion, dispatch);

    let hero_row = if is_wide_2col {
        row()
            .key("dashboard-hero-row")
            .w_full()
            .min_w(0.0)
            .gap(14.0)
            .items_stretch()
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(health_card.h_full()),
            )
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(smart_care_card.h_full()),
            )
    } else {
        col()
            .key("dashboard-hero-row")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(health_card)
            .child(smart_care_card)
    };

    let metrics_row =
        render_metrics_grid(state, theme, lang, is_wide_2col, reduced_motion, dispatch);

    let storage_card = render_storage_card(state, theme, lang, dispatch);
    let quick_actions_card =
        render_quick_actions_card(state, theme, lang, reduced_motion, dispatch);
    let overview_row = if is_wide_2col {
        row()
            .key("dashboard-overview-row")
            .w_full()
            .min_w(0.0)
            .gap(14.0)
            .items_stretch()
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(storage_card.h_full()),
            )
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(quick_actions_card.h_full()),
            )
    } else {
        col()
            .key("dashboard-overview-row")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(storage_card)
            .child(quick_actions_card)
    };

    let analytics_card = render_analytics_card(state, theme, lang, reduced_motion, dispatch);
    let cpu_spark_card = render_telemetry_card(state, theme, lang, dispatch);
    let bottom_row = if is_wide_2col {
        row()
            .key("dashboard-bottom-row")
            .w_full()
            .min_w(0.0)
            .gap(14.0)
            .items_stretch()
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(analytics_card.h_full()),
            )
            .child(
                el().grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .child(cpu_spark_card.h_full()),
            )
    } else {
        col()
            .key("dashboard-bottom-row")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(analytics_card)
            .child(cpu_spark_card)
    };

    let mut root = col()
        .key("view-dashboard")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0);
    for banner in context_banners {
        root = root.child(banner);
    }
    if state.ui_mode.is_power() {
        root = root.child(render_power_workbench_ribbon(state, theme, lang, dispatch));
    }
    if let Some(impact) = impact_card {
        root = root.child(impact);
    }
    let guided_recipes_card = render_guided_recipes_card(state, theme, lang, dispatch);
    root = root.child(hero_row).child(metrics_row).child(overview_row);
    if state.ui_mode.is_power() {
        root = root.child(render_agent_cost_mini_widget(state, theme, lang, dispatch));
    }
    root.child(guided_recipes_card).child(bottom_row).child(
        crate::views::recovery::backup_audit::render_backup_readiness_card(state, theme, dispatch),
    )
}

fn render_guided_recipes_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let recipes =
        crate::state::GuiGuidedRecipe::ordered_for_persona(state.config.onboarding_persona);
    let mut grid = row()
        .key("dashboard-guided-recipes-grid")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .shrink();
    for recipe in recipes {
        let slug = recipe.slug();
        let title_str = tr(lang, recipe.title_i18n_key());
        let desc_str = tr(lang, recipe.desc_i18n_key());
        let tile = col()
            .key(format!("dashboard-recipe-{slug}"))
            .role("button")
            .label(title_str)
            .grow(1.0)
            .shrink()
            .min_w(210.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.md)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RunGuidedRecipe(recipe));
            })
            .child(
                text(title_str)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(desc_str)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(tr(lang, "gui.recipe.launch_cta"))
                    .font(k.ty.small_medium)
                    .color(k.c.bg_accent)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        grid = grid.child(tile);
    }

    bento_card(
        theme,
        "dashboard-guided-recipes-card",
        tr(lang, "gui.recipe.section_title"),
        Some(tr(lang, "gui.recipe.section_subtitle").to_string()),
        Some(k.c.bg_accent),
        None,
        Vec::new(),
        grid,
    )
}

fn render_power_workbench_ribbon<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let runtime_pill = neutral_badge(
        theme,
        format!(
            "{} · PID {}",
            crate::state::format_runtime_mode_badge_localized(lang, &state.runtime_info.mode),
            std::process::id()
        ),
    );
    row()
        .key("dashboard-power-strip")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .fill(k.c.warning.bg)
        .border(1.0, k.c.warning.border)
        .child(
            text(tr(lang, "ui_mode.power_workbench_title"))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg),
        )
        .child(
            Button::new(tr(lang, "recovery.tab.deep_scan"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetRecoverySubTab(crate::state::RecoverySubTab::DeepScan),
                    );
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Recovery));
                })
                .build(k)
                .key("dashboard-power-jump-deepscan"),
        )
        .child(
            Button::new(tr(lang, "monitor.tab.network"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetMonitorSubView(crate::state::MonitorSubView::Network),
                    );
                    dispatch(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                })
                .build(k)
                .key("dashboard-power-jump-network"),
        )
        .child(
            Button::new(tr(lang, "probalance.title"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::navigate_with_context(
                            GuiSection::Monitor,
                            crate::state::GuiNavContext::default().with_subview(
                                crate::state::GuiSubViewTarget::MonitorAutomation(
                                    crate::state::AutomationSubTab::TriggersProBalance,
                                ),
                            ),
                        ),
                    );
                })
                .build(k)
                .key("dashboard-power-jump-probalance"),
        )
        .child(
            Button::new(tr(lang, "datasets.tab_label"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenSettingsTab(crate::state::SettingsTab::Datasets),
                    );
                })
                .build(k)
                .key("dashboard-power-jump-datasets"),
        )
        .child(spacer())
        .child(runtime_pill)
}

fn render_agent_cost_mini_widget<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let header_action = Button::new(tr(lang, "agent_usage.widget_open_details"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetAgentsSubView(AgentsSubView::UsageCost));
            dispatch(s, tx, GuiAction::Navigate(GuiSection::Agents));
        })
        .build(k)
        .key("dashboard-agent-cost-open-btn");

    let body = if let Some(rep) = &state.agent_usage {
        let burn_5h_usd = format!("${:.2}", rep.rolling_window.window_usd);
        let burn_rate = format!("${:.2}/h", rep.rolling_window.burn_rate_usd_per_hour);
        let cache_pct = format!("{:.1}%", rep.totals.prompt_cache_hit_ratio_pct);
        let bloat_count = rep.mcp_bloat_alerts.len();
        let bloat_pill = if bloat_count > 0 {
            Button::new(tr_plural_fmt(
                lang,
                "gui_p.agents.bloat_alert",
                bloat_count,
                &[],
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetAgentsSubView(AgentsSubView::UsageCost));
                dispatch(s, tx, GuiAction::Navigate(GuiSection::Agents));
            })
            .build(k)
            .key("dashboard-agent-cost-bloat-link")
        } else {
            status_pill(
                theme,
                tr(lang, "agent_usage.widget_bloat_none"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("dashboard-agent-cost-bloat-ok")
        };

        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .center_y()
            .flex_wrap()
            .child(
                col()
                    .gap(2.0)
                    .child(
                        text(tr(lang, "agent_usage.widget_rolling_5h"))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    )
                    .child(
                        text(burn_5h_usd)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                    ),
            )
            .child(
                col()
                    .gap(2.0)
                    .child(
                        text(tr(lang, "agent_usage.widget_cache_hit"))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    )
                    .child(
                        text(cache_pct)
                            .font(theme.ty_mono_num)
                            .color(k.c.success.fg),
                    ),
            )
            .child(
                col()
                    .gap(2.0)
                    .child(
                        text(tr(lang, "agent_usage.widget_burn_rate"))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    )
                    .child(text(burn_rate).font(theme.ty_mono_num).color(k.c.text_base)),
            )
            .child(spacer())
            .child(bloat_pill)
    } else {
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "agent_usage.widget_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "agent_usage.scan_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ScanAgentUsage {
                                persist_offsets: false,
                            },
                        );
                    })
                    .build(k)
                    .key("dashboard-agent-cost-scan-btn"),
            )
    };

    bento_card(
        theme,
        "dashboard-agent-cost-widget",
        tr(lang, "agent_usage.widget_title"),
        Some(tr(lang, "agent_usage.widget_subtitle").to_string()),
        Some(theme.chart_palette[0]),
        Some(&glyphs::FILE_CODE),
        vec![header_action],
        body,
    )
}

#[cfg(test)]
mod tests {
    use broomie_core::{AutoStartMode, BackendMode, Language};

    use super::{
        bucket_analytics_daily, localized_health_factor_detail, localized_health_factor_name,
        short_date_label,
    };
    use crate::state::{format_autostart_mode_localized, format_runtime_mode_badge_localized};

    #[test]
    fn short_date_label_handles_ascii_and_multibyte_utf8_without_panicking() {
        assert_eq!(short_date_label("2026-12-05"), "12-05");
        assert_eq!(short_date_label("2026-12-05T14:30:00Z"), "12-05");
        assert_eq!(short_date_label("short"), "short");
        assert_eq!(short_date_label(""), "");
        // Byte index 10 splits the 2-byte UTF-8 char 'é' (bytes 9..11): must NOT panic!
        assert_eq!(short_date_label("2026-01-0é"), "2026-01-0é");
        // Multi-byte UTF-8 right inside bytes 5..10: must NOT panic!
        assert_eq!(short_date_label("2026-tháng-5"), "2026-tháng-5");
        // Multi-byte UTF-8 starting right at byte 10 (valid boundary): slices safely without panic.
        assert_eq!(short_date_label("2026-01-ngày"), "01-ng");
    }

    #[test]
    fn dashboard_vi_localization_helpers_translate_health_factors_and_env_badges() {
        assert_eq!(
            localized_health_factor_name(Language::Vi, "Memory & Swap"),
            "Bộ nhớ & Swap"
        );
        assert_eq!(
            localized_health_factor_name(Language::Vi, "Disk Space"),
            "Dung lượng đĩa"
        );
        assert_eq!(
            localized_health_factor_name(Language::Vi, "Thermals"),
            "Nhiệt độ"
        );
        assert_eq!(
            localized_health_factor_name(Language::Vi, "System Stability"),
            "Độ ổn định hệ thống"
        );
        assert_eq!(
            localized_health_factor_detail(Language::Vi, "23.5% usage, load 1.12"),
            "23.5% sử dụng, tải 1.12"
        );
        assert_eq!(
            localized_health_factor_detail(Language::Vi, "/: 59.0% used (210.0 GiB free)"),
            "/: 59.0% đã dùng (còn trống 210.0 GiB)"
        );
        assert_eq!(
            localized_health_factor_detail(Language::Vi, "2 agent anomalies, 3.1 MiB/s I/O"),
            "2 agent bất thường, 3.1 MiB/s I/O"
        );
        assert_eq!(
            localized_health_factor_detail(Language::Vi, "Sensor unavailable"),
            "Không có cảm biến"
        );
        assert_eq!(
            format_runtime_mode_badge_localized(Language::Vi, &BackendMode::Standalone),
            "Độc lập"
        );
        assert_eq!(
            format_autostart_mode_localized(Language::Vi, AutoStartMode::Gui),
            "Ứng dụng Desktop"
        );
    }

    #[test]
    fn dashboard_header_exports_live_in_health_card_and_deletion_pill_opens_settings() {
        use broomie_core::{CoreBackend, MockCoreBackend};
        use rune::{Env, Runtime};

        use crate::state::{GuiSection, SettingsTab};
        use crate::{GuiAdapter, view_gui};

        let backend = std::sync::Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend as std::sync::Arc<dyn CoreBackend>);
        let mut state = adapter.initial_state();
        state.section = GuiSection::Dashboard;

        let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("dashboard-export-bar").is_none());
        assert!(rt.find("dashboard-export-svg-btn").is_some());
        assert!(rt.find("dashboard-export-png-btn").is_some());
        let (dx, dy) = rt
            .find("dashboard-deletion-mode-pill")
            .expect("dashboard-deletion-mode-pill");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Settings);
        assert_eq!(rt.state.settings_tab, SettingsTab::CleaningVault);
    }

    #[test]
    fn analytics_bucketing_shows_30_daily_bars_and_weekly_buckets_for_90d() {
        use broomie_core::storage::DailyReclaimedBucket;

        let mk_days = |n: usize| -> Vec<DailyReclaimedBucket> {
            (0..n)
                .map(|i| DailyReclaimedBucket {
                    date: format!("2026-01-{:02}", (i % 28) + 1),
                    bytes: 1000,
                    item_count: 1,
                })
                .collect()
        };

        let d30 = bucket_analytics_daily(&mk_days(30), 30);
        assert_eq!(d30.len(), 30);

        let d90 = bucket_analytics_daily(&mk_days(90), 90);
        assert_eq!(d90.len(), 13);
        assert_eq!(d90[0].bytes, 7000);
        assert_eq!(d90[12].bytes, 6000);
    }
}
