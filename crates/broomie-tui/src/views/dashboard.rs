use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::{HealthGrade, SmartCareDeferReason};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Sparkline, Wrap};

use crate::app::AppState;
use crate::components::widgets::{
    LayoutTier, display_width, format_bytes_for, format_category_label, format_compact_bytes,
    format_health_grade_label, format_mode_label, format_os_label, format_privilege_label,
    format_profile_label, format_rate_for, fractional_bar, glyphs, health_grade_style,
    render_sparkline_card, truncate_display,
};
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[1] Dashboard`: responsive multi-tier overview with multi-disk bars,
/// reclaimable category breakdown, live telemetry, agent health, and interactive Quick Actions.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        return;
    }

    let palette = state.palette();
    let tier = state.last_layout_tier;
    let g = glyphs(state.icon_set);

    let (has_low_disk, has_defer) = state
        .smart_care_context
        .as_ref()
        .map(|ctx| {
            (
                !ctx.low_disk_alerts.is_empty(),
                !ctx.defer_reasons.is_empty(),
            )
        })
        .unwrap_or((false, false));
    let is_power = state.is_power_mode();
    let has_backup_banner = state.backup_health.is_some();
    let has_first_run = state.show_first_run_hint;
    let banner_h: u16 = if area.height >= 18 {
        u16::from(has_first_run)
            + u16::from(has_low_disk)
            + u16::from(has_defer)
            + u16::from(is_power)
            + u16::from(has_backup_banner)
    } else {
        0
    };
    let main_area = if banner_h > 0 {
        let banner_split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(banner_h), Constraint::Min(12)])
            .split(area);
        let mut banner_lines = Vec::new();
        if has_first_run {
            let title = tr(state.language, "tui.first_run.title");
            let hint = tr(state.language, "tui.first_run.hint");
            let dismiss = tr(state.language, "tui.first_run.dismiss");
            let reserved = display_width(title)
                .saturating_add(display_width(dismiss))
                .saturating_add(8);
            let max_hint_w = usize::from(area.width).saturating_sub(reserved).max(16);
            banner_lines.push(Line::from(vec![
                Span::styled(format!(" {} {title} ", g.info), palette.pill_accent_style()),
                Span::raw(" "),
                Span::styled(truncate_display(hint, max_hint_w), palette.base_style()),
                Span::raw("  "),
                Span::styled(dismiss, palette.muted_style()),
            ]));
            state.first_run_banner_area = Rect::new(
                banner_split[0].x,
                banner_split[0].y,
                banner_split[0].width,
                1,
            );
        }
        if let Some(ctx) = &state.smart_care_context {
            if let Some(alert) = ctx.low_disk_alerts.first() {
                let extra = if ctx.low_disk_alerts.len() > 1 {
                    format!(" +{}", ctx.low_disk_alerts.len() - 1)
                } else {
                    String::new()
                };
                banner_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " {} {} ",
                            g.warn,
                            tr(state.language, "smart_care.low_disk_alert")
                        ),
                        palette.pill_danger_style(),
                    ),
                    Span::raw(" "),
                    Span::styled(
                        truncate_display(
                            &tr_fmt(
                                state.language,
                                "tui_m.dash_low_disk_alert",
                                &[
                                    ("mount", &alert.mount_point),
                                    ("free_pct", &format!("{:.1}", alert.free_percent)),
                                    ("thresh", &alert.threshold_percent.to_string()),
                                    ("avail", &format_compact_bytes(alert.available_bytes)),
                                    ("extra", &extra),
                                ],
                            ),
                            area.width.saturating_sub(26) as usize,
                        ),
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
            if !ctx.defer_reasons.is_empty() {
                let reasons: Vec<String> = ctx
                    .defer_reasons
                    .iter()
                    .map(|r| format_smart_care_defer_reason(r, state.language))
                    .collect();
                banner_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " {} {} ",
                            g.warn,
                            tr(state.language, "smart_care.context_deferred")
                        ),
                        palette.pill_warning_style(),
                    ),
                    Span::raw(" "),
                    Span::styled(
                        truncate_display(
                            &reasons.join(" · "),
                            area.width.saturating_sub(32) as usize,
                        ),
                        Style::default().fg(palette.warning),
                    ),
                ]));
            }
        }
        if is_power {
            banner_lines.push(build_power_workbench_banner_line(
                state, area.width, &palette,
            ));
        }
        if let Some(backup) = &state.backup_health {
            let score_pill = tr_fmt(
                state.language,
                "tui_m.backup.score",
                &[("score", &backup.readiness_score.to_string())],
            );
            let mut spans = vec![
                Span::styled(
                    format!(
                        " {} {score_pill} ",
                        tr(state.language, "tui_m.backup.readiness")
                    ),
                    if backup.pre_clean_warning.is_some() || backup.readiness_score < 50 {
                        palette.pill_warning_style()
                    } else {
                        palette.pill_success_style()
                    },
                ),
                Span::styled(" [B] ", palette.muted_style()),
            ];
            if let Some(warn) = backup.pre_clean_warning.as_deref() {
                spans.push(Span::styled(
                    format!("{}: {warn}", tr(state.language, "tui_m.backup.warn_prefix")),
                    Style::default().fg(palette.warning),
                ));
            }
            banner_lines.push(Line::from(spans));
        }
        if !banner_lines.is_empty() {
            frame.render_widget(Paragraph::new(banner_lines), banner_split[0]);
        }
        banner_split[1]
    } else {
        area
    };

    let row_constraints = if tier == LayoutTier::Compact || main_area.height <= 22 {
        [
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Min(7),
        ]
    } else if tier == LayoutTier::Wide && main_area.height >= 28 {
        [
            Constraint::Percentage(40),
            Constraint::Percentage(28),
            Constraint::Percentage(32),
        ]
    } else {
        [
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Min(7),
        ]
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(row_constraints)
        .split(main_area);

    // Top row: System & Disks Overview | Reclaimable Junk & Category Breakdown
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    render_disk_overview(frame, top_cols[0], state);
    render_reclaimable_summary(frame, top_cols[1], state);

    // Middle row: CPU mini-card | RAM & Swap | Net mini-card (+ Space-Reclaimed Analytics on >= 100 cols)
    let show_analytics_card = tier != LayoutTier::Compact && main_area.width >= 100;
    let mid_cols = if show_analytics_card {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(21),
                Constraint::Percentage(22),
                Constraint::Percentage(21),
                Constraint::Percentage(36),
            ])
            .split(rows[1])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(34),
                Constraint::Percentage(33),
                Constraint::Percentage(33),
            ])
            .split(rows[1])
    };

    let cpu_summary = state
        .resources
        .as_ref()
        .map(|r| {
            let pct = format!("{:.1}", r.cpu_total_percent);
            let load = format!("{:.2}", r.load_avg[0]);
            if mid_cols[0].width < 28 {
                tr_fmt(
                    state.language,
                    "tui_m.dash_cpu_compact",
                    &[("pct", &pct), ("load", &load)],
                )
            } else {
                tr_fmt(
                    state.language,
                    "tui_m.dash_cpu_full",
                    &[("pct", &pct), ("load", &load)],
                )
            }
        })
        .unwrap_or_else(|| tr(state.language, "dash.sampling").to_string());
    let cpu_title = if mid_cols[0].width < 28 {
        tr(state.language, "hud.cpu").to_string()
    } else {
        format!(
            "{} ({})",
            tr(state.language, "dash.telemetry"),
            tr(state.language, "hud.cpu")
        )
    };
    render_sparkline_card(
        frame,
        mid_cols[0],
        &cpu_title,
        &cpu_summary,
        &state.cpu_history,
        palette.accent,
        &palette,
    );

    render_ram_card(frame, mid_cols[1], state);

    let net_summary = state
        .resources
        .as_ref()
        .map(|r| {
            format!(
                "↓ {}  ↑ {}",
                format_rate_for(state.language, r.net_rx_bytes_per_sec),
                format_rate_for(state.language, r.net_tx_bytes_per_sec)
            )
        })
        .unwrap_or_else(|| "↓ —  ↑ —".to_string());
    render_sparkline_card(
        frame,
        mid_cols[2],
        tr(state.language, "hud.net"),
        &net_summary,
        &state.net_rx_history,
        palette.accent_secondary,
        &palette,
    );

    if show_analytics_card {
        render_analytics_card(frame, mid_cols[3], state);
    }

    // Bottom row: Agent Health & Env | Interactive Quick Actions
    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(rows[2]);

    render_agent_health_card(frame, bot_cols[0], state);
    render_quick_actions_card(frame, bot_cols[1], state);
}

fn render_disk_overview(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.overview")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let mut lines = Vec::new();
    let sys_line = format!(
        "{} ({}) · {}",
        format_os_label(&state.profile.os),
        state.profile.arch,
        format_privilege_label(state.profile.privilege, state.language)
    );
    lines.push(Line::from(Span::styled(
        truncate_display(&sys_line, inner.width as usize),
        palette.muted_style(),
    )));

    if let Some(health) = state.system_health_score() {
        let grade_lbl = format_health_grade_label(health.grade, state.language);
        let h_style = health_grade_style(health.grade, &palette);
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "health.label")),
                palette.muted_style(),
            ),
            Span::styled(format!("{}/100 ({grade_lbl})", health.score), h_style),
        ]));
        if let Some(first_warn) = health.warnings.first()
            && inner.height >= 4
        {
            let g = glyphs(state.icon_set);
            let warn_style = if health.grade == HealthGrade::Critical {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(palette.warning)
            };
            let warn_text =
                truncate_display(&format!("{} {first_warn}", g.warn), inner.width as usize);
            lines.push(Line::from(Span::styled(warn_text, warn_style)));
        }
    }

    if let Some(res) = &state.resources
        && !res.disks.is_empty()
    {
        let max_disks = (inner.height as usize).saturating_sub(lines.len()).min(4);
        let bar_w = if inner.width >= 44 {
            10
        } else if inner.width >= 30 {
            6
        } else {
            4
        };
        for disk in res.disks.iter().take(max_disks) {
            let used = disk.total_bytes.saturating_sub(disk.available_bytes);
            let ratio = if disk.total_bytes > 0 {
                (used as f64 / disk.total_bytes as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let pct = ratio * 100.0;
            let bar = fractional_bar(ratio, bar_w, state.icon_set);
            let bar_color = if pct >= 90.0 {
                palette.danger
            } else if pct >= 75.0 {
                palette.warning
            } else {
                palette.accent
            };

            let mount = disk.mount_point.display().to_string();
            let mount_w = if inner.width >= 44 { 10 } else { 6 };
            let mount_trim = truncate_display(&mount, mount_w);
            let free_word = tr(state.language, "gui.dash.free_short");
            let size_info = if inner.width >= 48 {
                format!(
                    "{} {free_word} / {}",
                    format_compact_bytes(disk.available_bytes),
                    format_compact_bytes(disk.total_bytes)
                )
            } else {
                format!("{} {free_word}", format_compact_bytes(disk.available_bytes))
            };

            lines.push(Line::from(vec![
                Span::styled(
                    format!("{mount_trim:<mount_w$} "),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::styled(
                    format!(" {:>5.1}% ", pct),
                    Style::default().fg(bar_color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(size_info, palette.muted_style()),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "dash.sampling"),
            palette.muted_style(),
        )));
    }

    if lines.len() < inner.height as usize {
        if let Some(res) = &state.last_smart_care_result {
            let post_part = res
                .post_health
                .as_ref()
                .map(|h| format!(" · {}: {}/100", tr(state.language, "health.label"), h.score))
                .unwrap_or_default();
            let care_line = format!(
                "{}: {} ({} {}){post_part}",
                tr(state.language, "dash.smart_care_label"),
                format_compact_bytes(res.clean_summary.freed_bytes),
                res.clean_summary.succeeded_count,
                tr(state.language, "dash.smart_care_ok"),
            );
            let style = if res.clean_summary.failed_count > 0 {
                Style::default().fg(palette.warning)
            } else {
                Style::default().fg(palette.success)
            };
            lines.push(Line::from(Span::styled(
                truncate_display(&care_line, inner.width as usize),
                style,
            )));
        } else if let Some(report) = &state.smart_care_report {
            let care_line = format!(
                "{}: {} {} ({}) · {} {}",
                tr(state.language, "dash.smart_care_label"),
                report.safe_clean_items.len(),
                tr(state.language, "dash.smart_care_safe"),
                format_compact_bytes(report.safe_reclaimable_bytes),
                report.skipped_non_safe_count,
                tr(state.language, "dash.smart_care_kept"),
            );
            lines.push(Line::from(Span::styled(
                truncate_display(&care_line, inner.width as usize),
                Style::default().fg(palette.info),
            )));
        }
    }
    if lines.len() < inner.height as usize
        && let Some(fc) = &state.disk_forecast
        && let (Some(mount), Some(days)) = (&fc.soonest_exhaustion_mount, fc.min_days_remaining)
    {
        let fc_line = format!(
            "[D] {}",
            tr_fmt(
                state.language,
                "tui_m.forecast.soonest",
                &[("mount", mount), ("days", &format!("{days:.1}"))],
            )
        );
        lines.push(Line::from(Span::styled(
            truncate_display(&fc_line, inner.width as usize),
            Style::default().fg(if days <= 7.0 {
                palette.danger
            } else {
                palette.warning
            }),
        )));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_reclaimable_summary(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.reclaimable")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let Some(summary) = &state.scan_summary else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let sel_bytes: u64 = summary
        .items
        .iter()
        .filter(|i| state.selected_item_ids.contains(&i.id))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let locked_count = summary
        .items
        .iter()
        .filter(|i| i.requires_elevation.is_some())
        .count();

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "dash.total_found")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(
                    "{} ({} {})",
                    format_bytes_for(state.language, summary.total_bytes),
                    summary.items.len(),
                    tr(state.language, "dash.items")
                ),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "dash.selected_clean")),
                palette.muted_style(),
            ),
            Span::styled(
                format_bytes_for(state.language, sel_bytes),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    " · {}: {locked_count} · {}",
                    tr(state.language, "dash.locked"),
                    format_profile_label(summary.profile, state.language)
                ),
                palette.muted_style(),
            ),
        ]),
    ];

    // Aggregate bytes across the 5 core categories: System, Browser, App, Dev, AI Agent
    let mut sys_bytes = 0u64;
    let mut browser_bytes = 0u64;
    let mut app_bytes = 0u64;
    let mut dev_bytes = 0u64;
    let mut ai_bytes = 0u64;
    for item in &summary.items {
        match item.category {
            CleanerCategory::System | CleanerCategory::Privacy => {
                sys_bytes = sys_bytes.saturating_add(item.size_bytes);
            }
            CleanerCategory::Browser => {
                browser_bytes = browser_bytes.saturating_add(item.size_bytes);
            }
            CleanerCategory::App | CleanerCategory::Remnant => {
                app_bytes = app_bytes.saturating_add(item.size_bytes);
            }
            CleanerCategory::DevGlobal | CleanerCategory::DevProject => {
                dev_bytes = dev_bytes.saturating_add(item.size_bytes);
            }
            CleanerCategory::AiAgent => {
                ai_bytes = ai_bytes.saturating_add(item.size_bytes);
            }
            CleanerCategory::Duplicate | CleanerCategory::Disk => {}
        }
    }

    let buckets = [
        (
            format_category_label(CleanerCategory::System, state.language),
            sys_bytes,
            palette.accent,
        ),
        (
            format_category_label(CleanerCategory::Browser, state.language),
            browser_bytes,
            palette.info,
        ),
        (
            format_category_label(CleanerCategory::App, state.language),
            app_bytes,
            palette.accent_secondary,
        ),
        (
            format_category_label(CleanerCategory::DevGlobal, state.language),
            dev_bytes,
            palette.warning,
        ),
        (
            format_category_label(CleanerCategory::AiAgent, state.language),
            ai_bytes,
            palette.success,
        ),
    ];

    let max_cat = buckets.iter().map(|(_, b, _)| *b).max().unwrap_or(0).max(1);
    let remaining_rows = inner.height.saturating_sub(2) as usize;
    let bar_w = if inner.width >= 42 {
        10
    } else if inner.width >= 30 {
        6
    } else {
        4
    };
    let label_w = if inner.width >= 42 { 13 } else { 10 };

    // On compact heights show non-zero / top categories first so nothing important vanishes
    let mut display_buckets: Vec<(&'static str, u64, Color)> = buckets.to_vec();
    if remaining_rows < display_buckets.len() {
        display_buckets.sort_by_key(|(_, b, _)| std::cmp::Reverse(*b));
    }

    for (label, bytes, color) in display_buckets.into_iter().take(remaining_rows) {
        let ratio = (bytes as f64 / max_cat as f64).clamp(0.0, 1.0);
        let bar = fractional_bar(ratio, bar_w, state.icon_set);
        let lbl = truncate_display(label, label_w);
        lines.push(Line::from(vec![
            Span::styled(format!("{lbl:<label_w$} "), palette.muted_style()),
            Span::styled(bar, Style::default().fg(color)),
            Span::styled(
                format!(" {:>8}", format_compact_bytes(bytes)),
                Style::default().fg(palette.fg),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_ram_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "hud.ram")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 2 || inner.width == 0 {
        return;
    }

    let (text, ratio, swap_text) = if let Some(res) = &state.resources {
        let r = if res.mem_total_bytes > 0 {
            (res.mem_used_bytes as f64 / res.mem_total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let t = if inner.width < 26 {
            format!(
                "{}/{}",
                format_compact_bytes(res.mem_used_bytes),
                format_compact_bytes(res.mem_total_bytes),
            )
        } else {
            format!(
                "{} / {}",
                format_bytes_for(state.language, res.mem_used_bytes),
                format_bytes_for(state.language, res.mem_total_bytes),
            )
        };
        let s = tr_args(
            state.language,
            "tui.dash.swap",
            &[&format_compact_bytes(res.swap_used_bytes)],
        );
        (t, r, s)
    } else {
        (
            tr(state.language, "dash.sampling").to_string(),
            0.0,
            String::new(),
        )
    };

    let pct = ratio * 100.0;
    let bar_w = (inner.width as usize).saturating_sub(8).clamp(4, 24);
    let bar = fractional_bar(ratio, bar_w, state.icon_set);
    let bar_color = if pct >= 88.0 {
        palette.danger
    } else if pct >= 70.0 {
        palette.warning
    } else {
        palette.info
    };

    let mut lines = vec![
        Line::from(Span::styled(
            text,
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(bar, Style::default().fg(bar_color)),
            Span::styled(
                format!(" {:>4.1}%", pct),
                Style::default().fg(bar_color).add_modifier(Modifier::BOLD),
            ),
        ]),
    ];
    if inner.height >= 3 && !swap_text.is_empty() {
        lines.push(Line::from(Span::styled(swap_text, palette.muted_style())));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_agent_health_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.agent_health")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let mut lines = if let Some(agents) = &state.agents {
        let anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
        let badge_style = if anomalies > 0 {
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        };
        vec![
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.active_agents")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!("{} / {}", agents.active_count, agents.total_agents),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "dash.anomalies")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{anomalies} (Z:{} O:{} R:{})",
                        agents.zombie_count, agents.orphan_count, agents.runaway_count
                    ),
                    badge_style,
                ),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            tr(state.language, "agents.empty"),
            palette.muted_style(),
        ))]
    };

    // Always render Toolchains & PkgMgrs cleanly so it is never clipped on 80x24
    let env_line = format!(
        "{}: {} | {}: {}",
        tr(state.language, "dash.toolchains"),
        state.profile.toolchains.len(),
        tr(state.language, "dash.pkg_mgrs"),
        state.profile.package_managers.len()
    );
    lines.push(Line::from(Span::styled(
        truncate_display(&env_line, inner.width as usize),
        palette.muted_style(),
    )));

    if let Some(clean) = &state.last_clean_summary {
        let clean_line = tr_fmt(
            state.language,
            "tui_m.dash_last_clean_line",
            &[
                ("label", tr(state.language, "dash.last_clean")),
                ("mode", format_mode_label(clean.mode, state.language)),
                (
                    "bytes",
                    &format_bytes_for(state.language, clean.freed_bytes),
                ),
                ("ok", &clean.succeeded_count.to_string()),
                ("skip", &clean.skipped_count.to_string()),
            ],
        );
        lines.push(Line::from(Span::styled(
            truncate_display(&clean_line, inner.width as usize),
            Style::default().fg(palette.success),
        )));
    }

    if state.is_power_mode() && lines.len() < inner.height as usize {
        let cost_line = format_agent_cost_summary_line(state, false);
        lines.push(Line::from(Span::styled(
            truncate_display(&cost_line, inner.width as usize),
            Style::default().fg(palette.warning),
        )));
    }

    if state.last_layout_tier == LayoutTier::Compact
        && lines.len() < inner.height as usize
        && let Some(analytics) = &state.space_analytics
    {
        let line = if analytics.total_bytes == 0 && analytics.daily.is_empty() {
            format!(
                "{}: {}",
                tr(state.language, "analytics.title"),
                tr(state.language, "analytics.empty")
            )
        } else {
            let top_cat = analytics
                .by_cleaner
                .first()
                .map(|c| format!(" · {}: {}", c.cleaner_id, format_compact_bytes(c.bytes)))
                .unwrap_or_default();
            let days_lbl = tr_fmt(
                state.language,
                "tui_m.days_short",
                &[("days", &analytics.days.to_string())],
            );
            format!(
                "{}: {} ({days_lbl}){top_cat}",
                tr(state.language, "analytics.total_reclaimed"),
                format_compact_bytes(analytics.total_bytes),
            )
        };
        lines.push(Line::from(Span::styled(
            truncate_display(&line, inner.width as usize),
            Style::default().fg(palette.info),
        )));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn format_agent_cost_summary_line(state: &AppState, include_workbench_links: bool) -> String {
    if let Some(rep) = &state.agent_usage {
        let bloat = if rep.mcp_bloat_alerts.is_empty() {
            tr(state.language, "agent_usage.widget_bloat_none").to_string()
        } else {
            tr_plural_fmt(
                state.language,
                "tui_p.mcp_bloat_alerts",
                rep.mcp_bloat_alerts.len(),
                &[],
            )
        };
        let core = tr_fmt(
            state.language,
            "tui_m.dash_agent_cost_core",
            &[
                ("title", tr(state.language, "agent_usage.widget_title")),
                ("win", &format!("{:.2}", rep.rolling_window.window_usd)),
                (
                    "cache",
                    &format!("{:.1}", rep.totals.prompt_cache_hit_ratio_pct),
                ),
                (
                    "rate",
                    &format!("{:.2}", rep.rolling_window.burn_rate_usd_per_hour),
                ),
                ("bloat", &bloat),
            ],
        );
        if include_workbench_links {
            format!(
                "{core}  |  {} · {} · {}",
                tr(state.language, "recovery.tab.deep_scan"),
                tr(state.language, "probalance.title"),
                tr(state.language, "datasets.tab_label"),
            )
        } else {
            core
        }
    } else if include_workbench_links {
        format!(
            "{}: {}  |  {} · {} · {}",
            tr(state.language, "agent_usage.widget_title"),
            tr(state.language, "agent_usage.widget_empty"),
            tr(state.language, "recovery.tab.deep_scan"),
            tr(state.language, "probalance.title"),
            tr(state.language, "datasets.tab_label"),
        )
    } else {
        format!(
            "{}: {}",
            tr(state.language, "agent_usage.widget_title"),
            tr(state.language, "agent_usage.widget_empty"),
        )
    }
}

fn build_power_workbench_banner_line(
    state: &AppState,
    width: u16,
    palette: &ThemePalette,
) -> Line<'static> {
    let badge = format!(" {} ", tr(state.language, "ui_mode.power_workbench_title"));
    let badge_w = display_width(&badge);
    let summary = format_agent_cost_summary_line(state, true);
    let avail = (width as usize).saturating_sub(badge_w + 1);
    Line::from(vec![
        Span::styled(badge, palette.pill_warning_style()),
        Span::raw(" "),
        Span::styled(
            truncate_display(&summary, avail),
            Style::default().fg(palette.warning),
        ),
    ])
}

fn format_smart_care_defer_reason(
    reason: &SmartCareDeferReason,
    lang: broomie_core::Language,
) -> String {
    match reason {
        SmartCareDeferReason::OnBattery { percent } => match percent {
            Some(pct) => format!("{} ({pct:.0}%)", tr(lang, "smart_care.defer_battery")),
            None => tr(lang, "smart_care.defer_battery").to_string(),
        },
        SmartCareDeferReason::QuietHours {
            current_hour,
            start_hour,
            end_hour,
        } => tr_fmt(
            lang,
            "tui_m.dash_quiet_hours",
            &[
                ("label", tr(lang, "smart_care.defer_quiet_hours")),
                ("cur", &format!("{current_hour:02}")),
                ("start", &format!("{start_hour:02}")),
                ("end", &format!("{end_hour:02}")),
            ],
        ),
        SmartCareDeferReason::ActiveCodingAgents { count, harnesses } => {
            if harnesses.is_empty() {
                format!("{} ({count})", tr(lang, "smart_care.defer_active_agents"))
            } else {
                format!(
                    "{} ({count}: {})",
                    tr(lang, "smart_care.defer_active_agents"),
                    harnesses.join(", ")
                )
            }
        }
    }
}

fn render_analytics_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let lang = state.language;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "analytics.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let Some(analytics) = &state.space_analytics else {
        frame.render_widget(
            Paragraph::new(tr(lang, "analytics.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    if analytics.total_bytes == 0 && analytics.daily.is_empty() {
        frame.render_widget(
            Paragraph::new(tr(lang, "analytics.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let summary_h = if inner.height >= 4 { 2 } else { 1 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(summary_h), Constraint::Min(1)])
        .split(inner);

    let mut hdr_lines = vec![Line::from(vec![
        Span::styled(
            format!("{}: ", tr(lang, "analytics.total_reclaimed")),
            palette.muted_style(),
        ),
        Span::styled(
            format!(
                "{} ({})",
                format_compact_bytes(analytics.total_bytes),
                tr_fmt(
                    lang,
                    "tui_m.days_short",
                    &[("days", &analytics.days.to_string())],
                ),
            ),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
    ])];
    if summary_h >= 2 {
        let top_part = analytics
            .by_cleaner
            .first()
            .map(|c| {
                format!(
                    "{}: {} ({})",
                    tr(lang, "analytics.by_category"),
                    c.cleaner_id,
                    format_compact_bytes(c.bytes)
                )
            })
            .unwrap_or_else(|| tr(lang, "analytics.daily_trend").to_string());
        hdr_lines.push(Line::from(Span::styled(
            truncate_display(&top_part, chunks[0].width as usize),
            palette.muted_style(),
        )));
    }
    frame.render_widget(Paragraph::new(hdr_lines), chunks[0]);

    let series: Vec<u64> = analytics
        .daily
        .iter()
        .map(|d| (d.bytes / 1024).max(1))
        .collect();
    if !series.is_empty() && chunks[1].height >= 1 {
        let spark = Sparkline::default()
            .data(&series)
            .style(Style::default().fg(palette.success));
        frame.render_widget(spark, chunks[1]);
    }
}

fn render_quick_actions_card(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "dash.quick_actions")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let actions = [
        (tr(state.language, "dash.action_smart_care"), "[Enter]"),
        (tr(state.language, "dash.action_quick_scan"), "[s]"),
        (tr(state.language, "dash.action_dev_scan"), "[3]"),
        (tr(state.language, "dash.action_disk"), "[4]"),
        (tr(state.language, "dash.action_agents"), "[8]"),
    ];

    let selected = state.dashboard_action_selected.min(actions.len() - 1);
    for (idx, (label, tag)) in actions.iter().enumerate() {
        let y = inner.y.saturating_add(idx as u16);
        if y >= inner.bottom() {
            break;
        }
        let row_rect = Rect::new(inner.x, y, inner.width, 1);
        state.dashboard_action_areas.push((idx, row_rect));

        let is_sel = idx == selected;
        let prefix = if is_sel {
            format!("{} ", g.arrow)
        } else {
            "  ".to_string()
        };
        let tag_w = display_width(tag);
        let prefix_w = display_width(&prefix);
        let avail_label = (inner.width as usize)
            .saturating_sub(prefix_w)
            .saturating_sub(tag_w + 2);
        let label_trim = truncate_display(label, avail_label);
        let pad = (inner.width as usize)
            .saturating_sub(prefix_w + display_width(&label_trim) + tag_w + 1);

        let row_style = if is_sel {
            palette.highlight_style()
        } else {
            Style::default().fg(palette.fg)
        };
        let tag_style = if is_sel {
            palette.highlight_style()
        } else {
            palette.muted_style()
        };

        let spans = vec![
            Span::styled(prefix, row_style),
            Span::styled(label_trim, row_style),
            Span::styled(" ".repeat(pad), row_style),
            Span::styled(*tag, tag_style),
            Span::styled(" ", row_style),
        ];
        frame.render_widget(Paragraph::new(Line::from(spans)), row_rect);
    }

    let mut next_y = inner.y.saturating_add(actions.len() as u16);
    if let Some(report) = &state.smart_care_report
        && next_y < inner.bottom()
    {
        let summary = format!(
            "{}: {} {} ({}) · {} {} · {}: {}",
            tr(state.language, "dash.smart_care_label"),
            report.safe_clean_items.len(),
            tr(state.language, "dash.smart_care_safe"),
            format_compact_bytes(report.safe_reclaimable_bytes),
            report.skipped_non_safe_count,
            tr(state.language, "dash.smart_care_kept"),
            tr(state.language, "dash.smart_care_opt"),
            report.optimizations.recommendations.len(),
        );
        let line_style = if report.safe_clean_items.is_empty() {
            Style::default().fg(palette.success)
        } else {
            Style::default().fg(palette.info)
        };
        let row_rect = Rect::new(inner.x, next_y, inner.width, 1);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate_display(&summary, inner.width as usize),
                line_style,
            ))),
            row_rect,
        );
        next_y = next_y.saturating_add(1);
    }

    if let Some(res) = &state.last_smart_care_result
        && next_y < inner.bottom()
    {
        let pre_score = state
            .smart_care_report
            .as_ref()
            .and_then(|r| r.pre_health.as_ref())
            .map(|h| h.score);
        let post_score = res.post_health.as_ref().map(|h| h.score);
        let health_part = match (pre_score, post_score) {
            (Some(pre), Some(post)) => {
                format!(" · {} {pre}->{post}", tr(state.language, "health.label"))
            }
            (None, Some(post)) => {
                format!(" · {} {post}/100", tr(state.language, "health.label"))
            }
            _ => String::new(),
        };
        let result_line = format!(
            "{}: {} ({} {}){health_part}",
            tr(state.language, "dash.smart_care_last"),
            format_compact_bytes(res.clean_summary.freed_bytes),
            res.clean_summary.succeeded_count,
            tr(state.language, "dash.smart_care_ok"),
        );
        let line_style = if res.clean_summary.failed_count > 0 {
            Style::default().fg(palette.warning)
        } else {
            Style::default().fg(palette.success)
        };
        let row_rect = Rect::new(inner.x, next_y, inner.width, 1);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate_display(&result_line, inner.width as usize),
                line_style,
            ))),
            row_rect,
        );
        next_y = next_y.saturating_add(1);
    }

    if next_y < inner.bottom() {
        let safe_fix_hint = tr(state.language, "tui.dash.f_run_safe_fixes_instant");
        let row_rect = Rect::new(inner.x, next_y, inner.width, 1);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate_display(safe_fix_hint, inner.width as usize),
                Style::default().fg(palette.success),
            ))),
            row_rect,
        );
    }
}
