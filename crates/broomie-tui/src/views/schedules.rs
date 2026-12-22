//! Dedicated top-level `[Schedules]` Master-Detail form aligned 1:1 with the GUI `Schedules`
//! view. Left pane lists Auto-Hygiene profiles and editable Smart Care deferral rules; right pane
//! provides a clean row-by-row settings form (`Tab` pane, `j/k` move, `Space`/`Enter` toggle,
//! `h/l` or `←/→` step value, `P` dry-run, `p` run now).

use broomie_core::Language;
use broomie_core::cleaners::CleanerCategory;
use broomie_core::config::HygieneProfile;
use broomie_core::monitor::TimerStatus;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{
    format_bytes_for, format_category_label, render_scrollable_paragraph,
};
use crate::i18n::{tr, tr_args, tr_plural_fmt};

use super::tools::optimize_security::{
    format_hygiene_timestamp, hygiene_cadence_label, hygiene_profile_title, hygiene_step_label,
};

/// Number of editable Smart Care deferral rows below the profile list in the left pane.
pub const SCHEDULES_SMART_CARE_ROWS: usize = 4;

/// Interactive rows rendered in the right-hand profile configuration form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulesRightRow {
    ScheduleToggle,
    Cadence,
    TimingMode,
    RunHour,
    RunWeekday,
    StaleDays,
    Category(CleanerCategory),
    DryRun,
    RunNow,
}

/// Returns the ordered list of interactive rows for `profile` so rendering and keyboard actions
/// stay strictly synchronized.
pub fn schedules_right_rows(profile: &HygieneProfile) -> Vec<SchedulesRightRow> {
    let mut rows = vec![
        SchedulesRightRow::ScheduleToggle,
        SchedulesRightRow::Cadence,
        SchedulesRightRow::TimingMode,
    ];
    if profile.run_hour.is_some() {
        rows.push(SchedulesRightRow::RunHour);
        if profile.interval_hours >= 168 {
            rows.push(SchedulesRightRow::RunWeekday);
        }
    }
    if profile.supports_stale_days() {
        rows.push(SchedulesRightRow::StaleDays);
    }
    for &cat in &broomie_core::HYGIENE_SCHEDULE_CATEGORIES {
        rows.push(SchedulesRightRow::Category(cat));
    }
    rows.push(SchedulesRightRow::DryRun);
    rows.push(SchedulesRightRow::RunNow);
    rows
}

/// Localized short weekday label for ISO weekday (`1 = Mon .. 7 = Sun`).
pub fn hygiene_weekday_label(lang: Language, iso_weekday: u8) -> &'static str {
    match iso_weekday.clamp(1, 7) {
        1 => tr(lang, "hygiene.weekday_mon"),
        2 => tr(lang, "hygiene.weekday_tue"),
        3 => tr(lang, "hygiene.weekday_wed"),
        4 => tr(lang, "hygiene.weekday_thu"),
        5 => tr(lang, "hygiene.weekday_fri"),
        6 => tr(lang, "hygiene.weekday_sat"),
        _ => tr(lang, "hygiene.weekday_sun"),
    }
}

/// Concise one-line timing summary (e.g. `24h` or `Mon 03:00`).
pub fn hygiene_timing_short(lang: Language, profile: &HygieneProfile) -> String {
    match profile.normalized_run_hour() {
        Some(hour) if profile.interval_hours >= 168 => {
            let day = hygiene_weekday_label(
                lang,
                profile
                    .normalized_run_weekday()
                    .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY),
            );
            format!("{day} {hour:02}:00")
        }
        Some(hour) if profile.interval_hours == 72 => format!("3d {hour:02}:00"),
        Some(hour) => format!("{hour:02}:00"),
        None => format!("{}h", profile.interval_hours.max(1)),
    }
}

/// Honest OS timer status classification avoiding fake `[ON]` badges when config and OS drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HonestTimerState {
    Active,
    DriftNotInstalled,
    Off,
}

pub fn honest_timer_state(
    profile: &HygieneProfile,
    timer: Option<&TimerStatus>,
) -> HonestTimerState {
    if timer.is_some_and(|t| t.installed) {
        HonestTimerState::Active
    } else if profile.enabled {
        HonestTimerState::DriftNotInstalled
    } else {
        HonestTimerState::Off
    }
}

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let profiles = state.hygiene_profiles_list();
    let prof_count = profiles.len();
    let sel_prof_idx = clamp_index(state.hygiene_profile_selected, prof_count);
    let left_total = prof_count + SCHEDULES_SMART_CARE_ROWS;
    let left_row = clamp_index(state.schedules_left_row, left_total);
    let focus_right = state.schedules_focus_right;

    let wide = area.width >= 90;
    let chunks = if wide {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(12), Constraint::Min(10)])
            .split(area)
    };

    // Left / Top pane: Profiles + editable Smart Care Rules
    let mut left_lines: Vec<Line<'static>> = Vec::new();
    for (idx, prof) in profiles.iter().enumerate() {
        let timer = state.hygiene_timer_statuses.get(&prof.name);
        let timer_state = honest_timer_state(prof, timer);
        let is_cursor = !focus_right && left_row == idx;
        let is_active_profile = idx == sel_prof_idx;
        let prefix = if is_cursor {
            "▸ "
        } else if is_active_profile {
            "· "
        } else {
            "  "
        };
        let (badge, badge_style) = match timer_state {
            HonestTimerState::Active => (
                "[●] ",
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            HonestTimerState::DriftNotInstalled => (
                "[!] ",
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            HonestTimerState::Off => ("[ ] ", palette.muted_style()),
        };
        let row_style = if is_cursor {
            palette.highlight_style()
        } else if is_active_profile {
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(palette.fg)
        };
        let title = hygiene_profile_title(lang, &prof.name);
        let timing = hygiene_timing_short(lang, prof);
        left_lines.push(Line::from(vec![
            Span::styled(prefix, row_style),
            Span::styled(badge, badge_style),
            Span::styled(title, row_style),
            Span::styled(format!(" · {timing}"), palette.muted_style()),
        ]));
    }

    left_lines.push(Line::from(""));
    left_lines.push(Line::from(Span::styled(
        format!("── {} ──", tr(lang, "hygiene.smart_care_rules")),
        palette.title_style(),
    )));

    let sc = &state.config.smart_care_schedule;
    let quiet_val = match (sc.quiet_hours_start, sc.quiet_hours_end) {
        (Some(s), Some(e)) => format!("{s:02}:00–{e:02}:00"),
        _ => tr(lang, "tools.off").to_string(),
    };
    let low_disk_val = if sc.low_disk_alert_free_percent == 0 {
        tr(lang, "tools.off").to_string()
    } else {
        format!("{}%", sc.low_disk_alert_free_percent)
    };
    let sc_rows: [(bool, String, String); SCHEDULES_SMART_CARE_ROWS] = [
        (
            sc.defer_on_battery,
            tr(lang, "smart_care.defer_battery").to_string(),
            if sc.defer_on_battery {
                tr(lang, "tools.on").to_string()
            } else {
                tr(lang, "tools.off").to_string()
            },
        ),
        (
            sc.defer_when_agents_active,
            tr(lang, "smart_care.defer_active_agents").to_string(),
            if sc.defer_when_agents_active {
                tr(lang, "tools.on").to_string()
            } else {
                tr(lang, "tools.off").to_string()
            },
        ),
        (
            sc.quiet_hours_start.is_some() && sc.quiet_hours_end.is_some(),
            tr(lang, "smart_care.defer_quiet_hours").to_string(),
            quiet_val,
        ),
        (
            sc.low_disk_alert_free_percent > 0,
            tr(lang, "smart_care.low_disk_alert").to_string(),
            low_disk_val,
        ),
    ];
    for (offset, (is_on, label, val)) in sc_rows.into_iter().enumerate() {
        let is_cursor = !focus_right && left_row == prof_count + offset;
        let prefix = if is_cursor { "▸ " } else { "  " };
        let badge = if is_on { "[●] " } else { "[ ] " };
        let badge_style = if is_on {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        let row_style = if is_cursor {
            palette.highlight_style()
        } else {
            Style::default().fg(palette.fg)
        };
        left_lines.push(Line::from(vec![
            Span::styled(prefix, row_style),
            Span::styled(badge, badge_style),
            Span::styled(label, row_style),
            Span::styled(format!(": {val}"), palette.muted_style()),
        ]));
    }

    let left_border = if !focus_right {
        Style::default().fg(palette.accent)
    } else {
        palette.border_style()
    };
    let left_title = format!(
        " {} [{}/{}] ",
        tr(lang, "hygiene.profiles_label"),
        sel_prof_idx + usize::from(prof_count > 0),
        prof_count
    );
    let left_block = Block::default()
        .borders(Borders::ALL)
        .border_style(left_border)
        .title(Span::styled(left_title, palette.title_style()));
    let left_inner = left_block.inner(chunks[0]);
    frame.render_widget(left_block, chunks[0]);
    frame.render_widget(
        Paragraph::new(left_lines).wrap(Wrap { trim: false }),
        left_inner,
    );

    // Right / Bottom pane: Clean row-by-row settings form for selected profile
    let mut detail_lines: Vec<Line<'static>> = Vec::new();
    let mut right_title = format!(" {} ", tr(lang, "nav.section.schedules"));
    if let Some(prof) = profiles.get(sel_prof_idx) {
        let timer = state.hygiene_timer_statuses.get(&prof.name);
        let timer_state = honest_timer_state(prof, timer);
        let title = hygiene_profile_title(lang, &prof.name);
        right_title = format!(" {title} ");
        let form_rows = schedules_right_rows(prof);
        let right_idx = clamp_index(state.schedules_right_row, form_rows.len());

        let (status_text, status_style) = match timer_state {
            HonestTimerState::Active => {
                let backend = timer.map(|t| t.backend.as_str()).unwrap_or("os");
                (
                    format!("[● {}]", tr_args(lang, "tui.tools.timer_on", &[backend])),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )
            }
            HonestTimerState::DriftNotInstalled => (
                format!("[! {}]", tr(lang, "hygiene.drift_not_installed")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            HonestTimerState::Off => (
                format!("[ {} ]", tr(lang, "hygiene.schedule_enable")),
                palette.muted_style(),
            ),
        };
        let perm = prof.uses_permanent_delete();
        let mode_val = if perm {
            tr(lang, "hygiene.permanent_delete_badge")
        } else {
            tr(lang, "hygiene.delete_mode_trash")
        };
        let mode_style = if perm {
            Style::default().fg(palette.warning)
        } else {
            Style::default().fg(palette.info)
        };
        detail_lines.push(Line::from(Span::styled(status_text, status_style)));
        detail_lines.push(Line::from(Span::styled(
            format!("{}: {mode_val}", tr(lang, "hygiene.delete_mode_label")),
            mode_style,
        )));

        let last_ts = timer
            .and_then(|t| t.last_run_at.as_deref())
            .or_else(|| state.hygiene_last_runs.get(&prof.name).map(String::as_str));
        let next_ts = timer
            .filter(|t| t.installed)
            .and_then(|t| t.next_run_at.as_deref());
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "hygiene.last_run")),
                palette.muted_style(),
            ),
            Span::raw(format_hygiene_timestamp(
                last_ts,
                tr(lang, "hygiene.never_run"),
            )),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "hygiene.next_run")),
                palette.muted_style(),
            ),
            Span::raw(format_hygiene_timestamp(
                next_ts,
                tr(lang, "hygiene.not_scheduled"),
            )),
        ]));
        if let Some(reason) = timer.and_then(|t| t.last_deferred_reason.as_deref()) {
            let def_ts = timer.and_then(|t| t.last_deferred_at.as_deref());
            let when = format_hygiene_timestamp(def_ts, "");
            let summary = if when.is_empty() {
                reason.to_string()
            } else {
                format!("{when} — {reason}")
            };
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(lang, "hygiene.last_deferred")),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(summary, Style::default().fg(palette.warning)),
            ]));
        }
        detail_lines.push(Line::from(""));

        let mut printed_cats_header = false;
        let mut printed_actions_spacer = false;
        for (idx, row_kind) in form_rows.iter().enumerate() {
            let focused = focus_right && idx == right_idx;
            let prefix = if focused { "▸ " } else { "  " };
            let row_style = if focused {
                palette.highlight_style()
            } else {
                Style::default().fg(palette.fg)
            };
            match *row_kind {
                SchedulesRightRow::ScheduleToggle => {
                    let val = match timer_state {
                        HonestTimerState::Active => {
                            let backend = timer.map(|t| t.backend.as_str()).unwrap_or("os");
                            format!("[ ● {} ]", tr_args(lang, "tui.tools.timer_on", &[backend]))
                        }
                        HonestTimerState::DriftNotInstalled => {
                            format!("[ ! {} ]", tr(lang, "hygiene.drift_not_installed"))
                        }
                        HonestTimerState::Off => {
                            format!("[ {} ]", tr(lang, "hygiene.schedule_enable"))
                        }
                    };
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.schedule_label"),
                        &val,
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::Cadence => {
                    let val = format!("‹ {} ›", hygiene_cadence_label(lang, prof.interval_hours));
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.cadence_label"),
                        &val,
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::TimingMode => {
                    let lbl = if prof.run_hour.is_some() {
                        tr(lang, "hygiene.timing_fixed")
                    } else {
                        tr(lang, "hygiene.timing_interval")
                    };
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.timing_mode"),
                        &format!("‹ {lbl} ›"),
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::RunHour => {
                    let hour = prof
                        .normalized_run_hour()
                        .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_HOUR);
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.run_hour_label"),
                        &format!("‹ {hour:02}:00 ›"),
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::RunWeekday => {
                    let wd = prof
                        .normalized_run_weekday()
                        .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY);
                    let lbl = hygiene_weekday_label(lang, wd);
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.run_weekday_label"),
                        &format!("‹ {lbl} ›"),
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::StaleDays => {
                    let stale = prof.effective_stale_days(state.config.idle_days);
                    detail_lines.push(form_kv_line(
                        prefix,
                        tr(lang, "hygiene.stale_days_label"),
                        &format!("‹ {stale}d ›"),
                        row_style,
                        palette.muted_style(),
                    ));
                }
                SchedulesRightRow::Category(cat) => {
                    if !printed_cats_header {
                        printed_cats_header = true;
                        detail_lines.push(Line::from(""));
                        detail_lines.push(Line::from(Span::styled(
                            format!("── {} ──", tr(lang, "hygiene.categories_label")),
                            palette.title_style(),
                        )));
                    }
                    let enabled = prof.categories.contains(&cat);
                    let check = if enabled { "[x] " } else { "[ ] " };
                    let check_style = if enabled {
                        Style::default().fg(palette.success)
                    } else {
                        palette.muted_style()
                    };
                    detail_lines.push(Line::from(vec![
                        Span::styled(prefix, row_style),
                        Span::styled(check, check_style),
                        Span::styled(format_category_label(cat, lang), row_style),
                    ]));
                }
                SchedulesRightRow::DryRun => {
                    if !printed_actions_spacer {
                        printed_actions_spacer = true;
                        detail_lines.push(Line::from(""));
                    }
                    detail_lines.push(Line::from(vec![
                        Span::styled(prefix, row_style),
                        Span::styled(
                            format!("[ {} (P) ]", tr(lang, "hygiene.dry_run")),
                            if focused {
                                row_style
                            } else {
                                Style::default().fg(palette.info)
                            },
                        ),
                    ]));
                }
                SchedulesRightRow::RunNow => {
                    detail_lines.push(Line::from(vec![
                        Span::styled(prefix, row_style),
                        Span::styled(
                            format!("[ {} (p) ]", tr(lang, "hygiene.run_now")),
                            if focused {
                                row_style
                            } else {
                                Style::default()
                                    .fg(palette.success)
                                    .add_modifier(Modifier::BOLD)
                            },
                        ),
                    ]));
                }
            }
        }

        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            tr(lang, "hygiene.safe_only_note"),
            Style::default().fg(palette.info),
        )));
        if perm {
            detail_lines.push(Line::from(Span::styled(
                tr(lang, "hygiene.permanent_delete_note"),
                Style::default().fg(palette.warning),
            )));
        }

        if prof.is_dev_cache_sweep() {
            let steps = if state.dev_sweep_steps.is_empty() {
                let stale = prof.effective_stale_days(state.config.idle_days);
                vec![
                    broomie_core::DevCacheSweepStepInfo {
                        id: "mise_prune".to_string(),
                        command_hint: Some("mise prune -y".to_string()),
                        tool_program: Some("mise".to_string()),
                        tool_available: false,
                    },
                    broomie_core::DevCacheSweepStepInfo {
                        id: "go_clean_cache".to_string(),
                        command_hint: Some("go clean -cache".to_string()),
                        tool_program: Some("go".to_string()),
                        tool_available: false,
                    },
                    broomie_core::DevCacheSweepStepInfo {
                        id: "zig_moon_caches".to_string(),
                        command_hint: Some(format!("stale > {stale}d")),
                        tool_program: None,
                        tool_available: true,
                    },
                    broomie_core::DevCacheSweepStepInfo {
                        id: "agent_scratch_and_global".to_string(),
                        command_hint: Some(format!("stale > {stale}d")),
                        tool_program: None,
                        tool_available: true,
                    },
                ]
            } else {
                state.dev_sweep_steps.clone()
            };
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                format!("── {} ──", tr(lang, "hygiene.included_steps")),
                palette.title_style(),
            )));
            for step in &steps {
                let badge = if step.tool_available {
                    Span::styled(
                        format!(" [{}]", tr(lang, "hygiene.tool_ready")),
                        Style::default().fg(palette.success),
                    )
                } else {
                    Span::styled(
                        format!(" [{}]", tr(lang, "hygiene.tool_skipped")),
                        palette.muted_style(),
                    )
                };
                let label = hygiene_step_label(lang, &step.id);
                let row_text = match step.command_hint.as_deref() {
                    Some(hint) if !hint.is_empty() => format!("  • {label} ({hint})"),
                    _ => format!("  • {label}"),
                };
                detail_lines.push(Line::from(vec![Span::raw(row_text), badge]));
            }
        }

        if let Some((prof_name, summary)) = &state.last_hygiene_summary {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                tr_plural_fmt(
                    lang,
                    "tui_p.tools_hygiene_last",
                    summary.succeeded_count,
                    &[
                        ("prof", prof_name),
                        ("bytes", &format_bytes_for(lang, summary.freed_bytes)),
                    ],
                ),
                Style::default().fg(palette.success),
            )));
        }

        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            tr(lang, "hygiene.tui_keybar_hint"),
            palette.muted_style(),
        )));
    }

    let right_border = if focus_right {
        Style::default().fg(palette.accent)
    } else {
        palette.border_style()
    };
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_style(right_border)
        .title(Span::styled(right_title, palette.title_style()));
    let detail_inner = detail_block.inner(chunks[1]);
    frame.render_widget(detail_block, chunks[1]);
    render_scrollable_paragraph(
        frame,
        detail_inner,
        detail_lines,
        &mut state.inspector_scroll,
        None,
    );
}

fn form_kv_line(
    prefix: &str,
    label: &str,
    value: &str,
    row_style: Style,
    label_style: Style,
) -> Line<'static> {
    Line::from(vec![
        Span::styled(prefix.to_string(), row_style),
        Span::styled(format!("{label}:  "), label_style),
        Span::styled(value.to_string(), row_style),
    ])
}
