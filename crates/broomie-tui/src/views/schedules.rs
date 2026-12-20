//! Dedicated top-level `[Schedules]` view aligned 1:1 with the GUI `Schedules` sidebar section.
//! Displays Auto-Hygiene profiles, OS timer controls, Dev Cache Sweep steps, per-profile Safe-only
//! category chips (`h`/`l` move, `c` toggle), and a Smart Care schedule status row.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{
    format_bytes_for, format_category_label, render_scrollable_paragraph,
};
use crate::i18n::{tr, tr_plural_fmt};

use super::tools::optimize_security::{
    format_hygiene_timestamp, hygiene_cadence_label, hygiene_profile_title, hygiene_step_label,
};

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let profiles = state.hygiene_profiles_list();
    let total = profiles.len();
    let sel_idx = clamp_index(state.hygiene_profile_selected, total);

    let wide = area.width >= 96;
    let chunks = if wide {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(10), Constraint::Min(8)])
            .split(area)
    };

    // Left / Top pane: Profile list + Smart Care status summary
    let mut list_lines: Vec<Line<'static>> = Vec::new();
    for (idx, prof) in profiles.iter().enumerate() {
        let selected = idx == sel_idx;
        let timer = state.hygiene_timer_statuses.get(&prof.name);
        let timer_on = timer.is_some_and(|t| t.installed) || prof.enabled;
        let state_badge = if timer_on {
            format!("[{}] ", tr(lang, "tui.tools.timer_on"))
        } else {
            format!("[{}] ", tr(lang, "tui.tools.timer_off"))
        };
        let prefix = if selected { "▸ " } else { "  " };
        let title = hygiene_profile_title(lang, &prof.name);
        let cadence = hygiene_cadence_label(lang, prof.interval_hours);
        let badge_style = if timer_on {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        let row_style = if selected {
            palette.highlight_style()
        } else {
            Style::default().fg(palette.fg)
        };
        list_lines.push(Line::from(vec![
            Span::styled(prefix, row_style),
            Span::styled(state_badge, badge_style),
            Span::styled(title, row_style),
            Span::styled(format!(" ({cadence})"), palette.muted_style()),
        ]));
    }

    list_lines.push(Line::from(""));
    let sc = &state.config.smart_care_schedule;
    let sc_status = if sc.enabled {
        tr(lang, "tui.tools.timer_on")
    } else {
        tr(lang, "tui.tools.timer_off")
    };
    list_lines.push(Line::from(vec![
        Span::styled(
            format!("{}: ", tr(lang, "settings.scheduled_smart_care")),
            palette.title_style(),
        ),
        Span::styled(
            sc_status,
            if sc.enabled {
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD)
            } else {
                palette.muted_style()
            },
        ),
    ]));
    list_lines.push(Line::from(Span::styled(
        tr(lang, "smart_care.context_deferred"),
        palette.muted_style(),
    )));

    let list_title = format!(
        " {} [{}/{}] ",
        tr(lang, "nav.section.schedules"),
        sel_idx + usize::from(total > 0),
        total
    );
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_style(palette.border_style())
        .title(Span::styled(list_title, palette.title_style()));
    let list_inner = list_block.inner(chunks[0]);
    frame.render_widget(list_block, chunks[0]);
    frame.render_widget(
        Paragraph::new(list_lines).wrap(Wrap { trim: false }),
        list_inner,
    );

    // Right / Bottom pane: Selected profile details & interactive controls
    let mut detail_lines: Vec<Line<'static>> = Vec::new();
    if let Some(prof) = profiles.get(sel_idx) {
        let timer = state.hygiene_timer_statuses.get(&prof.name);
        let title = hygiene_profile_title(lang, &prof.name);
        let perm = prof.uses_permanent_delete();
        let mode_badge = if perm {
            format!("[{}]", tr(lang, "hygiene.permanent_delete_badge"))
        } else {
            "[TRASH]".to_string()
        };
        let mode_style = if perm {
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(palette.info)
        };
        detail_lines.push(Line::from(vec![
            Span::styled(title, palette.title_style()),
            Span::raw("  "),
            Span::styled(mode_badge, mode_style),
        ]));
        detail_lines.push(Line::from(""));

        let status_span = match timer {
            Some(t) if t.installed => Span::styled(
                format!("{} ({})", tr(lang, "hygiene.schedule_active"), t.backend),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Some(t) => Span::styled(
                format!("{} ({})", tr(lang, "hygiene.not_scheduled"), t.backend),
                palette.muted_style(),
            ),
            None => Span::styled(tr(lang, "hygiene.not_scheduled"), palette.muted_style()),
        };
        let cadence_lbl = hygiene_cadence_label(lang, prof.interval_hours);
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "hygiene.cadence_label")),
                palette.muted_style(),
            ),
            Span::styled(cadence_lbl, Style::default().fg(palette.fg)),
            Span::raw("  ·  "),
            status_span,
        ]));

        let last_ts = timer
            .and_then(|t| t.last_run_at.as_deref())
            .or_else(|| state.hygiene_last_runs.get(&prof.name).map(String::as_str));
        let next_ts = timer.and_then(|t| t.next_run_at.as_deref());
        let last_lbl = format_hygiene_timestamp(last_ts, tr(lang, "hygiene.never_run"));
        let next_lbl = format_hygiene_timestamp(next_ts, tr(lang, "hygiene.not_scheduled"));
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "hygiene.last_run")),
                palette.muted_style(),
            ),
            Span::raw(last_lbl),
        ]));
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "hygiene.next_run")),
                palette.muted_style(),
            ),
            Span::raw(next_lbl),
        ]));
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
        detail_lines.push(Line::from(""));

        // Interactive category chips (`h`/`l` move, `c` toggle)
        let cats = &broomie_core::HYGIENE_SCHEDULE_CATEGORIES;
        let cat_idx = clamp_index(state.hygiene_category_selected, cats.len());
        let mut cat_spans = vec![Span::styled(
            format!("{}: ", tr(lang, "hygiene.categories_label")),
            palette.muted_style(),
        )];
        for (idx, &cat) in cats.iter().enumerate() {
            let enabled = prof.categories.contains(&cat);
            let focused = idx == cat_idx;
            let mark = if enabled { "✓" } else { " " };
            let chip = format!("[{mark} {}]", format_category_label(cat, lang));
            let style = if focused {
                palette.highlight_style()
            } else if enabled {
                Style::default().fg(palette.success)
            } else {
                palette.muted_style()
            };
            cat_spans.push(Span::styled(chip, style));
            cat_spans.push(Span::raw(" "));
        }
        detail_lines.push(Line::from(cat_spans));
        detail_lines.push(Line::from(Span::styled(
            tr(lang, "hygiene.tui_cat_hint"),
            palette.muted_style(),
        )));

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
                format!(
                    "{} ({}: {}d)",
                    tr(lang, "hygiene.included_steps"),
                    tr(lang, "hygiene.stale_days_label"),
                    prof.effective_stale_days(state.config.idle_days)
                ),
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
            tr(lang, "tui.tools.g_cycle_profile_g_cadence"),
            Style::default().fg(palette.info),
        )));
    }

    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_style(palette.border_style())
        .title(Span::styled(
            format!(
                " {} ",
                tr(lang, "tui.tools.auto_hygiene_profiles_scheduled_time")
            ),
            palette.title_style(),
        ));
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
