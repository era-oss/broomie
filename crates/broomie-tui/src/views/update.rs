use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_core::{DEFAULT_UPDATE_REPO, InstallPackaging, Language, detect_install_packaging};
use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use crate::action::Action;
use crate::app::{AppState, FocusPane};
use crate::components::widgets::{
    display_width, format_install_packaging_label, glyphs, wrapped_line_count,
};
use crate::i18n::{format_datetime, tr, tr_fmt};

/// Renders `[Update]`: version banner with 12h cache status, auto-check / skip prefs,
/// packaging & SHA-256 card, and scrollable Release Notes box.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }
    state.list_body_area = Rect::default();

    let has_bg = !state.active_background_work_for_update().is_empty();
    let (banner_lines, action_pills) = build_version_banner_content(state);
    let inner_w = area.width.saturating_sub(2);
    let pill_rows = count_pill_rows(&action_pills, inner_w).max(1);
    let wrapped_inner_h = (wrapped_line_count(&banner_lines, inner_w) + pill_rows as usize)
        .min(u16::MAX as usize) as u16;
    let min_banner_h = if area.height >= 22 {
        if has_bg { 9 } else { 8 }
    } else if has_bg {
        7
    } else {
        6
    };
    let max_banner_h = area.height.saturating_sub(5).max(area.height / 2);
    let banner_h = wrapped_inner_h
        .saturating_add(2)
        .max(min_banner_h)
        .min(max_banner_h.max(min_banner_h.min(area.height)))
        .min(area.height);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(banner_h), Constraint::Min(4)])
        .split(area);

    render_version_banner(frame, rows[0], state, banner_lines, action_pills);

    if state.last_layout_tier.shows_inspector() && rows[1].width >= 80 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(rows[1]);
        render_packaging_card(frame, cols[0], state);
        render_release_notes_box(frame, cols[1], state);
    } else {
        let pkg_h = if rows[1].height >= 13 {
            6
        } else if rows[1].height >= 9 {
            5
        } else {
            4
        };
        let sub_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(pkg_h), Constraint::Min(4)])
            .split(rows[1]);
        render_packaging_card(frame, sub_rows[0], state);
        render_release_notes_box(frame, sub_rows[1], state);
    }
}

fn format_next_check_duration(
    next_check_at: DateTime<Utc>,
    now: DateTime<Utc>,
    lang: Language,
) -> String {
    let secs = next_check_at.signed_duration_since(now).num_seconds();
    if secs <= 0 {
        return tr(lang, "tui.update.now").to_string();
    }
    let total_mins = secs / 60;
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    if hours > 0 {
        tr_fmt(
            lang,
            "tui_m.update_dur_hm",
            &[("h", &hours.to_string()), ("m", &mins.to_string())],
        )
    } else if mins > 0 {
        tr_fmt(lang, "tui_m.update_dur_m", &[("m", &mins.to_string())])
    } else {
        tr_fmt(lang, "tui_m.update_dur_s", &[("s", &secs.to_string())])
    }
}

fn build_version_banner_content(
    state: &AppState,
) -> (Vec<Line<'static>>, Vec<(String, Style, Action)>) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let pkg_version = env!("CARGO_PKG_VERSION");
    let (current_ver, latest_ver, update_available, checked_at, from_cache, next_check_at) =
        match &state.update_check {
            Some(c) => (
                c.current_version.trim_start_matches(['v', 'V']),
                c.latest_version.trim_start_matches(['v', 'V']),
                c.update_available,
                c.checked_at,
                c.from_cache,
                c.next_check_at,
            ),
            None => (pkg_version, "—", false, None, false, None),
        };

    let status_pill = if state.is_busy && state.update_check.is_none() {
        Span::styled(
            format!(" {} ", tr(lang, "update.checking")),
            palette.pill_secondary_style(),
        )
    } else if state.update_check.is_none() {
        Span::styled(
            format!(" {} ", tr(lang, "status.ready")),
            palette.elevated_surface_style(),
        )
    } else if update_available {
        Span::styled(
            format!(" {} {} ", g.update, tr(lang, "update.banner_available")),
            palette.pill_warning_style(),
        )
    } else {
        Span::styled(
            format!(" {} {} ", g.ok, tr(lang, "update.up_to_date")),
            palette.pill_success_style(),
        )
    };

    let mut line1_spans = vec![
        Span::styled(
            format!("{}: ", tr(lang, "update.current_version")),
            palette.muted_style(),
        ),
        Span::styled(
            format!("v{current_ver}"),
            Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  →  ", palette.muted_style()),
        Span::styled(
            format!("v{latest_ver}"),
            Style::default()
                .fg(if update_available {
                    palette.warning
                } else {
                    palette.accent
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        status_pill,
    ];

    if state.update_check.is_some() {
        let cache_pill = if from_cache {
            Span::styled(
                format!(" {} ", tr(lang, "update.cached_badge")),
                palette.elevated_surface_style(),
            )
        } else {
            Span::styled(
                format!(" {} ", tr(lang, "update.fresh_badge")),
                palette.pill_secondary_style(),
            )
        };
        line1_spans.push(Span::raw(" "));
        line1_spans.push(cache_pill);
    }

    let last_checked_str = checked_at
        .map(|dt| format_datetime(lang, dt))
        .unwrap_or_else(|| "—".to_string());
    let next_check_str = next_check_at
        .map(|dt| format_next_check_duration(dt, Utc::now(), lang))
        .unwrap_or_else(|| "—".to_string());

    let line2 = Line::from(vec![
        Span::styled(
            format!("{}: ", tr(lang, "update.last_checked")),
            palette.muted_style(),
        ),
        Span::styled(last_checked_str, Style::default().fg(palette.fg)),
        Span::styled("   │   ", palette.subtle_border_style()),
        Span::styled(
            format!("{}: ", tr(lang, "update.next_check_in")),
            palette.muted_style(),
        ),
        Span::styled(next_check_str, Style::default().fg(palette.info)),
    ]);

    let line3 = if let Some(applied) = &state.last_update_apply {
        Line::from(Span::styled(
            format!(
                "{} {} (v{} → v{})",
                g.ok,
                tr(lang, "update.applied_restart"),
                applied.previous_version.trim_start_matches(['v', 'V']),
                applied.new_version.trim_start_matches(['v', 'V']),
            ),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ))
    } else if state.update_cooldown_notice {
        Line::from(Span::styled(
            format!("{} {}", g.info, tr(lang, "update.cooldown_notice")),
            Style::default().fg(palette.info),
        ))
    } else {
        Line::from(Span::styled(
            tr(lang, "update.rate_limit_note"),
            palette.muted_style(),
        ))
    };

    let bg_work = state.active_background_work_for_update();
    let has_bg = !bg_work.is_empty();

    let mut action_pills: Vec<(String, Style, Action)> = Vec::new();
    if update_available {
        if let Some((mgr, _, _)) = state.update_install_target.external_manager_info() {
            action_pills.push((
                format!(
                    " [u] {} ({mgr}) ",
                    tr(lang, "update.external_pkg_cmd_label")
                ),
                palette.pill_accent_style(),
                Action::ApplyUpdate,
            ));
        } else {
            action_pills.push((
                format!(" [Enter/u] {} ", tr(lang, "update.apply_btn")),
                palette.pill_accent_style(),
                Action::ApplyUpdate,
            ));
            action_pills.push((
                format!(" [F] {} ", tr(lang, "update.force_btn")),
                if has_bg {
                    palette.pill_danger_style()
                } else {
                    palette.pill_warning_style()
                },
                Action::ForceUpdate,
            ));
        }
        action_pills.push((
            format!(" [x] {} ", tr(lang, "update.skip_version_btn")),
            palette.pill_secondary_style(),
            Action::SkipUpdateVersion,
        ));
        if state
            .update_install_target
            .external_manager_info()
            .is_none()
        {
            action_pills.push((
                format!(" [R] {} ", tr(lang, "tui_m.update.update_and_restart")),
                if has_bg {
                    palette.elevated_surface_style()
                } else {
                    palette.pill_accent_style()
                },
                Action::UpdateAndRestart,
            ));
        }
    } else if state.last_update_apply.is_some() {
        action_pills.push((
            format!(" [R] {} ", tr(lang, "tui_m.update.restart_now")),
            palette.pill_accent_style(),
            Action::UpdateAndRestart,
        ));
    }
    let ch_lbl = match state.config.update_channel {
        broomie_core::UpdateChannel::Stable => tr(lang, "tui_m.update.channel_stable"),
        broomie_core::UpdateChannel::Beta => tr(lang, "tui_m.update.channel_beta"),
    };
    action_pills.push((
        format!(" [c] {}: {ch_lbl} ", tr(lang, "tui_m.update.channel_label")),
        palette.elevated_surface_style(),
        Action::CycleUpdateChannel,
    ));
    let auto_lbl = if state.config.auto_check_updates {
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
    };
    action_pills.push((
        format!(
            " [A] {}: {auto_lbl} ",
            tr(lang, "settings.auto_check_updates")
        ),
        if state.config.auto_check_updates {
            palette.pill_success_style()
        } else {
            palette.elevated_surface_style()
        },
        Action::ToggleAutoCheckUpdates,
    ));
    if let Some(skipped) = state.config.skipped_update_version.as_deref() {
        action_pills.push((
            format!(
                " [X] {} (v{skipped}) ",
                tr(lang, "settings.clear_skipped_version_btn")
            ),
            palette.pill_warning_style(),
            Action::ResetSkippedUpdateVersion,
        ));
    }
    action_pills.push((
        format!(" [r] {} ", tr(lang, "update.check_btn")),
        palette.elevated_surface_style(),
        Action::TriggerScan,
    ));
    action_pills.push((
        tr(lang, "tui.update.y_copy_release_url").to_string(),
        palette.elevated_surface_style(),
        Action::CopyReleaseUrl,
    ));

    let mut lines = vec![Line::from(line1_spans), line2, line3];
    if let Some(applied) = &state.last_update_apply
        && let Some(tcc_note) = applied.tcc_regrant_hint.as_deref()
    {
        lines.push(Line::from(Span::styled(
            format!("{} {}", g.warn, tcc_note),
            Style::default().fg(palette.warning),
        )));
    }
    if has_bg {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} {}: ", g.warn, tr(lang, "update.bg_running_title")),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(bg_work.join(" · "), Style::default().fg(palette.warning)),
        ]));
    }
    (lines, action_pills)
}

fn pill_gap(max_w: u16) -> u16 {
    if max_w > 78 { 2 } else { 1 }
}

fn count_pill_rows(pills: &[(String, Style, Action)], max_w: u16) -> u16 {
    if pills.is_empty() || max_w == 0 {
        return 0;
    }
    let gap_w = pill_gap(max_w);
    let mut rows = 1u16;
    let mut col = 0u16;
    for (label, _, _) in pills {
        let w = (display_width(label) as u16).min(max_w);
        let gap = if col > 0 { gap_w } else { 0 };
        if col > 0 && col + gap + w > max_w {
            rows = rows.saturating_add(1);
            col = w;
        } else {
            col = col.saturating_add(gap + w);
        }
    }
    rows
}

fn render_version_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    banner_lines: Vec<Line<'static>>,
    action_pills: Vec<(String, Style, Action)>,
) {
    let palette = state.palette();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "update.tab_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let needed_pill_rows =
        count_pill_rows(&action_pills, inner.width).min(inner.height.saturating_sub(2));
    let action_rows = if inner.height >= needed_pill_rows + 2 {
        needed_pill_rows
    } else if inner.height >= 2 {
        1
    } else {
        0
    };
    let info_area = Rect::new(inner.x, inner.y, inner.width, inner.height - action_rows);
    frame.render_widget(
        Paragraph::new(banner_lines).wrap(Wrap { trim: false }),
        info_area,
    );
    if action_rows > 0 {
        let gap_w = pill_gap(inner.width);
        let gap_str = if gap_w == 2 { "  " } else { " " };
        let mut row_idx = 0u16;
        let mut row_spans: Vec<Span<'static>> = Vec::new();
        let mut cursor_x = inner.x;
        let max_x = inner.right();
        let base_y = inner.bottom().saturating_sub(action_rows);
        for (label, style, action) in action_pills {
            let w = display_width(&label) as u16;
            let gap = if !row_spans.is_empty() { gap_w } else { 0 };
            if !row_spans.is_empty() && cursor_x + gap + w > max_x {
                frame.render_widget(
                    Paragraph::new(Line::from(std::mem::take(&mut row_spans))),
                    Rect::new(inner.x, base_y + row_idx, inner.width, 1),
                );
                row_idx = row_idx.saturating_add(1);
                if row_idx >= action_rows {
                    break;
                }
                cursor_x = inner.x;
            }
            if !row_spans.is_empty() {
                row_spans.push(Span::raw(gap_str));
                cursor_x += gap_w;
            }
            let visible_w = w.min(max_x.saturating_sub(cursor_x));
            if visible_w == 0 {
                continue;
            }
            state
                .view_action_areas
                .push((action, Rect::new(cursor_x, base_y + row_idx, visible_w, 1)));
            cursor_x = cursor_x.saturating_add(visible_w);
            row_spans.push(Span::styled(label, style));
        }
        if !row_spans.is_empty() && row_idx < action_rows {
            frame.render_widget(
                Paragraph::new(Line::from(row_spans)),
                Rect::new(inner.x, base_y + row_idx, inner.width, 1),
            );
        }
    }
}

fn cached_current_exe() -> &'static PathBuf {
    static CURRENT_EXE: OnceLock<PathBuf> = OnceLock::new();
    CURRENT_EXE.get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie")))
}

fn render_packaging_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let card_title = tr(lang, "update.prefs_and_verify");

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(card_title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let packaging: InstallPackaging =
        detect_install_packaging(cached_current_exe(), &state.profile);
    let packaging_label =
        if let Some((mgr, pkg, cmd)) = state.update_install_target.external_manager_info() {
            format!("{mgr} ({pkg}): {cmd}")
        } else {
            format_install_packaging_label(packaging, lang).to_string()
        };

    let asset_name = state
        .update_check
        .as_ref()
        .and_then(|c| state.planned_update_asset_name(c))
        .unwrap_or_else(|| "—".to_string());
    let release_url = state
        .update_check
        .as_ref()
        .map(|c| c.release_url.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://github.com/era-oss/broomie/releases");

    let (pkg_lbl, asset_lbl, url_lbl, repo_lbl) = (
        tr(lang, "tui.update.packaging_label"),
        tr(lang, "tui.update.target_asset"),
        tr(lang, "tui.update.release_url"),
        tr(lang, "tui.update.repository"),
    );

    let mut lines = vec![
        Line::from(Span::styled(
            tr(lang, "tui.update.packaging_sha_256_verification").trim(),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(format!("{pkg_lbl}: "), palette.muted_style()),
            Span::styled(packaging_label, Style::default().fg(palette.fg)),
        ]),
        Line::from(vec![
            Span::styled(format!("{asset_lbl}: "), palette.muted_style()),
            Span::styled(asset_name, Style::default().fg(palette.info)),
        ]),
    ];
    if state
        .update_install_target
        .external_manager_info()
        .is_none()
    {
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", g.lock), Style::default().fg(palette.success)),
            Span::styled(
                tr(lang, "update.sha256_verified_note"),
                Style::default().fg(palette.fg),
            ),
        ]));
    }
    lines.push(Line::from(vec![
        Span::styled(format!("{url_lbl}: "), palette.muted_style()),
        Span::styled(
            release_url.to_string(),
            Style::default().fg(palette.accent_secondary),
        ),
    ]));

    if inner.height >= 6 {
        lines.push(Line::from(vec![
            Span::styled(format!("{repo_lbl}: "), palette.muted_style()),
            Span::styled(DEFAULT_UPDATE_REPO, palette.muted_style()),
        ]));
    }

    if let Some(applied) = &state.last_update_apply
        && !applied.sha256_verified.is_empty()
    {
        let sha_lbl = tr(lang, "tui.update.verified_sha_256");
        lines.push(Line::from(vec![
            Span::styled(format!("{sha_lbl}: "), palette.muted_style()),
            Span::styled(
                applied.sha256_verified.clone(),
                Style::default().fg(palette.success),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_release_notes_box(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;

    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "update.release_notes")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.inspector_max_scroll = Some(0);
        return;
    }

    let notes_text = state
        .update_check
        .as_ref()
        .and_then(|c| c.notes_excerpt.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let lines: Vec<Line<'static>> = match notes_text {
        Some(raw) => raw
            .lines()
            .map(|l| Line::from(Span::styled(l.to_string(), Style::default().fg(palette.fg))))
            .collect(),
        None => {
            let empty_msg = tr(lang, "tui.update.no_release_notes_excerpt_available");
            vec![Line::from(Span::styled(empty_msg, palette.muted_style()))]
        }
    };

    super::render_inspector_paragraph(frame, inner, lines, state, Some(palette.base_style()));
}
