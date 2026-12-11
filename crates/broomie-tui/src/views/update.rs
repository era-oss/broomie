use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_core::{DEFAULT_UPDATE_REPO, InstallPackaging, Language, detect_install_packaging};
use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use crate::app::{AppState, FocusPane};
use crate::components::widgets::{format_install_packaging_label, glyphs, wrapped_line_count};
use crate::i18n::{format_datetime, tr, tr_fmt};

/// Renders `[0] Update`: version banner with 12h cache status, packaging & SHA-256 card,
/// and scrollable Release Notes box.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }
    state.list_body_area = Rect::default();

    let has_bg = !state.active_background_work_for_update().is_empty();
    let banner_lines = build_version_banner_lines(state);
    let inner_w = area.width.saturating_sub(2);
    let wrapped_inner_h = wrapped_line_count(&banner_lines, inner_w).min(u16::MAX as usize) as u16;
    let min_banner_h = if area.height >= 22 {
        if has_bg { 8 } else { 7 }
    } else if has_bg {
        7
    } else {
        6
    };
    let max_banner_h = area.height.saturating_sub(7).max(area.height / 2);
    let banner_h = wrapped_inner_h
        .saturating_add(2)
        .max(min_banner_h)
        .min(max_banner_h.max(min_banner_h.min(area.height)))
        .min(area.height);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(banner_h), Constraint::Min(4)])
        .split(area);

    render_version_banner(frame, rows[0], state, banner_lines);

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

fn build_version_banner_lines(state: &AppState) -> Vec<Line<'static>> {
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

    let mut action_spans = Vec::new();
    if update_available {
        if let Some((mgr, _, _)) = state.update_install_target.external_manager_info() {
            action_spans.push(Span::styled(
                format!(
                    " [u] {} ({mgr}) ",
                    tr(lang, "update.external_pkg_cmd_label")
                ),
                palette.pill_accent_style(),
            ));
            action_spans.push(Span::raw("  "));
        } else {
            action_spans.push(Span::styled(
                format!(" [Enter/u] {} ", tr(lang, "update.apply_btn")),
                palette.pill_accent_style(),
            ));
            action_spans.push(Span::raw("  "));
            action_spans.push(Span::styled(
                format!(" [F] {} ", tr(lang, "update.force_btn")),
                if has_bg {
                    palette.pill_danger_style()
                } else {
                    palette.pill_warning_style()
                },
            ));
            action_spans.push(Span::raw("  "));
        }
        action_spans.push(Span::styled(
            format!(" [x] {} ", tr(lang, "update.skip_version_btn")),
            palette.pill_secondary_style(),
        ));
        action_spans.push(Span::raw("  "));
        if state
            .update_install_target
            .external_manager_info()
            .is_none()
        {
            action_spans.push(Span::styled(
                format!(" [R] {} ", tr(lang, "tui_m.update.update_and_restart")),
                if has_bg {
                    palette.elevated_surface_style()
                } else {
                    palette.pill_accent_style()
                },
            ));
            action_spans.push(Span::raw("  "));
        }
    } else if state.last_update_apply.is_some() {
        action_spans.push(Span::styled(
            format!(" [R] {} ", tr(lang, "tui_m.update.restart_now")),
            palette.pill_accent_style(),
        ));
        action_spans.push(Span::raw("  "));
    }
    let ch_lbl = match state.config.update_channel {
        broomie_core::UpdateChannel::Stable => tr(lang, "tui_m.update.channel_stable"),
        broomie_core::UpdateChannel::Beta => tr(lang, "tui_m.update.channel_beta"),
    };
    action_spans.push(Span::styled(
        format!(" [c] {}: {ch_lbl} ", tr(lang, "tui_m.update.channel_label")),
        palette.elevated_surface_style(),
    ));
    action_spans.push(Span::raw("  "));
    action_spans.push(Span::styled(
        format!(" [r] {} ", tr(lang, "update.check_btn")),
        palette.elevated_surface_style(),
    ));
    action_spans.push(Span::raw("  "));
    action_spans.push(Span::styled(
        tr(lang, "tui.update.y_copy_release_url"),
        palette.elevated_surface_style(),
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
    lines.push(Line::from(action_spans));
    lines
}

fn render_version_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    banner_lines: Vec<Line<'static>>,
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
    frame.render_widget(
        Paragraph::new(banner_lines).wrap(Wrap { trim: false }),
        inner,
    );
}

fn cached_current_exe() -> &'static PathBuf {
    static CURRENT_EXE: OnceLock<PathBuf> = OnceLock::new();
    CURRENT_EXE.get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie")))
}

fn render_packaging_card(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let card_title = tr(lang, "tui.update.packaging_sha_256_verification");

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
