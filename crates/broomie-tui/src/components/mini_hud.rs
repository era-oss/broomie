use broomie_core::{BackendMode, IconSet, Language};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};

use crate::app::{
    AgentsSubView, AppState, CleanerSubView, DevSubView, DiskSubView, FocusPane,
    LogsJobsOverlayTab, MonitorSubView, RadarSubView, RecoverySubView, SidebarGroup, StatusLevel,
    TabId, ToolsSubView, format_elapsed_compact,
};
use crate::components::widgets::{
    Glyphs, format_bytes_for, format_compact_bytes, format_os_label, glyphs, health_grade_style,
    icon_set_name, take_display_prefix, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};
use crate::theme::{ThemePalette, theme_name};

fn tab_icon(g: &Glyphs, tab: TabId) -> &'static str {
    match tab {
        TabId::Dashboard => g.dashboard,
        TabId::Cleaner => g.cleaner,
        TabId::DevCaches => g.dev,
        TabId::Disk => g.disk,
        TabId::Schedules => g.schedules,
        TabId::Apps => g.apps,
        TabId::Optimize => g.optimize,
        TabId::Recovery => g.recovery,
        TabId::Monitor => g.monitor,
        TabId::Agents => g.agents,
        TabId::JunkRadar => g.radar,
        TabId::Settings => g.settings,
        TabId::Update => g.update,
        TabId::About => g.about,
    }
}

fn tab_short_label(lang: Language, tab: TabId) -> &'static str {
    match tab {
        TabId::Dashboard => tr(lang, "tab.short.dashboard"),
        TabId::Cleaner => tr(lang, "tab.short.cleaner"),
        TabId::DevCaches => tr(lang, "tab.short.dev_caches"),
        TabId::Disk => tr(lang, "tab.short.disk"),
        TabId::Schedules => tr(lang, "tab.short.schedules"),
        TabId::Apps => tr(lang, "tab.short.apps"),
        TabId::Optimize => tr(lang, "tab.short.optimize"),
        TabId::Recovery => tr(lang, "tab.short.recovery"),
        TabId::Monitor => tr(lang, "tab.short.monitor"),
        TabId::Agents => tr(lang, "tab.short.agents"),
        TabId::JunkRadar => tr(lang, "tab.short.junk_radar"),
        TabId::Settings => tr(lang, "tab.short.settings"),
        TabId::Update => tr(lang, "tab.short.update"),
        TabId::About => tr(lang, "tab.short.about"),
    }
}

fn tab_key_label(tab: TabId) -> &'static str {
    match tab {
        TabId::Dashboard => "1",
        TabId::Cleaner => "2",
        TabId::DevCaches => "3",
        TabId::Disk => "4",
        TabId::Apps => "5",
        TabId::Optimize => "6",
        TabId::Recovery => "7",
        TabId::Monitor => "8",
        TabId::Agents => "9",
        TabId::Settings => "0",
        TabId::Schedules | TabId::JunkRadar | TabId::Update | TabId::About => "",
    }
}

fn update_available_pill(state: &AppState) -> Option<(String, bool)> {
    if let Some(applied) = &state.last_update_apply {
        let ver = applied.new_version.trim_start_matches(['v', 'V']);
        let text = tr_fmt(state.language, "tui.update.restart_pill", &[("ver", ver)]);
        return Some((format!(" {text} "), true));
    }
    let check = state.update_check.as_ref().filter(|u| u.update_available)?;
    let ver = check.latest_version.trim_start_matches(['v', 'V']);
    let arrow = if matches!(state.icon_set, IconSet::Ascii) {
        "^"
    } else {
        "⬆"
    };
    Some((format!(" {arrow} v{ver} "), false))
}

fn runtime_badge_text_and_style(
    state: &AppState,
    palette: &ThemePalette,
    include_jobs: bool,
) -> (String, Style) {
    match &state.runtime_info.mode {
        BackendMode::Daemon {
            pid, active_jobs, ..
        } => {
            let label = if include_jobs && *active_jobs > 0 {
                tr_plural_fmt(
                    state.language,
                    "tui_p.daemon_badge_jobs",
                    *active_jobs,
                    &[("pid", &pid.to_string())],
                )
            } else {
                tr_fmt(
                    state.language,
                    "tui_m.daemon_pid_badge",
                    &[("pid", &pid.to_string())],
                )
            };
            (label, palette.pill_success_style())
        }
        BackendMode::Standalone => (
            format!(" {} ", tr(state.language, "hud.mode_standalone")),
            palette.elevated_surface_style(),
        ),
    }
}

/// Renders the vertical Hybrid Left Rail sidebar (used when terminal width `>= 120` cols).
pub fn render_left_rail(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.tab_bar_areas.clear();
    if area.width < 4 || area.height < 4 {
        return;
    }

    let palette = state.palette();
    let g = glyphs(state.icon_set);

    let block = Block::default()
        .borders(Borders::RIGHT)
        .border_type(BorderType::Plain)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    // Row 0: Brand pill (clickable -> About)
    let mut y = inner.y;
    let brand_row = Rect::new(inner.x, y, inner.width, 1);
    let brand_w = 9u16.min(inner.width);
    state.brand_area = Rect::new(brand_row.x, brand_row.y, brand_w, 1);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            " broomie ",
            palette.pill_accent_style(),
        ))),
        state.brand_area,
    );
    y = y.saturating_add(1);

    let grouped = inner.height >= 26;
    if grouped {
        if y < inner.bottom() {
            let os_line = truncate_display(
                &format!(
                    " {} · {}",
                    format_os_label(&state.profile.os),
                    state.profile.arch
                ),
                inner.width as usize,
            );
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(os_line, palette.muted_style()))),
                Rect::new(inner.x, y, inner.width, 1),
            );
            y = y.saturating_add(1);
        }
        if y < inner.bottom() {
            let sep = "─".repeat(inner.width as usize);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(sep, palette.subtle_border_style()))),
                Rect::new(inner.x, y, inner.width, 1),
            );
            y = y.saturating_add(1);
        }
    } else if inner.height >= 20 && y < inner.bottom() {
        let sep = "─".repeat(inner.width as usize);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(sep, palette.subtle_border_style()))),
            Rect::new(inner.x, y, inner.width, 1),
        );
        y = y.saturating_add(1);
    }

    // Stacked 5-group navigation rail with single-purpose badges
    let (cleaner_bytes, dev_bytes) = state.rail_summary_bytes();
    let anomalies = state
        .agents
        .as_ref()
        .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
        .unwrap_or(0);
    let opt_count = state.optimizations_total_count();

    let footer_rows_reserved: u16 = if inner.height >= 26 {
        4
    } else if inner.height >= 18 {
        3
    } else {
        1
    };
    let max_tab_y = inner.bottom().saturating_sub(footer_rows_reserved);
    let mut current_group: Option<SidebarGroup> = None;

    for tab in TabId::ALL {
        let tab_group = tab.group();
        if grouped && tab_group != current_group {
            current_group = tab_group;
            if let Some(grp) = tab_group {
                if y >= max_tab_y {
                    break;
                }
                let grp_label = truncate_display(
                    grp.label(state.language),
                    (inner.width as usize).saturating_sub(1),
                );
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        format!(" {grp_label}"),
                        Style::default()
                            .fg(palette.fg_muted)
                            .add_modifier(Modifier::BOLD),
                    ))),
                    Rect::new(inner.x, y, inner.width, 1),
                );
                y = y.saturating_add(1);
            }
        }
        if y >= max_tab_y {
            break;
        }
        let row_rect = Rect::new(inner.x, y, inner.width, 1);
        state.tab_bar_areas.push((tab, row_rect));
        y = y.saturating_add(1);

        let is_active = tab == state.active_tab;
        let icon = tab_icon(&g, tab);
        let label = tr(state.language, tab.i18n_key());

        let badge: Option<(String, Style)> = match tab {
            TabId::Cleaner if cleaner_bytes > 0 => Some((
                format_compact_bytes(cleaner_bytes),
                if is_active {
                    Style::default().fg(palette.highlight_fg)
                } else {
                    Style::default().fg(palette.info)
                },
            )),
            TabId::DevCaches if dev_bytes > 0 => Some((
                format_compact_bytes(dev_bytes),
                if is_active {
                    Style::default().fg(palette.highlight_fg)
                } else {
                    Style::default().fg(palette.info)
                },
            )),
            TabId::Agents if anomalies > 0 => Some((
                format!("!{anomalies}"),
                if is_active {
                    palette.pill_danger_style()
                } else {
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD)
                },
            )),
            TabId::Optimize if opt_count > 0 => Some((
                format!("*{opt_count}"),
                if is_active {
                    Style::default().fg(palette.highlight_fg)
                } else {
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD)
                },
            )),
            TabId::Schedules => {
                let enabled = state
                    .hygiene_profiles_list()
                    .iter()
                    .filter(|p| {
                        p.enabled
                            || state
                                .hygiene_timer_statuses
                                .get(&p.name)
                                .is_some_and(|t| t.installed)
                    })
                    .count();
                (enabled > 0).then(|| {
                    (
                        format!("{enabled}"),
                        if is_active {
                            Style::default().fg(palette.highlight_fg)
                        } else {
                            Style::default()
                                .fg(palette.success)
                                .add_modifier(Modifier::BOLD)
                        },
                    )
                })
            }
            TabId::Update
                if state
                    .update_check
                    .as_ref()
                    .is_some_and(|u| u.update_available) =>
            {
                let mark = if matches!(state.icon_set, IconSet::Ascii) {
                    "^"
                } else {
                    "⬆"
                };
                Some((
                    mark.to_string(),
                    if is_active {
                        palette.pill_warning_style()
                    } else {
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD)
                    },
                ))
            }
            _ => None,
        };

        let badge_w = badge
            .as_ref()
            .map_or(0, |(text, _)| Span::raw(text.as_str()).width() + 1);
        let prefix = if is_active {
            format!("{} {} ", g.rail_bar, icon)
        } else {
            format!("  {} ", icon)
        };
        let prefix_w = Span::raw(prefix.as_str()).width();
        let avail_label = (inner.width as usize)
            .saturating_sub(prefix_w)
            .saturating_sub(badge_w);
        let label_trimmed = truncate_display(label, avail_label);
        let label_w = Span::raw(label_trimmed.as_str()).width();
        let pad_w = (inner.width as usize).saturating_sub(prefix_w + label_w + badge_w);

        let row_style = if is_active {
            palette.highlight_style()
        } else {
            Style::default().fg(palette.fg)
        };

        let mut spans = Vec::new();
        if is_active {
            spans.push(Span::styled(
                format!("{} ", g.rail_bar),
                Style::default()
                    .fg(palette.accent)
                    .bg(palette.highlight_bg)
                    .add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!("{icon} {label_trimmed}"), row_style));
        } else {
            spans.push(Span::styled(
                format!("  {icon} "),
                Style::default().fg(palette.fg_muted),
            ));
            spans.push(Span::styled(label_trimmed, row_style));
        }
        if pad_w > 0 {
            spans.push(Span::styled(" ".repeat(pad_w), row_style));
        }
        if let Some((badge_text, badge_style)) = badge {
            spans.push(Span::styled(badge_text, badge_style));
            if is_active {
                spans.push(Span::styled(" ", row_style));
            } else {
                spans.push(Span::raw(" "));
            }
        }

        frame.render_widget(Paragraph::new(Line::from(spans)), row_rect);
    }

    // Runtime mode badge & pinned [L] Logs & Jobs row below tabs (when vertical space permits)
    let footer_limit = inner.bottom().saturating_sub(1);
    let mut badge_y = y;
    if badge_y + 1 < footer_limit {
        let sep = "─".repeat(inner.width as usize);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(sep, palette.subtle_border_style()))),
            Rect::new(inner.x, badge_y, inner.width, 1),
        );
        badge_y = badge_y.saturating_add(1);
    }
    if badge_y < footer_limit {
        let mode_label = tr(
            state.language,
            if state.is_power_mode() {
                "tui.ui_mode.badge_pwr"
            } else {
                "tui.ui_mode.badge_std"
            },
        );
        let mode_pill = format!("[{mode_label}]");
        let mode_style = if state.is_power_mode() {
            palette.pill_warning_style()
        } else {
            palette.pill_secondary_style()
        };
        let (full_badge, badge_style) = runtime_badge_text_and_style(state, &palette, true);
        let full_w = Span::raw(full_badge.as_str()).width();
        let mode_w = Span::raw(mode_pill.as_str()).width();
        let avail_w = (inner.width as usize).saturating_sub(1);
        if full_w + 1 + mode_w <= avail_w {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(full_badge, badge_style),
                    Span::raw(" "),
                    Span::styled(mode_pill, mode_style),
                ])),
                Rect::new(inner.x, badge_y, inner.width, 1),
            );
            badge_y = badge_y.saturating_add(1);
        } else if full_w <= avail_w {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(full_badge, badge_style),
                ])),
                Rect::new(inner.x, badge_y, inner.width, 1),
            );
            badge_y = badge_y.saturating_add(1);
        } else {
            let (compact_badge, badge_style) = runtime_badge_text_and_style(state, &palette, false);
            let compact_avail = avail_w.saturating_sub(mode_w + 1);
            let compact_trimmed = truncate_display(&compact_badge, compact_avail.max(1));
            let mut spans = vec![Span::raw(" "), Span::styled(compact_trimmed, badge_style)];
            if avail_w > mode_w + 3 {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(mode_pill, mode_style));
            }
            frame.render_widget(
                Paragraph::new(Line::from(spans)),
                Rect::new(inner.x, badge_y, inner.width, 1),
            );
            badge_y = badge_y.saturating_add(1);
            if let BackendMode::Daemon { active_jobs, .. } = &state.runtime_info.mode
                && *active_jobs > 0
                && badge_y < footer_limit
            {
                let jobs_line = truncate_display(
                    &format!(
                        "  • {}",
                        tr_plural_fmt(state.language, "tui_p.count_jobs", *active_jobs, &[],)
                    ),
                    inner.width as usize,
                );
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        jobs_line,
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ))),
                    Rect::new(inner.x, badge_y, inner.width, 1),
                );
                badge_y = badge_y.saturating_add(1);
            }
        }
        if let Some((upd_pill, is_restart)) = update_available_pill(state)
            && badge_y < footer_limit
        {
            let pill_trimmed = truncate_display(&upd_pill, avail_w);
            let pill_style = if is_restart {
                palette.pill_success_style()
            } else {
                palette.pill_warning_style()
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(pill_trimmed, pill_style),
                ])),
                Rect::new(inner.x, badge_y, inner.width, 1),
            );
            badge_y = badge_y.saturating_add(1);
        }
        if badge_y < footer_limit {
            let err_suffix = if state.unread_error_count > 0 {
                format!(" {}{}", g.active, state.unread_error_count)
            } else {
                String::new()
            };
            let overlay_lbl = truncate_display(
                &format!(" [L] {}{}", tr(state.language, "tab.logs_jobs"), err_suffix),
                inner.width as usize,
            );
            let overlay_style = if state.show_logs_jobs_overlay {
                palette.pill_accent_style()
            } else if state.unread_error_count > 0 {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else {
                palette.muted_style()
            };
            let logs_rect = Rect::new(inner.x, badge_y, inner.width, 1);
            state.logs_rail_area = logs_rect;
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(overlay_lbl, overlay_style))),
                logs_rect,
            );
            badge_y = badge_y.saturating_add(1);
        }
        if badge_y < footer_limit
            && (state.active_tab == TabId::Monitor
                || state.monitor_preset_mode
                || state.active_monitor_preset > 0
                || state.config.probalance_policy.enabled
                || state.last_probalance_report.is_some())
        {
            let preset_text = if state.monitor_preset_mode {
                "[p]0-9*".to_string()
            } else {
                format!("[p]#{}", state.active_monitor_preset)
            };
            let preset_style = if state.monitor_preset_mode {
                palette.pill_warning_style()
            } else {
                palette.muted_style()
            };
            let pb_cnt = state
                .last_probalance_report
                .as_ref()
                .map_or(0, |r| r.outcomes.len());
            let (pb_text, pb_style) = if state.config.probalance_policy.enabled {
                let lbl = if pb_cnt > 0 {
                    format!("PB:{pb_cnt}")
                } else {
                    tr(state.language, "tui_m.pb_on").to_string()
                };
                (lbl, palette.pill_success_style())
            } else {
                (
                    tr(state.language, "tui_m.pb_off").to_string(),
                    palette.muted_style(),
                )
            };
            let pb_full = if state.config.probalance_policy.enabled && avail_w >= 20 {
                if pb_cnt > 0 {
                    format!("ProBalance:{pb_cnt}")
                } else {
                    tr(state.language, "tui_m.probalance_on").to_string()
                }
            } else {
                pb_text
            };
            let spans = vec![
                Span::raw(" "),
                Span::styled(preset_text, preset_style),
                Span::raw(" "),
                Span::styled(
                    truncate_display(&pb_full, avail_w.saturating_sub(8).max(1)),
                    pb_style,
                ),
            ];
            frame.render_widget(
                Paragraph::new(Line::from(spans)),
                Rect::new(inner.x, badge_y, inner.width, 1),
            );
            badge_y = badge_y.saturating_add(1);
        }
    }

    // Bottom rail status: theme, language, icon set (+ dirty marker if unsaved)
    if inner.height >= 14 {
        let bottom_y = inner.bottom().saturating_sub(1);
        let lang_code = tr(state.language, "tui.hud.en");
        let dirty = if state.config_dirty { "*" } else { "" };
        let status_text = truncate_display(
            &format!(
                " {} · {}{} · {}",
                theme_name(state.theme_kind),
                lang_code,
                dirty,
                icon_set_name(state.icon_set)
            ),
            inner.width as usize,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(status_text, palette.muted_style()))),
            Rect::new(inner.x, bottom_y, inner.width, 1),
        );

        if bottom_y > badge_y && (state.search_active || !state.search_input.value().is_empty()) {
            let search_line = truncate_display(
                &format!(" {} /{}", g.search, state.search_input.value()),
                inner.width as usize,
            );
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    search_line,
                    Style::default().fg(palette.warning),
                ))),
                Rect::new(inner.x, bottom_y.saturating_sub(1), inner.width, 1),
            );
        }
    }
}

/// Renders the compact 2-row top header (used when terminal width `< 120` cols).
pub fn render_top_header(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.tab_bar_areas.clear();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let palette = state.palette();
    let g = glyphs(state.icon_set);

    let (top_row_opt, tab_row) = if area.height >= 2 {
        (
            Some(Rect::new(area.x, area.y, area.width, 1)),
            Rect::new(area.x, area.y + 1, area.width, 1),
        )
    } else {
        (None, Rect::new(area.x, area.y, area.width, 1))
    };

    if let Some(top_row) = top_row_opt {
        let idle_ready =
            !state.search_active && !state.is_busy && state.search_input.value().is_empty();
        let ready_text = tr(state.language, "status.ready");
        let status_w = if idle_ready {
            (Span::raw(ready_text).width() as u16).min(top_row.width / 3)
        } else {
            20u16.min(top_row.width / 3)
        };
        let avail_after_status = top_row.width.saturating_sub(status_w + 1);
        let (full_badge, badge_style) = runtime_badge_text_and_style(state, &palette, true);
        let full_badge_w = Span::raw(full_badge.as_str()).width() as u16;
        let badge_text = if full_badge_w + 18 <= avail_after_status {
            full_badge
        } else {
            runtime_badge_text_and_style(state, &palette, false).0
        };
        let badge_w = (Span::raw(badge_text.as_str()).width() as u16)
            .min(avail_after_status.saturating_sub(10));
        let pwr_pill = state
            .is_power_mode()
            .then(|| format!(" {} ", tr(state.language, "tui.ui_mode.badge_pwr")));
        let pwr_w = pwr_pill
            .as_ref()
            .map_or(0u16, |p| Span::raw(p.as_str()).width() as u16);
        let upd_pill = update_available_pill(state);
        let upd_w = upd_pill
            .as_ref()
            .map_or(0u16, |(p, _)| Span::raw(p.as_str()).width() as u16);
        let show_pwr_in_top = pwr_w > 0 && avail_after_status >= badge_w + pwr_w + 12;
        let used_pwr_w = if show_pwr_in_top { pwr_w + 1 } else { 0 };
        let show_upd_in_top = upd_w > 0 && avail_after_status >= badge_w + upd_w + used_pwr_w + 14;

        let mut top_constraints = vec![Constraint::Min(9)];
        if show_upd_in_top {
            top_constraints.push(Constraint::Length(upd_w));
            top_constraints.push(Constraint::Length(1));
        }
        if show_pwr_in_top {
            top_constraints.push(Constraint::Length(pwr_w));
            top_constraints.push(Constraint::Length(1));
        }
        top_constraints.push(Constraint::Length(badge_w));
        top_constraints.push(Constraint::Length(1));
        top_constraints.push(Constraint::Length(status_w));

        let top_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(top_constraints)
            .split(top_row);

        let info_avail = top_cols[0].width.saturating_sub(11) as usize;
        let info_text = truncate_display(
            &format!(
                "{} ({}) · {}",
                format_os_label(&state.profile.os),
                state.profile.arch,
                theme_name(state.theme_kind)
            ),
            info_avail,
        );
        let mut brand_spans = vec![Span::styled(" broomie ", palette.pill_accent_style())];
        state.brand_area = Rect::new(top_cols[0].x, top_cols[0].y, 9u16.min(top_cols[0].width), 1);
        if !info_text.is_empty() {
            brand_spans.push(Span::raw(" "));
            brand_spans.push(Span::styled(info_text, palette.muted_style()));
        }
        frame.render_widget(Paragraph::new(Line::from(brand_spans)), top_cols[0]);

        let mut col_idx = 1usize;
        if show_upd_in_top {
            if let Some((pill, is_restart)) = upd_pill {
                let style = if is_restart {
                    palette.pill_success_style()
                } else {
                    palette.pill_warning_style()
                };
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(pill, style))),
                    top_cols[col_idx],
                );
            }
            col_idx += 2;
        }
        if show_pwr_in_top {
            if let Some(pill) = pwr_pill {
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(pill, palette.pill_warning_style()))),
                    top_cols[col_idx],
                );
            }
            col_idx += 2;
        }
        let badge_col = top_cols[col_idx];
        let status_area = top_cols[col_idx + 2];

        if badge_col.width > 0 {
            let badge_trimmed = truncate_display(&badge_text, badge_col.width as usize);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(badge_trimmed, badge_style))),
                badge_col,
            );
        }
        if state.monitor_preset_mode {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    truncate_display(
                        tr(state.language, "monitor.preset_mode_banner"),
                        status_area.width as usize,
                    ),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ))),
                status_area,
            );
        } else if state.search_active {
            let filter_text = format!("{} /{}_", g.search, state.search_input.value());
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    filter_text,
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ))),
                status_area,
            );
        } else if !state.search_input.value().is_empty() {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!("{} /{}", g.search, state.search_input.value()),
                    Style::default().fg(palette.info),
                ))),
                status_area,
            );
        } else if state.is_busy || !state.active_tasks.is_empty() || state.has_running_daemon_jobs()
        {
            let active_n = state.active_tasks.len().max(usize::from(state.is_busy))
                + state
                    .daemon_background_jobs
                    .iter()
                    .filter(|j| j.state == broomie_core::BackgroundJobState::Running)
                    .count();
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!("{} {active_n}", g.active),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ))),
                status_area,
            );
        } else {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(ready_text, palette.muted_style()))),
                status_area,
            );
        }
    }

    // Tab row: dynamically choose localized full labels vs localized short labels
    let available_width = tab_row.width as usize;
    let anomalies = state
        .agents
        .as_ref()
        .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
        .unwrap_or(0);
    let agents_badge = if anomalies > 0 {
        format!("!{anomalies}")
    } else {
        String::new()
    };
    let logs_badge = if state.unread_error_count > 0 {
        format!("{}{}", g.active, state.unread_error_count)
    } else {
        String::new()
    };
    let opt_count = state.optimizations_total_count();
    let tools_badge = if opt_count > 0 {
        format!("*{opt_count}")
    } else {
        String::new()
    };
    let update_available = state
        .update_check
        .as_ref()
        .is_some_and(|u| u.update_available);
    let update_badge = if update_available {
        if matches!(state.icon_set, IconSet::Ascii) {
            "^".to_string()
        } else {
            "⬆".to_string()
        }
    } else {
        String::new()
    };

    let tab_badge = |t: TabId| -> &str {
        match t {
            TabId::Agents => agents_badge.as_str(),
            TabId::Optimize => tools_badge.as_str(),
            TabId::Update => update_badge.as_str(),
            _ => "",
        }
    };

    let full_labels: Vec<String> = TabId::ALL
        .iter()
        .map(|t| {
            let suffix = tab_badge(*t);
            let key = tab_key_label(*t);
            let label = tr(state.language, t.i18n_key());
            if key.is_empty() {
                format!(" {label}{suffix} ")
            } else {
                format!(" [{key}] {label}{suffix} ")
            }
        })
        .collect();
    let full_sum_w: usize = full_labels
        .iter()
        .map(|s| Span::raw(s.as_str()).width())
        .sum();
    let full_spaced_w = full_sum_w + TabId::ALL.len().saturating_sub(1);

    let short_labels: Vec<String> = TabId::ALL
        .iter()
        .map(|t| {
            let suffix = tab_badge(*t);
            let key = tab_key_label(*t);
            let short = tab_short_label(state.language, *t);
            if key.is_empty() {
                format!("{short}{suffix}")
            } else {
                format!("{key}:{short}{suffix}")
            }
        })
        .collect();
    let short_sum_w: usize = short_labels
        .iter()
        .map(|s| Span::raw(s.as_str()).width())
        .sum();
    let short_spaced_w = short_sum_w + TabId::ALL.len().saturating_sub(1);

    let micro_labels: Vec<String> = TabId::ALL
        .iter()
        .map(|t| {
            let suffix = tab_badge(*t);
            let key = tab_key_label(*t);
            let short = tab_short_label(state.language, *t);
            let micro = take_display_prefix(short, 2);
            if key.is_empty() {
                format!("{micro}{suffix}")
            } else {
                format!("{key}:{micro}{suffix}")
            }
        })
        .collect();
    let micro_sum_w: usize = micro_labels
        .iter()
        .map(|s| Span::raw(s.as_str()).width())
        .sum();
    let micro_spaced_w = micro_sum_w + TabId::ALL.len().saturating_sub(1);

    let reserved_logs_w = if state.unread_error_count > 0 {
        Span::raw(format!("L{logs_badge}")).width() + 1
    } else {
        0
    };
    let tab_budget = available_width.saturating_sub(reserved_logs_w);

    let (labels, sep) = if full_spaced_w <= tab_budget {
        (full_labels, " ")
    } else if full_sum_w <= tab_budget {
        (full_labels, "")
    } else if short_spaced_w <= tab_budget {
        (short_labels, " ")
    } else if short_sum_w <= tab_budget {
        (short_labels, "")
    } else if micro_spaced_w <= available_width {
        (micro_labels, " ")
    } else {
        (micro_labels, "")
    };

    let mut tab_spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x = tab_row.x;
    let max_x = tab_row.right();
    for (tab, text) in TabId::ALL.into_iter().zip(labels) {
        if cursor_x >= max_x {
            break;
        }
        let disp_w = Span::raw(text.as_str()).width() as u16;
        let visible_w = disp_w.min(max_x.saturating_sub(cursor_x));
        if visible_w == 0 {
            break;
        }
        let rect = Rect::new(cursor_x, tab_row.y, visible_w, 1);
        state.tab_bar_areas.push((tab, rect));
        cursor_x = cursor_x.saturating_add(disp_w + sep.len() as u16);

        let has_alert = tab == TabId::Agents && anomalies > 0;
        let has_update_alert = tab == TabId::Update && update_available;
        let style = if tab == state.active_tab {
            palette.pill_accent_style()
        } else if has_alert {
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD)
        } else if has_update_alert {
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        tab_spans.push(Span::styled(text, style));
        if !sep.is_empty() {
            tab_spans.push(Span::raw(sep));
        }
    }
    if state.unread_error_count > 0 && cursor_x < max_x {
        let logs_short = format!(
            "L:{}{}",
            tr(state.language, "tab.short.logs_jobs"),
            logs_badge
        );
        let logs_compact = format!("L{logs_badge}");
        let avail = max_x.saturating_sub(cursor_x) as usize;
        let err_text = if Span::raw(logs_short.as_str()).width() <= avail {
            logs_short
        } else if Span::raw(logs_compact.as_str()).width() <= avail {
            logs_compact
        } else {
            String::new()
        };
        if !err_text.is_empty() {
            tab_spans.push(Span::styled(
                err_text,
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(tab_spans)), tab_row);
}

/// Renders the persistent header (compatibility entry point forwarding to [`render_top_header`]).
pub fn render_header(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    render_top_header(frame, area, state);
}

fn render_progress_track(
    cells: usize,
    frac: Option<f32>,
    step: usize,
    ascii: bool,
    reduced_motion: bool,
) -> String {
    if cells == 0 {
        return String::new();
    }
    if let Some(f) = frac {
        let filled = ((f.clamp(0.0, 1.0) * cells as f32).round() as usize).min(cells);
        let empty = cells.saturating_sub(filled);
        if ascii {
            format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
        } else {
            format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
        }
    } else if reduced_motion {
        let fill = if ascii { "=" } else { "─" };
        format!("[{}]", fill.repeat(cells))
    } else {
        let pulse_len = 3usize.min(cells);
        let travel = cells.saturating_sub(pulse_len) + 1;
        let pos = if travel > 0 { step % travel } else { 0 };
        let pulse_ch = if ascii { '=' } else { '═' };
        let mut inner = String::with_capacity(cells * pulse_ch.len_utf8());
        for i in 0..cells {
            if i >= pos && i < pos + pulse_len {
                inner.push(pulse_ch);
            } else {
                inner.push(' ');
            }
        }
        format!("[{inner}]")
    }
}

/// Renders the single 1-row unified bottom progress bar directly above the 2-row footer.
pub fn render_bottom_progress_bar(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.bottom_progress_area = Rect::default();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let Some(snap) = state.bottom_progress_snapshot() else {
        return;
    };
    state.bottom_progress_area = area;

    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let ascii = matches!(state.icon_set, IconSet::Ascii);
    let total_w = area.width as usize;
    let step = state.throbber_state.index() as usize;

    if let Some(notice) = &snap.completed_notice {
        let accent = if notice.failed {
            palette.danger
        } else if notice.cancelled {
            palette.fg_muted
        } else {
            palette.success
        };
        let icon = if notice.failed {
            g.error
        } else if notice.cancelled {
            "-"
        } else {
            g.ok
        };
        let prefix = format!(" {icon} ");
        let prefix_w = Span::raw(prefix.as_str()).width();
        let bar_str = if total_w >= 48 {
            if ascii {
                "[##########] "
            } else {
                "[██████████] "
            }
        } else {
            ""
        };
        let bar_w = Span::raw(bar_str).width();
        if prefix_w >= total_w {
            let text = truncate_display(prefix.trim_end(), total_w);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(text, Style::default().fg(accent))))
                    .style(palette.elevated_surface_style()),
                area,
            );
            return;
        }
        let avail = total_w.saturating_sub(prefix_w + bar_w);
        let title_text = truncate_display(&snap.title, avail);
        let mut spans = vec![Span::styled(
            prefix,
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
        )];
        if !bar_str.is_empty() {
            spans.push(Span::styled(bar_str, Style::default().fg(accent)));
        }
        spans.push(Span::styled(
            title_text,
            Style::default().fg(palette.surface_fg()),
        ));
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(palette.elevated_surface_style()),
            area,
        );
        return;
    }

    let reduced_motion = state.effective_reduced_motion();
    const BRAILLE_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    const ASCII_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];
    let spin = if reduced_motion {
        if ascii { "*" } else { "●" }
    } else if ascii {
        ASCII_FRAMES[step % ASCII_FRAMES.len()]
    } else {
        BRAILLE_FRAMES[step % BRAILLE_FRAMES.len()]
    };
    let prefix = if total_w >= 8 {
        format!(" {spin} ")
    } else {
        spin.to_string()
    };
    let prefix_w = Span::raw(prefix.as_str()).width();

    let bar_cells = if total_w >= 120 {
        12
    } else if total_w >= 100 {
        10
    } else if total_w >= 80 {
        8
    } else if total_w >= 44 {
        6
    } else {
        0
    };
    let mut track_str = if bar_cells > 0 {
        format!(
            "{} ",
            render_progress_track(
                bar_cells,
                snap.progress_fraction,
                step,
                ascii,
                reduced_motion,
            )
        )
    } else {
        String::new()
    };

    let mut pct_str = snap
        .progress_fraction
        .map(|f| format!(" {:>3.0}%", f * 100.0))
        .unwrap_or_default();
    let mut elapsed_str = if total_w >= 50 {
        format!(" {}", format_elapsed_compact(snap.elapsed_secs))
    } else {
        String::new()
    };
    let mut more_str = if snap.active_count >= 2 && total_w >= 65 {
        let more_n = (snap.active_count - 1).to_string();
        let plus = tr_fmt(
            state.language,
            "progress.bar.more_jobs",
            &[("count", &more_n)],
        );
        if total_w >= 100 {
            format!(" [{plus} · F9]")
        } else {
            format!(" [{plus} F9]")
        }
    } else {
        String::new()
    };
    let mut cancel_str = if snap.cancellable {
        if total_w >= 120 {
            format!(" [Esc] {}", tr(state.language, "progress.bar.cancel_hint"))
        } else if total_w >= 100 {
            " [Esc]".to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let calc_fixed_w = |t: &str, p: &str, e: &str, m: &str, c: &str| -> usize {
        let rw = Span::raw(p).width()
            + Span::raw(e).width()
            + Span::raw(m).width()
            + Span::raw(c).width();
        let trailing = usize::from(rw > 0);
        prefix_w + Span::raw(t).width() + rw + trailing
    };

    // Defensive shedding for ultra-narrow terminals (< 80 cols) so Line::width <= total_w
    if calc_fixed_w(&track_str, &pct_str, &elapsed_str, &more_str, &cancel_str) + 4 > total_w {
        cancel_str.clear();
    }
    if calc_fixed_w(&track_str, &pct_str, &elapsed_str, &more_str, &cancel_str) + 4 > total_w {
        more_str.clear();
    }
    if calc_fixed_w(&track_str, &pct_str, &elapsed_str, &more_str, &cancel_str) + 4 > total_w {
        track_str.clear();
    }
    if calc_fixed_w(&track_str, &pct_str, &elapsed_str, &more_str, &cancel_str) + 4 > total_w {
        elapsed_str.clear();
    }
    if calc_fixed_w(&track_str, &pct_str, &elapsed_str, &more_str, &cancel_str) + 2 > total_w {
        pct_str.clear();
    }

    let raw_label = if total_w >= 100 && !snap.detail.is_empty() {
        format!("{} · {}", snap.title, snap.detail)
    } else {
        snap.title.clone()
    };

    let right_inner_w = Span::raw(pct_str.as_str()).width()
        + Span::raw(elapsed_str.as_str()).width()
        + Span::raw(more_str.as_str()).width()
        + Span::raw(cancel_str.as_str()).width();
    let trailing_space = usize::from(right_inner_w > 0);
    let right_w = right_inner_w + trailing_space;
    let track_w = Span::raw(track_str.as_str()).width();

    if prefix_w >= total_w {
        let text = truncate_display(prefix.trim(), total_w);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                text,
                Style::default().fg(palette.accent),
            )))
            .style(palette.elevated_surface_style()),
            area,
        );
        return;
    }

    let avail_label_w = total_w.saturating_sub(prefix_w + track_w + right_w);
    let label_text = truncate_display(&raw_label, avail_label_w);
    let label_w = Span::raw(label_text.as_str()).width();
    let pad_w = total_w.saturating_sub(prefix_w + track_w + label_w + right_w);

    let mut spans = vec![Span::styled(
        prefix,
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )];
    if !track_str.is_empty() {
        spans.push(Span::styled(track_str, Style::default().fg(palette.info)));
    }
    spans.push(Span::styled(
        label_text,
        Style::default().fg(palette.surface_fg()),
    ));
    if pad_w > 0 {
        spans.push(Span::raw(" ".repeat(pad_w)));
    }
    if !pct_str.is_empty() {
        spans.push(Span::styled(
            pct_str,
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if !elapsed_str.is_empty() {
        spans.push(Span::styled(elapsed_str, palette.muted_style()));
    }
    if !more_str.is_empty() {
        spans.push(Span::styled(
            more_str,
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if !cancel_str.is_empty() {
        spans.push(Span::styled(cancel_str, palette.muted_style()));
    }
    if trailing_space > 0 {
        spans.push(Span::raw(" "));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.elevated_surface_style()),
        area,
    );
}

/// Renders the 2-row adaptive Footer: Row 1 Telemetry Bar + Row 2 Context-Sensitive KeycapBar.
pub fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let palette = state.palette();
    let rows = if area.height >= 2 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1)])
            .split(area)
    };

    // Row 1: Telemetry Bar + right-aligned Selected / Status Banner
    let row0 = rows[0];
    let left_spans = build_telemetry_spans(state, &palette, row0.width);
    let right_span = build_footer_right_span(state, &palette);

    if let Some(right) = right_span {
        let right_w = right.width() as u16;
        let left_w = Line::from(left_spans.clone()).width() as u16;
        if row0.width > right_w + 4 && left_w + 1 + right_w <= row0.width {
            let pad = row0.width.saturating_sub(left_w + right_w) as usize;
            let mut combined = left_spans;
            combined.push(Span::raw(" ".repeat(pad)));
            combined.push(right);
            frame.render_widget(
                Paragraph::new(Line::from(combined)).style(palette.base_style()),
                row0,
            );
        } else if row0.width > right_w + 16 {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(10), Constraint::Length(right_w)])
                .split(row0);
            frame.render_widget(
                Paragraph::new(Line::from(left_spans)).style(palette.base_style()),
                cols[0],
            );
            frame.render_widget(
                Paragraph::new(Line::from(right)).style(palette.base_style()),
                cols[1],
            );
        } else {
            frame.render_widget(
                Paragraph::new(Line::from(left_spans)).style(palette.base_style()),
                row0,
            );
        }
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(left_spans)).style(palette.base_style()),
            row0,
        );
    }

    // Row 2: Context-Sensitive KeycapBar
    if rows.len() >= 2 {
        let keycap_line = build_keycap_bar(state, &palette, rows[1].width);
        frame.render_widget(
            Paragraph::new(keycap_line).style(palette.base_style()),
            rows[1],
        );
    }
}

/// Backward-compatible alias for [`render_footer`].
pub fn render_mini_hud(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    render_footer(frame, area, state);
}

fn build_telemetry_spans(
    state: &AppState,
    palette: &ThemePalette,
    width: u16,
) -> Vec<Span<'static>> {
    let compact = width < 100;
    let compact_units = width < 136;
    let (cpu_str, ram_str, net_str, disk_str) = if let Some(res) = &state.resources {
        let cpu = if compact {
            format!("{:.0}%", res.cpu_total_percent)
        } else {
            format!("{:.1}%", res.cpu_total_percent)
        };
        let ram = if compact_units {
            format!(
                "{}/{}",
                format_compact_bytes(res.mem_used_bytes),
                format_compact_bytes(res.mem_total_bytes)
            )
        } else {
            format!(
                "{}/{}",
                format_bytes_for(state.language, res.mem_used_bytes),
                format_bytes_for(state.language, res.mem_total_bytes)
            )
        };
        let net = format!(
            "↓{} ↑{}",
            format_compact_bytes(res.net_rx_bytes_per_sec as u64),
            format_compact_bytes(res.net_tx_bytes_per_sec as u64)
        );
        let free = res
            .disks
            .first()
            .map(|d| {
                if compact_units {
                    format_compact_bytes(d.available_bytes)
                } else {
                    format_bytes_for(state.language, d.available_bytes)
                }
            })
            .unwrap_or_else(|| "—".to_string());
        (cpu, ram, net, free)
    } else {
        (
            "—".to_string(),
            "—".to_string(),
            "↓— ↑—".to_string(),
            "—".to_string(),
        )
    };

    let anomalies = state
        .agents
        .as_ref()
        .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
        .unwrap_or(0);

    let agent_span = if anomalies > 0 {
        Span::styled(
            format!(" {} !{anomalies} ", tr(state.language, "hud.agents")),
            palette.pill_danger_style(),
        )
    } else {
        Span::styled(
            format!(
                "{} {}",
                tr(state.language, "hud.agents"),
                tr(state.language, "hud.clean")
            ),
            Style::default().fg(palette.success),
        )
    };

    let sep = Span::styled(" │ ", palette.subtle_border_style());

    let mut spans = vec![
        Span::styled(
            format!(" {} ", tr(state.language, "hud.cpu")),
            palette.muted_style(),
        ),
        Span::styled(
            cpu_str,
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        sep.clone(),
    ];

    if !compact && let Some(health) = state.system_health_score() {
        spans.push(Span::styled(
            format!("{}: ", tr(state.language, "hud.health")),
            palette.muted_style(),
        ));
        spans.push(Span::styled(
            format!("{}/100", health.score),
            health_grade_style(health.grade, palette),
        ));
        spans.push(sep.clone());
    }

    spans.extend([
        Span::styled(
            format!("{} ", tr(state.language, "hud.ram")),
            palette.muted_style(),
        ),
        Span::styled(ram_str, Style::default().fg(palette.info)),
        sep.clone(),
    ]);

    if !compact {
        spans.push(Span::styled(
            format!("{} ", tr(state.language, "hud.net")),
            palette.muted_style(),
        ));
        spans.push(Span::styled(
            net_str,
            Style::default().fg(palette.accent_secondary),
        ));
        spans.push(sep.clone());
    }

    spans.push(Span::styled(
        format!("{} ", tr(state.language, "hud.disk_free")),
        palette.muted_style(),
    ));
    spans.push(Span::styled(disk_str, Style::default().fg(palette.success)));
    spans.push(sep);
    spans.push(agent_span);
    spans
}

pub(crate) fn build_footer_right_span(
    state: &AppState,
    palette: &ThemePalette,
) -> Option<Span<'static>> {
    if let Some(undo) = &state.active_undo_banner {
        let secs = undo
            .expires_at
            .saturating_duration_since(std::time::Instant::now())
            .as_secs()
            .max(1);
        let msg = tr_fmt(
            state.language,
            "tui.undo.quick_bar",
            &[
                ("count", &undo.count.to_string()),
                ("size", &format_compact_bytes(undo.freed_bytes)),
                ("secs", &secs.to_string()),
            ],
        );
        return Some(Span::styled(
            format!(" {msg} "),
            palette.pill_warning_style(),
        ));
    }

    if let Some(banner) = &state.status_banner {
        let g = glyphs(state.icon_set);
        let color = match banner.level {
            StatusLevel::Info => palette.info,
            StatusLevel::Success => palette.success,
            StatusLevel::Warning => palette.warning,
            StatusLevel::Error => palette.danger,
        };
        return Some(Span::styled(
            format!("{} {} ", g.active, banner.message),
            Style::default().fg(color),
        ));
    }

    let (sel_count, sel_bytes) = selected_summary_for_tab(state);
    if sel_count > 0 {
        return Some(Span::styled(
            format!(
                " {}: {} ({}) ",
                tr(state.language, "hud.selected"),
                sel_count,
                format_compact_bytes(sel_bytes)
            ),
            palette.pill_accent_style(),
        ));
    }

    if let Some(shortcut_key) = state.trash_empty_shortcut_for_view() {
        let trash_bytes = state.visible_trash_pending_bytes();
        if trash_bytes > 0 {
            let pill = tr_fmt(
                state.language,
                "tui.trash.footer_pill",
                &[
                    ("key", shortcut_key),
                    ("size", &format_compact_bytes(trash_bytes)),
                ],
            );
            return Some(Span::styled(
                format!(" {pill} "),
                palette.pill_warning_style(),
            ));
        }
    }

    if let Some((upd_pill, is_restart)) = update_available_pill(state) {
        let style = if is_restart {
            palette.pill_success_style()
        } else {
            palette.pill_warning_style()
        };
        return Some(Span::styled(upd_pill, style));
    }

    None
}

fn selected_summary_for_tab(state: &AppState) -> (usize, u64) {
    match state.active_tab {
        TabId::Cleaner => state.cleaner_selected_summary(),
        TabId::DevCaches => {
            if state.selected_item_ids.is_empty() {
                (0, 0)
            } else if state.dev_subview == DevSubView::Docker {
                let mut selected_items: Vec<broomie_core::cleaners::CleanItem> = state
                    .docker_items()
                    .into_iter()
                    .filter(|i| state.selected_item_ids.contains(&i.id))
                    .cloned()
                    .collect();
                broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items(
                    &mut selected_items,
                );
                let bytes = selected_items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                (selected_items.len(), bytes)
            } else {
                let mut count = 0usize;
                let mut bytes = 0u64;
                for item in state.dev_items() {
                    if state.selected_item_ids.contains(&item.id) {
                        count += 1;
                        bytes = bytes.saturating_add(item.size_bytes);
                    }
                }
                (count, bytes)
            }
        }
        TabId::Disk if state.disk_subview == DiskSubView::LargeOld => {
            let mut count = 0usize;
            let mut bytes = 0u64;
            for entry in &state.large_files {
                if state.selected_large_paths.contains(&entry.path) {
                    count += 1;
                    bytes = bytes.saturating_add(entry.size_bytes);
                }
            }
            (count, bytes)
        }
        TabId::Disk if state.disk_subview == DiskSubView::Duplicates => {
            let mut count = state.selected_hygiene_paths.len();
            let mut bytes = 0u64;
            if state.media_dupe_mode {
                if let Some(report) = &state.media_duplicates {
                    for g in &report.groups {
                        for item in &g.items {
                            if state.media_selected.contains(&item.path) {
                                count += 1;
                                bytes = bytes.saturating_add(item.size_bytes);
                            }
                        }
                    }
                }
            } else if let Some(report) = &state.duplicates {
                for g in &report.groups {
                    for p in &g.paths {
                        if state.selected_dupe_paths.contains(p) {
                            count += 1;
                            bytes = bytes.saturating_add(g.file_size);
                        }
                    }
                }
            }
            (count, bytes)
        }
        TabId::Dashboard => {
            if let Some(summary) = &state.scan_summary {
                if state.selected_item_ids.is_empty() {
                    (0, 0)
                } else {
                    let mut count = 0usize;
                    let mut bytes = 0u64;
                    for item in &summary.items {
                        if state.selected_item_ids.contains(&item.id) {
                            count += 1;
                            bytes = bytes.saturating_add(item.size_bytes);
                        }
                    }
                    (count, bytes)
                }
            } else {
                (0, 0)
            }
        }
        _ => (0, 0),
    }
}

pub(crate) fn footer_hints_for_state(state: &AppState) -> Vec<(&'static str, &'static str)> {
    if state.show_logs_jobs_overlay {
        if state.focus_pane == FocusPane::Inspector {
            return vec![
                ("y", "key.copy_report"),
                ("Y", "tui.key.copy_all_logs"),
                ("e", "logs.save_report"),
                ("j/k", "key.scroll"),
                ("w", "key.master"),
                ("L", "tab.logs_jobs"),
            ];
        }
        return match state.logs_jobs_tab {
            LogsJobsOverlayTab::Logs => vec![
                ("Tab", "key.subview"),
                ("f", "key.log_filter"),
                ("o", "gui.logs.origin_label"),
                ("y", "key.copy_report"),
                ("Y", "tui.key.copy_all_logs"),
                ("e", "logs.save_report"),
                ("x", "key.clear"),
                ("w", "key.inspector"),
            ],
            LogsJobsOverlayTab::Jobs => vec![
                ("Tab", "key.subview"),
                ("j/k", "key.scroll"),
                ("x", "key.clear"),
                ("r", "key.refresh"),
                ("L", "tab.logs_jobs"),
            ],
        };
    }
    if state.focus_pane == FocusPane::Inspector {
        if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates {
            vec![
                ("Space", "key.select"),
                ("c", "key.trash"),
                ("j/k", "key.scroll"),
                ("w", "key.dupes"),
            ]
        } else if state.active_tab == TabId::Monitor {
            vec![("j/k", "key.scroll"), ("w", "key.procs")]
        } else {
            vec![("j/k", "key.scroll"), ("w", "key.master")]
        }
    } else {
        match state.active_tab {
            TabId::Dashboard => vec![
                ("j/k", "key.scroll"),
                ("Enter", "key.open"),
                ("F", "gui.cleaner.clean_safe"),
                ("s", "key.scan"),
                ("c", "key.clean"),
                ("X", "tui_m.key.export_svg"),
                ("Ctrl+P", "key.palette"),
            ],
            TabId::Cleaner => match state.cleaner_subview {
                CleanerSubView::Items => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("f", "cleaner.category"),
                    ("a", "key.safe"),
                    ("F", "gui.cleaner.clean_safe"),
                    ("c", "key.clean"),
                    ("E", "tui.key.empty_trash"),
                    ("e", "key.admin"),
                    ("p", "plan.title"),
                    ("m", "delete_mode.shred"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                CleanerSubView::OsTraces => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("a", "key.safe"),
                    ("c", "key.clean"),
                    ("E", "tui.key.empty_trash"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                CleanerSubView::DomainPrivacy => vec![
                    ("u", "privacy_domains.protect_btn"),
                    ("o/O", "key.sort"),
                    ("f", "privacy_domains.filter_all"),
                    ("Space", "key.select"),
                    ("c", "privacy_domains.clean_unprotected"),
                    ("E", "tui.key.empty_trash"),
                    ("h/l", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                ],
                CleanerSubView::CloudStorage => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("a", "key.safe"),
                    ("c", "cloud.clean_selected"),
                    ("E", "tui.key.empty_trash"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                CleanerSubView::External => vec![
                    ("o", "key.open"),
                    ("v/O", "key.sort"),
                    ("Space", "key.select"),
                    ("a", "key.safe"),
                    ("c", "key.clean"),
                    ("E", "tui.key.empty_trash"),
                    ("M", "delete_mode.trash"),
                    ("h/l", "key.subview"),
                    ("r", "key.scan"),
                    ("w", "key.inspector"),
                ],
            },
            TabId::DevCaches => match state.dev_subview {
                DevSubView::Caches => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("f", "dev.hero.ecosystems"),
                    ("a", "key.safe"),
                    ("c", "key.clean"),
                    ("e", "key.admin"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                DevSubView::Docker => vec![
                    ("Space", "key.select"),
                    ("f", "docker.runtime_filter"),
                    ("a", "docker.select_safe"),
                    ("A", "docker.select_all_safe_mod"),
                    ("T", "docker.tui_mode_cli_prune"),
                    ("c", "key.clean"),
                    ("V", "docker.vm_card_title"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                ],
                DevSubView::AiModels => vec![
                    ("o/O", "key.sort"),
                    ("f", "ai_models.dedupe_reflink"),
                    ("c", "key.trash"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                DevSubView::AgentStorage => vec![
                    ("Space", "key.select"),
                    ("f", "gui.sort.age"),
                    ("F", "agent_storage.key_custom_days"),
                    ("A", "agent_storage.key_select_filtered"),
                    ("a", "key.safe"),
                    ("o/O", "key.sort"),
                    ("c", "key.clean"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                DevSubView::GitHygiene => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("a", "git_hygiene.select_all_safe"),
                    ("c", "git_hygiene.remove_selected"),
                    ("X", "tui.key.empty_trash"),
                    ("g", "git_hygiene.repo.optimize_btn"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                DevSubView::DevInfra => {
                    let mut hints = vec![("o/O", "key.sort")];
                    let selected_is_wsl2 = state.dev_infra.as_ref().is_some_and(|inv| {
                        let rows = state.dev_infra_rows();
                        matches!(
                            rows.get(crate::app::clamp_index(state.dev_infra_selected, rows.len())),
                            Some(&crate::app::DevInfraRow::VmDisk(idx))
                                if inv.vm_disks.disks.get(idx).is_some_and(|d| {
                                    d.runtime == broomie_core::cleaners::VmDiskRuntime::Wsl2
                                })
                        )
                    });
                    if selected_is_wsl2 {
                        hints.push(("K", "wsl_compact.compact_btn"));
                    }
                    hints.extend([
                        ("h/l", "key.subview"),
                        ("s", "key.scan"),
                        ("w", "key.inspector"),
                    ]);
                    hints
                }
            },
            TabId::Disk => match state.disk_subview {
                DiskSubView::Tree => {
                    let mut hints = vec![
                        ("Enter", "key.open"),
                        ("b", "key.bars_tree"),
                        ("c", "space_lens.color_by_type"),
                        ("a", "space_lens.basket_add"),
                        ("B", "space_lens.basket_execute"),
                        ("K", "tui.disk.volume_label"),
                        ("W", "worktree.dedupe_btn"),
                        ("v", "space_lens.breakdown_title"),
                        ("n", "key.snapshot"),
                        ("D", "snapshot.diff"),
                        ("X", "tui_m.key.export_svg"),
                        ("Bksp", "key.up"),
                        ("h/l", "key.subview"),
                        ("s", "key.scan"),
                        ("w", "key.inspector"),
                    ];
                    if state.is_power_mode() {
                        hints.push(("Y", "space_lens.readonly"));
                        hints.push(("Z", "btrfs.audit_title"));
                    }
                    hints
                }
                DiskSubView::LargeOld => vec![
                    ("Space", "key.select"),
                    ("a", "key.safe"),
                    ("c", "key.trash"),
                    ("X", "tui.key.empty_trash"),
                    ("m", "key.threshold"),
                    ("f", "cleaner.category"),
                    ("O", "key.sort"),
                    ("C", "gui.disk.include_cloud_placeholders"),
                    ("n", "key.snapshot"),
                    ("h/l", "key.subview"),
                    ("s", "key.scan"),
                    ("w", "key.inspector"),
                ],
                DiskSubView::Duplicates => {
                    let mut hints = vec![
                        ("m", "key.media_mode"),
                        ("Space", "key.select"),
                        ("c", "key.trash"),
                        ("X", "tui.key.empty_trash"),
                        ("f", "dedupe.action_reflink"),
                        ("H", "dedupe.action_hardlink"),
                    ];
                    if state.media_dupe_mode {
                        hints.push(("K", "tui.media.select_non_keep"));
                    }
                    hints.extend([
                        ("w", "key.hygiene"),
                        ("s", "key.scan"),
                        ("h/l", "key.subview"),
                    ]);
                    hints
                }
                DiskSubView::Basket => vec![
                    ("X", "key.clear"),
                    ("B", "space_lens.basket_execute"),
                    ("Alt+E", "tui.key.empty_trash"),
                    ("j/k", "key.scroll"),
                    ("h/l", "key.subview"),
                    ("w", "key.inspector"),
                ],
                DiskSubView::Insights => {
                    let mut hints = vec![
                        ("Enter/c", "key.clean"),
                        ("n/N", "key.snapshot"),
                        ("D/g", "snapshot.diff"),
                        ("x", "key.clear"),
                        ("E", "snapshot.export_ncdu"),
                    ];
                    if state.is_power_mode() {
                        hints.push(("J", "snapshot.export_ncdu"));
                        hints.push(("Z", "disk.btrfs_compsize"));
                    }
                    hints.extend([
                        ("s", "key.scan"),
                        ("h/l", "key.subview"),
                        ("w", "key.inspector"),
                    ]);
                    hints
                }
            },
            TabId::Monitor => match state.monitor_subview {
                MonitorSubView::Overview => {
                    if state.active_view_has_inspector() {
                        vec![
                            ("w", "key.hw_net"),
                            ("Space", "gui.monitor.paused"),
                            ("o/O", "key.sort"),
                            ("h/l", "key.subview"),
                            ("j/k", "key.scroll"),
                            ("r", "key.refresh"),
                            ("X", "tui_m.key.export_svg"),
                            ("Ctrl+P", "key.palette"),
                        ]
                    } else {
                        vec![
                            ("Space", "gui.monitor.paused"),
                            ("T", "monitor.window_hint"),
                            ("C", "monitor.cadence_hint"),
                            ("J", "monitor.export_json_btn"),
                            ("p", "monitor.preset_hint"),
                            ("h/l", "key.subview"),
                            ("X", "tui_m.key.export_svg"),
                            ("Ctrl+P", "key.palette"),
                        ]
                    }
                }
                MonitorSubView::Processes => vec![
                    ("Space", "gui.monitor.paused"),
                    ("t", "monitor.view_tree"),
                    ("i/Enter", "monitor.inspector_title"),
                    ("o/O", "key.sort"),
                    ("F", "monitor.filter_hint_key"),
                    ("x/K", "monitor.quit_btn"),
                    ("n/z/f", "app_group.action_renice"),
                    ("y", "monitor.copy_cmd_btn"),
                ],
                MonitorSubView::Hardware => vec![
                    ("C", "monitor.cadence_hint"),
                    ("h/l", "key.subview"),
                    ("j/k", "key.scroll"),
                    ("r", "key.refresh"),
                    ("Ctrl+P", "key.palette"),
                ],
                MonitorSubView::Network => vec![
                    ("W", "net_tm.scrub_label"),
                    ("B", "anomalies.silent_mode_toggle"),
                    ("v", "pcap.export_btn"),
                    ("h/l", "key.subview"),
                    ("j/k", "key.scroll"),
                    ("r", "key.refresh"),
                ],
                MonitorSubView::Automation => vec![
                    ("n", "triggers.add_btn"),
                    ("e", "triggers.evaluate_btn"),
                    ("F", "locks.inspect_btn"),
                    ("u", "sleep.wake_btn"),
                    ("P", "probalance.run_pass_btn"),
                    ("h/l", "key.subview"),
                ],
            },
            TabId::JunkRadar => match state.radar_subview {
                RadarSubView::Sentinel => vec![
                    ("F", "forensics.build_btn"),
                    ("K", "forensics.remediate_cache_btn"),
                    ("x/c", "apps.sentinel_clean_leftovers"),
                    ("X", "tui.key.empty_trash"),
                    ("W", "key.sentinel"),
                    ("[ / ]", "key.subview"),
                    ("w", "key.inspector"),
                    ("s", "key.refresh"),
                ],
                RadarSubView::Audit => vec![
                    ("F", "forensics.build_btn"),
                    ("K", "forensics.remediate_cache_btn"),
                    ("n", "key.snapshot"),
                    ("Alt+E", "tui.key.empty_trash"),
                    ("i", "key.timer_on"),
                    ("u", "key.timer_off"),
                    ("[ / ]", "key.subview"),
                    ("w", "key.inspector"),
                    ("s", "key.refresh"),
                ],
                _ => vec![
                    ("F", "forensics.build_btn"),
                    ("K", "forensics.remediate_cache_btn"),
                    ("n", "key.snapshot"),
                    ("X", "tui.key.empty_trash"),
                    ("i", "key.timer_on"),
                    ("u", "key.timer_off"),
                    ("[ / ]", "key.subview"),
                    ("w", "key.inspector"),
                    ("s", "key.refresh"),
                ],
            },
            TabId::Agents => match state.agents_subview {
                AgentsSubView::Agents => vec![
                    ("x", "key.kill"),
                    ("X", "key.force_tree"),
                    ("z", "key.parent"),
                    ("R", "key.orphans"),
                    ("g", "agents.supported_catalog_btn"),
                    ("w", "key.inspector"),
                    ("s", "key.scan"),
                ],
                AgentsSubView::UsageCost => vec![
                    ("s", "agent_usage.scan_btn"),
                    ("g", "agents.supported_catalog_btn"),
                    ("h/l", "key.subview"),
                    ("w", "key.inspector"),
                ],
                AgentsSubView::McpSecurity => vec![
                    ("p", "mcp_sec.pin_approve_btn"),
                    ("m", "mcp_sec.keychain_migrate_btn"),
                    ("v", "mcp_sec.probe_live_toggle"),
                    ("g", "agents.supported_catalog_btn"),
                    ("h/l", "key.subview"),
                    ("s", "mcp_sec.audit_btn"),
                ],
                AgentsSubView::FlightRecorder => vec![
                    ("p", "flight.cow_checkpoint_btn"),
                    ("R", "flight.rewind_btn"),
                    ("v", "flight.terminate_on_rewind"),
                    ("x", "firewall.isolate_reap_btn"),
                    ("f", "firewall.sample_btn"),
                    ("h/l", "key.subview"),
                ],
                AgentsSubView::Proposals => vec![
                    ("n", "proposal.create_btn"),
                    ("v", "proposal.verify_btn"),
                    ("D", "proposal.dry_run_btn"),
                    ("Enter/p", "proposal.approve_apply_btn"),
                    ("X", "tui.key.empty_trash"),
                    ("h/l", "key.subview"),
                ],
            },
            TabId::Apps | TabId::Optimize => match state.tools_subview {
                ToolsSubView::Apps => vec![
                    ("Enter", "key.clean"),
                    ("f", "apps.factory_reset"),
                    ("x", "apps.forced_uninstall"),
                    ("w", "key.inspector"),
                    ("W", "key.sentinel"),
                    (
                        if state.install_traces.is_empty() {
                            "X"
                        } else {
                            "Alt+E"
                        },
                        "tui.key.empty_trash",
                    ),
                    ("o/O", "key.sort"),
                    ("b", "install_trace.capture_before"),
                    ("D", "install_trace.diff_after"),
                    ("h/l", "key.subview"),
                    ("s", "key.refresh"),
                ],
                ToolsSubView::Startup => vec![
                    ("Space", "key.toggle"),
                    ("h/l", "key.subview"),
                    ("s", "key.refresh"),
                ],
                ToolsSubView::Optimize => vec![
                    ("g", "hygiene.palette_run"),
                    ("G", "hygiene.cadence_label"),
                    ("n", "hygiene.schedule_enable"),
                    ("p", "key.apply"),
                    ("D", "key.dry_run"),
                    ("w", "key.inspector"),
                    ("h/l", "key.subview"),
                ],
                ToolsSubView::Persistence => vec![
                    ("v", "persistence.hide_verified_os"),
                    ("V", "persistence.vt_lookup"),
                    ("w", "key.inspector"),
                    ("s", "key.scan"),
                    ("h/l", "key.subview"),
                ],
                ToolsSubView::Secrets => vec![
                    ("f", "privacy.fix_ssh_perms"),
                    ("V", "key.scan"),
                    ("w", "key.inspector"),
                    ("s", "key.scan"),
                    ("h/l", "key.subview"),
                ],
                ToolsSubView::Privacy => vec![
                    ("x", "privacy.scrub_metadata"),
                    ("F", "hygiene.sanitizer_preview_btn"),
                    ("A", "hygiene.sanitizer_apply_btn"),
                    ("V", "key.scan"),
                    ("w", "key.inspector"),
                    ("s", "key.scan"),
                    ("h/l", "key.subview"),
                ],
                ToolsSubView::Upgrades => vec![
                    ("Enter", "upgrade.apply_ready"),
                    ("p", "upgrade.pinned"),
                    ("D", "delete_mode.dry_run"),
                    ("e", "upgrade.bundle_export"),
                    ("V", "upgrade.bundle_diff"),
                    ("r", "upgrade.preview_plan"),
                    ("w", "key.inspector"),
                    ("h/l", "key.subview"),
                ],
                ToolsSubView::Orphans => vec![
                    ("Space", "key.select"),
                    ("o/O", "key.sort"),
                    ("a", "key.safe"),
                    ("f", "cleaner.category"),
                    ("c", "key.clean"),
                    ("X", "tui.key.empty_trash"),
                    ("h/l", "key.subview"),
                    ("r", "key.scan"),
                    ("w", "key.inspector"),
                ],
                ToolsSubView::Extensions => vec![
                    ("f", "cleaner.category"),
                    ("/", "key.filter"),
                    ("h/l", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                ],
                ToolsSubView::Permissions => {
                    let mut hints = vec![
                        ("g", "key.apply"),
                        ("r", "key.refresh"),
                        ("h/l", "key.subview"),
                        ("w", "key.inspector"),
                    ];
                    if matches!(
                        state.profile.os,
                        broomie_core::platform::OsKind::MacOs { .. }
                    ) {
                        hints.insert(1, ("b", "permissions.signing_title"));
                    }
                    if state.has_cached_session_elevation_password() {
                        hints.push(("x", "elevation.session.lock_btn"));
                    }
                    hints
                }
            },
            TabId::Settings => {
                let mut hints = vec![
                    ("Space/Enter", "key.toggle"),
                    ("H", "helper.refresh_btn"),
                    ("i", "helper.install_btn"),
                    ("u", "helper.uninstall_btn"),
                    ("S", "key.save"),
                    ("t", "key.theme"),
                    ("Alt+L", "key.lang"),
                    ("I", "key.icons"),
                    ("L", "tab.logs_jobs"),
                ];
                if state.has_cached_session_elevation_password() {
                    hints.push(("K", "elevation.session.lock_btn"));
                }
                hints
            }
            TabId::Update => {
                let has_update = state
                    .update_check
                    .as_ref()
                    .is_some_and(|u| u.update_available);
                let mut hints = if has_update {
                    vec![
                        ("Enter/u", "key.apply"),
                        ("F", "update.force_btn"),
                        ("x", "update.skip_version_btn"),
                    ]
                } else {
                    Vec::new()
                };
                hints.extend([
                    ("c", "tui_m.update.channel_label"),
                    ("A", "settings.auto_check_updates"),
                    ("r", "key.refresh"),
                    ("y", "key.copy"),
                ]);
                if state.config.skipped_update_version.is_some() {
                    hints.push(("X", "settings.clear_skipped_version_btn"));
                }
                hints
            }
            TabId::Schedules => vec![
                ("j/k/g", "hygiene.cadence_label"),
                ("c", "hygiene.categories_label"),
                ("n/Space", "hygiene.enabled"),
                ("p", "hygiene.run_now"),
                ("P", "hygiene.dry_run"),
                ("0", "nav.section.settings"),
            ],
            TabId::About => vec![
                ("y/c", "about.copy_sysinfo_btn"),
                ("u", "nav.section.update"),
                ("?", "key.help"),
                ("j/k", "key.scroll"),
                ("L", "tab.logs_jobs"),
            ],
            TabId::Recovery => match state.recovery_subview {
                RecoverySubView::TrashUndo => vec![
                    ("u", "key.apply"),
                    ("E", "tui.key.empty_trash"),
                    ("Space", "key.select"),
                    ("c", "key.open"),
                    ("[ / ]", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                    ("/", "key.filter"),
                ],
                RecoverySubView::Snapshots => vec![
                    ("Enter", "key.open"),
                    ("Bksp", "key.up"),
                    ("Space", "key.select"),
                    ("c", "key.apply"),
                    ("[ / ]", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                ],
                RecoverySubView::DeepScan => vec![
                    ("s", "key.scan"),
                    ("m", "key.change"),
                    ("i", "smart.image_first_cta"),
                    ("Space", "key.select"),
                    ("p", "key.open"),
                    ("c", "key.apply"),
                    ("[ / ]", "key.subview"),
                    ("w", "key.inspector"),
                ],
                RecoverySubView::SessionsImaging => vec![
                    ("Enter", "key.open"),
                    ("i", "key.snapshot"),
                    ("D", "recovery.ddrescue.title"),
                    ("P", "recovery.partitions.search"),
                    ("x", "key.clear"),
                    ("[ / ]", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                ],
                RecoverySubView::Partitions => vec![
                    ("P", "recovery.partitions.search"),
                    ("Enter/v", "recovery.partitions.virtual_scan"),
                    ("[ / ]", "key.subview"),
                    ("w", "key.inspector"),
                ],
                RecoverySubView::Vault => vec![
                    ("Enter/c", "vault.restore"),
                    ("x", "vault.prune_expired"),
                    ("[ / ]", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                    ("/", "key.filter"),
                ],
                RecoverySubView::Quarantine => vec![
                    ("p", "quarantine.quarantine_btn"),
                    ("Enter/c", "quarantine.restore_btn"),
                    ("x", "quarantine.purge_btn"),
                    ("[ / ]", "key.subview"),
                    ("r", "key.refresh"),
                    ("w", "key.inspector"),
                    ("/", "key.filter"),
                ],
            },
        }
    }
}

fn build_keycap_bar(state: &AppState, palette: &ThemePalette, width: u16) -> Line<'static> {
    if width < 10 {
        return Line::default();
    }

    let hints = footer_hints_for_state(state);

    let help_key = "[?]";
    let help_verb = tr(state.language, "key.help");
    let help_w = Span::raw(help_key).width() + 1 + Span::raw(help_verb).width();

    let quit_key = "[q]";
    let quit_verb = tr(state.language, "tui.hud.quit");
    let quit_w = Span::raw(quit_key).width() + 1 + Span::raw(quit_verb).width();
    let tail_w = help_w + 2 + quit_w;

    let keycap_style = Style::default()
        .fg(palette.accent)
        .bg(palette.surface)
        .add_modifier(Modifier::BOLD);

    let mut spans = vec![Span::raw(" ")];
    let mut used_w = 1usize;
    let max_w = width as usize;

    for (key, verb_key) in hints {
        let key_pill = format!("[{key}]");
        let verb = resolve_hint_verb(state.language, verb_key);
        let item_w = Span::raw(key_pill.as_str()).width() + 1 + Span::raw(verb).width() + 2;
        if used_w + item_w + tail_w + 1 > max_w {
            break;
        }
        spans.push(Span::styled(key_pill, keycap_style));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(verb, palette.muted_style()));
        spans.push(Span::raw("  "));
        used_w += item_w;
    }

    let mode_key = "[F8]";
    let mode_verb = tr(
        state.language,
        if state.is_power_mode() {
            "tui.ui_mode.badge_pwr"
        } else {
            "tui.ui_mode.badge_std"
        },
    );
    let mode_w = Span::raw(mode_key).width() + 1 + Span::raw(mode_verb).width() + 2;
    if used_w + mode_w + tail_w <= max_w {
        spans.push(Span::styled(mode_key, keycap_style));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(mode_verb, palette.muted_style()));
        spans.push(Span::raw("  "));
        used_w += mode_w;
    }

    if used_w + tail_w <= max_w {
        spans.push(Span::styled(help_key, keycap_style));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(help_verb, palette.muted_style()));
        spans.push(Span::raw("  "));
        spans.push(Span::styled(quit_key, keycap_style));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(quit_verb, palette.muted_style()));
    } else if used_w + help_w <= max_w {
        spans.push(Span::styled(help_key, keycap_style));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(help_verb, palette.muted_style()));
    }

    Line::from(spans)
}

fn resolve_hint_verb(lang: broomie_core::Language, verb_key: &str) -> &'static str {
    match verb_key {
        "tui.key.copy_all_logs" => tr(lang, "tui.hud.copy_all"),
        "tui.key.empty_trash" => tr(lang, "tui_m.key_empty_trash"),
        _ => tr(lang, verb_key),
    }
}
