use broomie_core::daemon::BackgroundJobState;
use broomie_core::{AutoStartMode, BackendMode};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::app::{AppState, SettingsGroup, SettingsRow, clamp_index};
use crate::components::widgets::{
    compute_viewport_window, format_autostart_backend_label, format_autostart_mode_label,
    format_bytes_for, format_default_autostart_backend_label, format_profile_label, icon_set_name,
    render_windowed_list,
};
use crate::i18n::{language_name, tr, tr_fmt, tr_plural_args};
use crate::theme::theme_name;

pub(super) fn render_settings(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let title = if state.config_dirty {
        format!(
            " {} · {} ",
            tr(state.language, "tools.settings"),
            tr(state.language, "tools.unsaved_short")
        )
    } else {
        format!(" {} ", tr(state.language, "tools.settings"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let list_area = if state.config_dirty && inner.height >= 3 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        frame.render_widget(
            Paragraph::new(Line::from(vec![Span::styled(
                format!(" {} ", tr(state.language, "tools.unsaved_badge")),
                palette.pill_warning_style(),
            )])),
            chunks[0],
        );
        chunks[1]
    } else {
        inner
    };

    let visible_rows = state.visible_settings_rows();
    let visible_count = visible_rows.len();
    let (list_rect, detail_rect) = if list_area.height >= visible_count as u16 + 6 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length((visible_count as u16).max(4)),
                Constraint::Min(6),
            ])
            .split(list_area);
        (chunks[0], Some(chunks[1]))
    } else if list_area.height >= 14 {
        let detail_h = (list_area.height / 3).clamp(5, 8);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(detail_h)])
            .split(list_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (list_area, None)
    };

    state.list_body_area = list_rect;
    let key_w = if list_rect.width < 58 {
        24
    } else if list_rect.width < 90 {
        30
    } else {
        34
    };

    let (as_enabled, as_backend, as_mode, as_location) = match &state.auto_start_status {
        Some(status) => (
            status.enabled,
            format_autostart_backend_label(status.backend),
            format_autostart_mode_label(status.mode, state.language),
            Some(status.location.as_str()),
        ),
        None => (
            state.config.start_with_system,
            format_default_autostart_backend_label(&state.profile.os),
            format_autostart_mode_label(AutoStartMode::Daemon, state.language),
            None,
        ),
    };
    let (as_badge_lbl, as_badge_style) = if as_enabled {
        (
            tr(state.language, "tools.autostart_enabled"),
            palette.pill_success_style(),
        )
    } else {
        (
            tr(state.language, "tools.autostart_disabled"),
            palette.pill_secondary_style(),
        )
    };

    let selected_idx = state.settings_selected.min(visible_count.saturating_sub(1));
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_settings_list_state.offset(),
        list_rect.height as usize,
        visible_count,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| visible_rows.get(i))
        .map(|row| match row {
            SettingsRow::GroupHeader(group) => {
                let expanded = state.settings_expanded_groups[group.index()];
                let arrow = if expanded { "▾" } else { "▸" };
                let mode = state.ui_mode();
                let count = group
                    .setting_ids()
                    .iter()
                    .filter(|&&id| SettingsGroup::is_setting_visible_in(id, mode))
                    .count();
                let header_style = Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD);
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{arrow} "), header_style),
                    Span::styled(tr(state.language, group.i18n_key()), header_style),
                    Span::styled(format!("  ({count})"), palette.muted_style()),
                ]))
            }
            SettingsRow::Item(id) => render_setting_item_by_id(
                state,
                *id,
                key_w,
                &palette,
                as_badge_lbl,
                as_badge_style,
                as_mode,
                as_backend,
                as_location,
            ),
        })
        .collect();

    render_windowed_list(
        frame,
        list_rect,
        items,
        start,
        Some(selected_idx),
        &mut state.tools_settings_list_state,
        palette.highlight_style(),
        "▶ ",
    );

    if let Some(detail_area) = detail_rect {
        let sep = "─".repeat(detail_area.width as usize);
        let mut detail_lines = vec![
            Line::from(Span::styled(sep, palette.subtle_border_style())),
            Line::from(vec![
                Span::styled(
                    format!("{} ", tr(state.language, "tools.start_with_system")),
                    palette.title_style(),
                ),
                Span::styled(format!(" {as_badge_lbl} "), as_badge_style),
                Span::styled(
                    format!("  {as_backend} · {as_mode}"),
                    Style::default().fg(palette.info),
                ),
            ]),
        ];
        if let Some(loc) = as_location {
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.autostart_location_label")),
                    palette.muted_style(),
                ),
                Span::styled(loc.to_string(), Style::default().fg(palette.fg)),
            ]));
        } else {
            detail_lines.push(Line::from(Span::styled(
                tr(state.language, "tools.autostart_checking"),
                palette.muted_style(),
            )));
        }
        let pm_mode_str = match state.config.pre_mutation_policy.mode {
            broomie_core::PreMutationMode::SmartDefault => {
                tr(state.language, "tui_m.pm.mode_smart")
            }
            broomie_core::PreMutationMode::ForceSnapshot => {
                tr(state.language, "tui_m.pm.mode_force")
            }
            broomie_core::PreMutationMode::NoSnapshot => tr(state.language, "tui_m.pm.mode_none"),
        };
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "tui_m.pm.policy_badge")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(" {pm_mode_str} ([P]) "),
                palette.pill_secondary_style(),
            ),
        ]));
        let runtime_line = match &state.runtime_info.mode {
            BackendMode::Daemon {
                pid,
                active_jobs,
                socket_path,
                ..
            } => {
                let mut spans = vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "tools.runtime_label")),
                        palette.muted_style(),
                    ),
                    Span::styled(format!(" Daemon #{pid} "), palette.pill_success_style()),
                ];
                if *active_jobs > 0 {
                    spans.push(Span::styled(
                        format!(" • {active_jobs} {}", tr(state.language, "hud.jobs")),
                        Style::default().fg(palette.info),
                    ));
                }
                spans.push(Span::styled(
                    format!(" · {socket_path}"),
                    Style::default().fg(palette.fg),
                ));
                Line::from(spans)
            }
            BackendMode::Standalone => Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.runtime_label")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(" {} ", tr(state.language, "hud.mode_standalone")),
                    palette.elevated_surface_style(),
                ),
            ]),
        };
        detail_lines.push(runtime_line);

        // F22b CleanerML & Community Rule Pack linter summary
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "rules.community_packs")),
                palette.muted_style(),
            ),
            Span::raw(state.paths.broomie_user_rules_dir().display().to_string()),
        ]));
        if let Some((path, rule_id, warnings, dry_run)) = &state.last_community_rule_install {
            let dry_tag = if *dry_run { " [dry-run]" } else { "" };
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "rules.community_packs")),
                    Style::default().fg(palette.success),
                ),
                Span::raw(format!(
                    "{rule_id}{dry_tag} -> {} ({} warn)",
                    path.display(),
                    warnings.len()
                )),
            ]));
        }
        if let Some(ml) = &state.last_cleanerml_import {
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "rules.import_cleanerml")),
                    Style::default().fg(palette.info),
                ),
                Span::raw(format!(
                    "{} ({} rules, {} warn)",
                    ml.source_label,
                    ml.imported_rules.len(),
                    ml.warnings.len()
                )),
            ]));
            if !ml.rejected_entries.is_empty() {
                detail_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " {} ({}) ",
                            tr(state.language, "rules.linter_rejected"),
                            ml.rejected_entries.len()
                        ),
                        palette.pill_warning_style(),
                    ),
                    Span::raw(format!(" {}", ml.rejected_entries[0])),
                ]));
            }
        }

        let pref_label = state.elevation_preference_label(state.config.elevation_preference);
        let pref_desc = state.elevation_preference_description(state.config.elevation_preference);
        let elev_insert_idx = if selected_idx + 2 >= visible_count {
            0
        } else {
            detail_lines.len()
        };
        let mut elev_lines = vec![Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "elevation.pref.label")),
                palette.title_style(),
            ),
            Span::styled(format!(" {pref_label} "), palette.pill_accent_style()),
            Span::styled(format!(" · {pref_desc}"), palette.muted_style()),
        ])];
        if state.is_power_mode() && !state.dataset_statuses.is_empty() {
            detail_lines.push(Line::from(Span::styled(
                tr(state.language, "datasets.title"),
                palette.title_style(),
            )));
            for ds in &state.dataset_statuses {
                let status_str = if ds.installed {
                    tr(state.language, "datasets.status_installed")
                } else {
                    tr(state.language, "datasets.status_not_installed")
                };
                let sz = ds
                    .size_bytes
                    .map(|b| format!(" ({})", format_bytes_for(state.language, b)))
                    .unwrap_or_default();
                let p_str = ds
                    .path
                    .as_ref()
                    .map(|p| format!(" · {}", p.display()))
                    .unwrap_or_default();
                detail_lines.push(Line::from(format!(
                    "  • {}: [{status_str}]{sz}{p_str}",
                    ds.name
                )));
            }
        }
        if state.profile.supports_password_elevation() {
            let (sudo_text, sudo_style) = if state.passwordless_elevation_active {
                (
                    tr(state.language, "elevation.badge.sudo_active"),
                    palette.pill_success_style(),
                )
            } else {
                (
                    tr(state.language, "elevation.permissions.pref_status_inactive"),
                    palette.muted_style(),
                )
            };
            elev_lines.push(Line::from(vec![
                Span::styled(format!(" {sudo_text} "), sudo_style),
                Span::styled(
                    format!(" · {}", state.elevation_platform_hint()),
                    palette.muted_style(),
                ),
            ]));
            if state.has_cached_session_elevation_password() {
                elev_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " ✓ {} ",
                            tr(state.language, "elevation.badge.session_cached")
                        ),
                        palette.pill_success_style(),
                    ),
                    Span::styled(
                        format!(
                            " · [K] {}",
                            tr(state.language, "elevation.session.lock_btn")
                        ),
                        Style::default().fg(palette.warning),
                    ),
                ]));
            }
        } else {
            elev_lines.push(Line::from(Span::styled(
                state.elevation_platform_hint(),
                palette.muted_style(),
            )));
        }
        detail_lines.splice(elev_insert_idx..elev_insert_idx, elev_lines);

        if let Some(status) = &state.daemon_status_info {
            let sentinel_lbl = if status.sentinel_embedded {
                "sentinel"
            } else {
                "no-sentinel"
            };
            detail_lines.push(Line::from(Span::styled(
                format!(
                    "Daemon v{} · PID {} · uptime {}s · {} jobs · {sentinel_lbl}",
                    status.binary_version, status.pid, status.uptime_secs, status.active_jobs
                ),
                Style::default().fg(palette.info),
            )));
        }
        let selected_row = visible_rows.get(selected_idx).copied();
        let helper_insert_idx = if matches!(selected_row, Some(SettingsRow::Item(37))) {
            0
        } else {
            detail_lines.len()
        };
        let mut helper_lines = Vec::new();
        let helper_status_badge = match &state.helper_status {
            Some(st) if st.running => tr(state.language, "helper.status_running"),
            Some(st) if st.installed => tr(state.language, "helper.status_installed"),
            Some(_) => tr(state.language, "helper.status_not_installed"),
            None => tr(state.language, "helper.status_not_installed"),
        };
        let ebpf_mode = state
            .helper_status
            .as_ref()
            .map_or("UserSpaceFallback", |st| st.ebpf_mode.as_str());
        helper_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "helper.title")),
                palette.title_style(),
            ),
            Span::styled(
                format!(" {helper_status_badge} ({ebpf_mode}) "),
                if state.helper_status.as_ref().is_some_and(|s| s.running) {
                    palette.pill_success_style()
                } else {
                    palette.elevated_surface_style()
                },
            ),
        ]));
        if matches!(selected_row, Some(SettingsRow::Item(37))) {
            helper_lines.push(Line::from(Span::styled(
                tr(state.language, "helper.opt_in_desc"),
                palette.muted_style(),
            )));
            helper_lines.push(Line::from(Span::styled(
                format!(
                    "[Enter] {} · [H] {} · [D] {} · [i] {} · [u] {}",
                    tr(state.language, "helper.opt_in_label"),
                    tr(state.language, "helper.refresh_btn"),
                    tr(state.language, "helper.dry_run_btn"),
                    tr(state.language, "helper.install_btn"),
                    tr(state.language, "helper.uninstall_btn"),
                ),
                Style::default().fg(palette.info),
            )));
            helper_lines.push(Line::from(Span::styled(
                tr(state.language, "helper.zero_destructive_guarantee"),
                palette.muted_style(),
            )));
        }
        detail_lines.splice(helper_insert_idx..helper_insert_idx, helper_lines);
        if !state.daemon_background_jobs.is_empty() {
            detail_lines.push(Line::from(Span::styled(
                tr(
                    state.language,
                    "tui.tools.background_jobs_x_cancel_selected",
                ),
                palette.title_style(),
            )));
            let sel = clamp_index(
                state.daemon_job_selected,
                state.daemon_background_jobs.len(),
            );
            for (idx, job) in state.daemon_background_jobs.iter().take(4).enumerate() {
                let marker = if idx == sel { "▶ " } else { "  • " };
                let state_lbl = match job.state {
                    BackgroundJobState::Running => tr(state.language, "tui_m.tools_job_running"),
                    BackgroundJobState::Completed => tr(state.language, "tui_m.tools_job_ok"),
                    BackgroundJobState::Failed => tr(state.language, "tui_m.tools_job_fail"),
                    BackgroundJobState::Cancelled => {
                        tr(state.language, "tui_m.tools_job_cancelled")
                    }
                };
                detail_lines.push(Line::from(vec![
                    Span::styled(marker, Style::default().fg(palette.accent)),
                    Span::styled(
                        format!("[{state_lbl}] "),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(format!("{} ({})", job.label, job.job_id)),
                ]));
            }
        }

        frame.render_widget(
            Paragraph::new(detail_lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            detail_area,
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_setting_item_by_id(
    state: &AppState,
    id: usize,
    key_w: usize,
    palette: &crate::theme::ThemePalette,
    as_badge_lbl: &'static str,
    as_badge_style: Style,
    as_mode: &str,
    as_backend: &'static str,
    as_location: Option<&str>,
) -> ListItem<'static> {
    let lang = state.language;
    let on_off = |b: bool| -> String {
        if b {
            tr(lang, "tools.on").to_string()
        } else {
            tr(lang, "tools.off").to_string()
        }
    };
    let simple_row = |k: &str, v: String| -> ListItem<'static> {
        ListItem::new(Line::from(vec![
            Span::styled(format!("  {k:<key_w$}: "), palette.muted_style()),
            Span::styled(
                v,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
    };
    match id {
        0 => simple_row(
            tr(lang, "tools.theme"),
            theme_name(state.theme_kind).to_string(),
        ),
        1 => simple_row(tr(lang, "tools.lang"), language_name(lang).to_string()),
        2 => simple_row(
            tr(lang, "tools.idle_days"),
            format!("{} {}", state.config.idle_days, tr(lang, "tools.days_unit")),
        ),
        3 => simple_row(
            tr(lang, "tools.icon_set"),
            icon_set_name(state.icon_set).to_string(),
        ),
        4 => simple_row(
            tr(lang, "tools.default_profile"),
            format_profile_label(state.config.default_profile, lang).to_string(),
        ),
        5 => simple_row(
            tr(lang, "tools.runaway_cpu"),
            format!("{:.0}%", state.config.runaway_cpu_percent),
        ),
        6 => simple_row(
            tr(lang, "tools.runaway_ram"),
            format!("{} MiB", state.config.runaway_rss_mb),
        ),
        7 => simple_row(
            tr(lang, "tools.radar_interval"),
            format!(
                "{} {}",
                state.config.radar_interval_minutes,
                tr(lang, "tools.min_unit")
            ),
        ),
        8 => {
            let mut autostart_spans = vec![
                Span::styled(
                    format!("  {:<key_w$}: ", tr(lang, "tools.start_with_system")),
                    palette.muted_style(),
                ),
                Span::styled(format!(" {as_badge_lbl} "), as_badge_style),
                Span::styled(
                    format!("  {as_mode} · {as_backend}"),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ];
            if let Some(loc) = as_location {
                autostart_spans.push(Span::styled(format!(" — {loc}"), palette.muted_style()));
            }
            ListItem::new(Line::from(autostart_spans))
        }
        9 => simple_row(
            tr(lang, "tools.daemon_auto_start"),
            on_off(state.config.daemon_auto_start),
        ),
        10 => simple_row(
            tr(lang, "tools.daemon_idle_timeout"),
            if state.config.daemon_idle_timeout_secs == 0 {
                tr(lang, "tools.daemon_timeout_persistent").to_string()
            } else {
                format!("{}s", state.config.daemon_idle_timeout_secs)
            },
        ),
        11 => simple_row(
            tr(lang, "tools.excludes"),
            if state.config.excludes.is_empty() {
                tr(lang, "tools.none_config").to_string()
            } else {
                format!("{} (config.toml)", state.config.excludes.join(", "))
            },
        ),
        12 => simple_row(
            tr(lang, "tools.whitelist"),
            if state.config.whitelist_domains.is_empty() {
                tr(lang, "tools.none_config").to_string()
            } else {
                format!(
                    "{} (config.toml)",
                    state.config.whitelist_domains.join(", ")
                )
            },
        ),
        13 => simple_row(tr(lang, "gui.dash.autostart_mode"), as_mode.to_string()),
        14 => simple_row(
            tr(lang, "tui.tools.recovery_vault"),
            on_off(state.config.vault_config.enabled),
        ),
        15 => simple_row(
            tr(lang, "tui.tools.vault_max_capacity"),
            format!(
                "{} MiB",
                state.config.vault_config.max_total_bytes / (1024 * 1024)
            ),
        ),
        16 => simple_row(
            tr(lang, "tui.tools.vault_retention"),
            tr_fmt(
                lang,
                "tui_m.days_short",
                &[(
                    "days",
                    &state.config.vault_config.retention_days.to_string(),
                )],
            ),
        ),
        17 => simple_row(
            tr(lang, "tui.tools.smart_care_schedule"),
            on_off(state.config.smart_care_schedule.enabled),
        ),
        18 => simple_row(
            tr(lang, "tui.tools.smart_care_quiet_hours"),
            match (
                state.config.smart_care_schedule.quiet_hours_start,
                state.config.smart_care_schedule.quiet_hours_end,
            ) {
                (Some(s), Some(e)) => format!("{s:02}:00–{e:02}:00"),
                _ => tr(lang, "tools.off").to_string(),
            },
        ),
        19 => simple_row(
            tr(lang, "tui.tools.low_disk_alert_free"),
            if state.config.smart_care_schedule.low_disk_alert_free_percent == 0 {
                tr(lang, "tools.off").to_string()
            } else {
                format!(
                    "{}%",
                    state.config.smart_care_schedule.low_disk_alert_free_percent
                )
            },
        ),
        20 => simple_row(
            tr(lang, "tui.tools.defer_schedule_on_battery"),
            on_off(state.config.smart_care_schedule.defer_on_battery),
        ),
        21 => simple_row(
            tr(lang, "tui.tools.defer_when_agents_active"),
            on_off(state.config.smart_care_schedule.defer_when_agents_active),
        ),
        22 => simple_row(
            tr(lang, "tui.tools.upgrade_release_cooldown"),
            tr_fmt(
                lang,
                "tui_m.days_short",
                &[("days", &state.config.min_release_age_days.to_string())],
            ),
        ),
        23 => simple_row(
            tr(lang, "tui_m.tools_pre_upgrade_snapshot_hook"),
            on_off(state.config.pre_upgrade_snapshot),
        ),
        24 => simple_row(
            tr(lang, "tui.tools.packet_bandwidth_probe"),
            on_off(state.config.enable_packet_bandwidth_probe),
        ),
        25 => simple_row(
            tr(lang, "tui.tools.virustotal_v3_api_key"),
            if state
                .config
                .virustotal_api_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty())
            {
                tr(lang, "tui.tools.configured_masked").to_string()
            } else {
                tr(lang, "tui.tools.not_set_enter_edit").to_string()
            },
        ),
        26 => simple_row(
            tr(lang, "tui.tools.edit_scan_excludes"),
            tr_plural_args(
                lang,
                "tui_p.tools_rules_hint",
                state.config.excludes.len(),
                &[],
            ),
        ),
        27 => simple_row(
            tr(lang, "tui.tools.edit_domain_allowlist"),
            tr_plural_args(
                lang,
                "tui_p.tools_domains_hint",
                state.config.whitelist_domains.len(),
                &[],
            ),
        ),
        28 => simple_row(
            tr(lang, "tui.tools.embed_sentinel_in_daemon"),
            on_off(state.config.daemon_embed_sentinel),
        ),
        29 => simple_row(
            tr(lang, "tui.tools.minimize_to_tray"),
            on_off(state.config.minimize_to_tray),
        ),
        30 => simple_row(
            tr(lang, "rules.import_cleanerml"),
            tr(lang, "tui.tools.enter_import_xml").to_string(),
        ),
        31 => simple_row(
            tr(lang, "rules.community_packs"),
            tr(lang, "tui.tools.enter_install_toml").to_string(),
        ),
        32 => simple_row(
            tr(lang, "tui.tools.daemon_control_jobs"),
            tr_plural_args(
                lang,
                "tui_p.tools_jobs_hint",
                state.daemon_background_jobs.len(),
                &[],
            ),
        ),
        33 => simple_row(
            tr(lang, "elevation.pref.label"),
            state
                .elevation_preference_label(state.config.elevation_preference)
                .to_string(),
        ),
        34 => simple_row(
            tr(lang, "elevation.session.label"),
            if state.has_cached_session_elevation_password() {
                format!(
                    "{} ([Enter/K] {})",
                    tr(lang, "elevation.session.active"),
                    tr(lang, "elevation.session.lock_btn")
                )
            } else {
                tr(lang, "elevation.session.inactive").to_string()
            },
        ),
        35 => simple_row(
            tr(lang, "settings.auto_check_updates"),
            on_off(state.config.auto_check_updates),
        ),
        36 => simple_row(
            tr(lang, "settings.skipped_update_version"),
            state
                .config
                .skipped_update_version
                .as_deref()
                .map(|v| {
                    format!(
                        "v{v} ([Enter] {})",
                        tr(lang, "settings.clear_skipped_version_btn")
                    )
                })
                .unwrap_or_else(|| tr(lang, "tools.none_config").to_string()),
        ),
        37 => {
            let status_txt = match &state.helper_status {
                Some(st) if st.running => tr(lang, "helper.status_running"),
                Some(st) if st.installed => tr(lang, "helper.status_installed"),
                _ => tr(lang, "helper.status_not_installed"),
            };
            simple_row(
                tr(lang, "helper.tab_label"),
                format!(
                    "{} · {status_txt}",
                    on_off(state.config.helper_opt_in_enabled)
                ),
            )
        }
        38 => simple_row(
            tr(lang, "ui_mode.label"),
            tr(
                lang,
                if state.is_power_mode() {
                    "ui_mode.settings_summary_power"
                } else {
                    "ui_mode.settings_summary_standard"
                },
            )
            .to_string(),
        ),
        39 => simple_row(
            tr(lang, "tui.settings.custom_hooks"),
            tr_plural_args(
                lang,
                "tui_p.tools_custom_hooks_count",
                state.config.custom_disk_hooks.len(),
                &[],
            ),
        ),
        40 => simple_row(
            tr(lang, "tui.settings.ddrescue_thermal"),
            state
                .config
                .ddrescue_thermal_pause_celsius
                .map(|c| format!("{c}°C"))
                .unwrap_or_else(|| tr(lang, "tui.agents.off").to_string()),
        ),
        41 => simple_row(
            tr(lang, "tui.settings.flight_recorder"),
            on_off(state.config.agent_flight_recorder_enabled),
        ),
        42 => simple_row(
            tr(lang, "tui.settings.mcp_firewall"),
            on_off(state.config.mcp_firewall_enabled),
        ),
        43 => {
            let ai_on = state.config.llm.enabled || state.config.explainer_ai_opt_in;
            let prof_cnt = state.config.llm.profiles.len();
            let active_name = state
                .config
                .llm
                .active_profile()
                .map(|p| p.display_name.as_str())
                .unwrap_or("—");
            simple_row(
                tr(lang, "tui.settings.explainer_ai"),
                format!("{} · {active_name} ({prof_cnt}) · [Enter]", on_off(ai_on)),
            )
        }
        44 => simple_row(
            tr(lang, "tui.settings.prometheus_bind"),
            state
                .config
                .prometheus_bind
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| tr(lang, "tui.agents.off").to_string()),
        ),
        45 => {
            let installed = state
                .dataset_statuses
                .iter()
                .filter(|d| d.installed)
                .count();
            let total = state.dataset_statuses.len().max(4);
            simple_row(
                tr(lang, "tui.settings.datasets"),
                format!(
                    "{installed}/{total} {}",
                    tr(lang, "datasets.status_installed")
                ),
            )
        }
        46 => simple_row(
            tr(lang, "tui_m.settings.reduced_motion"),
            on_off(state.effective_reduced_motion()),
        ),
        47 => {
            let summary = if let Some(rep) = &state.policy_envelopes {
                let mode_str = tr(
                    lang,
                    if rep.active_autonomous_enabled {
                        "tui_m.envelope.mode_autonomous"
                    } else {
                        "tui_m.envelope.mode_propose_only"
                    },
                );
                format!("{} · {mode_str} · [Enter]", rep.envelopes.len())
            } else {
                format!("{} · [Enter]", tr(lang, "tui_m.envelope.mode_propose_only"))
            };
            simple_row(tr(lang, "tui_m.envelope.setting_label"), summary)
        }
        _ => simple_row("?", String::new()),
    }
}
