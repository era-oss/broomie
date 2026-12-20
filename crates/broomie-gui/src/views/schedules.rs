//! Cleanup Schedules Master-Detail view aligned 1:1 with the TUI `Schedules` section.
//! Left column: selectable Auto-Hygiene profiles + inline auto-saving Smart Care deferral rules.
//! Right column: single-switch profile form (cadence, fixed time-of-day/weekday or relative
//! interval, stale age for dev profiles, Safe-only category toggles, actions, and collapsible
//! technical details & steps).

use broomie_core::config::HygieneProfile;
use broomie_core::monitor::TimerStatus;
use broomie_i18n::tr;
use rune::{Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch};

use crate::components::inspector::{bento_card, kv_row, neutral_badge, status_pill};
use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

use super::optimize::{
    format_hygiene_timestamp, hygiene_cadence_label, hygiene_category_toggles,
    hygiene_display_desc, hygiene_display_title, hygiene_step_label,
};

fn weekday_label(lang: broomie_core::Language, iso_weekday: u8) -> &'static str {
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

fn timing_summary(lang: broomie_core::Language, prof: &HygieneProfile) -> String {
    match prof.normalized_run_hour() {
        Some(hour) if prof.interval_hours >= 168 => {
            let day = weekday_label(
                lang,
                prof.normalized_run_weekday()
                    .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY),
            );
            format!("{day} {hour:02}:00")
        }
        Some(hour) if prof.interval_hours == 72 => format!("3d {hour:02}:00"),
        Some(hour) => format!("{hour:02}:00"),
        None => format!("{}h", prof.interval_hours.max(1)),
    }
}

fn timer_status_badge(
    theme: &BroomieTheme,
    lang: broomie_core::Language,
    prof: &HygieneProfile,
    timer: Option<&TimerStatus>,
) -> rune::El {
    let k = &theme.kit;
    if let Some(t) = timer
        && t.installed
    {
        status_pill(
            theme,
            format!("{} • {}", t.backend, tr(lang, "hygiene.schedule_active")),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
    } else if prof.enabled {
        status_pill(
            theme,
            tr(lang, "hygiene.drift_not_installed"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        )
    } else {
        neutral_badge(theme, tr(lang, "hygiene.schedule_inactive"))
    }
}

/// Renders the dedicated top-level Master-Detail Cleanup Schedules view.
pub fn render<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> rune::El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let profiles = state.ensured_hygiene_profiles();
    let selected_prof = profiles
        .iter()
        .find(|p| p.name == state.schedules_selected_profile)
        .or_else(|| profiles.first());

    // Left column: Profile selector + inline auto-saving Smart Care Rules
    let mut profile_list = col()
        .key("schedules-profile-list")
        .w_full()
        .min_w(0.0)
        .gap(6.0);
    for prof in &profiles {
        let is_selected = selected_prof.is_some_and(|s| s.name == prof.name);
        let timer = state.hygiene_timers.get(&prof.name);
        let pname = prof.name.clone();
        let dot_color = if timer.is_some_and(|t| t.installed) {
            k.c.success.fg
        } else if prof.enabled {
            k.c.warning.fg
        } else {
            k.c.text_muted
        };
        let row_bg = if is_selected {
            k.c.info.bg
        } else {
            k.c.surface_base
        };
        let row_border = if is_selected {
            k.c.info.border
        } else {
            k.c.border_base
        };
        let btn_label = format!(
            "{}  ·  {}",
            hygiene_display_title(lang, &prof.name),
            timing_summary(lang, prof)
        );
        let item_el = row()
            .key(format!("schedules-profile-item-{}", prof.name))
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(6.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(row_bg)
            .border(1.0, row_border)
            .child(
                text(if timer.is_some_and(|t| t.installed) {
                    "●"
                } else if prof.enabled {
                    "!"
                } else {
                    "○"
                })
                .font(k.ty.small_medium)
                .color(dot_color),
            )
            .child(
                Button::new(btn_label)
                    .variant(if is_selected {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectScheduleProfile(pname.clone()));
                    })
                    .build(k)
                    .key(format!("schedules-select-{}", prof.name)),
            );
        profile_list = profile_list.child(item_el);
    }

    let profiles_card = bento_card(
        theme,
        "schedules-profiles-card",
        tr(lang, "hygiene.profiles_label"),
        Some(tr(lang, "hygiene.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![],
        profile_list,
    );

    // Inline auto-saving Smart Care deferral rules
    let sched = &state.settings_draft.smart_care_schedule;
    let quiet_presets: [(&str, Option<u8>, Option<u8>); 4] = [
        (tr(lang, "settings.quiet_hours_off"), None, None),
        ("22:00–07:00", Some(22), Some(7)),
        ("23:00–08:00", Some(23), Some(8)),
        ("00:00–06:00", Some(0), Some(6)),
    ];
    let mut quiet_btns = row().w_full().min_w(0.0).gap(4.0).center_y().flex_wrap();
    for (idx, (lbl, qs, qe)) in quiet_presets.into_iter().enumerate() {
        let active = sched.quiet_hours_start == qs && sched.quiet_hours_end == qe;
        quiet_btns = quiet_btns.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSmartCareQuietHours { start: qs, end: qe },
                    );
                    dispatch(s, tx, GuiAction::SaveSmartCareRulesNow);
                })
                .build(k)
                .key(format!("schedules-quiet-hours-{idx}")),
        );
    }

    let mut threshold_btns = row().w_full().min_w(0.0).gap(4.0).center_y().flex_wrap();
    for &pct in &[0u8, 5, 10, 15, 20] {
        threshold_btns = threshold_btns.child(
            Button::new(if pct == 0 {
                tr(lang, "settings.quiet_hours_off").to_string()
            } else {
                format!("{pct}%")
            })
            .variant(if sched.low_disk_alert_free_percent == pct {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetSmartCareLowDiskThreshold(pct));
                dispatch(s, tx, GuiAction::SaveSmartCareRulesNow);
            })
            .build(k)
            .key(format!("schedules-low-disk-{pct}")),
        );
    }

    let rules_body = col()
        .key("schedules-smart-care-row")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "smart_care.defer_battery"))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(sched.defer_on_battery)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleSmartCareDeferBattery);
                            dispatch(s, tx, GuiAction::SaveSmartCareRulesNow);
                        })
                        .build(k)
                        .label(tr(lang, "smart_care.defer_battery"))
                        .key("schedules-defer-battery"),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "smart_care.defer_active_agents"))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(sched.defer_when_agents_active)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleSmartCareDeferActiveAgents);
                            dispatch(s, tx, GuiAction::SaveSmartCareRulesNow);
                        })
                        .build(k)
                        .label(tr(lang, "smart_care.defer_active_agents"))
                        .key("schedules-defer-agents"),
                ),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(tr(lang, "smart_care.defer_quiet_hours"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(quiet_btns),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(tr(lang, "smart_care.low_disk_alert"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(threshold_btns),
        );

    let smart_care_card = bento_card(
        theme,
        "schedules-smart-care-card",
        tr(lang, "hygiene.smart_care_rules"),
        Some(tr(lang, "smart_care.context_deferred").to_string()),
        Some(k.c.info.fg),
        None,
        vec![],
        rules_body,
    );

    let left_col = col()
        .grow(1.0)
        .shrink()
        .min_w(260.0)
        .gap(12.0)
        .child(profiles_card)
        .child(smart_care_card);

    // Right column: Unified single-switch detail form for selected profile
    let detail_card = if let Some(prof) = selected_prof {
        render_profile_detail(state, theme, prof, dispatch)
    } else {
        bento_card(
            theme,
            "schedules-detail-empty",
            tr(lang, "nav.section.schedules"),
            None,
            None,
            None,
            vec![],
            text(tr(lang, "hygiene.not_scheduled"))
                .font(k.ty.body)
                .color(k.c.text_muted),
        )
    };

    let right_col = col().grow(1.6).shrink().min_w(300.0).child(detail_card);

    let split = row()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .flex_wrap()
        .child(left_col)
        .child(right_col);

    col()
        .key("view-schedules")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(split)
}

fn render_profile_detail<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    profile: &HygieneProfile,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> rune::El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let timer = state.hygiene_timers.get(&profile.name);
    let timer_installed = timer.is_some_and(|t| t.installed);
    let interval = profile.interval_hours.max(1);
    let run_hour = profile.normalized_run_hour();
    let run_weekday = profile.normalized_run_weekday();

    let pname_sw = profile.name.clone();
    let stale_sw = profile.stale_days;
    let master_switch = Switch::new(timer_installed)
        .label(tr(
            lang,
            if timer_installed {
                "hygiene.schedule_active"
            } else if profile.enabled {
                "hygiene.drift_not_installed"
            } else {
                "hygiene.schedule_inactive"
            },
        ))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SetHygieneSchedule {
                    profile_name: pname_sw.clone(),
                    enabled: !timer_installed,
                    interval_hours: interval,
                    stale_days: stale_sw,
                    run_hour,
                    run_weekday,
                },
            );
        })
        .build(k)
        .key("schedules-detail-switch");

    // Status + delete mode pills
    let mode_pill = if profile.uses_permanent_delete() {
        status_pill(
            theme,
            tr(lang, "hygiene.permanent_delete_badge"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        )
    } else {
        neutral_badge(theme, tr(lang, "hygiene.delete_mode_trash"))
    };
    let status_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(timer_status_badge(theme, lang, profile, timer))
        .child(mode_pill);

    // Metadata (Last Run / Next Run / Last Deferred)
    let last_ts = timer.and_then(|t| t.last_run_at.as_deref()).or_else(|| {
        state
            .hygiene_last_runs
            .get(&profile.name)
            .map(String::as_str)
    });
    let next_ts = timer
        .filter(|t| t.installed)
        .and_then(|t| t.next_run_at.as_deref());
    let mut meta_col = col()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(kv_row(
            theme,
            tr(lang, "hygiene.last_run"),
            format_hygiene_timestamp(last_ts, tr(lang, "hygiene.never_run")),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "hygiene.next_run"),
            format_hygiene_timestamp(next_ts, tr(lang, "hygiene.not_scheduled")),
            false,
        ));
    if let Some(reason) = timer.and_then(|t| t.last_deferred_reason.as_deref()) {
        let def_ts = timer.and_then(|t| t.last_deferred_at.as_deref());
        let when = format_hygiene_timestamp(def_ts, "");
        let val = if when.is_empty() {
            reason.to_string()
        } else {
            format!("{when} — {reason}")
        };
        meta_col = meta_col.child(
            text(format!("{}: {val}", tr(lang, "hygiene.last_deferred")))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // Cadence selector (unified 24h / 72h / 168h)
    let mut cadence_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{}:", tr(lang, "hygiene.cadence_label")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &hours in &broomie_core::HYGIENE_CADENCE_HOURS {
        let pname = profile.name.clone();
        let next_wd = if hours >= 168 && run_hour.is_some() && run_weekday.is_none() {
            Some(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY)
        } else {
            run_weekday
        };
        cadence_row = cadence_row.child(
            Button::new(hygiene_cadence_label(lang, hours))
                .variant(if interval == hours {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetHygieneScheduleTiming {
                            profile_name: pname.clone(),
                            interval_hours: hours,
                            run_hour,
                            run_weekday: next_wd,
                        },
                    );
                })
                .build(k)
                .key(format!("schedules-cadence-{hours}")),
        );
    }

    // Timing mode: Fixed time vs Relative interval
    let is_fixed = run_hour.is_some();
    let pname_fixed = profile.name.clone();
    let pname_rel = profile.name.clone();
    let timing_mode_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{}:", tr(lang, "hygiene.timing_mode")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new(tr(lang, "hygiene.timing_fixed"))
                .variant(if is_fixed {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetHygieneScheduleTiming {
                            profile_name: pname_fixed.clone(),
                            interval_hours: interval,
                            run_hour: Some(
                                run_hour.unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_HOUR),
                            ),
                            run_weekday: if interval >= 168 {
                                Some(
                                    run_weekday
                                        .unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY),
                                )
                            } else {
                                None
                            },
                        },
                    );
                })
                .build(k)
                .key("schedules-mode-fixed"),
        )
        .child(
            Button::new(tr(lang, "hygiene.timing_interval"))
                .variant(if !is_fixed {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetHygieneScheduleTiming {
                            profile_name: pname_rel.clone(),
                            interval_hours: interval,
                            run_hour: None,
                            run_weekday: None,
                        },
                    );
                })
                .build(k)
                .key("schedules-mode-interval"),
        );

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(status_row)
        .child(meta_col)
        .child(cadence_row)
        .child(timing_mode_row);

    // Fixed hour & optional weekday pickers
    if let Some(hour) = run_hour {
        let mut hour_row = row()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .center_y()
            .flex_wrap()
            .child(
                text(format!("{}:", tr(lang, "hygiene.run_hour_label")))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        let pname_minus = profile.name.clone();
        let pname_plus = profile.name.clone();
        let prev_h = (i32::from(hour) - 1).rem_euclid(24) as u8;
        let next_h = (i32::from(hour) + 1).rem_euclid(24) as u8;
        hour_row = hour_row
            .child(
                Button::new("−")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetHygieneScheduleTiming {
                                profile_name: pname_minus.clone(),
                                interval_hours: interval,
                                run_hour: Some(prev_h),
                                run_weekday,
                            },
                        );
                    })
                    .build(k),
            )
            .child(
                text(format!("{hour:02}:00"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            )
            .child(
                Button::new("+")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetHygieneScheduleTiming {
                                profile_name: pname_plus.clone(),
                                interval_hours: interval,
                                run_hour: Some(next_h),
                                run_weekday,
                            },
                        );
                    })
                    .build(k),
            );
        for &preset in &[0u8, 3, 6, 12, 18, 22] {
            let pname_p = profile.name.clone();
            hour_row = hour_row.child(
                Button::new(format!("{preset:02}:00"))
                    .variant(if hour == preset {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetHygieneScheduleTiming {
                                profile_name: pname_p.clone(),
                                interval_hours: interval,
                                run_hour: Some(preset),
                                run_weekday,
                            },
                        );
                    })
                    .build(k),
            );
        }
        body = body.child(hour_row);

        if interval >= 168 {
            let current_wd = run_weekday.unwrap_or(broomie_core::HYGIENE_DEFAULT_RUN_WEEKDAY);
            let mut wd_row = row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(format!("{}:", tr(lang, "hygiene.run_weekday_label")))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                );
            for wd in 1u8..=7 {
                let pname_w = profile.name.clone();
                wd_row = wd_row.child(
                    Button::new(weekday_label(lang, wd))
                        .variant(if current_wd == wd {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetHygieneScheduleTiming {
                                    profile_name: pname_w.clone(),
                                    interval_hours: interval,
                                    run_hour: Some(hour),
                                    run_weekday: Some(wd),
                                },
                            );
                        })
                        .build(k),
                );
            }
            body = body.child(wd_row);
        }
    }

    // Stale Age (shown on both Dev Cache Sweep and Weekly Dev)
    if profile.supports_stale_days() {
        let stale_days = profile.effective_stale_days(state.config.idle_days);
        let mut stale_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(format!("{}:", tr(lang, "hygiene.stale_days_label")))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        for &days in &[3u64, 7, 14] {
            let pname_st = profile.name.clone();
            stale_row = stale_row.child(
                Button::new(format!("{days}d"))
                    .variant(if stale_days == days {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetHygieneStaleDays {
                                profile_name: pname_st.clone(),
                                stale_days: days,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("schedules-stale-{days}")),
            );
        }
        body = body.child(stale_row);
    }

    // Safe-only categories
    body = body.child(hygiene_category_toggles(profile, theme, lang, dispatch));
    body = body.child(
        text(tr(lang, "hygiene.safe_only_note"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
    );
    if profile.uses_permanent_delete() {
        body = body.child(
            text(tr(lang, "hygiene.permanent_delete_note"))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // Collapsible technical details & dev-cache-sweep steps
    let expand_lbl = if state.schedules_tech_expanded {
        format!("▾ {}", tr(lang, "hygiene.tech_details"))
    } else {
        format!("▸ {}", tr(lang, "hygiene.tech_details"))
    };
    body = body.child(
        Button::new(expand_lbl)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSchedulesTechDetails);
            })
            .build(k)
            .key("schedules-tech-toggle"),
    );
    if state.schedules_tech_expanded {
        let mut tech_col = col()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .px(10.0)
            .py(8.0)
            .radius(k.radius.sm)
            .fill(k.c.surface_base)
            .border(1.0, k.c.border_base);
        if let Some(t) = timer {
            tech_col = tech_col.child(
                text(&t.detail)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
            if let Some(unit_path) = t.unit_path.as_ref() {
                tech_col = tech_col.child(kv_row(
                    theme,
                    "Unit / Plist",
                    unit_path.display().to_string(),
                    true,
                ));
            }
        }
        if profile.is_dev_cache_sweep() {
            let step_rows: Vec<(String, Option<bool>)> = if state.dev_sweep_steps.is_empty() {
                [
                    "mise_prune",
                    "go_clean_cache",
                    "zig_moon_caches",
                    "agent_scratch_and_global",
                ]
                .into_iter()
                .map(|id| (id.to_string(), None))
                .collect()
            } else {
                state
                    .dev_sweep_steps
                    .iter()
                    .map(|s| {
                        (
                            s.id.clone(),
                            s.tool_program.as_ref().map(|_| s.tool_available),
                        )
                    })
                    .collect()
            };
            tech_col = tech_col.child(
                text(format!("{}:", tr(lang, "hygiene.included_steps")))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (step_id, tool_ready) in step_rows {
                let mut srow = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format!("• {}", hygiene_step_label(lang, &step_id)))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    );
                if let Some(ready) = tool_ready {
                    srow = srow.child(if ready {
                        status_pill(
                            theme,
                            tr(lang, "hygiene.tool_ready"),
                            k.c.success.fg,
                            k.c.success.bg,
                            k.c.success.border,
                        )
                    } else {
                        neutral_badge(theme, tr(lang, "hygiene.tool_skipped"))
                    });
                }
                tech_col = tech_col.child(srow);
            }
        }
        body = body.child(tech_col);
    }

    // Action footer
    let pname_dry = profile.name.clone();
    let pname_run = profile.name.clone();
    let footer = row()
        .w_full()
        .min_w(0.0)
        .pt(4.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(spacer())
        .child(
            Button::new(tr(lang, "hygiene.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: pname_dry.clone(),
                            dry_run: true,
                        },
                    );
                })
                .build(k)
                .key("schedules-dry-run-btn"),
        )
        .child(
            Button::new(tr(lang, "hygiene.run_now"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: pname_run.clone(),
                            dry_run: false,
                        },
                    );
                })
                .build(k)
                .key("schedules-run-now-btn"),
        );
    body = body.child(el().w_full().min_w(0.0).child(footer));

    bento_card(
        theme,
        "schedules-detail-card",
        hygiene_display_title(lang, &profile.name),
        Some(hygiene_display_desc(lang, profile)),
        Some(if timer_installed {
            k.c.success.fg
        } else if profile.enabled {
            k.c.warning.fg
        } else {
            k.c.border_base
        }),
        None,
        vec![master_switch],
        body,
    )
}
