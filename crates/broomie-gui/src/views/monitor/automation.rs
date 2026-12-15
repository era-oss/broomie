use super::*;

fn format_boot_ms(lang: Language, ms: u64) -> String {
    if ms >= 1000 {
        tr_fmt(
            lang,
            "gui_m.monitor.boot_sec_ms",
            &[
                ("sec", &format_decimal(lang, ms as f64 / 1000.0, 2)),
                ("ms", &format_number(lang, ms)),
            ],
        )
    } else {
        format!("{} ms", format_number(lang, ms))
    }
}

pub(super) fn render_boot_profile_section<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    report: Option<&BootProfileReport>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshBootProfile);
        })
        .build(k)
        .key("monitor-boot-refresh-btn");

    let mut body = col().w_full().gap(8.0);
    if let Some(rep) = report
        && (rep.total_boot_ms > 0 || !rep.phases.is_empty() || !rep.slowest_services.is_empty())
    {
        let mut summary_row = row().w_full().gap(8.0).flex_wrap().center_y().child(
            neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "telemetry.boot.total"),
                    format_boot_ms(lang, rep.total_boot_ms)
                ),
            )
            .key("monitor-boot-total-badge"),
        );
        if let Some(fw) = rep.firmware_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_firmware",
                    &[("dur", &format_boot_ms(lang, fw))],
                ),
            ));
        }
        if let Some(ld) = rep.loader_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_loader",
                    &[("dur", &format_boot_ms(lang, ld))],
                ),
            ));
        }
        if let Some(kn) = rep.kernel_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_kernel",
                    &[("dur", &format_boot_ms(lang, kn))],
                ),
            ));
        }
        if let Some(us) = rep.userspace_ms {
            summary_row = summary_row.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.monitor.boot_userspace",
                    &[("dur", &format_boot_ms(lang, us))],
                ),
            ));
        }
        body = body.child(summary_row);

        let total_ms = rep.total_boot_ms.max(1) as f32;
        for (idx, span) in rep.phases.iter().enumerate() {
            let start_frac = (span.start_ms as f32 / total_ms).clamp(0.0, 0.96);
            let dur_frac = (span.duration_ms as f32 / total_ms).clamp(0.02, 1.0 - start_frac);
            let tail_frac = (1.0 - start_frac - dur_frac).max(0.0);
            let bar_color = match span.kind {
                BootPhaseKind::Firmware | BootPhaseKind::Bootloader => k.c.info.fg,
                BootPhaseKind::Kernel | BootPhaseKind::Initrd => k.c.warning.fg,
                BootPhaseKind::Userspace | BootPhaseKind::Graphical => k.c.success.fg,
                BootPhaseKind::Service if span.is_critical_path => k.c.danger.fg,
                BootPhaseKind::Service | BootPhaseKind::Other => theme.chart_palette[0],
            };
            let mut gantt_track = row().w_full().h(12.0).radius(3.0).fill(k.c.layer_03);
            if start_frac > 0.005 {
                gantt_track = gantt_track.child(el().grow(start_frac).h(12.0));
            }
            gantt_track = gantt_track.child(
                el().key(format!("boot-gantt-bar-{idx}"))
                    .grow(dur_frac)
                    .h(12.0)
                    .radius(3.0)
                    .fill(bar_color),
            );
            if tail_frac > 0.005 {
                gantt_track = gantt_track.child(el().grow(tail_frac).h(12.0));
            }
            body = body.child(
                col()
                    .key(format!("boot-gantt-phase-{idx}"))
                    .w_full()
                    .padding(6.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(&span.name)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base),
                            )
                            .child(neutral_badge(
                                theme,
                                format_boot_phase_kind(span.kind, lang),
                            ))
                            .child(spacer())
                            .child(
                                text(format!(
                                    "+{} • {}",
                                    format_boot_ms(lang, span.start_ms),
                                    format_boot_ms(lang, span.duration_ms)
                                ))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                            ),
                    )
                    .child(gantt_track),
            );
        }

        if !rep.slowest_services.is_empty() {
            let mut svc_col = col().key("monitor-boot-slowest").w_full().gap(4.0).child(
                text(tr(lang, "telemetry.boot.slowest"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
            for (si, svc) in rep.slowest_services.iter().take(10).enumerate() {
                svc_col = svc_col.child(
                    row()
                        .key(format!("boot-slowest-svc-{si}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(text(&svc.name).font(k.ty.mono).color(k.c.text_base))
                        .child(spacer())
                        .child(
                            text(format_boot_ms(lang, svc.duration_ms))
                                .font(k.ty.mono)
                                .color(if svc.is_critical_path {
                                    k.c.danger.fg
                                } else {
                                    k.c.text_muted
                                }),
                        ),
                );
            }
            body = body.child(svc_col);
        }
    } else {
        body = body.child(empty_state(
            theme,
            "monitor-boot-empty",
            tr(lang, "telemetry.boot.title"),
            tr(lang, "telemetry.boot.empty"),
        ));
    }

    section_card(
        theme,
        "monitor-boot-section",
        tr(lang, "telemetry.boot.title"),
        None,
        Some(k.c.success.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(super) fn render_file_locksmith_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let query_bar = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            el().grow(1.0).min_w(200.0).child(
                TextInput::new(&state.v13_edits.file_lock_path)
                    .placeholder(tr(lang, "locks.path_placeholder"))
                    .label(tr(lang, "locks.path_placeholder"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.file_lock_path)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v13_edits.file_lock_path.text.clone();
                        dispatch(s, tx, GuiAction::SetFileLockInspectPath(val));
                    })
                    .build(k)
                    .key("monitor-locksmith-path-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "locks.inspect_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let raw = s.gui().file_lock_inspect_path.trim().to_string();
                    if !raw.is_empty() {
                        dispatch(s, tx, GuiAction::InspectFileLocks(vec![PathBuf::from(raw)]));
                    }
                })
                .build(k)
                .key("monitor-locksmith-inspect-btn"),
        );

    let mut body = col().w_full().gap(8.0).child(query_bar);
    if let Some(rep) = &state.file_lock_report {
        body = body.child(row().w_full().gap(8.0).center_y().child(neutral_badge(
            theme,
            tr(
                lang,
                if rep.used_helper {
                    "locks.badge_helper"
                } else {
                    "locks.badge_userspace"
                },
            ),
        )));
        if rep.partial_permission_warning.is_some() {
            body = body.child(callout_banner(
                theme,
                "monitor-locksmith-perm-warn",
                tr(lang, "locks.title"),
                tr(lang, "locks.partial_permission_warn"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }
        if rep.holders.is_empty() {
            body = body.child(
                text(tr(lang, "locks.no_locks_found"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (i, h) in rep.holders.iter().take(40).enumerate() {
                body = body.child(
                    row()
                        .key(format!("lock-holder-{i}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, format!("PID {}", h.pid)))
                        .child(
                            text(&h.process_name)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(theme, &h.fd_or_handle))
                        .child(neutral_badge(theme, &h.access_mode))
                        .child(
                            text(h.matched_path.display().to_string())
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0),
                        ),
                );
            }
        }
    }

    section_card(
        theme,
        "monitor-locksmith-card",
        tr(lang, "locks.title"),
        Some(tr(lang, "locks.subtitle").to_string()),
        Some(k.c.warning.fg),
        None,
        vec![],
        body,
    )
}

pub(super) fn render_app_sleep_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshAppSleepStates);
        })
        .build(k)
        .key("monitor-app-sleep-refresh");

    let mut body = col().w_full().gap(6.0);
    if state.app_sleep_states.is_empty() {
        body = body.child(
            text(tr(lang, "sleep.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, rec) in state.app_sleep_states.iter().enumerate() {
            let is_sleeping = rec.state == "sleeping";
            let status_txt = tr(
                lang,
                if is_sleeping {
                    "sleep.status_sleeping"
                } else {
                    "sleep.status_awake"
                },
            );
            let app_id = rec.app_id.clone();
            let mut r = row()
                .key(format!("app-sleep-row-{i}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(
                    text(&rec.display_name)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .grow(1.0),
                )
                .child(neutral_badge(theme, status_txt))
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "sleep.ram_reclaimed",
                        &[(
                            "bytes",
                            &format_bytes_localized(lang, rec.estimated_ram_bytes),
                        )],
                    ),
                ));
            if is_sleeping {
                r = r.child(
                    Button::new(tr(lang, "sleep.wake_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::WakeApp(app_id.clone()));
                        })
                        .build(k)
                        .key(format!("app-sleep-wake-{i}")),
                );
            }
            body = body.child(r);
        }
    }

    section_card(
        theme,
        "monitor-app-sleep-card",
        tr(lang, "sleep.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

pub(super) fn render_triggers_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let eval_btn = Button::new(tr(lang, "triggers.evaluate_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::EvaluateTriggersNow);
        })
        .build(k)
        .key("triggers-eval-btn");

    let mut body = col().w_full().gap(8.0);
    for (i, alert) in state.trigger_alerts.iter().rev().take(5).enumerate() {
        let metric_lbl = format_trigger_metric_label(lang, alert.metric.as_str());
        body = body.child(callout_banner(
            theme,
            &format!("trigger-alert-{i}"),
            tr(lang, "triggers.title"),
            tr_fmt(
                lang,
                "triggers.alert_banner",
                &[
                    ("name", &alert.rule_name),
                    ("metric", &metric_lbl),
                    ("value", &format!("{:.1}", alert.observed_value)),
                ],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if state.triggers_modal_open {
        let metric_labels = [
            tr(lang, "triggers.metric_cpu_percent"),
            tr(lang, "triggers.metric_ram_percent"),
            tr(lang, "triggers.metric_swap_percent"),
            tr(lang, "triggers.metric_disk_free_gib"),
            tr(lang, "gui_m.triggers.metric_disk_days_remaining"),
            tr(lang, "triggers.metric_nvme_temp_c"),
        ];
        let metrics = [
            TriggerMetric::CpuPercent,
            TriggerMetric::RamPercent,
            TriggerMetric::SwapPercent,
            TriggerMetric::DiskFreeGib,
            TriggerMetric::DiskDaysRemaining,
            TriggerMetric::NvmeTempCelsius,
        ];
        let metric_idx = metrics
            .iter()
            .position(|&m| m == state.trigger_draft.metric);
        let cmp_labels = [
            tr(lang, "triggers.comparator_gt"),
            tr(lang, "triggers.comparator_gte"),
            tr(lang, "triggers.comparator_lt"),
            tr(lang, "triggers.comparator_lte"),
        ];
        let cmps = [
            TriggerComparator::Gt,
            TriggerComparator::Gte,
            TriggerComparator::Lt,
            TriggerComparator::Lte,
        ];
        let cmp_idx = cmps
            .iter()
            .position(|&c| c == state.trigger_draft.comparator);
        let act_labels = [
            tr(lang, "triggers.action_os_notification"),
            tr(lang, "triggers.action_dry_run_clean"),
            tr(lang, "triggers.action_probalance_restrain"),
            tr(lang, "triggers.action_hook"),
        ];
        let acts = [
            TriggerActionKind::OsNotification,
            TriggerActionKind::DryRunCleanPreview,
            TriggerActionKind::ProBalanceRestrain,
            TriggerActionKind::Hook,
        ];
        let act_idx = acts
            .iter()
            .position(|&a| a == state.trigger_draft.action_kind);

        body = body.child(
            col()
                .key("triggers-builder")
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            el().w(180.0).child(
                                TextInput::new(&state.v13_edits.trigger_name)
                                    .placeholder(tr(lang, "triggers.rule_name"))
                                    .label(tr(lang, "triggers.rule_name"))
                                    .width(None)
                                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_name)
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_name.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftName(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-name"),
                            ),
                        )
                        .child(
                            el().w(90.0).child(
                                TextInput::new(&state.v13_edits.trigger_threshold)
                                    .placeholder(tr(lang, "triggers.threshold_label"))
                                    .label(tr(lang, "triggers.threshold_label"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_threshold
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_threshold.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftThreshold(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-threshold"),
                            ),
                        )
                        .child(
                            el().w(90.0).child(
                                TextInput::new(&state.v13_edits.trigger_sustained)
                                    .placeholder(tr(lang, "triggers.sustained_secs"))
                                    .label(tr(lang, "triggers.sustained_secs"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_sustained
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_sustained.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftSustainedSecs(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-sustained"),
                            ),
                        )
                        .child(
                            el().w(95.0).child(
                                TextInput::new(&state.v13_edits.trigger_cooldown)
                                    .placeholder(tr(lang, "triggers.cooldown_secs"))
                                    .label(tr(lang, "triggers.cooldown_secs"))
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v13_edits.trigger_cooldown
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_cooldown.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftCooldownSecs(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-cooldown"),
                            ),
                        )
                        .child(
                            el().w(180.0).child(
                                TextInput::new(&state.v13_edits.trigger_target)
                                    .placeholder(tr(lang, "triggers.action_target"))
                                    .label(tr(lang, "triggers.action_target"))
                                    .width(None)
                                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_target)
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v13_edits.trigger_target.text.clone();
                                        dispatch(s, tx, GuiAction::SetTriggerDraftActionTarget(v));
                                    })
                                    .build(k)
                                    .key("trigger-draft-target"),
                            ),
                        )
                        .child(
                            Button::new(tr(lang, "triggers.save_btn"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SaveTriggerRuleDraft);
                                })
                                .build(k)
                                .key("trigger-save-rule-btn"),
                        ),
                )
                .child(
                    SegmentedControl::new(&metric_labels, metric_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&m) = metrics.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftMetric(m));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-metric"),
                )
                .child(
                    SegmentedControl::new(&cmp_labels, cmp_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&c) = cmps.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftComparator(c));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-cmp"),
                )
                .child(
                    SegmentedControl::new(&act_labels, act_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&a) = acts.get(idx) {
                                dispatch(s, tx, GuiAction::SetTriggerDraftActionKind(a));
                            }
                        })
                        .build(k)
                        .key("trigger-draft-action"),
                )
                .child(
                    text(tr(lang, "triggers.hook_allowlist_note"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );

        if state.trigger_rules.is_empty() {
            body = body.child(
                text(tr(lang, "triggers.empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (i, r) in state.trigger_rules.iter().enumerate() {
                let id = r.id.clone();
                let metric_lbl = format_trigger_metric_label(lang, &r.metric);
                body = body.child(
                    row()
                        .key(format!("trigger-rule-{i}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(text(&r.name).font(k.ty.small_medium).color(k.c.text_base))
                        .child(neutral_badge(
                            theme,
                            format!("{metric_lbl} {} {}", r.comparator, r.threshold_value),
                        ))
                        .child(neutral_badge(theme, &r.action_kind))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "triggers.delete_btn"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DeleteTriggerRule(id.clone()));
                                })
                                .build(k)
                                .key(format!("trigger-delete-{i}")),
                        ),
                );
            }
        }
    }

    section_card(
        theme,
        "monitor-triggers-card",
        tr(lang, "triggers.title"),
        Some(tr(lang, "triggers.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![eval_btn],
        body,
    )
}

pub(super) fn render_prometheus_metrics_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut body = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                text(tr(lang, "prometheus.bind_label"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                el().w(180.0).child(
                    TextInput::new(&state.v14_edits.prometheus_bind)
                        .placeholder("127.0.0.1:9100")
                        .label("Prometheus bind address")
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.prometheus_bind)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.prometheus_bind.text.clone();
                            dispatch(s, tx, GuiAction::SetPrometheusBindDraft(val));
                        })
                        .build(k)
                        .key("monitor-prometheus-bind-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "settings.save"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyPrometheusBindSetting);
                    })
                    .build(k)
                    .key("monitor-prometheus-apply-btn"),
            )
            .child(
                Button::new(tr(lang, "prometheus.preview_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RenderPrometheusMetrics);
                    })
                    .build(k)
                    .key("monitor-prometheus-preview-btn"),
            ),
    );

    if let Some(metrics_text) = &state.prometheus_metrics_text {
        let snippet: String = metrics_text.lines().take(12).collect::<Vec<_>>().join("\n");
        body = body.child(
            el().key("monitor-prometheus-preview-box")
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(snippet)
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    section_card(
        theme,
        "monitor-prometheus-card",
        tr(lang, "prometheus.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
