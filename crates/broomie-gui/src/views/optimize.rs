//! Optimize & Utilities view: System Optimizations (23 rules), Auto-Hygiene Profiles,
//! System Doctor, and macOS Touch ID + Universal App Binary Slimmer.

use broomie_core::platform::{OsKind, StandardPaths};
use broomie_core::{
    OptimizationAction, OptimizationCategory, OptimizationOutcome, OptimizationSeverity,
};
use broomie_i18n::tr;
use rune::{Cx, El, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, SegmentedControl, SplitPane, Switch, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, empty_state, kv_row, neutral_badge, section_card, status_pill,
};
use crate::state::{
    FolderPickTarget, GuiAction, GuiState, OptimizeSubView, format_bytes, format_cleaner_category,
    format_optimization_category, format_optimization_outcome, format_optimization_risk, format_os,
    format_privilege_level,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const ALL_OPT_CATEGORIES: [OptimizationCategory; 7] = [
    OptimizationCategory::Storage,
    OptimizationCategory::Filesystem,
    OptimizationCategory::Virtualization,
    OptimizationCategory::System,
    OptimizationCategory::Memory,
    OptimizationCategory::Container,
    OptimizationCategory::Developer,
];

const ALL_OPT_SEVERITIES: [OptimizationSeverity; 3] = [
    OptimizationSeverity::Critical,
    OptimizationSeverity::Warning,
    OptimizationSeverity::Info,
];

fn format_opt_severity(severity: OptimizationSeverity) -> &'static str {
    match severity {
        OptimizationSeverity::Critical => "Critical",
        OptimizationSeverity::Warning => "Warning",
        OptimizationSeverity::Info => "Info",
    }
}

fn hygiene_display_title(lang: broomie_core::Language, profile_name: &str) -> String {
    match profile_name {
        "daily-safe" => tr(lang, "hygiene.profile_daily_safe").to_string(),
        "weekly-dev" => tr(lang, "hygiene.profile_weekly_dev").to_string(),
        "privacy-safe" => tr(lang, "hygiene.profile_privacy_safe").to_string(),
        _ => profile_name.to_string(),
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let sub_labels: Vec<&str> = OptimizeSubView::ALL
        .iter()
        .map(|s| tr(lang, s.i18n_key()))
        .collect();
    let sub_idx = OptimizeSubView::ALL
        .iter()
        .position(|&s| s == state.optimize_subview);

    let summary_text = state
        .optimizations
        .as_ref()
        .map(|r| {
            format!(
                "{} recommendation(s) across {} rules",
                r.recommendations.len(),
                r.scanned_rules
            )
        })
        .unwrap_or_else(|| "Not scanned yet".to_string());

    let top_bar = row()
        .key("opt-summary")
        .w_full()
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(
            SegmentedControl::new(&sub_labels, sub_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&sv) = OptimizeSubView::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetOptimizeSubView(sv));
                    }
                })
                .build(k)
                .key("opt-subview-tabs"),
        )
        .child(
            text(summary_text)
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k),
        );

    let body = match state.optimize_subview {
        OptimizeSubView::Rules => render_rules(state, theme, dispatch),
        OptimizeSubView::Hygiene => render_hygiene(state, theme, dispatch),
        OptimizeSubView::Utilities => render_utilities(state, theme, dispatch),
    };

    col()
        .key("view-optimize")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(top_bar)
        .child(body)
}

fn render_rules<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let recs = state.filtered_optimizations();

    // Category, Severity & Actionable-Only filter bar
    let mut cat_row = row()
        .key("opt-category-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.opt.filter_category")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new("All")
                .variant(if state.opt_category_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOptCategoryFilter(None));
                })
                .build(k),
        );
    for cat in ALL_OPT_CATEGORIES {
        let active = state.opt_category_filter == Some(cat);
        cat_row = cat_row.child(
            Button::new(format_optimization_category(cat))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOptCategoryFilter(Some(cat)));
                })
                .build(k),
        );
    }

    let mut sev_row = row()
        .key("opt-severity-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.opt.filter_severity")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new("All")
                .variant(if state.opt_severity_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOptSeverityFilter(None));
                })
                .build(k),
        );
    for sev in ALL_OPT_SEVERITIES {
        let active = state.opt_severity_filter == Some(sev);
        sev_row = sev_row.child(
            Button::new(format_opt_severity(sev))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOptSeverityFilter(Some(sev)));
                })
                .build(k),
        );
    }
    sev_row = sev_row.child(
        Checkbox::new(state.opt_actionable_only)
            .label(tr(lang, "gui.opt.filter_actionable"))
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleOptActionableOnly);
            })
            .build(k)
            .key("opt-actionable-only"),
    );

    let mut out = col()
        .w_full()
        .min_h(0.0)
        .gap(8.0)
        .child(cat_row)
        .child(sev_row);

    if let Some(res) = &state.last_opt_result {
        let role = match res.outcome {
            OptimizationOutcome::Applied | OptimizationOutcome::DryRun => k.c.success,
            OptimizationOutcome::Failed | OptimizationOutcome::Attention => k.c.danger,
            OptimizationOutcome::Skipped
            | OptimizationOutcome::Unavailable
            | OptimizationOutcome::Unchanged => k.c.info,
        };
        out = out.child(
            row()
                .key("opt-last-result")
                .role("status")
                .label(format!(
                    "{}: {} — {}",
                    format_optimization_outcome(res.outcome),
                    res.title,
                    res.detail
                ))
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(role.bg)
                .border(1.0, role.border)
                .child(status_pill(
                    theme,
                    if res.dry_run {
                        format!("{} (Dry-Run)", format_optimization_outcome(res.outcome))
                    } else {
                        format_optimization_outcome(res.outcome).to_string()
                    },
                    role.fg,
                    role.bg,
                    role.border,
                ))
                .child(text(&res.title).font(k.ty.ui_medium).color(k.c.text_base))
                .child(
                    text(&res.detail)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );
    }

    let mut list_inner = col().w_full().gap(6.0);
    if recs.is_empty() {
        list_inner = list_inner.child(empty_state(
            theme,
            "opt-empty",
            tr(lang, "gui.opt.tab_optimizations"),
            "No optimization recommendations match the current filter.",
        ));
    } else {
        for (idx, rec) in recs.iter().enumerate() {
            let id = rec.id.clone();
            let selected = state
                .selected_optimization()
                .is_some_and(|s| s.id == rec.id);
            let tag = match &rec.action {
                OptimizationAction::Advisory { .. } => "[Advisory]",
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                } => "[Admin]",
                OptimizationAction::Command {
                    requires_elevation: None,
                    ..
                } => "[Ready]",
            };
            let sev_color = theme.opt_severity_color(rec.severity);
            list_inner = list_inner.child(
                row()
                    .key(format!("opt-item-{idx}"))
                    .role("button")
                    .label(format!(
                        "{} {tag} ({})",
                        rec.title,
                        format_opt_severity(rec.severity)
                    ))
                    .w_full()
                    .padding(10.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
                    .border(
                        1.0,
                        if selected {
                            k.c.border_focus
                        } else {
                            k.c.border_muted
                        },
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectOptimization(id.clone()));
                    })
                    .child(status_pill(
                        theme,
                        format_opt_severity(rec.severity),
                        sev_color,
                        k.c.layer_02,
                        sev_color.alpha(0.45),
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&rec.title)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .wrap(),
                            )
                            .child(
                                text(format!(
                                    "{tag} • {} • {}",
                                    format_optimization_category(rec.category),
                                    format_optimization_risk(rec.risk)
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    ),
            );
        }
    }

    let list_col = col()
        .w_full()
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list_inner);

    let detail_inner = if let Some(rec) = state.selected_optimization() {
        let mut dcol = col()
            .key("opt-detail")
            .w_full()
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .child(neutral_badge(
                        theme,
                        format_optimization_category(rec.category),
                    ))
                    .child(neutral_badge(theme, format_optimization_risk(rec.risk)))
                    .child(neutral_badge(
                        theme,
                        if rec.reversible {
                            "Reversible"
                        } else {
                            "Not automatic"
                        },
                    )),
            )
            .child(col().key("opt-detail-root-cause").child(kv_row(
                theme,
                "Root Cause",
                &rec.summary.root_cause,
                false,
            )))
            .child(col().key("opt-detail-evidence").child(kv_row(
                theme,
                "Evidence",
                rec.summary.evidence.join("\n"),
                true,
            )))
            .child(col().key("opt-detail-why").child(kv_row(
                theme,
                "Why It Matters",
                &rec.summary.why_it_matters,
                false,
            )))
            .child(col().key("opt-detail-outcome").child(kv_row(
                theme,
                "Expected Outcome",
                &rec.summary.expected_outcome,
                false,
            )))
            .child(col().key("opt-detail-rollback").child(kv_row(
                theme,
                "Rollback",
                rec.summary.rollback_note.as_deref().unwrap_or("—"),
                false,
            )));

        match &rec.action {
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                let mut adv_col = col().key("opt-detail-advisory").w_full().gap(6.0);
                if let Some(hint) = docs_hint {
                    adv_col = adv_col.child(kv_row(theme, "Docs Hint", hint, false));
                }
                let steps = manual_steps.join("\n");
                adv_col = adv_col.child(copyable_command_box(
                    theme,
                    "opt-advisory-steps",
                    &steps,
                    "Advisory steps copied",
                    dispatch,
                ));
                dcol = dcol.child(adv_col);
            }
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                let cmd_str = if let Some(plan) = requires_elevation {
                    plan.command.clone()
                } else {
                    format!("{program} {}", args.join(" "))
                };
                let id_dry = rec.id.clone();
                let id_apply = rec.id.clone();
                dcol = dcol.child(copyable_command_box(
                    theme,
                    "opt-command-box",
                    &cmd_str,
                    "Optimization command copied",
                    dispatch,
                ));

                if state
                    .pending_opt_confirm
                    .as_ref()
                    .is_some_and(|p| p.id == rec.id)
                {
                    dcol = dcol.child(
                        row()
                            .key("opt-confirm-box")
                            .w_full()
                            .padding(10.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .fill(k.c.warning.bg)
                            .border(1.0, k.c.warning.border)
                            .child(
                                text("Review the command above, then confirm execution:")
                                    .font(k.ty.small_medium)
                                    .color(k.c.warning.fg)
                                    .grow(1.0),
                            )
                            .child(
                                Button::new("Confirm & Apply")
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::ConfirmPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-apply"),
                            )
                            .child(
                                Button::new(tr(lang, "modal.btn_cancel"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::CancelPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-cancel"),
                            ),
                    );
                } else {
                    dcol = dcol.child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .child(
                                Button::new(tr(lang, "gui.opt.dry_run"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::DryRunOptimization(id_dry.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("opt-dry-run-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "gui.opt.apply"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::RequestApplyOptimization(id_apply.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("opt-apply-btn"),
                            ),
                    );
                }
            }
        }

        section_card(
            theme,
            "opt-detail-card",
            &rec.title,
            Some(rec.summary.why_it_matters.clone()),
            Some(theme.opt_severity_color(rec.severity)),
            None,
            vec![],
            dcol,
        )
    } else {
        empty_state(
            theme,
            "opt-detail-empty",
            "Optimization Detail",
            "Select a recommendation on the left to review its root cause and rollback plan.",
        )
    };

    let detail = col()
        .w_full()
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(detail_inner);

    let split = SplitPane::horizontal(state.widgets.split_optimize_ratio, list_col, detail)
        .key("opt-split")
        .min_sizes(300.0, 280.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_optimize_ratio = r;
        })
        .build(k);

    out.child(split)
}

fn render_hygiene<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut hygiene_bar = row()
        .key("hygiene-save-bar")
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "hygiene.subtitle"))
                .font(k.ty.body)
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0),
        )
        .child(
            Button::new(tr(lang, "settings.save"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(!state.settings_dirty)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SaveSettings);
                })
                .build(k)
                .key("hygiene-save-btn"),
        )
        .child(
            Button::new(tr(lang, "settings.reset"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!state.settings_dirty)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetSettingsDraft);
                })
                .build(k)
                .key("hygiene-reset-btn"),
        );
    if state.settings_dirty {
        hygiene_bar = hygiene_bar.child(
            status_pill(
                theme,
                tr(lang, "settings.unsaved"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("hygiene-unsaved-badge"),
        );
    }
    let mut out = col().w_full().min_h(0.0).gap(10.0).child(hygiene_bar);

    for profile in &state.settings_draft.hygiene_profiles {
        let pname_toggle = profile.name.clone();
        let pname_dry = profile.name.clone();
        let pname_run = profile.name.clone();
        let pname_timer = profile.name.clone();
        let interval = profile.interval_hours;
        let timer = state.hygiene_timers.get(&profile.name);
        let timer_installed = timer.is_some_and(|t| t.installed);

        let mut cat_badges = row().w_full().gap(6.0).flex_wrap().center_y().child(
            text(format!("{}:", tr(lang, "hygiene.categories")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        for &cat in &profile.categories {
            cat_badges = cat_badges.child(neutral_badge(theme, format_cleaner_category(cat)));
        }
        if profile.dry_run_only {
            cat_badges = cat_badges.child(status_pill(
                theme,
                "Dry-Run Only",
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }

        let mut interval_row = row().w_full().gap(6.0).center_y().flex_wrap().child(
            text(format!("{}:", tr(lang, "hygiene.interval_hours")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
        for &hours in &[12u64, 24, 72, 168] {
            let pname_iv = profile.name.clone();
            interval_row = interval_row.child(
                Button::new(format!("{hours}h"))
                    .variant(if profile.interval_hours == hours {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetHygieneProfileInterval {
                                profile_name: pname_iv.clone(),
                                interval_hours: hours,
                            },
                        );
                    })
                    .build(k),
            );
        }

        let timer_badge = if let Some(t) = timer {
            let role = if t.installed { k.c.success } else { k.c.info };
            status_pill(
                theme,
                if t.installed {
                    format!("{} • Installed", t.backend)
                } else {
                    format!("{} • Off", t.backend)
                },
                role.fg,
                role.bg,
                role.border,
            )
        } else {
            neutral_badge(theme, "Not checked")
        };

        let mut body = col()
            .w_full()
            .gap(8.0)
            .child(cat_badges)
            .child(interval_row)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{}:", tr(lang, "hygiene.timer_status")))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(timer_badge)
                    .child(
                        text(
                            timer
                                .map(|t| t.detail.as_str())
                                .unwrap_or("No OS timer status fetched yet"),
                        )
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    ),
            );
        if let Some(unit_path) = timer.and_then(|t| t.unit_path.as_ref()) {
            body = body.child(kv_row(
                theme,
                "Unit / Plist",
                unit_path.display().to_string(),
                true,
            ));
        }

        out = out.child(section_card(
            theme,
            &format!("hygiene-card-{}", profile.name),
            hygiene_display_title(lang, &profile.name),
            Some(profile.description.clone()),
            Some(if profile.enabled {
                k.c.success.fg
            } else {
                k.c.border_base
            }),
            None,
            vec![
                Switch::new(profile.enabled)
                    .label(tr(lang, "hygiene.enabled"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ToggleHygieneProfileEnabled(pname_toggle.clone()),
                        );
                    })
                    .build(k),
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
                    .build(k),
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
                    .build(k),
                Button::new(if timer_installed {
                    tr(lang, "hygiene.uninstall_timer")
                } else {
                    tr(lang, "hygiene.install_timer")
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if timer_installed {
                        dispatch(s, tx, GuiAction::UninstallHygieneTimer(pname_timer.clone()));
                    } else {
                        dispatch(
                            s,
                            tx,
                            GuiAction::InstallHygieneTimer {
                                profile_name: pname_timer.clone(),
                                interval_hours: Some(interval),
                            },
                        );
                    }
                })
                .build(k),
            ],
            body,
        ));
    }

    out
}

fn render_utilities<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut out = col().w_full().min_h(0.0).gap(12.0);

    let toolchains_str = if state.profile.toolchains.is_empty() {
        "None".to_string()
    } else {
        state
            .profile
            .toolchains
            .iter()
            .map(|t| format!("{t:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let pkg_mgrs_str = if state.profile.package_managers.is_empty() {
        "None".to_string()
    } else {
        state
            .profile
            .package_managers
            .iter()
            .map(|p| format!("{p:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut doctor_col = col()
        .w_full()
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "doctor.platform"),
            format!("{} ({})", format_os(&state.profile.os), state.profile.arch),
            false,
        ))
        .child(kv_row(theme, "Hostname", &state.profile.hostname, true))
        .child(kv_row(
            theme,
            "Privilege",
            format_privilege_level(state.profile.privilege),
            false,
        ))
        .child(kv_row(
            theme,
            "Environment",
            format!(
                "Desktop: {} • WSL: {} • Container: {}",
                state.profile.desktop_env.as_deref().unwrap_or("—"),
                if state.profile.is_wsl { "yes" } else { "no" },
                if state.profile.is_container {
                    "yes"
                } else {
                    "no"
                }
            ),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "doctor.toolchains"),
            toolchains_str,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "doctor.pkg_mgrs"),
            pkg_mgrs_str,
            true,
        ));

    if let Ok(paths) = StandardPaths::resolve() {
        doctor_col = doctor_col
            .child(kv_row(
                theme,
                tr(lang, "doctor.config_path"),
                paths.broomie_config_path().display().to_string(),
                true,
            ))
            .child(kv_row(
                theme,
                "Rules Dir",
                paths.broomie_user_rules_dir().display().to_string(),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "doctor.db_path"),
                paths.broomie_telemetry_db().display().to_string(),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "doctor.log_path"),
                paths.broomie_log_file().display().to_string(),
                true,
            ))
            .child(kv_row(
                theme,
                "Cache / Data",
                format!(
                    "{} | {}",
                    paths.cache_dir.display(),
                    paths.data_dir.display()
                ),
                true,
            ));
    }

    out = out.child(section_card(
        theme,
        "doctor-card",
        tr(lang, "doctor.title"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "doctor.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshDoctor);
                })
                .build(k)
                .key("doctor-refresh-btn"),
        ],
        doctor_col,
    ));

    if matches!(state.profile.os, OsKind::MacOs { .. }) {
        let tid_enabled = state.touchid_status.as_ref().is_some_and(|t| t.enabled);
        let mut tid_col = col().w_full().gap(6.0).child(kv_row(
            theme,
            tr(lang, "macos.touchid_status"),
            if tid_enabled {
                tr(lang, "macos.touchid_enabled")
            } else {
                tr(lang, "macos.touchid_disabled")
            },
            false,
        ));
        if let Some(tid) = &state.touchid_status {
            tid_col = tid_col
                .child(kv_row(
                    theme,
                    "PAM Target",
                    tid.sudo_local_path.display().to_string(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    "Legacy /etc/pam.d/sudo",
                    if tid.legacy_sudo_has_tid {
                        "Contains pam_tid.so"
                    } else {
                        "Unmodified"
                    },
                    false,
                ));
        }
        if let Some(detail) = &state.last_touchid_detail {
            tid_col = tid_col.child(kv_row(theme, "Last Output", detail, true));
        }

        out = out.child(section_card(
            theme,
            "macos-touchid-card",
            tr(lang, "macos.touchid_title"),
            Some(tr(lang, "macos.touchid_desc").to_string()),
            Some(if tid_enabled {
                k.c.success.fg
            } else {
                k.c.info.fg
            }),
            Some(&glyphs::LOCK),
            vec![
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshTouchIdStatus);
                    })
                    .build(k),
                Button::new(tr(lang, "macos.touchid_dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RunTouchId {
                                enabled: !tid_enabled,
                                dry_run: true,
                            },
                        );
                    })
                    .build(k),
                Button::new(if tid_enabled {
                    tr(lang, "macos.touchid_disable")
                } else {
                    tr(lang, "macos.touchid_enable")
                })
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunTouchId {
                            enabled: !tid_enabled,
                            dry_run: false,
                        },
                    );
                })
                .build(k),
            ],
            tid_col,
        ));

        let mut slim_list = col().w_full().gap(6.0);
        if let Some(root) = &state.slim_root {
            slim_list = slim_list.child(kv_row(
                theme,
                tr(lang, "picker.current_root"),
                root.display().to_string(),
                true,
            ));
        }
        if state.slim_candidates.is_empty() {
            slim_list = slim_list.child(
                text(tr(lang, "macos.slimmer_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for c in &state.slim_candidates {
                let p = c.bundle_path.clone();
                let sel = state.selected_slim_paths.contains(&p);
                let skip = c
                    .skipped_reason
                    .as_deref()
                    .map(|r| format!(" — skipped: {r}"))
                    .unwrap_or_default();
                slim_list = slim_list.child(
                    Checkbox::new(sel)
                        .label(format!(
                            "{} ({} bin(s), {} reclaimable){skip}",
                            c.app_name,
                            c.binary_paths.len(),
                            format_bytes(c.reclaimable_bytes)
                        ))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleSlimCandidate(p.clone()));
                        })
                        .build(k),
                );
            }
        }
        for outcome in &state.last_slim_outcomes {
            let summary = if let Some(err) = &outcome.error {
                format!(
                    "Error ({}): {err}{}",
                    outcome.binaries_slimmed,
                    if outcome.rolled_back {
                        " [Rolled back]"
                    } else {
                        ""
                    }
                )
            } else {
                format!(
                    "{} binary(ies) slimmed • backup {}",
                    outcome.binaries_slimmed,
                    if outcome.backup_trashed {
                        "trashed"
                    } else {
                        "preserved"
                    }
                )
            };
            slim_list = slim_list.child(kv_row(
                theme,
                outcome
                    .bundle_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("App"),
                summary,
                true,
            ));
        }

        out = out.child(section_card(
            theme,
            "macos-slimmer-card",
            tr(lang, "macos.slimmer_title"),
            Some(tr(lang, "macos.slimmer_desc").to_string()),
            None,
            None,
            vec![
                Button::new(tr(lang, "macos.slimmer_pick_app"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PickFolder(FolderPickTarget::SlimRoot));
                    })
                    .build(k),
                Button::new(tr(lang, "macos.slimmer_scan"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanUniversalApps);
                    })
                    .build(k),
                Button::new(tr(lang, "macos.slimmer_dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(state.selected_slim_paths.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DryRunSlimSelected);
                    })
                    .build(k),
                Button::new(tr(lang, "macos.slimmer_apply"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.selected_slim_paths.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestApplySlimSelected);
                    })
                    .build(k),
            ],
            slim_list,
        ));
    }

    out = out.child(crate::views::cleaner::render_privacy_hygiene_section(
        state, theme, dispatch,
    ));

    out
}
