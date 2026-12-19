//! Optimize & Utilities view: System Optimizations (23 rules), Auto-Hygiene Profiles,
//! System Doctor, and macOS Touch ID + Universal App Binary Slimmer.

use broomie_core::Language;
use broomie_core::platform::{OsKind, StandardPaths};
use broomie_core::{
    ExplainerKind, OptimizationAction, OptimizationCategory, OptimizationOutcome,
    OptimizationSeverity,
};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{Cx, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Switch, glyphs};

use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, active_filter_chips_bar,
    filter_count_label, filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_search_input, filter_segment_track, is_filter_menu_open,
};
use crate::components::inspector::{
    HubTabItem, bento_card, explainer_banner, hub_tabs_bar_with_badges, kv_row, neutral_badge,
    section_card, status_pill, unified_empty_state,
};
use crate::state::{
    FolderPickTarget, GuiAction, GuiListKind, GuiState, OptimizeSubView, format_bytes_localized,
    format_dev_toolchain, format_optimization_category_localized,
    format_optimization_outcome_localized, format_optimization_risk_localized, format_os,
    format_package_manager, format_privilege_level_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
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

fn format_opt_severity(lang: Language, severity: OptimizationSeverity) -> &'static str {
    match severity {
        OptimizationSeverity::Critical => tr(lang, "gui_m.opt.sev_critical"),
        OptimizationSeverity::Warning => tr(lang, "gui_m.opt.sev_warning"),
        OptimizationSeverity::Info => tr(lang, "gui.logs.info"),
    }
}

fn hygiene_display_title(lang: broomie_core::Language, profile_name: &str) -> String {
    match profile_name {
        "daily-safe" => tr(lang, "hygiene.profile_daily_safe").to_string(),
        "weekly-dev" => tr(lang, "hygiene.profile_weekly_dev").to_string(),
        "privacy-safe" => tr(lang, "hygiene.profile_privacy_safe").to_string(),
        "dev-cache-sweep" => tr(lang, "hygiene.profile_dev_cache_sweep").to_string(),
        _ => profile_name.to_string(),
    }
}

fn hygiene_display_desc(
    lang: broomie_core::Language,
    profile: &broomie_core::config::HygieneProfile,
) -> String {
    match profile.name.as_str() {
        "daily-safe" => tr(lang, "hygiene.profile_daily_safe_desc").to_string(),
        "weekly-dev" => tr(lang, "hygiene.profile_weekly_dev_desc").to_string(),
        "privacy-safe" => tr(lang, "hygiene.profile_privacy_safe_desc").to_string(),
        "dev-cache-sweep" => tr(lang, "hygiene.profile_dev_cache_sweep_desc").to_string(),
        _ if profile.is_dev_cache_sweep() => {
            tr(lang, "hygiene.profile_dev_cache_sweep_desc").to_string()
        }
        _ => profile.description.clone(),
    }
}

fn hygiene_category_toggles<S: GuiHost>(
    profile: &broomie_core::config::HygieneProfile,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut row = self::row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{}:", tr(lang, "hygiene.categories_label")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &cat in &broomie_core::HYGIENE_SCHEDULE_CATEGORIES {
        let pname = profile.name.clone();
        row = row.child(
            Checkbox::new(profile.categories.contains(&cat))
                .label(crate::views::cleaner::localized_cleaner_category(lang, cat))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleHygieneProfileCategory {
                            profile_name: pname.clone(),
                            category: cat,
                        },
                    );
                })
                .build(k)
                .key(format!(
                    "hygiene-cat-{}-{}",
                    profile.name,
                    category_slug(cat)
                )),
        );
    }
    row
}

fn category_slug(cat: broomie_core::cleaners::CleanerCategory) -> &'static str {
    match cat {
        broomie_core::cleaners::CleanerCategory::System => "system",
        broomie_core::cleaners::CleanerCategory::Browser => "browser",
        broomie_core::cleaners::CleanerCategory::App => "app",
        broomie_core::cleaners::CleanerCategory::DevGlobal => "dev_global",
        broomie_core::cleaners::CleanerCategory::DevProject => "dev_project",
        broomie_core::cleaners::CleanerCategory::Privacy => "privacy",
        broomie_core::cleaners::CleanerCategory::AiAgent => "ai_agent",
        broomie_core::cleaners::CleanerCategory::Remnant => "remnant",
        broomie_core::cleaners::CleanerCategory::Duplicate => "duplicate",
        broomie_core::cleaners::CleanerCategory::Disk => "disk",
    }
}

fn hygiene_cadence_label(lang: Language, interval_hours: u64) -> String {
    match interval_hours {
        24 => tr(lang, "hygiene.cadence_daily").to_string(),
        72 => tr(lang, "hygiene.cadence_every_3d").to_string(),
        168 => tr(lang, "hygiene.cadence_weekly").to_string(),
        other => format!("{other}h"),
    }
}

fn format_hygiene_timestamp(raw: Option<&str>, fallback: &str) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ts) => {
            if ts.len() >= 16 && ts.contains('T') {
                format!("{} UTC", ts[..16].replace('T', " "))
            } else {
                ts.to_string()
            }
        }
        None => fallback.to_string(),
    }
}

fn hygiene_step_label(lang: Language, step_id: &str) -> &'static str {
    match step_id {
        "mise_prune" => tr(lang, "hygiene.step_mise"),
        "go_clean_cache" => tr(lang, "hygiene.step_go"),
        "zig_moon_caches" => tr(lang, "hygiene.step_zig_moon"),
        "agent_scratch_and_global" => tr(lang, "hygiene.step_agent_global"),
        _ => tr(lang, "hygiene.included_steps"),
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    let rec_count = state
        .optimizations
        .as_ref()
        .map_or(0, |r| r.recommendations.len());
    let hygiene_enabled_count = state
        .ensured_draft_hygiene_profiles()
        .iter()
        .filter(|p| p.enabled)
        .count();

    let tab_items: Vec<HubTabItem<'_>> = OptimizeSubView::ALL
        .iter()
        .map(|&s| {
            let mut item = HubTabItem::new(
                tr(lang, s.i18n_key()),
                state.optimize_subview == s,
                GuiAction::SetOptimizeSubView(s),
            );
            match s {
                OptimizeSubView::Rules if rec_count > 0 => {
                    item = item.badge(rec_count.to_string()).badge_color(k.c.info.fg);
                }
                OptimizeSubView::Hygiene if hygiene_enabled_count > 0 => {
                    item = item
                        .badge(hygiene_enabled_count.to_string())
                        .badge_color(k.c.success.fg);
                }
                _ => {}
            }
            item
        })
        .collect();

    let summary_text = state
        .optimizations
        .as_ref()
        .map(|r| {
            let recs = tr_plural_fmt(
                lang,
                "gui_p.core.recommendations",
                r.recommendations.len(),
                &[],
            );
            let rules = tr_plural_fmt(lang, "gui_p.opt.rules_count", r.scanned_rules, &[]);
            tr_fmt(
                lang,
                "gui_m.opt.summary",
                &[("recs", &recs), ("rules", &rules)],
            )
        })
        .unwrap_or_else(|| tr(lang, "gui.cleaner.not_scanned_yet").to_string());

    let trailing = row().center_y().child(
        text(summary_text)
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );

    let top_bar =
        rune::el()
            .key("opt-summary")
            .w_full()
            .min_w(0.0)
            .child(hub_tabs_bar_with_badges(
                theme,
                "opt-subview-tabs",
                &tab_items,
                Some(trailing),
                reduced_motion,
                dispatch,
            ));

    let body = match state.optimize_subview {
        OptimizeSubView::Rules => {
            let mut rules_col = col().w_full().min_w(0.0).gap(12.0);
            rules_col = rules_col.child(crate::components::inspector::canonical_jump_chip_bar(
                theme,
                "opt-probalance-jump-card",
                tr(lang, "probalance.title"),
                tr(lang, "gui.jump.probalance_hint"),
                tr(lang, "gui.jump.open_probalance_monitor"),
                "opt-probalance-jump-btn",
                GuiAction::navigate_with_context(
                    crate::state::GuiSection::Monitor,
                    crate::state::GuiNavContext::default().with_subview(
                        crate::state::GuiSubViewTarget::MonitorAutomation(
                            crate::state::AutomationSubTab::TriggersProBalance,
                        ),
                    ),
                ),
                dispatch,
            ));
            rules_col.child(render_rules(state, theme, layer, dispatch))
        }
        OptimizeSubView::Hygiene => render_hygiene(state, theme, dispatch),
        OptimizeSubView::Utilities => render_utilities(state, theme, dispatch),
    };

    col()
        .key("view-optimize")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(top_bar)
        .child(body)
}

fn render_rules<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let recs = state.filtered_optimizations();
    let total_recs = state
        .optimizations
        .as_ref()
        .map_or(recs.len(), |rep| rep.recommendations.len());

    let (crit_count, warn_count, ready_count) = state
        .optimizations
        .as_ref()
        .map(|rep| {
            let mut crit = 0usize;
            let mut warn = 0usize;
            let mut ready = 0usize;
            for r in &rep.recommendations {
                match r.severity {
                    OptimizationSeverity::Critical => crit += 1,
                    OptimizationSeverity::Warning => warn += 1,
                    OptimizationSeverity::Info => {}
                }
                if matches!(r.action, OptimizationAction::Command { .. }) {
                    ready += 1;
                }
            }
            (crit, warn, ready)
        })
        .unwrap_or((0, 0, 0));

    // Unified FilterToolbar: Search + Severity Track + Filter ▾ (Category + Actionable Only)
    let search_input = filter_search_input(
        theme,
        "opt-search-input",
        tr(lang, "gui.opt.filter_rules_or_causes"),
        &state.widgets.search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetSearchQuery(q));
        },
    );

    let mut sev_opts = vec![FilterSegmentOption {
        key: "opt-sev-all".to_string(),
        label: tr(lang, "upgrade.filter_all").to_string(),
        count: None,
        dot_color: None,
        active: state.opt_severity_filter.is_none(),
        action: GuiAction::SetOptSeverityFilter(None),
    }];
    for (idx, sev) in ALL_OPT_SEVERITIES.into_iter().enumerate() {
        let dot = match sev {
            OptimizationSeverity::Critical => Some(k.c.danger.fg),
            OptimizationSeverity::Warning => Some(k.c.warning.fg),
            OptimizationSeverity::Info => Some(k.c.info.fg),
        };
        sev_opts.push(FilterSegmentOption {
            key: format!("opt-sev-{idx}"),
            label: format_opt_severity(lang, sev).to_string(),
            count: None,
            dot_color: dot,
            active: state.opt_severity_filter == Some(sev),
            action: GuiAction::SetOptSeverityFilter(Some(sev)),
        });
    }
    let sev_track = filter_segment_track(
        theme,
        "opt-severity-filters",
        tr(lang, "gui.opt.filter_severity"),
        sev_opts,
        dispatch,
    );

    let mut cat_opts = vec![FilterSegmentOption {
        key: "opt-cat-all".to_string(),
        label: tr(lang, "upgrade.filter_all").to_string(),
        count: None,
        dot_color: None,
        active: state.opt_category_filter.is_none(),
        action: GuiAction::SetOptCategoryFilter(None),
    }];
    for (idx, cat) in ALL_OPT_CATEGORIES.into_iter().enumerate() {
        cat_opts.push(FilterSegmentOption {
            key: format!("opt-cat-{idx}"),
            label: format_optimization_category_localized(lang, cat).to_string(),
            count: None,
            dot_color: None,
            active: state.opt_category_filter == Some(cat),
            action: GuiAction::SetOptCategoryFilter(Some(cat)),
        });
    }

    let opt_active_count = state.opt_filter_active_count();
    let pop_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.opt.filter_category"),
            filter_popover_chip_grid(theme, "opt-category-filters", cat_opts, dispatch),
        ))
        .child(
            Checkbox::new(state.opt_actionable_only)
                .label(tr(lang, "gui.opt.filter_actionable"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleOptActionableOnly);
                })
                .build(k)
                .key("opt-actionable-only"),
        )
        .child(filter_popover_footer(
            theme,
            lang,
            opt_active_count > 0,
            GuiAction::ResetOptimizeFilters,
            dispatch,
        ));

    let opt_filter_btn = filter_popover_trigger(
        theme,
        "opt-filter-popover",
        "opt-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        opt_active_count,
        is_filter_menu_open(state, "opt-filter-popover"),
        pop_body,
        layer,
        dispatch,
    );

    let mut opt_chips = Vec::new();
    if let Some(cat) = state.opt_category_filter {
        opt_chips.push(ActiveFilterChip {
            key: "opt-chip-cat".to_string(),
            facet: tr(lang, "gui.opt.filter_category").to_string(),
            value: format_optimization_category_localized(lang, cat).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetOptCategoryFilter(None),
        });
    }
    if state.opt_actionable_only {
        opt_chips.push(ActiveFilterChip {
            key: "opt-chip-actionable".to_string(),
            facet: tr(lang, "gui.filter.title").to_string(),
            value: tr(lang, "gui.opt.filter_actionable").to_string(),
            dot_color: None,
            remove_action: GuiAction::ToggleOptActionableOnly,
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "opt-active-chips",
        opt_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::ResetOptimizeFilters),
        dispatch,
    );

    let combined_filter_bar =
        FilterToolbar::new("opt-combined-filter-bar", tr(lang, "gui.filter.title"))
            .leading(search_input)
            .leading(sev_track)
            .leading(opt_filter_btn)
            .trailing(status_pill(
                theme,
                broomie_i18n::tr_fmt(
                    lang,
                    "gui.opt.critical_warning_ready",
                    &[
                        ("crit_count", &crit_count.to_string()),
                        ("warn_count", &warn_count.to_string()),
                        ("ready_count", &ready_count.to_string()),
                    ],
                ),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .trailing(filter_count_label(
                theme,
                lang,
                recs.len(),
                total_recs.max(recs.len()),
            ))
            .active_chips(active_chips_el)
            .build(theme);

    let mut out = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(combined_filter_bar);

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
                    format_optimization_outcome_localized(lang, res.outcome),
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
                        tr_fmt(
                            lang,
                            "gui_m.fmt.opt_dry_run_suffix",
                            &[(
                                "outcome",
                                format_optimization_outcome_localized(lang, res.outcome),
                            )],
                        )
                    } else {
                        format_optimization_outcome_localized(lang, res.outcome).to_string()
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

    let (start, end, page_bar) = pagination_bar(
        theme,
        "opt-rules",
        GuiListKind::OptimizeRules,
        recs.len(),
        state,
        dispatch,
    );
    let mut list_inner = col().w_full().min_w(0.0).gap(6.0);
    if recs.is_empty() {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveSection);
            })
            .build(k)
            .key("opt-empty-scan-cta");
        list_inner = list_inner.child(unified_empty_state(
            theme,
            "opt-empty",
            &glyphs::SEARCH,
            Some(k.c.info.fg),
            tr(lang, "gui.opt.tab_optimizations"),
            tr(lang, "gui.opt.no_optimization_recommendations_match"),
            Some(scan_cta),
        ));
    } else {
        for (local_idx, rec) in recs[start..end].iter().enumerate() {
            let idx = start + local_idx;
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
            let mut item_row = row()
                .key(format!("opt-item-{idx}"))
                .role("button")
                .label(format!(
                    "{} {tag} ({})",
                    rec.title,
                    format_opt_severity(lang, rec.severity)
                ))
                .focusable(true)
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.md)
                .continuous_corners()
                .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
                .border(
                    1.0,
                    if selected {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .hover_fill(k.c.layer_02)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectOptimization(id.clone()));
                });
            if selected {
                item_row = item_row.child(
                    el().w(2.5)
                        .h(20.0)
                        .radius(1.5)
                        .fill(sev_color)
                        .a11y_hidden(),
                );
            }
            let title_explain = rec.title.clone();
            let desc_explain = rec.summary.why_it_matters.clone();
            item_row = item_row
                .child(status_pill(
                    theme,
                    format_opt_severity(lang, rec.severity),
                    sev_color,
                    k.c.layer_02,
                    sev_color.alpha(0.45),
                ))
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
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
                                format_optimization_category_localized(lang, rec.category),
                                format_optimization_risk_localized(lang, rec.risk)
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                        ),
                )
                .child(
                    Button::new(tr(lang, "explainer.explain_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ExplainEntity {
                                    kind: ExplainerKind::Cleaner,
                                    identifier: title_explain.clone(),
                                    detail: Some(desc_explain.clone()),
                                    use_ai_fallback: false,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("opt-explain-btn-{idx}")),
                );
            list_inner = list_inner.child(item_row);
        }
    }

    let list_col = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list_inner);

    let mut res_out = out.child(list_col);
    if let Some(pager) = page_bar {
        res_out = res_out.child(pager);
    }
    res_out
}

pub(crate) fn render_probalance_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pol = &state.config.probalance_policy;
    let status_txt = if pol.enabled {
        let cnt = state
            .probalance_last_report
            .as_ref()
            .map_or(0, |r| r.outcomes.len());
        tr_plural_fmt(lang, "gui_p.opt.probalance_active", cnt, &[])
    } else {
        tr(lang, "probalance.status_off").to_string()
    };

    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(
            text(tr(lang, "probalance.desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(
                    Switch::new(pol.enabled)
                        .label(tr(lang, "probalance.toggle_label"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleProBalanceEnabled);
                        })
                        .build(k)
                        .key("opt-probalance-toggle"),
                )
                .child(
                    Switch::new(pol.require_foreground_pressure)
                        .label(tr(lang, "probalance.fg_pressure_label"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleProBalanceFgPressure);
                        })
                        .build(k)
                        .key("opt-probalance-fg-switch"),
                )
                .child(spacer())
                .child(
                    Button::new(format!(
                        "{} ({})",
                        tr(lang, "probalance.run_pass_btn"),
                        tr(lang, "delete_mode.dry_run")
                    ))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunProBalancePass { dry_run: true });
                    })
                    .build(k)
                    .key("opt-probalance-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "probalance.apply_pass_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunProBalancePass { dry_run: false });
                        })
                        .build(k)
                        .key("opt-probalance-apply-btn"),
                ),
        )
        .child({
            let cur_pct = pol.cpu_hog_percent_threshold;
            let cur_secs = pol.sustained_secs;
            let cur_nice = pol.target_nice;
            row()
                .key("opt-probalance-tuning-row")
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "probalance.threshold_label"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("-5%")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_pct <= 5.0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceThreshold(
                                    (cur_pct - 5.0).clamp(5.0, 100.0),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-threshold-dec"),
                )
                .child(neutral_badge(theme, format!("{cur_pct:.0}%")))
                .child(
                    Button::new("+5%")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_pct >= 100.0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceThreshold(
                                    (cur_pct + 5.0).clamp(5.0, 100.0),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-threshold-inc"),
                )
                .child(
                    text(tr(lang, "probalance.sustained_label"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("-5s")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_secs <= 1)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceSustainedSecs(
                                    cur_secs.saturating_sub(5).max(1),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-sustained-dec"),
                )
                .child(neutral_badge(theme, format!("{cur_secs}s")))
                .child(
                    Button::new("+5s")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_secs >= 3600)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceSustainedSecs(
                                    cur_secs.saturating_add(5).min(3600),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-sustained-inc"),
                )
                .child(
                    text(tr(lang, "probalance.target_nice_label"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("-1")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_nice <= 1)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceTargetNice(
                                    cur_nice.saturating_sub(1).clamp(1, 19),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-nice-dec"),
                )
                .child(neutral_badge(theme, format!("+{cur_nice}")))
                .child(
                    Button::new("+1")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(cur_nice >= 19)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetProBalanceTargetNice(
                                    cur_nice.saturating_add(1).clamp(1, 19),
                                ),
                            );
                        })
                        .build(k)
                        .key("opt-probalance-nice-inc"),
                )
        })
        .child(
            text(tr(lang, "probalance.safety_note"))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap(),
        );

    if let Some(exp) = &state.last_explanation {
        body = body.child(explainer_banner(
            state,
            theme,
            lang,
            "opt-explainer-banner",
            exp,
            dispatch,
        ));
    }

    if let Some(rep) = &state.probalance_last_report
        && !rep.outcomes.is_empty()
    {
        for (idx, out) in rep.outcomes.iter().take(10).enumerate() {
            body = body.child(
                col()
                    .key(format!("probalance-outcome-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .center_y()
                            .child(neutral_badge(theme, format!("PID {}", out.pid)))
                            .child(
                                text(&out.process_name)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0),
                            ),
                    )
                    .child(
                        text(&out.note)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
    }

    section_card(
        theme,
        "opt-probalance-card",
        tr(lang, "probalance.title"),
        Some(status_txt),
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        vec![],
        body,
    )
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
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!(
                "{} {}",
                tr(lang, "hygiene.subtitle"),
                tr(lang, "hygiene.safe_only_note")
            ))
            .font(k.ty.body)
            .color(k.c.text_muted)
            .wrap()
            .grow(1.0)
            .min_w(0.0),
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

    let profiles = state.ensured_draft_hygiene_profiles();
    let featured_dev = profiles.iter().find(|p| p.is_dev_cache_sweep());
    let mut out = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(hygiene_bar);
    if let Some(dev_profile) = featured_dev {
        out = out.child(render_featured_dev_cache_sweep_card(
            state,
            theme,
            dev_profile,
            dispatch,
        ));
    }

    let mut bento_grid = row()
        .key("hygiene-bento-grid")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .flex_wrap();

    for profile in profiles.iter().filter(|p| !p.is_dev_cache_sweep()) {
        let pname_toggle = profile.name.clone();
        let pname_dry = profile.name.clone();
        let pname_run = profile.name.clone();
        let pname_timer = profile.name.clone();
        let interval = profile.interval_hours;
        let timer = state.hygiene_timers.get(&profile.name);
        let timer_installed = timer.is_some_and(|t| t.installed);

        let schedule_badge = status_pill(
            theme,
            broomie_i18n::tr_fmt(
                lang,
                "gui.opt.every_h",
                &[("interval", &interval.to_string())],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        );

        let mut cat_badges = self::hygiene_category_toggles(profile, theme, lang, dispatch);
        if profile.dry_run_only {
            cat_badges = cat_badges.child(status_pill(
                theme,
                tr(lang, "gui.opt.dry_run_only"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }

        let mut interval_row = row()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .center_y()
            .flex_wrap()
            .child(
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
                    format!("{} • {}", t.backend, tr(lang, "hygiene.tool_ready"))
                } else {
                    tr_args(lang, "gui.opt.off", &[&t.backend])
                },
                role.fg,
                role.bg,
                role.border,
            )
        } else {
            neutral_badge(theme, tr(lang, "gui.opt.not_checked"))
        };

        let footer_actions = row()
            .w_full()
            .min_w(0.0)
            .pt(4.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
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
                    .build(k),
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
                    .build(k),
            )
            .child(
                Button::new(if timer_installed {
                    tr(lang, "hygiene.uninstall_timer")
                } else {
                    tr(lang, "hygiene.install_timer")
                })
                .variant(ButtonVariant::Ghost)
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
            );

        let mut body = col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(schedule_badge)
                    .child(timer_badge),
            )
            .child(cat_badges)
            .child(interval_row);

        if let Some(t) = timer {
            body = body.child(
                text(&t.detail)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        }
        if let Some(unit_path) = timer.and_then(|t| t.unit_path.as_ref()) {
            body = body.child(kv_row(
                theme,
                "Unit / Plist",
                unit_path.display().to_string(),
                true,
            ));
        }
        body = body.child(spacer()).child(footer_actions);

        let card = bento_card(
            theme,
            &format!("hygiene-card-{}", profile.name),
            hygiene_display_title(lang, &profile.name),
            Some(hygiene_display_desc(lang, profile)),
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
            ],
            body,
        );
        bento_grid = bento_grid.child(el().grow(1.0).shrink().min_w(295.0).child(card));
    }

    out.child(bento_grid)
}

fn render_featured_dev_cache_sweep_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    profile: &broomie_core::config::HygieneProfile,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let timer = state.hygiene_timers.get(&profile.name);
    let timer_installed = timer.is_some_and(|t| t.installed);
    let schedule_on = timer_installed || profile.enabled;
    let interval = profile.interval_hours.max(1);
    let stale_days = profile.effective_stale_days(state.config.idle_days);
    let cadence_text = hygiene_cadence_label(lang, interval);

    let permanent_pill = status_pill(
        theme,
        tr(lang, "hygiene.permanent_delete_badge"),
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
    )
    .key("hygiene-dev-sweep-perm-badge");

    let timer_pill = match timer {
        Some(t) if t.installed && t.active == Some(true) => status_pill(
            theme,
            format!("{} • {}", t.backend, tr(lang, "hygiene.schedule_active")),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        Some(t) if t.installed => status_pill(
            theme,
            format!("{} • {}", t.backend, tr(lang, "hygiene.enabled")),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        Some(t) => neutral_badge(
            theme,
            format!("{} • {}", t.backend, tr(lang, "hygiene.schedule_inactive")),
        ),
        None if profile.enabled => status_pill(
            theme,
            format!("{cadence_text} • {}", tr(lang, "hygiene.enabled")),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        None => neutral_badge(theme, tr(lang, "hygiene.not_scheduled")),
    }
    .key("hygiene-dev-sweep-timer-badge");

    let pname_sw = profile.name.clone();
    let stale_sw = profile.stale_days;
    let switch_ctrl = Switch::new(schedule_on)
        .label(tr(
            lang,
            if schedule_on {
                "hygiene.schedule_active"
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
                    enabled: !schedule_on,
                    interval_hours: interval,
                    stale_days: stale_sw,
                },
            );
        })
        .build(k)
        .key("hygiene-dev-sweep-switch");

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
        let pname_cad = profile.name.clone();
        let stale_cad = profile.stale_days;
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
                        GuiAction::SetHygieneSchedule {
                            profile_name: pname_cad.clone(),
                            enabled: schedule_on,
                            interval_hours: hours,
                            stale_days: stale_cad,
                        },
                    );
                })
                .build(k)
                .key(format!("hygiene-dev-sweep-cadence-{hours}")),
        );
    }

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
                .key(format!("hygiene-dev-sweep-stale-{days}")),
        );
    }

    let last_ts = timer.and_then(|t| t.last_run_at.as_deref()).or_else(|| {
        state
            .hygiene_last_runs
            .get(&profile.name)
            .map(String::as_str)
    });
    let next_ts = timer
        .filter(|t| t.installed)
        .and_then(|t| t.next_run_at.as_deref());
    let last_lbl = format_hygiene_timestamp(last_ts, tr(lang, "hygiene.never_run"));
    let next_lbl = format_hygiene_timestamp(next_ts, tr(lang, "hygiene.not_scheduled"));

    let mut meta_col = col()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(kv_row(theme, tr(lang, "hygiene.last_run"), last_lbl, false))
        .child(kv_row(theme, tr(lang, "hygiene.next_run"), next_lbl, false));
    if let Some(unit_path) = timer.and_then(|t| t.unit_path.as_ref()) {
        meta_col = meta_col.child(kv_row(
            theme,
            "Unit / Plist",
            unit_path.display().to_string(),
            true,
        ));
    }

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

    let mut steps_col = col()
        .key("hygiene-dev-sweep-steps")
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .child(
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
        steps_col = steps_col.child(srow);
    }

    let perm_note = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .radius(k.radius.sm)
        .fill(k.c.info.bg)
        .border(1.0, k.c.info.border)
        .child(
            text(tr(lang, "hygiene.permanent_delete_note"))
                .font(k.ty.small_medium)
                .color(k.c.info.fg)
                .wrap()
                .w_full(),
        );

    let pname_btn = profile.name.clone();
    let stale_btn = profile.stale_days;
    let pname_dry = profile.name.clone();
    let pname_run = profile.name.clone();
    let footer_actions = row()
        .w_full()
        .min_w(0.0)
        .pt(4.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(tr(
                lang,
                if schedule_on {
                    "hygiene.schedule_disable"
                } else {
                    "hygiene.schedule_enable"
                },
            ))
            .variant(if schedule_on {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Submit
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::SetHygieneSchedule {
                        profile_name: pname_btn.clone(),
                        enabled: !schedule_on,
                        interval_hours: interval,
                        stale_days: stale_btn,
                    },
                );
            })
            .build(k)
            .key("hygiene-dev-sweep-toggle-btn"),
        )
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
                .key("hygiene-dev-sweep-dry-btn"),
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
                .key("hygiene-dev-sweep-run-btn"),
        );

    let category_row = hygiene_category_toggles(profile, theme, lang, dispatch);
    let split = row()
        .w_full()
        .min_w(0.0)
        .gap(16.0)
        .flex_wrap()
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(260.0)
                .gap(8.0)
                .child(category_row)
                .child(cadence_row)
                .child(stale_row)
                .child(meta_col)
                .child(perm_note),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(260.0)
                .gap(8.0)
                .child(steps_col),
        );

    let body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(split)
        .child(footer_actions);

    bento_card(
        theme,
        "hygiene-card-dev-cache-sweep",
        hygiene_display_title(lang, &profile.name),
        Some(hygiene_display_desc(lang, profile)),
        Some(if schedule_on {
            k.c.success.fg
        } else {
            k.c.info.fg
        }),
        None,
        vec![permanent_pill, timer_pill, switch_ctrl],
        body,
    )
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
        tr(lang, "gui.opt.none").to_string()
    } else {
        state
            .profile
            .toolchains
            .iter()
            .map(|t| format_dev_toolchain(*t))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let pkg_mgrs_str = if state.profile.package_managers.is_empty() {
        tr(lang, "gui.opt.none").to_string()
    } else {
        state
            .profile
            .package_managers
            .iter()
            .map(|p| format_package_manager(*p))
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
        .child(kv_row(
            theme,
            tr(lang, "doctor.hostname"),
            &state.profile.hostname,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "settings.env.privilege"),
            format_privilege_level_localized(lang, state.profile.privilege),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "doctor.environment"),
            tr_fmt(
                lang,
                "doctor.env_summary",
                &[
                    (
                        "desktop",
                        state.profile.desktop_env.as_deref().unwrap_or("—"),
                    ),
                    (
                        "wsl",
                        tr(
                            lang,
                            if state.profile.is_wsl {
                                "doctor.yes"
                            } else {
                                "doctor.no"
                            },
                        ),
                    ),
                    (
                        "container",
                        tr(
                            lang,
                            if state.profile.is_container {
                                "doctor.yes"
                            } else {
                                "doctor.no"
                            },
                        ),
                    ),
                ],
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
                tr(lang, "doctor.rules_dir"),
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
                tr(lang, "doctor.cache_data"),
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

    if matches!(state.profile.os, OsKind::Windows { .. }) || state.last_wsl_compact_report.is_some()
    {
        let mut wsl_body = col().w_full().min_w(0.0).gap(6.0).child(
            text(tr(lang, "wsl_compact.desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
        if let Some(ref rep) = state.last_wsl_compact_report {
            wsl_body = wsl_body.child(kv_row(
                theme,
                tr(lang, "wsl_compact.compacted_vhdx"),
                tr_fmt(
                    lang,
                    "gui_m.opt.wsl_summary",
                    &[
                        ("count", &rep.compacted_vhdx_paths.len().to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, rep.bytes_reclaimed_estimate),
                        ),
                        ("sparse", &rep.sparse_vhd_enabled.to_string()),
                    ],
                ),
                true,
            ));
            for note in &rep.notes {
                wsl_body = wsl_body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
            }
        }
        out = out.child(section_card(
            theme,
            "optimize-wsl-vhdx-card",
            tr(lang, "wsl_compact.title"),
            None,
            Some(k.c.info.fg),
            None,
            vec![
                Button::new(tr(lang, "wsl_compact.compact_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.wsl_compacting || state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CompactWslVhdx {
                                prune_docker: false,
                                distros: Vec::new(),
                            },
                        );
                    })
                    .build(k)
                    .key("optimize-wsl-compact-btn"),
                Button::new(tr(lang, "wsl_compact.compact_docker_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(state.wsl_compacting || state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CompactWslVhdx {
                                prune_docker: true,
                                distros: Vec::new(),
                            },
                        );
                    })
                    .build(k)
                    .key("optimize-wsl-compact-docker-btn"),
            ],
            wsl_body,
        ));
    }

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
                    .map(|r| tr_fmt(lang, "gui_m.opt.slim_skipped_reason", &[("reason", r)]))
                    .unwrap_or_default();
                let bins = tr_plural_fmt(lang, "gui_p.opt.bins_count", c.binary_paths.len(), &[]);
                slim_list = slim_list.child(
                    Checkbox::new(sel)
                        .label(tr_fmt(
                            lang,
                            "gui_m.opt.slim_candidate",
                            &[
                                ("app", &c.app_name),
                                ("bins", &bins),
                                ("bytes", &format_bytes_localized(lang, c.reclaimable_bytes)),
                                ("skip", &skip),
                            ],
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
                let rb = if outcome.rolled_back {
                    tr(lang, "gui_m.opt.slim_rolled_back")
                } else {
                    ""
                };
                tr_fmt(
                    lang,
                    "gui_m.opt.slim_err",
                    &[
                        ("count", &outcome.binaries_slimmed.to_string()),
                        ("err", err),
                        ("rb", rb),
                    ],
                )
            } else {
                let bins = tr_plural_fmt(
                    lang,
                    "gui_p.opt.binaries_slimmed",
                    outcome.binaries_slimmed,
                    &[],
                );
                let backup = tr(
                    lang,
                    if outcome.backup_trashed {
                        "gui_m.opt.backup_trashed"
                    } else {
                        "gui_m.opt.backup_preserved"
                    },
                );
                tr_fmt(
                    lang,
                    "gui_m.opt.slim_ok",
                    &[("bins", &bins), ("backup", backup)],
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

    out = out.child(crate::components::inspector::canonical_jump_chip_bar(
        theme,
        "opt-privacy-hygiene-jump-card",
        tr(lang, "gui.cleaner.sub_privacy_hygiene"),
        tr(lang, "gui.jump.privacy_hint"),
        tr(lang, "gui.jump.open_privacy_cleaner"),
        "opt-privacy-hygiene-jump-btn",
        GuiAction::navigate_with_context(
            crate::state::GuiSection::Cleaner,
            crate::state::GuiNavContext::default().with_subview(
                crate::state::GuiSubViewTarget::Cleaner(
                    crate::state::CleanerSubView::PrivacyHygiene,
                ),
            ),
        ),
        dispatch,
    ));

    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
    use rune::{Env, Runtime};

    use crate::GuiAdapter;
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::{GuiSection, OptimizeSubView};

    async fn build_optimize_mock_state() -> crate::GuiState {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::Optimize)
            .await
            .expect("refresh optimize");
        state.section = GuiSection::Optimize;
        state
    }

    fn assert_clean_optimize_audit(
        label: &str,
        state: crate::GuiState,
        viewport: (f32, f32),
        env: Env,
        reduced_motion: bool,
    ) {
        let mut rt = Runtime::new(state, view_gui, viewport, env);
        rt.set_system_reduced_motion(reduced_motion);
        rt.frame(0.0);
        rt.frame(0.05);
        let report = audit_runtime_layout(&rt, viewport);
        assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
        assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
        assert!(
            report.overflow_elements.is_empty(),
            "[{label}] overflows: {:#?}",
            report.overflow_elements
        );
        assert!(
            report.debug_leak_texts.is_empty(),
            "[{label}] debug leaks: {:#?}",
            report.debug_leak_texts
        );
    }

    #[tokio::test]
    async fn optimize_combined_filter_bar_and_hygiene_bento_grid_audit_cleanly() {
        let mut base = build_optimize_mock_state().await;
        base.optimize_subview = OptimizeSubView::Rules;

        let mut rt = Runtime::new(base.clone(), view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("opt-combined-filter-bar").is_some());
        assert!(rt.find("opt-search-input").is_some());
        assert!(rt.find("opt-severity-filters").is_some());
        assert!(rt.find("opt-filter-trigger").is_some());
        let (ftx, fty) = rt.find("opt-filter-trigger").expect("opt-filter-trigger");
        rt.pointer_down(ftx, fty);
        rt.pointer_up(ftx, fty);
        rt.frame(0.0);
        assert!(rt.find("opt-category-filters").is_some());
        assert!(rt.find("opt-actionable-only").is_some());
        rt.pointer_down(ftx, fty);
        rt.pointer_up(ftx, fty);
        rt.frame(0.0);

        // Auto-Hygiene Profiles 3-column bento grid
        let mut hyg_state = base.clone();
        hyg_state.optimize_subview = OptimizeSubView::Hygiene;
        let mut hyg_rt = Runtime::new(
            hyg_state.clone(),
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        hyg_rt.frame(0.0);
        assert!(hyg_rt.find("hygiene-bento-grid").is_some());
        assert!(hyg_rt.find("hygiene-save-bar").is_some());
        assert!(hyg_rt.find("hygiene-save-btn").is_some());

        for (label, theme_kind, lang, vp, env, rm) in [
            (
                "opt-960-dark",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
            ),
            (
                "opt-1280-studiolight-vi",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
            ),
            (
                "opt-1728-hc-2x",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
            ),
        ] {
            let mut st_r = base.clone();
            st_r.config.theme = theme_kind;
            st_r.settings_draft.theme = theme_kind;
            st_r.config.lang = lang;
            st_r.settings_draft.lang = lang;
            assert_clean_optimize_audit(&format!("{label}-rules"), st_r, vp, env, rm);

            let mut st_h = hyg_state.clone();
            st_h.config.theme = theme_kind;
            st_h.settings_draft.theme = theme_kind;
            st_h.config.lang = lang;
            st_h.settings_draft.lang = lang;
            assert_clean_optimize_audit(&format!("{label}-hygiene"), st_h, vp, env, rm);
        }
    }
}
