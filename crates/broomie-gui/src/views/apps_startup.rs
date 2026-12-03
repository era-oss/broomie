//! Apps & Startup view: Uninstaller & Remnants, Orphaned App Data, Outdated Packages, Startup Manager.

use std::collections::BTreeSet;

use broomie_core::analyzer::{BrowserExtensionInfo, RemnantConfidence, StartupBackend};
use broomie_core::platform::TrustStatus;
use broomie_i18n::tr;
use rune::{Cx, El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, SegmentedControl, SplitPane, Switch, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, kv_row, neutral_badge, section_card,
    status_pill,
};
use crate::state::{
    AppsSubView, GuiAction, GuiListKind, GuiState, RemnantConfidenceFilter, format_bytes,
    format_remnant_confidence, format_remnant_kind,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

fn format_startup_backend(backend: StartupBackend) -> &'static str {
    match backend {
        StartupBackend::SystemdUser => "SystemdUser",
        StartupBackend::XdgAutostart => "XdgAutostart",
        StartupBackend::LaunchAgent => "LaunchAgent",
        StartupBackend::WindowsRunKey => "WindowsRunKey",
        StartupBackend::WindowsStartupFolder => "WindowsStartupFolder",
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
    let lang = state.config.lang;

    let sub_labels: Vec<&str> = AppsSubView::ALL
        .iter()
        .map(|v| tr(lang, v.i18n_key()))
        .collect();
    let sub_idx = AppsSubView::ALL
        .iter()
        .position(|&v| v == state.apps_subview);

    let counts_pill = neutral_badge(
        theme,
        format!(
            "{} apps • {} orphans • {} updates • {} startup • {} ext",
            state.installed_apps.len(),
            state.orphaned_app_data.len(),
            state
                .outdated_report
                .as_ref()
                .map_or(0, |r| r.packages.len()),
            state.startup_entries.len(),
            state.browser_extensions.len(),
        ),
    );

    let header = row()
        .key("apps-summary")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&sub_labels, sub_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&sv) = AppsSubView::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetAppsSubView(sv));
                    }
                })
                .build(k)
                .key("apps-subview-tabs"),
        )
        .child(counts_pill)
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("apps-refresh-btn"),
        );

    let body = match state.apps_subview {
        AppsSubView::Uninstaller => render_uninstaller(state, theme, dispatch),
        AppsSubView::Orphans => render_orphans(state, theme, dispatch),
        AppsSubView::Outdated => render_outdated(state, theme, dispatch),
        AppsSubView::Startup => render_startup(state, theme, dispatch),
        AppsSubView::Extensions => render_extensions(state, theme, dispatch),
        AppsSubView::Persistence => render_persistence(state, theme, dispatch),
    };

    col()
        .key("view-apps-startup")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(header)
        .child(body)
}

fn render_uninstaller<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let apps = state.filtered_installed_apps();

    let sources: BTreeSet<String> = state
        .installed_apps
        .iter()
        .map(|a| format!("{:?}", a.source))
        .collect();

    let mut filter_row = row()
        .key("apps-source-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.apps.filter_source")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new("All")
                .variant(if state.apps_source_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAppsSourceFilter(None));
                })
                .build(k),
        );
    for src in sources {
        let active = state
            .apps_source_filter
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(&src));
        let src_val = src.clone();
        filter_row = filter_row.child(
            Button::new(src)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAppsSourceFilter(Some(src_val.clone())));
                })
                .build(k),
        );
    }

    let (start, end, page_bar) = pagination_bar(
        theme,
        "apps-installed",
        GuiListKind::AppsInstalled,
        apps.len(),
        state,
        dispatch,
    );
    let mut list_inner = col().w_full().gap(6.0);
    if apps.is_empty() {
        list_inner = list_inner.child(empty_state(
            theme,
            "apps-empty",
            tr(lang, "gui.apps.tab_uninstaller"),
            "Refresh Apps & Startup to list installed applications and remnants.",
        ));
    } else {
        let selected_app_id = state
            .selected_installed_app()
            .map(|cur| cur.identifier.as_str());
        for (offset, app) in apps[start..end].iter().enumerate() {
            let i = start + offset;
            let id = app.identifier.clone();
            let selected = selected_app_id == Some(app.identifier.as_str());
            let source_label = format!("{:?}", app.source);
            let ver_label = app.version.as_deref().unwrap_or("—");
            let size_label = app
                .estimated_size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "—".to_string());
            let a11y_label = format!(
                "{} • {} • v{} • {}",
                app.name, source_label, ver_label, size_label
            );

            list_inner = list_inner.child(
                row()
                    .key(format!("installed-app-{i}"))
                    .role("button")
                    .label(a11y_label)
                    .w_full()
                    .padding(8.0)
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
                        dispatch(s, tx, GuiAction::SelectInstalledApp(Some(id.clone())));
                    })
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&app.name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format!("{} • v{ver_label}", app.identifier))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate(),
                            ),
                    )
                    .child(neutral_badge(theme, source_label))
                    .child(text(size_label).font(k.ty.mono).color(k.c.text_accent)),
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

    let mut list_pane = col().w_full().min_h(0.0).gap(6.0);
    if let Some(bar) = page_bar {
        list_pane = list_pane.child(bar);
    }
    list_pane = list_pane.child(list_col);

    let inspector_inner = if let Some(app) = state.selected_installed_app() {
        let remnants = state.remnants_for_app(app);
        let remnants_total: u64 = remnants
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
        let mut rcol = col().w_full().gap(10.0);

        rcol = rcol
            .child(kv_row(theme, "Identifier", &app.identifier, true))
            .child(kv_row(theme, "Source", format!("{:?}", app.source), false))
            .child(kv_row(
                theme,
                "Version",
                app.version.as_deref().unwrap_or("—"),
                true,
            ));

        if let Some(install_path) = &app.install_path {
            rcol = rcol.child(kv_row(
                theme,
                "Install Path",
                install_path.display().to_string(),
                true,
            ));
        }
        if let Some(bytes) = app.estimated_size_bytes {
            rcol = rcol.child(kv_row(theme, "Estimated Size", format_bytes(bytes), true));
        }

        // Deletion Mode & Uninstall toggles
        rcol = rcol
            .child(deletion_mode_bar(
                theme,
                lang,
                state.deletion_mode,
                dispatch,
            ))
            .child(
                row()
                    .w_full()
                    .gap(16.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        Switch::new(state.uninstall_keep_data)
                            .label(tr(lang, "gui.apps.keep_personal_data"))
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleUninstallKeepData);
                            })
                            .build(k)
                            .key("apps-keep-personal-data"),
                    )
                    .child(
                        Switch::new(state.uninstall_remnants_only)
                            .label(tr(lang, "gui.apps.remnants_only"))
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleUninstallRemnantsOnly);
                            })
                            .build(k)
                            .key("apps-remnants-only"),
                    ),
            )
            .child({
                let mut action_btns = row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        Button::new(if state.uninstall_remnants_only {
                            tr(lang, "gui.apps.remove_remnants")
                        } else {
                            tr(lang, "gui.apps.uninstall_app")
                        })
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestUninstallApp);
                        })
                        .build(k)
                        .key("apps-uninstall-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "apps.factory_reset"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ScanAppFactoryReset);
                            })
                            .build(k)
                            .key("apps-factory-reset-btn"),
                    );
                if let Some(inst_path) = app.install_path.clone() {
                    action_btns = action_btns.child(
                        Button::new(tr(lang, "apps.forced_uninstall"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ScanForcedUninstall(inst_path.clone()));
                            })
                            .build(k)
                            .key("apps-forced-uninstall-btn"),
                    );
                }
                action_btns
            });

        if let Some((reset_app, reset_remnants)) = &state.factory_reset_preview
            && reset_app.identifier == app.identifier
        {
            let reset_total: u64 = reset_remnants
                .iter()
                .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
            let mut fcol = col().w_full().gap(6.0);
            if reset_remnants.is_empty() {
                fcol = fcol.child(
                    text("No factory-reset config/cache remnants detected.")
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                );
            } else {
                for (ri, rem) in reset_remnants.iter().enumerate() {
                    fcol = fcol.child(
                        row()
                            .key(format!("factory-reset-remnant-{ri}"))
                            .w_full()
                            .padding(6.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.xs)
                            .fill(k.c.layer_02)
                            .child(neutral_badge(theme, format_remnant_kind(rem.kind)))
                            .child(el_wrap_mono(theme, rem.path.display().to_string()))
                            .child(
                                text(format_bytes(rem.size_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_accent),
                            ),
                    );
                }
            }
            let clean_reset_btn = Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(reset_remnants.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanFactoryResetRemnants);
                })
                .build(k)
                .key("apps-factory-reset-clean-btn");
            rcol = rcol.child(section_card(
                theme,
                "app-factory-reset-card",
                tr(lang, "apps.factory_reset"),
                Some(format!(
                    "{} remnant(s) • {}",
                    reset_remnants.len(),
                    format_bytes(reset_total)
                )),
                Some(k.c.warning.fg),
                None,
                vec![clean_reset_btn],
                fcol,
            ));
        }

        if let Some((target_path, forced_remnants)) = &state.forced_uninstall_preview {
            let forced_total: u64 = forced_remnants
                .iter()
                .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
            let mut ucol = col().w_full().gap(6.0);
            for (ri, rem) in forced_remnants.iter().enumerate() {
                ucol = ucol.child(
                    row()
                        .key(format!("forced-uninstall-remnant-{ri}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, format_remnant_kind(rem.kind)))
                        .child(el_wrap_mono(theme, rem.path.display().to_string()))
                        .child(
                            text(format_bytes(rem.size_bytes))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                        ),
                );
            }
            let clean_forced_btn = Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(forced_remnants.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanForcedUninstallRemnants);
                })
                .build(k)
                .key("apps-forced-uninstall-clean-btn");
            rcol = rcol.child(section_card(
                theme,
                "app-forced-uninstall-card",
                tr(lang, "apps.forced_uninstall"),
                Some(format!(
                    "{} • {} remnant(s) ({})",
                    target_path.display(),
                    forced_remnants.len(),
                    format_bytes(forced_total)
                )),
                Some(k.c.danger.fg),
                None,
                vec![clean_forced_btn],
                ucol,
            ));
        }

        // Correlated Remnants list
        let mut rem_col = col().w_full().gap(6.0);
        if remnants.is_empty() {
            rem_col = rem_col.child(
                text("No correlated leftover caches, config, or LaunchAgent remnants detected.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        } else {
            for (ri, rem) in remnants.iter().enumerate() {
                let mut row_el = row()
                    .key(format!("app-remnant-{ri}"))
                    .role("group")
                    .label(format!(
                        "{}: {} ({})",
                        format_remnant_kind(rem.kind),
                        rem.path.display(),
                        format_bytes(rem.size_bytes)
                    ))
                    .w_full()
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, format_remnant_kind(rem.kind)));
                if rem.is_system_scoped() {
                    row_el = row_el.child(status_pill(
                        theme,
                        "System",
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }
                row_el = row_el
                    .child(el_wrap_mono(theme, rem.path.display().to_string()))
                    .child(
                        text(format_bytes(rem.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                    );
                rem_col = rem_col.child(row_el);
            }
        }
        rcol = rcol.child(section_card(
            theme,
            "app-remnants-card",
            format!("Correlated Remnants ({})", remnants.len()),
            Some(format!("Total footprint: {}", format_bytes(remnants_total))),
            None,
            None,
            vec![],
            rem_col,
        ));

        // Official uninstaller warning & post-uninstall ConfigReferences card
        if let Some((ref_app, refs, warning)) = &state.last_uninstall_refs {
            let mut ref_col = col().key("app-uninstall-refs-card").w_full().gap(6.0);
            if let Some(warn_msg) = warning {
                ref_col = ref_col.child(
                    row()
                        .key("app-official-uninstaller-warning")
                        .role("alert")
                        .label(warn_msg.clone())
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .radius(k.radius.sm)
                        .fill(k.c.warning.bg)
                        .border(1.0, k.c.warning.border)
                        .child(
                            text(warn_msg)
                                .font(k.ty.small_medium)
                                .color(k.c.warning.fg)
                                .wrap()
                                .w_full(),
                        ),
                );
            }
            if refs.is_empty() {
                ref_col = ref_col.child(
                    text("No remaining dotfiles/config references matched.")
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                );
            } else {
                for (ci, cfg_ref) in refs.iter().enumerate() {
                    ref_col = ref_col.child(
                        row()
                            .key(format!("app-config-ref-{ci}"))
                            .role("group")
                            .label(format!(
                                "{}:{} ({})",
                                cfg_ref.file.display(),
                                cfg_ref.line,
                                cfg_ref.matched_token
                            ))
                            .w_full()
                            .padding(6.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.xs)
                            .fill(k.c.layer_02)
                            .child(el_wrap_mono(
                                theme,
                                format!("{}:{}", cfg_ref.file.display(), cfg_ref.line),
                            ))
                            .child(neutral_badge(theme, &cfg_ref.matched_token)),
                    );
                }
            }
            rcol = rcol.child(section_card(
                theme,
                "app-post-uninstall-refs",
                format!("Post-Uninstall References ({ref_app})"),
                Some(format!("{} config reference(s) found", refs.len())),
                Some(k.c.warning.fg),
                None,
                vec![],
                ref_col,
            ));
        }

        section_card(
            theme,
            "app-inspector",
            &app.name,
            Some(app.identifier.clone()),
            None,
            None,
            vec![],
            rcol,
        )
    } else {
        empty_state(
            theme,
            "app-inspector-empty",
            "App Inspector",
            "Select an application to inspect remnants, config references, and uninstall options.",
        )
    };

    let inspector = col()
        .w_full()
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(inspector_inner);

    let split = SplitPane::horizontal(state.widgets.split_apps_ratio, list_pane, inspector)
        .key("apps-split")
        .min_sizes(300.0, 280.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_apps_ratio = r;
        })
        .build(k);

    col()
        .w_full()
        .min_h(0.0)
        .gap(8.0)
        .child(filter_row)
        .child(split)
}

fn el_wrap_mono(theme: &BroomieTheme, value: String) -> El {
    let k = &theme.kit;
    rune::el()
        .grow(1.0)
        .shrink()
        .child(text(value).font(k.ty.mono).color(k.c.text_base).truncate())
}

fn render_orphans<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let orphans = state.filtered_orphaned_app_data();

    let total_selected_bytes: u64 = state
        .orphaned_app_data
        .iter()
        .filter(|o| state.selected_orphan_ids.contains(&o.id))
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));

    let conf_options: [(Option<RemnantConfidenceFilter>, &str); 4] = [
        (None, "All"),
        (Some(RemnantConfidenceFilter::High), "High"),
        (Some(RemnantConfidenceFilter::Medium), "Medium"),
        (Some(RemnantConfidenceFilter::Low), "Low"),
    ];

    let mut filter_row = row()
        .key("orphans-confidence-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.apps.filter_confidence")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (opt, label) in conf_options {
        let active = state.orphan_confidence_filter == opt;
        filter_row = filter_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOrphanConfidenceFilter(opt));
                })
                .build(k),
        );
    }

    let action_bar = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(neutral_badge(
            theme,
            format!(
                "{} / {} selected ({})",
                state.selected_orphan_ids.len(),
                orphans.len(),
                format_bytes(total_selected_bytes)
            ),
        ))
        .child(
            Button::new(tr(lang, "gui.apps.clean_orphans"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.selected_orphan_ids.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanOrphans);
                })
                .build(k)
                .key("orphans-clean-btn"),
        );

    let (start, end, page_bar) = pagination_bar(
        theme,
        "orphans",
        GuiListKind::AppsOrphans,
        orphans.len(),
        state,
        dispatch,
    );
    let mut list_col = col().w_full().min_h(0.0).gap(6.0);
    if let Some(bar) = page_bar {
        list_col = list_col.child(bar);
    }
    if orphans.is_empty() {
        list_col = list_col.child(empty_state(
            theme,
            "orphans-empty",
            tr(lang, "gui.apps.tab_orphaned"),
            "No orphaned application remnants match the current filter.",
        ));
    } else {
        for (offset, entry) in orphans[start..end].iter().enumerate() {
            let i = start + offset;
            let id = entry.id.clone();
            let checked = state.selected_orphan_ids.contains(&id);
            let conf_role = match entry.confidence {
                RemnantConfidence::High => k.c.success,
                RemnantConfidence::Medium => k.c.warning,
                RemnantConfidence::Low => k.c.info,
            };
            list_col = list_col.child(
                row()
                    .key(format!("orphan-row-{i}"))
                    .w_full()
                    .padding(10.0)
                    .gap(10.0)
                    .items_start()
                    .radius(k.radius.sm)
                    .fill(if checked { k.c.layer_02 } else { k.c.layer_01 })
                    .border(1.0, k.c.border_muted)
                    .child(
                        Checkbox::new(checked)
                            .label(format!(
                                "{} [{} • {}] — {} ({})",
                                entry.app_guess,
                                format_remnant_confidence(entry.confidence),
                                format_remnant_kind(entry.kind),
                                entry.path.display(),
                                format_bytes(entry.size_bytes)
                            ))
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleOrphanEntry(id.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(4.0)
                            .child(
                                row()
                                    .w_full()
                                    .gap(6.0)
                                    .center_y()
                                    .flex_wrap()
                                    .child(
                                        text(&entry.app_guess)
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base),
                                    )
                                    .child(status_pill(
                                        theme,
                                        format_remnant_confidence(entry.confidence),
                                        conf_role.fg,
                                        conf_role.bg,
                                        conf_role.border,
                                    ))
                                    .child(neutral_badge(theme, format_remnant_kind(entry.kind)))
                                    .child(
                                        text(format_bytes(entry.size_bytes))
                                            .font(k.ty.mono)
                                            .color(k.c.text_accent),
                                    ),
                            )
                            .child(
                                text(entry.path.display().to_string())
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            )
                            .child(
                                text(&entry.reason)
                                    .font(k.ty.small)
                                    .color(k.c.text_faint)
                                    .wrap(),
                            ),
                    ),
            );
        }
    }

    col()
        .w_full()
        .min_h(0.0)
        .gap(8.0)
        .child(filter_row)
        .child(action_bar)
        .child(list_col)
}

fn render_outdated<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let pkgs = state.filtered_outdated_packages();

    let managers: BTreeSet<String> = state
        .outdated_report
        .as_ref()
        .map(|rep| rep.packages.iter().map(|p| p.manager.clone()).collect())
        .unwrap_or_default();

    let mut filter_row = row()
        .key("outdated-manager-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.apps.filter_pkg_mgr")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new("All")
                .variant(if state.outdated_manager_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOutdatedManagerFilter(None));
                })
                .build(k),
        );
    for mgr in managers {
        let active = state
            .outdated_manager_filter
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(&mgr));
        let mgr_val = mgr.clone();
        filter_row = filter_row.child(
            Button::new(mgr)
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
                        GuiAction::SetOutdatedManagerFilter(Some(mgr_val.clone())),
                    );
                })
                .build(k),
        );
    }

    if pkgs.is_empty() {
        return col()
            .w_full()
            .min_h(0.0)
            .gap(8.0)
            .child(filter_row)
            .child(empty_state(
                theme,
                "outdated-empty",
                tr(lang, "gui.apps.tab_outdated"),
                "All checked packages are up to date (or scan has not run yet).",
            ));
    }

    let all_cmds: String = pkgs
        .iter()
        .map(|p| p.update_command.as_str())
        .collect::<Vec<_>>()
        .join(" && ");

    let top_actions = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(neutral_badge(
            theme,
            format!("{} outdated package(s)", pkgs.len()),
        ))
        .child(
            Button::new(tr(lang, "gui.apps.copy_all_updates"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: all_cmds.clone(),
                            toast_message: "Copied all update commands".to_string(),
                        },
                    );
                })
                .build(k)
                .key("outdated-copy-all-btn"),
        );

    let (start, end, page_bar) = pagination_bar(
        theme,
        "outdated",
        GuiListKind::AppsOutdated,
        pkgs.len(),
        state,
        dispatch,
    );
    let mut list_col = col().w_full().min_h(0.0).gap(8.0);
    if let Some(bar) = page_bar {
        list_col = list_col.child(bar);
    }
    for (offset, pkg) in pkgs[start..end].iter().enumerate() {
        let i = start + offset;
        let cmd = pkg.update_command.clone();
        let pkg_label = format!(
            "[{}] {} ({} -> {})",
            pkg.manager, pkg.name, pkg.current_version, pkg.latest_version
        );
        list_col = list_col.child(
            row()
                .key(format!("outdated-pkg-{i}"))
                .role("group")
                .label(pkg_label)
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(4.0)
                        .child(
                            row()
                                .gap(6.0)
                                .center_y()
                                .child(neutral_badge(theme, &pkg.manager))
                                .child(text(&pkg.name).font(k.ty.ui_medium).color(k.c.text_base))
                                .child(
                                    text(format!(
                                        "{} -> {}",
                                        pkg.current_version, pkg.latest_version
                                    ))
                                    .font(k.ty.mono)
                                    .color(k.c.text_accent),
                                ),
                        )
                        .child(copyable_command_box(
                            theme,
                            &format!("outdated-cmd-{i}"),
                            &cmd,
                            "Update command copied",
                            dispatch,
                        )),
                ),
        );
    }

    col()
        .w_full()
        .min_h(0.0)
        .gap(8.0)
        .child(filter_row)
        .child(top_actions)
        .child(list_col)
}

fn render_startup<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let query = state.search_query.trim().to_ascii_lowercase();
    let entries: Vec<_> = state
        .startup_entries
        .iter()
        .filter(|entry| {
            if query.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {} {:?} {}",
                entry.name,
                entry.id,
                entry.command,
                entry.backend,
                entry
                    .source_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            )
            .to_ascii_lowercase();
            hay.contains(&query)
        })
        .collect();

    if entries.is_empty() {
        return empty_state(
            theme,
            "startup-empty",
            tr(lang, "gui.apps.tab_startup"),
            "No startup items match the current search filter.",
        );
    }

    let (start, end, page_bar) = pagination_bar(
        theme,
        "startup",
        GuiListKind::AppsStartup,
        entries.len(),
        state,
        dispatch,
    );
    let mut out = col().w_full().min_h(0.0).gap(6.0);
    if let Some(bar) = page_bar {
        out = out.child(bar);
    }
    for (offset, entry) in entries[start..end].iter().enumerate() {
        let i = start + offset;
        let id = entry.id.clone();
        let next_enabled = !entry.enabled;
        let backend_label = format_startup_backend(entry.backend);
        let source_detail = entry
            .source_path
            .as_ref()
            .map(|p| format!(" • {}", p.display()))
            .unwrap_or_default();
        out = out.child(
            row()
                .key(format!("startup-row-{i}"))
                .role("group")
                .label(format!(
                    "{} ({backend_label}): {}",
                    entry.name, entry.command
                ))
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(3.0)
                        .child(
                            row()
                                .gap(6.0)
                                .center_y()
                                .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
                                .child(neutral_badge(theme, backend_label)),
                        )
                        .child(
                            text(format!("{}{source_detail}", entry.command))
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .wrap(),
                        ),
                )
                .child(
                    Switch::new(entry.enabled)
                        .label(if entry.enabled {
                            tr(lang, "gui.apps.startup_enabled")
                        } else {
                            tr(lang, "gui.apps.startup_disabled")
                        })
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetStartupEnabled {
                                    id: id.clone(),
                                    enabled: next_enabled,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("startup-switch-{i}")),
                ),
        );
    }
    out
}

fn is_critical_extension_flag(flag: &str) -> bool {
    matches!(
        flag,
        "<all_urls>"
            | "*://*/*"
            | "http://*/*"
            | "https://*/*"
            | "debugger"
            | "webRequestBlocking"
            | "cookies"
            | "nativeMessaging"
    )
}

fn render_extensions<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let exts: Vec<&BrowserExtensionInfo> = state.filtered_browser_extensions();
    let flagged_count = exts.iter().filter(|e| !e.risk_flags.is_empty()).count();

    let bar = row()
        .key("extensions-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(neutral_badge(
            theme,
            format!("{} {}", exts.len(), tr(lang, "privacy.extensions")),
        ))
        .child(status_pill(
            theme,
            format!(
                "{flagged_count} {}",
                tr(lang, "privacy.extension_high_risk")
            ),
            if flagged_count > 0 {
                k.c.danger.fg
            } else {
                k.c.success.fg
            },
            if flagged_count > 0 {
                k.c.danger.bg
            } else {
                k.c.success.bg
            },
            if flagged_count > 0 {
                k.c.danger.border
            } else {
                k.c.success.border
            },
        ))
        .child(spacer())
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ListBrowserExtensions);
                })
                .build(k)
                .key("extensions-refresh-btn"),
        );

    if exts.is_empty() {
        return col()
            .w_full()
            .min_h(0.0)
            .gap(8.0)
            .child(bar)
            .child(empty_state(
                theme,
                "extensions-empty",
                tr(lang, "privacy.extensions"),
                tr(lang, "privacy.extension_high_risk"),
            ));
    }

    let mut list_col = col().w_full().min_h(0.0).gap(6.0);
    for (idx, ext) in exts.iter().take(60).enumerate() {
        let has_critical = ext
            .risk_flags
            .iter()
            .any(|f| is_critical_extension_flag(f.as_str()));
        let mut badge_row = row()
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(text(&ext.name).font(k.ty.ui_medium).color(k.c.text_base))
            .child(neutral_badge(theme, format!("v{}", ext.version)))
            .child(neutral_badge(
                theme,
                format!("{} ({})", ext.browser, ext.profile),
            ));

        if let Some(enabled) = ext.enabled {
            badge_row = badge_row.child(neutral_badge(
                theme,
                if enabled {
                    tr(lang, "gui.apps.startup_enabled")
                } else {
                    tr(lang, "gui.apps.startup_disabled")
                },
            ));
        }

        if !ext.risk_flags.is_empty() {
            let role = if has_critical {
                k.c.danger
            } else {
                k.c.warning
            };
            badge_row = badge_row.child(
                status_pill(
                    theme,
                    tr(lang, "privacy.extension_high_risk"),
                    role.fg,
                    role.bg,
                    role.border,
                )
                .key(format!("browser-ext-risk-{idx}")),
            );
            for flag in &ext.risk_flags {
                let flag_role = if is_critical_extension_flag(flag.as_str()) {
                    k.c.danger
                } else {
                    k.c.warning
                };
                badge_row = badge_row.child(status_pill(
                    theme,
                    flag,
                    flag_role.fg,
                    flag_role.bg,
                    flag_role.border,
                ));
            }
        }

        list_col = list_col.child(
            row()
                .key(format!("browser-ext-row-{idx}"))
                .role("group")
                .label(format!(
                    "{} ({} {}) — {} flags",
                    ext.name,
                    ext.browser,
                    ext.profile,
                    ext.risk_flags.len()
                ))
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(
                    1.0,
                    if has_critical {
                        k.c.danger.border
                    } else if !ext.risk_flags.is_empty() {
                        k.c.warning.border
                    } else {
                        k.c.border_muted
                    },
                )
                .child(
                    col().grow(1.0).shrink().gap(4.0).child(badge_row).child(
                        text(format!(
                            "{} • {} • perms: {}",
                            ext.id,
                            ext.path.display(),
                            if ext.permissions.is_empty() {
                                "—".to_string()
                            } else {
                                ext.permissions.join(", ")
                            }
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                    ),
                )
                .child(
                    text(format_bytes(ext.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                ),
        );
    }

    col()
        .w_full()
        .min_h(0.0)
        .gap(8.0)
        .child(bar)
        .child(list_col)
}

fn trust_badge(theme: &BroomieTheme, lang: broomie_core::Language, status: TrustStatus) -> El {
    let k = &theme.kit;
    match status {
        TrustStatus::VerifiedOs => status_pill(
            theme,
            tr(lang, "persistence.verified_os"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        TrustStatus::VerifiedThirdParty => status_pill(
            theme,
            tr(lang, "persistence.verified_3p"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ),
        TrustStatus::Unsigned => status_pill(
            theme,
            tr(lang, "persistence.unsigned"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        TrustStatus::InvalidSignature => status_pill(
            theme,
            tr(lang, "persistence.invalid_sig"),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        TrustStatus::MissingBinary => status_pill(
            theme,
            tr(lang, "persistence.missing"),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        TrustStatus::Unknown => neutral_badge(theme, "Unknown"),
    }
}

fn render_persistence<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let vt_configured = state
        .config
        .virustotal_api_key
        .as_deref()
        .is_some_and(|key| !key.trim().is_empty());

    let mut bar = row()
        .key("persistence-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Switch::new(state.persistence_hide_verified_os)
                .label(tr(lang, "persistence.hide_verified_os"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePersistenceHideVerifiedOs);
                })
                .build(k)
                .key("persistence-hide-verified-os-switch"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AuditPersistence);
                })
                .build(k)
                .key("persistence-refresh-btn"),
        );

    if let Some(report) = &state.persistence_audit {
        bar = bar
            .child(neutral_badge(
                theme,
                format!("{} total", report.total_count),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "persistence.unsigned"),
                    report.unsigned_count
                ),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "persistence.invalid_sig"),
                    report.invalid_sig_count
                ),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "persistence.missing"),
                    report.missing_binary_count
                ),
            ));
    }

    let mut out = col()
        .key("view-persistence")
        .w_full()
        .min_h(0.0)
        .gap(10.0)
        .child(bar);

    if let Some(verdict) = &state.last_vt_verdict {
        let flagged = verdict.malicious + verdict.suspicious;
        let role = if flagged > 0 { k.c.danger } else { k.c.info };
        out = out.child(
            row()
                .key("persistence-vt-verdict")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(role.bg)
                .border(1.0, role.border)
                .child(text(&verdict.detail).font(k.ty.small_medium).color(role.fg))
                .child(spacer())
                .child(
                    Button::new("Copy Permalink")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx({
                            let link = verdict.permalink.clone();
                            move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        text: link.clone(),
                                        toast_message: "VirusTotal link copied".to_string(),
                                    },
                                );
                            }
                        })
                        .build(k),
                ),
        );
    }

    let entries = state.filtered_persistence_entries();
    if entries.is_empty() {
        return out.child(empty_state(
            theme,
            "persistence-empty",
            tr(lang, "persistence.title"),
            "Run Refresh to audit launch agents, systemd units, cron jobs, and startup items.",
        ));
    }

    let mut list_col = col().w_full().min_h(0.0).gap(6.0);
    for (idx, entry) in entries.iter().take(80).enumerate() {
        let mut badge_row = row()
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
            .child(trust_badge(theme, lang, entry.trust.status))
            .child(neutral_badge(theme, format!("{:?}", entry.category)))
            .child(neutral_badge(theme, format!("{:?}", entry.scope)));

        if let Some(pub_name) = &entry.trust.publisher {
            badge_row = badge_row.child(neutral_badge(theme, pub_name));
        }
        for note in &entry.risk_notes {
            badge_row = badge_row.child(status_pill(
                theme,
                note,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }

        let exe_text = entry
            .executable_path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| entry.command_line.clone())
            .unwrap_or_else(|| entry.id.clone());

        let mut row_el = row()
            .key(format!("persistence-row-{idx}"))
            .role("group")
            .label(format!("{} ({:?})", entry.name, entry.trust.status))
            .w_full()
            .padding(10.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_muted)
            .child(
                col().grow(1.0).shrink().gap(4.0).child(badge_row).child(
                    text(format!("{exe_text} • {}", entry.trust.detail))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
            );

        if vt_configured && let Some(sha) = &entry.trust.sha256 {
            let sha_owned = sha.clone();
            row_el = row_el.child(
                Button::new(tr(lang, "persistence.vt_lookup"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::LookupVirusTotalHash(sha_owned.clone()));
                    })
                    .build(k)
                    .key(format!("persistence-vt-lookup-btn-{idx}")),
            );
        }

        list_col = list_col.child(row_el);
    }

    out.child(list_col)
}
