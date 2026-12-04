//! Apps & Startup view: Uninstaller & Remnants, Orphaned App Data, Outdated Packages, Startup Manager.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use broomie_core::analyzer::{
    BrowserExtensionInfo, PersistenceCategory, RemnantConfidence, StartupBackend, UpgradeDecision,
};
use broomie_core::platform::TrustStatus;
use broomie_i18n::tr;
use rune::{Align, Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, SortDir, Switch, Table, TableColumn,
    TableStyle, TextInput, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, empty_state, hub_tabs_bar, kv_row, neutral_badge, section_card,
    status_pill,
};
use crate::state::tools::is_dev_package_manager;
use crate::state::{
    AppSortBy, AppsSubView, FilePickTarget, GuiAction, GuiListKind, GuiState,
    RemnantConfidenceFilter, format_bytes, format_remnant_confidence, format_remnant_kind,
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
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let (_win_w, win_h) = cx.window_size();

    let tab_specs: Vec<(&str, bool, GuiAction)> = AppsSubView::ALL
        .iter()
        .map(|&v| {
            (
                tr(lang, v.i18n_key()),
                state.apps_subview == v,
                GuiAction::SetAppsSubView(v),
            )
        })
        .collect();

    let counts_pill = neutral_badge(
        theme,
        format!(
            "{} apps · {} orphans · {} updates · {} startup · {} ext",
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

    let trailing = row()
        .gap(8.0)
        .center_y()
        .flex_wrap()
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

    let header = el()
        .key("apps-summary")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar(
            theme,
            "apps-subview-tabs",
            &tab_specs,
            Some(trailing),
            dispatch,
        ));

    let body = match state.apps_subview {
        AppsSubView::Uninstaller => render_uninstaller(host, state, theme, win_h, dispatch),
        AppsSubView::Orphans => render_orphans(state, theme, dispatch),
        AppsSubView::Outdated => render_outdated(state, theme, dispatch),
        AppsSubView::Startup => render_startup(state, theme, dispatch),
        AppsSubView::Extensions => render_extensions(state, theme, dispatch),
        AppsSubView::Persistence => render_persistence(state, theme, dispatch),
    };

    col()
        .key("view-apps-startup")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(header)
        .child(body)
}

fn render_uninstaller<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    win_h: f32,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let apps = state.filtered_installed_apps();
    let table_max_h = (win_h - 330.0).clamp(220.0, 560.0);

    let search_input = el().w(260.0).shrink().min_w(160.0).child(
        TextInput::new(&state.widgets.apps_search_edit)
            .placeholder("Search apps by name, identifier, version, or path...")
            .label("Search installed apps")
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.apps_search_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().widgets.apps_search_edit.text.clone();
                dispatch(s, tx, GuiAction::SetAppsSearchQuery(q));
            })
            .build(k)
            .key("apps-search-input"),
    );

    let mut search_sort_row = row()
        .key("apps-search-sort-bar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(search_input)
        .child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(state.apps_search_query.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().widgets.apps_search_edit.clear();
                    dispatch(s, tx, GuiAction::SetAppsSearchQuery(String::new()));
                })
                .build(k)
                .key("apps-search-clear-btn"),
        )
        .child(
            text(format!("{}:", tr(lang, "key.sort")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );

    for sort_by in AppSortBy::ALL {
        let active = state.apps_sort_by == sort_by;
        search_sort_row = search_sort_row.child(
            Button::new(sort_by.label())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAppsSortBy(sort_by));
                })
                .build(k)
                .key(format!("apps-sort-{}", sort_by.key_slug())),
        );
    }
    search_sort_row = search_sort_row.child(
        Button::new(if state.apps_sort_desc {
            "↓ Desc"
        } else {
            "↑ Asc"
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleAppsSortDir);
        })
        .build(k)
        .key("apps-sort-dir-btn"),
    );

    let sources: BTreeSet<String> = state
        .installed_apps
        .iter()
        .map(|a| format!("{:?}", a.source))
        .collect();

    let mut filter_row = row()
        .key("apps-source-filters")
        .w_full()
        .min_w(0.0)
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

    let table_section = if apps.is_empty() {
        empty_state(
            theme,
            "apps-empty",
            tr(lang, "gui.apps.tab_uninstaller"),
            "No installed applications match the current filter (or refresh Apps & Startup).",
        )
    } else {
        let theme_cell = theme.clone();
        let accent = k.c.text_accent;
        let table = Table::new(
            |s: &S| &s.gui().widgets.apps_table,
            |s: &mut S| &mut s.gui_mut().widgets.apps_table,
            |s: &S| s.gui().filtered_installed_apps().len(),
            |s: &S, i| {
                s.gui()
                    .filtered_installed_apps()
                    .get(i)
                    .map(|a| Cow::Owned(a.identifier.clone()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("name", "Application")
                .flex(2.2)
                .min(180.0)
                .sortable(),
        )
        .column(TableColumn::new("version", "Version").width(92.0).min(72.0))
        .column(
            TableColumn::new("installed", "Installed")
                .width(104.0)
                .min(84.0)
                .sortable(),
        )
        .column(
            TableColumn::new("source", "Source")
                .width(96.0)
                .min(76.0)
                .sortable(),
        )
        .column(
            TableColumn::new("size", "Size")
                .width(104.0)
                .min(80.0)
                .align(Align::End)
                .sortable(),
        )
        .style(TableStyle {
            row_height: 44.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let list = s.gui().filtered_installed_apps();
            let Some(app) = list.get(i) else {
                return Cell::text("");
            };
            match col_id {
                "name" => {
                    let is_system = app.is_system_app();
                    let mut name_row = row().w_full().min_w(0.0).gap(6.0).center_y().child(
                        text(&app.name)
                            .font(theme_cell.kit.ty.ui_medium)
                            .color(theme_cell.kit.c.text_base)
                            .truncate()
                            .shrink(),
                    );
                    if is_system {
                        name_row = name_row.child(
                            status_pill(
                                &theme_cell,
                                tr(lang, "gui.apps.system_app_badge"),
                                theme_cell.kit.c.warning.fg,
                                theme_cell.kit.c.warning.bg,
                                theme_cell.kit.c.warning.border,
                            )
                            .key(format!("installed-app-system-badge-{i}")),
                        );
                    }
                    Cell::el(
                        col()
                            .key(format!("installed-app-{i}"))
                            .w_full()
                            .min_w(0.0)
                            .gap(1.0)
                            .child(name_row)
                            .child(
                                text(&app.identifier)
                                    .font(theme_cell.kit.ty.small)
                                    .color(theme_cell.kit.c.text_faint)
                                    .truncate(),
                            ),
                    )
                }
                "version" => Cell::text(app.version.as_deref().unwrap_or("—"))
                    .muted()
                    .mono(),
                "installed" => Cell::text(
                    app.installed_at
                        .map(|dt| dt.format("%Y-%m-%d").to_string())
                        .unwrap_or_else(|| "—".to_string()),
                )
                .muted()
                .mono(),
                "source" => Cell::el(neutral_badge(&theme_cell, format!("{:?}", app.source))),
                _ => Cell::text(
                    app.estimated_size_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "—".to_string()),
                )
                .mono()
                .color(accent),
            }
        })
        .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
            let sort = match col_id {
                "size" => AppSortBy::Size,
                "installed" => AppSortBy::InstallDate,
                "source" => AppSortBy::Source,
                _ => AppSortBy::Name,
            };
            s.gui_mut().apps_sort_by = sort;
            s.gui_mut().apps_sort_desc = matches!(dir, SortDir::Descending);
            let _ = tx;
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SelectInstalledApp(Some(row_id.to_string())),
            );
        })
        .build(host, k);

        let table_h = (apps.len() as f32 * 42.0 + 38.0).clamp(160.0, table_max_h);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(search_sort_row)
        .child(filter_row)
        .child(table_section)
        .child(render_install_trace_card(state, theme, dispatch))
}

fn render_install_trace_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let controls = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            TextInput::new(&state.widgets.install_trace_app_edit)
                .placeholder("Application name (e.g. MyApp)...")
                .width(Some(240.0))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.install_trace_app_edit)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let val = s.gui().widgets.install_trace_app_edit.text.clone();
                    dispatch(s, tx, GuiAction::SetInstallTraceAppName(val));
                })
                .build(k)
                .key("install-trace-app-input"),
        )
        .child(
            Button::new(tr(lang, "install_trace.capture_before"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let label = s.gui().install_trace_app_name.trim().to_string();
                    let resolved = if label.is_empty() {
                        "pre-install".to_string()
                    } else {
                        label
                    };
                    dispatch(s, tx, GuiAction::CaptureInstallBaseline { label: resolved });
                })
                .build(k)
                .key("install-trace-capture-btn"),
        )
        .child(
            Button::new(tr(lang, "install_trace.diff_after"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.install_baseline.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let app_name = s.gui().install_trace_app_name.trim().to_string();
                    let resolved = if app_name.is_empty() {
                        s.gui()
                            .install_baseline
                            .as_ref()
                            .map(|b| b.label.clone())
                            .unwrap_or_else(|| "Traced App".to_string())
                    } else {
                        app_name
                    };
                    dispatch(s, tx, GuiAction::DiffInstallTrace { app_name: resolved });
                })
                .build(k)
                .key("install-trace-diff-btn"),
        )
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshInstallTraces);
                })
                .build(k)
                .key("install-trace-refresh-btn"),
        );

    let mut body = col().w_full().gap(8.0).child(controls);

    if let Some(baseline) = &state.install_baseline {
        body = body.child(
            row()
                .key("install-trace-baseline-active")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(status_pill(
                    theme,
                    tr(lang, "install_trace.capture_before"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ))
                .child(
                    text(format!(
                        "{} • {} tracked entries • {} root(s) • {}",
                        baseline.label,
                        baseline.entries.len(),
                        baseline.roots.len(),
                        baseline.captured_at.format("%H:%M:%S UTC"),
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
                ),
        );
    }

    if let Some(diff) = &state.install_diff_report {
        let mut diff_box = col()
            .key("install-trace-diff-summary")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.success.border)
            .child(kv_row(
                theme,
                &diff.app_name,
                format!(
                    "{} added ({}) • {} modified",
                    diff.added_paths.len(),
                    format_bytes(diff.total_added_bytes),
                    diff.modified_paths.len(),
                ),
                true,
            ));
        for entry in diff.added_paths.iter().take(6) {
            diff_box = diff_box.child(
                text(format!(
                    "+ {} ({})",
                    entry.path.display(),
                    format_bytes(entry.size_bytes)
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate(),
            );
        }
        body = body.child(diff_box);
    }

    body = body.child(
        text(tr(lang, "install_trace.saved_traces"))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );

    if state.install_traces.is_empty() {
        body = body.child(empty_state(
            theme,
            "install-trace-empty",
            tr(lang, "install_trace.saved_traces"),
            tr(lang, "install_trace.empty"),
        ));
    } else {
        let mut traces_col = col().w_full().gap(6.0);
        for (idx, trace) in state.install_traces.iter().enumerate() {
            let tid_clean = trace.id.clone();
            let tid_delete = trace.id.clone();
            let can_clean = !trace.added_paths.is_empty();
            traces_col = traces_col.child(
                row()
                    .key(format!("install-trace-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&trace.app_name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(format!(
                                    "{} added ({}) • {} modified • {}",
                                    trace.added_paths.len(),
                                    format_bytes(trace.total_added_bytes),
                                    trace.modified_paths.len(),
                                    trace.created_at.format("%Y-%m-%d %H:%M UTC"),
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "install_trace.clean_traced"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(!can_clean)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CleanInstallTrace(tid_clean.clone()));
                            })
                            .build(k)
                            .key(format!("install-trace-clean-btn-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "settings.remove_item"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDeleteInstallTrace(tid_delete.clone()),
                                );
                            })
                            .build(k)
                            .key(format!("install-trace-delete-btn-{idx}")),
                    ),
            );
        }
        body = body.child(traces_col);
    }

    section_card(
        theme,
        "apps-install-trace-card",
        tr(lang, "install_trace.title"),
        Some(tr(lang, "install_trace.saved_traces").to_string()),
        Some(k.c.info.fg),
        None,
        vec![neutral_badge(
            theme,
            format!("{} traces", state.install_traces.len()),
        )],
        body,
    )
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

fn manager_display_info(manager: &str) -> (Cow<'_, str>, &'static str) {
    match manager.to_ascii_lowercase().as_str() {
        "brew" => (Cow::Borrowed("Homebrew"), "OS"),
        "mas" => (Cow::Borrowed("Mac App Store"), "OS"),
        "sparkle" => (Cow::Borrowed("Sparkle"), "App"),
        "winget" => (Cow::Borrowed("Winget"), "OS"),
        "scoop" => (Cow::Borrowed("Scoop"), "OS"),
        "choco" => (Cow::Borrowed("Chocolatey"), "OS"),
        "pacman" => (Cow::Borrowed("Pacman"), "OS"),
        "apt" => (Cow::Borrowed("APT"), "OS"),
        "dnf" => (Cow::Borrowed("DNF"), "OS"),
        "flatpak" => (Cow::Borrowed("Flatpak"), "OS"),
        "snap" => (Cow::Borrowed("Snap"), "OS"),
        "nix" => (Cow::Borrowed("Nix"), "OS"),
        "rustup" => (Cow::Borrowed("Rustup"), "Dev"),
        "cargo" => (Cow::Borrowed("Cargo"), "Dev"),
        "go" => (Cow::Borrowed("Go"), "Dev"),
        "bun" => (Cow::Borrowed("Bun"), "Dev"),
        "npm" => (Cow::Borrowed("npm"), "Dev"),
        "pnpm" => (Cow::Borrowed("pnpm"), "Dev"),
        "yarn" => (Cow::Borrowed("Yarn"), "Dev"),
        "deno" => (Cow::Borrowed("Deno"), "Dev"),
        "uv" => (Cow::Borrowed("uv"), "Dev"),
        "pip" => (Cow::Borrowed("pip"), "Dev"),
        "pipx" => (Cow::Borrowed("pipx"), "Dev"),
        "mise" => (Cow::Borrowed("mise"), "Dev"),
        "gem" => (Cow::Borrowed("RubyGems"), "Dev"),
        "composer" => (Cow::Borrowed("Composer"), "Dev"),
        _ => (
            Cow::Owned(manager.to_string()),
            if is_dev_package_manager(manager) {
                "Dev"
            } else {
                "OS"
            },
        ),
    }
}

fn render_outdated<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let pkgs = state.filtered_outdated_packages();

    let universal_card = render_universal_upgrade_card(state, theme, dispatch);

    let mut manager_counts: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(rep) = &state.outdated_report {
        for p in &rep.packages {
            *manager_counts
                .entry(p.manager.to_ascii_lowercase())
                .or_insert(0) += 1;
        }
    }
    if let Some(plan) = &state.universal_upgrade_plan {
        for item in &plan.items {
            *manager_counts
                .entry(item.candidate.manager.to_ascii_lowercase())
                .or_insert(0) += 1;
        }
    }

    let has_os = manager_counts.keys().any(|m| !is_dev_package_manager(m));
    let has_dev = manager_counts.keys().any(|m| is_dev_package_manager(m));

    let mut filter_row = row()
        .key("outdated-manager-filters")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.apps.filter_pkg_mgr")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new(tr(lang, "upgrade.filter_all"))
                .variant(if state.outdated_manager_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOutdatedManagerFilter(None));
                })
                .build(k)
                .key("outdated-filter-all"),
        );
    if has_os {
        let active = state.outdated_manager_filter.as_deref() == Some("cat:os");
        filter_row = filter_row.child(
            Button::new(tr(lang, "upgrade.filter_os"))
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
                        GuiAction::SetOutdatedManagerFilter(Some("cat:os".to_string())),
                    );
                })
                .build(k)
                .key("outdated-filter-cat-os"),
        );
    }
    if has_dev {
        let active = state.outdated_manager_filter.as_deref() == Some("cat:dev");
        filter_row = filter_row.child(
            Button::new(tr(lang, "upgrade.filter_dev"))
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
                        GuiAction::SetOutdatedManagerFilter(Some("cat:dev".to_string())),
                    );
                })
                .build(k)
                .key("outdated-filter-cat-dev"),
        );
    }
    for (mgr, count) in manager_counts {
        let active = state
            .outdated_manager_filter
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(&mgr));
        let (label, _) = manager_display_info(&mgr);
        let mgr_val = mgr.clone();
        filter_row = filter_row.child(
            Button::new(format!("{label} ({count})"))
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
                .build(k)
                .key(format!("outdated-filter-{mgr}")),
        );
    }

    if pkgs.is_empty() {
        return col()
            .w_full()
            .min_h(0.0)
            .gap(10.0)
            .child(universal_card)
            .child(filter_row)
            .child(empty_state(
                theme,
                "outdated-empty",
                tr(lang, "gui.apps.tab_outdated"),
                tr(lang, "upgrade.empty"),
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
        .gap(10.0)
        .child(universal_card)
        .child(filter_row)
        .child(top_actions)
        .child(list_col)
}

fn render_universal_upgrade_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let filtered_plan = state.filtered_universal_upgrade_plan();
    let ready_count = filtered_plan.as_ref().map_or(0, |p| p.ready_count);
    let snap_enabled = state
        .universal_upgrade_plan
        .as_ref()
        .map_or(state.config.pre_upgrade_snapshot, |p| {
            p.policy.pre_upgrade_snapshot
        });
    let cooldown_days = state
        .universal_upgrade_plan
        .as_ref()
        .map_or(state.config.min_release_age_days, |p| {
            p.policy.min_release_age_days
        });

    let preview_btn = Button::new(tr(lang, "upgrade.preview_plan"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::PlanUniversalUpgrade);
        })
        .build(k)
        .key("upgrade-preview-plan-btn");

    let dry_run_btn = Button::new("Dry-Run")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(ready_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::RequestApplyUniversalUpgrade { dry_run: true },
            );
        })
        .build(k)
        .key("upgrade-dry-run-btn");

    let apply_btn = Button::new(tr(lang, "upgrade.apply_ready"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(ready_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::RequestApplyUniversalUpgrade { dry_run: false },
            );
        })
        .build(k)
        .key("upgrade-apply-ready-btn");

    let export_bundle_btn = Button::new(tr(lang, "upgrade.bundle_export"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ExportMachineBundle { out_path: None });
        })
        .build(k)
        .key("upgrade-bundle-export-btn");

    let diff_bundle_btn = Button::new(tr(lang, "upgrade.bundle_diff"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::MachineBundleBaseline),
            );
        })
        .build(k)
        .key("upgrade-bundle-diff-btn");

    let mut body = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                status_pill(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "upgrade.snapshot_hook"),
                        if snap_enabled { "Enabled" } else { "Off" }
                    ),
                    if snap_enabled {
                        k.c.success.fg
                    } else {
                        k.c.text_muted
                    },
                    if snap_enabled {
                        k.c.success.bg
                    } else {
                        k.c.layer_02
                    },
                    if snap_enabled {
                        k.c.success.border
                    } else {
                        k.c.border_muted
                    },
                )
                .key("upgrade-snapshot-indicator"),
            )
            .child(neutral_badge(theme, format!("Cooldown: {cooldown_days}d")))
            .child(
                text(tr(lang, "upgrade.cooldown_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            ),
    );

    if let Some(plan) = &filtered_plan {
        let full_checked = &plan.checked_managers;
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .child(status_pill(
                    theme,
                    format!("{}: {}", tr(lang, "upgrade.status_ready"), plan.ready_count),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "upgrade.status_pinned"),
                        plan.skipped_pinned_count
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "upgrade.status_cooldown"),
                        plan.skipped_cooldown_count
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "upgrade.status_manual"),
                        plan.manual_only_count
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!("{} manager(s) checked", full_checked.len()),
                )),
        );

        if !full_checked.is_empty() {
            let mut checked_row = row()
                .key("upgrade-checked-managers-row")
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(format!("{}:", tr(lang, "upgrade.checked_managers")))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                );
            for mgr in full_checked {
                let (label, _) = manager_display_info(mgr);
                checked_row = checked_row.child(neutral_badge(theme, label));
            }
            body = body.child(checked_row);
        }

        if plan.items.is_empty()
            && state
                .universal_upgrade_plan
                .as_ref()
                .is_some_and(|full| !full.items.is_empty())
        {
            body = body.child(
                text(tr(lang, "upgrade.filter_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        }

        for (idx, item) in plan.items.iter().take(30).enumerate() {
            let (dec_label, dec_role) = match &item.decision {
                UpgradeDecision::Ready => {
                    (tr(lang, "upgrade.status_ready").to_string(), k.c.success)
                }
                UpgradeDecision::SkippedPinned => {
                    (tr(lang, "upgrade.status_pinned").to_string(), k.c.info)
                }
                UpgradeDecision::SkippedCooldown {
                    age_days,
                    required_days,
                } => (
                    format!(
                        "{} ({age_days}d < {required_days}d)",
                        tr(lang, "upgrade.status_cooldown")
                    ),
                    k.c.warning,
                ),
                UpgradeDecision::SkippedFiltered => ("Filtered".to_string(), k.c.info),
                UpgradeDecision::ManualOnly { reason } => (
                    format!("{}: {reason}", tr(lang, "upgrade.status_manual")),
                    k.c.warning,
                ),
            };
            let (mgr_label, mgr_cat) = manager_display_info(&item.candidate.manager);
            body = body.child(
                col()
                    .key(format!("upgrade-plan-item-{idx}"))
                    .role("group")
                    .label(format!(
                        "[{}] {} ({} -> {}) — {dec_label}",
                        item.candidate.manager,
                        item.candidate.name,
                        item.candidate.current_version,
                        item.candidate.latest_version
                    ))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .flex_wrap()
                            .child(neutral_badge(theme, format!("[{mgr_cat}] {mgr_label}")))
                            .child(
                                text(&item.candidate.name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .wrap(),
                            )
                            .child(
                                text(format!(
                                    "{} -> {}",
                                    item.candidate.current_version, item.candidate.latest_version
                                ))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                            )
                            .child(spacer())
                            .child(status_pill(
                                theme,
                                dec_label,
                                dec_role.fg,
                                dec_role.bg,
                                dec_role.border,
                            )),
                    )
                    .child(
                        text(format!(
                            "{}: {}",
                            tr(lang, "upgrade.cmd_label"),
                            item.candidate.update_command
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .wrap(),
                    ),
            );
        }
    } else {
        body = body.child(
            text(tr(lang, "upgrade.plan_empty_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    if let Some(res) = &state.universal_upgrade_result {
        let mut res_col = col()
            .key("upgrade-apply-result")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                tr(lang, "upgrade.result_title"),
                format!(
                    "{} succeeded, {} failed, {} skipped{}",
                    res.succeeded,
                    res.failed,
                    res.skipped,
                    if res.dry_run { " [Dry-Run]" } else { "" }
                ),
                true,
            ));
        if let Some(snap) = &res.snapshot {
            res_col = res_col.child(kv_row(
                theme,
                tr(lang, "upgrade.snapshot_hook"),
                format!("{} — {}", snap.provider, snap.detail),
                false,
            ));
        }
        body = body.child(res_col);
    }

    if let Some(bundle) = &state.machine_bundle {
        let mut bundle_summary = format!(
            "# Broomie Machine Bundle (schema v{})\nos={}\narch={}\nhostname={}\nmanagers={}\n",
            bundle.schema_version,
            bundle.os,
            bundle.arch,
            bundle.hostname,
            bundle.managers.join(","),
        );
        for pkg in &bundle.packages {
            bundle_summary.push_str(&format!("{}:{}@{}\n", pkg.manager, pkg.name, pkg.version));
        }
        body = body.child(
            row()
                .key("upgrade-machine-bundle-card")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(format!(
                        "Bundle ({} / {}): {} package(s) across {} manager(s), {} Sparkle app(s)",
                        bundle.os,
                        bundle.arch,
                        bundle.packages.len(),
                        bundle.managers.len(),
                        bundle.sparkle_apps.len()
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Button::new("Copy Bundle")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    text: bundle_summary.clone(),
                                    toast_message: "Copied Machine Bundle manifest".to_string(),
                                },
                            );
                        })
                        .build(k)
                        .key("upgrade-bundle-copy-btn"),
                ),
        );
    }

    if let Some(diff) = &state.machine_bundle_diff {
        body = body.child(
            kv_row(
                theme,
                tr(lang, "upgrade.bundle_diff"),
                format!(
                    "+{} added • -{} removed • ~{} changed • {} unchanged",
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len(),
                    diff.unchanged_count
                ),
                true,
            )
            .key("upgrade-machine-bundle-diff"),
        );
    }

    section_card(
        theme,
        "apps-universal-upgrade-card",
        tr(lang, "upgrade.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![
            preview_btn,
            dry_run_btn,
            apply_btn,
            export_bundle_btn,
            diff_bundle_btn,
        ],
        body,
    )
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
            .child(if entry.category == PersistenceCategory::AgentHook {
                status_pill(
                    theme,
                    "AgentHook",
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )
                .key(format!("persistence-agent-hook-badge-{idx}"))
            } else {
                neutral_badge(theme, format!("{:?}", entry.category))
            })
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
