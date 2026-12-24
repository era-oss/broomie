//! Apps & Startup view: Uninstaller & Remnants, Orphaned App Data, Outdated Packages, Startup Manager.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use broomie_core::analyzer::{
    AppSource, BatchUninstallItem, BatchUninstallStatus, BrowserExtensionInfo, InstalledApp,
    PersistenceCategory, RemnantConfidence, RemnantKind, StartupBackend, UpgradeDecision,
};
use broomie_core::platform::TrustStatus;
use broomie_core::{ExplainerKind, Language};
use broomie_i18n::{format_date, format_datetime, format_time, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{Align, Color, Cx, El, SurfaceFit, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, Placement, RollingText, SortDir, Switch, Table, TableColumn, TableStyle, TextInput,
    glyphs,
};

use crate::components::celebration::render_section_post_clean_impact;
use crate::components::filter_bar::{
    ActiveFilterChip, FilterMenuOption, FilterSegmentOption, FilterToolbar, SortMenuOption,
    active_filter_chips_bar, filter_count_label, filter_dropdown_menu, filter_popover_chip_grid,
    filter_popover_footer, filter_popover_section, filter_popover_trigger, filter_search_input,
    filter_segment_track, filter_trigger_button, is_filter_menu_open, list_selection_header,
    sort_menu_control, tools_overflow_menu,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, MetricTileSize, StickyActionDock, apply_card_surface,
    callout_banner, empty_state, empty_trash_header_pill, explainer_banner, h_divider,
    hub_tabs_bar_with_badges, kv_row, metric_tile_v2, neutral_badge, render_trash_pending_callout,
    section_card, status_pill, unified_empty_state,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::tools::is_dev_package_manager;
use crate::state::{
    AppSortBy, AppsSubView, FilePickTarget, GuiAction, GuiListKind, GuiState, OrphanSortBy,
    RemnantConfidenceFilter, TaskSlot, abbreviate_home_path, format_app_source,
    format_app_source_localized, format_bytes_localized, format_persistence_category,
    format_persistence_scope, format_remnant_confidence_localized, format_remnant_kind_localized,
    format_trust_status, friendly_orphan_title_localized, is_package_pinned,
    recompute_upgrade_plan_counts,
};
use crate::theme::BroomieTheme;
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

fn format_startup_backend(lang: Language, backend: StartupBackend) -> &'static str {
    match backend {
        StartupBackend::SystemdUser => "systemd --user",
        StartupBackend::XdgAutostart => tr(lang, "gui_m.apps.startup_xdg"),
        StartupBackend::LaunchAgent => "LaunchAgent",
        StartupBackend::WindowsRunKey => tr(lang, "gui_m.apps.startup_win_run"),
        StartupBackend::WindowsStartupFolder => tr(lang, "gui_m.apps.startup_win_folder"),
    }
}

fn app_source_label_from_canonical(lang: Language, canonical: &str) -> String {
    match canonical {
        "macOS App" => format_app_source_localized(lang, AppSource::MacAppBundle).to_string(),
        "Windows App" => format_app_source_localized(lang, AppSource::WindowsUninstall).to_string(),
        "Other" => format_app_source_localized(lang, AppSource::Other).to_string(),
        other => other.to_string(),
    }
}

pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (_win_w, win_h) = cx.window_size();
    let reduced_motion = cx.is_reduced_motion();

    let outdated_count = state
        .universal_upgrade_plan
        .as_ref()
        .map(|p| p.items.len())
        .or_else(|| state.outdated_report.as_ref().map(|r| r.packages.len()))
        .unwrap_or(0);
    let persistence_count = state
        .persistence_audit
        .as_ref()
        .map_or(0, |r| r.entries.len());

    let tab_items: Vec<HubTabItem<'_>> = AppsSubView::ALL
        .iter()
        .copied()
        .filter(|v| v.visible_in(state.ui_mode))
        .map(|v| {
            let count = match v {
                AppsSubView::Uninstaller => state.installed_apps.len(),
                AppsSubView::Orphans => state.orphaned_app_data.len(),
                AppsSubView::Outdated => outdated_count,
                AppsSubView::Startup => state.startup_entries.len(),
                AppsSubView::Extensions => state.browser_extensions.len(),
                AppsSubView::Persistence => persistence_count,
            };
            let mut item = HubTabItem::new(
                tr(lang, v.i18n_key()),
                state.apps_subview == v,
                GuiAction::SetAppsSubView(v),
            );
            if count > 0 {
                item = item.badge(count.to_string());
                if v == AppsSubView::Outdated {
                    item = item.badge_color(k.c.info.fg);
                }
            }
            item
        })
        .collect();

    let hidden_power = AppsSubView::ALL
        .iter()
        .filter(|v| !v.visible_in(state.ui_mode))
        .count();
    let trailing_trash = matches!(
        state.apps_subview,
        AppsSubView::Uninstaller | AppsSubView::Orphans
    )
    .then(|| empty_trash_header_pill(state, theme, dispatch));
    let power_chip = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "apps-show-power-chip",
        hidden_power,
        state.ui_mode.is_power(),
        dispatch,
    );
    let trailing = match (power_chip, trailing_trash) {
        (Some(p), Some(t)) => Some(
            row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .child(p)
                .child(t),
        ),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    };

    let header = el()
        .key("apps-summary")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar_with_badges(
            theme,
            "apps-subview-tabs",
            &tab_items,
            trailing,
            reduced_motion,
            dispatch,
        ));

    let body = match state.apps_subview {
        AppsSubView::Uninstaller => {
            render_uninstaller(host, state, theme, win_h, reduced_motion, layer, dispatch)
        }
        AppsSubView::Orphans => render_orphans(state, theme, reduced_motion, layer, dispatch),
        AppsSubView::Outdated => render_outdated(state, theme, reduced_motion, layer, dispatch),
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

fn app_monogram_initials(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() >= 2 {
        let mut s = String::with_capacity(2);
        if let Some(c1) = words[0].chars().next() {
            s.push(c1.to_ascii_uppercase());
        }
        if let Some(c2) = words[1].chars().next() {
            s.push(c2.to_ascii_uppercase());
        }
        if !s.is_empty() {
            return s;
        }
    }
    let alpha: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if alpha.is_empty() {
        "AP".to_string()
    } else {
        alpha
    }
}

fn app_monogram_color(theme: &BroomieTheme, name: &str) -> Color {
    let mut hash: u32 = 2_166_136_261;
    for b in name.to_ascii_lowercase().bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    theme.chart_palette[(hash as usize) % theme.chart_palette.len()]
}

fn app_monogram_avatar(theme: &BroomieTheme, name: &str, key: String) -> El {
    app_monogram_avatar_sized(theme, name, 28.0, 7.0, key)
}

fn app_monogram_avatar_sized(
    theme: &BroomieTheme,
    name: &str,
    size: f32,
    radius: f32,
    key: String,
) -> El {
    let k = &theme.kit;
    let tint = app_monogram_color(theme, name);
    let initials = app_monogram_initials(name);
    let fill = if theme.is_high_contrast() {
        k.c.layer_02
    } else {
        tint.alpha(if theme.dark { 0.22 } else { 0.14 })
    };
    let border = if theme.is_high_contrast() {
        tint
    } else {
        tint.alpha(0.42)
    };
    let fg = if theme.is_high_contrast() {
        k.c.text_base
    } else {
        tint
    };
    let font = if size >= 40.0 {
        k.ty.ui_medium
    } else {
        k.ty.small_medium
    };
    el().key(key)
        .size(size, size)
        .shrink()
        .center()
        .radius(radius)
        .continuous_corners()
        .fill(fill)
        .border(1.0, border)
        .a11y_hidden()
        .child(text(initials).font(font).color(fg))
}

/// Renders an application's decoded real icon when cached & ready, with crisp subtle framing
/// for Dark/StudioLight contrast, or falls back immediately to Broomie's App Monogram.
pub(crate) fn app_icon_or_monogram(
    state: &GuiState,
    theme: &BroomieTheme,
    app: &InstalledApp,
    size: f32,
    radius: f32,
    frame_key: String,
    icon_key: String,
) -> El {
    let Some(img) = state.widgets.app_icons.get_ready(app) else {
        return app_monogram_avatar_sized(theme, &app.name, size, radius, frame_key);
    };
    let k = &theme.kit;
    let inset = if size >= 40.0 { 4.0 } else { 2.0 };
    let inner_size = (size - inset * 2.0).max(12.0);
    let inner_radius = (radius - 2.0).max(3.0);
    let surface_fill = if theme.is_high_contrast() {
        k.c.layer_02
    } else if theme.dark {
        k.c.layer_02.alpha(0.75)
    } else {
        k.c.layer_01
    };
    let mut tile = el()
        .key(frame_key)
        .size(size, size)
        .shrink()
        .center()
        .radius(radius)
        .continuous_corners()
        .fill(surface_fill)
        .border(1.0, k.c.border_weak)
        .a11y_hidden()
        .child(
            el().key(icon_key)
                .size(inner_size, inner_size)
                .radius(inner_radius)
                .continuous_corners()
                .pixels_fit(img.pixels(), SurfaceFit::Fit),
        );
    if size >= 40.0 && !theme.is_high_contrast() {
        tile = tile.shadow(
            0.0,
            6.0,
            if theme.dark {
                Color::BLACK.alpha(0.35)
            } else {
                Color::BLACK.alpha(0.10)
            },
        );
    }
    tile
}

fn render_apps_dropzone_banner(state: &GuiState, theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let active = state.drag_drop_hover;
    let compact_hint = !state.installed_apps.is_empty() && !active;
    let (title, hint, badge_label) = match (cfg!(target_os = "macos"), active) {
        (true, true) => (
            tr(lang, "gui.apps.release_to_inspect_uninstall_dropped"),
            tr(lang, "gui.apps.broomie_will_scan_the_bundle"),
            tr(lang, "gui.apps.drag_drop_app"),
        ),
        (true, false) => (
            tr(lang, "gui.apps.drop_any_app_here_to"),
            tr(lang, "gui.apps.drag_an_application_bundle_onto"),
            tr(lang, "gui.apps.drag_drop_app"),
        ),
        (false, true) => (
            tr(lang, "gui.apps.release_to_analyze_dropped_app"),
            tr(lang, "gui.apps.broomie_will_match_the_installed"),
            tr(lang, "gui.apps.drag_drop_app_2"),
        ),
        (false, false) => (
            tr(lang, "gui.apps.drop_any_app_folder_or"),
            tr(lang, "gui.apps.drag_an_application_directory_or"),
            tr(lang, "gui.apps.drag_drop_app_2"),
        ),
    };
    if compact_hint {
        return row()
            .key("apps-dropzone-banner")
            .role("status")
            .label(format!("{title}: {hint}"))
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(5.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_weak)
            .child(
                icon(&glyphs::FOLDER, 12.0)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            )
            .child(
                text(format!("{title} — {hint}"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
            )
            .child(neutral_badge(theme, badge_label));
    }
    let fill = if active {
        if theme.is_high_contrast() {
            k.c.layer_02
        } else {
            k.c.bg_accent.alpha(if theme.dark { 0.16 } else { 0.10 })
        }
    } else {
        k.c.layer_01
    };
    let border_color = if active {
        k.c.bg_accent
    } else {
        k.c.border_weak
    };
    let mut banner = row()
        .key("apps-dropzone-banner")
        .role("status")
        .label(format!("{title}: {hint}"))
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(9.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(fill)
        .border(if active { 2.0 } else { 1.0 }, border_color)
        .child(
            el().size(28.0, 28.0)
                .shrink()
                .center()
                .radius(7.0)
                .continuous_corners()
                .fill(if theme.is_high_contrast() {
                    k.c.layer_02
                } else {
                    k.c.bg_accent.alpha(if theme.dark { 0.16 } else { 0.12 })
                })
                .a11y_hidden()
                .child(icon(&glyphs::FOLDER, 14.0).color(k.c.bg_accent)),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(title)
                        .font(k.ty.small_medium)
                        .color(if active { k.c.bg_accent } else { k.c.text_base })
                        .wrap(),
                )
                .child(text(hint).font(k.ty.small).color(k.c.text_muted).wrap()),
        )
        .child(neutral_badge(theme, badge_label));
    if active && !theme.is_high_contrast() {
        banner = banner.shadow(0.0, 14.0, k.c.bg_accent.alpha(0.32));
    }
    banner
}

fn render_uninstaller<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    win_h: f32,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let apps_len = state.filtered_installed_apps_len();
    let scanning_apps = state.running_tasks.iter().any(|t| t.slot == TaskSlot::Apps);
    let table_max_h = (win_h - 330.0).clamp(220.0, 560.0);

    let search_placeholder = tr(lang, "gui.apps.search_apps_by_name_identifier");
    let search_input = filter_search_input(
        theme,
        "apps-search-input",
        search_placeholder,
        &state.widgets.apps_search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.apps_search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.apps_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetAppsSearchQuery(q));
        },
    );

    let app_sort_label = |sort_by: AppSortBy| -> String {
        match sort_by {
            AppSortBy::Name => tr(lang, "gui.sort.name").to_string(),
            AppSortBy::Size => tr(lang, "gui.sort.size").to_string(),
            AppSortBy::InstallDate => tr(lang, "gui.apps.sort_install_date").to_string(),
            AppSortBy::Source => tr(lang, "gui.apps.filter_source").to_string(),
        }
    };
    let apps_sort_opts: Vec<SortMenuOption> = AppSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("apps-sort-{}", sort_by.key_slug()),
            label: app_sort_label(sort_by),
            active: state.apps_sort_by == sort_by,
            action: GuiAction::SetAppsSortBy(sort_by),
        })
        .collect();
    let apps_dir_a11y = tr(
        lang,
        if state.apps_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let apps_sort_ctrl = sort_menu_control(
        theme,
        "apps-sort-menu",
        "apps-sort-bar",
        "apps-sort-dir-btn",
        &app_sort_label(state.apps_sort_by),
        state.apps_sort_desc,
        apps_dir_a11y,
        apps_sort_opts,
        is_filter_menu_open(state, "apps-sort-menu"),
        GuiAction::ToggleAppsSortDir,
        layer,
        dispatch,
    );

    let sources: BTreeMap<&'static str, AppSource> = state
        .installed_apps
        .iter()
        .map(|a| (format_app_source(a.source), a.source))
        .collect();
    let mut source_opts = vec![FilterMenuOption {
        key: "apps-source-all".to_string(),
        label: tr(lang, "upgrade.filter_all").to_string(),
        badge: Some(state.installed_apps.len().to_string()),
        active: state.apps_source_filter.is_none(),
        action: GuiAction::SetAppsSourceFilter(None),
    }];
    for (idx, (canonical, src_enum)) in sources.into_iter().enumerate() {
        let active = state
            .apps_source_filter
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(canonical));
        source_opts.push(FilterMenuOption {
            key: format!("apps-source-{idx}"),
            label: format_app_source_localized(lang, src_enum).to_string(),
            badge: None,
            active,
            action: GuiAction::SetAppsSourceFilter(Some(canonical.to_string())),
        });
    }
    let source_lbl = match state.apps_source_filter.as_deref() {
        Some(s) => format!(
            "{}: {}",
            tr(lang, "gui.filter.source"),
            app_source_label_from_canonical(lang, s)
        ),
        None => format!(
            "{}: {}",
            tr(lang, "gui.filter.source"),
            tr(lang, "upgrade.filter_all")
        ),
    };
    let source_menu =
        el().key("apps-source-filters")
            .shrink()
            .min_w(0.0)
            .child(filter_dropdown_menu(
                theme,
                "apps-source-menu",
                "apps-source-trigger",
                &source_lbl,
                tr(lang, "gui.apps.filter_source"),
                None,
                usize::from(state.apps_source_filter.is_some()),
                source_opts,
                is_filter_menu_open(state, "apps-source-menu"),
                Placement::BottomStart,
                layer,
                dispatch,
            ));

    let mut active_chips = Vec::new();
    if let Some(ref src) = state.apps_source_filter {
        active_chips.push(ActiveFilterChip {
            key: "apps-chip-source".to_string(),
            facet: tr(lang, "gui.filter.source").to_string(),
            value: app_source_label_from_canonical(lang, src),
            dot_color: None,
            remove_action: GuiAction::SetAppsSourceFilter(None),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "apps-active-chips",
        active_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::SetAppsSourceFilter(None)),
        dispatch,
    );

    let selected_app = state
        .selected_app_id
        .as_ref()
        .and_then(|id| state.installed_apps.iter().find(|a| &a.identifier == id));

    let hunter_btn = filter_trigger_button(
        theme,
        "apps-hunter-pick-btn",
        tr(lang, "uninstaller.hunter_btn"),
        Some(&glyphs::EYE),
        Some(tr(lang, "uninstaller.hunter_btn")),
        0,
        false,
        false,
        GuiAction::PickWindowTarget,
        dispatch,
    );

    let apps_tools_entries = if let Some(app) = selected_app {
        let app_clone = app.clone();
        let exp_name = app.name.clone();
        let sleep_id = app.identifier.clone();
        let sleep_name = app.name.clone();
        let is_sleeping = state
            .app_sleep_states
            .iter()
            .any(|st| st.app_id == app.identifier && st.state == "sleeping");
        vec![
            MenuEntry::item(
                MenuItem::new(tr(lang, "uninstaller.batch_add_btn"))
                    .key("apps-batch-add-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::AddToBatchUninstallQueue(Box::new(BatchUninstallItem {
                                app: app_clone.clone(),
                                silent_plan: None,
                                uninstall_program: None,
                                uninstall_args: Vec::new(),
                                include_remnants: true,
                                keep_personal_data: true,
                            })),
                        );
                    }),
            ),
            MenuEntry::item(
                MenuItem::new(tr(lang, "explainer.explain_btn"))
                    .key("apps-explain-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExplainEntity {
                                kind: ExplainerKind::Persistence,
                                identifier: exp_name.clone(),
                                detail: None,
                                use_ai_fallback: false,
                            },
                        );
                    }),
            ),
            MenuEntry::Separator,
            MenuEntry::item(if is_sleeping {
                let wake_id = sleep_id.clone();
                MenuItem::new(tr(lang, "sleep.wake_btn"))
                    .key("apps-wake-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(s, tx, GuiAction::WakeApp(wake_id.clone()));
                    })
            } else {
                MenuItem::new(tr(lang, "sleep.sleep_btn"))
                    .key("apps-sleep-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestSleepApp {
                                app_id: sleep_id.clone(),
                                display_name: sleep_name.clone(),
                                pids: Vec::new(),
                                unit_names: Vec::new(),
                            },
                        );
                    })
            }),
        ]
    } else {
        vec![
            MenuEntry::item(
                MenuItem::new(tr(lang, "uninstaller.batch_add_btn"))
                    .key("apps-batch-add-btn")
                    .disabled(true),
            ),
            MenuEntry::item(
                MenuItem::new(tr(lang, "explainer.explain_btn"))
                    .key("apps-explain-btn")
                    .disabled(true),
            ),
            MenuEntry::Separator,
            MenuEntry::item(
                MenuItem::new(tr(lang, "sleep.sleep_btn"))
                    .key("apps-sleep-btn")
                    .disabled(true),
            ),
        ]
    };

    let apps_tools_menu = tools_overflow_menu(
        theme,
        "apps-tools-menu",
        "apps-tools-trigger",
        tr(lang, "gui.tools_menu"),
        apps_tools_entries,
        is_filter_menu_open(state, "apps-tools-menu"),
        layer,
        dispatch,
    );

    let apps_toolbar = FilterToolbar::new("apps-search-sort-bar", tr(lang, "gui.filter.title"))
        .leading(search_input)
        .leading(source_menu)
        .trailing(hunter_btn)
        .trailing(apps_sort_ctrl)
        .trailing(apps_tools_menu)
        .trailing(filter_count_label(
            theme,
            lang,
            apps_len,
            state.installed_apps.len().max(apps_len),
        ))
        .active_chips(active_chips_el)
        .build(theme);

    let table_section = if apps_len == 0 && scanning_apps {
        skeleton_table_rows(theme, lang, "apps-scanning-skeleton", 6, reduced_motion)
    } else if apps_len == 0 {
        unified_empty_state(
            theme,
            "apps-empty",
            &glyphs::SEARCH,
            Some(k.c.info.fg),
            tr(lang, "gui.apps.tab_uninstaller"),
            tr(lang, "gui.apps.no_installed_applications_match_the"),
            Some(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshActiveSection);
                    })
                    .build(k),
            ),
        )
    } else {
        let theme_cell = crate::app::clone_theme_arc(theme);
        let accent = k.c.text_accent;
        let table = Table::new(
            |s: &S| &s.gui().widgets.apps_table,
            |s: &mut S| &mut s.gui_mut().widgets.apps_table,
            |s: &S| s.gui().filtered_installed_apps_len(),
            |s: &S, i| {
                s.gui()
                    .filtered_installed_app_at(i)
                    .map(|a| Cow::Owned(a.identifier.clone()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("name", tr(lang, "gui.apps.uninstall_target_label"))
                .flex(2.2)
                .min(180.0)
                .sortable(),
        )
        .column(
            TableColumn::new("version", tr(lang, "tools.col_version"))
                .width(86.0)
                .min(68.0),
        )
        .column(
            TableColumn::new("installed", tr(lang, "gui.radar.status_installed"))
                .width(96.0)
                .min(78.0)
                .sortable(),
        )
        .column(
            TableColumn::new("source", tr(lang, "gui.apps.filter_source"))
                .width(108.0)
                .min(96.0)
                .sortable(),
        )
        .column(
            TableColumn::new("size", tr(lang, "gui.apps.app_remnants"))
                .width(172.0)
                .min(152.0)
                .align(Align::End)
                .sortable(),
        )
        .style(TableStyle {
            row_height: 50.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let gui = s.gui();
            let Some(app) = gui.filtered_installed_app_at(i) else {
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
                        row()
                            .key(format!("installed-app-{i}"))
                            .w_full()
                            .min_w(0.0)
                            .gap(10.0)
                            .center_y()
                            .child(app_icon_or_monogram(
                                gui,
                                &theme_cell,
                                app,
                                30.0,
                                7.0,
                                format!("installed-app-avatar-{i}"),
                                format!("installed-app-icon-{i}"),
                            ))
                            .child(
                                col()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0)
                                    .gap(1.0)
                                    .child(name_row)
                                    .child(
                                        text(&app.identifier)
                                            .font(theme_cell.kit.ty.small)
                                            .color(theme_cell.kit.c.text_faint)
                                            .truncate(),
                                    ),
                            ),
                    )
                }
                "version" => Cell::text(app.version.as_deref().unwrap_or("—"))
                    .muted()
                    .mono(),
                "installed" => Cell::text(
                    app.installed_at
                        .map(|dt| format_date(lang, dt))
                        .unwrap_or_else(|| "—".to_string()),
                )
                .muted()
                .mono(),
                "source" => Cell::el(neutral_badge(
                    &theme_cell,
                    format_app_source_localized(lang, app.source),
                )),
                _ => {
                    let app_bytes = app.estimated_size_bytes.unwrap_or(0);
                    let rem_bytes: u64 = gui
                        .remnants_for_app(app)
                        .iter()
                        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                    let total = app_bytes.saturating_add(rem_bytes);
                    let mut size_labels = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .justify_end()
                        .center_y()
                        .child(
                            text(if app.estimated_size_bytes.is_some() || rem_bytes > 0 {
                                format_bytes_localized(lang, app_bytes)
                            } else {
                                "—".to_string()
                            })
                            .font(theme_cell.ty_mono_num)
                            .color(accent)
                            .truncate(),
                        );
                    if rem_bytes > 0 {
                        size_labels = size_labels.child(
                            text(format!("+{}", format_bytes_localized(lang, rem_bytes)))
                                .font(theme_cell.ty_mono_num)
                                .color(theme_cell.kit.c.warning.fg)
                                .truncate(),
                        );
                    }
                    let mut bar = row()
                        .key(format!("installed-app-footprint-bar-{i}"))
                        .w_full()
                        .h(4.0)
                        .radius(2.0)
                        .fill(theme_cell.kit.c.layer_03)
                        .a11y_hidden();
                    if total > 0 {
                        let app_frac = (app_bytes as f32 / total as f32).clamp(0.0, 1.0);
                        let rem_frac = (rem_bytes as f32 / total as f32).clamp(0.0, 1.0);
                        if app_frac > 0.0 {
                            bar = bar.child(el().w_frac(app_frac).h(4.0).fill(accent));
                        }
                        if rem_frac > 0.0 {
                            bar = bar.child(
                                el().w_frac(rem_frac)
                                    .h(4.0)
                                    .fill(theme_cell.kit.c.warning.fg),
                            );
                        }
                    }
                    Cell::el(
                        col()
                            .w_full()
                            .min_w(0.0)
                            .gap(4.0)
                            .child(size_labels)
                            .child(bar),
                    )
                }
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
            s.gui_mut().rebuild_apps_cache();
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

        let table_h = (apps_len as f32 * 50.0 + 38.0).clamp(160.0, table_max_h);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    let mut root_col = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(apps_toolbar)
        .child(render_apps_dropzone_banner(state, theme, lang));
    if let Some(active_bar) = render_uninstaller_v13_bar(state, theme, lang, dispatch) {
        root_col = root_col.child(active_bar);
    }
    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        root_col = root_col.child(trash_banner);
    }
    if state.post_clean_trash_pending_bytes > 0
        && let Some(impact) = render_section_post_clean_impact(
            state,
            theme,
            "apps-post-clean-impact",
            state.clean_summary.as_ref(),
            reduced_motion,
            dispatch,
        )
    {
        root_col = root_col.child(impact);
    }
    root_col
        .child(table_section)
        .child(render_install_trace_card(state, theme, dispatch))
}

fn render_uninstaller_v13_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let k = &theme.kit;
    let has_queue = !state.batch_uninstall_queue.is_empty();
    let has_hunter = state.last_picked_window.is_some();
    let has_explainer = state.last_explanation.is_some();
    let has_batch_results = state.last_batch_uninstall.is_some();
    if !has_queue && !has_hunter && !has_explainer && !has_batch_results {
        return None;
    }

    let mut box_col = col()
        .key("apps-uninstaller-v13-bar")
        .w_full()
        .padding(10.0)
        .gap(8.0);

    if has_queue {
        let top_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "uninstaller.batch_title"),
                    state.batch_uninstall_queue.len()
                ),
            ))
            .child(
                Button::new(tr(lang, "uninstaller.batch_dry_run_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestRunBatchSilentUninstall { dry_run: true },
                        );
                    })
                    .build(k)
                    .key("apps-batch-dry-run-btn"),
            )
            .child(
                Button::new(tr(lang, "uninstaller.batch_run_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Mini)
                    .disabled(state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestRunBatchSilentUninstall { dry_run: false },
                        );
                    })
                    .build(k)
                    .key("apps-batch-run-btn"),
            )
            .child(
                Button::new(tr(lang, "uninstaller.batch_clear_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClearBatchUninstallQueue);
                    })
                    .build(k)
                    .key("apps-batch-clear-btn"),
            );
        box_col = box_col.child(top_row);
    }

    if !state.batch_uninstall_queue.is_empty() {
        let mut queue_col = col().key("apps-batch-queue-list").w_full().gap(4.0);
        for (idx, queued) in state.batch_uninstall_queue.iter().enumerate() {
            let app_id = queued.app.identifier.clone();
            queue_col = queue_col.child(
                row()
                    .key(format!("apps-batch-item-{idx}"))
                    .w_full()
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        text(&queued.app.name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate(),
                    )
                    .child(
                        text(&queued.app.identifier)
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0),
                    )
                    .child(
                        Button::new(tr(lang, "uninstaller.batch_remove_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RemoveFromBatchUninstallQueue(app_id.clone()),
                                );
                            })
                            .build(k)
                            .key(format!("apps-batch-remove-{idx}")),
                    ),
            );
        }
        box_col = box_col.child(queue_col);
    }

    if let Some(picked) = &state.last_picked_window {
        box_col = box_col.child(callout_banner(
            theme,
            "apps-hunter-result",
            tr(lang, "uninstaller.hunter_btn"),
            tr_fmt(
                lang,
                "uninstaller.hunter_result",
                &[
                    ("name", &picked.process_name),
                    ("pid", &picked.pid.to_string()),
                ],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            Vec::new(),
        ));
    }
    if let Some(exp) = &state.last_explanation {
        box_col = box_col.child(explainer_banner(
            state,
            theme,
            lang,
            "apps-explainer-card",
            exp,
            dispatch,
        ));
    }
    if let Some(batch) = &state.last_batch_uninstall {
        for (bi, res) in batch.results.iter().enumerate() {
            let st_key = match res.status {
                BatchUninstallStatus::Pending => "uninstaller.batch_status_pending",
                BatchUninstallStatus::Running => "uninstaller.batch_status_running",
                BatchUninstallStatus::Succeeded => "uninstaller.batch_status_succeeded",
                BatchUninstallStatus::Failed => "uninstaller.batch_status_failed",
                BatchUninstallStatus::ManualRequired => "uninstaller.batch_status_manual",
            };
            box_col = box_col.child(
                row()
                    .key(format!("batch-uninstall-res-{bi}"))
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(&res.app_name)
                            .font(k.ty.small_medium)
                            .color(k.c.text_base),
                    )
                    .child(neutral_badge(theme, tr(lang, st_key)))
                    .child(
                        text(&res.message)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            );
        }
    }

    Some(apply_card_surface(box_col, theme, k.radius.md))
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
                .label(tr(lang, "install_trace.title"))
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
                    text(tr_fmt(
                        lang,
                        "gui_m.apps.baseline_meta",
                        &[
                            ("label", &baseline.label),
                            (
                                "entries",
                                &tr_plural_fmt(
                                    lang,
                                    "gui_p.apps.tracked_entries",
                                    baseline.entries.len(),
                                    &[],
                                ),
                            ),
                            (
                                "roots",
                                &tr_plural_fmt(
                                    lang,
                                    "gui_p.apps.roots_count",
                                    baseline.roots.len(),
                                    &[],
                                ),
                            ),
                            ("time", &format_time(baseline.captured_at)),
                        ],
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
                tr_fmt(
                    lang,
                    "gui_m.apps.trace_diff_summary",
                    &[
                        ("added", &diff.added_paths.len().to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, diff.total_added_bytes),
                        ),
                        ("modified", &diff.modified_paths.len().to_string()),
                    ],
                ),
                true,
            ));
        for entry in diff.added_paths.iter().take(6) {
            diff_box = diff_box.child(
                text(format!(
                    "+ {} ({})",
                    entry.path.display(),
                    format_bytes_localized(lang, entry.size_bytes)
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
                                text(tr_fmt(
                                    lang,
                                    "gui_m.apps.trace_row_meta",
                                    &[
                                        ("added", &trace.added_paths.len().to_string()),
                                        (
                                            "bytes",
                                            &format_bytes_localized(lang, trace.total_added_bytes),
                                        ),
                                        ("modified", &trace.modified_paths.len().to_string()),
                                        ("created", &format_datetime(lang, trace.created_at)),
                                    ],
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
            tr_plural_fmt(
                lang,
                "gui_p.apps.traces_count",
                state.install_traces.len(),
                &[],
            ),
        )],
        body,
    )
}

fn orphan_age_badge_info(lang: Language, reason: &str) -> Option<(&'static str, bool)> {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("> 30 days") || lower.contains(">30 days") {
        Some((tr(lang, "gui.apps.stale_30d"), true))
    } else if lower.contains("within 30 days") {
        Some((tr(lang, "gui.apps.recent_30d"), false))
    } else {
        None
    }
}

pub(crate) fn localize_orphan_reason<'a>(lang: Language, reason: &'a str) -> Cow<'a, str> {
    match reason {
        "Ambiguous, short, or vendor-like name; manual review recommended" => {
            Cow::Borrowed(tr(lang, "gui.apps.orphan_reason.ambiguous"))
        }
        "Reverse-DNS bundle identifier with no matching installed app or sibling" => {
            Cow::Borrowed(tr(lang, "gui.apps.orphan_reason.rdns"))
        }
        "Uninstalled app data with no matching installed app or sibling and mtime > 30 days" => {
            Cow::Borrowed(tr(lang, "gui.apps.orphan_reason.stale_uninstalled"))
        }
        "Standalone app-named entry with no matching installed app (modified within 30 days)" => {
            Cow::Borrowed(tr(lang, "gui.apps.orphan_reason.recent_uninstalled"))
        }
        other => Cow::Borrowed(other),
    }
}

fn orphan_size_heat_color(theme: &BroomieTheme, ratio: f32) -> Color {
    let k = &theme.kit;
    if ratio >= 0.72 {
        k.c.warning.fg
    } else if ratio >= 0.28 {
        k.c.text_accent
    } else {
        k.c.text_base
    }
}

fn render_orphan_size_bar(theme: &BroomieTheme, ratio: f32) -> El {
    let k = &theme.kit;
    let clamped = ratio.clamp(0.0, 1.0);
    let fill = orphan_size_heat_color(theme, clamped);
    let track = el()
        .w_full()
        .h(4.0)
        .radius(2.0)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_03
        })
        .a11y_hidden();
    if clamped <= 0.005 {
        return track;
    }
    track.child(
        el().w_frac(clamped.max(0.06))
            .h(4.0)
            .radius(2.0)
            .continuous_corners()
            .fill(fill),
    )
}

fn render_orphans_banner(theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let icon_bg = if theme.is_high_contrast() {
        k.c.layer_02
    } else {
        k.c.info.fg.alpha(if theme.dark { 0.16 } else { 0.11 })
    };
    let banner = row()
        .key("orphans-banner")
        .role("status")
        .label(format!(
            "{}: {}",
            tr(lang, "gui.apps.orphans_banner_title"),
            tr(lang, "gui.apps.orphans_banner_detail")
        ))
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(
            el().size(28.0, 28.0)
                .shrink()
                .center()
                .radius(7.0)
                .continuous_corners()
                .fill(icon_bg)
                .a11y_hidden()
                .child(icon(&glyphs::FOLDER, 14.0).color(k.c.info.fg)),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(200.0)
                .gap(2.0)
                .child(
                    text(tr(lang, "gui.apps.orphans_banner_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(tr(lang, "gui.apps.orphans_banner_detail"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(status_pill(
            theme,
            tr(lang, "gui.apps.orphans_trash_safe_badge"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    apply_card_surface(banner, theme, k.radius.md)
}

fn render_orphans<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let orphans = state.filtered_orphaned_app_data();
    let scanning_apps = state.running_tasks.iter().any(|t| t.slot == TaskSlot::Apps);
    let all_entries = &state.orphaned_app_data;

    let total_bytes: u64 = all_entries
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
    let total_selected_bytes: u64 = all_entries
        .iter()
        .filter(|o| state.selected_orphan_ids.contains(&o.id))
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));

    let mut def_count = 0usize;
    let mut high_count = 0usize;
    let mut med_count = 0usize;
    let mut low_count = 0usize;
    let mut high_bytes = 0u64;
    let mut unique_apps: BTreeSet<String> = BTreeSet::new();
    let mut kind_counts: [usize; 5] = [0; 5];
    for entry in all_entries {
        unique_apps.insert(entry.app_guess.to_ascii_lowercase());
        match entry.confidence {
            RemnantConfidence::Definite => {
                def_count += 1;
                high_bytes = high_bytes.saturating_add(entry.size_bytes);
            }
            RemnantConfidence::High => {
                high_count += 1;
                high_bytes = high_bytes.saturating_add(entry.size_bytes);
            }
            RemnantConfidence::Medium => med_count += 1,
            RemnantConfidence::Low => low_count += 1,
        }
        let kind_idx = match entry.kind {
            RemnantKind::Data => 0,
            RemnantKind::Cache => 1,
            RemnantKind::Config => 2,
            RemnantKind::Log => 3,
            RemnantKind::LaunchAgent => 4,
        };
        kind_counts[kind_idx] += 1;
    }

    let high_ratio = if total_bytes > 0 {
        (high_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let selected_ratio = if total_bytes > 0 {
        (total_selected_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // KPI Summary Strip
    let kpi_strip = row()
        .key("orphans-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .child(
            metric_tile_v2(
                "orphans-kpi-reclaimable",
                tr(lang, "gui.apps.orphans_kpi_reclaimable"),
                format_bytes_localized(lang, total_bytes),
            )
            .size(MetricTileSize::Compact)
            .accent(k.c.text_accent)
            .detail(tr_plural_fmt(
                lang,
                "gui_p.apps.former_apps",
                unique_apps.len(),
                &[],
            ))
            .build(theme)
            .shrink(),
        )
        .child(
            metric_tile_v2(
                "orphans-kpi-entries",
                tr(lang, "gui.apps.orphans_kpi_entries"),
                all_entries.len().to_string(),
            )
            .size(MetricTileSize::Compact)
            .detail(tr_fmt(
                lang,
                "gui.apps.high_med_low",
                &[
                    ("high_count", &high_count.to_string()),
                    ("med_count", &med_count.to_string()),
                    ("low_count", &low_count.to_string()),
                ],
            ))
            .build(theme)
            .shrink(),
        )
        .child(
            metric_tile_v2(
                "orphans-kpi-high",
                tr(lang, "gui.apps.orphans_kpi_high"),
                format_bytes_localized(lang, high_bytes),
            )
            .size(MetricTileSize::Compact)
            .accent(k.c.success.fg)
            .detail(tr_plural_fmt(
                lang,
                "gui_p.apps.safest_items",
                high_count,
                &[],
            ))
            .progress(high_ratio, k.c.success.fg)
            .build(theme)
            .shrink(),
        )
        .child(
            metric_tile_v2(
                "orphans-kpi-selected",
                tr(lang, "gui.apps.orphans_kpi_selected"),
                format_bytes_localized(lang, total_selected_bytes),
            )
            .size(MetricTileSize::Compact)
            .accent(if state.selected_orphan_ids.is_empty() {
                k.c.text_muted
            } else {
                k.c.info.fg
            })
            .rolling(true)
            .reduced_motion(reduced_motion)
            .detail(tr_args(
                lang,
                "gui.apps.of_selected",
                &[
                    &state.selected_orphan_ids.len().to_string(),
                    &all_entries.len().to_string(),
                ],
            ))
            .progress(selected_ratio, k.c.info.fg)
            .build(theme)
            .shrink(),
        );

    // Unified FilterToolbar ("orphans-controls-card") + fused ListSelectionBar
    let search_input = filter_search_input(
        theme,
        "orphans-search-input",
        tr(lang, "gui.apps.orphans_search_placeholder"),
        &state.widgets.orphan_search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.orphan_search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.orphan_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetOrphanSearchQuery(q));
        },
    );

    let orphan_sort_label = |sort_by: OrphanSortBy| -> String {
        match sort_by {
            OrphanSortBy::Confidence => tr(lang, "gui.apps.filter_confidence").to_string(),
            OrphanSortBy::Size => tr(lang, "gui.sort.size").to_string(),
            OrphanSortBy::Name => tr(lang, "gui.apps.col_app").to_string(),
            OrphanSortBy::Kind => tr(lang, "gui.apps.col_category").to_string(),
        }
    };
    let orphan_sort_opts: Vec<SortMenuOption> = OrphanSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("orphans-sort-{}", sort_by.key_slug()),
            label: orphan_sort_label(sort_by),
            active: state.orphan_sort_by == sort_by,
            action: GuiAction::SetOrphanSortBy(sort_by),
        })
        .collect();
    let orphan_dir_a11y = tr(
        lang,
        if state.orphan_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let orphan_sort_ctrl = sort_menu_control(
        theme,
        "orphans-sort-menu",
        "orphans-sort-bar",
        "orphans-sort-dir-btn",
        &orphan_sort_label(state.orphan_sort_by),
        state.orphan_sort_desc,
        orphan_dir_a11y,
        orphan_sort_opts,
        is_filter_menu_open(state, "orphans-sort-menu"),
        GuiAction::ToggleOrphanSortDir,
        layer,
        dispatch,
    );

    let conf_options: [(Option<RemnantConfidenceFilter>, &str, usize, &str); 5] = [
        (
            None,
            tr(lang, "upgrade.filter_all"),
            all_entries.len(),
            "all",
        ),
        (
            Some(RemnantConfidenceFilter::Definite),
            format_remnant_confidence_localized(lang, RemnantConfidence::Definite),
            def_count,
            "definite",
        ),
        (
            Some(RemnantConfidenceFilter::High),
            format_remnant_confidence_localized(lang, RemnantConfidence::High),
            high_count,
            "high",
        ),
        (
            Some(RemnantConfidenceFilter::Medium),
            format_remnant_confidence_localized(lang, RemnantConfidence::Medium),
            med_count,
            "medium",
        ),
        (
            Some(RemnantConfidenceFilter::Low),
            format_remnant_confidence_localized(lang, RemnantConfidence::Low),
            low_count,
            "low",
        ),
    ];
    let conf_seg_opts: Vec<FilterSegmentOption> = conf_options
        .into_iter()
        .map(|(opt, label, count, slug)| FilterSegmentOption {
            key: format!("orphans-conf-{slug}"),
            label: label.to_string(),
            count: (!all_entries.is_empty()).then_some(count),
            dot_color: None,
            active: state.orphan_confidence_filter == opt,
            action: GuiAction::SetOrphanConfidenceFilter(opt),
        })
        .collect();
    let conf_track = filter_segment_track(
        theme,
        "orphans-confidence-filters",
        tr(lang, "gui.apps.filter_confidence"),
        conf_seg_opts,
        dispatch,
    );

    let kind_defs: [(RemnantKind, usize, &str); 5] = [
        (RemnantKind::Data, kind_counts[0], "data"),
        (RemnantKind::Cache, kind_counts[1], "cache"),
        (RemnantKind::Config, kind_counts[2], "config"),
        (RemnantKind::Log, kind_counts[3], "log"),
        (RemnantKind::LaunchAgent, kind_counts[4], "launchagent"),
    ];
    let mut kind_opts = vec![FilterSegmentOption {
        key: "orphans-kind-all".to_string(),
        label: tr(lang, "upgrade.filter_all").to_string(),
        count: None,
        dot_color: None,
        active: state.orphan_kind_filter.is_none(),
        action: GuiAction::SetOrphanKindFilter(None),
    }];
    for (kind, count, slug) in kind_defs {
        let active = state.orphan_kind_filter == Some(kind);
        if count == 0 && !active && !all_entries.is_empty() {
            continue;
        }
        kind_opts.push(FilterSegmentOption {
            key: format!("orphans-kind-{slug}"),
            label: format_remnant_kind_localized(lang, kind).to_string(),
            count: (count > 0).then_some(count),
            dot_color: None,
            active,
            action: GuiAction::SetOrphanKindFilter(Some(kind)),
        });
    }
    let kind_pop_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.apps.orphans_filter_kind"),
            filter_popover_chip_grid(theme, "orphans-kind-filters", kind_opts, dispatch),
        ))
        .child(filter_popover_footer(
            theme,
            lang,
            state.has_active_orphan_filters(),
            GuiAction::ResetOrphanFilters,
            dispatch,
        ));
    let kind_filter_btn = filter_popover_trigger(
        theme,
        "orphans-filter-popover",
        "orphans-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        usize::from(state.orphan_kind_filter.is_some()),
        is_filter_menu_open(state, "orphans-filter-popover"),
        kind_pop_body,
        layer,
        dispatch,
    );

    let mut orphan_chips = Vec::new();
    if let Some(kind) = state.orphan_kind_filter {
        orphan_chips.push(ActiveFilterChip {
            key: "orphans-chip-kind".to_string(),
            facet: tr(lang, "gui.apps.orphans_filter_kind").to_string(),
            value: format_remnant_kind_localized(lang, kind).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetOrphanKindFilter(None),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "orphans-active-chips",
        orphan_chips,
        tr(lang, "gui.apps.orphans_reset_filters"),
        Some(GuiAction::ResetOrphanFilters),
        dispatch,
    );

    let controls_card = FilterToolbar::new("orphans-controls-card", tr(lang, "gui.filter.title"))
        .leading(search_input)
        .leading(conf_track)
        .leading(kind_filter_btn)
        .trailing(orphan_sort_ctrl)
        .trailing(filter_count_label(
            theme,
            lang,
            orphans.len(),
            all_entries.len().max(orphans.len()),
        ))
        .active_chips(active_chips_el)
        .build(theme);

    let all_visible_selected = state.are_all_filtered_orphans_selected();
    let high_btn_label = if high_count > 0 {
        format!(
            "{} ({high_count})",
            tr(lang, "gui.filter.select_high_conf_short")
        )
    } else {
        tr(lang, "gui.filter.select_high_conf_short").to_string()
    };
    let mut orphan_helpers = Vec::new();
    if high_count > 0 {
        orphan_helpers.push((
            "orphans-select-high-btn".to_string(),
            high_btn_label,
            GuiAction::SelectHighConfidenceOrphans,
        ));
    }
    orphan_helpers.push((
        "orphans-clear-sel-btn".to_string(),
        tr(lang, "gui.filter.clear_short").to_string(),
        GuiAction::ClearOrphanSelection,
    ));
    let orphan_sel_summary = tr_args(
        lang,
        "gui.apps.selected",
        &[
            &state.selected_orphan_ids.len().to_string(),
            &all_entries.len().to_string(),
        ],
    );
    let orphan_sel_header = list_selection_header(
        theme,
        "orphans-bulk-bar",
        all_visible_selected,
        tr(
            lang,
            if all_visible_selected {
                "gui.apps.orphans_deselect_visible"
            } else {
                "gui.apps.orphans_select_visible"
            },
        ),
        "orphans-select-all-btn",
        GuiAction::ToggleSelectAllOrphans,
        orphan_helpers,
        orphan_sel_summary,
        dispatch,
    );

    // Main List / Scanning / Empty State
    let (start, end, page_bar) = pagination_bar(
        theme,
        "orphans",
        GuiListKind::AppsOrphans,
        orphans.len(),
        state,
        dispatch,
    );

    let list_section = if orphans.is_empty() && scanning_apps {
        skeleton_table_rows(theme, lang, "orphans-scanning-skeleton", 6, reduced_motion)
    } else if orphans.is_empty() {
        if all_entries.is_empty() {
            let scan_cta = Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("orphans-empty-refresh-btn");
            unified_empty_state(
                theme,
                "orphans-empty",
                &glyphs::CHECK,
                Some(k.c.success.fg),
                tr(lang, "gui.apps.orphans_empty_clean_title"),
                tr(lang, "gui.apps.orphans_empty_clean_hint"),
                Some(scan_cta),
            )
        } else {
            let reset_cta = Button::new(tr(lang, "gui.apps.orphans_reset_filters"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetOrphanFilters);
                })
                .build(k)
                .key("orphans-empty-reset-btn");
            unified_empty_state(
                theme,
                "orphans-empty",
                &glyphs::SEARCH,
                Some(k.c.info.fg),
                tr(lang, "gui.apps.orphans_empty_filter_title"),
                tr(lang, "gui.apps.orphans_empty_filter_hint"),
                Some(reset_cta),
            )
        }
    } else {
        let max_bytes = orphans
            .iter()
            .map(|e| e.size_bytes)
            .max()
            .unwrap_or(1)
            .max(1);
        let active_inspect_id = state.selected_orphan_entry().map(|e| e.id.as_str());
        let reveal_label = tr(lang, "dev.inspector.reveal");
        let copy_label = tr(lang, "dev.inspector.copy_path");

        let mut rows_col = col()
            .key("orphans-list-card")
            .w_full()
            .min_w(0.0)
            .padding(6.0)
            .gap(2.0);

        for (offset, entry) in orphans[start..end].iter().enumerate() {
            if offset > 0 {
                rows_col = rows_col.child(h_divider(theme));
            }
            let i = start + offset;
            let id_toggle = entry.id.clone();
            let id_inspect = entry.id.clone();
            let path_reveal = entry.path.clone();
            let path_copy = entry.path.clone();
            let checked = state.selected_orphan_ids.contains(&entry.id);
            let inspected = active_inspect_id == Some(entry.id.as_str());
            let conf_role = match entry.confidence {
                RemnantConfidence::Definite | RemnantConfidence::High => k.c.success,
                RemnantConfidence::Medium => k.c.warning,
                RemnantConfidence::Low => k.c.info,
            };
            let display_title = friendly_orphan_title_localized(lang, &entry.app_guess);
            let conf_label = format_remnant_confidence_localized(lang, entry.confidence);
            let kind_label = format_remnant_kind_localized(lang, entry.kind);
            let abbrev_path = abbreviate_home_path(&entry.path);
            let reason_text = localize_orphan_reason(lang, &entry.reason);
            let ratio = entry.size_bytes as f32 / max_bytes as f32;

            let mut header_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(&display_title)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(status_pill(
                    theme,
                    conf_label,
                    conf_role.fg,
                    conf_role.bg,
                    conf_role.border,
                ))
                .child(neutral_badge(theme, kind_label));

            if let Some((age_label, is_stale)) = orphan_age_badge_info(lang, &entry.reason) {
                if is_stale {
                    header_row = header_row.child(neutral_badge(theme, age_label));
                } else {
                    header_row = header_row.child(status_pill(
                        theme,
                        age_label,
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }
            }

            let inspect_body = col()
                .key(format!("orphan-item-{i}"))
                .role("button")
                .label(format!(
                    "{} ({}) [{} · {}] — {} ({})",
                    display_title,
                    entry.app_guess,
                    conf_label,
                    kind_label,
                    abbrev_path,
                    format_bytes_localized(lang, entry.size_bytes)
                ))
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectOrphanEntry(id_inspect.clone()));
                })
                .child(header_row)
                .child(
                    text(&abbrev_path)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(reason_text.as_ref())
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate()
                        .w_full(),
                );

            let leading = row()
                .shrink()
                .gap(10.0)
                .center_y()
                .child(
                    Checkbox::new(checked)
                        .label(format!(
                            "{} ({})",
                            display_title,
                            format_bytes_localized(lang, entry.size_bytes)
                        ))
                        .hide_label()
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleOrphanEntry(id_toggle.clone()));
                        })
                        .build(k)
                        .key(format!("orphan-item-check-{i}")),
                )
                .child(app_monogram_avatar(
                    theme,
                    &display_title,
                    format!("orphan-avatar-{i}"),
                ));

            let trailing = col()
                .w(88.0)
                .shrink()
                .items_end()
                .gap(4.0)
                .child(
                    text(format_bytes_localized(lang, entry.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(orphan_size_heat_color(theme, ratio)),
                )
                .child(render_orphan_size_bar(theme, ratio));

            let row_el = InteractiveRow::new(
                format!("orphan-row-{i}"),
                format!(
                    "{} [{} · {}] — {}",
                    entry.app_guess,
                    conf_label,
                    kind_label,
                    format_bytes_localized(lang, entry.size_bytes)
                ),
                inspect_body,
            )
            .selected(inspected)
            .accent(conf_role.fg)
            .padding(10.0, 9.0)
            .leading(leading)
            .hover_action(
                IconButton::new(&glyphs::FOLDER)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(reveal_label)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(path_reveal.clone()));
                    })
                    .build(k)
                    .key(format!("orphan-reveal-{i}")),
            )
            .hover_action(
                IconButton::new(&glyphs::COPY)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(copy_label)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                    })
                    .build(k)
                    .key(format!("orphan-copy-{i}")),
            )
            .trailing(trailing)
            .build(theme);

            rows_col = rows_col.child(row_el);
        }

        let card = apply_card_surface(
            col()
                .w_full()
                .min_w(0.0)
                .clip_rounded(k.radius.lg)
                .child(orphan_sel_header)
                .child(rows_col),
            theme,
            k.radius.lg,
        );
        if let Some(bar) = page_bar {
            col().w_full().min_w(0.0).gap(8.0).child(bar).child(card)
        } else {
            card
        }
    };

    // Floating Frosted-Glass Sticky Action Dock
    let selected_count_badge = tr_args(
        lang,
        "gui.apps.selected",
        &[
            &state.selected_orphan_ids.len().to_string(),
            &all_entries.len().to_string(),
        ],
    );
    let clean_cta_label = if state.selected_orphan_ids.is_empty() {
        tr(lang, "gui.apps.clean_orphans").to_string()
    } else {
        format!(
            "{} ({})",
            tr(lang, "gui.apps.clean_orphans"),
            state.selected_orphan_ids.len()
        )
    };
    let mut dock_trailing = Vec::new();
    if !state.selected_orphan_ids.is_empty() {
        dock_trailing.push(
            Button::new(tr(lang, "gui.apps.orphans_clear_sel"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearOrphanSelection);
                })
                .build(k)
                .key("orphans-dock-clear-btn"),
        );
    }
    dock_trailing.push(
        Button::new(clean_cta_label)
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Regular)
            .disabled(state.selected_orphan_ids.is_empty())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestCleanOrphans);
            })
            .build(k)
            .key("orphans-clean-btn"),
    );

    let sticky_dock = StickyActionDock::new("orphans-sticky-dock")
        .leading(neutral_badge(theme, selected_count_badge))
        .leading(
            RollingText::new(
                "orphans-dock-bytes-rolling",
                format_bytes_localized(lang, total_selected_bytes),
            )
            .font(theme.ty_kpi)
            .color(if state.selected_orphan_ids.is_empty() {
                k.c.text_muted
            } else {
                k.c.text_accent
            })
            .duration(0.36)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(status_pill(
            theme,
            tr(lang, "gui.apps.orphans_trash_safe_badge"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ))
        .trailing_items(dock_trailing)
        .build(theme)
        .role("region");

    let mut orphans_col = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(render_orphans_banner(theme, lang));
    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        orphans_col = orphans_col.child(trash_banner);
    }
    if state.post_clean_trash_pending_bytes > 0
        && let Some(impact) = render_section_post_clean_impact(
            state,
            theme,
            "apps-post-clean-impact",
            state.clean_summary.as_ref(),
            reduced_motion,
            dispatch,
        )
    {
        orphans_col = orphans_col.child(impact);
    }
    orphans_col
        .child(kpi_strip)
        .child(controls_card)
        .child(list_section)
        .child(el().w_full().h(104.0).a11y_hidden())
        .child(sticky_dock)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SemVerDiffKind {
    Patch,
    Minor,
    Major,
    Update,
}

fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let without_epoch = if let Some((epoch, rest)) = trimmed.split_once(':') {
        if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) {
            rest.trim()
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let no_v = without_epoch.trim_start_matches(['v', 'V']);
    let core = no_v.split(['+', '-']).next()?.trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = match parts.next() {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    let patch = match parts.next() {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    for extra in parts {
        if extra.parse::<u64>().is_err() {
            return None;
        }
    }
    Some((major, minor, patch))
}

fn classify_semver_diff(current: &str, latest: &str) -> SemVerDiffKind {
    match (parse_semver_triplet(current), parse_semver_triplet(latest)) {
        (Some((c_maj, c_min, c_pat)), Some((l_maj, l_min, l_pat))) => {
            if l_maj > c_maj {
                SemVerDiffKind::Major
            } else if l_maj == c_maj && l_min > c_min {
                SemVerDiffKind::Minor
            } else if l_maj == c_maj && l_min == c_min && l_pat > c_pat {
                SemVerDiffKind::Patch
            } else {
                SemVerDiffKind::Update
            }
        }
        _ => SemVerDiffKind::Update,
    }
}

fn semver_diff_badge(theme: &BroomieTheme, lang: Language, kind: SemVerDiffKind) -> El {
    let k = &theme.kit;
    match kind {
        SemVerDiffKind::Patch => status_pill(
            theme,
            "Patch",
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        SemVerDiffKind::Minor => {
            status_pill(theme, "Minor", k.c.info.fg, k.c.info.bg, k.c.info.border)
        }
        SemVerDiffKind::Major => status_pill(
            theme,
            "Major",
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        SemVerDiffKind::Update => neutral_badge(theme, tr(lang, "tab.update")),
    }
}

fn toggle_upgrade_item_checked(gui: &mut GuiState, manager: &str, name: &str) {
    let Some(plan) = &mut gui.universal_upgrade_plan else {
        return;
    };
    for item in &mut plan.items {
        if item.candidate.manager.eq_ignore_ascii_case(manager)
            && item.candidate.name.eq_ignore_ascii_case(name)
        {
            match item.decision {
                UpgradeDecision::Ready => item.decision = UpgradeDecision::SkippedFiltered,
                UpgradeDecision::SkippedFiltered => item.decision = UpgradeDecision::Ready,
                _ => {}
            }
        }
    }
    recompute_upgrade_plan_counts(plan);
}

struct UnifiedUpgradeRow<'a> {
    manager: &'a str,
    name: &'a str,
    current_version: &'a str,
    latest_version: &'a str,
    update_command: &'a str,
    release_notes_url: Option<&'a str>,
    release_notes: Option<&'a str>,
    decision: Option<&'a UpgradeDecision>,
    plan_idx: Option<usize>,
    outdated_idx: Option<usize>,
}

fn collect_unified_upgrade_rows<'a>(
    state: &'a GuiState,
    filtered_plan: Option<&'a broomie_core::analyzer::UpgradePlan>,
) -> Vec<UnifiedUpgradeRow<'a>> {
    let outdated = state.filtered_outdated_packages();
    let mut outdated_lookup: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (idx, pkg) in outdated.iter().enumerate() {
        outdated_lookup.insert(
            (
                pkg.manager.to_ascii_lowercase(),
                pkg.name.to_ascii_lowercase(),
            ),
            idx,
        );
    }

    let mut rows = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    if let Some(plan) = filtered_plan {
        for (plan_idx, item) in plan.items.iter().enumerate() {
            let key = (
                item.candidate.manager.to_ascii_lowercase(),
                item.candidate.name.to_ascii_lowercase(),
            );
            seen.insert(key.clone());
            rows.push(UnifiedUpgradeRow {
                manager: &item.candidate.manager,
                name: &item.candidate.name,
                current_version: &item.candidate.current_version,
                latest_version: &item.candidate.latest_version,
                update_command: &item.candidate.update_command,
                release_notes_url: item.candidate.release_notes_url.as_deref(),
                release_notes: item.candidate.release_notes.as_deref(),
                decision: Some(&item.decision),
                plan_idx: Some(plan_idx),
                outdated_idx: outdated_lookup.get(&key).copied(),
            });
        }
    }

    for (outdated_idx, pkg) in outdated.iter().enumerate() {
        let key = (
            pkg.manager.to_ascii_lowercase(),
            pkg.name.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            rows.push(UnifiedUpgradeRow {
                manager: &pkg.manager,
                name: &pkg.name,
                current_version: &pkg.current_version,
                latest_version: &pkg.latest_version,
                update_command: &pkg.update_command,
                release_notes_url: None,
                release_notes: None,
                decision: None,
                plan_idx: None,
                outdated_idx: Some(outdated_idx),
            });
        }
    }

    rows
}

fn render_outdated<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let scanning_apps = state.running_tasks.iter().any(|t| t.slot == TaskSlot::Apps);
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

    let mut manager_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_mgr_pkgs: HashSet<(String, String)> = HashSet::new();
    if let Some(plan) = &state.universal_upgrade_plan {
        for item in &plan.items {
            if seen_mgr_pkgs.insert((
                item.candidate.manager.to_ascii_lowercase(),
                item.candidate.name.to_ascii_lowercase(),
            )) {
                *manager_counts
                    .entry(item.candidate.manager.to_ascii_lowercase())
                    .or_insert(0) += 1;
            }
        }
    }
    if let Some(rep) = &state.outdated_report {
        for p in &rep.packages {
            if seen_mgr_pkgs.insert((p.manager.to_ascii_lowercase(), p.name.to_ascii_lowercase())) {
                *manager_counts
                    .entry(p.manager.to_ascii_lowercase())
                    .or_insert(0) += 1;
            }
        }
    }

    let has_os = manager_counts.keys().any(|m| !is_dev_package_manager(m));
    let has_dev = manager_counts.keys().any(|m| is_dev_package_manager(m));

    let preview_btn = Button::new(tr(lang, "upgrade.preview_plan"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::PlanUniversalUpgrade);
        })
        .build(k)
        .key("upgrade-preview-plan-btn");

    let dry_run_btn = Button::new(tr(lang, "recovery.confirm.dry_run"))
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

    let apply_btn = Button::new(format!(
        "{} ({ready_count})",
        tr(lang, "upgrade.apply_ready")
    ))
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

    let outdated_tools_menu = tools_overflow_menu(
        theme,
        "upgrade-tools-menu",
        "upgrade-tools-trigger",
        tr(lang, "gui.filter.more_tools"),
        vec![
            MenuEntry::item(
                MenuItem::new(tr(lang, "upgrade.bundle_export"))
                    .key("upgrade-bundle-export-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(s, tx, GuiAction::ExportMachineBundle { out_path: None });
                    }),
            ),
            MenuEntry::item(
                MenuItem::new(tr(lang, "upgrade.bundle_diff"))
                    .key("upgrade-bundle-diff-btn")
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFile(FilePickTarget::MachineBundleBaseline),
                        );
                    }),
            ),
        ],
        is_filter_menu_open(state, "upgrade-tools-menu"),
        layer,
        dispatch,
    );

    // Compact Policy Strip
    let policy_strip = row()
        .key("upgrade-policy-strip")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            status_pill(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "upgrade.snapshot_hook"),
                    if snap_enabled {
                        tr(lang, "gui.apps.status_active_short")
                    } else {
                        tr(lang, "tools.off")
                    }
                ),
                if snap_enabled {
                    k.c.success.fg
                } else {
                    k.c.text_muted
                },
                if snap_enabled {
                    k.c.success.bg
                } else {
                    k.c.layer_01
                },
                if snap_enabled {
                    k.c.success.border
                } else {
                    k.c.border_muted
                },
            )
            .key("upgrade-snapshot-indicator"),
        )
        .child(neutral_badge(
            theme,
            tr_fmt(
                lang,
                "gui.apps.cooldown_d",
                &[("cooldown_days", &cooldown_days.to_string())],
            ),
        ))
        .child(
            text(tr(lang, "upgrade.cooldown_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0)
                .min_w(180.0),
        );

    let mut mgr_seg_opts = vec![FilterSegmentOption {
        key: "outdated-filter-all".to_string(),
        label: tr(lang, "upgrade.filter_all").to_string(),
        count: None,
        dot_color: None,
        active: state.outdated_manager_filter.is_none(),
        action: GuiAction::SetOutdatedManagerFilter(None),
    }];
    if has_os {
        mgr_seg_opts.push(FilterSegmentOption {
            key: "outdated-filter-cat-os".to_string(),
            label: tr(lang, "upgrade.filter_os").to_string(),
            count: None,
            dot_color: None,
            active: state.outdated_manager_filter.as_deref() == Some("cat:os"),
            action: GuiAction::SetOutdatedManagerFilter(Some("cat:os".to_string())),
        });
    }
    if has_dev {
        mgr_seg_opts.push(FilterSegmentOption {
            key: "outdated-filter-cat-dev".to_string(),
            label: tr(lang, "upgrade.filter_dev").to_string(),
            count: None,
            dot_color: None,
            active: state.outdated_manager_filter.as_deref() == Some("cat:dev"),
            action: GuiAction::SetOutdatedManagerFilter(Some("cat:dev".to_string())),
        });
    }
    for (mgr, count) in manager_counts {
        let active = state
            .outdated_manager_filter
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(&mgr));
        let (label, _) = manager_display_info(&mgr);
        mgr_seg_opts.push(FilterSegmentOption {
            key: format!("outdated-filter-{mgr}"),
            label: label.to_string(),
            count: Some(count),
            dot_color: None,
            active,
            action: GuiAction::SetOutdatedManagerFilter(Some(mgr)),
        });
    }
    let mgr_track = filter_segment_track(
        theme,
        "outdated-manager-filters",
        tr(lang, "gui.apps.filter_pkg_mgr"),
        mgr_seg_opts,
        dispatch,
    );

    let unified_rows = collect_unified_upgrade_rows(state, filtered_plan.as_ref());
    let filter_row = FilterToolbar::new("outdated-filter-toolbar", tr(lang, "gui.filter.title"))
        .leading(mgr_track)
        .trailing(outdated_tools_menu)
        .trailing(filter_count_label(
            theme,
            lang,
            unified_rows.len(),
            unified_rows.len(),
        ))
        .build(theme);
    let all_cmds: String = unified_rows
        .iter()
        .map(|r| r.update_command)
        .collect::<Vec<_>>()
        .join(" && ");

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(policy_strip)
        .child(filter_row);

    if let Some(plan) = &filtered_plan {
        let full_checked = &plan.checked_managers;
        let mut status_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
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
                tr_plural_fmt(lang, "gui_p.apps.managers_checked", full_checked.len(), &[]),
            ));
        if !all_cmds.is_empty() {
            let cmds_copy = all_cmds.clone();
            let toast_msg = tr(lang, "gui.apps.copied_all_update_commands");
            status_row = status_row.child(spacer()).child(
                Button::new(tr(lang, "gui.apps.copy_all_updates"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::COPY)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                text: cmds_copy.clone(),
                                toast_message: toast_msg.to_string(),
                            },
                        );
                    })
                    .build(k)
                    .key("outdated-copy-all-btn"),
            );
        }
        body = body.child(status_row);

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
    } else if !all_cmds.is_empty() {
        let cmds_copy = all_cmds.clone();
        let toast_msg = tr(lang, "gui.apps.copied_all_update_commands");
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.apps.outdated_packages",
                        unified_rows.len(),
                        &[],
                    ),
                ))
                .child(spacer())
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
                                    text: cmds_copy.clone(),
                                    toast_message: toast_msg.to_string(),
                                },
                            );
                        })
                        .build(k)
                        .key("outdated-copy-all-btn"),
                ),
        );
    }

    if scanning_apps && unified_rows.is_empty() {
        body = body.child(skeleton_table_rows(
            theme,
            lang,
            "outdated-scanning-skeleton",
            6,
            reduced_motion,
        ));
    } else if unified_rows.is_empty() {
        let hint = if state
            .universal_upgrade_plan
            .as_ref()
            .is_some_and(|full| !full.items.is_empty())
        {
            tr(lang, "upgrade.filter_empty")
        } else {
            tr(lang, "upgrade.empty")
        };
        body = body.child(unified_empty_state(
            theme,
            "outdated-empty",
            &glyphs::CHECK,
            Some(k.c.success.fg),
            tr(lang, "gui.apps.tab_outdated"),
            hint,
            Some(
                Button::new(tr(lang, "upgrade.preview_plan"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PlanUniversalUpgrade);
                    })
                    .build(k),
            ),
        ));
    } else {
        let (start, end, page_bar) = pagination_bar(
            theme,
            "outdated",
            GuiListKind::AppsOutdated,
            unified_rows.len(),
            state,
            dispatch,
        );
        let patch_minor_n = unified_rows
            .iter()
            .filter(|r| {
                matches!(
                    classify_semver_diff(r.current_version, r.latest_version),
                    SemVerDiffKind::Patch | SemVerDiffKind::Minor
                )
            })
            .count();
        let major_n = unified_rows
            .iter()
            .filter(|r| {
                classify_semver_diff(r.current_version, r.latest_version) == SemVerDiffKind::Major
            })
            .count();
        let unknown_n = unified_rows.len().saturating_sub(patch_minor_n + major_n);

        let mut matrix = col()
            .key("upgrade-semver-matrix")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                row()
                    .key("upgrade-semver-buckets-row")
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(neutral_badge(
                        theme,
                        format!(
                            "{} / {}: {}",
                            tr(lang, "upgrade.bucket_patch"),
                            tr(lang, "upgrade.bucket_minor"),
                            patch_minor_n
                        ),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("{}: {}", tr(lang, "upgrade.bucket_major"), major_n),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("{}: {}", tr(lang, "upgrade.bucket_unknown"), unknown_n),
                    ))
                    .child(
                        Button::new(tr(lang, "upgrade.bundle_diff"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::PickFile(FilePickTarget::MachineBundleVerifyFile),
                                );
                            })
                            .build(k)
                            .key("upgrade-verify-bundle-btn"),
                    ),
            );
        if let Some(bar) = page_bar {
            matrix = matrix.child(bar);
        }

        for (offset, item) in unified_rows[start..end].iter().enumerate() {
            let idx = start + offset;
            let (mgr_label, mgr_cat) = manager_display_info(item.manager);
            let eco_tint = theme.ecosystem_color_by_key(item.manager);
            let mgr_pill = status_pill(
                theme,
                format!("[{mgr_cat}] {mgr_label}"),
                if theme.is_high_contrast() {
                    k.c.text_base
                } else {
                    eco_tint
                },
                if theme.is_high_contrast() {
                    k.c.layer_02
                } else {
                    eco_tint.alpha(if theme.dark { 0.16 } else { 0.10 })
                },
                if theme.is_high_contrast() {
                    eco_tint
                } else {
                    eco_tint.alpha(0.36)
                },
            );

            let semver_kind = classify_semver_diff(item.current_version, item.latest_version);
            let is_pinned =
                is_package_pinned(&state.config.pinned_packages, item.manager, item.name)
                    || is_package_pinned(
                        &state.settings_draft.pinned_packages,
                        item.manager,
                        item.name,
                    );

            let (dec_label, dec_role) = match item.decision {
                Some(UpgradeDecision::Ready) => {
                    (tr(lang, "upgrade.status_ready").to_string(), k.c.success)
                }
                Some(UpgradeDecision::SkippedPinned) => {
                    (tr(lang, "upgrade.status_pinned").to_string(), k.c.info)
                }
                Some(UpgradeDecision::SkippedCooldown {
                    age_days,
                    required_days,
                }) => (
                    tr_fmt(
                        lang,
                        "gui_m.apps.cooldown_lt",
                        &[
                            ("status", tr(lang, "upgrade.status_cooldown")),
                            ("age", &age_days.to_string()),
                            ("req", &required_days.to_string()),
                        ],
                    ),
                    k.c.warning,
                ),
                Some(UpgradeDecision::SkippedFiltered) => {
                    (tr(lang, "impact.skipped").to_string(), k.c.info)
                }
                Some(UpgradeDecision::SkippedVersion { skipped_version }) => (
                    tr_fmt(
                        lang,
                        "gui.apps.skipped_version_badge",
                        &[("version", skipped_version)],
                    ),
                    k.c.info,
                ),
                Some(UpgradeDecision::ManualOnly { reason }) => (
                    format!("{}: {reason}", tr(lang, "upgrade.status_manual")),
                    k.c.warning,
                ),
                None if is_pinned => (tr(lang, "upgrade.status_pinned").to_string(), k.c.info),
                None => (tr(lang, "gui.apps.outdated").to_string(), k.c.info),
            };

            let checked = matches!(item.decision, Some(UpgradeDecision::Ready));
            let can_toggle = matches!(
                item.decision,
                Some(UpgradeDecision::Ready | UpgradeDecision::SkippedFiltered)
            );
            let mgr_chk = item.manager.to_string();
            let name_chk = item.name.to_string();
            let checkbox = Checkbox::new(checked)
                .label(format!("{} {}", item.manager, item.name))
                .hide_label()
                .disabled(!can_toggle)
                .on_toggle_tx(move |s: &mut S, _tx: &mut Tx| {
                    toggle_upgrade_item_checked(s.gui_mut(), &mgr_chk, &name_chk);
                })
                .build(k)
                .key(format!("upgrade-item-check-{idx}"));

            let mgr_pin = item.manager.to_string();
            let name_pin = item.name.to_string();
            let pin_btn = Button::new(if is_pinned {
                tr(lang, "gui.apps.unpin")
            } else {
                tr(lang, "gui.apps.pin")
            })
            .variant(if is_pinned {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::TogglePackagePin {
                        manager: mgr_pin.clone(),
                        name: name_pin.clone(),
                    },
                );
            })
            .build(k)
            .key(format!("upgrade-pin-btn-{idx}"));

            let mgr_skip = item.manager.to_string();
            let name_skip = item.name.to_string();
            let ver_skip = item.latest_version.to_string();
            let is_ver_skipped =
                matches!(item.decision, Some(UpgradeDecision::SkippedVersion { .. }))
                    || state.config.is_package_version_skipped(
                        item.manager,
                        item.name,
                        item.latest_version,
                    );
            let skip_btn = Button::new(tr(lang, "gui.apps.skip_this_version"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(is_ver_skipped || item.latest_version.trim().is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SkipPackageVersion {
                            manager: mgr_skip.clone(),
                            name: name_skip.clone(),
                            version: ver_skip.clone(),
                        },
                    );
                })
                .build(k)
                .key(format!("upgrade-skip-ver-btn-{idx}"));

            let notes_key = (
                item.manager.to_ascii_lowercase(),
                item.name.to_ascii_lowercase(),
            );
            let notes_expanded = state.expanded_release_notes.contains(&notes_key);
            let cached_notes = state
                .package_release_notes
                .get(&notes_key)
                .cloned()
                .or_else(|| item.release_notes.map(str::to_string));
            let notes_error = state.package_release_notes_errors.get(&notes_key).cloned();
            let notes_loading = state.package_release_notes_loading.contains(&notes_key);
            let has_notes_source = cached_notes.is_some() || item.release_notes_url.is_some();
            let mgr_notes = item.manager.to_string();
            let name_notes = item.name.to_string();
            let url_notes = item.release_notes_url.map(str::to_string);
            let inline_notes = item.release_notes.map(str::to_string);
            let notes_btn = has_notes_source.then(|| {
                Button::new(tr(lang, "gui.apps.release_notes_btn"))
                    .variant(if notes_expanded {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::TogglePackageReleaseNotes {
                                manager: mgr_notes.clone(),
                                name: name_notes.clone(),
                                url: url_notes.clone(),
                                inline_notes: inline_notes.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("upgrade-notes-btn-{idx}"))
            });

            let cmd_copy = item.update_command.to_string();
            let copy_toast = tr(lang, "gui.apps.update_command_copied");
            let copy_btn = Button::new(tr(lang, "key.copy"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: cmd_copy.clone(),
                            toast_message: copy_toast.to_string(),
                        },
                    );
                })
                .build(k)
                .key(format!("outdated-cmd-{idx}"));

            let mut top_line = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(mgr_pill)
                .child(
                    text(item.name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate(),
                )
                .child(
                    text(format!(
                        "{} → {}",
                        item.current_version, item.latest_version
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
                )
                .child(semver_diff_badge(theme, lang, semver_kind))
                .child(spacer())
                .child(status_pill(
                    theme,
                    dec_label.clone(),
                    dec_role.fg,
                    dec_role.bg,
                    dec_role.border,
                ))
                .child(pin_btn)
                .child(skip_btn);
            if let Some(nb) = notes_btn {
                top_line = top_line.child(nb);
            }
            top_line = top_line.child(copy_btn);

            if let Some(o_idx) = item.outdated_idx
                && item.plan_idx.is_some()
            {
                top_line = top_line.key(format!("outdated-pkg-{o_idx}"));
            }

            let row_key = if let Some(p_idx) = item.plan_idx {
                format!("upgrade-plan-item-{p_idx}")
            } else if let Some(o_idx) = item.outdated_idx {
                format!("outdated-pkg-{o_idx}")
            } else {
                format!("upgrade-matrix-row-{idx}")
            };

            let mut detail_col = col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(4.0)
                .child(top_line)
                .child(
                    text(item.update_command)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .truncate(),
                );
            if notes_expanded {
                let notes_text = if notes_loading {
                    tr(lang, "gui.apps.release_notes_loading").to_string()
                } else if let Some(body) = cached_notes {
                    body
                } else if let Some(err) = notes_error {
                    err
                } else {
                    tr(lang, "gui.apps.release_notes_empty").to_string()
                };
                detail_col = detail_col.child(
                    col()
                        .key(format!("upgrade-notes-box-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(8.0)
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .child(
                            text(notes_text)
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                );
            }

            let mut row_card = row()
                .key(row_key)
                .role("group")
                .label(format!(
                    "[{}] {} ({} -> {}) — {dec_label}",
                    item.manager, item.name, item.current_version, item.latest_version
                ))
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(10.0)
                .center_y()
                .radius(k.radius.md)
                .continuous_corners()
                .fill(if checked { k.c.layer_02 } else { k.c.layer_01 })
                .border(
                    1.0,
                    if checked {
                        k.c.info.border
                    } else {
                        k.c.border_muted
                    },
                )
                .hover_fill(k.c.layer_02)
                .child(checkbox)
                .child(detail_col);
            if theme.is_high_contrast() && checked {
                row_card = row_card.border(1.5, k.c.border_focus);
            }
            matrix = matrix.child(row_card);
        }
        body = body.child(matrix);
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
                tr_fmt(
                    lang,
                    "gui_m.apps.upgrade_result_summary",
                    &[
                        ("succeeded", &res.succeeded.to_string()),
                        ("failed", &res.failed.to_string()),
                        ("skipped", &res.skipped.to_string()),
                        (
                            "dry",
                            if res.dry_run {
                                tr(lang, "recovery.tag_dry_run")
                            } else {
                                ""
                            },
                        ),
                    ],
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
        let copy_bundle_toast = tr(lang, "upgrade.copied_bundle").to_string();
        body = body.child(
            row()
                .key("upgrade-machine-bundle-card")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(tr_fmt(
                        lang,
                        "gui_m.apps.bundle_summary",
                        &[
                            ("os", &bundle.os),
                            ("arch", &bundle.arch),
                            (
                                "pkgs",
                                &tr_plural_fmt(
                                    lang,
                                    "gui_p.core.packages_count",
                                    bundle.packages.len(),
                                    &[],
                                ),
                            ),
                            (
                                "mgrs",
                                &tr_plural_fmt(
                                    lang,
                                    "gui_p.core.managers_count",
                                    bundle.managers.len(),
                                    &[],
                                ),
                            ),
                            (
                                "sparkle",
                                &tr_plural_fmt(
                                    lang,
                                    "gui_p.core.sparkle_apps",
                                    bundle.sparkle_apps.len(),
                                    &[],
                                ),
                            ),
                        ],
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "upgrade.copy_bundle"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    text: bundle_summary.clone(),
                                    toast_message: copy_bundle_toast.clone(),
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
                tr_fmt(
                    lang,
                    "upgrade.bundle_diff_summary",
                    &[
                        ("added", &diff.added.len().to_string()),
                        ("removed", &diff.removed.len().to_string()),
                        ("changed", &diff.changed.len().to_string()),
                        ("unchanged", &diff.unchanged_count.to_string()),
                    ],
                ),
                true,
            )
            .key("upgrade-machine-bundle-diff"),
        );
    }

    let card = section_card(
        theme,
        "apps-universal-upgrade-card",
        tr(lang, "upgrade.title"),
        Some(tr(lang, "gui.apps.unified_semver_diff_matrix_across").to_string()),
        Some(k.c.info.fg),
        None,
        vec![preview_btn, dry_run_btn, apply_btn],
        body,
    );

    let mut out = col().w_full().min_w(0.0).min_h(0.0).gap(12.0).child(card);

    if ready_count > 0 {
        let ready_cmds = filtered_plan
            .as_ref()
            .map(|p| {
                p.items
                    .iter()
                    .filter(|i| i.decision == UpgradeDecision::Ready)
                    .map(|i| i.candidate.update_command.as_str())
                    .collect::<Vec<_>>()
                    .join(" && ")
            })
            .unwrap_or_default();
        let dock_toast = tr(lang, "gui.apps.copied_selected_upgrade_commands");
        let dock = StickyActionDock::new("upgrade-sticky-dock")
            .leading(status_pill(
                theme,
                tr_plural_fmt(lang, "gui_p.apps.packages_selected", ready_count, &[]),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .trailing_items(vec![
                Button::new(tr(lang, "gui.apps.copy_all_updates"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::COPY)
                    .disabled(ready_cmds.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                text: ready_cmds.clone(),
                                toast_message: dock_toast.to_string(),
                            },
                        );
                    })
                    .build(k)
                    .key("upgrade-dock-copy-btn"),
                Button::new(tr(lang, "recovery.confirm.dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestApplyUniversalUpgrade { dry_run: true },
                        );
                    })
                    .build(k)
                    .key("upgrade-dock-dry-run-btn"),
                Button::new(format!(
                    "{} ({ready_count})",
                    tr(lang, "upgrade.apply_ready")
                ))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestApplyUniversalUpgrade { dry_run: false },
                    );
                })
                .build(k)
                .key("upgrade-dock-apply-btn"),
            ])
            .build(theme)
            .role("region");
        out = out.child(dock);
    }

    out
}

fn render_startup<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let query = state.search_query.trim().to_ascii_lowercase();
    let entries: Vec<_> = state
        .startup_entries
        .iter()
        .filter(|entry| {
            if query.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {} {} {}",
                entry.name,
                entry.id,
                entry.command,
                format_startup_backend(lang, entry.backend),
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
            tr(lang, "apps.startup.empty_filtered"),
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
        let backend_label = format_startup_backend(lang, entry.backend);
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
    let lang = state.active_lang();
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
                tr(lang, "gui.apps.no_browser_extensions_found_or"),
            ));
    }

    let (e_start, e_end, exts_pager) = pagination_bar_with_page_size(
        theme,
        "apps-extensions",
        GuiListKind::AppsExtensions,
        exts.len(),
        25,
        state,
        dispatch,
    );
    let mut list_col = col().w_full().min_h(0.0).gap(6.0);
    for (idx, ext) in exts[e_start..e_end].iter().enumerate() {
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
                .label(tr_plural_fmt(
                    lang,
                    "gui_p.apps.ext_flags_a11y",
                    ext.risk_flags.len(),
                    &[
                        ("name", &ext.name),
                        ("browser", &ext.browser),
                        ("profile", &ext.profile),
                    ],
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
                            "{} • {} • {}",
                            ext.id,
                            ext.path.display(),
                            tr_fmt(
                                lang,
                                "apps.extensions.perms",
                                &[(
                                    "list",
                                    &if ext.permissions.is_empty() {
                                        "—".to_string()
                                    } else {
                                        ext.permissions.join(", ")
                                    },
                                )],
                            )
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                    ),
                )
                .child(
                    text(format_bytes_localized(lang, ext.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                ),
        );
    }
    if let Some(pager_el) = exts_pager {
        list_col = list_col.child(pager_el);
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
        TrustStatus::Unknown => neutral_badge(theme, tr(lang, "monitor.smart_unknown")),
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
                tr_fmt(
                    lang,
                    "persistence.total_count",
                    &[("count", &report.total_count.to_string())],
                ),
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
                    Button::new(tr(lang, "gui_m.apps.copy_permalink"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx({
                            let link = verdict.permalink.clone();
                            let toast_msg = tr(lang, "gui_m.apps.vt_link_copied").to_string();
                            move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        text: link.clone(),
                                        toast_message: toast_msg.clone(),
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
            tr(lang, "gui_m.apps.persistence_empty_hint"),
        ));
    }

    let (p_start, p_end, persist_pager) = pagination_bar_with_page_size(
        theme,
        "apps-persistence",
        GuiListKind::AppsPersistence,
        entries.len(),
        25,
        state,
        dispatch,
    );
    let mut list_col = col().w_full().min_h(0.0).gap(6.0);
    for (idx, entry) in entries[p_start..p_end].iter().enumerate() {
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
                    format_persistence_category(entry.category, lang),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )
                .key(format!("persistence-agent-hook-badge-{idx}"))
            } else {
                neutral_badge(theme, format_persistence_category(entry.category, lang))
            })
            .child(neutral_badge(
                theme,
                format_persistence_scope(entry.scope, lang),
            ));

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
            .label(format!(
                "{} ({})",
                entry.name,
                format_trust_status(entry.trust.status, lang)
            ))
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
    if let Some(pager_el) = persist_pager {
        list_col = list_col.child(pager_el);
    }

    out.child(list_col)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use broomie_core::analyzer::{
        UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
    };
    use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
    use chrono::Utc;
    use rune::{Env, Runtime};

    use super::{SemVerDiffKind, classify_semver_diff};
    use crate::GuiAdapter;
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::{AppsSubView, GuiSection, RunningTaskInfo, TaskSlot, is_package_pinned};

    async fn build_apps_mock_state() -> crate::GuiState {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::AppsStartup)
            .await
            .expect("refresh apps startup");
        state.section = GuiSection::AppsStartup;
        state
    }

    fn assert_clean_apps_audit(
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

    fn sample_upgrade_plan() -> UpgradePlan {
        UpgradePlan {
            generated_at: Utc::now(),
            policy: UpgradePolicy {
                pinned_packages: vec!["npm:typescript".to_string()],
                min_release_age_days: 3,
                pre_upgrade_snapshot: true,
                included_managers: Vec::new(),
                excluded_managers: Vec::new(),
                skipped_versions: Default::default(),
                include_skipped: false,
            },
            checked_managers: vec!["brew".to_string(), "cargo".to_string(), "npm".to_string()],
            items: vec![
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".to_string(),
                        name: "ripgrep".to_string(),
                        current_version: "14.1.0".to_string(),
                        latest_version: "14.1.1".to_string(),
                        update_command: "brew upgrade ripgrep".to_string(),
                        argv: vec![
                            "brew".to_string(),
                            "upgrade".to_string(),
                            "ripgrep".to_string(),
                        ],
                        released_at: None,
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "cargo".to_string(),
                        name: "bat".to_string(),
                        current_version: "0.24.0".to_string(),
                        latest_version: "0.25.0".to_string(),
                        update_command: "cargo install bat".to_string(),
                        argv: vec![
                            "cargo".to_string(),
                            "install".to_string(),
                            "bat".to_string(),
                        ],
                        released_at: None,
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "npm".to_string(),
                        name: "typescript".to_string(),
                        current_version: "4.9.5".to_string(),
                        latest_version: "5.4.0".to_string(),
                        update_command: "npm install -g typescript@latest".to_string(),
                        argv: vec![
                            "npm".to_string(),
                            "install".to_string(),
                            "-g".to_string(),
                            "typescript@latest".to_string(),
                        ],
                        released_at: None,
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    decision: UpgradeDecision::SkippedPinned,
                },
            ],
            ready_count: 2,
            skipped_pinned_count: 1,
            skipped_cooldown_count: 0,
            skipped_version_count: 0,
            manual_only_count: 0,
        }
    }

    #[test]
    fn classify_semver_diff_handles_patch_minor_major_and_non_semver() {
        assert_eq!(
            classify_semver_diff("1.2.3", "1.2.4"),
            SemVerDiffKind::Patch
        );
        assert_eq!(
            classify_semver_diff("v1.2.3", "1.3.0"),
            SemVerDiffKind::Minor
        );
        assert_eq!(
            classify_semver_diff("14.9.1", "15.0.0"),
            SemVerDiffKind::Major
        );
        assert_eq!(
            classify_semver_diff("nightly-2026", "latest"),
            SemVerDiffKind::Update
        );
    }

    #[tokio::test]
    async fn apps_uninstaller_and_semver_matrix_render_and_audit_cleanly() {
        let mut base = build_apps_mock_state().await;
        base.apps_subview = AppsSubView::Uninstaller;
        base.drag_drop_hover = true;

        let mut rt = Runtime::new(base.clone(), view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.frame(0.05);

        assert!(rt.find("apps-dropzone-banner").is_some());
        assert!(rt.find("apps-refresh-btn").is_none());
        assert!(rt.find("apps-hunter-pick-btn").is_some());
        assert!(rt.find("apps-tools-trigger").is_some());
        assert!(rt.find("apps-uninstaller-v13-bar").is_none());
        if !rt.state.installed_apps.is_empty() {
            assert!(rt.find("installed-app-avatar-0").is_some());
            assert!(rt.find("installed-app-footprint-bar-0").is_some());
            let (tx, ty) = rt.find("apps-tools-trigger").expect("apps-tools-trigger");
            rt.pointer_down(tx, ty);
            rt.pointer_up(tx, ty);
            rt.frame(0.0);
            assert!(rt.find("apps-batch-add-btn").is_some());
            assert!(rt.find("apps-explain-btn").is_some());
            assert!(rt.find("apps-sleep-btn").is_some() || rt.find("apps-wake-btn").is_some());
        }

        // Scanning skeleton renders when TaskSlot::Apps is active and app list is empty
        let mut scanning_state = base.clone();
        scanning_state.installed_apps.clear();
        scanning_state.running_tasks.push(RunningTaskInfo {
            slot: TaskSlot::Apps,
            label: "Scanning installed apps".to_string(),
            detail: String::new(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: 0,
            progress_fraction: None,
        });
        let mut skel_rt = Runtime::new(
            scanning_state,
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        skel_rt.frame(0.0);
        assert!(skel_rt.find("apps-scanning-skeleton").is_some());

        // Unified SemVer Diff Matrix + 1-click pin/unpin + StickyActionDock
        let mut out_state = base.clone();
        out_state.apps_subview = AppsSubView::Outdated;
        out_state.universal_upgrade_plan = Some(sample_upgrade_plan());
        out_state.settings_draft.pinned_packages = vec!["npm:typescript".to_string()];
        out_state.config.pinned_packages = vec!["npm:typescript".to_string()];

        let mut out_rt = Runtime::new(
            out_state.clone(),
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        out_rt.frame(0.0);
        out_rt.frame(0.05);
        assert!(out_rt.find("apps-universal-upgrade-card").is_some());
        assert!(out_rt.find("upgrade-policy-strip").is_some());
        assert!(out_rt.find("upgrade-snapshot-indicator").is_some());
        assert!(out_rt.find("upgrade-semver-matrix").is_some());
        assert!(out_rt.find("upgrade-sticky-dock").is_some());

        let (px, py) = out_rt.find("upgrade-pin-btn-0").expect("upgrade-pin-btn-0");
        out_rt.pointer_down(px, py);
        out_rt.pointer_up(px, py);
        out_rt.frame(0.0);
        assert!(is_package_pinned(
            &out_rt.state.config.pinned_packages,
            "brew",
            "ripgrep"
        ));
        assert!(is_package_pinned(
            &out_rt.state.settings_draft.pinned_packages,
            "brew",
            "ripgrep"
        ));

        for (label, theme_kind, lang, vp, env, rm) in [
            (
                "apps-960-dark",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
            ),
            (
                "apps-1280-studio-light-vi",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
            ),
            (
                "apps-1728-hc-2x",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
            ),
        ] {
            let mut st_u = base.clone();
            st_u.drag_drop_hover = false;
            st_u.config.theme = theme_kind;
            st_u.settings_draft.theme = theme_kind;
            st_u.config.lang = lang;
            st_u.settings_draft.lang = lang;
            assert_clean_apps_audit(&format!("{label}-uninstaller"), st_u, vp, env, rm);

            let mut st_o = out_state.clone();
            st_o.drag_drop_hover = false;
            st_o.config.theme = theme_kind;
            st_o.settings_draft.theme = theme_kind;
            st_o.config.lang = lang;
            st_o.settings_draft.lang = lang;
            assert_clean_apps_audit(&format!("{label}-outdated"), st_o, vp, env, rm);
        }
    }

    #[test]
    fn classify_semver_diff_handles_downgrades_epochs_and_invalid_parts() {
        use super::{SemVerDiffKind, classify_semver_diff, parse_semver_triplet};

        assert_eq!(parse_semver_triplet("1:2.3.4"), Some((2, 3, 4)));
        assert_eq!(parse_semver_triplet("0:v1.12.0+dfsg1"), Some((1, 12, 0)));
        assert_eq!(parse_semver_triplet("1.foo.0"), None);
        assert_eq!(parse_semver_triplet("1.2.bar"), None);
        assert_eq!(parse_semver_triplet("not-semver"), None);

        // Upgrades
        assert_eq!(
            classify_semver_diff("1.2.3", "2.0.0"),
            SemVerDiffKind::Major
        );
        assert_eq!(
            classify_semver_diff("1.2.3", "1.3.0"),
            SemVerDiffKind::Minor
        );
        assert_eq!(
            classify_semver_diff("1.2.3", "1.2.4"),
            SemVerDiffKind::Patch
        );
        assert_eq!(
            classify_semver_diff("1:1.2.3", "1:1.3.0"),
            SemVerDiffKind::Minor
        );

        // Downgrades and equal versions must never be misclassified as Minor/Patch!
        assert_eq!(
            classify_semver_diff("2.0.0", "1.9.5"),
            SemVerDiffKind::Update
        );
        assert_eq!(
            classify_semver_diff("1.5.0", "1.2.9"),
            SemVerDiffKind::Update
        );
        assert_eq!(
            classify_semver_diff("1.2.5", "1.2.1"),
            SemVerDiffKind::Update
        );
        assert_eq!(
            classify_semver_diff("1.2.5", "1.2.5"),
            SemVerDiffKind::Update
        );
    }
}
