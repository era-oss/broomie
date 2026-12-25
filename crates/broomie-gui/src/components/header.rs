//! Single unified `SplitView` Toolbar header (eliminating duplicate stacked toolbars).
//!
//! Renders the active Hub/Section title, quick Command Palette trigger, Background Jobs pill,
//! Refresh/Cancel control, and contextual Right Inspector toggle (`⌥⌘I`).

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{Tx, el, row, text};
use rune_kit::shell::{self, Toolbar};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, TextInput, glyphs,
};

use crate::state::{GuiAction, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn section_shows_header_search(section: GuiSection) -> bool {
    matches!(
        section,
        GuiSection::Cleaner
            | GuiSection::DevCaches
            | GuiSection::Disk
            | GuiSection::Agents
            | GuiSection::Recovery
            | GuiSection::Logs
    )
}

fn active_subview_label(state: &GuiState, lang: Language) -> Option<&'static str> {
    match state.section {
        GuiSection::Cleaner => Some(state.cleaner_subview.label(lang)),
        GuiSection::DevCaches => Some(tr(lang, state.dev_caches_subview.i18n_key())),
        GuiSection::Disk => Some(tr(lang, state.disk_subview.i18n_key())),
        GuiSection::Recovery => Some(tr(lang, state.recovery.sub_tab.i18n_key())),
        GuiSection::Monitor => Some(state.monitor_subview.label(lang)),
        GuiSection::Agents => Some(tr(lang, state.agents_subview.i18n_key())),
        GuiSection::JunkRadar => Some(tr(lang, state.radar_subview.i18n_key())),
        GuiSection::AppsStartup => Some(tr(lang, state.apps_subview.i18n_key())),
        GuiSection::Optimize => Some(tr(lang, state.optimize_subview.i18n_key())),
        GuiSection::Settings => Some(state.settings_tab.label(lang)),
        GuiSection::Dashboard
        | GuiSection::Schedules
        | GuiSection::Update
        | GuiSection::About
        | GuiSection::Logs => None,
    }
}

/// Builds the single unified [`Toolbar`] passed directly into `SplitView::toolbar(...)` with
/// `.toolbar_in_panel()`.
pub fn build_toolbar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Toolbar {
    let k = &theme.kit;

    let title_str = state.section.localized_label(lang);

    let mut title_el = row().gap(6.0).center_y().shrink().min_w(0.0).child(
        text(title_str)
            .key("section-title")
            .font(theme.ty_page_title)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );
    if let Some(sub_label) = active_subview_label(state, lang) {
        title_el = title_el
            .child(
                text("›")
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .a11y_hidden(),
            )
            .child(
                text(sub_label)
                    .key("section-breadcrumb")
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink_by(4.0)
                    .min_w(0.0),
            );
    }
    if state.ui_mode.is_power() {
        let badge_label = tr(lang, "ui_mode.header_badge_power");
        title_el = title_el.child(
            row()
                .key("header-power-mode-badge")
                .role("button")
                .label(badge_label)
                .shrink_by(0.0)
                .center_y()
                .gap(4.0)
                .px(7.0)
                .py(2.0)
                .radius(999.0)
                .fill(k.c.warning.bg)
                .border(1.0, k.c.warning.border)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleUiMode);
                })
                .child(
                    el().size(5.0, 5.0)
                        .radius(2.5)
                        .fill(k.c.warning.fg)
                        .a11y_hidden(),
                )
                .child(
                    text(badge_label)
                        .font(k.ty.small_medium)
                        .color(k.c.warning.fg)
                        .a11y_hidden(),
                ),
        );
    }

    let active_jobs = state.active_jobs_and_tasks_count();
    let jobs_label = if active_jobs > 0 {
        format!("{} ({active_jobs})", tr(lang, "gui.header.jobs"))
    } else {
        tr(lang, "gui.header.jobs").to_string()
    };
    let jobs_btn = Button::new(jobs_label)
        .variant(if active_jobs > 0 {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .build(k)
        .key("action-jobs-drawer");

    let mut trailing = row().gap(4.0).center_y().shrink().min_w(0.0);

    if section_shows_header_search(state.section) {
        let placeholder = if cfg!(target_os = "macos") {
            tr(lang, "gui.header.search_placeholder")
        } else {
            tr(lang, "gui.header.search_ctrl_f")
        };
        let mut search_group = row().gap(2.0).center_y().shrink().min_w(0.0).child(
            TextInput::new(&state.widgets.search_edit)
                .placeholder(placeholder)
                .label(placeholder)
                .leading_icon(&glyphs::SEARCH)
                .width(Some(92.0))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.search_edit)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let q = s.gui().widgets.search_edit.text.clone();
                    dispatch(s, tx, GuiAction::SetSearchQuery(q));
                })
                .build(k)
                .key("header-search-input"),
        );
        if !state.search_query.is_empty() {
            search_group = search_group.child(
                IconButton::new(&glyphs::CLOSE)
                    .variant(IconButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .label(tr(lang, "gui.header.clear_search"))
                    .help(tr(lang, "gui.header.clear_search"))
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.search_edit.clear();
                        dispatch(s, tx, GuiAction::SetSearchQuery(String::new()));
                    })
                    .build(k)
                    .key("header-search-clear"),
            );
        }
        trailing = trailing.child(search_group);
    }

    trailing = trailing.child(jobs_btn);

    trailing = trailing.child(
        Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveSection);
            })
            .build(k)
            .key("action-refresh"),
    );

    if state.section.supports_inspector() {
        let insp_open = state.widgets.inspector_pane.is_open();
        let insp_label = if insp_open {
            tr(lang, "gui.header.hide_inspector")
        } else {
            tr(lang, "gui.header.show_inspector")
        };
        trailing = trailing.child(
            IconButton::new(&shell::INSPECTOR)
                .variant(if insp_open {
                    IconButtonVariant::Ghost
                } else {
                    IconButtonVariant::GhostMuted
                })
                .expanded(insp_open)
                .label(insp_label)
                .shortcut(if cfg!(target_os = "macos") {
                    "⌥⌘I"
                } else {
                    "Ctrl+Alt+I"
                })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleInspector);
                })
                .build(k)
                .key("action-toggle-inspector"),
        );
    }

    Toolbar::new().leading(title_el).trailing(trailing)
}
