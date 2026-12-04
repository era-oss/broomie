//! Single unified `SplitView` Toolbar header (eliminating duplicate stacked toolbars).
//!
//! Renders the active Hub/Section title, quick Command Palette trigger, Background Jobs pill,
//! Refresh/Cancel control, and contextual Right Inspector toggle (`⌥⌘I`).

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{Tx, row, text};
use rune_kit::shell::{self, Toolbar};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Spinner, glyphs,
};

use crate::state::{GuiAction, GuiHub, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Builds the single unified [`Toolbar`] passed directly into `SplitView::toolbar(...)` with
/// `.toolbar_in_panel()`.
pub fn build_toolbar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Toolbar {
    let k = &theme.kit;

    let title_str = match GuiHub::from_section(state.section) {
        Some(hub) => hub.localized_label(lang),
        None => tr(lang, state.section.i18n_key()),
    };

    let title_el = row().gap(8.0).center_y().child(
        text(title_str)
            .key("section-title")
            .font(theme.ty_page_title)
            .color(k.c.text_base)
            .truncate(),
    );

    let active_jobs = state
        .background_jobs
        .iter()
        .filter(|j| j.state == broomie_core::BackgroundJobState::Running)
        .count();
    let jobs_label = if active_jobs > 0 {
        format!("{} ({active_jobs})", tr(lang, "nav.open_jobs_drawer"))
    } else {
        match lang {
            Language::En => "Jobs".to_string(),
            Language::Vi => "Tác vụ".to_string(),
        }
    };
    let jobs_btn = Button::new(jobs_label)
        .variant(if active_jobs > 0 {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleJobsDrawer);
        })
        .build(k)
        .key("action-jobs-drawer");

    let refresh_or_cancel = if state.busy || state.active_slot_count > 0 {
        row()
            .gap(6.0)
            .center_y()
            .child(Spinner::new().size(14.0).build(k))
            .child(
                Button::new(tr(lang, "modal.btn_cancel"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelActiveSlot);
                    })
                    .build(k)
                    .key("action-cancel"),
            )
            .child(
                Button::new(tr(lang, "jobs.refresh"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshActiveSection);
                    })
                    .build(k)
                    .key("action-refresh"),
            )
    } else {
        row().child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("action-refresh"),
        )
    };

    let mut trailing = row()
        .gap(6.0)
        .center_y()
        .child(
            IconButton::new(&glyphs::SEARCH)
                .variant(IconButtonVariant::GhostMuted)
                .help(tr(lang, "nav.palette_btn"))
                .shortcut(if cfg!(target_os = "macos") {
                    "⌘K"
                } else {
                    "Ctrl+K"
                })
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCommandPalette);
                })
                .build(k)
                .key("toolbar-search-palette"),
        )
        .child(jobs_btn)
        .child(refresh_or_cancel);

    if state.section.supports_inspector() {
        let insp_open = state.widgets.inspector_pane.is_open();
        let insp_label = match (insp_open, lang) {
            (true, Language::En) => "Hide inspector",
            (false, Language::En) => "Show inspector",
            (true, Language::Vi) => "Ẩn thanh chi tiết",
            (false, Language::Vi) => "Hiện thanh chi tiết",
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleInspector);
                })
                .build(k)
                .key("action-toggle-inspector"),
        );
    }

    Toolbar::new().leading(title_el).trailing(trailing)
}
