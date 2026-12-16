//! Collapsible Right-Hand `SplitView::inspector` contextual detail pane (`⌥⌘I` / `Ctrl+Alt+I`).
//!
//! Displays rich, wrap-safe details and direct actions for the currently selected item in
//! Apps Uninstaller, Cleaner, Developer Cleanup, Space Lens, Recovery, Coding Agents, and Optimize.

mod agents_disk;
mod apps_orphans;
mod cleaner_domain_opt;
mod dev_caches;
mod monitor;
mod recovery;

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, glyphs};

use crate::components::inspector::{empty_state, h_divider};
use crate::state::{AppsSubView, DiskSubView, GuiAction, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the contextual right-hand inspector body for the active [`GuiSection`].
pub fn render_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let (title, body) = match state.section {
        GuiSection::AppsStartup if state.apps_subview == AppsSubView::Orphans => (
            tr(lang, "gui.apps.orphans_inspector_title"),
            apps_orphans::render_orphan_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::AppsStartup => (
            tr(lang, "gui.detail.app_details"),
            apps_orphans::render_app_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Cleaner => (
            tr(lang, "gui.detail.item_details"),
            cleaner_domain_opt::render_cleaner_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::DevCaches => (
            tr(lang, "dev.inspector_title"),
            dev_caches::render_dev_caches_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Agents => (
            tr(lang, "gui.detail.agent_process"),
            agents_disk::render_agent_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Disk if state.disk_subview == DiskSubView::LargeOld => (
            tr(lang, "gui.disk.file_details"),
            agents_disk::render_large_file_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Disk => (
            tr(lang, "gui.detail.collector_basket"),
            agents_disk::render_disk_basket_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Monitor => (
            tr(lang, "monitor.inspector_title"),
            monitor::render_monitor_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Recovery => (
            tr(lang, "recovery.inspector.title"),
            recovery::render_recovery_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Optimize => (
            tr(lang, "gui.detail.recommendation"),
            cleaner_domain_opt::render_optimize_inspector(state, theme, lang, dispatch),
        ),
        _ => (
            tr(lang, "gui.detail.inspector"),
            empty_state(
                theme,
                "inspector-empty-generic",
                tr(lang, "gui.detail.select_an_item"),
                tr(lang, "gui.detail.click_any_row_to_inspect"),
            ),
        ),
    };

    col()
        .key("right-inspector-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .h(48.0)
                .px(16.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspector);
                        })
                        .build(k)
                        .label(tr(lang, "inspector.close_btn"))
                        .key("inspector-close-btn"),
                ),
        )
        .child(h_divider(theme))
        .child(
            col()
                .key("inspector-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(14.0)
                .gap(12.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(body)
                .scroll_bar(k)
                .clip_fade(0.0, 6.0, 0.0, 12.0),
        )
}
