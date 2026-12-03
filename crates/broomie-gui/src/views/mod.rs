//! Modular view renderers for all 13 Broomie GUI sections.
//!
//! Every section module exports:
//! `pub fn render<S: GuiHost>(host: &S, state: &GuiState, theme: &BroomieTheme, cx: &mut Cx<S>, layer: &mut Vec<El>, dispatch: fn(&mut S, &mut Tx, GuiAction)) -> El`

pub mod agents;
pub mod apps_startup;
pub mod cleaner;
pub mod dashboard;
pub mod dev_caches;
pub mod disk;
pub mod junk_radar;
pub mod logs;
pub mod monitor;
pub mod optimize;
pub mod recovery;
pub mod settings;
pub mod update;

use rune::{Cx, El, Tx, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::state::{GUI_LIST_PAGE_SIZE, GuiAction, GuiListKind, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders an explicit `"Showing X–Y of N"` + `Previous` / `Next` pagination bar
/// when a list exceeds [`GUI_LIST_PAGE_SIZE`] items.
pub(crate) fn pagination_bar<S: GuiHost>(
    theme: &BroomieTheme,
    key_prefix: &str,
    kind: GuiListKind,
    total_items: usize,
    state: &GuiState,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> (usize, usize, Option<El>) {
    let (page, total_pages, start, end) =
        state.list_page_window(kind, total_items, GUI_LIST_PAGE_SIZE);
    if total_pages <= 1 {
        return (start, end, None);
    }
    let k = &theme.kit;
    let bar = row()
        .key(format!("{key_prefix}-pagination"))
        .w_full()
        .padding(6.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            text(format!("Showing {}–{} of {total_items}", start + 1, end))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(spacer())
        .child(
            text(format!("Page {} / {total_pages}", page + 1))
                .font(k.ty.small)
                .color(k.c.text_faint),
        )
        .child(
            Button::new("Previous")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(page == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetListPage {
                            kind,
                            page: page.saturating_sub(1),
                        },
                    );
                })
                .build(k)
                .key(format!("{key_prefix}-prev-page")),
        )
        .child(
            Button::new("Next")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(page + 1 >= total_pages)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetListPage {
                            kind,
                            page: (page + 1).min(total_pages.saturating_sub(1)),
                        },
                    );
                })
                .build(k)
                .key(format!("{key_prefix}-next-page")),
        );
    (start, end, Some(bar))
}

/// Dispatches rendering to the active [`GuiSection`] view module.
pub fn render_active_section<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    match state.section {
        GuiSection::Dashboard => dashboard::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Cleaner => cleaner::render(host, state, theme, cx, layer, dispatch),
        GuiSection::DevCaches => dev_caches::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Disk => disk::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Recovery => recovery::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Monitor => monitor::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Agents => agents::render(host, state, theme, cx, layer, dispatch),
        GuiSection::JunkRadar => junk_radar::render(host, state, theme, cx, layer, dispatch),
        GuiSection::AppsStartup => apps_startup::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Optimize => optimize::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Settings => settings::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Update => update::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Logs => logs::render(host, state, theme, cx, layer, dispatch),
    }
}
