//! Modular view renderers for all 15 Broomie GUI sections.
//!
//! Every section module exports:
//! `pub fn render<S: GuiHost>(host: &S, state: &GuiState, theme: &BroomieTheme, cx: &mut Cx<S>, layer: &mut Vec<El>, dispatch: fn(&mut S, &mut Tx, GuiAction)) -> El`

pub mod about;
pub mod agents;
pub(crate) mod agents_quota;
pub mod apps_startup;
pub mod cleaner;
pub(crate) mod cleaner_storage;
pub mod dashboard;
pub mod dev_caches;
pub(crate) mod dev_caches_docker;
pub(crate) mod dev_caches_vram;
pub mod disk;
pub mod junk_radar;
pub mod logs;
pub mod monitor;
pub mod optimize;
pub(crate) mod policy_rules;
pub mod recovery;
pub mod schedules;
pub mod settings;
pub(crate) mod settings_llm;
pub mod update;

use broomie_i18n::tr;
use rune::{Cx, El, Tx, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::state::{GUI_LIST_PAGE_SIZE, GuiAction, GuiListKind, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Computes a viewport-adaptive list page size from the window height, reserved chrome height,
/// and estimated row height, clamped to `6..=60`.
pub fn responsive_list_page_size(
    viewport_height: f32,
    reserved_px: f32,
    row_height_px: f32,
) -> usize {
    if !viewport_height.is_finite()
        || !reserved_px.is_finite()
        || !row_height_px.is_finite()
        || row_height_px <= 0.0
    {
        return 6;
    }
    ((viewport_height - reserved_px) / row_height_px)
        .floor()
        .clamp(6.0, 60.0) as usize
}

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
    pagination_bar_with_page_size(
        theme,
        key_prefix,
        kind,
        total_items,
        GUI_LIST_PAGE_SIZE,
        state,
        dispatch,
    )
}

/// Renders an explicit `"Showing X–Y of N"` + `Previous` / `Next` pagination bar
/// using an explicit `page_size`.
pub(crate) fn pagination_bar_with_page_size<S: GuiHost>(
    theme: &BroomieTheme,
    key_prefix: &str,
    kind: GuiListKind,
    total_items: usize,
    page_size: usize,
    state: &GuiState,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> (usize, usize, Option<El>) {
    let (page, total_pages, start, end) = state.list_page_window(kind, total_items, page_size);
    if total_pages <= 1 {
        return (start, end, None);
    }
    let k = &theme.kit;
    let lang = state.active_lang();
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
            text(broomie_i18n::tr_fmt(
                lang,
                "gui_m.views.showing_of",
                &[
                    ("start", &(start + 1).to_string()),
                    ("end", &end.to_string()),
                    ("total", &total_items.to_string()),
                ],
            ))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        )
        .child(spacer())
        .child(
            text(broomie_i18n::tr_fmt(
                lang,
                "gui_m.views.page_of",
                &[
                    ("page", &(page + 1).to_string()),
                    ("total", &total_pages.to_string()),
                ],
            ))
            .font(k.ty.small)
            .color(k.c.text_faint),
        )
        .child(
            Button::new(tr(lang, "gui.views.previous"))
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
            Button::new(tr(lang, "gui.views.next"))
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
        GuiSection::Schedules => schedules::render(state, theme, dispatch),
        GuiSection::Recovery => recovery::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Monitor => monitor::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Agents => agents::render(host, state, theme, cx, layer, dispatch),
        GuiSection::JunkRadar => junk_radar::render(host, state, theme, cx, layer, dispatch),
        GuiSection::AppsStartup => apps_startup::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Optimize => optimize::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Settings => settings::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Update => update::render(host, state, theme, cx, layer, dispatch),
        GuiSection::About => about::render(host, state, theme, cx, layer, dispatch),
        GuiSection::Logs => logs::render(host, state, theme, cx, layer, dispatch),
    }
}
