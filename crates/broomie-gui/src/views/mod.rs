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

use rune::{Cx, El, Tx};

use crate::state::{GuiAction, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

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
