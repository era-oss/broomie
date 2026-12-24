//! Modular domain localization tables.
//!
//! Each domain module declares its own keys so additional languages (M5) can be
//! added per domain without maintaining a monolithic translation file.

pub mod macros;

pub mod agents;
pub mod cleaner;
pub mod cli;
pub mod common;
pub mod dev;
pub mod disk;
pub mod gui_migrated;
pub mod gui_ui;
pub mod gui_views;
pub mod monitor;
pub mod permissions;
pub mod plural;
pub mod recovery;
pub mod tools_settings;
pub mod tui;
pub mod tui_migrated;

use broomie_platform::Language;

use crate::plural::PluralEntry;

const fn concat_slices_len(slices: &[&[&str]]) -> usize {
    let mut total = 0;
    let mut i = 0;
    while i < slices.len() {
        total += slices[i].len();
        i += 1;
    }
    total
}

const STANDARD_SLICES: &[&[&str]] = &[
    common::KEYS,
    cleaner::KEYS,
    dev::KEYS,
    disk::KEYS,
    monitor::KEYS,
    agents::KEYS,
    recovery::KEYS,
    tools_settings::KEYS,
    tui::KEYS,
    tui_migrated::KEYS,
    gui_views::KEYS,
    gui_ui::KEYS,
    gui_migrated::KEYS,
    cli::KEYS,
    permissions::KEYS,
];

const TOTAL_STANDARD_KEYS: usize = concat_slices_len(STANDARD_SLICES);

static ALL_KEYS_BUF: [&str; TOTAL_STANDARD_KEYS] = {
    let mut buf = [""; TOTAL_STANDARD_KEYS];
    let mut out_idx = 0;
    let mut s = 0;
    while s < STANDARD_SLICES.len() {
        let slice = STANDARD_SLICES[s];
        let mut k = 0;
        while k < slice.len() {
            buf[out_idx] = slice[k];
            out_idx += 1;
            k += 1;
        }
        s += 1;
    }
    buf
};

/// Every non-plural localization key registered in `broomie-i18n`.
pub static ALL_KEYS: &[&str] = &ALL_KEYS_BUF;

const PLURAL_SLICES: &[&[&str]] = &[
    plural::PLURAL_KEYS,
    tui_migrated::PLURAL_KEYS,
    gui_migrated::PLURAL_KEYS,
    cli::PLURAL_KEYS,
];

const TOTAL_PLURAL_KEYS: usize = concat_slices_len(PLURAL_SLICES);

static ALL_PLURAL_KEYS_BUF: [&str; TOTAL_PLURAL_KEYS] = {
    let mut buf = [""; TOTAL_PLURAL_KEYS];
    let mut out_idx = 0;
    let mut s = 0;
    while s < PLURAL_SLICES.len() {
        let slice = PLURAL_SLICES[s];
        let mut k = 0;
        while k < slice.len() {
            buf[out_idx] = slice[k];
            out_idx += 1;
            k += 1;
        }
        s += 1;
    }
    buf
};

/// Every pluralization localization key registered in `broomie-i18n`.
pub static ALL_PLURAL_KEYS: &[&str] = &ALL_PLURAL_KEYS_BUF;

/// Looks up `key` across all modular domain tables for `lang`.
#[must_use]
pub fn lookup(lang: Language, key: &str) -> Option<&'static str> {
    if key.starts_with("cli.") {
        return cli::lookup(lang, key);
    }
    if key.starts_with("gui.") {
        return gui_views::lookup(lang, key)
            .or_else(|| gui_ui::lookup(lang, key))
            .or_else(|| gui_migrated::lookup(lang, key))
            .or_else(|| recovery::lookup(lang, key))
            .or_else(|| monitor::lookup(lang, key));
    }
    if key.starts_with("gui_") {
        return gui_ui::lookup(lang, key)
            .or_else(|| gui_migrated::lookup(lang, key))
            .or_else(|| recovery::lookup(lang, key))
            .or_else(|| monitor::lookup(lang, key));
    }
    if key.starts_with("tui_") {
        return tui_migrated::lookup(lang, key);
    }
    if key.starts_with("tui.") {
        return tui::lookup(lang, key).or_else(|| tui_migrated::lookup(lang, key));
    }
    if key.starts_with("nav.") {
        return common::lookup(lang, key);
    }
    if key.starts_with("cleaner.") {
        return cleaner::lookup(lang, key);
    }
    if key.starts_with("agents.") {
        return agents::lookup(lang, key);
    }
    if let Some(v) = common::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = cleaner::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = dev::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = disk::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = permissions::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = monitor::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = agents::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = recovery::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = tools_settings::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = tui::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = tui_migrated::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = gui_views::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = gui_ui::lookup(lang, key) {
        return Some(v);
    }
    if let Some(v) = gui_migrated::lookup(lang, key) {
        return Some(v);
    }
    cli::lookup(lang, key)
}

/// Looks up `(en, vi)` for `key` across all modular domain tables in a single pass.
#[must_use]
pub fn lookup_en_vi(key: &str) -> Option<(&'static str, Option<&'static str>)> {
    if key.starts_with("cli.") {
        return cli::lookup_en_vi(key);
    }
    if key.starts_with("gui.") {
        return gui_views::lookup_en_vi(key)
            .or_else(|| gui_ui::lookup_en_vi(key))
            .or_else(|| gui_migrated::lookup_en_vi(key))
            .or_else(|| recovery::lookup_en_vi(key))
            .or_else(|| monitor::lookup_en_vi(key));
    }
    if key.starts_with("gui_") {
        return gui_ui::lookup_en_vi(key)
            .or_else(|| gui_migrated::lookup_en_vi(key))
            .or_else(|| recovery::lookup_en_vi(key))
            .or_else(|| monitor::lookup_en_vi(key));
    }
    if key.starts_with("tui_") {
        return tui_migrated::lookup_en_vi(key);
    }
    if key.starts_with("tui.") {
        return tui::lookup_en_vi(key).or_else(|| tui_migrated::lookup_en_vi(key));
    }
    if key.starts_with("nav.") {
        return common::lookup_en_vi(key);
    }
    if key.starts_with("cleaner.") {
        return cleaner::lookup_en_vi(key);
    }
    if key.starts_with("agents.") {
        return agents::lookup_en_vi(key);
    }
    if let Some(v) = common::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = cleaner::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = dev::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = disk::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = permissions::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = monitor::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = agents::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = recovery::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = tools_settings::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = tui::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = tui_migrated::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = gui_views::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = gui_ui::lookup_en_vi(key) {
        return Some(v);
    }
    if let Some(v) = gui_migrated::lookup_en_vi(key) {
        return Some(v);
    }
    cli::lookup_en_vi(key)
}

/// Looks up a pluralized entry across all modular pluralization tables.
#[must_use]
pub fn lookup_plural(key: &str) -> Option<PluralEntry> {
    if let Some(entry) = plural::lookup_plural(key) {
        return Some(entry);
    }
    if let Some(entry) = tui_migrated::lookup_plural(key) {
        return Some(entry);
    }
    if let Some(entry) = gui_migrated::lookup_plural(key) {
        return Some(entry);
    }
    cli::lookup_plural(key)
}
