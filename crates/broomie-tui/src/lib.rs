//! Full 9-tab Ratatui 0.30 terminal user interface for `broomie`.

pub mod action;
pub mod app;
pub mod components;
pub mod error;
pub mod i18n;
pub mod theme;
pub mod views;

pub use action::{Action, map_key_event, map_mouse_event};
pub use app::{
    AppState, CommandPaletteState, ConfirmAction, ConfirmModal, CrosstermTerminalOps, DiskSubView,
    ElevationModal, LARGE_FILE_THRESHOLDS_MB, LogFilter, PaletteCommand, RadarSubView,
    StatusBanner, StatusLevel, TabId, TerminalGuard, TerminalOps, ToolsSubView, TuiEffect,
    copy_to_clipboard, render_app, run_tui, suspend_for_elevation,
    suspend_for_elevation_with_runner,
};
pub use components::toasts::ToastNotification;
pub use error::TuiError;
pub use i18n::{language_name, next_language, tr};
pub use theme::{ThemePalette, next_theme, theme_name};
