//! Native GPU desktop UI for broomie built with `anomalyco/rune`.

pub mod adapter;
pub mod error;
pub mod state;
#[cfg(feature = "rune-ui")]
pub mod ui;

pub use adapter::GuiAdapter;
pub use error::GuiError;
pub use state::{
    FlatAgentRow, GUI_LARGE_FILE_THRESHOLDS_MB, GuiCleanAction, GuiElevationPrompt, GuiLogFilter,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToast, GuiToastLevel,
    format_autostart_backend, format_autostart_mode, format_runtime_mode_badge,
    next_autostart_toggle_target,
};
#[cfg(feature = "rune-ui")]
pub use ui::{new_headless_runtime, run_gui, view_gui};
