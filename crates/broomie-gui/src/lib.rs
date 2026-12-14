//! Native GPU desktop UI for broomie built with `anomalyco/rune` and `rune-kit`.

pub mod adapter;
#[cfg(feature = "rune-ui")]
pub mod app;
#[cfg(feature = "rune-ui")]
pub mod app_icons;
#[cfg(feature = "rune-ui")]
pub mod components;
pub mod error;
pub mod export;
pub mod preview;
pub mod state;
#[cfg(feature = "rune-ui")]
pub mod theme;
#[cfg(feature = "rune-ui")]
pub mod views;
#[cfg(feature = "rune-ui")]
pub mod widgets;

pub use adapter::GuiAdapter;
#[cfg(feature = "rune-ui")]
pub use app::{
    new_headless_runtime, run_gui, run_gui_headless_preview, run_gui_with_handle, view_gui,
};
pub use error::GuiError;
pub use state::{
    AgentStorageSortBy, AiModelSortBy, AppSortBy, CleanerSortBy, CleanerSubView, CloudSortBy,
    CommandPaletteDeepLink, DevSortBy, DomainSortBy, ElevationTarget, ExternalSortBy, FlatAgentRow,
    GUI_LARGE_FILE_THRESHOLDS_MB, GitHygieneSortBy, GuiAction, GuiCleanAction, GuiConfirmAction,
    GuiConfirmModal, GuiElevationPrompt, GuiLogFilter, GuiLogSessionFilter, GuiOptimizeAction,
    GuiOptimizeConfirmOutcome, GuiSection, GuiSidebarGroup, GuiState, GuiToast, GuiToastLevel,
    GuiUiEphemeral, GuiUiMode, MonitorChartKind, MonitorSubView, PermissionEntry, PermissionId,
    PermissionRequirement, PermissionStatus, RecoveryInspectorTarget, SectionCacheMeta,
    SettingsTab, SnapshotExportFormat, SnapshotViewKind, SystemPermissionsSnapshot,
    TrayMenuSummary, UninstallLeftoverChoice, UninstallReviewState, format_autostart_backend,
    format_autostart_mode, format_runtime_mode_badge, format_tray_menu_summary,
    format_tray_tooltip, next_autostart_toggle_target,
};
#[cfg(feature = "rune-ui")]
pub use theme::BroomieTheme;
#[cfg(feature = "rune-ui")]
pub use widgets::GuiHost;
