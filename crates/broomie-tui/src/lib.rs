//! Full 10-tab Ratatui 0.30 terminal user interface for `broomie`.

pub mod action;
pub mod app;
pub mod components;
pub mod error;
pub mod i18n;
pub mod theme;
pub mod views;

pub use action::{Action, map_key_event, map_mouse_event};
pub use app::{
    AiModelListRow, AppSortBy, AppState, AuditModeFilter, AuditOutcomeFilter, BasketPathStatus,
    CargoSweepOption, CleanerCategoryFilter, CleanerSubView, CommandPaletteState, ConfirmAction,
    ConfirmModal, CrosstermTerminalOps, DevEcosystem, DevInfraRow, DevSubView, DiskSubView,
    DomainFilterMode, DupeListRow, ElevationModal, ElevationTarget, ExtensionFilter, FocusPane,
    GitHygieneRow, LARGE_FILE_THRESHOLDS_MB, LargeAgeFilter, LogFilter, LogSessionFilter,
    MonitorSubView, OrphanConfidenceFilter, PaletteCommand, PermissionEntry, PermissionId,
    PermissionRequirement, PermissionStatus, ProcessSort, PromptAction, PromptModal, RadarSubView,
    RecoverabilityFilter, RecoverySubView, SshPermFixSummary, StatusBanner, StatusLevel,
    SystemPermissionsSnapshot, TabId, TerminalGuard, TerminalOps, ToolsSubView, TuiEffect,
    UninstallLeftoverChoice, UninstallReviewState, UpgradeManagerFilter, classify_dev_ecosystem,
    copy_to_clipboard, is_user_cache_clean_item, render_app, run_tui, suspend_for_elevation,
    suspend_for_elevation_with_runner, take_post_event_commands,
};
pub use components::toasts::ToastNotification;
pub use components::widgets::{
    Glyphs, LayoutTier, fractional_bar, glyphs, icon_set_name, next_icon_set,
};
pub use error::TuiError;
pub use i18n::{language_name, next_language, tr};
pub use theme::{ThemePalette, next_theme, theme_name};
