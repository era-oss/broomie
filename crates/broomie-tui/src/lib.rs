//! Full 5-group / 14-section Ratatui 0.30 terminal user interface for `broomie`.

pub mod action;
pub mod app;
pub mod components;
pub mod error;
pub mod export;
pub mod i18n;
pub mod theme;
pub mod views;

pub use action::{Action, map_key_event, map_mouse_event};
pub use app::{
    APPS_SUBVIEWS, ActiveTuiTask, AgentStorageAgeFilter, AgentStorageSortBy, AgentsSubView,
    AiModelListRow, AppSortBy, AppState, AuditModeFilter, AuditOutcomeFilter, BasketPathStatus,
    BusyOp, CargoSweepOption, CleanerCategoryFilter, CleanerSubView, CleanupSortBy,
    CleanupSortOsTracesLabelExt, ClipboardWriter, CloudSortBy, CommandPaletteState,
    CompletedTuiJobNotice, ConfirmAction, ConfirmModal, CrosstermTerminalOps, DevEcosystem,
    DevInfraRow, DevSortBy, DevSubView, DiskSubView, DomainFilterMode, DomainSortBy, DupeListRow,
    ElevationModal, ElevationTarget, ExtensionFilter, FocusPane, GitHygieneRow,
    LARGE_FILE_THRESHOLDS_MB, LargeAgeFilter, LargeFileCategory, LargeSortBy, LogFilter,
    LogSessionFilter, LogsJobsOverlayTab, MonitorPreset, MonitorRefreshCadence, MonitorSubView,
    MonitorTimeWindow, OPTIMIZE_SUBVIEWS, OrphanConfidenceFilter, OrphanSortBy, PaletteCommand,
    PermissionEntry, PermissionId, PermissionRequirement, PermissionStatus, ProcessQuickFilter,
    ProcessSort, ProcessViewMode, PromptAction, PromptModal, RadarSubView, RecoverabilityFilter,
    RecoverySubView, RecoveryVirtualTreeRow, RunningAppsBlockerModal, SettingsGroup, SettingsRow,
    SidebarGroup, SortDirection, SpaceLensViewMode, SshPermFixSummary, StatusBanner, StatusLevel,
    SystemClipboard, SystemPermissionsSnapshot, TabId, TaskKind, TerminalGuard, TerminalOps,
    ToolsSubView, TrashUndoBanner, TuiBottomJobSource, TuiBottomProgressView, TuiEffect,
    UiModelLabelExt, UninstallLeftoverChoice, UninstallReviewState, UpgradeManagerFilter,
    classify_cloud_provider, classify_dev_ecosystem, cleaner_category_rank, copy_to_clipboard,
    copy_to_clipboard_with, format_elapsed_compact, format_filtered_diagnostic_report,
    format_selected_diagnostic_report, is_user_cache_clean_item, redact_diagnostic_text,
    render_app, run_tui, run_tui_with_language, suspend_for_elevation,
    suspend_for_elevation_with_runner, take_post_event_commands,
};
pub use components::toasts::ToastNotification;
pub use components::widgets::{
    Glyphs, LayoutTier, fractional_bar, glyphs, icon_set_name, next_icon_set,
};
pub use error::TuiError;
pub use i18n::{language_name, next_language, tr};
pub use theme::{ThemePalette, is_no_color_enabled, is_no_color_from, next_theme, theme_name};
