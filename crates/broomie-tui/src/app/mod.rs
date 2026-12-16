mod actions;
pub mod clipboard;
pub mod diagnostics_report;
mod events;
pub mod permissions;
mod runtime;
mod state;
#[cfg(test)]
mod tests;

pub(crate) use actions::media_strategy_i18n_key;
pub use clipboard::{ClipboardWriter, SystemClipboard, copy_to_clipboard, copy_to_clipboard_with};
pub use diagnostics_report::{
    format_filtered_diagnostic_report, format_selected_diagnostic_report, redact_diagnostic_text,
};
pub use permissions::{
    MacosSigningKindSummary, PermissionEntry, PermissionId, PermissionRequirement,
    PermissionStatus, SystemPermissionsSnapshot, TouchIdProbeStatus, grant_all_missing_permissions,
    grant_single_permission, probe_system_permissions,
};
pub use runtime::{
    CrosstermTerminalOps, TaskKind, TerminalGuard, TerminalOps, render_app, run_tui,
    run_tui_with_language, suspend_for_elevation, suspend_for_elevation_with_runner,
    tui_ui_tick_interval,
};
pub use state::{
    APPS_SUBVIEWS, ActiveTuiTask, AgentStorageAgeFilter, AgentStorageSortBy, AgentsSubView,
    AiModelListRow, AppSortBy, AppState, AuditModeFilter, AuditOutcomeFilter, BasketPathStatus,
    BusyOp, CargoSweepOption, CleanerCategoryFilter, CleanerSubView, CleanupSortBy,
    CleanupSortOsTracesLabelExt, CloudSortBy, CommandPaletteState, CompletedTuiJobNotice,
    ConfirmAction, ConfirmModal, DASHBOARD_ACTIONS_COUNT, DevEcosystem, DevInfraRow, DevSortBy,
    DevSubView, DiskSubView, DomainFilterMode, DomainSortBy, DupeListRow, ElevationModal,
    ElevationTarget, ExtensionFilter, FocusPane, GitHygieneRow, LARGE_FILE_THRESHOLDS_MB,
    LargeAgeFilter, LargeFileCategory, LargeSortBy, LogFilter, LogSessionFilter,
    LogsJobsOverlayTab, MediaDupeListRow, MonitorPreset, MonitorRefreshCadence, MonitorSubView,
    MonitorTimeWindow, OPTIMIZE_SUBVIEWS, OrphanConfidenceFilter, OrphanSortBy, PaletteCommand,
    ProcessQuickFilter, ProcessSort, ProcessViewMode, PromptAction, PromptModal, RadarSubView,
    RecoverabilityFilter, RecoverySubView, RecoveryVirtualTreeRow, RunningAppsBlockerModal,
    SETTINGS_COUNT, SettingsGroup, SettingsRow, SidebarGroup, SortDirection, SpaceLensViewMode,
    SshPermFixSummary, StatusBanner, StatusLevel, TabId, ToolsSubView, TrashUndoBanner,
    TuiBottomJobSource, TuiBottomProgressView, TuiEffect, UiModelLabelExt, UninstallLeftoverChoice,
    UninstallReviewState, UpgradeManagerFilter, clamp_index, classify_cloud_provider,
    classify_dev_ecosystem, cleaner_category_rank, default_disk_root, format_elapsed_compact,
    is_dev_package_manager, is_personal_remnant_path, is_user_cache_clean_item,
    media_category_from_label, sanitize_drive_image_stem, take_post_event_commands,
};
pub(crate) use state::{
    AgentTreeItemsCache, AgentTreeItemsCacheKey, agent_node_or_descendant_matches,
    windowed_history_u64,
};
