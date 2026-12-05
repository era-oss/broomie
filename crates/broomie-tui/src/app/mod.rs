mod actions;
mod events;
pub mod permissions;
mod runtime;
mod state;
#[cfg(test)]
mod tests;

pub use permissions::{
    PermissionEntry, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionsSnapshot, grant_single_permission, probe_system_permissions,
};
pub use runtime::{
    CrosstermTerminalOps, TerminalGuard, TerminalOps, copy_to_clipboard, render_app, run_tui,
    suspend_for_elevation, suspend_for_elevation_with_runner, tui_ui_tick_interval,
};
pub(crate) use state::agent_node_or_descendant_matches;
pub use state::{
    AiModelListRow, AppSortBy, AppState, AuditModeFilter, AuditOutcomeFilter, BasketPathStatus,
    CargoSweepOption, CleanerCategoryFilter, CleanerSubView, CommandPaletteState, ConfirmAction,
    ConfirmModal, DASHBOARD_ACTIONS_COUNT, DevEcosystem, DevInfraRow, DevSubView, DiskSubView,
    DomainFilterMode, DupeListRow, ElevationModal, ElevationTarget, ExtensionFilter, FocusPane,
    GitHygieneRow, LARGE_FILE_THRESHOLDS_MB, LargeAgeFilter, LogFilter, LogSessionFilter,
    MediaDupeListRow, MonitorSubView, OrphanConfidenceFilter, PaletteCommand, ProcessSort,
    PromptAction, PromptModal, RadarSubView, RecoverabilityFilter, RecoverySubView, SETTINGS_COUNT,
    SshPermFixSummary, StatusBanner, StatusLevel, TabId, ToolsSubView, TuiEffect,
    UninstallLeftoverChoice, UninstallReviewState, UpgradeManagerFilter, clamp_index,
    classify_dev_ecosystem, default_disk_root, is_dev_package_manager, is_personal_remnant_path,
    is_user_cache_clean_item, media_category_from_label, sanitize_drive_image_stem,
    take_post_event_commands,
};
