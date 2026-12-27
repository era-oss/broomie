pub mod actions;
pub mod agents;
pub mod cleaner;
pub mod disk;
pub mod logs;
pub mod modals;
pub mod monitor;
pub mod notifications;
pub mod permissions;
pub mod radar;
pub mod recovery;
pub mod tools;

mod core_events;
pub mod elevation;
pub mod formatting;
mod m3_events;
pub mod palette;
pub mod tasks_toasts;
pub mod ui_prefs;
mod v14_events;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use broomie_core::BackupDrillReport;
use broomie_core::analyzer::{
    AppRemnant, BatchUninstallItem, BatchUninstallReport, BrokenFilesReport, BrowserExtensionInfo,
    BtrfsCompsizeReport, CollectorBasket, ConfigReference, DiskColorMode, DiskSizeBasis,
    DiskSnapshotDiff, DiskTreeNode, DiskTreeScanExtras, DuplicateReport,
    FilenameSanitizeApplyResult, FilenameSanitizeReport, FleetProposalsReport, FleetStatusReport,
    HiddenSpaceInsight, HygieneScanReport, InstallDiffReport, InstallSnapshot, InstalledApp,
    LargeFileEntry, MachineBundle, MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport,
    MediaDuplicateReport, MediaElfHygieneReport, MediaQualityMetrics, OrphanedAppEntry,
    OutdatedReport, PackageOwnershipReport, PersistenceAuditReport, PrivacyPermissionsReport,
    PupScanReport, RcloneScanReport, RemoteSshScanReport, SecretHygieneReport, SmartSelectStrategy,
    StartupEntry, UpgradePlan, VolumeSpaceBreakdown, WorktreeReflinkReport, ZeroLossDedupeReport,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageReport, AiModelInventory, AiModelReflinkDedupeReport, CleanItem,
    CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry, GitHygieneReport,
    GitOptimizeSummary, GitRepoOptimizePreset, KvCacheQuant, NixGcRootPinReport,
    Winapp2ImportReport, WipeFreeSpaceReport,
};
use broomie_core::events::{
    AlertSinkTestStatus, AutomationEvent, CommunityRulePackSyncReport, FleetImportReport,
    MAX_AUTOMATION_TIMELINE_LEN, NetworkContextSnapshot, OtlpPushReport,
};
use broomie_core::monitor::{
    AgentQuotaReport, AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup,
    BackupCoverageAuditReport, BackupHealthReport, BootProfileReport, BootServiceDelta,
    CausalForensicsGraph, DeepSensorsSnapshot, DiskForecastReport, EcmpTracerouteReport,
    HardwareHealthSnapshot, JunkReport, LiveLocalLlmSnapshot, LlmUnloadOutcome, McpFirewallReport,
    MonitorExportFormat, NetworkAnomalyAlert, NetworkTimelineReport, PcapInspectReport,
    PoolHealthReport, ProBalancePassReport, ProcessBandwidthSnapshot, ProcessDetailSnapshot,
    ProcessSocketSummary, ReapReport, ResourceSnapshot, SentinelStatus, SleepBlockerEntry,
    SmartCareContextEvaluation, SmartDegradationVelocity, SmartExtendedDiagnostics,
    SmartPredictiveReport, SmartStoryReport, SmartTrendDelta, SocketInspectionSnapshot,
    SsdTrimAndBenchmarkReport, TimerStatus, TriggerAlertEvent,
};
use broomie_core::platform::{
    CloudProvider, ElevationPassword, FileLockReport, MountedVolumeInfo, PickedWindowTarget,
    PlatformProfile, VolumeSanitizationProfile,
};
use broomie_core::recovery::QuarantineRestoreOutcome;
use broomie_core::recovery::SurfaceScanReport;
use broomie_core::script_emit::ScriptFormat;
use broomie_core::storage::{
    AppSleepStateRecord, AuditChainVerificationReport, AuditRecord, DiskSnapshotSummary,
    InstallTraceRecord, QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics,
    TriggerRuleRecord,
};
use broomie_core::storage::{BackupDrillRunRecord, SmartHistorySampleRecord};
use broomie_core::{
    AgentBurnSnapshot, AgentFlightSessionSummary, AgentIngestReport, AiModelsVramReport,
    AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo, BackgroundJobInfo,
    BroomieConfig, CleanItemOutcome, CleanSummary, CleanupPlan, DaemonEvent, DaemonStatusInfo,
    DatasetPackKind, DatasetStatusEntry, DeletionMode, DevInfraInventory, DiagnosticEntry,
    ExplainerKind, FlightRewindReport, HelperServiceStatus, HiddenSpaceInsightCleanResult,
    InstallPackaging, LlmModelDescriptor, LlmProbeResult, McpClientTargetStatus, McpInstallReport,
    OptimizationApplyResult, OptimizationCategory, OptimizationRecommendation, OptimizationReport,
    OptimizationSeverity, PlainEnglishExplanation, PolicyDiffReport, PolicyEnvelopeEvalReport,
    PolicyEnvelopeListReport, PolicyValidationReport, PreMutationRollbackResult, RemoteUpgradePlan,
    RemoteUpgradeReport, ScanSummary, SignedCleanupProposal, SignedPolicyEnvelope, SlimCandidate,
    SlimExecutionOutcome, SmartCareApplyResult, SmartCareReport, SnapshotRef, TouchIdStatus,
    UniversalUpgradeApplyResult, UpdateApplyResult, UpdateCheckResult, UpdateInstallTarget,
    UpdateMethod, UpdateProgress, VerifiedProposalInspection, VirusTotalHashVerdict,
    WslVhdxCompactReport, detect_install_packaging, detect_update_install_target,
};
use chrono::{DateTime, Utc};

pub use actions::{
    FilePickTarget, FolderPickTarget, GuiAction, SnapshotExportFormat, SnapshotViewKind,
};
pub use agents::{AgentsSubView, FlatAgentRow, McpSetupProfileChoice};
pub use cleaner::{
    AgentStorageAgeFilter, AgentStorageSortBy, AiModelSortBy, CargoSweepOption,
    CleanerCategoryFilter, CleanerExplainerCache, CleanerQueryCache, CleanerSortBy, CleanerSubView,
    CloudSortBy, DevCacheGroup, DevCachesSubView, DevCleanItemMeta, DevEcosystem, DevEcosystemStat,
    DevGroupBy, DevSortBy, DomainFilterMode, DomainSortBy, DomainStorageStats, ExternalSortBy,
    GitHygieneSortBy, RiskFilter, classify_dev_ecosystem, dev_ecosystem_i18n_key,
    dev_ecosystem_slug,
};
pub use disk::{
    AgeThresholdFilter, BasketPathStatus, CustomDiskHookResultState, DEFAULT_MEDIA_MAX_DISTANCE,
    DiskSessionCacheEntry, DiskSortBy, DiskSubView, DupesMode, GUI_LARGE_FILE_THRESHOLDS_MB,
    LargeFileCategory, LargeFileSortBy, LargeFilesCacheKey, LargeSelectionStats,
    PendingIrreversibleCountdown, QuickLookBgRequest, QuickLookBgResult, QuickLookState,
    SpaceLensAnalyticsCache, SpaceLensViewMode, format_compact_parent_path,
    inspect_quick_look_readonly, is_likely_protected_large_path,
    load_quick_look_background_details,
};
pub use logs::{GuiLogFilter, GuiLogSessionFilter};
pub use modals::{
    BasketRiskReviewState, CommandPaletteAction, CommandPaletteDeepLink, CommandPaletteEntry,
    CommandPaletteState, CommandPaletteV12DeepLink, CommandPaletteV13DeepLink, DryRunDiffEntry,
    DryRunDiffPreview, ElevationTarget, GuiCleanAction, GuiConfirmAction, GuiConfirmModal,
    GuiElevationPrompt, GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiRunningAppsModal,
    GuiToast, GuiToastLevel, UninstallLeftoverChoice, UninstallReviewState,
    build_acr_stitch_confirm_modal, build_apply_signed_proposal_confirm_modal,
    build_apply_update_confirm_modal, build_apply_update_confirm_modal_with_asset,
    build_apply_update_confirm_modal_with_background, build_auto_locksmith_confirm_modal,
    build_batch_uninstall_confirm_modal, build_clean_items_confirm_modal,
    build_compact_wsl_vhdx_confirm_modal, build_daemon_busy_force_update_modal,
    build_ddrescue_fill_mode_confirm_modal, build_dedupe_worktree_reflinks_confirm_modal,
    build_emergency_evacuation_confirm_modal, build_empty_trash_confirm_modal,
    build_forensics_remediate_confirm_modal, build_install_helper_confirm_modal,
    build_migrate_mcp_secret_confirm_modal, build_mp4_repair_streaming_confirm_modal,
    build_purge_quarantine_confirm_modal, build_quarantine_file_confirm_modal,
    build_quit_monitor_process_confirm_modal, build_remote_upgrade_confirm_modal,
    build_restore_quarantine_confirm_modal, build_rewind_flight_confirm_modal,
    build_run_custom_disk_hook_confirm_modal, build_run_hygiene_confirm_modal,
    build_sleep_app_confirm_modal, build_smart_care_confirm_modal,
    build_snapper_rollback_confirm_modal, build_touchid_confirm_modal,
    build_uninstall_helper_confirm_modal, build_winapp2_import_confirm_modal,
    build_wipe_free_space_confirm_modal,
};
pub use monitor::{
    MONITOR_HISTORY_CAP, MonitorPreset, MonitorRefreshCadence, MonitorTimeWindow,
    PROCESS_DETAIL_HISTORY_CAP, ProcessQuickFilter, ProcessSort, ProcessViewMode, SortDirection,
    windowed_monitor_series,
};
pub use permissions::{
    MACOS_SETTINGS_FULL_DISK_ACCESS, MacosSignatureProbeInfo, MacosSigningKindSummary,
    PermissionEntry, PermissionHostProbe, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionProbe, SystemPermissionsSnapshot, TouchIdProbeStatus,
    baseline_for_profile_with_touchid, grant_all_missing_permissions_with,
    grant_single_permission_with, inspect_system_permissions_with,
    inspect_system_permissions_with_lang, touchid_probe_from_core,
};
pub use radar::{RadarSubView, RadarWindow};
pub use recovery::{
    ALL_MEDIA_CATEGORIES, DDRESCUE_SIZE_PRESETS, RecoveryInspectorTarget, RecoveryState,
    RecoverySubTab, RecoveryViewMode, format_ddrescue_size_label, format_sector_hex_dump,
    media_category_label, media_category_label_localized, parse_ddrescue_size_bytes,
    recoverability_filter_key,
};
pub use tools::{
    AppSortBy, AppsSubView, OptimizeSubView, OrphanSortBy, RemnantConfidenceFilter,
    is_package_pinned, recompute_upgrade_plan_counts,
};

pub use elevation::next_autostart_toggle_target;
pub(crate) use formatting::match_installed_app_for_bundle;
pub use formatting::{
    TrayMenuSummary, abbreviate_home_path, format_activity, format_activity_localized,
    format_agent_role, format_agent_role_localized, format_agent_state,
    format_agent_state_localized, format_agent_storage_kind, format_app_source,
    format_app_source_localized, format_autostart_backend, format_autostart_mode,
    format_autostart_mode_localized, format_boot_phase_kind, format_bytes, format_bytes_localized,
    format_cleaner_category, format_cleaner_category_localized, format_ddrescue_phase_localized,
    format_deletion_mode, format_deletion_mode_localized, format_dev_toolchain,
    format_elapsed_secs, format_elapsed_secs_localized, format_elevation_plan_command,
    format_encrypted_container_kind, format_encryption_status,
    format_optimization_category_localized, format_optimization_outcome,
    format_optimization_outcome_localized, format_optimization_risk,
    format_optimization_risk_localized, format_os, format_package_manager, format_partition_scheme,
    format_partition_scheme_localized, format_persistence_category, format_persistence_scope,
    format_privilege_level, format_privilege_level_localized, format_project_staleness,
    format_proposal_verify_status_localized, format_pup_severity_localized, format_rate,
    format_rate_localized, format_recoverability, format_remnant_confidence,
    format_remnant_confidence_localized, format_remnant_kind, format_remnant_kind_detail,
    format_remnant_kind_localized, format_risk_level, format_risk_level_localized,
    format_runtime_mode_badge, format_runtime_mode_badge_localized, format_scan_profile,
    format_scan_profile_localized, format_signed_bytes, format_signed_bytes_localized,
    format_signed_i128_bytes, format_signed_i128_bytes_localized, format_snapshot_provider,
    format_snapshot_provider_localized, format_tray_menu_summary, format_tray_tooltip,
    format_trust_status, format_validation_level, format_virtual_raid_level, friendly_orphan_title,
    friendly_orphan_title_localized, now_epoch_ms, orphan_location_root, theme_i18n_key,
};
pub use palette::{
    AutomationSubTab, DiskUiLocalState, GUI_LIST_PAGE_SIZE, GuiGuidedRecipe, GuiListKind,
    GuiNavContext, GuiSection, GuiSidebarGroup, GuiSubViewTarget, GuiUiEphemeral, GuiUiMode,
    HardwareSubTab, MonitorChartKind, MonitorInspectorOpenSections, MonitorInspectorSection,
    MonitorSubView, NetworkSubTab, ProcessSparklineMetric, RmaExportFormat, SectionCacheMeta,
    SettingsTab, SocketStateFilter, TreemapContextMenuState, TriggerRuleDraft,
};
#[cfg(feature = "rune-ui")]
pub use palette::{V13TextEdits, V14TextEdits};
pub use tasks_toasts::{
    BottomProgressSource, BottomProgressView, CompletedJobNotice, MEDIA_THUMBNAIL_CACHE_CAP,
    RunningTaskInfo, TaskSlot,
};
pub use ui_prefs::{
    FONT_SCALE_DEFAULT, FONT_SCALE_MAX, FONT_SCALE_MIN, FONT_SCALE_PRESETS, GuiUiPreferences,
    atomic_write_bytes, clamp_font_scale, env_reduced_motion, font_scale_preset_index,
    format_font_scale_label, gui_prefs_path, load_gui_ui_prefs, parse_env_bool,
    reduced_motion_from_env_with, save_gui_ui_prefs, step_font_scale,
};

/// Sort key for the Top 5 / Top 10 processes list inside the Ambient Tray Popover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PopoverProcSort {
    #[default]
    Cpu,
    Ram,
    Disk,
}

/// Threshold metric adjusted from the Menu Bar alerts settings controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MenuBarAlertThresholdKind {
    Cpu,
    Ram,
    DiskFree,
    Temp,
    BatteryLow,
    BluetoothLow,
}

/// Compact Sentinel app-trashed prompt surfaced in the Ambient Tray Popover.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TraySentinelPrompt {
    pub app_name: String,
    pub trigger_path: String,
    pub remnant_count: u64,
    pub remnant_bytes: u64,
    pub captured_at_ms: i64,
}

/// Compact pending safe updates summary surfaced in the Ambient Tray Popover.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrayPendingUpdates {
    pub count: u32,
    pub sample_names: Vec<String>,
}

/// UI-framework-agnostic state model synchronized from `broomie-core` [`CoreEvent`]s.
#[derive(Debug, Clone)]
pub struct GuiState {
    // Navigation & Shell
    pub section: GuiSection,
    pub ui_mode: GuiUiMode,
    pub section_cache: BTreeMap<GuiSection, SectionCacheMeta>,
    pub settings_tab: SettingsTab,
    pub monitor_subview: MonitorSubView,
    pub sidebar_vibrancy: bool,
    pub ui_font_scale: f32,
    pub ui_reduced_motion: bool,
    pub prefs_config_dir: Option<PathBuf>,
    pub export_dir: Option<PathBuf>,
    pub search_query: String,
    pub command_palette: CommandPaletteState,
    pub jobs_drawer_open: bool,
    /// Key of the currently open filter/sort/tools overlay (at most one open globally).
    pub active_filter_menu: Option<String>,
    pub ephemeral: GuiUiEphemeral,

    // Core & Config
    pub profile: PlatformProfile,
    pub config: BroomieConfig,
    pub settings_draft: BroomieConfig,
    pub settings_dirty: bool,
    pub settings_save_pending: bool,
    pub settings_save_gen: Option<u64>,
    pub selected_autostart_mode: AutoStartMode,
    pub runtime_info: BackendRuntimeInfo,
    pub daemon_status: Option<DaemonStatusInfo>,
    pub background_jobs: Vec<BackgroundJobInfo>,

    // Deletion safety & Modals
    pub deletion_mode: DeletionMode,
    /// Dedicated deletion mode for Developer Cleanup (`DevCaches`, `AiModels`, `AgentStorage`),
    /// defaulting to `Permanent` so regenerable dev caches free space immediately.
    pub dev_deletion_mode: DeletionMode,
    /// Dedicated deletion mode for Git Worktree hygiene, defaulting conservatively to `Trash`.
    pub git_worktree_deletion_mode: DeletionMode,
    /// Bytes moved into OS Trash by recent live Trash-mode cleans that have not yet been emptied.
    pub post_clean_trash_pending_bytes: u64,
    /// Triggers auto-reload of Recovery Trash & metrics after emptying Trash.
    pub recovery_trash_reload_needed: bool,
    /// True while a pre-flight or lazy background OS Trash scan is running.
    pub recovery_trash_scanning: bool,
    pub confirm_modal: Option<GuiConfirmModal>,
    pub running_apps_modal: Option<GuiRunningAppsModal>,
    pub pending_blocker_check: Option<(GuiConfirmAction, bool)>,
    pub ready_action_after_blocker_check: Option<(GuiConfirmAction, bool)>,
    pub elevation_prompt: Option<GuiElevationPrompt>,
    pub passwordless_elevation_active: bool,
    pub elevation_probe_gen: u64,
    pub pending_passwordless_fallback: Option<GuiElevationPrompt>,
    pub session_elevation_password: Option<ElevationPassword>,
    pub pending_elevation_password: Option<ElevationPassword>,
    pub pending_cached_elevation_fallback: Option<GuiElevationPrompt>,

    // Cleaner & Dev Caches
    pub scan_summary: Option<ScanSummary>,
    pub cleaner_data_version: u64,
    pub cleaner_query_cache: CleanerQueryCache,
    pub cleaner_explainer_cache: CleanerExplainerCache,
    pub cached_cleaner_item_indices: Vec<usize>,
    pub cached_filtered_cleaner_indices: Vec<usize>,
    pub cached_cleaner_max_bytes: u64,
    pub cached_user_cache_count: usize,
    pub cached_cleaner_filter_key: (
        usize,
        String,
        CleanerSubView,
        CleanerCategoryFilter,
        RiskFilter,
        bool,
        CleanerSortBy,
        bool,
    ),
    pub clean_summary: Option<CleanSummary>,
    pub cleaner_item_outcomes: BTreeMap<String, CleanItemOutcome>,
    pub clean_banner_visible: bool,
    pub cleaner_subview: CleanerSubView,
    pub selected_clean_ids: BTreeSet<String>,
    pub cleaner_category_filter: CleanerCategoryFilter,
    pub cleaner_risk_filter: RiskFilter,
    pub cleaner_admin_only: bool,
    pub cleaner_sort_by: CleanerSortBy,
    pub cleaner_sort_desc: bool,
    pub post_clean_impact_dismissed: bool,
    pub last_health_score_before_clean: Option<u8>,
    pub dev_idle_days: u64,
    pub dev_include_recent: bool,
    pub dev_sweep_days: CargoSweepOption,
    pub external_volume_root: Option<PathBuf>,
    pub external_items: Vec<CleanItem>,
    pub selected_external_ids: BTreeSet<String>,
    pub external_total_bytes: u64,
    pub external_scan_duration_ms: Option<u64>,
    pub external_sort_by: ExternalSortBy,
    pub external_sort_desc: bool,
    pub cloud_storage: Option<CloudStorageSummary>,
    pub cloud_search_query: String,
    pub cloud_provider_filter: Option<CloudProvider>,
    pub cloud_sort_by: CloudSortBy,
    pub cloud_sort_desc: bool,
    pub selected_cleaner_item_id: Option<String>,
    pub browser_domains: Vec<DomainStorageEntry>,
    pub domain_search_query: String,
    pub domain_filter_mode: DomainFilterMode,
    pub domain_browser_filter: Option<String>,
    pub domain_sort_by: DomainSortBy,
    pub domain_sort_desc: bool,
    pub selected_browser_domains: BTreeSet<String>,
    pub selected_browser_domain: Option<String>,

    // v0.4.0 Dev, Persistence, Privacy & Plan State
    pub dev_caches_subview: DevCachesSubView,
    pub dev_ecosystem_filter: DevEcosystem,
    pub docker_runtime_filter: Option<String>,
    pub dev_group_by: DevGroupBy,
    pub collapsed_dev_groups: BTreeSet<String>,
    pub dev_sort_by: DevSortBy,
    pub dev_sort_desc: bool,
    pub ai_model_sort_by: AiModelSortBy,
    pub ai_model_sort_desc: bool,
    pub agent_storage_age_filter: AgentStorageAgeFilter,
    pub agent_storage_sort_by: AgentStorageSortBy,
    pub agent_storage_sort_desc: bool,
    pub git_hygiene_sort_by: GitHygieneSortBy,
    pub git_hygiene_sort_desc: bool,
    pub selected_dev_item_id: Option<String>,
    pub dev_settings_popover_open: bool,
    pub ai_models: Option<AiModelInventory>,
    pub agent_storage: Option<AgentStorageReport>,
    pub selected_agent_storage_ids: BTreeSet<String>,
    pub git_hygiene: Option<GitHygieneReport>,
    pub selected_worktree_ids: BTreeSet<String>,
    pub selected_git_repo_paths: BTreeSet<PathBuf>,
    pub git_repo_optimize_presets: BTreeMap<PathBuf, GitRepoOptimizePreset>,
    pub selected_git_repo_inspect: Option<PathBuf>,
    pub last_git_optimize_summary: Option<GitOptimizeSummary>,
    pub dev_infra: Option<DevInfraInventory>,
    pub dev_clean_report: Option<CleanSummary>,
    pub dev_clean_report_meta: BTreeMap<String, DevCleanItemMeta>,
    pub dev_clean_report_visible: bool,
    pub dev_clean_report_expanded: bool,
    pub dev_clean_report_subview: Option<DevCachesSubView>,
    pub dev_item_outcomes: BTreeMap<String, CleanItemOutcome>,
    pub pending_dev_clean_subview: Option<DevCachesSubView>,
    pub pending_dev_clean_meta: BTreeMap<String, DevCleanItemMeta>,
    pub dev_clean_rescan_needed: Option<DevCachesSubView>,
    pub persistence_audit: Option<PersistenceAuditReport>,
    pub persistence_hide_verified_os: bool,
    pub last_vt_verdict: Option<VirusTotalHashVerdict>,
    pub secret_hygiene: Option<SecretHygieneReport>,
    pub privacy_permissions: Option<PrivacyPermissionsReport>,
    pub os_traces: Vec<OsTraceEntry>,
    pub metadata_report: Option<FileMetadataReport>,
    pub last_scrub_results: Vec<MetadataScrubResult>,
    pub last_cleanup_plan: Option<CleanupPlan>,
    pub volume_sanitization: Option<VolumeSanitizationProfile>,
    pub privacy_hygiene_drawer_open: bool,

    // Dashboard & Smart Care
    pub smart_care_report: Option<SmartCareReport>,
    pub last_smart_care_result: Option<SmartCareApplyResult>,
    pub dashboard_chart_hover: Option<usize>,
    pub smart_care_scanning: bool,
    pub smart_care_applying: bool,
    pub smart_care_auto_prompt_after_scan: bool,
    pub clean_safe_auto_prompt_after_scan: bool,
    pub auto_start_status: Option<AutoStartStatus>,
    pub context_menu_status: Option<broomie_core::platform::context_menus::ContextMenuStatus>,
    pub context_menu_busy: bool,

    // Monitor
    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub predictive_smart_reports: Vec<SmartPredictiveReport>,
    pub predictive_smart_trends: Vec<SmartTrendDelta>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub process_bandwidth: Option<ProcessBandwidthSnapshot>,
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    pub deep_sensors_version: u64,
    pub fan_rpm: Option<u32>,
    pub boot_profile: Option<BootProfileReport>,
    pub boot_profile_deltas: Vec<BootServiceDelta>,
    pub last_boot_csv_export: Option<(PathBuf, u64)>,
    pub sleep_blockers: Vec<SleepBlockerEntry>,
    pub sleep_blockers_loaded: bool,
    pub socket_inspection: Option<Box<SocketInspectionSnapshot>>,
    pub socket_state_filter: SocketStateFilter,
    pub dev_ports_filter: String,
    pub pinned_pids: BTreeSet<u32>,
    pub pinned_process_names: BTreeSet<String>,
    pub process_pinned_only: bool,
    pub automation_timeline: VecDeque<AutomationEvent>,
    pub cpu_history: VecDeque<f32>,
    pub mem_history: VecDeque<f32>,
    pub net_rx_history: VecDeque<f32>,
    pub net_tx_history: VecDeque<f32>,
    pub disk_read_history: VecDeque<f32>,
    pub disk_write_history: VecDeque<f32>,
    pub gpu_history: VecDeque<f32>,
    pub cpu_temp_history: VecDeque<f32>,
    pub gpu_temp_history: VecDeque<f32>,
    pub monitor_live: bool,
    pub monitor_one_shot_smart_at: Option<std::time::Instant>,
    pub monitor_one_shot_boot_at: Option<std::time::Instant>,
    pub monitor_window: MonitorTimeWindow,
    pub monitor_cadence: MonitorRefreshCadence,
    pub process_view_mode: ProcessViewMode,
    pub process_sort: ProcessSort,
    pub process_sort_dir: SortDirection,
    pub process_quick_filter: ProcessQuickFilter,
    pub collapsed_process_pids: HashSet<u32>,
    pub selected_process_pid: Option<u32>,
    pub selected_process_detail: Option<ProcessDetailSnapshot>,
    pub selected_process_cpu_history: VecDeque<f32>,
    pub selected_process_ram_history: VecDeque<f32>,
    pub last_monitor_snapshot_export: Option<(PathBuf, MonitorExportFormat, u64)>,
    pub active_monitor_preset: Option<MonitorPreset>,
    pub cached_sorted_process_indices: Vec<usize>,
    pub process_tree_cache: monitor::ProcessTreeCache,
    pub cached_process_filter_key: (
        usize,
        String,
        String,
        ProcessSort,
        SortDirection,
        ProcessQuickFilter,
        bool,
        usize,
        usize,
    ),
    pub monitor_cpu_chart_hover: Option<usize>,
    pub monitor_mem_chart_hover: Option<usize>,
    pub monitor_net_chart_hover: Option<usize>,
    pub monitor_disk_chart_hover: Option<usize>,
    pub monitor_gpu_chart_hover: Option<usize>,
    pub monitor_thermals_chart_hover: Option<usize>,
    pub monitor_cpu_core_hover: Option<usize>,
    /// Compact 900-sample interned process replay ring buffer (`< 4 MiB`) for Click-a-Spike.
    pub process_replay_ring: broomie_core::monitor::ProcessReplayRingBuffer,
    /// Selected spike timestamp in Unix epoch ms for Click-a-Spike replay card.
    pub selected_spike_timestamp_ms: Option<i64>,
    /// Source chart label for the selected spike (`"CPU"`, `"RAM"`, `"Disk"`, `"Net"`).
    pub selected_spike_source: Option<&'static str>,
    /// Latest rolling MAD statistical anomaly scores derived from `process_replay_ring`.
    pub mad_anomalies: Vec<broomie_core::monitor::MadAnomalyScore>,
    /// User-space active Camera / Microphone process indicator snapshot.
    pub camera_mic: Option<broomie_core::monitor::CameraMicSnapshot>,
    /// Active hierarchical grouping dimension for Network Intelligence 2.0.
    pub network_group_by: broomie_core::monitor::NetworkGroupBy,

    // Coding Agents
    pub agents_subview: AgentsSubView,
    pub supported_agents_catalog_open: bool,
    pub agents: Option<AgentTreeSnapshot>,
    pub cached_flattened_agents: Vec<FlatAgentRow>,
    pub cached_filtered_agent_indices: Vec<usize>,
    pub last_reap: Option<ReapReport>,
    pub agents_anomalies_only: bool,
    pub selected_agent_pid: Option<u32>,
    pub agents_catalog_expanded: bool,
    pub agents_catalog_user_collapsed: bool,
    pub agents_catalog_filter: String,
    pub agent_usage: Option<Box<AgentUsageReport>>,
    pub mcp_security: Option<Box<McpSecurityReport>>,
    pub mcp_probe_live: bool,
    pub mcp_client_targets: Vec<McpClientTargetStatus>,
    pub mcp_client_targets_loaded: bool,
    pub mcp_setup_profile: McpSetupProfileChoice,
    pub mcp_setup_busy: bool,
    pub last_mcp_install_report: Option<Box<McpInstallReport>>,
    pub secret_cel_filter: Option<String>,
    pub secret_verify_live: bool,
    pub last_mcp_secret_migration: Option<Box<McpSecretMigrationResult>>,
    pub mcp_firewall: Option<Box<McpFirewallReport>>,
    pub flight_sessions: Vec<AgentFlightSessionSummary>,
    pub last_flight_rewind: Option<Box<FlightRewindReport>>,
    pub flight_terminate_on_rewind: bool,
    pub signed_proposals: Vec<SignedCleanupProposal>,
    pub verified_proposal: Option<Box<VerifiedProposalInspection>>,
    pub proposal_uri_draft: String,
    pub causal_forensics: Option<Box<CausalForensicsGraph>>,
    pub disk_reflink_overlay_enabled: bool,
    pub last_worktree_reflink_report: Option<Box<WorktreeReflinkReport>>,
    pub helper_status: Option<Box<HelperServiceStatus>>,

    // Disk & Space Lens
    pub disk_subview: DiskSubView,
    pub disk_root: PathBuf,
    pub disk_breadcrumb: Vec<String>,
    pub disk_drill_scanning_path: Option<PathBuf>,
    pub disk_expecting_drill_extras: bool,
    pub disk_drill_scanned_paths: BTreeSet<PathBuf>,
    pub disk_scanned_root: Option<PathBuf>,
    pub disk_rescan_needed: bool,
    pub large_files_scanned_root: Option<PathBuf>,
    pub large_files_scanned_min_age: Option<u64>,
    pub pending_large_files_root: Option<PathBuf>,
    pub treemap_hovered_path: Option<PathBuf>,
    pub disk_tree: Option<Arc<DiskTreeNode>>,
    pub treemap_cache: disk::TreemapCache,
    pub large_files: Vec<LargeFileEntry>,
    pub cached_filtered_large_file_indices: Vec<usize>,
    pub cached_filtered_large_bucket_indices: Vec<usize>,
    pub cached_large_bucket_counts: [u32; 5],
    pub cached_large_bucket_bytes: [u64; 5],
    pub cached_large_files_filter_key: LargeFilesCacheKey,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub hidden_insight_running: Option<String>,
    pub last_hidden_insight_result: Option<HiddenSpaceInsightCleanResult>,
    pub large_min_size_mb: u64,
    pub large_age_filter: AgeThresholdFilter,
    pub large_search_query: String,
    pub large_category_filter: Option<LargeFileCategory>,
    pub large_sort_by: LargeFileSortBy,
    pub large_sort_asc: bool,
    pub large_include_cloud_placeholders: bool,
    pub large_histogram_collapsed: bool,
    pub large_inspect_path: Option<PathBuf>,
    pub pending_large_files_clean: bool,
    pub large_files_size_bucket: Option<usize>,
    pub selected_large_paths: BTreeSet<PathBuf>,
    pub dupes_mode: DupesMode,
    pub duplicates: Option<DuplicateReport>,
    pub hygiene: Option<HygieneScanReport>,
    pub selected_dupe_paths: BTreeSet<PathBuf>,
    pub selected_hygiene_paths: BTreeSet<PathBuf>,
    pub media_duplicates: Option<MediaDuplicateReport>,
    pub selected_media_paths: BTreeSet<PathBuf>,
    pub media_max_distance: u32,
    pub media_include_video: bool,
    pub broken_files: Option<BrokenFilesReport>,
    pub selected_broken_paths: BTreeSet<PathBuf>,
    pub last_zero_loss_dedupe: Option<ZeroLossDedupeReport>,
    pub disk_snapshots: Vec<DiskSnapshotSummary>,
    pub selected_disk_snapshot_id: Option<String>,
    pub disk_snapshot_diff: Option<DiskSnapshotDiff>,
    pub last_disk_snapshot_export: Option<(PathBuf, u64)>,
    pub volume_space_breakdown: Option<VolumeSpaceBreakdown>,
    pub pending_volume_reconcile_after_root_scan: bool,
    pub disk_color_mode: DiskColorMode,
    pub collector_basket: CollectorBasket,
    pub basket_panel_expanded: bool,
    pub basket_clean_summary: Option<CleanSummary>,
    pub basket_item_outcomes: BTreeMap<PathBuf, CleanItemOutcome>,
    pub basket_risk_review: Option<BasketRiskReviewState>,
    pub preserve_disk_breadcrumb_on_next_scan: bool,

    // v0.11.0 Space Lens 3.0 & Media Dupes 2.0 & 5s Countdown & WSL Compaction
    pub disk_view_mode: SpaceLensViewMode,
    pub disk_size_basis: DiskSizeBasis,
    pub disk_sort_by: DiskSortBy,
    pub disk_sort_desc: bool,
    pub disk_selected_path: Option<PathBuf>,
    pub disk_treemap_other_expanded: bool,
    pub disk_show_wide_tree: bool,
    pub disk_unreadable_drawer_open: bool,
    pub disk_rescanning: bool,
    pub disk_include_readonly_mounts: bool,
    pub mounted_volumes: Vec<MountedVolumeInfo>,
    pub disk_session_cache: Vec<DiskSessionCacheEntry>,
    pub disk_tree_extras: Option<Arc<DiskTreeScanExtras>>,
    pub disk_tree_version: u64,
    pub space_lens_cache: SpaceLensAnalyticsCache,
    pub disk_btrfs_compsize: Option<Box<BtrfsCompsizeReport>>,
    pub disk_selected_ext_filter: Option<String>,
    pub disk_selected_age_ym: Option<(i32, u8)>,
    pub disk_selected_mime_group: Option<String>,
    pub space_lens_query: String,
    pub space_lens_query_error: Option<String>,
    pub space_lens_filtered_tree: Option<Arc<DiskTreeNode>>,
    pub space_lens_query_matches: Option<(u64, u64)>,
    pub rclone_target_input: String,
    pub disk_is_remote_readonly: bool,
    pub disk_rclone_report: Option<Box<RcloneScanReport>>,
    pub quick_look: Option<QuickLookState>,
    pub quick_look_gen: u64,
    pub media_quality_by_path: HashMap<PathBuf, MediaQualityMetrics>,
    pub media_quality_gen: u64,
    pub disk_hook_label_draft: String,
    pub disk_hook_template_draft: String,
    pub disk_hook_running: bool,
    pub disk_last_hook_result: Option<Box<CustomDiskHookResultState>>,
    pub disk_children_page: usize,
    pub disk_flat_files_page: usize,
    pub disk_exact_dupes_page: usize,
    pub disk_media_dupes_page: usize,
    pub media_thumbnail_cache: BTreeMap<PathBuf, Vec<u8>>,
    pub media_thumbnail_lru: VecDeque<PathBuf>,
    pub media_thumbnails_requested: BTreeSet<PathBuf>,
    pub media_thumbnails_failed: BTreeSet<PathBuf>,
    pub media_smart_strategy: SmartSelectStrategy,
    pub media_manual_override_count: u32,
    pub media_learning_prompt_strategy: Option<SmartSelectStrategy>,
    pub pending_irreversible_countdown: Option<Box<PendingIrreversibleCountdown>>,
    pub last_wsl_compact_report: Option<Box<WslVhdxCompactReport>>,
    pub wsl_compacting: bool,

    // Junk Radar & Sentinel & Audit
    pub radar_subview: RadarSubView,
    pub radar_window: RadarWindow,
    pub radar_since_hours: i64,
    pub junk_report: Option<JunkReport>,
    pub radar_timer: Option<TimerStatus>,
    pub sentinel_status: Option<SentinelStatus>,
    pub sentinel_events: Vec<SentinelEventRecord>,
    pub sentinel_leftover_items: Option<(i64, Vec<CleanItem>)>,
    pub audit_logs: Vec<AuditRecord>,
    pub cached_filtered_audit_indices: Vec<usize>,
    pub cached_audit_filter_key: (usize, String, Option<String>, Option<String>),
    pub audit_mode_filter: Option<String>,
    pub audit_outcome_filter: Option<String>,
    pub selected_audit_id: Option<i64>,

    // Apps & Startup
    pub apps_subview: AppsSubView,
    pub installed_apps: Vec<InstalledApp>,
    pub cached_filtered_app_indices: Vec<usize>,
    pub cached_app_filter_key: (usize, String, String, Option<String>, AppSortBy, bool),
    pub app_remnants: Vec<AppRemnant>,
    pub selected_app_id: Option<String>,
    pub apps_search_query: String,
    pub apps_sort_by: AppSortBy,
    pub apps_sort_desc: bool,
    pub apps_source_filter: Option<String>,
    pub uninstall_keep_data: bool,
    pub uninstall_remnants_only: bool,
    pub uninstall_review: Option<UninstallReviewState>,
    pub last_uninstall_refs: Option<(String, Vec<ConfigReference>, Option<String>)>,
    pub orphaned_app_data: Vec<OrphanedAppEntry>,
    pub orphan_confidence_filter: Option<RemnantConfidenceFilter>,
    pub orphan_kind_filter: Option<broomie_core::analyzer::RemnantKind>,
    pub orphan_search_query: String,
    pub orphan_sort_by: OrphanSortBy,
    pub orphan_sort_desc: bool,
    pub selected_orphan_id: Option<String>,
    pub selected_orphan_ids: BTreeSet<String>,
    pub outdated_report: Option<OutdatedReport>,
    pub outdated_manager_filter: Option<String>,
    pub universal_upgrade_plan: Option<UpgradePlan>,
    pub universal_upgrade_result: Option<UniversalUpgradeApplyResult>,
    pub package_release_notes: BTreeMap<(String, String), String>,
    pub package_release_notes_loading: BTreeSet<(String, String)>,
    pub package_release_notes_errors: BTreeMap<(String, String), String>,
    pub expanded_release_notes: BTreeSet<(String, String)>,
    pub machine_bundle: Option<MachineBundle>,
    pub machine_bundle_diff: Option<MachineBundleDiff>,
    pub startup_entries: Vec<StartupEntry>,
    pub browser_extensions: Vec<BrowserExtensionInfo>,
    pub factory_reset_preview: Option<(InstalledApp, Vec<AppRemnant>)>,
    pub forced_uninstall_preview: Option<(PathBuf, Vec<AppRemnant>)>,
    pub pending_dropped_app_path: Option<PathBuf>,
    pub apps_reload_needed: bool,

    // Optimize, Auto-Hygiene & Utilities
    pub optimize_subview: OptimizeSubView,
    pub optimizations: Option<OptimizationReport>,
    pub selected_opt_id: Option<String>,
    pub opt_category_filter: Option<OptimizationCategory>,
    pub opt_severity_filter: Option<OptimizationSeverity>,
    pub opt_actionable_only: bool,
    pub pending_opt_confirm: Option<OptimizationRecommendation>,
    pub last_opt_result: Option<OptimizationApplyResult>,
    pub hygiene_timers: BTreeMap<String, TimerStatus>,
    pub schedules_selected_profile: String,
    pub schedules_tech_expanded: bool,
    pub hygiene_last_runs: BTreeMap<String, String>,
    pub dev_sweep_steps: Vec<broomie_core::DevCacheSweepStepInfo>,
    pub touchid_status: Option<TouchIdStatus>,
    pub last_touchid_detail: Option<String>,
    pub permissions_snapshot: SystemPermissionsSnapshot,
    pub permissions_busy: bool,
    pub slim_root: Option<PathBuf>,
    pub slim_candidates: Vec<SlimCandidate>,
    pub selected_slim_paths: BTreeSet<PathBuf>,
    pub last_slim_outcomes: Vec<SlimExecutionOutcome>,

    // Updates
    pub update_check: Option<UpdateCheckResult>,
    pub update_packaging: InstallPackaging,
    pub last_update_apply: Option<UpdateApplyResult>,
    pub update_checking: bool,
    pub update_applying: bool,
    pub update_banner_dismissed: bool,
    /// Install strategy detected for the running executable (DMG `.app` swap, AppImage, ...).
    pub update_method: UpdateMethod,
    /// Full install target detected for the running executable (incl. external pkg manager details).
    pub update_install_target: UpdateInstallTarget,
    /// Live self-update progress (download bytes / verify / install stage).
    pub update_progress: Option<UpdateProgress>,
    /// When `true`, the next `UpdateCheckReady` with an update opens the confirm dialog.
    pub update_prompt_after_check: bool,
    /// When `true`, the next `UpdateCheckReady` with an update opens Force Update confirmation.
    pub update_force_after_check: bool,
    /// Dedicated non-destructive "New Version Available" announcement popup payload.
    pub update_available_modal: Option<UpdateCheckResult>,
    /// Queued flag set when an update arrives while another overlay/wizard/modal is open.
    pub update_modal_pending: bool,
    /// Normalized release version dismissed for the current GUI session via "Remind Me Later".
    pub dismissed_update_version: Option<String>,
    /// Last automatic attempt, including failures; section visits and window recreation share it.
    last_auto_update_check: Option<Instant>,
    /// When true, `UpdateApplied` proceeds directly into `RestartAfterUpdate` trampoline teardown.
    pub auto_restart_after_update: bool,
    /// Pending post-update rollback alert banner `(previous_version, target_version, reason)`.
    pub post_update_rollback_banner: Option<(String, String, String)>,

    // External BYOK LLM Settings (M3 Wave 3C)
    pub llm_selected_profile_id: Option<String>,
    pub llm_base_url_draft: String,
    pub llm_model_draft: String,
    pub llm_api_key_draft: String,
    pub llm_testing: bool,
    pub llm_last_probe: Option<(String, LlmProbeResult)>,
    pub llm_models_profile_id: Option<String>,
    pub llm_fetched_models: Vec<LlmModelDescriptor>,
    pub llm_models_error: Option<String>,
    pub llm_keychain_presence: BTreeMap<String, bool>,

    // Track A/B Smart Surface-Fit (M3 Wave 3C)
    pub audit_snapshot_refs: BTreeMap<i64, SnapshotRef>,
    pub audit_chain_verification: Option<AuditChainVerificationReport>,
    pub last_pre_mutation_rollback: Option<PreMutationRollbackResult>,
    pub backup_health: Option<Box<BackupHealthReport>>,
    pub ai_models_vram: Option<Box<AiModelsVramReport>>,
    pub live_local_llms: Option<Box<LiveLocalLlmSnapshot>>,
    pub last_llm_unload: Option<LlmUnloadOutcome>,
    pub vram_advisor_ctx: u64,
    pub vram_advisor_kv_quant: KvCacheQuant,
    pub vram_advisor_parallel: u64,
    pub last_ai_dedupe_report: Option<AiModelReflinkDedupeReport>,
    pub agent_quotas: Option<Box<AgentQuotaReport>>,
    pub agent_ingest: Option<Box<AgentIngestReport>>,

    // Data Recovery & Disk Imaging
    pub recovery: Box<RecoveryState>,

    // v0.6.0: F12 Install Trace, F21 Analytics & Smart Care Context, F22b Rules & Package Lens
    pub install_baseline: Option<InstallSnapshot>,
    pub install_diff_report: Option<InstallDiffReport>,
    pub install_traces: Vec<InstallTraceRecord>,
    pub install_trace_app_name: String,
    pub space_reclaimed_analytics: Option<SpaceReclaimedAnalytics>,
    pub smart_care_context: Option<SmartCareContextEvaluation>,
    pub cleanerml_xml_draft: String,
    pub cleanerml_import_report: Option<CleanerMlImportReport>,
    pub community_rule_filename: String,
    pub community_rule_toml_draft: String,
    pub community_rule_install_outcome: Option<(PathBuf, String, Vec<String>, bool)>,
    pub package_ownership: Option<PackageOwnershipReport>,

    // v0.13.0: Tray Popover, Screen Clean, Locksmith, App Groups, Triggers, Sleep, ProBalance, Network Time Machine, Winapp2, Explainer, Uninstaller 2.0, Hygiene, PUP, Quarantine & Datasets
    pub tray_popover_open: bool,
    pub tray_notifications_enabled: bool,
    pub tray_notification_tracker: notifications::TrayNotificationTracker,
    pub tray_analytics_dirty: bool,
    pub last_space_reclaimed_fetch: Option<std::time::Instant>,
    pub tray_pushed_agent_burn: Option<AgentBurnSnapshot>,
    pub tray_pushed_sentinel_app: Option<TraySentinelPrompt>,
    pub tray_pushed_pending_updates: Option<TrayPendingUpdates>,
    pub tray_sentinel_dismissed_at_ms: Option<i64>,
    pub screen_clean_active: bool,
    pub file_lock_report: Option<Box<FileLockReport>>,
    pub file_lock_inspect_path: String,
    pub pending_lock_retry_command: Option<Box<broomie_core::CoreCommand>>,
    pub pending_lock_retry_in_flight: bool,
    pub aggregated_apps: Vec<AggregatedAppGroup>,
    pub monitor_apps_view: bool,
    pub monitor_show_bg_services: bool,
    pub monitor_port_filter: String,
    pub trigger_rules: Vec<TriggerRuleRecord>,
    pub trigger_alerts: Vec<TriggerAlertEvent>,
    pub trigger_draft: Box<TriggerRuleDraft>,
    pub triggers_modal_open: bool,
    pub hardware_subtab: HardwareSubTab,
    pub network_subtab: NetworkSubTab,
    pub automation_subtab: AutomationSubTab,
    pub process_sparkline_metric: ProcessSparklineMetric,
    pub monitor_inspector_sections: MonitorInspectorOpenSections,
    pub app_sleep_states: Vec<AppSleepStateRecord>,
    pub probalance_last_report: Option<Box<ProBalancePassReport>>,
    pub network_timeline: Option<Box<NetworkTimelineReport>>,
    pub net_tm_since_hours: i64,
    pub net_tm_bucket_idx: Option<usize>,
    pub net_tm_process_filter: String,
    pub net_tm_country_filter: String,
    pub network_anomalies: Vec<NetworkAnomalyAlert>,
    pub last_pcap_export: Option<Box<(PathBuf, usize, u64)>>,
    pub last_pcap_inspect: Option<Box<PcapInspectReport>>,
    pub winapp2_panel_open: bool,
    pub winapp2_ini_draft: String,
    pub winapp2_sha256_draft: String,
    pub winapp2_import_report: Option<Box<Winapp2ImportReport>>,
    pub last_explanation: Option<Box<PlainEnglishExplanation>>,
    pub last_explainer_request: Option<(ExplainerKind, String, Option<String>)>,
    pub last_picked_window: Option<Box<PickedWindowTarget>>,
    pub batch_uninstall_queue: Vec<BatchUninstallItem>,
    pub last_batch_uninstall: Option<Box<BatchUninstallReport>>,
    pub hygiene_scan_root: PathBuf,
    pub filename_sanitize_report: Option<Box<FilenameSanitizeReport>>,
    pub last_filename_sanitize: Option<Box<FilenameSanitizeApplyResult>>,
    pub media_elf_hygiene: Option<Box<MediaElfHygieneReport>>,
    pub wipe_free_target_dir: PathBuf,
    pub wipe_free_max_mb: u64,
    pub wipe_free_zero_fill: bool,
    pub last_wipe_free_report: Option<Box<WipeFreeSpaceReport>>,
    pub pup_scan_report: Option<Box<PupScanReport>>,
    pub quarantine_entries: Vec<QuarantineEntryRecord>,
    pub last_quarantine_restore: Option<Box<QuarantineRestoreOutcome>>,
    pub last_bundle_diff: Option<Box<MachineBundleDiff>>,
    pub dataset_statuses: Vec<DatasetStatusEntry>,
    pub dataset_selected_kind: DatasetPackKind,
    pub dataset_local_path_draft: String,
    pub dataset_url_draft: String,
    pub dataset_sha256_draft: String,
    pub emitted_script_preview: Option<Box<(ScriptFormat, PathBuf, String)>>,

    // v0.14.0: DriveDx SMART Story & Benchmark, RMA Export, Remote SSH, Homelab Upgrade, ECMP & Prometheus
    pub smart_stories: Vec<SmartStoryReport>,
    pub ssd_benchmark_report: Option<Box<SsdTrimAndBenchmarkReport>>,
    pub rma_export_format: RmaExportFormat,
    pub rma_export_path: Option<PathBuf>,
    pub last_rma_bundle: Option<Box<(PathBuf, usize)>>,
    pub remote_ssh_uri: String,
    pub remote_ssh_report: Option<Box<RemoteSshScanReport>>,
    pub remote_upgrade_hosts: String,
    pub remote_upgrade_plan: Option<Box<RemoteUpgradePlan>>,
    pub remote_upgrade_report: Option<Box<RemoteUpgradeReport>>,
    pub ecmp_target_host: String,
    pub ecmp_probe_count: u8,
    pub ecmp_report: Option<Box<EcmpTracerouteReport>>,
    pub prometheus_bind_draft: String,
    pub prometheus_metrics_text: Option<String>,
    pub otlp_last_push: Option<OtlpPushReport>,
    pub alert_sink_tests: Option<(Vec<AlertSinkTestStatus>, DateTime<Utc>)>,
    pub network_context: Option<Box<NetworkContextSnapshot>>,
    pub network_usage: Option<broomie_core::NetworkUsageSnapshot>,
    pub public_ip: Option<String>,
    pub public_ip_updated_at: Option<DateTime<Utc>>,
    pub public_ip_refreshing: bool,
    pub popover_proc_sort: PopoverProcSort,

    // M4 Track C & D state
    pub disk_forecast: Option<Box<DiskForecastReport>>,
    pub pool_health: Option<Box<PoolHealthReport>>,
    pub nix_gc_roots: Option<Box<NixGcRootPinReport>>,
    pub fleet_status: Option<Box<FleetStatusReport>>,
    pub backup_coverage_audit: Option<Box<BackupCoverageAuditReport>>,
    pub backup_drill_runs: Vec<BackupDrillRunRecord>,
    pub last_backup_drill: Option<Box<BackupDrillReport>>,
    pub smart_history_samples: Vec<SmartHistorySampleRecord>,
    pub smart_degradation_velocities: Vec<SmartDegradationVelocity>,
    pub smart_extended_diagnostics: Vec<SmartExtendedDiagnostics>,
    pub smart_surface_scan_report: Option<Box<SurfaceScanReport>>,
    pub surface_scan_source_draft: String,
    pub fleet_muted_disks: BTreeSet<String>,
    pub fleet_archived_disks: BTreeSet<String>,
    pub fleet_proposals: Option<Box<FleetProposalsReport>>,
    pub fleet_tag_filter: String,
    pub last_fleet_import: Option<Box<FleetImportReport>>,

    // M5 Wave 5B: Policy Envelopes & M2 Policy-as-Code / Community Rule Pack Parity
    pub policy_envelopes: Option<Box<PolicyEnvelopeListReport>>,
    pub last_policy_envelope_eval: Option<Box<PolicyEnvelopeEvalReport>>,
    pub last_signed_policy_envelope: Option<Box<SignedPolicyEnvelope>>,
    pub policy_envelope_id_draft: String,
    pub policy_envelope_categories_draft: String,
    pub policy_envelope_max_mb_draft: String,
    pub policy_envelope_days_draft: String,
    pub policy_envelope_require_snapshot_draft: bool,
    pub policy_code_path: String,
    pub policy_code_validation: Option<Box<PolicyValidationReport>>,
    pub policy_code_diff: Option<Box<PolicyDiffReport>>,
    pub community_rule_pack_source: String,
    pub community_rule_pack_pubkey: String,
    pub last_community_rule_pack_sync: Option<Box<CommunityRulePackSyncReport>>,

    // Diagnostics & Toasts
    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: GuiLogFilter,
    pub log_session_filter: GuiLogSessionFilter,
    pub selected_log_id: Option<u64>,
    pub log_detail_modal_open: bool,
    pub log_raw_detail_expanded: BTreeSet<u64>,
    pub unread_error_count: usize,
    pub logs_cleared_after: Option<DateTime<Utc>>,
    pub toasts: Vec<GuiToast>,
    next_toast_id: u64,
    next_synthetic_diag_id: u64,
    pub selected_recovery_inspector_target: Option<RecoveryInspectorTarget>,
    pub shortcuts_modal_open: bool,
    pub onboarding_open: bool,
    pub onboarding_step: u8,
    pub drag_drop_hover: bool,
    pub keyboard_list_cursor: Option<usize>,

    // Global Status
    pub backend_read_only: bool,
    pub status_message: String,
    pub busy: bool,
    pub active_slot_count: usize,
    pub running_tasks: Vec<RunningTaskInfo>,
    pub last_completed_job: Option<CompletedJobNotice>,
    pub last_progress_elapsed_sec: u64,
    pub list_pages: BTreeMap<GuiListKind, usize>,
    pub last_resources_fp: u64,
    pub last_agents_fp: u64,
    pub last_network_fp: u64,

    // Stateful rune-kit widget models (only compiled when `rune-ui` feature is enabled)
    #[cfg(feature = "rune-ui")]
    pub widgets: Box<crate::widgets::GuiWidgets>,
    #[cfg(feature = "rune-ui")]
    pub v13_edits: Box<V13TextEdits>,
    #[cfg(feature = "rune-ui")]
    pub v14_edits: Box<V14TextEdits>,
}

impl GuiState {
    /// Creates an initial [`GuiState`] from a detected [`PlatformProfile`] and [`BroomieConfig`].
    pub fn new(profile: PlatformProfile, config: BroomieConfig) -> Self {
        let exe_path = std::env::current_exe().unwrap_or_default();
        let update_packaging = detect_install_packaging(&exe_path, &profile);
        let update_install_target = detect_update_install_target(&exe_path, &profile);
        let update_method = update_install_target.method();
        let dev_idle_days = config.idle_days;
        let prometheus_bind_draft = config
            .prometheus_bind
            .clone()
            .unwrap_or_else(|| "127.0.0.1:9100".to_string());
        let settings_draft = config.clone();
        let init_lang = config.lang;
        let media_smart_strategy = config
            .media_selection_learning
            .preferred_strategy
            .as_deref()
            .and_then(disk::parse_smart_select_strategy)
            .unwrap_or(SmartSelectStrategy::LowestResolution);
        let permissions_snapshot = baseline_for_profile_with_touchid(&profile, None, init_lang);
        let init_llm_selected = settings_draft
            .llm
            .active_profile_id
            .clone()
            .or_else(|| settings_draft.llm.profiles.first().map(|p| p.id.clone()));
        let init_llm_base_url = settings_draft
            .llm
            .active_profile()
            .or_else(|| settings_draft.llm.profiles.first())
            .map(|p| p.endpoint.clone())
            .unwrap_or_default();
        let init_llm_model = settings_draft
            .llm
            .active_profile()
            .or_else(|| settings_draft.llm.profiles.first())
            .map(|p| p.model.clone())
            .unwrap_or_default();
        Self {
            section: GuiSection::Dashboard,
            ui_mode: GuiUiMode::from(config.ui_mode),
            section_cache: BTreeMap::new(),
            settings_tab: SettingsTab::Appearance,
            monitor_subview: MonitorSubView::Overview,
            sidebar_vibrancy: false,
            ui_font_scale: FONT_SCALE_DEFAULT,
            ui_reduced_motion: false,
            prefs_config_dir: None,
            export_dir: None,
            search_query: String::new(),
            command_palette: CommandPaletteState::default(),
            jobs_drawer_open: false,
            active_filter_menu: None,
            ephemeral: GuiUiEphemeral::default(),
            profile,
            config,
            settings_draft,
            settings_dirty: false,
            settings_save_pending: false,
            settings_save_gen: None,
            selected_autostart_mode: AutoStartMode::Daemon,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::daemon::build_id().to_string(),
            },
            daemon_status: None,
            background_jobs: Vec::new(),
            deletion_mode: DeletionMode::Trash,
            dev_deletion_mode: DeletionMode::Permanent,
            git_worktree_deletion_mode: DeletionMode::Trash,
            post_clean_trash_pending_bytes: 0,
            recovery_trash_reload_needed: false,
            recovery_trash_scanning: false,
            confirm_modal: None,
            running_apps_modal: None,
            pending_blocker_check: None,
            ready_action_after_blocker_check: None,
            elevation_prompt: None,
            passwordless_elevation_active: false,
            elevation_probe_gen: 0,
            pending_passwordless_fallback: None,
            session_elevation_password: None,
            pending_elevation_password: None,
            pending_cached_elevation_fallback: None,
            scan_summary: None,
            cleaner_data_version: 0,
            cleaner_query_cache: CleanerQueryCache::default(),
            cleaner_explainer_cache: CleanerExplainerCache::default(),
            cached_cleaner_item_indices: Vec::new(),
            cached_filtered_cleaner_indices: Vec::new(),
            cached_cleaner_max_bytes: 1,
            cached_user_cache_count: 0,
            cached_cleaner_filter_key: (
                0,
                String::new(),
                CleanerSubView::default(),
                CleanerCategoryFilter::All,
                RiskFilter::All,
                false,
                CleanerSortBy::default(),
                CleanerSortBy::default().default_desc(),
            ),
            clean_summary: None,
            cleaner_item_outcomes: BTreeMap::new(),
            clean_banner_visible: false,
            cleaner_subview: CleanerSubView::default(),
            selected_clean_ids: BTreeSet::new(),
            cleaner_category_filter: CleanerCategoryFilter::All,
            cleaner_risk_filter: RiskFilter::All,
            cleaner_admin_only: false,
            cleaner_sort_by: CleanerSortBy::default(),
            cleaner_sort_desc: CleanerSortBy::default().default_desc(),
            post_clean_impact_dismissed: false,
            last_health_score_before_clean: None,
            dev_idle_days,
            dev_include_recent: true,
            dev_sweep_days: CargoSweepOption::Off,
            external_volume_root: None,
            external_items: Vec::new(),
            selected_external_ids: BTreeSet::new(),
            external_total_bytes: 0,
            external_scan_duration_ms: None,
            external_sort_by: ExternalSortBy::default(),
            external_sort_desc: ExternalSortBy::default().default_desc(),
            cloud_storage: None,
            cloud_search_query: String::new(),
            cloud_provider_filter: None,
            cloud_sort_by: CloudSortBy::default(),
            cloud_sort_desc: CloudSortBy::default().default_desc(),
            selected_cleaner_item_id: None,
            browser_domains: Vec::new(),
            domain_search_query: String::new(),
            domain_filter_mode: DomainFilterMode::default(),
            domain_browser_filter: None,
            domain_sort_by: DomainSortBy::default(),
            domain_sort_desc: DomainSortBy::default().default_desc(),
            selected_browser_domains: BTreeSet::new(),
            selected_browser_domain: None,
            dev_caches_subview: DevCachesSubView::DevCaches,
            dev_ecosystem_filter: DevEcosystem::All,
            docker_runtime_filter: None,
            dev_group_by: DevGroupBy::default(),
            collapsed_dev_groups: BTreeSet::new(),
            dev_sort_by: DevSortBy::default(),
            dev_sort_desc: DevSortBy::default().default_desc(),
            ai_model_sort_by: AiModelSortBy::default(),
            ai_model_sort_desc: AiModelSortBy::default().default_desc(),
            agent_storage_age_filter: AgentStorageAgeFilter::default(),
            agent_storage_sort_by: AgentStorageSortBy::default(),
            agent_storage_sort_desc: AgentStorageSortBy::default().default_desc(),
            git_hygiene_sort_by: GitHygieneSortBy::default(),
            git_hygiene_sort_desc: GitHygieneSortBy::default().default_desc(),
            selected_dev_item_id: None,
            dev_settings_popover_open: false,
            ai_models: None,
            agent_storage: None,
            selected_agent_storage_ids: BTreeSet::new(),
            git_hygiene: None,
            selected_worktree_ids: BTreeSet::new(),
            selected_git_repo_paths: BTreeSet::new(),
            git_repo_optimize_presets: BTreeMap::new(),
            selected_git_repo_inspect: None,
            last_git_optimize_summary: None,
            dev_infra: None,
            dev_clean_report: None,
            dev_clean_report_meta: BTreeMap::new(),
            dev_clean_report_visible: false,
            dev_clean_report_expanded: false,
            dev_clean_report_subview: None,
            dev_item_outcomes: BTreeMap::new(),
            pending_dev_clean_subview: None,
            pending_dev_clean_meta: BTreeMap::new(),
            dev_clean_rescan_needed: None,
            persistence_audit: None,
            persistence_hide_verified_os: true,
            last_vt_verdict: None,
            secret_hygiene: None,
            privacy_permissions: None,
            os_traces: Vec::new(),
            metadata_report: None,
            last_scrub_results: Vec::new(),
            last_cleanup_plan: None,
            volume_sanitization: None,
            privacy_hygiene_drawer_open: false,
            smart_care_report: None,
            last_smart_care_result: None,
            dashboard_chart_hover: None,
            smart_care_scanning: false,
            smart_care_applying: false,
            smart_care_auto_prompt_after_scan: false,
            clean_safe_auto_prompt_after_scan: false,
            auto_start_status: None,
            context_menu_status: None,
            context_menu_busy: false,
            resources: None,
            hardware_health: None,
            predictive_smart_reports: Vec::new(),
            predictive_smart_trends: Vec::new(),
            process_network: Vec::new(),
            process_bandwidth: None,
            deep_sensors: None,
            deep_sensors_version: 0,
            fan_rpm: None,
            boot_profile: None,
            boot_profile_deltas: Vec::new(),
            last_boot_csv_export: None,
            sleep_blockers: Vec::new(),
            sleep_blockers_loaded: false,
            socket_inspection: None,
            socket_state_filter: SocketStateFilter::All,
            dev_ports_filter: String::new(),
            pinned_pids: BTreeSet::new(),
            pinned_process_names: BTreeSet::new(),
            process_pinned_only: false,
            automation_timeline: VecDeque::with_capacity(MAX_AUTOMATION_TIMELINE_LEN),
            cpu_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            mem_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_rx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_tx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            disk_read_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            disk_write_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            gpu_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            cpu_temp_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            gpu_temp_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            monitor_live: true,
            monitor_one_shot_smart_at: None,
            monitor_one_shot_boot_at: None,
            monitor_window: MonitorTimeWindow::OneMin,
            monitor_cadence: MonitorRefreshCadence::Sec1,
            process_view_mode: ProcessViewMode::Flat,
            process_sort: ProcessSort::Cpu,
            process_sort_dir: SortDirection::Desc,
            process_quick_filter: ProcessQuickFilter::All,
            collapsed_process_pids: HashSet::new(),
            selected_process_pid: None,
            selected_process_detail: None,
            selected_process_cpu_history: VecDeque::with_capacity(PROCESS_DETAIL_HISTORY_CAP),
            selected_process_ram_history: VecDeque::with_capacity(PROCESS_DETAIL_HISTORY_CAP),
            last_monitor_snapshot_export: None,
            active_monitor_preset: None,
            cached_sorted_process_indices: Vec::new(),
            process_tree_cache: monitor::ProcessTreeCache::default(),
            cached_process_filter_key: (
                0,
                String::new(),
                String::new(),
                ProcessSort::Cpu,
                SortDirection::Desc,
                ProcessQuickFilter::All,
                false,
                0,
                0,
            ),
            monitor_cpu_chart_hover: None,
            monitor_mem_chart_hover: None,
            monitor_net_chart_hover: None,
            monitor_disk_chart_hover: None,
            monitor_gpu_chart_hover: None,
            monitor_thermals_chart_hover: None,
            monitor_cpu_core_hover: None,
            process_replay_ring: broomie_core::monitor::ProcessReplayRingBuffer::new(),
            selected_spike_timestamp_ms: None,
            selected_spike_source: None,
            mad_anomalies: Vec::new(),
            camera_mic: None,
            network_group_by: broomie_core::monitor::NetworkGroupBy::App,
            agents_subview: AgentsSubView::LiveTree,
            supported_agents_catalog_open: false,
            agents: None,
            cached_flattened_agents: Vec::new(),
            cached_filtered_agent_indices: Vec::new(),
            last_reap: None,
            agents_anomalies_only: false,
            selected_agent_pid: None,
            agents_catalog_expanded: false,
            agents_catalog_user_collapsed: false,
            agents_catalog_filter: String::new(),
            agent_usage: None,
            mcp_security: None,
            mcp_probe_live: false,
            mcp_client_targets: Vec::new(),
            mcp_client_targets_loaded: false,
            mcp_setup_profile: McpSetupProfileChoice::Full,
            mcp_setup_busy: false,
            last_mcp_install_report: None,
            secret_cel_filter: None,
            secret_verify_live: false,
            last_mcp_secret_migration: None,
            mcp_firewall: None,
            flight_sessions: Vec::new(),
            last_flight_rewind: None,
            flight_terminate_on_rewind: false,
            signed_proposals: Vec::new(),
            verified_proposal: None,
            proposal_uri_draft: String::new(),
            causal_forensics: None,
            disk_reflink_overlay_enabled: false,
            last_worktree_reflink_report: None,
            helper_status: None,
            disk_subview: DiskSubView::SpaceLens,
            disk_root: PathBuf::new(),
            disk_breadcrumb: Vec::new(),
            disk_drill_scanning_path: None,
            disk_expecting_drill_extras: false,
            disk_drill_scanned_paths: BTreeSet::new(),
            disk_scanned_root: None,
            disk_rescan_needed: false,
            large_files_scanned_root: None,
            large_files_scanned_min_age: None,
            pending_large_files_root: None,
            treemap_hovered_path: None,
            disk_tree: None,
            treemap_cache: disk::TreemapCache::default(),
            large_files: Vec::new(),
            cached_filtered_large_file_indices: Vec::new(),
            cached_filtered_large_bucket_indices: Vec::new(),
            cached_large_bucket_counts: [0; 5],
            cached_large_bucket_bytes: [0; 5],
            cached_large_files_filter_key: (
                0,
                String::new(),
                AgeThresholdFilter::Any,
                None,
                None,
                LargeFileSortBy::Size,
                false,
                false,
            ),
            hidden_space_insights: Vec::new(),
            hidden_insight_running: None,
            last_hidden_insight_result: None,
            large_min_size_mb: 50,
            large_age_filter: AgeThresholdFilter::Any,
            large_search_query: String::new(),
            large_category_filter: None,
            large_sort_by: LargeFileSortBy::Size,
            large_sort_asc: false,
            large_include_cloud_placeholders: false,
            large_histogram_collapsed: false,
            large_inspect_path: None,
            pending_large_files_clean: false,
            large_files_size_bucket: None,
            selected_large_paths: BTreeSet::new(),
            dupes_mode: DupesMode::Exact,
            duplicates: None,
            hygiene: None,
            selected_dupe_paths: BTreeSet::new(),
            selected_hygiene_paths: BTreeSet::new(),
            media_duplicates: None,
            selected_media_paths: BTreeSet::new(),
            media_max_distance: DEFAULT_MEDIA_MAX_DISTANCE,
            media_include_video: false,
            broken_files: None,
            selected_broken_paths: BTreeSet::new(),
            last_zero_loss_dedupe: None,
            disk_snapshots: Vec::new(),
            selected_disk_snapshot_id: None,
            disk_snapshot_diff: None,
            last_disk_snapshot_export: None,
            volume_space_breakdown: None,
            pending_volume_reconcile_after_root_scan: false,
            disk_color_mode: DiskColorMode::ByType,
            collector_basket: CollectorBasket::new(),
            basket_panel_expanded: true,
            basket_clean_summary: None,
            basket_item_outcomes: BTreeMap::new(),
            basket_risk_review: None,
            preserve_disk_breadcrumb_on_next_scan: false,
            disk_view_mode: SpaceLensViewMode::Treemap,
            disk_size_basis: DiskSizeBasis::Allocated,
            disk_sort_by: DiskSortBy::Size,
            disk_sort_desc: true,
            disk_selected_path: None,
            disk_treemap_other_expanded: false,
            disk_show_wide_tree: false,
            disk_unreadable_drawer_open: false,
            disk_rescanning: false,
            disk_include_readonly_mounts: false,
            mounted_volumes: Vec::new(),
            disk_session_cache: Vec::new(),
            disk_tree_extras: None,
            disk_tree_version: 0,
            space_lens_cache: SpaceLensAnalyticsCache::default(),
            disk_btrfs_compsize: None,
            disk_selected_ext_filter: None,
            disk_selected_age_ym: None,
            disk_selected_mime_group: None,
            space_lens_query: String::new(),
            space_lens_query_error: None,
            space_lens_filtered_tree: None,
            space_lens_query_matches: None,
            rclone_target_input: String::new(),
            disk_is_remote_readonly: false,
            disk_rclone_report: None,
            quick_look: None,
            quick_look_gen: 0,
            media_quality_by_path: HashMap::new(),
            media_quality_gen: 0,
            disk_hook_label_draft: String::new(),
            disk_hook_template_draft: String::new(),
            disk_hook_running: false,
            disk_last_hook_result: None,
            disk_children_page: 0,
            disk_flat_files_page: 0,
            disk_exact_dupes_page: 0,
            disk_media_dupes_page: 0,
            media_thumbnail_cache: BTreeMap::new(),
            media_thumbnail_lru: VecDeque::new(),
            media_thumbnails_requested: BTreeSet::new(),
            media_thumbnails_failed: BTreeSet::new(),
            media_smart_strategy,
            media_manual_override_count: 0,
            media_learning_prompt_strategy: None,
            pending_irreversible_countdown: None,
            last_wsl_compact_report: None,
            wsl_compacting: false,
            radar_subview: RadarSubView::WritersGrowth,
            radar_window: RadarWindow::Days7,
            radar_since_hours: 168,
            junk_report: None,
            radar_timer: None,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            sentinel_leftover_items: None,
            audit_logs: Vec::new(),
            cached_filtered_audit_indices: Vec::new(),
            cached_audit_filter_key: (0, String::new(), None, None),
            audit_mode_filter: None,
            audit_outcome_filter: None,
            selected_audit_id: None,
            apps_subview: AppsSubView::Uninstaller,
            installed_apps: Vec::new(),
            cached_filtered_app_indices: Vec::new(),
            cached_app_filter_key: (
                0,
                String::new(),
                String::new(),
                None,
                AppSortBy::Name,
                false,
            ),
            app_remnants: Vec::new(),
            selected_app_id: None,
            apps_search_query: String::new(),
            apps_sort_by: AppSortBy::Name,
            apps_sort_desc: false,
            apps_source_filter: None,
            uninstall_keep_data: true,
            uninstall_remnants_only: false,
            uninstall_review: None,
            last_uninstall_refs: None,
            orphaned_app_data: Vec::new(),
            orphan_confidence_filter: None,
            orphan_kind_filter: None,
            orphan_search_query: String::new(),
            orphan_sort_by: OrphanSortBy::Confidence,
            orphan_sort_desc: true,
            selected_orphan_id: None,
            selected_orphan_ids: BTreeSet::new(),
            outdated_report: None,
            outdated_manager_filter: None,
            universal_upgrade_plan: None,
            universal_upgrade_result: None,
            package_release_notes: BTreeMap::new(),
            package_release_notes_loading: BTreeSet::new(),
            package_release_notes_errors: BTreeMap::new(),
            expanded_release_notes: BTreeSet::new(),
            machine_bundle: None,
            machine_bundle_diff: None,
            startup_entries: Vec::new(),
            browser_extensions: Vec::new(),
            factory_reset_preview: None,
            forced_uninstall_preview: None,
            pending_dropped_app_path: None,
            apps_reload_needed: false,
            optimize_subview: OptimizeSubView::Rules,
            optimizations: None,
            selected_opt_id: None,
            opt_category_filter: None,
            opt_severity_filter: None,
            opt_actionable_only: false,
            pending_opt_confirm: None,
            last_opt_result: None,
            hygiene_timers: BTreeMap::new(),
            schedules_selected_profile: broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
            schedules_tech_expanded: false,
            hygiene_last_runs: BTreeMap::new(),
            dev_sweep_steps: Vec::new(),
            touchid_status: None,
            last_touchid_detail: None,
            permissions_snapshot,
            permissions_busy: false,
            slim_root: None,
            slim_candidates: Vec::new(),
            selected_slim_paths: BTreeSet::new(),
            last_slim_outcomes: Vec::new(),
            update_check: None,
            update_packaging,
            last_update_apply: None,
            update_checking: false,
            update_applying: false,
            update_banner_dismissed: false,
            update_method,
            update_install_target,
            update_progress: None,
            update_prompt_after_check: false,
            update_force_after_check: false,
            update_available_modal: None,
            update_modal_pending: false,
            dismissed_update_version: None,
            last_auto_update_check: None,
            auto_restart_after_update: false,
            post_update_rollback_banner: None,
            llm_selected_profile_id: init_llm_selected,
            llm_base_url_draft: init_llm_base_url,
            llm_model_draft: init_llm_model,
            llm_api_key_draft: String::new(),
            llm_testing: false,
            llm_last_probe: None,
            llm_models_profile_id: None,
            llm_fetched_models: Vec::new(),
            llm_models_error: None,
            llm_keychain_presence: BTreeMap::new(),
            audit_snapshot_refs: BTreeMap::new(),
            audit_chain_verification: None,
            last_pre_mutation_rollback: None,
            backup_health: None,
            ai_models_vram: None,
            live_local_llms: None,
            last_llm_unload: None,
            vram_advisor_ctx: 8192,
            vram_advisor_kv_quant: KvCacheQuant::Fp16,
            vram_advisor_parallel: 1,
            last_ai_dedupe_report: None,
            agent_quotas: None,
            agent_ingest: None,
            recovery: Box::default(),
            install_baseline: None,
            install_diff_report: None,
            install_traces: Vec::new(),
            install_trace_app_name: String::new(),
            space_reclaimed_analytics: None,
            smart_care_context: None,
            cleanerml_xml_draft: String::new(),
            cleanerml_import_report: None,
            community_rule_filename: String::new(),
            community_rule_toml_draft: String::new(),
            community_rule_install_outcome: None,
            package_ownership: None,
            tray_popover_open: false,
            tray_notifications_enabled: true,
            tray_notification_tracker: notifications::TrayNotificationTracker::default(),
            tray_analytics_dirty: false,
            last_space_reclaimed_fetch: None,
            tray_pushed_agent_burn: None,
            tray_pushed_sentinel_app: None,
            tray_pushed_pending_updates: None,
            tray_sentinel_dismissed_at_ms: None,
            screen_clean_active: false,
            file_lock_report: None,
            file_lock_inspect_path: String::new(),
            pending_lock_retry_command: None,
            pending_lock_retry_in_flight: false,
            aggregated_apps: Vec::new(),
            monitor_apps_view: false,
            monitor_show_bg_services: true,
            monitor_port_filter: String::new(),
            trigger_rules: Vec::new(),
            trigger_alerts: Vec::new(),
            trigger_draft: Box::default(),
            triggers_modal_open: false,
            hardware_subtab: HardwareSubTab::default(),
            network_subtab: NetworkSubTab::default(),
            automation_subtab: AutomationSubTab::default(),
            process_sparkline_metric: ProcessSparklineMetric::default(),
            monitor_inspector_sections: MonitorInspectorOpenSections::default(),
            app_sleep_states: Vec::new(),
            probalance_last_report: None,
            network_timeline: None,
            net_tm_since_hours: 24,
            net_tm_bucket_idx: None,
            net_tm_process_filter: String::new(),
            net_tm_country_filter: String::new(),
            network_anomalies: Vec::new(),
            last_pcap_export: None,
            last_pcap_inspect: None,
            winapp2_panel_open: false,
            winapp2_ini_draft: String::new(),
            winapp2_sha256_draft: String::new(),
            winapp2_import_report: None,
            last_explanation: None,
            last_explainer_request: None,
            last_picked_window: None,
            batch_uninstall_queue: Vec::new(),
            last_batch_uninstall: None,
            hygiene_scan_root: PathBuf::new(),
            filename_sanitize_report: None,
            last_filename_sanitize: None,
            media_elf_hygiene: None,
            wipe_free_target_dir: PathBuf::new(),
            wipe_free_max_mb: 256,
            wipe_free_zero_fill: false,
            last_wipe_free_report: None,
            pup_scan_report: None,
            quarantine_entries: Vec::new(),
            last_quarantine_restore: None,
            last_bundle_diff: None,
            dataset_statuses: Vec::new(),
            dataset_selected_kind: DatasetPackKind::GeoIpCountryMmdb,
            dataset_local_path_draft: String::new(),
            dataset_url_draft: String::new(),
            dataset_sha256_draft: String::new(),
            emitted_script_preview: None,
            smart_stories: Vec::new(),
            ssd_benchmark_report: None,
            rma_export_format: RmaExportFormat::Zip,
            rma_export_path: None,
            last_rma_bundle: None,
            remote_ssh_uri: String::new(),
            remote_ssh_report: None,
            remote_upgrade_hosts: String::new(),
            remote_upgrade_plan: None,
            remote_upgrade_report: None,
            ecmp_target_host: "1.1.1.1".to_string(),
            ecmp_probe_count: 4,
            ecmp_report: None,
            prometheus_bind_draft,
            prometheus_metrics_text: None,
            otlp_last_push: None,
            alert_sink_tests: None,
            network_context: None,
            network_usage: None,
            public_ip: None,
            public_ip_updated_at: None,
            public_ip_refreshing: false,
            popover_proc_sort: PopoverProcSort::Cpu,
            disk_forecast: None,
            pool_health: None,
            nix_gc_roots: None,
            fleet_status: None,
            backup_coverage_audit: None,
            backup_drill_runs: Vec::new(),
            last_backup_drill: None,
            smart_history_samples: Vec::new(),
            smart_degradation_velocities: Vec::new(),
            smart_extended_diagnostics: Vec::new(),
            smart_surface_scan_report: None,
            surface_scan_source_draft: String::new(),
            fleet_muted_disks: BTreeSet::new(),
            fleet_archived_disks: BTreeSet::new(),
            fleet_proposals: None,
            fleet_tag_filter: String::new(),
            last_fleet_import: None,
            policy_envelopes: None,
            last_policy_envelope_eval: None,
            last_signed_policy_envelope: None,
            policy_envelope_id_draft: "daily-safe-caches".to_string(),
            policy_envelope_categories_draft: "system_cache,dev_global".to_string(),
            policy_envelope_max_mb_draft: "2048".to_string(),
            policy_envelope_days_draft: "30".to_string(),
            policy_envelope_require_snapshot_draft: true,
            policy_code_path: ".broomie-policy.toml".to_string(),
            policy_code_validation: None,
            policy_code_diff: None,
            community_rule_pack_source: String::new(),
            community_rule_pack_pubkey: String::new(),
            last_community_rule_pack_sync: None,
            diagnostic_logs: Vec::new(),
            log_filter: GuiLogFilter::default(),
            log_session_filter: GuiLogSessionFilter::default(),
            selected_log_id: None,
            log_detail_modal_open: false,
            log_raw_detail_expanded: BTreeSet::new(),
            unread_error_count: 0,
            logs_cleared_after: None,
            toasts: Vec::new(),
            next_toast_id: 1,
            next_synthetic_diag_id: 1,
            selected_recovery_inspector_target: None,
            shortcuts_modal_open: false,
            onboarding_open: false,
            onboarding_step: 0,
            drag_drop_hover: false,
            keyboard_list_cursor: None,
            backend_read_only: false,
            status_message: "Ready".to_string(),
            busy: false,
            active_slot_count: 0,
            running_tasks: Vec::new(),
            last_completed_job: None,
            last_progress_elapsed_sec: 0,
            list_pages: BTreeMap::new(),
            last_resources_fp: 0,
            last_agents_fp: 0,
            last_network_fp: 0,
            #[cfg(feature = "rune-ui")]
            widgets: Box::default(),
            #[cfg(feature = "rune-ui")]
            v13_edits: Box::default(),
            #[cfg(feature = "rune-ui")]
            v14_edits: Box::default(),
        }
    }

    /// Returns `(item_count, total_bytes)` currently known in OS Trash.
    pub fn os_trash_totals(&self) -> (usize, u64) {
        let count = self.recovery.trash_items.len();
        let bytes = self
            .recovery
            .trash_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        (count, bytes)
    }

    /// Returns `true` when the currently visible GUI section/subview supports Trash-mode cleaning.
    pub fn is_trash_capable_view(&self) -> bool {
        match self.section {
            GuiSection::Cleaner => true,
            GuiSection::Disk => matches!(
                self.disk_subview,
                DiskSubView::LargeOld | DiskSubView::Duplicates | DiskSubView::Basket
            ),
            GuiSection::AppsStartup => matches!(
                self.apps_subview,
                AppsSubView::Uninstaller | AppsSubView::Orphans
            ),
            GuiSection::DevCaches => self.dev_caches_subview == DevCachesSubView::GitHygiene,
            _ => false,
        }
    }

    /// Applies an incoming Daemon Pub/Sub push event into [`GuiState`].
    ///
    /// Returns `true` when tray-visible or main-view state changed.
    pub fn apply_daemon_push_event(&mut self, event: DaemonEvent) -> bool {
        match event {
            DaemonEvent::SentinelAppTrashed {
                app_name,
                trigger_path,
                remnant_count,
                remnant_bytes,
                captured_at_ms,
            } => {
                if self
                    .tray_sentinel_dismissed_at_ms
                    .is_some_and(|ts| captured_at_ms <= ts)
                {
                    return false;
                }
                let next = TraySentinelPrompt {
                    app_name,
                    trigger_path,
                    remnant_count,
                    remnant_bytes,
                    captured_at_ms,
                };
                if self.tray_pushed_sentinel_app.as_ref() == Some(&next) {
                    return false;
                }
                self.tray_pushed_sentinel_app = Some(next);
                true
            }
            DaemonEvent::AgentBurnUpdate { burn } => {
                if self.tray_pushed_agent_burn.as_ref() == Some(&burn) {
                    return false;
                }
                self.tray_pushed_agent_burn = Some(burn);
                true
            }
            DaemonEvent::PendingSafeUpdates {
                count,
                sample_names,
            } => {
                let next = (count > 0).then_some(TrayPendingUpdates {
                    count,
                    sample_names,
                });
                if self.tray_pushed_pending_updates == next {
                    return false;
                }
                self.tray_pushed_pending_updates = next;
                true
            }
            DaemonEvent::ResourceTick {
                cpu_percent,
                mem_used_bytes,
                mem_total_bytes,
                net_rx_bps,
                net_tx_bps,
            } => {
                let mem_pct = if mem_total_bytes > 0 {
                    ((mem_used_bytes as f64 / mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0)
                        as f32
                } else {
                    0.0
                };
                if let Some(res) = self.resources.as_mut() {
                    res.captured_at = chrono::Utc::now();
                    res.cpu_total_percent = cpu_percent;
                    res.mem_used_bytes = mem_used_bytes;
                    res.mem_total_bytes = mem_total_bytes;
                    res.mem_available_bytes = mem_total_bytes.saturating_sub(mem_used_bytes);
                    res.net_rx_bytes_per_sec = net_rx_bps;
                    res.net_tx_bytes_per_sec = net_tx_bps;
                } else {
                    self.resources = Some(ResourceSnapshot {
                        captured_at: chrono::Utc::now(),
                        cpu_total_percent: cpu_percent,
                        cpu_per_core: Vec::new(),
                        load_avg: [0.0; 3],
                        mem_total_bytes,
                        mem_used_bytes,
                        mem_available_bytes: mem_total_bytes.saturating_sub(mem_used_bytes),
                        swap_total_bytes: 0,
                        swap_used_bytes: 0,
                        net_rx_bytes_per_sec: net_rx_bps,
                        net_tx_bytes_per_sec: net_tx_bps,
                        net_total_rx_bytes: 0,
                        net_total_tx_bytes: 0,
                        disks: Vec::new(),
                        top_processes: Vec::new(),
                        cpu_temp_celsius: None,
                        gpu_temp_celsius: None,
                        gpu_usage_percent: None,
                        process_energy: Vec::new(),
                        memory_composition: None,
                        cpu_core_clusters: Vec::new(),
                        hardware_spec: None,
                    });
                }
                const HISTORY_CAP: usize = 60;
                if self.cpu_history.len() >= HISTORY_CAP {
                    self.cpu_history.pop_front();
                }
                self.cpu_history.push_back(cpu_percent);
                if self.mem_history.len() >= HISTORY_CAP {
                    self.mem_history.pop_front();
                }
                self.mem_history.push_back(mem_pct);
                if self.net_rx_history.len() >= HISTORY_CAP {
                    self.net_rx_history.pop_front();
                }
                self.net_rx_history.push_back(net_rx_bps as f32);
                if self.net_tx_history.len() >= HISTORY_CAP {
                    self.net_tx_history.pop_front();
                }
                self.net_tx_history.push_back(net_tx_bps as f32);
                true
            }
            DaemonEvent::TriggerAlert { title, detail, .. } => {
                self.push_toast(GuiToastLevel::Warn, title, detail, None);
                true
            }
            DaemonEvent::SmartHealthTransition {
                device,
                previous_grade,
                new_grade,
                ..
            } => {
                let level = if new_grade == "failing" {
                    GuiToastLevel::Error
                } else {
                    GuiToastLevel::Warn
                };
                self.push_toast(
                    level,
                    format!("S.M.A.R.T. {device}"),
                    format!("{previous_grade} -> {new_grade}"),
                    None,
                );
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{ElevationPlan, ElevationTool, PlatformProfile, PrivilegeLevel};
    use broomie_core::{
        CoreBackend, ElevationPreference, Language, MockCoreBackend, OptimizationAction,
        OptimizationCategory, OptimizationRecommendation, OptimizationRisk, OptimizationSeverity,
        OptimizationSummary,
    };
    use broomie_i18n::tr;

    fn unix_user_profile(backend: &MockCoreBackend, has_pkexec: bool) -> PlatformProfile {
        let mut profile = backend.profile();
        profile.privilege = PrivilegeLevel::User;
        profile.elevation_tools = if has_pkexec {
            vec![ElevationTool::Pkexec, ElevationTool::Sudo]
        } else {
            vec![ElevationTool::Sudo]
        };
        profile
    }

    fn elevated_clean_item(profile: &PlatformProfile) -> CleanItem {
        let plan = ElevationPlan::for_command(
            profile,
            "journalctl",
            &["--vacuum-size=64M"],
            "Vacuum system journal",
        )
        .expect("elevation plan");
        CleanItem {
            id: "elev-test-1".to_string(),
            cleaner_id: "system.journal".to_string(),
            label: "System journal".to_string(),
            path: PathBuf::from("/var/log/journal"),
            allowed_root: None,
            size_bytes: 1024 * 1024,
            file_count: 2,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "journalctl".to_string(),
                args: vec!["--vacuum-size=64M".to_string()],
            },
            selected_by_default: true,
            requires_elevation: Some(plan),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }
    }

    #[test]
    fn elevation_prompt_fallback_and_badges_respect_preference_and_platform() {
        let backend = MockCoreBackend::new();
        let pkexec_profile = unix_user_profile(&backend, true);
        let sudo_only_profile = unix_user_profile(&backend, false);
        let mut gui = GuiState::new(pkexec_profile.clone(), backend.config());

        // DryRun or non-elevated actions must not trigger elevation prompt.
        let elev_item = elevated_clean_item(&pkexec_profile);
        let dry_action = GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items: vec![elev_item.clone()],
            mode: DeletionMode::DryRun,
        };
        assert!(
            gui.build_elevation_prompt_for_confirm(&dry_action)
                .is_none()
        );

        let trash_action = GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items: vec![elev_item.clone()],
            mode: DeletionMode::Trash,
        };
        let prompt = gui
            .build_elevation_prompt_for_confirm(&trash_action)
            .expect("elevated confirm action produces prompt");
        assert!(prompt.password_supported);
        assert!(!prompt.native_prompt_requires_tty(&gui.profile));

        // Linux sudo-only item (no pkexec) detects TTY requirement cleanly.
        let tty_action = GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items: vec![elevated_clean_item(&sudo_only_profile)],
            mode: DeletionMode::Trash,
        };
        let tty_prompt = gui
            .build_elevation_prompt_for_confirm(&tty_action)
            .expect("tty prompt");
        assert!(tty_prompt.native_prompt_requires_tty(&sudo_only_profile));

        // Confirm modal & optimization confirm badges reflect active sudo -n vs NativePrompt.
        gui.passwordless_elevation_active = true;
        gui.confirm_modal = Some(build_clean_items_confirm_modal(
            Language::En,
            vec![elev_item.clone()],
            DeletionMode::Trash,
            trash_action.clone(),
            gui.profile.privilege,
        ));
        let (lvl, badge) = gui
            .confirm_modal_elevation_badge()
            .expect("elevated confirm badge");
        assert_eq!(lvl, GuiToastLevel::Success);
        assert!(badge.contains("sudo"));

        gui.settings_draft.elevation_preference = ElevationPreference::NativePrompt;
        gui.settings_dirty = true;
        let (lvl_nat, badge_nat) = gui
            .confirm_modal_elevation_badge()
            .expect("native preference badge");
        assert_eq!(lvl_nat, GuiToastLevel::Info);
        assert_eq!(badge_nat, tr(Language::En, "elevation.badge.native_ready"));

        // Optimization confirm badge tracks elevated Command recommendations.
        gui.settings_dirty = false;
        let opt_rec = OptimizationRecommendation {
            id: "opt-elev".to_string(),
            title: "Flush DNS".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Moderate,
            summary: OptimizationSummary {
                root_cause: "Stale DNS cache".to_string(),
                evidence: Vec::new(),
                why_it_matters: "Clear stale lookups".to_string(),
                expected_outcome: "Flushes systemd-resolved cache".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Command {
                program: "resolvectl".to_string(),
                args: vec!["flush-caches".to_string()],
                requires_elevation: elev_item.requires_elevation.clone(),
            },
            reversible: false,
        };
        assert_eq!(
            gui.optimization_confirm_elevation_badge(&opt_rec)
                .map(|(l, _)| l),
            Some(GuiToastLevel::Success)
        );
        gui.pending_opt_confirm = Some(opt_rec);

        // TOCTOU fallback opens elevation_prompt once with incremented attempts and error message.
        gui.pending_passwordless_fallback = Some(prompt);
        assert!(gui.try_open_passwordless_fallback("sudo: a password is required"));
        assert!(!gui.passwordless_elevation_active);
        let opened = gui.elevation_prompt.as_ref().expect("fallback opened");
        assert_eq!(opened.attempts, 1);
        assert!(!opened.submitting);
        assert!(
            opened
                .error
                .as_deref()
                .is_some_and(|e| e.contains("sudo: a password is required"))
        );
        assert!(!gui.try_open_passwordless_fallback("duplicate"));
    }

    #[test]
    fn build_clean_items_confirm_modal_respects_privilege_level() {
        let mut profile = MockCoreBackend::new().profile();
        profile.privilege = PrivilegeLevel::User;
        let elev_item = elevated_clean_item(&profile);
        let action = GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items: vec![elev_item.clone()],
            mode: DeletionMode::Trash,
        };

        let user_modal = build_clean_items_confirm_modal(
            Language::En,
            vec![elev_item.clone()],
            DeletionMode::Trash,
            action.clone(),
            PrivilegeLevel::User,
        );
        assert!(
            user_modal.message.contains("Permanently clean"),
            "user privilege should warn about permanent elevated clean: {}",
            user_modal.message
        );

        for priv_level in [PrivilegeLevel::Root, PrivilegeLevel::Administrator] {
            let priv_modal = build_clean_items_confirm_modal(
                Language::En,
                vec![elev_item.clone()],
                DeletionMode::Trash,
                action.clone(),
                priv_level,
            );
            assert!(
                !priv_modal.message.contains("Permanently clean"),
                "{priv_level:?} privilege should not treat elevated items as unprivileged permanent deletion: {}",
                priv_modal.message
            );
        }
    }
}
