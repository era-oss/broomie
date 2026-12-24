use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use broomie_core::analyzer::{
    AppRemnant, BatchUninstallItem, BatchUninstallReport, BrokenFilesReport, BrowserExtensionInfo,
    BtrfsCompsizeReport, CollectorBasket, ConfigReference, DiskColorMode, DiskSizeBasis,
    DiskSnapshotDiff, DiskTreeNode, DiskTreeScanExtras, DuplicateReport,
    FilenameSanitizeApplyResult, FilenameSanitizeReport, FleetProposalsReport, FleetStatusReport,
    HiddenSpaceInsight, HygieneScanReport, InstallDiffReport, InstallSnapshot, InstalledApp,
    LargeFileEntry, MachineBundle, MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport,
    MediaDuplicateReport, MediaElfHygieneReport, OrphanedAppEntry, OutdatedReport,
    PackageOwnershipReport, PersistenceAuditReport, PrivacyPermissionsReport, PupScanReport,
    RemoteSshScanReport, SecretHygieneReport, SmartSelectStrategy, StartupEntry, UpgradePlan,
    VolumeSpaceBreakdown, WorktreeReflinkReport, ZeroLossDedupeReport,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageReport, AiModelInventory, AiModelReflinkDedupeReport, CleanItem, CleanerCategory,
    CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry, GitHygieneReport,
    NixGcRootPinReport, Winapp2ImportReport, WipeFreeSpaceReport,
};
use broomie_core::events::{
    AlertSinkTestStatus, AutomationEvent, MAX_AUTOMATION_TIMELINE_LEN, NetworkContextSnapshot,
    OtlpPushReport,
};
use broomie_core::monitor::{
    AgentQuotaReport, AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup, BackupHealthReport,
    BootProfileReport, BootServiceDelta, CausalForensicsGraph, DeepSensorsSnapshot,
    DiskForecastReport, EcmpTracerouteReport, HardwareHealthSnapshot, JunkReport,
    McpFirewallReport, MonitorExportFormat, NetworkAnomalyAlert, NetworkTimelineReport,
    PcapInspectReport, PoolHealthReport, ProBalancePassReport, ProcessBandwidthSnapshot,
    ProcessDetailSnapshot, ProcessSocketSummary, ReapReport, ResourceSnapshot, SentinelStatus,
    SleepBlockerEntry, SmartCareContextEvaluation, SmartHealthGrade, SmartPredictiveReport,
    SmartStoryReport, SmartTrendDelta, SocketInspectionSnapshot, SsdTrimAndBenchmarkReport,
    TimerStatus, TriggerAlertEvent,
};
use broomie_core::platform::{
    ElevationPassword, FileLockReport, MountedVolumeInfo, PickedWindowTarget, PlatformProfile,
    StandardPaths, VolumeSanitizationProfile,
};
use broomie_core::recovery::{
    AcrStitchReport, AuditUndoSession, ConflictPolicy, DdrescueProgress, DdrescueSummary,
    DestinationCheck, DiskImageProgress, DiskImageSummary, DriveEntry, DriveInspection,
    EmergencyEvacuationPlan, EmergencyEvacuationSummary, EmptyTrashSummary, FileCorruptionReport,
    FillModeReport, KeywordSearchReport, LostPartitionReport, MacbTimelineReport, MdatStrategy,
    Mp4RepairReport, NsrlFilterReport, PreviewPayload, QuarantineRestoreOutcome, RecoveryCandidate,
    RecoveryExportSummary, RecoveryScanProgress, RecoveryScanSummary, ScanCategories, ScanMode,
    SnapperDiffReport, SnapperRollbackResult, SnapshotEntry, SnapshotInfo, TrashItem,
    TrashPermissionNotice, UnlockVolumeInfo, VaultProtectOutcome, VaultPruneSummary,
    VaultRestoreOutcome, VirtualRaidInspection, VirtualTreeNode,
};
use broomie_core::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
use broomie_core::storage::{
    AppSleepStateRecord, AuditChainVerificationReport, AuditRecord, DiskSnapshotSummary,
    InstallTraceRecord, QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics,
    TriggerRuleRecord, VaultEntryRecord,
};
pub use broomie_core::ui_model::{
    AppSortBy, BasketPathStatus, BasketRiskReviewState, CargoSweepOption, CleanupSortBy,
    CloudSortBy, DevSortBy, DomainFilterMode, OrphanSortBy, UninstallLeftoverChoice,
    UninstallReviewState,
};
use broomie_core::{
    AgentFlightSessionSummary, AutoStartStatus, BackendMode, BackendRuntimeInfo, BackgroundJobInfo,
    BroomieConfig, CleanSummary, CleanupPlan, CoreCommand, DaemonStatusInfo, DatasetStatusEntry,
    DeletionMode, DevInfraInventory, DiagnosticEntry, ExplainerKind, FlightRewindReport,
    HelperServiceStatus, IconSet, Language, OptimizationReport, PlainEnglishExplanation,
    RecoverySessionSummary, ScanSummary, SignedCleanupProposal, SlimCandidate,
    SlimExecutionOutcome, SmartCareApplyResult, SmartCareReport, StabilizeSigningReport, ThemeKind,
    TouchIdStatus, UiMode, UniversalUpgradeApplyResult, UpdateApplyResult, UpdateCheckResult,
    UpdateInstallTarget, VerifiedProposalInspection, VirusTotalHashVerdict,
    detect_update_install_target, load_logs_cleared_after,
};
use broomie_core::{AiModelsVramReport, LlmModelDescriptor, LlmProbeResult, SnapshotRef};
use chrono::{DateTime, Utc};
use ratatui::layout::Rect;
use ratatui::widgets::{ListState, TableState};
use throbber_widgets_tui::ThrobberState;
use tui_input::Input;
use tui_tree_widget::TreeState;
use zeroize::Zeroize;

use crate::action::Action;
use crate::app::permissions::SystemPermissionsSnapshot;
use crate::components::toasts::ToastNotification;
use crate::components::widgets::LayoutTier;
use crate::theme::ThemePalette;

mod agents;
mod cleaner;
mod disk;
mod modals;
mod monitor;
mod palette;
mod recovery;
mod tasks;
mod tools;

pub(in crate::app) use agents::sync_agent_tree_open_state;
pub(crate) use agents::{
    AgentTreeItemsCache, AgentTreeItemsCacheKey, agent_node_or_descendant_matches,
};
pub use agents::{AgentsSubView, AuditModeFilter, AuditOutcomeFilter, RadarSubView};

pub(in crate::app::state) use cleaner::cmp_dir;
pub(crate) use cleaner::sort_clean_items_by_cleanup;
pub use cleaner::{
    CleanerCategoryFilter, CleanerSubView, CleanupSortOsTracesLabelExt, DomainSortBy,
    UiModelLabelExt, classify_cloud_provider, cleaner_category_rank, is_user_cache_clean_item,
};

pub use disk::{
    DiskSubView, DupeListRow, LargeAgeFilter, LargeFileCategory, LargeSortBy, MediaDupeListRow,
    SpaceLensViewMode, default_disk_root,
};
pub(in crate::app) use disk::{compute_dedup_scan_totals, find_relative_breadcrumb};

pub use modals::{
    ConfirmAction, ConfirmModal, DockerVolumeConfirmState, ElevationModal, ElevationTarget,
    LogsJobsOverlayTab, PromptAction, PromptModal, RunningAppsBlockerModal, StatusBanner,
    StatusLevel,
};

pub(in crate::app) use monitor::push_bounded;
pub use monitor::{
    MONITOR_HISTORY_CAP, MonitorPreset, MonitorRefreshCadence, MonitorSubView, MonitorTimeWindow,
    PROCESS_DETAIL_HISTORY_CAP, ProcessQuickFilter, ProcessSort, ProcessViewMode, SortDirection,
    windowed_history_u64,
};

pub use palette::{CommandPaletteState, PaletteCommand};

pub use recovery::{
    EmptyTrashConfirmState, RecoverabilityFilter, RecoverySubView, RecoveryVirtualTreeRow,
    TrashUndoBanner, media_category_from_label, sanitize_drive_image_stem,
};

pub use tasks::{
    ActiveTuiTask, BusyOp, CompletedTuiJobNotice, SshPermFixSummary, TuiBottomJobSource,
    TuiBottomProgressView, TuiEffect, format_elapsed_compact,
};

pub(in crate::app) use tools::take_post_event_dev_sweep_refresh;
pub use tools::{
    APPS_SUBVIEWS, AgentStorageAgeFilter, AgentStorageSortBy, AiModelListRow, DevEcosystem,
    DevInfraRow, DevSubView, ExtensionFilter, GitHygieneRow, OPTIMIZE_SUBVIEWS,
    OrphanConfidenceFilter, SettingsGroup, SettingsRow, ToolsSubView, UpgradeManagerFilter,
    classify_dev_ecosystem, is_dev_package_manager, is_personal_remnant_path,
    take_post_event_commands,
};

/// Size threshold presets (in MiB) for `4: Disk -> Large/Old`.
pub const LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

/// Maximum number of perceptual media duplicate groups displayed per page.
pub const MEDIA_DUPE_GROUPS_PER_PAGE: usize = 20;

/// Maximum number of entries retained in [`AppState::explainer_cache`].
pub const EXPLAINER_CACHE_CAP: usize = 256;

/// Maximum number of diagnostic log entries retained in TUI state.
pub(in crate::app) const MAX_DIAGNOSTIC_LOGS: usize = 500;

/// Number of settings entries in `0: Settings`.
pub const SETTINGS_COUNT: usize = 48;

/// Number of interactive Quick Actions on `1: Dashboard`.
pub const DASHBOARD_ACTIONS_COUNT: usize = 5;

/// Sidebar section groups mirroring `broomie-gui` v1.3.0 5-group IA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarGroup {
    CleanStorage,
    AppsTune,
    SafetyRecovery,
    MonitorAi,
    AppSystem,
}

impl SidebarGroup {
    pub const ALL: [Self; 5] = [
        Self::CleanStorage,
        Self::AppsTune,
        Self::SafetyRecovery,
        Self::MonitorAi,
        Self::AppSystem,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::CleanStorage => "nav.group.clean_storage",
            Self::AppsTune => "nav.group.apps_tune",
            Self::SafetyRecovery => "nav.group.safety_recovery",
            Self::MonitorAi => "nav.group.monitor_ai",
            Self::AppSystem => "nav.group.app_system",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        crate::i18n::tr(lang, self.i18n_key())
    }
}

/// Identifies the 14 top-level sections of `broomie-tui` aligned with `broomie-gui` 5-group IA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabId {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Schedules,
    Apps,
    Optimize,
    Recovery,
    Monitor,
    Agents,
    JunkRadar,
    Settings,
    Update,
    About,
}

impl TabId {
    pub const ALL: [TabId; 14] = [
        TabId::Dashboard,
        TabId::Cleaner,
        TabId::DevCaches,
        TabId::Disk,
        TabId::Schedules,
        TabId::Apps,
        TabId::Optimize,
        TabId::Recovery,
        TabId::Monitor,
        TabId::Agents,
        TabId::JunkRadar,
        TabId::Settings,
        TabId::Update,
        TabId::About,
    ];

    pub const fn index(self) -> usize {
        match self {
            TabId::Dashboard => 0,
            TabId::Cleaner => 1,
            TabId::DevCaches => 2,
            TabId::Disk => 3,
            TabId::Schedules => 4,
            TabId::Apps => 5,
            TabId::Optimize => 6,
            TabId::Recovery => 7,
            TabId::Monitor => 8,
            TabId::Agents => 9,
            TabId::JunkRadar => 10,
            TabId::Settings => 11,
            TabId::Update => 12,
            TabId::About => 13,
        }
    }

    pub const fn number(self) -> usize {
        self.index() + 1
    }

    pub const fn shortcut_key(self) -> Option<char> {
        match self {
            TabId::Dashboard => Some('1'),
            TabId::Cleaner => Some('2'),
            TabId::DevCaches => Some('3'),
            TabId::Disk => Some('4'),
            TabId::Apps => Some('5'),
            TabId::Optimize => Some('6'),
            TabId::Recovery => Some('7'),
            TabId::Monitor => Some('8'),
            TabId::Agents => Some('9'),
            TabId::Settings => Some('0'),
            TabId::Schedules | TabId::JunkRadar | TabId::Update | TabId::About => None,
        }
    }

    pub const fn group(self) -> Option<SidebarGroup> {
        match self {
            TabId::Dashboard => None,
            TabId::Cleaner | TabId::DevCaches | TabId::Disk | TabId::Schedules => {
                Some(SidebarGroup::CleanStorage)
            }
            TabId::Apps | TabId::Optimize => Some(SidebarGroup::AppsTune),
            TabId::Recovery => Some(SidebarGroup::SafetyRecovery),
            TabId::Monitor | TabId::Agents | TabId::JunkRadar => Some(SidebarGroup::MonitorAi),
            TabId::Settings | TabId::Update | TabId::About => Some(SidebarGroup::AppSystem),
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn i18n_key(self) -> &'static str {
        match self {
            TabId::Dashboard => "tab.dashboard",
            TabId::Cleaner => "tab.cleaner",
            TabId::DevCaches => "tab.dev_caches",
            TabId::Disk => "nav.section.space_lens_disk",
            TabId::Schedules => "nav.section.schedules",
            TabId::Apps => "nav.section.apps_uninstaller",
            TabId::Optimize => "nav.section.optimize_short",
            TabId::Recovery => "tab.recovery",
            TabId::Monitor => "tab.monitor",
            TabId::Agents => "tab.agents",
            TabId::JunkRadar => "tab.junk_radar",
            TabId::Settings => "nav.section.settings",
            TabId::Update => "tab.update",
            TabId::About => "nav.section.about",
        }
    }
}

/// Active severity filter on Tab `[9] Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

/// Active session origin filter on Tab `[9] Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogSessionFilter {
    #[default]
    All,
    CurrentSession,
    History,
}

/// Active focus pane inside master-detail views (`w` toggles between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusPane {
    #[default]
    Master,
    Inspector,
}

/// Complete Elm/TEA state for the 10-tab `broomie` terminal UI.
pub struct AppState {
    pub active_tab: TabId,
    pub theme_kind: ThemeKind,
    pub no_color: bool,
    pub reduced_motion: bool,
    pub language: Language,
    pub icon_set: IconSet,
    pub focus_pane: FocusPane,
    pub inspector_scroll: u16,
    pub inspector_max_scroll: Option<u16>,
    pub config_dirty: bool,
    pub last_layout_tier: LayoutTier,
    pub last_terminal_width: u16,
    pub process_sort: ProcessSort,
    pub dashboard_action_selected: usize,
    pub dashboard_action_areas: Vec<(usize, Rect)>,
    pub config: BroomieConfig,
    pub profile: PlatformProfile,
    pub paths: StandardPaths,
    pub runtime_info: BackendRuntimeInfo,

    pub search_active: bool,
    pub search_input: Input,
    pub throbber_state: ThrobberState,
    pub is_busy: bool,
    pub busy_label: Option<String>,
    pub status_banner: Option<StatusBanner>,

    pub confirm_modal: Option<ConfirmModal>,
    pub pending_confirm_elevated_permanent: bool,
    pub basket_risk_review: Option<BasketRiskReviewState>,
    pub running_apps_modal: Option<RunningAppsBlockerModal>,
    pub pending_blocker_clean: Option<(Vec<CleanItem>, DeletionMode)>,
    pub active_undo_banner: Option<TrashUndoBanner>,
    pub pending_quick_undo: bool,
    pub pending_quick_undo_restore_ids: Option<Vec<String>>,
    pub prompt_modal: Option<PromptModal>,
    pub uninstall_review: Option<UninstallReviewState>,
    pub uninstall_remnants_only: bool,
    pub uninstall_keep_data: bool,
    pub elevation_modal: Option<ElevationModal>,
    pub command_palette: Option<CommandPaletteState>,
    pub show_help: bool,
    pub help_scroll: u16,
    pub help_max_scroll: Option<u16>,

    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub predictive_smart_reports: Vec<SmartPredictiveReport>,
    pub predictive_smart_trends: Vec<SmartTrendDelta>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub monitor_subview: MonitorSubView,
    pub monitor_one_shot_smart_at: Option<std::time::Instant>,
    pub monitor_one_shot_boot_at: Option<std::time::Instant>,
    pub monitor_one_shot_forecast_at: Option<std::time::Instant>,
    pub monitor_one_shot_pools_at: Option<std::time::Instant>,
    pub process_bandwidth: Option<ProcessBandwidthSnapshot>,
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    pub boot_profile: Option<BootProfileReport>,
    pub boot_profile_deltas: Vec<BootServiceDelta>,
    pub sleep_blockers: Vec<SleepBlockerEntry>,
    pub sleep_blockers_loaded: bool,
    pub socket_inspection: Option<Box<SocketInspectionSnapshot>>,
    pub monitor_network_ports_view: bool,
    pub monitor_socket_state_filter: u8,
    pub listening_ports_selected: usize,
    pub listening_ports_table_state: TableState,
    pub pinned_pids: BTreeSet<u32>,
    pub pinned_process_names: BTreeSet<String>,
    pub monitor_process_pinned_only: bool,
    pub automation_timeline: VecDeque<AutomationEvent>,
    pub bandwidth_selected: usize,
    pub monitor_bandwidth_table_state: TableState,
    pub cpu_history: VecDeque<u64>,
    pub mem_history: VecDeque<u64>,
    pub net_rx_history: VecDeque<u64>,
    pub net_tx_history: VecDeque<u64>,
    pub disk_read_history: VecDeque<u64>,
    pub disk_write_history: VecDeque<u64>,
    pub gpu_history: VecDeque<u64>,
    pub cpu_temp_history: VecDeque<u64>,
    pub gpu_temp_history: VecDeque<u64>,
    pub monitor_paused: bool,
    pub monitor_window: MonitorTimeWindow,
    pub monitor_cadence: MonitorRefreshCadence,
    pub process_sort_dir: SortDirection,
    pub process_view_mode: ProcessViewMode,
    pub process_quick_filter: ProcessQuickFilter,
    pub collapsed_process_pids: HashSet<u32>,
    pub process_inspector_open: bool,
    pub selected_process_pid: Option<u32>,
    pub selected_process_detail: Option<ProcessDetailSnapshot>,
    pub selected_process_cpu_history: VecDeque<u64>,
    pub selected_process_ram_history: VecDeque<u64>,
    pub last_monitor_snapshot_export: Option<(PathBuf, MonitorExportFormat, u64)>,
    pub named_monitor_preset: Option<MonitorPreset>,
    pub monitor_selected: usize,
    pub monitor_table_state: TableState,
    // v0.13.0 Monitor state
    pub monitor_preset_mode: bool,
    pub active_monitor_preset: u8,
    pub monitor_app_groups_mode: bool,
    pub monitor_include_bg_services: bool,
    pub aggregated_apps: Vec<AggregatedAppGroup>,
    pub aggregated_apps_selected: usize,
    pub monitor_apps_table_state: TableState,
    pub network_timeline: Option<NetworkTimelineReport>,
    pub network_timeline_hours: i64,
    pub network_timeline_scrub_idx: usize,
    pub network_timeline_list_state: ListState,
    pub network_anomalies: Vec<NetworkAnomalyAlert>,
    pub network_anomaly_selected: usize,
    pub network_anomaly_list_state: ListState,
    pub network_anomaly_focused: bool,
    pub network_anomaly_body_area: Rect,
    pub last_pcap_export: Option<(PathBuf, usize, u64)>,
    pub last_pcap_inspect: Option<PcapInspectReport>,
    pub network_context: Option<Box<NetworkContextSnapshot>>,
    pub otlp_last_push: Option<OtlpPushReport>,
    pub alert_sink_tests: Option<(Vec<AlertSinkTestStatus>, DateTime<Utc>)>,
    pub trigger_rules: Vec<TriggerRuleRecord>,
    pub trigger_rule_selected: usize,
    pub trigger_rules_list_state: ListState,
    pub trigger_alerts: Vec<TriggerAlertEvent>,
    pub app_sleep_states: Vec<AppSleepStateRecord>,
    pub app_sleep_selected: usize,
    pub app_sleep_list_state: ListState,
    pub last_probalance_report: Option<ProBalancePassReport>,
    pub file_lock_report: Option<FileLockReport>,
    pub file_lock_selected: usize,
    pub file_lock_list_state: ListState,
    pub triggers_locks_focus: u8,
    pub sleep_body_area: Rect,
    pub locks_body_area: Rect,
    pub last_explanation: Option<PlainEnglishExplanation>,
    pub last_explainer_request: Option<(ExplainerKind, String, Option<String>)>,
    pub explainer_cache: HashMap<(ExplainerKind, String), PlainEnglishExplanation>,
    pub(crate) explainer_cache_order: VecDeque<(ExplainerKind, String)>,
    pub pending_locksmith_command: Option<CoreCommand>,
    pub locksmith_retry_command: Option<CoreCommand>,
    pub locksmith_retry_in_progress: bool,

    pub agents_subview: AgentsSubView,
    pub agents: Option<AgentTreeSnapshot>,
    pub agent_selected: usize,
    pub agent_tree_state: TreeState<u32>,
    pub(in crate::app) seen_agent_paths: HashSet<Vec<u32>>,
    pub last_reap_report: Option<ReapReport>,
    pub agents_catalog_open: bool,
    pub agents_catalog_selected: usize,
    pub agents_catalog_list_state: ListState,
    pub agent_usage: Option<AgentUsageReport>,
    pub agent_usage_selected: usize,
    pub agent_usage_list_state: ListState,
    pub mcp_security: Option<McpSecurityReport>,
    pub mcp_probe_live_schemas: bool,
    pub mcp_sec_selected: usize,
    pub mcp_sec_list_state: ListState,
    pub last_mcp_migration: Option<McpSecretMigrationResult>,
    pub mcp_firewall: Option<McpFirewallReport>,
    pub firewall_selected: usize,
    pub firewall_list_state: ListState,
    pub flight_firewall_focused: bool,
    pub flight_firewall_body_area: Rect,
    pub flight_sessions: Vec<AgentFlightSessionSummary>,
    pub flight_selected: usize,
    pub flight_list_state: ListState,
    pub flight_terminate_on_rewind: bool,
    pub last_flight_rewind: Option<FlightRewindReport>,
    pub signed_proposals: Vec<SignedCleanupProposal>,
    pub proposal_selected: usize,
    pub proposal_list_state: ListState,
    pub last_proposal_inspection: Option<VerifiedProposalInspection>,
    pub last_worktree_reflink: Option<WorktreeReflinkReport>,
    pub causal_forensics: Option<CausalForensicsGraph>,
    pub causal_spike_selected: usize,
    pub causal_window_hours: i64,
    pub helper_status: Option<HelperServiceStatus>,

    pub scan_summary: Option<ScanSummary>,
    pub external_volume_root: Option<PathBuf>,
    pub external_volume_items: Vec<CleanItem>,
    pub external_volume_total_bytes: u64,
    pub external_volume_selected_ids: HashSet<String>,
    pub external_volume_selected: usize,
    pub external_volume_list_state: ListState,
    pub cleaner_subview: CleanerSubView,
    pub cleaner_category_filter: CleanerCategoryFilter,
    pub cleaner_sort_by: CleanupSortBy,
    pub cleaner_sort_desc: bool,
    pub os_trace_sort_by: CleanupSortBy,
    pub os_trace_sort_desc: bool,
    pub domain_filter_mode: DomainFilterMode,
    pub domain_sort_by: DomainSortBy,
    pub domain_sort_desc: bool,
    pub cloud_sort_by: CloudSortBy,
    pub cloud_sort_desc: bool,
    pub external_sort_by: CleanupSortBy,
    pub external_sort_desc: bool,
    pub cleaner_deletion_mode: DeletionMode,
    pub dev_deletion_mode: DeletionMode,
    pub git_worktree_deletion_mode: DeletionMode,
    pub cleaner_idle_days_override: Option<u64>,
    pub include_recent_projects: bool,
    pub cargo_sweep_option: CargoSweepOption,
    pub last_clean_report_path: Option<PathBuf>,
    pub last_cleanup_plan_path: Option<PathBuf>,
    pub last_plan_verification: Option<String>,
    pub dev_subview: DevSubView,
    pub dev_ecosystem_filter: Option<DevEcosystem>,
    pub docker_runtime_filter: Option<String>,
    pub dev_sort_by: DevSortBy,
    pub dev_sort_desc: bool,
    pub agent_storage_age_filter: AgentStorageAgeFilter,
    pub agent_storage_sort_by: AgentStorageSortBy,
    pub agent_storage_sort_desc: bool,
    pub selected_worktree_ids: BTreeSet<String>,
    pub ai_models: Option<AiModelInventory>,
    pub agent_storage: Option<AgentStorageReport>,
    pub git_hygiene: Option<GitHygieneReport>,
    pub dev_infra: Option<DevInfraInventory>,
    pub persistence_audit: Option<PersistenceAuditReport>,
    pub persistence_hide_verified_os: bool,
    pub last_vt_verdict: Option<VirusTotalHashVerdict>,
    pub secret_hygiene: Option<SecretHygieneReport>,
    pub privacy_permissions: Option<PrivacyPermissionsReport>,
    pub os_traces: Vec<OsTraceEntry>,
    pub last_metadata_report: Option<FileMetadataReport>,
    pub last_metadata_scrub_results: Vec<MetadataScrubResult>,
    pub last_cleanup_plan: Option<CleanupPlan>,
    pub last_volume_sanitization: Option<VolumeSanitizationProfile>,
    pub last_ssh_perm_fix: Option<SshPermFixSummary>,
    pub cloud_storage: Option<CloudStorageSummary>,
    pub browser_domains: Vec<DomainStorageEntry>,
    pub browser_extensions: Vec<BrowserExtensionInfo>,
    pub smart_care_report: Option<SmartCareReport>,
    pub last_smart_care_result: Option<SmartCareApplyResult>,
    pub selected_item_ids: HashSet<String>,
    pub cleaner_selected: usize,
    pub cleaner_row_map: Vec<Option<usize>>,
    pub os_trace_selected: usize,
    pub selected_os_trace_ids: HashSet<String>,
    pub domain_selected: usize,
    pub selected_domain_names: HashSet<String>,
    pub cloud_selected: usize,
    pub dev_selected: usize,
    pub dev_row_map: Vec<Option<usize>>,
    pub docker_selected: usize,
    pub docker_row_map: Vec<Option<usize>>,
    pub ai_model_selected: usize,
    pub agent_storage_selected: usize,
    pub selected_agent_storage_ids: HashSet<String>,
    pub git_hygiene_selected: usize,
    pub dev_infra_selected: usize,
    pub persistence_selected: usize,
    pub secret_selected: usize,
    pub privacy_selected: usize,
    pub last_clean_summary: Option<CleanSummary>,
    pub post_clean_trash_pending_bytes: u64,

    pub disk_root: PathBuf,
    pub disk_tree: Option<DiskTreeNode>,
    pub disk_tree_version: u64,
    pub disk_scanned_root: Option<PathBuf>,
    pub disk_rescan_needed: bool,
    pub(in crate::app) disk_drill_scanning_path: Option<PathBuf>,
    pub(in crate::app) disk_drill_scanned_paths: HashSet<PathBuf>,
    pub large_files_scanned_root: Option<PathBuf>,
    pub(in crate::app) pending_large_files_root: Option<PathBuf>,
    pub(in crate::app) preserve_disk_breadcrumb_on_next_scan: bool,
    pub(in crate::app) pending_basket_clean_refresh: bool,
    pub pending_large_files_clean: bool,
    pub basket_refresh_needed: bool,
    pub apps_reload_needed: bool,
    pub trash_reload_needed: bool,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub disk_breadcrumb: Vec<String>,
    pub disk_breadcrumb_areas: Vec<(usize, Rect)>,
    pub disk_selected: usize,
    pub disk_basket_selected: usize,
    pub disk_insights_selected: usize,
    pub disk_subview: DiskSubView,
    pub disk_view_mode: SpaceLensViewMode,
    pub disk_bar_mode: bool,
    pub disk_color_mode: DiskColorMode,
    pub disk_size_basis: DiskSizeBasis,
    pub disk_scan_extras: Option<DiskTreeScanExtras>,
    pub volume_space_breakdown: Option<VolumeSpaceBreakdown>,
    pub collector_basket: CollectorBasket,
    pub large_files: Vec<LargeFileEntry>,
    pub large_threshold_idx: usize,
    pub large_age_filter: LargeAgeFilter,
    pub large_include_cloud_placeholders: bool,
    pub large_category_filter: Option<LargeFileCategory>,
    pub large_sort_by: LargeSortBy,
    pub large_sort_desc: bool,
    pub selected_large_paths: HashSet<PathBuf>,
    pub mounted_volumes: Vec<MountedVolumeInfo>,
    pub disk_include_readonly_mounts: bool,
    pub disk_volume_idx: usize,
    pub btrfs_compsize_report: Option<BtrfsCompsizeReport>,
    pub duplicates: Option<DuplicateReport>,
    pub hygiene: Option<HygieneScanReport>,
    pub broken_files: Option<BrokenFilesReport>,
    pub selected_broken_paths: HashSet<PathBuf>,
    pub broken_selected: usize,
    pub expanded_dupe_groups: HashSet<String>,
    pub selected_dupe_paths: HashSet<PathBuf>,
    pub selected_hygiene_paths: HashSet<PathBuf>,
    pub hygiene_selected: usize,
    pub media_duplicates: Option<MediaDuplicateReport>,
    pub media_dupe_mode: bool,
    pub media_hamming_distance: u32,
    pub media_include_video: bool,
    pub media_selected: BTreeSet<PathBuf>,
    pub media_cursor: usize,
    pub media_select_strategy: SmartSelectStrategy,
    pub media_page: usize,
    pub collapsed_media_groups: HashSet<String>,
    pub last_zero_loss_dedupe: Option<ZeroLossDedupeReport>,
    pub disk_snapshots: Vec<DiskSnapshotSummary>,
    pub disk_snapshot_diff: Option<DiskSnapshotDiff>,
    pub disk_snapshot_selected: usize,
    pub last_disk_snapshot_export: Option<(PathBuf, u64)>,

    pub junk_report: Option<JunkReport>,
    pub audit_logs: Vec<AuditRecord>,
    pub audit_mode_filter: AuditModeFilter,
    pub audit_outcome_filter: AuditOutcomeFilter,
    pub radar_timer: Option<TimerStatus>,
    pub radar_subview: RadarSubView,
    pub radar_selected: usize,

    pub installed_apps: Vec<InstalledApp>,
    pub apps_sort_by: AppSortBy,
    pub apps_sort_desc: bool,
    pub app_remnants: Vec<AppRemnant>,
    pub orphaned_app_data: Vec<OrphanedAppEntry>,
    pub selected_orphan_ids: HashSet<String>,
    pub orphan_confidence_filter: OrphanConfidenceFilter,
    pub orphan_sort_by: OrphanSortBy,
    pub orphan_sort_desc: bool,
    pub orphan_selected: usize,
    pub extension_filter: ExtensionFilter,
    pub extension_selected: usize,
    pub outdated_report: Option<OutdatedReport>,
    pub universal_upgrade_plan: Option<UpgradePlan>,
    pub universal_upgrade_result: Option<UniversalUpgradeApplyResult>,
    pub upgrade_manager_filter: UpgradeManagerFilter,
    pub upgrade_dry_run: bool,
    pub machine_bundle: Option<MachineBundle>,
    pub machine_bundle_saved_path: Option<PathBuf>,
    pub machine_bundle_diff: Option<MachineBundleDiff>,
    pub hygiene_profile_selected: usize,
    pub hygiene_category_selected: usize,
    pub schedules_focus_right: bool,
    pub schedules_left_row: usize,
    pub schedules_right_row: usize,
    pub hygiene_timer_statuses: HashMap<String, TimerStatus>,
    pub hygiene_last_runs: HashMap<String, String>,
    pub dev_sweep_steps: Vec<broomie_core::DevCacheSweepStepInfo>,
    pub(in crate::app) dev_sweep_refresh_needed: Option<u64>,
    pub last_hygiene_summary: Option<(String, CleanSummary)>,
    pub touchid_status: Option<TouchIdStatus>,
    pub last_touchid_detail: Option<String>,
    pub slim_candidates: Vec<SlimCandidate>,
    pub slim_root: Option<PathBuf>,
    pub slim_selected_paths: HashSet<PathBuf>,
    pub slim_selected: usize,
    pub last_slim_outcomes: Vec<SlimExecutionOutcome>,
    pub system_permissions: SystemPermissionsSnapshot,
    pub permissions_selected: usize,
    pub signing_stabilizing: bool,
    pub last_signing_report: Option<StabilizeSigningReport>,
    pub daemon_status_info: Option<DaemonStatusInfo>,
    pub daemon_background_jobs: Vec<BackgroundJobInfo>,
    pub daemon_job_selected: usize,
    pub sentinel_status: Option<SentinelStatus>,
    pub sentinel_events: Vec<SentinelEventRecord>,
    pub auto_start_status: Option<AutoStartStatus>,
    pub last_uninstall_refs: Option<(String, Vec<ConfigReference>, Option<String>)>,
    pub startup_entries: Vec<StartupEntry>,
    pub optimizations: Option<OptimizationReport>,
    pub tools_subview: ToolsSubView,
    pub last_apps_subview: ToolsSubView,
    pub last_optimize_subview: ToolsSubView,
    pub tools_selected: usize,
    pub tools_apps_selected: usize,
    pub tools_startup_selected: usize,
    pub tools_optimize_selected: usize,
    pub tools_upgrades_selected: usize,
    pub settings_selected: usize,
    pub settings_expanded_groups: [bool; 4],

    pub show_logs_jobs_overlay: bool,
    pub logs_jobs_tab: LogsJobsOverlayTab,
    pub logs_jobs_tab_areas: Vec<(LogsJobsOverlayTab, Rect)>,
    pub overlay_jobs_table_state: TableState,
    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: LogFilter,
    pub log_session_filter: LogSessionFilter,
    pub logs_cleared_after: Option<DateTime<Utc>>,
    pub last_saved_diagnostic_report_path: Option<PathBuf>,
    pub logs_selected: usize,
    pub unread_error_count: usize,
    pub update_check: Option<UpdateCheckResult>,
    pub update_install_target: UpdateInstallTarget,
    pub last_update_apply: Option<UpdateApplyResult>,
    pub update_notified: bool,
    pub update_cooldown_notice: bool,
    pub update_force_after_check: bool,
    pub update_modal_pending: bool,
    pub dismissed_update_version: Option<String>,
    pub update_silent_auto_check: bool,
    pub auto_restart_after_update: bool,
    pub pending_restart_after_update: Option<UpdateApplyResult>,
    pub show_llm_overlay: bool,
    pub llm_overlay_selected: usize,
    pub llm_overlay_preset_picker: bool,
    pub llm_overlay_preset_selected: usize,
    pub llm_overlay_models_picker: bool,
    pub llm_overlay_model_selected: usize,
    pub llm_fetched_models: Vec<LlmModelDescriptor>,
    pub llm_last_probe: Option<(String, LlmProbeResult)>,
    pub llm_keychain_presence: BTreeMap<String, bool>,
    pub show_policy_envelope_overlay: bool,
    pub policy_envelopes: Option<broomie_core::PolicyEnvelopeListReport>,
    pub last_policy_envelope_eval: Option<broomie_core::PolicyEnvelopeEvalReport>,
    pub policy_envelope_selected: usize,
    pub audit_snapshot_refs: BTreeMap<i64, SnapshotRef>,
    pub audit_chain_verification: Option<AuditChainVerificationReport>,
    pub backup_health: Option<Box<BackupHealthReport>>,
    pub ai_models_vram: Option<Box<AiModelsVramReport>>,
    pub last_ai_dedupe_report: Option<AiModelReflinkDedupeReport>,
    pub agent_quotas: Option<Box<AgentQuotaReport>>,
    pub show_first_run_hint: bool,
    pub(crate) first_run_hint_dismissed: bool,
    pub first_run_banner_area: Rect,
    pub toasts: Vec<ToastNotification>,
    pub toast_areas: Vec<(u64, Rect)>,

    pub active_tasks: Vec<ActiveTuiTask>,
    pub last_completed_job: Option<CompletedTuiJobNotice>,
    pub bottom_progress_area: Rect,
    pub(in crate::app) next_task_order: u64,

    pub tab_bar_areas: Vec<(TabId, Rect)>,
    pub brand_area: Rect,
    pub logs_rail_area: Rect,
    pub recovery_unlock_power_area: Rect,
    pub subview_bar_areas: Vec<(usize, Rect)>,
    pub radar_subview_bar_areas: Vec<(usize, Rect)>,
    pub logs_action_areas: Vec<(Action, Rect)>,
    pub view_action_areas: Vec<(Action, Rect)>,
    pub list_body_area: Rect,
    pub inspector_area: Rect,
    pub content_area: Rect,
    pub modal_popup_area: Rect,
    pub modal_list_area: Rect,
    pub modal_action_areas: Vec<(Action, Rect)>,

    pub cleaner_list_state: ListState,
    pub cleaner_os_traces_list_state: ListState,
    pub cleaner_domains_list_state: ListState,
    pub cleaner_cloud_list_state: ListState,
    pub dev_table_state: TableState,
    pub dev_list_state: ListState,
    pub dev_docker_list_state: ListState,
    pub dev_ai_models_list_state: ListState,
    pub dev_agent_storage_list_state: ListState,
    pub dev_git_hygiene_list_state: ListState,
    pub dev_infra_list_state: ListState,
    pub disk_tree_table_state: TableState,
    pub disk_flat_table_state: TableState,
    pub disk_bar_list_state: ListState,
    pub disk_large_table_state: TableState,
    pub disk_dupes_list_state: ListState,
    pub disk_media_dupes_list_state: ListState,
    pub disk_basket_list_state: ListState,
    pub disk_insights_list_state: ListState,
    pub hygiene_list_state: ListState,
    pub hygiene_body_area: Rect,
    pub hygiene_row_map: Vec<usize>,
    pub radar_writers_table_state: TableState,
    pub radar_growth_table_state: TableState,
    pub radar_audit_table_state: TableState,
    pub radar_sentinel_table_state: TableState,
    pub tools_apps_table_state: TableState,
    pub tools_startup_table_state: TableState,
    pub tools_optimize_list_state: ListState,
    pub tools_persistence_table_state: TableState,
    pub tools_secrets_table_state: TableState,
    pub tools_privacy_table_state: TableState,
    pub tools_settings_list_state: ListState,
    pub tools_upgrades_table_state: TableState,
    pub logs_table_state: TableState,
    pub palette_list_state: ListState,

    pub recovery_subview: RecoverySubView,
    pub recovery_undo_sessions: Vec<AuditUndoSession>,
    pub recovery_trash_items: Vec<TrashItem>,
    pub recovery_trash_permission_notices: Vec<TrashPermissionNotice>,
    pub recovery_trash_scanned: bool,
    pub empty_trash_confirm: EmptyTrashConfirmState,
    pub docker_volume_confirm: Option<DockerVolumeConfirmState>,
    pub recovery_last_empty_trash: Option<EmptyTrashSummary>,
    pub recovery_trash_selected: usize,
    pub recovery_selected_trash_ids: HashSet<String>,
    pub recovery_snapshots: Vec<SnapshotInfo>,
    pub recovery_snapshot_selected: usize,
    pub recovery_snapshot_browsing: Option<String>,
    pub recovery_snapshot_rel_path: PathBuf,
    pub recovery_snapshot_entries: Vec<SnapshotEntry>,
    pub recovery_snapshot_entry_selected: usize,
    pub recovery_selected_snapshot_paths: BTreeSet<PathBuf>,
    pub recovery_restore_dest: PathBuf,
    pub recovery_drives: Vec<DriveEntry>,
    pub recovery_drive_selected: usize,
    pub recovery_inspection: Option<DriveInspection>,
    pub recovery_allow_failing_drive: bool,
    pub recovery_blocked_drive_reason: Option<(PathBuf, String)>,
    pub recovery_scan_mode: ScanMode,
    pub recovery_scan_session_id: Option<String>,
    pub recovery_scan_source_path: Option<PathBuf>,
    pub recovery_scan_progress: Option<RecoveryScanProgress>,
    pub recovery_scan_summary: Option<RecoveryScanSummary>,
    pub recovery_candidates: Vec<RecoveryCandidate>,
    pub(in crate::app) recovery_candidate_index: HashMap<u64, usize>,
    pub recovery_virtual_tree: Vec<VirtualTreeNode>,
    pub recovery_candidate_selected: usize,
    pub recovery_selected_candidate_ids: BTreeSet<u64>,
    pub recovery_view_tree_mode: bool,
    pub recovery_preview: Option<PreviewPayload>,
    pub recovery_dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub recovery_export_dest: PathBuf,
    pub recovery_pending_export: bool,
    pub recovery_last_export: Option<RecoveryExportSummary>,
    pub recovery_sessions: Vec<RecoverySessionSummary>,
    pub recovery_session_selected: usize,
    pub recovery_image_progress: Option<DiskImageProgress>,
    pub recovery_image_summary: Option<DiskImageSummary>,
    pub ddrescue_progress: Option<DdrescueProgress>,
    pub ddrescue_summary: Option<DdrescueSummary>,
    pub lost_partitions: Option<LostPartitionReport>,
    pub lost_partition_selected: usize,
    pub recovery_partitions_table_state: TableState,
    pub recovery_source_hex: Option<(PathBuf, u64, Vec<u8>)>,
    pub recovery_hex_offset: u64,
    pub recovery_categories: ScanCategories,
    pub recovery_recoverability_filter: RecoverabilityFilter,
    pub recovery_conflict_policy: ConflictPolicy,
    pub recovery_dry_run: bool,
    pub ddrescue_max_retries: u32,
    pub ddrescue_block_size: Option<u64>,
    pub ddrescue_skip_size: Option<u64>,
    pub mp4_repair_dry_run: bool,
    pub recovery_table_state: TableState,
    pub recovery_list_state: ListState,
    pub recovery_vault_list_state: ListState,
    pub tools_orphans_table_state: TableState,
    pub tools_extensions_table_state: TableState,
    pub tools_permissions_list_state: ListState,

    // v0.6.0 state
    pub install_baseline: Option<InstallSnapshot>,
    pub last_install_diff: Option<InstallDiffReport>,
    pub install_traces: Vec<InstallTraceRecord>,
    pub install_trace_selected: usize,
    pub vault_entries: Vec<VaultEntryRecord>,
    pub vault_selected: usize,
    pub last_vault_protect: Option<VaultProtectOutcome>,
    pub last_vault_restore: Option<VaultRestoreOutcome>,
    pub last_vault_prune: Option<VaultPruneSummary>,
    pub last_mp4_repair: Option<Mp4RepairReport>,
    pub space_analytics: Option<SpaceReclaimedAnalytics>,
    pub smart_care_context: Option<SmartCareContextEvaluation>,
    pub last_cleanerml_import: Option<CleanerMlImportReport>,
    pub last_community_rule_install: Option<(PathBuf, String, Vec<String>, bool)>,
    pub package_ownership: Option<PackageOwnershipReport>,

    // v0.13.0 Cleaner / Tools / Recovery state
    pub last_emitted_script_path: Option<PathBuf>,
    pub last_winapp2_import: Option<Winapp2ImportReport>,
    pub pending_winapp2_import_path: Option<PathBuf>,
    pub last_wipe_free_report: Option<WipeFreeSpaceReport>,
    pub last_git_optimize: Option<broomie_core::cleaners::GitOptimizeSummary>,
    pub last_bundle_verify: Option<(PathBuf, MachineBundleDiff)>,
    pub pending_verify_bundle_path: Option<PathBuf>,
    pub dataset_selected_idx: usize,
    pub recovery_virtual_tree_expanded: HashSet<String>,
    pub filename_sanitize_report: Option<FilenameSanitizeReport>,
    pub last_filename_sanitize_apply: Option<FilenameSanitizeApplyResult>,
    pub media_elf_hygiene: Option<MediaElfHygieneReport>,
    pub pup_scan_report: Option<PupScanReport>,
    pub batch_uninstall_queue: Vec<BatchUninstallItem>,
    pub last_batch_uninstall: Option<BatchUninstallReport>,
    pub last_picked_window: Option<PickedWindowTarget>,
    pub quarantine_entries: Vec<QuarantineEntryRecord>,
    pub quarantine_selected: usize,
    pub recovery_quarantine_list_state: ListState,
    pub last_quarantine_restore: Option<QuarantineRestoreOutcome>,
    pub dataset_statuses: Vec<DatasetStatusEntry>,

    // v0.14.0 Recovery Stage A/B/C & Homelab state
    pub unlocked_volume_session_id: Option<String>,
    pub unlocked_volume_info: Option<UnlockVolumeInfo>,
    pub ddrescue_use_domain_map: bool,
    pub ddrescue_allocated_only: bool,
    pub ddrescue_domain_mapfile_path: Option<PathBuf>,
    pub ddrescue_domain_map_summary: Option<(PathBuf, usize, u64, u64)>,
    pub ddrescue_fill_marker: String,
    pub ddrescue_last_fill_report: Option<FillModeReport>,
    pub ddrescue_bad_sector_impact: Vec<FileCorruptionReport>,
    pub mp4_mdat_strategy: MdatStrategy,
    pub macb_timeline: Option<(MacbTimelineReport, String)>,
    pub keyword_search_report: Option<KeywordSearchReport>,
    pub keyword_search_regex: bool,
    pub keyword_search_case_insensitive: bool,
    pub nsrl_skip_known_good: bool,
    pub nsrl_filter_report: Option<NsrlFilterReport>,
    pub snapper_config_name: String,
    pub snapper_pre_id: u64,
    pub snapper_post_id: u64,
    pub snapper_diff: Option<SnapperDiffReport>,
    pub snapper_rollback_result: Option<SnapperRollbackResult>,
    pub external_carving_rules_count: usize,
    pub smart_stories: Vec<SmartStoryReport>,
    pub ssd_benchmark_report: Option<SsdTrimAndBenchmarkReport>,
    pub smart_transition_alerts: Vec<(String, SmartHealthGrade, SmartHealthGrade, Vec<String>)>,
    pub last_rma_bundle: Option<(PathBuf, usize)>,
    pub evacuation_plan: Option<EmergencyEvacuationPlan>,
    pub evacuation_summary: Option<EmergencyEvacuationSummary>,
    pub acr_stitch_report: Option<AcrStitchReport>,
    pub acr_include_lrv: bool,
    pub virtual_raid_session_id: Option<String>,
    pub virtual_raid_inspection: Option<VirtualRaidInspection>,
    pub remote_ssh_report: Option<RemoteSshScanReport>,
    pub remote_upgrade_plan: Option<RemoteUpgradePlan>,
    pub remote_upgrade_report: Option<RemoteUpgradeReport>,
    pub ecmp_report: Option<EcmpTracerouteReport>,
    pub prometheus_metrics_preview: Option<String>,
    pub disk_forecast: Option<DiskForecastReport>,
    pub pool_health: Option<PoolHealthReport>,
    pub nix_gc_roots: Option<NixGcRootPinReport>,
    pub fleet_status: Option<FleetStatusReport>,
    pub fleet_proposals: Option<FleetProposalsReport>,

    pub(in crate::app) busy_ops: HashSet<BusyOp>,
    pub(in crate::app) cleaner_scanned: bool,
    pub(in crate::app) dev_scanned: bool,
    pub(in crate::app) logs_loaded: bool,
    pub backend_read_only: bool,
    pub(in crate::app) pending_clean_safe_after_scan: bool,
    pub(in crate::app) pending_smart_care_after_scan: bool,
    pub(in crate::app) sentinel_toggle_pending: bool,
    pub(in crate::app) auto_start_toggle_pending: bool,
    pub(in crate::app) update_manual_recheck: bool,
    pub passwordless_elevation_active: bool,
    pub passwordless_probe_gen: u64,
    pub pending_passwordless_fallback: Option<ElevationModal>,
    pub(crate) session_elevation_password: Option<ElevationPassword>,
    pub(crate) pending_elevation_password: Option<ElevationPassword>,
    pub pending_cached_elevation_fallback: Option<ElevationModal>,
    pub(in crate::app) next_toast_id: u64,
    pub selection_dirty: bool,
    pub selection_dirty_tabs: [bool; 14],
    pub(crate) logs_selection_dirty: bool,
    pub selection_clamp_runs: u64,
    pub(crate) cached_rail_totals: std::cell::Cell<Option<RailTotalsCache>>,
    pub(crate) cached_cleaner_order: std::cell::RefCell<Option<std::sync::Arc<CleanerOrderCache>>>,
    pub(crate) cleaner_row_map_gen: u64,
    pub(crate) space_lens_cache: std::cell::RefCell<disk::SpaceLensAnalyticsCache>,
    pub(crate) cached_supported_agents: std::cell::RefCell<Option<agents::SupportedAgentsCache>>,
    pub(crate) cached_agent_tree_items: std::cell::RefCell<Option<agents::AgentTreeItemsCache>>,
}

type RailTotalsCache = (
    usize,
    u64,
    CleanerCategoryFilter,
    Option<DevEcosystem>,
    u64,
    u64,
);

#[derive(Debug, Clone)]
pub(crate) struct CleanerOrderCache {
    pub ptr: usize,
    pub len: usize,
    pub total_bytes: u64,
    pub first_size: u64,
    pub last_size: u64,
    pub filter: CleanerCategoryFilter,
    pub sort_by: CleanupSortBy,
    pub sort_desc: bool,
    pub epoch: u64,
    pub indices: Vec<usize>,
    pub max_size: u64,
    pub cat_total_count: usize,
    pub show_cat_tag: bool,
    pub row_map: Vec<Option<usize>>,
    pub item_to_row: Vec<usize>,
    pub cat_headers: Vec<(usize, CleanerCategory, usize, u64)>,
    pub id_to_raw_idx: HashMap<String, usize>,
}

pub fn clamp_index(idx: usize, len: usize) -> usize {
    if len == 0 { 0 } else { idx.min(len - 1) }
}

pub(in crate::app) fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

pub(in crate::app) fn shift_index(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let cur = cur.min(len - 1);
    if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs())
    } else {
        (cur.saturating_add(delta as usize)).min(len - 1)
    }
}

pub(in crate::app) fn shift_wrap(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let m = len as isize;
    (((cur as isize + delta) % m) + m) as usize % len
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.clear_session_elevation_password();
        self.clear_pending_passwordless_fallback();
        if let Some(modal) = &mut self.elevation_modal {
            modal.password.zeroize();
        }
    }
}

impl AppState {
    /// Initializes [`AppState`] from detected platform profile, config, paths, and optional initial tab.
    pub fn new(
        profile: PlatformProfile,
        config: BroomieConfig,
        paths: StandardPaths,
        initial_tab: Option<TabId>,
    ) -> Self {
        let recovery_restore_dest = paths.home.join("broomie-recovered");
        let recovery_export_dest = std::env::temp_dir().join("broomie-recovery-export");
        let exe_path = std::env::current_exe().unwrap_or_default();
        let update_install_target = detect_update_install_target(&exe_path, &profile);
        let disk_root = paths.home.clone();
        let system_permissions =
            SystemPermissionsSnapshot::baseline_for_profile(&profile, None, config.lang);
        let logs_cleared_after = load_logs_cleared_after(&paths);
        let tui_prefs = crate::export::load_tui_prefs(&paths.config_dir);
        let has_prior_config = paths.broomie_config_path().exists();
        let show_first_run_hint = !has_prior_config && !tui_prefs.first_run_hint_dismissed;
        Self {
            active_tab: initial_tab.unwrap_or(TabId::Dashboard),
            theme_kind: config.theme,
            no_color: crate::theme::is_no_color_enabled(),
            reduced_motion: tui_prefs.reduced_motion,
            language: config.lang,
            icon_set: config.icon_set,
            focus_pane: FocusPane::Master,
            inspector_scroll: 0,
            inspector_max_scroll: None,
            config_dirty: false,
            last_layout_tier: LayoutTier::Compact,
            last_terminal_width: 80,
            process_sort: ProcessSort::Cpu,
            dashboard_action_selected: 0,
            dashboard_action_areas: Vec::new(),
            config,
            profile,
            paths,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::build_id().to_string(),
            },
            search_active: false,
            search_input: Input::default(),
            throbber_state: ThrobberState::default(),
            is_busy: false,
            busy_label: None,
            status_banner: None,
            confirm_modal: None,
            pending_confirm_elevated_permanent: false,
            basket_risk_review: None,
            running_apps_modal: None,
            pending_blocker_clean: None,
            active_undo_banner: None,
            pending_quick_undo: false,
            pending_quick_undo_restore_ids: None,
            prompt_modal: None,
            uninstall_review: None,
            uninstall_remnants_only: true,
            uninstall_keep_data: false,
            elevation_modal: None,
            command_palette: None,
            show_help: false,
            help_scroll: 0,
            help_max_scroll: None,
            resources: None,
            hardware_health: None,
            predictive_smart_reports: Vec::new(),
            predictive_smart_trends: Vec::new(),
            process_network: Vec::new(),
            monitor_subview: MonitorSubView::Overview,
            monitor_one_shot_smart_at: None,
            monitor_one_shot_boot_at: None,
            monitor_one_shot_forecast_at: None,
            monitor_one_shot_pools_at: None,
            process_bandwidth: None,
            deep_sensors: None,
            boot_profile: None,
            boot_profile_deltas: Vec::new(),
            sleep_blockers: Vec::new(),
            sleep_blockers_loaded: false,
            socket_inspection: None,
            monitor_network_ports_view: false,
            monitor_socket_state_filter: 0,
            listening_ports_selected: 0,
            listening_ports_table_state: TableState::default(),
            pinned_pids: BTreeSet::new(),
            pinned_process_names: BTreeSet::new(),
            monitor_process_pinned_only: false,
            automation_timeline: VecDeque::with_capacity(MAX_AUTOMATION_TIMELINE_LEN),
            bandwidth_selected: 0,
            monitor_bandwidth_table_state: TableState::default(),
            cpu_history: VecDeque::new(),
            mem_history: VecDeque::new(),
            net_rx_history: VecDeque::new(),
            net_tx_history: VecDeque::new(),
            disk_read_history: VecDeque::new(),
            disk_write_history: VecDeque::new(),
            gpu_history: VecDeque::new(),
            cpu_temp_history: VecDeque::new(),
            gpu_temp_history: VecDeque::new(),
            monitor_paused: false,
            monitor_window: MonitorTimeWindow::OneMin,
            monitor_cadence: MonitorRefreshCadence::Sec1,
            process_sort_dir: SortDirection::Desc,
            process_view_mode: ProcessViewMode::Flat,
            process_quick_filter: ProcessQuickFilter::All,
            collapsed_process_pids: HashSet::new(),
            process_inspector_open: false,
            selected_process_pid: None,
            selected_process_detail: None,
            selected_process_cpu_history: VecDeque::new(),
            selected_process_ram_history: VecDeque::new(),
            last_monitor_snapshot_export: None,
            named_monitor_preset: None,
            monitor_selected: 0,
            monitor_table_state: TableState::default(),
            monitor_preset_mode: false,
            active_monitor_preset: 0,
            monitor_app_groups_mode: false,
            monitor_include_bg_services: false,
            aggregated_apps: Vec::new(),
            aggregated_apps_selected: 0,
            monitor_apps_table_state: TableState::default(),
            network_timeline: None,
            network_timeline_hours: 24,
            network_timeline_scrub_idx: 0,
            network_timeline_list_state: ListState::default(),
            network_anomalies: Vec::new(),
            network_anomaly_selected: 0,
            network_anomaly_list_state: ListState::default(),
            network_anomaly_focused: false,
            network_anomaly_body_area: Rect::default(),
            last_pcap_export: None,
            last_pcap_inspect: None,
            network_context: None,
            otlp_last_push: None,
            alert_sink_tests: None,
            trigger_rules: Vec::new(),
            trigger_rule_selected: 0,
            trigger_rules_list_state: ListState::default(),
            trigger_alerts: Vec::new(),
            app_sleep_states: Vec::new(),
            app_sleep_selected: 0,
            app_sleep_list_state: ListState::default(),
            last_probalance_report: None,
            file_lock_report: None,
            file_lock_selected: 0,
            file_lock_list_state: ListState::default(),
            triggers_locks_focus: 0,
            sleep_body_area: Rect::default(),
            locks_body_area: Rect::default(),
            last_explanation: None,
            last_explainer_request: None,
            explainer_cache: HashMap::new(),
            explainer_cache_order: VecDeque::new(),
            pending_locksmith_command: None,
            locksmith_retry_command: None,
            locksmith_retry_in_progress: false,
            agents_subview: AgentsSubView::Agents,
            agents: None,
            agent_selected: 0,
            agent_tree_state: TreeState::default(),
            seen_agent_paths: HashSet::new(),
            last_reap_report: None,
            agents_catalog_open: false,
            agents_catalog_selected: 0,
            agents_catalog_list_state: ListState::default(),
            agent_usage: None,
            agent_usage_selected: 0,
            agent_usage_list_state: ListState::default(),
            mcp_security: None,
            mcp_probe_live_schemas: false,
            mcp_sec_selected: 0,
            mcp_sec_list_state: ListState::default(),
            last_mcp_migration: None,
            mcp_firewall: None,
            firewall_selected: 0,
            firewall_list_state: ListState::default(),
            flight_firewall_focused: false,
            flight_firewall_body_area: Rect::default(),
            flight_sessions: Vec::new(),
            flight_selected: 0,
            flight_list_state: ListState::default(),
            flight_terminate_on_rewind: false,
            last_flight_rewind: None,
            signed_proposals: Vec::new(),
            proposal_selected: 0,
            proposal_list_state: ListState::default(),
            last_proposal_inspection: None,
            last_worktree_reflink: None,
            causal_forensics: None,
            causal_spike_selected: 0,
            causal_window_hours: 24,
            helper_status: None,
            scan_summary: None,
            external_volume_root: None,
            external_volume_items: Vec::new(),
            external_volume_total_bytes: 0,
            external_volume_selected_ids: HashSet::new(),
            external_volume_selected: 0,
            external_volume_list_state: ListState::default(),
            cleaner_subview: CleanerSubView::Items,
            cleaner_category_filter: CleanerCategoryFilter::All,
            cleaner_sort_by: CleanupSortBy::Size,
            cleaner_sort_desc: true,
            os_trace_sort_by: CleanupSortBy::Size,
            os_trace_sort_desc: true,
            domain_filter_mode: DomainFilterMode::All,
            domain_sort_by: DomainSortBy::Size,
            domain_sort_desc: true,
            cloud_sort_by: CloudSortBy::Size,
            cloud_sort_desc: true,
            external_sort_by: CleanupSortBy::Size,
            external_sort_desc: true,
            cleaner_deletion_mode: DeletionMode::Trash,
            dev_deletion_mode: DeletionMode::Permanent,
            git_worktree_deletion_mode: DeletionMode::Trash,
            cleaner_idle_days_override: None,
            include_recent_projects: false,
            cargo_sweep_option: CargoSweepOption::default(),
            last_clean_report_path: None,
            last_cleanup_plan_path: None,
            last_plan_verification: None,
            dev_subview: DevSubView::Caches,
            dev_ecosystem_filter: None,
            docker_runtime_filter: None,
            dev_sort_by: DevSortBy::Size,
            dev_sort_desc: true,
            agent_storage_age_filter: AgentStorageAgeFilter::default(),
            agent_storage_sort_by: AgentStorageSortBy::default(),
            agent_storage_sort_desc: AgentStorageSortBy::default().default_desc(),
            selected_worktree_ids: BTreeSet::new(),
            ai_models: None,
            agent_storage: None,
            git_hygiene: None,
            dev_infra: None,
            persistence_audit: None,
            persistence_hide_verified_os: true,
            last_vt_verdict: None,
            secret_hygiene: None,
            privacy_permissions: None,
            os_traces: Vec::new(),
            last_metadata_report: None,
            last_metadata_scrub_results: Vec::new(),
            last_cleanup_plan: None,
            last_volume_sanitization: None,
            last_ssh_perm_fix: None,
            cloud_storage: None,
            browser_domains: Vec::new(),
            browser_extensions: Vec::new(),
            smart_care_report: None,
            last_smart_care_result: None,
            selected_item_ids: HashSet::new(),
            cleaner_selected: 0,
            cleaner_row_map: Vec::new(),
            os_trace_selected: 0,
            selected_os_trace_ids: HashSet::new(),
            domain_selected: 0,
            selected_domain_names: HashSet::new(),
            cloud_selected: 0,
            dev_selected: 0,
            dev_row_map: Vec::new(),
            docker_selected: 0,
            docker_row_map: Vec::new(),
            ai_model_selected: 0,
            agent_storage_selected: 0,
            selected_agent_storage_ids: HashSet::new(),
            git_hygiene_selected: 0,
            dev_infra_selected: 0,
            persistence_selected: 0,
            secret_selected: 0,
            privacy_selected: 0,
            last_clean_summary: None,
            post_clean_trash_pending_bytes: 0,
            disk_root,
            disk_tree: None,
            disk_tree_version: 0,
            disk_scanned_root: None,
            disk_rescan_needed: true,
            disk_drill_scanning_path: None,
            disk_drill_scanned_paths: HashSet::new(),
            large_files_scanned_root: None,
            pending_large_files_root: None,
            preserve_disk_breadcrumb_on_next_scan: false,
            pending_basket_clean_refresh: false,
            pending_large_files_clean: false,
            basket_refresh_needed: false,
            apps_reload_needed: false,
            trash_reload_needed: false,
            hidden_space_insights: Vec::new(),
            disk_breadcrumb: Vec::new(),
            disk_breadcrumb_areas: Vec::new(),
            disk_selected: 0,
            disk_basket_selected: 0,
            disk_insights_selected: 0,
            disk_subview: DiskSubView::Tree,
            disk_view_mode: SpaceLensViewMode::Tree,
            disk_bar_mode: false,
            disk_color_mode: DiskColorMode::ByType,
            disk_size_basis: DiskSizeBasis::Allocated,
            disk_scan_extras: None,
            volume_space_breakdown: None,
            collector_basket: CollectorBasket::new(),
            large_files: Vec::new(),
            large_threshold_idx: 0,
            large_age_filter: LargeAgeFilter::All,
            large_include_cloud_placeholders: false,
            large_category_filter: None,
            large_sort_by: LargeSortBy::Size,
            large_sort_desc: true,
            selected_large_paths: HashSet::new(),
            mounted_volumes: Vec::new(),
            disk_include_readonly_mounts: false,
            disk_volume_idx: 0,
            btrfs_compsize_report: None,
            duplicates: None,
            hygiene: None,
            broken_files: None,
            selected_broken_paths: HashSet::new(),
            broken_selected: 0,
            expanded_dupe_groups: HashSet::new(),
            selected_dupe_paths: HashSet::new(),
            selected_hygiene_paths: HashSet::new(),
            hygiene_selected: 0,
            media_duplicates: None,
            media_dupe_mode: false,
            media_hamming_distance: 6,
            media_include_video: false,
            media_selected: BTreeSet::new(),
            media_cursor: 0,
            media_select_strategy: SmartSelectStrategy::LowestResolution,
            media_page: 0,
            collapsed_media_groups: HashSet::new(),
            last_zero_loss_dedupe: None,
            disk_snapshots: Vec::new(),
            disk_snapshot_diff: None,
            disk_snapshot_selected: 0,
            last_disk_snapshot_export: None,
            junk_report: None,
            audit_logs: Vec::new(),
            audit_mode_filter: AuditModeFilter::All,
            audit_outcome_filter: AuditOutcomeFilter::All,
            radar_timer: None,
            radar_subview: RadarSubView::Writers,
            radar_selected: 0,
            installed_apps: Vec::new(),
            apps_sort_by: AppSortBy::Name,
            apps_sort_desc: false,
            app_remnants: Vec::new(),
            orphaned_app_data: Vec::new(),
            selected_orphan_ids: HashSet::new(),
            orphan_confidence_filter: OrphanConfidenceFilter::All,
            orphan_sort_by: OrphanSortBy::Size,
            orphan_sort_desc: true,
            orphan_selected: 0,
            extension_filter: ExtensionFilter::All,
            extension_selected: 0,
            outdated_report: None,
            universal_upgrade_plan: None,
            universal_upgrade_result: None,
            upgrade_manager_filter: UpgradeManagerFilter::All,
            upgrade_dry_run: false,
            machine_bundle: None,
            machine_bundle_saved_path: None,
            machine_bundle_diff: None,
            hygiene_profile_selected: 0,
            hygiene_category_selected: 0,
            schedules_focus_right: false,
            schedules_left_row: 0,
            schedules_right_row: 0,
            hygiene_timer_statuses: HashMap::new(),
            hygiene_last_runs: HashMap::new(),
            dev_sweep_steps: Vec::new(),
            dev_sweep_refresh_needed: None,
            last_hygiene_summary: None,
            touchid_status: None,
            last_touchid_detail: None,
            slim_candidates: Vec::new(),
            slim_root: None,
            slim_selected_paths: HashSet::new(),
            slim_selected: 0,
            last_slim_outcomes: Vec::new(),
            system_permissions,
            permissions_selected: 0,
            signing_stabilizing: false,
            last_signing_report: None,
            daemon_status_info: None,
            daemon_background_jobs: Vec::new(),
            daemon_job_selected: 0,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            auto_start_status: None,
            last_uninstall_refs: None,
            startup_entries: Vec::new(),
            optimizations: None,
            tools_subview: ToolsSubView::Apps,
            last_apps_subview: ToolsSubView::Apps,
            last_optimize_subview: ToolsSubView::Optimize,
            tools_selected: 0,
            tools_apps_selected: 0,
            tools_startup_selected: 0,
            tools_optimize_selected: 0,
            tools_upgrades_selected: 0,
            settings_selected: 0,
            settings_expanded_groups: [true, false, false, false],
            show_logs_jobs_overlay: false,
            logs_jobs_tab: LogsJobsOverlayTab::Logs,
            logs_jobs_tab_areas: Vec::new(),
            overlay_jobs_table_state: TableState::default(),
            diagnostic_logs: Vec::new(),
            log_filter: LogFilter::default(),
            log_session_filter: LogSessionFilter::default(),
            logs_cleared_after,
            last_saved_diagnostic_report_path: None,
            logs_selected: 0,
            unread_error_count: 0,
            update_check: None,
            update_install_target,
            last_update_apply: None,
            update_notified: false,
            update_cooldown_notice: false,
            update_force_after_check: false,
            update_modal_pending: false,
            dismissed_update_version: None,
            update_silent_auto_check: false,
            auto_restart_after_update: false,
            pending_restart_after_update: None,
            show_llm_overlay: false,
            llm_overlay_selected: 0,
            llm_overlay_preset_picker: false,
            llm_overlay_preset_selected: 0,
            llm_overlay_models_picker: false,
            llm_overlay_model_selected: 0,
            llm_fetched_models: Vec::new(),
            llm_last_probe: None,
            llm_keychain_presence: BTreeMap::new(),
            show_policy_envelope_overlay: false,
            policy_envelopes: None,
            last_policy_envelope_eval: None,
            policy_envelope_selected: 0,
            audit_snapshot_refs: BTreeMap::new(),
            audit_chain_verification: None,
            backup_health: None,
            ai_models_vram: None,
            last_ai_dedupe_report: None,
            agent_quotas: None,
            show_first_run_hint,
            first_run_hint_dismissed: tui_prefs.first_run_hint_dismissed,
            first_run_banner_area: Rect::default(),
            toasts: Vec::new(),
            toast_areas: Vec::new(),
            active_tasks: Vec::new(),
            last_completed_job: None,
            bottom_progress_area: Rect::default(),
            next_task_order: 0,
            tab_bar_areas: Vec::new(),
            brand_area: Rect::default(),
            logs_rail_area: Rect::default(),
            recovery_unlock_power_area: Rect::default(),
            subview_bar_areas: Vec::new(),
            radar_subview_bar_areas: Vec::new(),
            logs_action_areas: Vec::new(),
            view_action_areas: Vec::new(),
            list_body_area: Rect::default(),
            inspector_area: Rect::default(),
            content_area: Rect::default(),
            modal_popup_area: Rect::default(),
            modal_list_area: Rect::default(),
            modal_action_areas: Vec::new(),
            cleaner_list_state: ListState::default(),
            cleaner_os_traces_list_state: ListState::default(),
            cleaner_domains_list_state: ListState::default(),
            cleaner_cloud_list_state: ListState::default(),
            dev_table_state: TableState::default(),
            dev_list_state: ListState::default(),
            dev_docker_list_state: ListState::default(),
            dev_ai_models_list_state: ListState::default(),
            dev_agent_storage_list_state: ListState::default(),
            dev_git_hygiene_list_state: ListState::default(),
            dev_infra_list_state: ListState::default(),
            disk_tree_table_state: TableState::default(),
            disk_flat_table_state: TableState::default(),
            disk_bar_list_state: ListState::default(),
            disk_large_table_state: TableState::default(),
            disk_dupes_list_state: ListState::default(),
            disk_media_dupes_list_state: ListState::default(),
            disk_basket_list_state: ListState::default(),
            disk_insights_list_state: ListState::default(),
            hygiene_list_state: ListState::default(),
            hygiene_body_area: Rect::default(),
            hygiene_row_map: Vec::new(),
            radar_writers_table_state: TableState::default(),
            radar_growth_table_state: TableState::default(),
            radar_audit_table_state: TableState::default(),
            radar_sentinel_table_state: TableState::default(),
            tools_apps_table_state: TableState::default(),
            tools_startup_table_state: TableState::default(),
            tools_optimize_list_state: ListState::default(),
            tools_persistence_table_state: TableState::default(),
            tools_secrets_table_state: TableState::default(),
            tools_privacy_table_state: TableState::default(),
            tools_settings_list_state: ListState::default(),
            tools_upgrades_table_state: TableState::default(),
            logs_table_state: TableState::default(),
            palette_list_state: ListState::default(),
            recovery_subview: RecoverySubView::TrashUndo,
            recovery_undo_sessions: Vec::new(),
            recovery_trash_items: Vec::new(),
            recovery_trash_permission_notices: Vec::new(),
            recovery_trash_scanned: false,
            empty_trash_confirm: EmptyTrashConfirmState::default(),
            docker_volume_confirm: None,
            recovery_last_empty_trash: None,
            recovery_trash_selected: 0,
            recovery_selected_trash_ids: HashSet::new(),
            recovery_snapshots: Vec::new(),
            recovery_snapshot_selected: 0,
            recovery_snapshot_browsing: None,
            recovery_snapshot_rel_path: PathBuf::new(),
            recovery_snapshot_entries: Vec::new(),
            recovery_snapshot_entry_selected: 0,
            recovery_selected_snapshot_paths: BTreeSet::new(),
            recovery_restore_dest,
            recovery_drives: Vec::new(),
            recovery_drive_selected: 0,
            recovery_inspection: None,
            recovery_allow_failing_drive: false,
            recovery_blocked_drive_reason: None,
            recovery_scan_mode: ScanMode::UnusedOnly,
            recovery_scan_session_id: None,
            recovery_scan_source_path: None,
            recovery_scan_progress: None,
            recovery_scan_summary: None,
            recovery_candidates: Vec::new(),
            recovery_candidate_index: HashMap::new(),
            recovery_virtual_tree: Vec::new(),
            recovery_candidate_selected: 0,
            recovery_selected_candidate_ids: BTreeSet::new(),
            recovery_view_tree_mode: false,
            recovery_preview: None,
            recovery_dest_check: None,
            recovery_export_dest,
            recovery_pending_export: false,
            recovery_last_export: None,
            recovery_sessions: Vec::new(),
            recovery_session_selected: 0,
            recovery_image_progress: None,
            recovery_image_summary: None,
            ddrescue_progress: None,
            ddrescue_summary: None,
            lost_partitions: None,
            lost_partition_selected: 0,
            recovery_partitions_table_state: TableState::default(),
            recovery_source_hex: None,
            recovery_hex_offset: 0,
            recovery_categories: ScanCategories::all(),
            recovery_recoverability_filter: RecoverabilityFilter::All,
            recovery_conflict_policy: ConflictPolicy::Rename,
            recovery_dry_run: false,
            ddrescue_max_retries: 2,
            ddrescue_block_size: None,
            ddrescue_skip_size: None,
            mp4_repair_dry_run: false,
            recovery_table_state: TableState::default(),
            recovery_list_state: ListState::default(),
            recovery_vault_list_state: ListState::default(),
            tools_orphans_table_state: TableState::default(),
            tools_extensions_table_state: TableState::default(),
            tools_permissions_list_state: ListState::default(),
            install_baseline: None,
            last_install_diff: None,
            install_traces: Vec::new(),
            install_trace_selected: 0,
            vault_entries: Vec::new(),
            vault_selected: 0,
            last_vault_protect: None,
            last_vault_restore: None,
            last_vault_prune: None,
            last_mp4_repair: None,
            space_analytics: None,
            smart_care_context: None,
            last_cleanerml_import: None,
            last_community_rule_install: None,
            package_ownership: None,
            last_emitted_script_path: None,
            last_winapp2_import: None,
            pending_winapp2_import_path: None,
            last_wipe_free_report: None,
            last_git_optimize: None,
            last_bundle_verify: None,
            pending_verify_bundle_path: None,
            dataset_selected_idx: 0,
            recovery_virtual_tree_expanded: HashSet::new(),
            filename_sanitize_report: None,
            last_filename_sanitize_apply: None,
            media_elf_hygiene: None,
            pup_scan_report: None,
            batch_uninstall_queue: Vec::new(),
            last_batch_uninstall: None,
            last_picked_window: None,
            quarantine_entries: Vec::new(),
            quarantine_selected: 0,
            recovery_quarantine_list_state: ListState::default(),
            last_quarantine_restore: None,
            dataset_statuses: Vec::new(),
            unlocked_volume_session_id: None,
            unlocked_volume_info: None,
            ddrescue_use_domain_map: false,
            ddrescue_allocated_only: true,
            ddrescue_domain_mapfile_path: None,
            ddrescue_domain_map_summary: None,
            ddrescue_fill_marker: "BROOMIE_BADSEC".to_string(),
            ddrescue_last_fill_report: None,
            ddrescue_bad_sector_impact: Vec::new(),
            mp4_mdat_strategy: MdatStrategy::InterleavedAvScan,
            macb_timeline: None,
            keyword_search_report: None,
            keyword_search_regex: false,
            keyword_search_case_insensitive: true,
            nsrl_skip_known_good: false,
            nsrl_filter_report: None,
            snapper_config_name: "root".to_string(),
            snapper_pre_id: 1,
            snapper_post_id: 2,
            snapper_diff: None,
            snapper_rollback_result: None,
            external_carving_rules_count: 0,
            smart_stories: Vec::new(),
            ssd_benchmark_report: None,
            smart_transition_alerts: Vec::new(),
            last_rma_bundle: None,
            evacuation_plan: None,
            evacuation_summary: None,
            acr_stitch_report: None,
            acr_include_lrv: false,
            virtual_raid_session_id: None,
            virtual_raid_inspection: None,
            remote_ssh_report: None,
            remote_upgrade_plan: None,
            remote_upgrade_report: None,
            ecmp_report: None,
            prometheus_metrics_preview: None,
            disk_forecast: None,
            pool_health: None,
            nix_gc_roots: None,
            fleet_status: None,
            fleet_proposals: None,
            busy_ops: HashSet::new(),
            cleaner_scanned: false,
            dev_scanned: false,
            logs_loaded: false,
            backend_read_only: false,
            pending_clean_safe_after_scan: false,
            pending_smart_care_after_scan: false,
            sentinel_toggle_pending: false,
            auto_start_toggle_pending: false,
            update_manual_recheck: false,
            passwordless_elevation_active: false,
            passwordless_probe_gen: 0,
            pending_passwordless_fallback: None,
            session_elevation_password: None,
            pending_elevation_password: None,
            pending_cached_elevation_fallback: None,
            next_toast_id: 1,
            selection_dirty: false,
            selection_dirty_tabs: [false; 14],
            logs_selection_dirty: false,
            selection_clamp_runs: 0,
            cached_rail_totals: std::cell::Cell::new(None),
            cached_cleaner_order: std::cell::RefCell::new(None),
            cleaner_row_map_gen: 0,
            space_lens_cache: std::cell::RefCell::new(disk::SpaceLensAnalyticsCache::default()),
            cached_supported_agents: std::cell::RefCell::new(None),
            cached_agent_tree_items: std::cell::RefCell::new(None),
        }
    }

    /// Overrides the active backend runtime metadata (e.g. when attached to a daemon).
    pub fn with_runtime_info(mut self, runtime_info: BackendRuntimeInfo) -> Self {
        self.runtime_info = runtime_info;
        self
    }

    /// Records whether the attached core backend operates in read-only mode.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.backend_read_only = read_only;
        self
    }

    /// Returns `true` when the `Logs & Jobs` overlay is open on the `Logs` tab.
    pub fn showing_logs_view(&self) -> bool {
        self.show_logs_jobs_overlay && self.logs_jobs_tab == LogsJobsOverlayTab::Logs
    }

    /// Returns `true` when `[Junk Radar]` is currently active.
    pub fn showing_junk_radar(&self) -> bool {
        self.active_tab == TabId::JunkRadar
    }

    /// Returns `true` when `[Update]` is currently active.
    pub fn showing_update_view(&self) -> bool {
        self.active_tab == TabId::Update
    }

    /// Active progressive disclosure mode (`Standard` or `Power`).
    pub fn ui_mode(&self) -> UiMode {
        self.config.ui_mode
    }

    /// Returns `true` when `Power` progressive disclosure mode is active.
    pub fn is_power_mode(&self) -> bool {
        self.config.ui_mode.is_power()
    }

    /// Returns `true` when the currently active tab/subview renders an interactive or scrollable
    /// inspector/detail pane that [`Action::ToggleFocusPane`] (`w`) can focus.
    pub fn active_view_has_inspector(&self) -> bool {
        if self.show_logs_jobs_overlay {
            return true;
        }
        match self.active_tab {
            TabId::Dashboard
            | TabId::Schedules
            | TabId::Settings
            | TabId::Update
            | TabId::About => false,
            TabId::Cleaner
            | TabId::DevCaches
            | TabId::Disk
            | TabId::Recovery
            | TabId::Agents
            | TabId::JunkRadar => true,
            TabId::Monitor => {
                self.last_layout_tier == LayoutTier::Compact
                    || self.monitor_subview != MonitorSubView::Overview
            }
            TabId::Apps | TabId::Optimize => matches!(
                self.tools_subview,
                ToolsSubView::Apps
                    | ToolsSubView::Upgrades
                    | ToolsSubView::Orphans
                    | ToolsSubView::Extensions
                    | ToolsSubView::Optimize
                    | ToolsSubView::Persistence
                    | ToolsSubView::Secrets
                    | ToolsSubView::Privacy
                    | ToolsSubView::Permissions
            ),
        }
    }

    /// Overrides monochrome (`NO_COLOR` / `--no-color`) rendering on this state.
    #[must_use]
    pub fn with_no_color(mut self, no_color: bool) -> Self {
        self.no_color = no_color;
        self
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::from_kind_with_no_color(self.theme_kind, self.no_color)
    }

    /// Returns `true` when reduced motion is enabled via TUI settings or env (`BROOMIE_REDUCED_MOTION=1` / `PREFERS_REDUCED_MOTION=1`).
    #[must_use]
    pub fn effective_reduced_motion(&self) -> bool {
        self.reduced_motion || crate::export::env_reduced_motion().unwrap_or(false)
    }

    fn persist_tui_prefs(&self) {
        let prefs = crate::export::TuiPreferences {
            reduced_motion: self.reduced_motion,
            first_run_hint_dismissed: self.first_run_hint_dismissed,
        };
        if let Err(err) = crate::export::save_tui_prefs(&self.paths.config_dir, &prefs) {
            tracing::debug!(%err, dir = %self.paths.config_dir.display(), "failed to persist TUI preferences");
        }
    }

    /// Dismisses the lightweight first-run hint banner and persists the dismissal.
    pub fn dismiss_first_run_hint(&mut self) {
        if !self.show_first_run_hint && self.first_run_hint_dismissed {
            return;
        }
        self.show_first_run_hint = false;
        self.first_run_hint_dismissed = true;
        self.first_run_banner_area = Rect::default();
        self.persist_tui_prefs();
    }

    /// Sets TUI reduced motion and persists it atomically into `paths.config_dir/tui_prefs.json`.
    pub fn set_reduced_motion(&mut self, enabled: bool) {
        self.reduced_motion = enabled;
        self.persist_tui_prefs();
    }

    /// Toggles TUI reduced motion and persists the updated value.
    pub fn toggle_reduced_motion(&mut self) {
        let next = !self.effective_reduced_motion();
        self.set_reduced_motion(next);
    }

    /// Inserts an explanation into [`Self::explainer_cache`] bounded to [`EXPLAINER_CACHE_CAP`],
    /// evicting the oldest entry deterministically when full.
    pub fn insert_explainer_cache(
        &mut self,
        key: (ExplainerKind, String),
        value: PlainEnglishExplanation,
    ) {
        if self.explainer_cache.contains_key(&key) {
            self.explainer_cache.insert(key.clone(), value);
            self.explainer_cache_order.retain(|k| k != &key);
            self.explainer_cache_order.push_back(key);
            return;
        }
        while self.explainer_cache.len() >= EXPLAINER_CACHE_CAP {
            if let Some(oldest) = self.explainer_cache_order.pop_front() {
                self.explainer_cache.remove(&oldest);
            } else if let Some(fallback_key) = self
                .explainer_cache
                .keys()
                .min_by(|(ka, ia), (kb, ib)| {
                    format!("{ka:?}")
                        .cmp(&format!("{kb:?}"))
                        .then_with(|| ia.cmp(ib))
                })
                .cloned()
            {
                self.explainer_cache.remove(&fallback_key);
            } else {
                break;
            }
        }
        self.explainer_cache_order.push_back(key.clone());
        self.explainer_cache.insert(key, value);
    }

    /// Marks selection state dirty across all tabs so [`Self::clamp_selections`] refreshes
    /// each tab lazily when visited or rendered.
    pub fn mark_selection_dirty(&mut self) {
        self.selection_dirty_tabs = [true; 14];
        self.logs_selection_dirty = true;
        self.selection_dirty = true;
    }

    /// Marks selection state dirty only for `tab`.
    pub fn mark_tab_selection_dirty(&mut self, tab: TabId) {
        if !self.selection_dirty {
            self.selection_dirty_tabs = [false; 14];
            self.logs_selection_dirty = false;
        }
        self.selection_dirty_tabs[tab.index()] = true;
        self.selection_dirty = true;
    }

    /// Marks selection state dirty only for the Logs & Jobs overlay.
    pub fn mark_logs_selection_dirty(&mut self) {
        if !self.selection_dirty {
            self.selection_dirty_tabs = [false; 14];
        }
        self.logs_selection_dirty = true;
        self.selection_dirty = true;
    }

    pub(in crate::app) fn mark_dirty_and_clamp_selections(&mut self) {
        self.mark_selection_dirty();
        self.clamp_selections();
    }

    pub(in crate::app) fn mark_active_tab_dirty_and_clamp(&mut self) {
        self.mark_tab_selection_dirty(self.active_tab);
        self.clamp_selections();
    }

    pub fn clamp_selections(&mut self) {
        if !self.selection_dirty {
            return;
        }
        let active_idx = self.active_tab.index();
        let overlay_dirty = self.show_logs_jobs_overlay && self.logs_selection_dirty;
        let any_tab_dirty = self.selection_dirty_tabs.iter().any(|&d| d);
        let active_dirty =
            self.selection_dirty_tabs[active_idx] || (!any_tab_dirty && !self.logs_selection_dirty);
        if !active_dirty && !overlay_dirty {
            return;
        }
        self.selection_clamp_runs = self.selection_clamp_runs.saturating_add(1);
        if active_dirty {
            self.selection_dirty_tabs[active_idx] = false;
            self.clamp_selections_for_active_tab();
        }
        if overlay_dirty {
            self.logs_selection_dirty = false;
            self.daemon_job_selected =
                clamp_index(self.daemon_job_selected, self.overlay_jobs_count());
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        }
        self.selection_dirty =
            self.selection_dirty_tabs.iter().any(|&d| d) || self.logs_selection_dirty;
    }

    fn clamp_selections_for_active_tab(&mut self) {
        match self.active_tab {
            TabId::Dashboard | TabId::Schedules | TabId::Update | TabId::About => {}
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => {
                    let len = self.cleaner_items().len();
                    self.cleaner_selected = clamp_index(self.cleaner_selected, len);
                }
                CleanerSubView::OsTraces => {
                    let len = self.filtered_os_traces().len();
                    self.os_trace_selected = clamp_index(self.os_trace_selected, len);
                }
                CleanerSubView::DomainPrivacy => {
                    let len = self.filtered_browser_domains().len();
                    self.domain_selected = clamp_index(self.domain_selected, len);
                }
                CleanerSubView::CloudStorage => {
                    let len = self.cloud_clean_items().len();
                    self.cloud_selected = clamp_index(self.cloud_selected, len);
                }
                CleanerSubView::External => {
                    let len = self.filtered_external_volume_items().len();
                    self.external_volume_selected = clamp_index(self.external_volume_selected, len);
                }
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => {
                    let dev_len = self.dev_items().len();
                    self.dev_selected = clamp_index(self.dev_selected, dev_len);
                }
                DevSubView::Docker => {
                    let docker_len = self.docker_items().len();
                    self.docker_selected = clamp_index(self.docker_selected, docker_len);
                }
                DevSubView::AiModels => {
                    let len = self.ai_model_rows().len();
                    self.ai_model_selected = clamp_index(self.ai_model_selected, len);
                }
                DevSubView::AgentStorage => {
                    let len = self.filtered_agent_storage_entries().len();
                    self.agent_storage_selected = clamp_index(self.agent_storage_selected, len);
                }
                DevSubView::GitHygiene => {
                    let len = self.git_hygiene_rows().len();
                    self.git_hygiene_selected = clamp_index(self.git_hygiene_selected, len);
                }
                DevSubView::DevInfra => {
                    let len = self.dev_infra_rows().len();
                    self.dev_infra_selected = clamp_index(self.dev_infra_selected, len);
                }
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview | MonitorSubView::Processes => {
                    if self.monitor_app_groups_mode
                        || self.process_view_mode == ProcessViewMode::GroupedApps
                    {
                        let agg_len = self.filtered_aggregated_apps().len();
                        self.monitor_selected = clamp_index(self.monitor_selected, agg_len);
                        self.aggregated_apps_selected =
                            clamp_index(self.aggregated_apps_selected, agg_len);
                    } else if self.process_view_mode == ProcessViewMode::Tree {
                        let tree_len = self.process_tree_rows().len();
                        self.monitor_selected = clamp_index(self.monitor_selected, tree_len);
                    } else {
                        let proc_len = self.filtered_top_processes().len();
                        self.monitor_selected = clamp_index(self.monitor_selected, proc_len);
                    }
                }
                MonitorSubView::Hardware => {}
                MonitorSubView::Network => {
                    self.network_anomaly_selected =
                        clamp_index(self.network_anomaly_selected, self.network_anomalies.len());
                    let tm_len = self
                        .network_timeline
                        .as_ref()
                        .map_or(0, |r| r.buckets.len());
                    self.network_timeline_scrub_idx =
                        clamp_index(self.network_timeline_scrub_idx, tm_len);
                    let bw_len = self.filtered_bandwidth_processes().len();
                    self.bandwidth_selected = clamp_index(self.bandwidth_selected, bw_len);
                }
                MonitorSubView::Automation => {
                    self.trigger_rule_selected =
                        clamp_index(self.trigger_rule_selected, self.trigger_rules.len());
                    self.app_sleep_selected =
                        clamp_index(self.app_sleep_selected, self.app_sleep_states.len());
                    let lock_len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    self.file_lock_selected = clamp_index(self.file_lock_selected, lock_len);
                }
            },
            TabId::Agents => {
                if self.agents_catalog_open {
                    let catalog_len = self.filtered_agent_catalog().len();
                    self.agents_catalog_selected =
                        clamp_index(self.agents_catalog_selected, catalog_len);
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => {
                            let agents_len = self.flattened_agents().len();
                            self.agent_selected = clamp_index(self.agent_selected, agents_len);
                        }
                        AgentsSubView::UsageCost => {
                            let usage_len = self
                                .agent_usage
                                .as_ref()
                                .map_or(0, |r| r.by_harness.len().max(r.by_project.len()));
                            self.agent_usage_selected =
                                clamp_index(self.agent_usage_selected, usage_len);
                        }
                        AgentsSubView::McpSecurity => {
                            let mcp_len = self
                                .mcp_security
                                .as_ref()
                                .map_or(0, |r| r.findings.len().max(r.servers.len()));
                            self.mcp_sec_selected = clamp_index(self.mcp_sec_selected, mcp_len);
                        }
                        AgentsSubView::FlightRecorder => {
                            let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                            self.firewall_selected = clamp_index(self.firewall_selected, fw_len);
                            self.flight_selected =
                                clamp_index(self.flight_selected, self.flight_sessions.len());
                        }
                        AgentsSubView::Proposals => {
                            self.proposal_selected =
                                clamp_index(self.proposal_selected, self.signed_proposals.len());
                            let spike_len =
                                self.causal_forensics.as_ref().map_or(0, |g| g.spikes.len());
                            self.causal_spike_selected =
                                clamp_index(self.causal_spike_selected, spike_len);
                        }
                    }
                }
            }
            TabId::Disk => {
                self.disk_snapshot_selected =
                    clamp_index(self.disk_snapshot_selected, self.disk_snapshots.len());
                match self.disk_subview {
                    DiskSubView::Tree => {
                        let disk_len = self.disk_tree_selectable_len();
                        self.disk_selected = clamp_index(self.disk_selected, disk_len);
                    }
                    DiskSubView::LargeOld => {
                        let disk_len = self.filtered_large_files().len();
                        self.disk_selected = clamp_index(self.disk_selected, disk_len);
                    }
                    DiskSubView::Duplicates => {
                        if self.media_dupe_mode {
                            let pages = self.media_total_pages();
                            self.media_page = self.media_page.min(pages.saturating_sub(1));
                            let paged_len = self.flattened_media_dupe_rows().len();
                            self.media_cursor = clamp_index(self.media_cursor, paged_len);
                        } else {
                            let disk_len = self.flattened_dupe_rows().len();
                            self.disk_selected = clamp_index(self.disk_selected, disk_len);
                            let hygiene_len = self.hygiene_display_len();
                            self.hygiene_selected = clamp_index(self.hygiene_selected, hygiene_len);
                            let broken_len = self.broken_and_bad_ext_paths().len();
                            self.broken_selected = clamp_index(self.broken_selected, broken_len);
                        }
                    }
                    DiskSubView::Basket => {
                        self.disk_basket_selected =
                            clamp_index(self.disk_basket_selected, self.collector_basket.len());
                    }
                    DiskSubView::Insights => {
                        self.disk_insights_selected = clamp_index(
                            self.disk_insights_selected,
                            self.hidden_space_insights.len(),
                        );
                    }
                }
            }
            TabId::JunkRadar => {
                let radar_len = match self.radar_subview {
                    RadarSubView::Writers => self.filtered_writers().len(),
                    RadarSubView::Growth => self.filtered_growth().len(),
                    RadarSubView::Audit => self.filtered_audit_logs().len(),
                    RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
                };
                self.radar_selected = clamp_index(self.radar_selected, radar_len);
            }
            TabId::Settings => {
                let settings_len = self.visible_settings_rows().len();
                self.settings_selected = clamp_index(self.settings_selected, settings_len);
            }
            TabId::Apps | TabId::Optimize => {
                let tools_len = match self.tools_subview {
                    ToolsSubView::Apps => self.filtered_installed_apps().len(),
                    ToolsSubView::Upgrades => self.filtered_upgrade_items().len(),
                    ToolsSubView::Orphans => self.filtered_orphaned_app_data().len(),
                    ToolsSubView::Extensions => self.filtered_browser_extensions().len(),
                    ToolsSubView::Permissions => self.system_permissions.entries.len(),
                    ToolsSubView::Startup => self.filtered_startup_entries().len(),
                    ToolsSubView::Optimize => self.filtered_optimizations().len(),
                    ToolsSubView::Persistence => self.filtered_persistence_entries().len(),
                    ToolsSubView::Secrets => self.filtered_secret_findings().len(),
                    ToolsSubView::Privacy => self.filtered_privacy_permissions().len(),
                };
                match self.tools_subview {
                    ToolsSubView::Persistence => {
                        self.persistence_selected =
                            clamp_index(self.persistence_selected, tools_len);
                    }
                    ToolsSubView::Secrets => {
                        self.secret_selected = clamp_index(self.secret_selected, tools_len);
                    }
                    ToolsSubView::Privacy => {
                        self.privacy_selected = clamp_index(self.privacy_selected, tools_len);
                    }
                    ToolsSubView::Orphans => {
                        self.orphan_selected = clamp_index(self.orphan_selected, tools_len);
                    }
                    ToolsSubView::Extensions => {
                        self.extension_selected = clamp_index(self.extension_selected, tools_len);
                    }
                    ToolsSubView::Permissions => {
                        self.permissions_selected =
                            clamp_index(self.permissions_selected, tools_len);
                    }
                    _ => {
                        self.tools_selected = clamp_index(self.tools_selected, tools_len);
                        self.sync_tools_cursor_from_active();
                    }
                }
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let trash_len = self.filtered_recovery_trash_items().len();
                    self.recovery_trash_selected =
                        clamp_index(self.recovery_trash_selected, trash_len);
                }
                RecoverySubView::Vault => {
                    let vault_len = self.filtered_vault_entries().len();
                    self.vault_selected = clamp_index(self.vault_selected, vault_len);
                }
                RecoverySubView::Snapshots => {
                    let snap_len = if self.recovery_snapshot_browsing.is_some() {
                        let parent_row =
                            usize::from(!self.recovery_snapshot_rel_path.as_os_str().is_empty());
                        self.recovery_snapshot_entries.len() + parent_row
                    } else {
                        self.recovery_snapshots.len()
                    };
                    if self.recovery_snapshot_browsing.is_some() {
                        self.recovery_snapshot_entry_selected =
                            clamp_index(self.recovery_snapshot_entry_selected, snap_len);
                    } else {
                        self.recovery_snapshot_selected =
                            clamp_index(self.recovery_snapshot_selected, snap_len);
                    }
                }
                RecoverySubView::Quarantine => {
                    let quar_len = self.filtered_quarantine_entries().len();
                    self.quarantine_selected = clamp_index(self.quarantine_selected, quar_len);
                }
                RecoverySubView::DeepScan => {
                    self.recovery_drive_selected =
                        clamp_index(self.recovery_drive_selected, self.recovery_drives.len());
                    let cand_len =
                        if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
                            self.recovery_virtual_tree_rows().len()
                        } else {
                            self.filtered_recovery_candidates().len()
                        };
                    self.recovery_candidate_selected =
                        clamp_index(self.recovery_candidate_selected, cand_len);
                }
                RecoverySubView::SessionsImaging => {
                    self.recovery_drive_selected =
                        clamp_index(self.recovery_drive_selected, self.recovery_drives.len());
                    self.recovery_session_selected =
                        clamp_index(self.recovery_session_selected, self.recovery_sessions.len());
                }
                RecoverySubView::Partitions => {
                    self.recovery_drive_selected =
                        clamp_index(self.recovery_drive_selected, self.recovery_drives.len());
                    let part_len = self.filtered_lost_partitions().len();
                    self.lost_partition_selected =
                        clamp_index(self.lost_partition_selected, part_len);
                    self.install_trace_selected =
                        clamp_index(self.install_trace_selected, self.install_traces.len());
                }
            },
        }
    }
}
