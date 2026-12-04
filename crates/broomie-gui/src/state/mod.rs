pub mod actions;
pub mod agents;
pub mod cleaner;
pub mod disk;
pub mod logs;
pub mod modals;
pub mod monitor;
pub mod permissions;
pub mod radar;
pub mod recovery;
pub mod tools;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use broomie_core::analyzer::{
    AppRemnant, BrokenFilesReport, BrowserExtensionInfo, CollectorBasket, ConfigReference,
    DiskColorMode, DiskSnapshotDiff, DiskTreeNode, DuplicateReport, HiddenSpaceInsight,
    HygieneScanReport, InstallDiffReport, InstallSnapshot, InstalledApp, LargeFileEntry,
    MachineBundle, MachineBundleDiff, MediaDuplicateReport, OrphanedAppEntry, OutdatedReport,
    PackageOwnershipReport, PersistenceAuditReport, PrivacyPermissionsReport, SecretHygieneReport,
    StartupEntry, UpgradePlan, VolumeSpaceBreakdown, ZeroLossDedupeReport,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageReport, AiModelInventory, CleanItem, CleanerCategory, CleanerMlImportReport,
    CloudStorageSummary, DomainStorageEntry, GitHygieneReport, ProjectActivityStatus, RiskLevel,
};
use broomie_core::monitor::{
    AgentRole, AgentState, AgentTreeSnapshot, BootProfileReport, DeepSensorsSnapshot,
    HardwareHealthSnapshot, JunkReport, ProcessBandwidthSnapshot, ProcessSocketSummary, ReapReport,
    ResourceSnapshot, SentinelStatus, SmartCareContextEvaluation, SmartHealthGrade,
    SmartPredictiveReport, SmartTrendDelta, TimerStatus,
};
use broomie_core::platform::{
    LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, VolumeSanitizationProfile,
};
use broomie_core::storage::{
    AuditRecord, DiskSnapshotSummary, InstallTraceRecord, SentinelEventRecord,
    SpaceReclaimedAnalytics, VaultEntryRecord,
};
use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo,
    BackgroundJobInfo, BackgroundJobState, BroomieConfig, CleanItemOutcome, CleanSummary,
    CleanupPlan, CoreBackend, CoreEvent, DaemonStatusInfo, DeletionMode, DevInfraInventory,
    DiagnosticEntry, DiagnosticLevel, HiddenSpaceInsightCleanResult, InstallPackaging, Language,
    OptimizationApplyResult, OptimizationCategory, OptimizationOutcome, OptimizationRecommendation,
    OptimizationReport, OptimizationRisk, OptimizationSeverity, ScanProfile, ScanSummary,
    SlimCandidate, SlimExecutionOutcome, SmartCareApplyResult, SmartCareReport, ThemeKind,
    TouchIdStatus, UniversalUpgradeApplyResult, UpdateApplyResult, UpdateCheckResult, UpdateMethod,
    UpdateProgress, UpdateStage, VirusTotalHashVerdict, detect_install_packaging,
    detect_update_install_target,
};
use broomie_i18n::tr;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use actions::{FilePickTarget, FolderPickTarget, GuiAction};
pub use agents::FlatAgentRow;
pub use cleaner::{CargoSweepOption, CleanerCategoryFilter, DevCachesSubView, RiskFilter};
pub use disk::{AgeThresholdFilter, DiskSubView, DupesMode, GUI_LARGE_FILE_THRESHOLDS_MB};
pub use logs::GuiLogFilter;
pub use modals::{
    CommandPaletteAction, CommandPaletteEntry, CommandPaletteState, ElevationTarget,
    GuiCleanAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiOptimizeAction,
    GuiOptimizeConfirmOutcome, GuiToast, GuiToastLevel, UninstallLeftoverChoice,
    UninstallReviewState, build_apply_update_confirm_modal,
};
pub use monitor::{MONITOR_HISTORY_CAP, ProcessSort};
pub use permissions::{
    PermissionEntry, PermissionHostProbe, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionProbe, SystemPermissionsSnapshot, grant_all_missing_permissions_with,
    grant_single_permission_with, inspect_system_permissions_with,
};
pub use radar::{RadarSubView, RadarWindow};
pub use recovery::{
    ALL_MEDIA_CATEGORIES, RecoveryState, RecoverySubTab, RecoveryViewMode, format_sector_hex_dump,
    media_category_label, recoverability_filter_key,
};
pub use tools::{AppSortBy, AppsSubView, OptimizeSubView, RemnantConfidenceFilter};

const MAX_ACTIVE_TOASTS: usize = 6;
/// Maximum rows rendered per page in large GUI lists before pagination controls appear.
pub const GUI_LIST_PAGE_SIZE: usize = 50;

/// Identifiers for paginated large lists across GUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuiListKind {
    Cleaner,
    DevCaches,
    AppsInstalled,
    AppsOrphans,
    AppsOutdated,
    AppsStartup,
    Logs,
    Agents,
}

/// Five sidebar navigation groups organizing the 13 GUI sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuiNavGroup {
    Overview,
    Cleanup,
    Storage,
    Live,
    System,
}

impl GuiNavGroup {
    pub const ALL: [GuiNavGroup; 5] = [
        Self::Overview,
        Self::Cleanup,
        Self::Storage,
        Self::Live,
        Self::System,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.group.overview",
            Self::Cleanup => "nav.group.cleanup",
            Self::Storage => "nav.group.storage",
            Self::Live => "nav.group.live",
            Self::System => "nav.group.system",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Cleanup => "cleanup",
            Self::Storage => "storage",
            Self::Live => "live",
            Self::System => "system",
        }
    }

    pub fn sections(self) -> &'static [GuiSection] {
        match self {
            Self::Overview => &[GuiSection::Dashboard],
            Self::Cleanup => &[GuiSection::Cleaner, GuiSection::DevCaches],
            Self::Storage => &[GuiSection::Disk, GuiSection::Recovery],
            Self::Live => &[
                GuiSection::Monitor,
                GuiSection::Agents,
                GuiSection::JunkRadar,
            ],
            Self::System => &[
                GuiSection::AppsStartup,
                GuiSection::Optimize,
                GuiSection::Settings,
                GuiSection::Update,
                GuiSection::Logs,
            ],
        }
    }
}

/// CleanMyMac-style 6-hub top-level sidebar destinations mapping cleanly onto [`GuiSection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuiHub {
    Home,
    Cleanup,
    StorageRecovery,
    MonitorAgents,
    AppsSecurity,
    Settings,
}

impl GuiHub {
    pub const ALL: [GuiHub; 6] = [
        Self::Home,
        Self::Cleanup,
        Self::StorageRecovery,
        Self::MonitorAgents,
        Self::AppsSecurity,
        Self::Settings,
    ];

    /// Maps a [`GuiSection`] to its owning top-level hub (`None` for the pinned footer `Logs`).
    pub const fn from_section(section: GuiSection) -> Option<Self> {
        match section {
            GuiSection::Dashboard => Some(Self::Home),
            GuiSection::Cleaner | GuiSection::DevCaches => Some(Self::Cleanup),
            GuiSection::Disk | GuiSection::Recovery => Some(Self::StorageRecovery),
            GuiSection::Monitor | GuiSection::Agents | GuiSection::JunkRadar => {
                Some(Self::MonitorAgents)
            }
            GuiSection::AppsStartup | GuiSection::Optimize => Some(Self::AppsSecurity),
            GuiSection::Settings | GuiSection::Update => Some(Self::Settings),
            GuiSection::Logs => None,
        }
    }

    /// Primary [`GuiSection`] activated when clicking this hub in the sidebar.
    pub const fn default_section(self) -> GuiSection {
        match self {
            Self::Home => GuiSection::Dashboard,
            Self::Cleanup => GuiSection::Cleaner,
            Self::StorageRecovery => GuiSection::Disk,
            Self::MonitorAgents => GuiSection::Monitor,
            Self::AppsSecurity => GuiSection::AppsStartup,
            Self::Settings => GuiSection::Settings,
        }
    }

    /// Stable Rune element key for this sidebar hub item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Home => "nav-dashboard",
            Self::Cleanup => "nav-cleaner",
            Self::StorageRecovery => "nav-disk",
            Self::MonitorAgents => "nav-monitor",
            Self::AppsSecurity => "nav-apps",
            Self::Settings => "nav-settings",
        }
    }

    /// Concise localized hub label for EN/VI.
    pub const fn localized_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Home, Language::En) => "Home",
            (Self::Home, Language::Vi) => "Trang chủ",
            (Self::Cleanup, Language::En) => "Cleanup",
            (Self::Cleanup, Language::Vi) => "Dọn dẹp",
            (Self::StorageRecovery, Language::En) => "Storage & Recovery",
            (Self::StorageRecovery, Language::Vi) => "Ổ đĩa & Khôi phục",
            (Self::MonitorAgents, Language::En) => "Monitor & Agents",
            (Self::MonitorAgents, Language::Vi) => "Giám sát & Agents",
            (Self::AppsSecurity, Language::En) => "Apps & Security",
            (Self::AppsSecurity, Language::Vi) => "Ứng dụng & Bảo mật",
            (Self::Settings, Language::En) => "Settings",
            (Self::Settings, Language::Vi) => "Cài đặt",
        }
    }
}

/// Top-level tabs inside the redesigned Apple-style Settings hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Appearance,
    CleaningVault,
    SmartCareRules,
    DaemonStartup,
    Permissions,
    UpdatesAbout,
}

impl SettingsTab {
    pub const ALL: [Self; 6] = [
        Self::Appearance,
        Self::CleaningVault,
        Self::SmartCareRules,
        Self::DaemonStartup,
        Self::Permissions,
        Self::UpdatesAbout,
    ];

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Appearance, Language::En) => "Appearance",
            (Self::Appearance, Language::Vi) => "Giao diện",
            (Self::CleaningVault, Language::En) => "Cleaning & Vault",
            (Self::CleaningVault, Language::Vi) => "Dọn dẹp & Kho CoW",
            (Self::SmartCareRules, Language::En) => "Smart Care & Rules",
            (Self::SmartCareRules, Language::Vi) => "Smart Care & Quy tắc",
            (Self::DaemonStartup, Language::En) => "Daemon & Startup",
            (Self::DaemonStartup, Language::Vi) => "Daemon & Khởi động",
            (Self::Permissions, Language::En) => "Permissions",
            (Self::Permissions, Language::Vi) => "Quyền truy cập",
            (Self::UpdatesAbout, Language::En) => "Updates & About",
            (Self::UpdatesAbout, Language::Vi) => "Cập nhật & Thông tin",
        }
    }
}

/// Sub-tabs inside the Monitor workspace (eliminating the 9-card endless scroll).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Processes,
    Hardware,
    NetworkBoot,
}

impl MonitorSubView {
    pub const ALL: [Self; 4] = [
        Self::Overview,
        Self::Processes,
        Self::Hardware,
        Self::NetworkBoot,
    ];

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Overview, Language::En) => "Overview",
            (Self::Overview, Language::Vi) => "Tổng quan",
            (Self::Processes, Language::En) => "Processes & Bandwidth",
            (Self::Processes, Language::Vi) => "Tiến trình & Băng thông",
            (Self::Hardware, Language::En) => "Hardware & Sensors",
            (Self::Hardware, Language::Vi) => "Phần cứng & Cảm biến",
            (Self::NetworkBoot, Language::En) => "Sockets & Boot",
            (Self::NetworkBoot, Language::Vi) => "Kết nối & Khởi động",
        }
    }
}

/// Top-level navigation sections rendered in the `broomie` desktop GUI (13 sections across 5 groups).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GuiSection {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Recovery,
    Monitor,
    Agents,
    JunkRadar,
    AppsStartup,
    Optimize,
    Settings,
    Update,
    Logs,
}

impl GuiSection {
    /// Ordered list of all 13 GUI navigation sections.
    pub const ALL: [GuiSection; 13] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Settings,
        GuiSection::Update,
        GuiSection::Logs,
    ];

    /// Sidebar group containing this section.
    pub const fn group(self) -> GuiNavGroup {
        match self {
            Self::Dashboard => GuiNavGroup::Overview,
            Self::Cleaner | Self::DevCaches => GuiNavGroup::Cleanup,
            Self::Disk | Self::Recovery => GuiNavGroup::Storage,
            Self::Monitor | Self::Agents | Self::JunkRadar => GuiNavGroup::Live,
            Self::AppsStartup | Self::Optimize | Self::Settings | Self::Update | Self::Logs => {
                GuiNavGroup::System
            }
        }
    }

    /// `broomie-i18n` key for the localized section title.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav.section.dashboard",
            Self::Cleaner => "nav.section.cleaner",
            Self::DevCaches => "nav.section.dev_caches",
            Self::Disk => "nav.section.disk",
            Self::Recovery => "nav.section.recovery",
            Self::Monitor => "nav.section.monitor",
            Self::Agents => "nav.section.agents",
            Self::JunkRadar => "nav.section.radar",
            Self::AppsStartup => "nav.section.apps",
            Self::Optimize => "nav.section.optimize",
            Self::Settings => "nav.section.settings",
            Self::Update => "nav.section.update",
            Self::Logs => "nav.section.logs",
        }
    }

    /// Localized section title resolved via [`broomie_i18n::tr`].
    pub fn localized_label(self, lang: broomie_core::Language) -> &'static str {
        broomie_i18n::tr(lang, self.i18n_key())
    }

    /// Human-readable English section title fallback.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Cleaner => "Cleaner",
            Self::DevCaches => "Dev Caches",
            Self::Disk => "Disk & Space Lens",
            Self::Recovery => "Recovery",
            Self::Monitor => "Monitor",
            Self::Agents => "Coding Agents",
            Self::JunkRadar => "Junk Radar & Sentinel",
            Self::AppsStartup => "Apps & Startup",
            Self::Optimize => "Optimize & Utilities",
            Self::Settings => "Settings",
            Self::Update => "Update",
            Self::Logs => "Error Logs",
        }
    }

    /// Returns `true` for sections that support the collapsible right-hand `SplitView::inspector`.
    pub const fn supports_inspector(self) -> bool {
        matches!(
            self,
            Self::Cleaner
                | Self::DevCaches
                | Self::Disk
                | Self::Recovery
                | Self::Agents
                | Self::AppsStartup
                | Self::Optimize
        )
    }

    /// Stable Rune element key for this section's navigation item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav-dashboard",
            Self::Cleaner => "nav-cleaner",
            Self::DevCaches => "nav-dev-caches",
            Self::Disk => "nav-disk",
            Self::Recovery => "nav-recovery",
            Self::Monitor => "nav-monitor",
            Self::Agents => "nav-agents",
            Self::JunkRadar => "nav-junk-radar",
            Self::AppsStartup => "nav-apps",
            Self::Optimize => "nav-optimize",
            Self::Settings => "nav-settings",
            Self::Update => "nav-update",
            Self::Logs => "nav-logs",
        }
    }
}

/// UI-framework-agnostic state model synchronized from `broomie-core` [`CoreEvent`]s.
#[derive(Debug, Clone)]
pub struct GuiState {
    // Navigation & Shell
    pub section: GuiSection,
    pub collapsed_nav_groups: BTreeSet<GuiNavGroup>,
    pub settings_tab: SettingsTab,
    pub monitor_subview: MonitorSubView,
    pub sidebar_vibrancy: bool,
    pub search_query: String,
    pub command_palette: CommandPaletteState,
    pub jobs_drawer_open: bool,

    // Core & Config
    pub profile: PlatformProfile,
    pub config: BroomieConfig,
    pub settings_draft: BroomieConfig,
    pub settings_dirty: bool,
    pub selected_autostart_mode: AutoStartMode,
    pub runtime_info: BackendRuntimeInfo,
    pub daemon_status: Option<DaemonStatusInfo>,
    pub background_jobs: Vec<BackgroundJobInfo>,

    // Deletion safety & Modals
    pub deletion_mode: DeletionMode,
    pub confirm_modal: Option<GuiConfirmModal>,
    pub elevation_prompt: Option<GuiElevationPrompt>,

    // Cleaner & Dev Caches
    pub scan_summary: Option<ScanSummary>,
    pub clean_summary: Option<CleanSummary>,
    pub cleaner_item_outcomes: BTreeMap<String, CleanItemOutcome>,
    pub clean_banner_visible: bool,
    pub selected_clean_ids: BTreeSet<String>,
    pub cleaner_category_filter: CleanerCategoryFilter,
    pub cleaner_risk_filter: RiskFilter,
    pub cleaner_admin_only: bool,
    pub dev_idle_days: u64,
    pub dev_include_recent: bool,
    pub dev_sweep_days: CargoSweepOption,
    pub external_volume_root: Option<PathBuf>,
    pub external_items: Vec<CleanItem>,
    pub selected_external_ids: BTreeSet<String>,
    pub external_total_bytes: u64,
    pub external_scan_duration_ms: Option<u64>,
    pub cloud_storage: Option<CloudStorageSummary>,
    pub browser_domains: Vec<DomainStorageEntry>,

    // v0.4.0 Dev, Persistence, Privacy & Plan State
    pub dev_caches_subview: DevCachesSubView,
    pub ai_models: Option<AiModelInventory>,
    pub agent_storage: Option<AgentStorageReport>,
    pub selected_agent_storage_ids: BTreeSet<String>,
    pub git_hygiene: Option<GitHygieneReport>,
    pub dev_infra: Option<DevInfraInventory>,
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
    pub auto_start_status: Option<AutoStartStatus>,

    // Monitor
    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub predictive_smart_reports: Vec<SmartPredictiveReport>,
    pub predictive_smart_trends: Vec<SmartTrendDelta>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub process_bandwidth: Option<ProcessBandwidthSnapshot>,
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    pub boot_profile: Option<BootProfileReport>,
    pub cpu_history: VecDeque<f32>,
    pub net_rx_history: VecDeque<f32>,
    pub net_tx_history: VecDeque<f32>,
    pub monitor_live: bool,
    pub process_sort: ProcessSort,

    // Coding Agents
    pub agents: Option<AgentTreeSnapshot>,
    pub cached_flattened_agents: Vec<FlatAgentRow>,
    pub cached_filtered_agent_indices: Vec<usize>,
    pub last_reap: Option<ReapReport>,
    pub agents_anomalies_only: bool,
    pub selected_agent_pid: Option<u32>,

    // Disk & Space Lens
    pub disk_subview: DiskSubView,
    pub disk_root: PathBuf,
    pub disk_breadcrumb: Vec<String>,
    pub disk_drill_scanning_path: Option<PathBuf>,
    pub disk_drill_scanned_paths: BTreeSet<PathBuf>,
    pub treemap_hovered_path: Option<PathBuf>,
    pub disk_tree: Option<DiskTreeNode>,
    pub treemap_cache: disk::TreemapCache,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub hidden_insight_running: Option<String>,
    pub last_hidden_insight_result: Option<HiddenSpaceInsightCleanResult>,
    pub large_min_size_mb: u64,
    pub large_age_filter: AgeThresholdFilter,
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
    pub disk_color_mode: DiskColorMode,
    pub collector_basket: CollectorBasket,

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
    pub audit_mode_filter: Option<String>,
    pub audit_outcome_filter: Option<String>,
    pub selected_audit_id: Option<i64>,

    // Apps & Startup
    pub apps_subview: AppsSubView,
    pub installed_apps: Vec<InstalledApp>,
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
    pub selected_orphan_ids: BTreeSet<String>,
    pub outdated_report: Option<OutdatedReport>,
    pub outdated_manager_filter: Option<String>,
    pub universal_upgrade_plan: Option<UpgradePlan>,
    pub universal_upgrade_result: Option<UniversalUpgradeApplyResult>,
    pub machine_bundle: Option<MachineBundle>,
    pub machine_bundle_diff: Option<MachineBundleDiff>,
    pub startup_entries: Vec<StartupEntry>,
    pub browser_extensions: Vec<BrowserExtensionInfo>,
    pub factory_reset_preview: Option<(InstalledApp, Vec<AppRemnant>)>,
    pub forced_uninstall_preview: Option<(PathBuf, Vec<AppRemnant>)>,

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
    /// Live self-update progress (download bytes / verify / install stage).
    pub update_progress: Option<UpdateProgress>,
    /// When `true`, the next `UpdateCheckReady` with an update opens the confirm dialog.
    pub update_prompt_after_check: bool,

    // Data Recovery & Disk Imaging
    pub recovery: RecoveryState,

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

    // Diagnostics & Toasts
    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: GuiLogFilter,
    pub selected_log_id: Option<u64>,
    pub log_detail_modal_open: bool,
    pub unread_error_count: usize,
    pub logs_cleared_after: Option<DateTime<Utc>>,
    pub toasts: Vec<GuiToast>,
    next_toast_id: u64,
    next_synthetic_diag_id: u64,

    // Global Status
    pub status_message: String,
    pub busy: bool,
    pub active_slot_count: usize,
    pub running_tasks: Vec<RunningTaskInfo>,
    pub list_pages: BTreeMap<GuiListKind, usize>,

    // Stateful rune-kit widget models (only compiled when `rune-ui` feature is enabled)
    #[cfg(feature = "rune-ui")]
    pub widgets: crate::widgets::GuiWidgets,
}

impl GuiState {
    /// Creates an initial [`GuiState`] from a detected [`PlatformProfile`] and [`BroomieConfig`].
    pub fn new(profile: PlatformProfile, config: BroomieConfig) -> Self {
        let exe_path = std::env::current_exe().unwrap_or_default();
        let update_packaging = detect_install_packaging(&exe_path, &profile);
        let update_method = detect_update_install_target(&exe_path, &profile).method();
        let dev_idle_days = config.idle_days;
        let settings_draft = config.clone();
        let permissions_snapshot = SystemPermissionsSnapshot::baseline_for_profile(&profile, None);
        Self {
            section: GuiSection::Dashboard,
            collapsed_nav_groups: BTreeSet::new(),
            settings_tab: SettingsTab::Appearance,
            monitor_subview: MonitorSubView::Overview,
            sidebar_vibrancy: false,
            search_query: String::new(),
            command_palette: CommandPaletteState::default(),
            jobs_drawer_open: false,
            profile,
            config,
            settings_draft,
            settings_dirty: false,
            selected_autostart_mode: AutoStartMode::Daemon,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::daemon::build_id().to_string(),
            },
            daemon_status: None,
            background_jobs: Vec::new(),
            deletion_mode: DeletionMode::Trash,
            confirm_modal: None,
            elevation_prompt: None,
            scan_summary: None,
            clean_summary: None,
            cleaner_item_outcomes: BTreeMap::new(),
            clean_banner_visible: false,
            selected_clean_ids: BTreeSet::new(),
            cleaner_category_filter: CleanerCategoryFilter::All,
            cleaner_risk_filter: RiskFilter::All,
            cleaner_admin_only: false,
            dev_idle_days,
            dev_include_recent: true,
            dev_sweep_days: CargoSweepOption::Off,
            external_volume_root: None,
            external_items: Vec::new(),
            selected_external_ids: BTreeSet::new(),
            external_total_bytes: 0,
            external_scan_duration_ms: None,
            cloud_storage: None,
            browser_domains: Vec::new(),
            dev_caches_subview: DevCachesSubView::DevCaches,
            ai_models: None,
            agent_storage: None,
            selected_agent_storage_ids: BTreeSet::new(),
            git_hygiene: None,
            dev_infra: None,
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
            auto_start_status: None,
            resources: None,
            hardware_health: None,
            predictive_smart_reports: Vec::new(),
            predictive_smart_trends: Vec::new(),
            process_network: Vec::new(),
            process_bandwidth: None,
            deep_sensors: None,
            boot_profile: None,
            cpu_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_rx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_tx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            monitor_live: true,
            process_sort: ProcessSort::Cpu,
            agents: None,
            cached_flattened_agents: Vec::new(),
            cached_filtered_agent_indices: Vec::new(),
            last_reap: None,
            agents_anomalies_only: false,
            selected_agent_pid: None,
            disk_subview: DiskSubView::SpaceLens,
            disk_root: PathBuf::new(),
            disk_breadcrumb: Vec::new(),
            disk_drill_scanning_path: None,
            disk_drill_scanned_paths: BTreeSet::new(),
            treemap_hovered_path: None,
            disk_tree: None,
            treemap_cache: disk::TreemapCache::default(),
            large_files: Vec::new(),
            hidden_space_insights: Vec::new(),
            hidden_insight_running: None,
            last_hidden_insight_result: None,
            large_min_size_mb: 50,
            large_age_filter: AgeThresholdFilter::Any,
            selected_large_paths: BTreeSet::new(),
            dupes_mode: DupesMode::Exact,
            duplicates: None,
            hygiene: None,
            selected_dupe_paths: BTreeSet::new(),
            selected_hygiene_paths: BTreeSet::new(),
            media_duplicates: None,
            selected_media_paths: BTreeSet::new(),
            media_max_distance: 6,
            media_include_video: false,
            broken_files: None,
            selected_broken_paths: BTreeSet::new(),
            last_zero_loss_dedupe: None,
            disk_snapshots: Vec::new(),
            selected_disk_snapshot_id: None,
            disk_snapshot_diff: None,
            last_disk_snapshot_export: None,
            volume_space_breakdown: None,
            disk_color_mode: DiskColorMode::ByType,
            collector_basket: CollectorBasket::new(),
            radar_subview: RadarSubView::WritersGrowth,
            radar_window: RadarWindow::Days7,
            radar_since_hours: 168,
            junk_report: None,
            radar_timer: None,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            sentinel_leftover_items: None,
            audit_logs: Vec::new(),
            audit_mode_filter: None,
            audit_outcome_filter: None,
            selected_audit_id: None,
            apps_subview: AppsSubView::Uninstaller,
            installed_apps: Vec::new(),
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
            selected_orphan_ids: BTreeSet::new(),
            outdated_report: None,
            outdated_manager_filter: None,
            universal_upgrade_plan: None,
            universal_upgrade_result: None,
            machine_bundle: None,
            machine_bundle_diff: None,
            startup_entries: Vec::new(),
            browser_extensions: Vec::new(),
            factory_reset_preview: None,
            forced_uninstall_preview: None,
            optimize_subview: OptimizeSubView::Rules,
            optimizations: None,
            selected_opt_id: None,
            opt_category_filter: None,
            opt_severity_filter: None,
            opt_actionable_only: false,
            pending_opt_confirm: None,
            last_opt_result: None,
            hygiene_timers: BTreeMap::new(),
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
            update_progress: None,
            update_prompt_after_check: false,
            recovery: RecoveryState::default(),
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
            diagnostic_logs: Vec::new(),
            log_filter: GuiLogFilter::default(),
            selected_log_id: None,
            log_detail_modal_open: false,
            unread_error_count: 0,
            logs_cleared_after: None,
            toasts: Vec::new(),
            next_toast_id: 1,
            next_synthetic_diag_id: 1,
            status_message: "Ready".to_string(),
            busy: false,
            active_slot_count: 0,
            running_tasks: Vec::new(),
            list_pages: BTreeMap::new(),
            #[cfg(feature = "rune-ui")]
            widgets: crate::widgets::GuiWidgets::default(),
        }
    }

    /// Creates an initial [`GuiState`] from an existing [`CoreBackend`].
    pub fn from_backend(backend: &dyn CoreBackend) -> Self {
        let mut state = Self::new(backend.profile(), backend.config());
        state.runtime_info = backend.runtime_info();
        state.disk_root = backend.paths().home;
        state
    }

    /// Returns the active UI language, honoring live preview edits when `settings_dirty` is set.
    pub fn active_lang(&self) -> Language {
        if self.settings_dirty {
            self.settings_draft.lang
        } else {
            self.config.lang
        }
    }

    /// Returns the active UI theme, honoring live preview edits when `settings_dirty` is set.
    pub fn active_theme(&self) -> ThemeKind {
        if self.settings_dirty {
            self.settings_draft.theme
        } else {
            self.config.theme
        }
    }

    /// Returns the active `minimize_to_tray` setting, honoring unsaved draft edits when dirty.
    pub fn active_minimize_to_tray(&self) -> bool {
        if self.settings_dirty {
            self.settings_draft.minimize_to_tray
        } else {
            self.config.minimize_to_tray
        }
    }

    /// Applies a single [`CoreEvent`] emitted by [`CoreBackend::execute`] to this state.
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.status_message = format!("Platform detected: {}", format_os(&profile.os));
                self.profile = *profile;
                self.sync_permissions_baseline();
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                self.status_message = format!(
                    "Scanning {module_id}: {scanned_files} files ({})",
                    format_bytes(found_bytes)
                );
            }
            CoreEvent::ScanCompleted(summary) => {
                self.cleaner_item_outcomes.clear();
                self.clean_banner_visible = false;
                let merged = cleaner::merge_scan_summary(self.scan_summary.take(), summary);
                self.sync_scan_summary(merged);
                if let Some(scan) = &self.scan_summary {
                    self.status_message = format!(
                        "Scan complete ({}): {} items, {} reclaimable",
                        format_scan_profile(scan.profile),
                        scan.items.len(),
                        format_bytes(scan.total_bytes)
                    );
                }
                self.busy = false;
            }
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => {
                self.status_message = format!(
                    "Cleaning {completed}/{total} ({} freed)",
                    format_bytes(freed_bytes)
                );
            }
            CoreEvent::CleanCompleted(summary) => {
                self.apply_clean_completed_event(summary);
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                if let Some(prompt) = &mut self.elevation_prompt {
                    prompt.submitting = false;
                    prompt.attempts = prompt.attempts.saturating_add(1);
                    prompt.error = Some(msg.clone());
                }
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Warn,
                    "broomie_gui::elevation",
                    format!("Authentication failed: {msg}"),
                    None,
                );
                self.push_diagnostic(entry, true);
                self.status_message = format!("Authentication failed: {msg}");
                self.busy = false;
            }
            CoreEvent::ResourceTick(snapshot) => {
                self.push_resource_history(&snapshot);
                self.status_message = format!(
                    "Resources: CPU {:.1}%, RAM {}/{}",
                    snapshot.cpu_total_percent,
                    format_bytes(snapshot.mem_used_bytes),
                    format_bytes(snapshot.mem_total_bytes)
                );
                self.resources = Some(*snapshot);
                self.busy = false;
            }
            CoreEvent::AgentTick(snapshot) => {
                let anomalies =
                    snapshot.zombie_count + snapshot.orphan_count + snapshot.runaway_count;
                self.status_message = format!(
                    "Agents: {} total ({} active, {anomalies} anomalies)",
                    snapshot.total_agents, snapshot.active_count
                );
                self.agents = Some(snapshot);
                self.rebuild_agent_cache();
                self.busy = false;
            }
            CoreEvent::AgentsReaped(report) => {
                if !report.failed.is_empty() {
                    for (pid, err) in &report.failed {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::agents",
                            format!("Failed to reap agent PID {pid}: {err}"),
                            None,
                        );
                        self.push_diagnostic(entry, false);
                    }
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Agents",
                        format!(
                            "Agent reap had {} failure(s) ({} reaped)",
                            report.failed.len(),
                            report.reaped_pids.len()
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Agents",
                        format!(
                            "Reaped {} agent(s){}",
                            report.reaped_pids.len(),
                            if report.dry_run { " (dry-run)" } else { "" }
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Agent reap{}: {} reaped, {} skipped, {} failed",
                    if report.dry_run { " (dry-run)" } else { "" },
                    report.reaped_pids.len(),
                    report.skipped_protected_pids.len(),
                    report.failed.len()
                );
                self.last_reap = Some(report);
                self.busy = false;
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.status_message = format!("Saved {count} hot directory snapshots");
                self.push_toast(
                    GuiToastLevel::Success,
                    "Junk Radar",
                    format!("Saved {count} directory snapshot(s)"),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::JunkReportReady(report) => {
                self.status_message = format!(
                    "Junk Radar: {} top writers, {} tracked dirs ({} net growth)",
                    report.top_writers.len(),
                    report.dir_growth.len(),
                    format_signed_bytes(report.total_growth_bytes)
                );
                self.junk_report = Some(report);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                self.status_message = format!(
                    "Configuration saved (idle threshold {}d, profile {})",
                    config.idle_days,
                    format_scan_profile(config.default_profile)
                );
                self.dev_idle_days = config.idle_days;
                self.config = config.clone();
                self.settings_draft = config;
                self.settings_dirty = false;
                for entry in &mut self.browser_domains {
                    entry.is_allowlisted = self
                        .config
                        .whitelist_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&entry.domain));
                }
                self.busy = false;
            }
            CoreEvent::AutoStartStatusReady(status) => {
                self.config.start_with_system = status.enabled;
                self.settings_draft.start_with_system = status.enabled;
                self.selected_autostart_mode = status.mode;
                let state_label = if status.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                self.status_message = format!(
                    "Start with System {state_label} ({} • {})",
                    format_autostart_backend(status.backend),
                    format_autostart_mode(status.mode),
                );
                self.auto_start_status = Some(status);
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
                if self.disk_drill_scanning_path.as_deref() == Some(tree.path.as_path())
                    && self.merge_disk_subtree(&tree)
                {
                    self.disk_drill_scanning_path = None;
                    self.disk_drill_scanned_paths.insert(tree.path.clone());
                    self.treemap_hovered_path = None;
                    self.treemap_cache.invalidate();
                    #[cfg(feature = "rune-ui")]
                    self.sync_active_disk_tree_widget();
                    self.status_message = format!(
                        "Disk scan ready: {} ({})",
                        tree.name,
                        format_bytes(tree.size_bytes)
                    );
                    self.busy = false;
                    return;
                }
                self.disk_drill_scanning_path = None;
                self.disk_drill_scanned_paths.clear();
                self.status_message = format!(
                    "Disk scan ready: {} ({})",
                    tree.name,
                    format_bytes(tree.size_bytes)
                );
                self.disk_root = tree.path.clone();
                self.disk_breadcrumb.clear();
                self.treemap_hovered_path = None;
                self.treemap_cache.invalidate();
                self.disk_tree = Some(tree);
                #[cfg(feature = "rune-ui")]
                self.sync_active_disk_tree_widget();
                self.busy = false;
            }
            CoreEvent::HiddenSpaceInsightsReady(insights) => {
                self.status_message = format!("Found {} hidden space insight(s)", insights.len());
                self.hidden_space_insights = insights;
                self.busy = false;
            }
            CoreEvent::HiddenSpaceInsightCleaned(result) => {
                self.hidden_insight_running = None;
                self.busy = false;
                let insight_label = self
                    .hidden_space_insights
                    .iter()
                    .find(|ins| ins.id == result.insight_id)
                    .map(|ins| ins.label.clone())
                    .unwrap_or_else(|| result.insight_id.clone());
                let lang = self.active_lang();
                if result.succeeded {
                    let msg = if result.reclaimed_bytes > 0 {
                        format!(
                            "{} ({insight_label} • {} freed)",
                            broomie_i18n::tr(lang, "disk.hidden_insight_result_ok"),
                            format_bytes(result.reclaimed_bytes)
                        )
                    } else {
                        format!(
                            "{} ({insight_label})",
                            broomie_i18n::tr(lang, "disk.hidden_insight_result_ok")
                        )
                    };
                    let detail = if !result.stdout.is_empty() {
                        Some(result.stdout.clone())
                    } else if !result.stderr.is_empty() {
                        Some(result.stderr.clone())
                    } else {
                        Some(result.command_display.clone())
                    };
                    self.status_message = msg.clone();
                    self.push_toast(GuiToastLevel::Success, "Hidden Space Insights", msg, detail);
                } else {
                    let err_reason = result
                        .error
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| (!result.stderr.is_empty()).then(|| result.stderr.clone()))
                        .unwrap_or_else(|| "Cleanup command failed".to_string());
                    let msg = format!(
                        "{} ({insight_label}): {err_reason}",
                        broomie_i18n::tr(lang, "disk.hidden_insight_result_fail")
                    );
                    let diag_detail = format!(
                        "insight_id={}\ncommand={}\nexit_code={:?}\nstdout={}\nstderr={}",
                        result.insight_id,
                        result.command_display,
                        result.exit_code,
                        result.stdout,
                        result.stderr
                    );
                    let entry = self.make_diagnostic(
                        DiagnosticLevel::Error,
                        "broomie_core::hidden_insights",
                        msg.clone(),
                        Some(diag_detail),
                    );
                    self.push_diagnostic(entry, true);
                    self.status_message = msg.clone();
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Hidden Space Insights",
                        msg,
                        Some(result.command_display.clone()),
                    );
                }
                self.last_hidden_insight_result = Some(result);
            }
            CoreEvent::LargeOldReady(entries) => {
                self.status_message = format!("Found {} large/old files", entries.len());
                self.large_files = entries;
                let present: BTreeSet<PathBuf> =
                    self.large_files.iter().map(|e| e.path.clone()).collect();
                self.selected_large_paths
                    .retain(|path| present.contains(path));
                self.busy = false;
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.status_message = format!(
                    "Duplicates: {} groups ({} wasted), {} empty dirs, {} broken symlinks",
                    duplicates.groups.len(),
                    format_bytes(duplicates.total_wasted_bytes),
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
                );
                self.duplicates = Some(duplicates);
                self.hygiene = Some(hygiene);
                self.prune_dupe_selection();
                if let Some(hyg) = &self.hygiene {
                    let present: BTreeSet<PathBuf> = hyg
                        .empty_dirs
                        .iter()
                        .chain(hyg.broken_symlinks.iter())
                        .cloned()
                        .collect();
                    self.selected_hygiene_paths.retain(|p| present.contains(p));
                }
                self.busy = false;
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.status_message =
                    format!("Radar timer ({}): {}", status.backend, status.detail);
                self.radar_timer = Some(status);
                self.busy = false;
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.status_message = format!("Loaded {} audit records", logs.len());
                self.audit_logs = logs;
                self.busy = false;
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                let count = entries.len();
                self.merge_diagnostic_logs(entries);
                self.status_message = format!("Loaded {count} diagnostic entries");
                self.busy = false;
            }
            CoreEvent::StartupListReady(entries) => {
                self.status_message = format!("Loaded {} startup entries", entries.len());
                self.startup_entries = entries;
                self.busy = false;
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                for entry in &mut self.startup_entries {
                    if entry.id == id {
                        entry.enabled = enabled;
                    }
                }
                self.status_message = format!(
                    "Startup entry {id} {}",
                    if enabled { "enabled" } else { "disabled" }
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Startup",
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.status_message = format!(
                    "Uninstaller: {} apps, {} remnants",
                    apps.len(),
                    remnants.len()
                );
                let keep_selected = self
                    .selected_app_id
                    .as_ref()
                    .is_some_and(|id| apps.iter().any(|a| &a.identifier == id));
                if !keep_selected {
                    self.selected_app_id = apps.first().map(|a| a.identifier.clone());
                }
                self.installed_apps = apps;
                self.app_remnants = remnants;
                self.busy = false;
            }
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            } => {
                if let Some(review) = &mut self.uninstall_review
                    && (review.app.identifier.eq_ignore_ascii_case(&app_identifier)
                        || review.app.name.eq_ignore_ascii_case(&app_identifier))
                {
                    review.scanning = false;
                    review.scan_error = None;
                    review.leftovers = remnants
                        .into_iter()
                        .map(|remnant| {
                            let is_personal_data =
                                broomie_core::analyzer::is_personal_user_data_remnant(
                                    &remnant.path,
                                    remnant.kind,
                                );
                            let selected = !self.uninstall_keep_data || !is_personal_data;
                            UninstallLeftoverChoice {
                                remnant,
                                selected,
                                is_personal_data,
                            }
                        })
                        .collect();
                }
                self.sync_uninstall_modal_totals();
                self.busy = false;
            }
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => {
                if let Some(warning) = &official_warning {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        "Uninstaller",
                        format!("{app_identifier}: {warning}"),
                        None,
                    );
                    self.status_message =
                        format!("Uninstaller warning ({app_identifier}): {warning}");
                }
                if !refs.is_empty() {
                    let first = &refs[0];
                    let detail = refs
                        .iter()
                        .map(|r| format!("{}:{} ({})", r.file.display(), r.line, r.matched_token))
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.push_toast(
                        GuiToastLevel::Info,
                        "Uninstaller",
                        format!(
                            "{app_identifier}: {} config reference(s) remain (e.g. {}:{})",
                            refs.len(),
                            first.file.display(),
                            first.line
                        ),
                        Some(detail),
                    );
                    if official_warning.is_none() {
                        self.status_message = format!(
                            "Found {} config reference(s) for {app_identifier}",
                            refs.len()
                        );
                    }
                }
                self.last_uninstall_refs = Some((app_identifier, refs, official_warning));
                self.busy = false;
            }
            CoreEvent::OptimizationsReady(report) => {
                let keep_selected = self
                    .selected_opt_id
                    .as_ref()
                    .is_some_and(|id| report.recommendations.iter().any(|r| &r.id == id));
                if !keep_selected {
                    self.selected_opt_id = report.recommendations.first().map(|r| r.id.clone());
                }
                if let Some(pending) = &self.pending_opt_confirm
                    && !report.recommendations.iter().any(|r| r.id == pending.id)
                {
                    self.pending_opt_confirm = None;
                }
                self.status_message = format!(
                    "Optimization scan complete: {} recommendation(s) ({} rules scanned)",
                    report.recommendations.len(),
                    report.scanned_rules
                );
                self.optimizations = Some(report);
                self.busy = false;
            }
            CoreEvent::OptimizationApplied(res) => {
                self.pending_opt_confirm = None;
                self.elevation_prompt = None;
                match res.outcome {
                    OptimizationOutcome::Applied => {
                        self.push_toast(
                            GuiToastLevel::Success,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::DryRun => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "Optimize",
                            format!("Dry-run: {} — {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Unchanged | OptimizationOutcome::Skipped => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Attention | OptimizationOutcome::Unavailable => {
                        self.push_toast(
                            GuiToastLevel::Warn,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Failed => {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::optimize",
                            format!("Optimization '{}' failed: {}", res.title, res.detail),
                            Some(format!(
                                "id={}\noutcome={}\ndry_run={}\ndetail={}",
                                res.id,
                                format_optimization_outcome(res.outcome),
                                res.dry_run,
                                res.detail
                            )),
                        );
                        self.push_diagnostic(entry, false);
                        self.push_toast(
                            GuiToastLevel::Error,
                            "Optimize",
                            format!("Failed: {} — {}", res.title, res.detail),
                            None,
                        );
                    }
                }
                self.status_message = format!(
                    "Optimization {} ({}): {}",
                    res.title,
                    format_optimization_outcome(res.outcome),
                    res.detail
                );
                self.last_opt_result = Some(res);
                self.busy = false;
            }
            CoreEvent::SmartCareReady(report) => {
                self.status_message = format!(
                    "Smart Care scan ready: {} safe item(s) ({}), {} skipped, {} optimization(s)",
                    report.safe_clean_items.len(),
                    format_bytes(report.safe_reclaimable_bytes),
                    report.skipped_non_safe_count,
                    report.optimizations.recommendations.len(),
                );
                self.smart_care_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::SmartCareApplied(res) => {
                if !res.dry_run && res.clean_summary.mode != DeletionMode::DryRun {
                    self.prune_cleaned_outcomes(&res.clean_summary);
                }
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                    .or_else(|| self.health_score().map(|h| h.score));
                let post_score = res.post_health.as_ref().map(|h| h.score);
                let health_label = match (pre_score, post_score) {
                    (Some(pre), Some(post)) => format!("Health {pre} -> {post}"),
                    (None, Some(post)) => format!("Health -> {post}"),
                    (Some(pre), None) => format!("Health {pre} -> n/a"),
                    (None, None) => "Health n/a".to_string(),
                };
                if res.clean_summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::smart_care",
                        &format!(
                            "Smart Care completed with {} failure(s)",
                            res.clean_summary.failed_count
                        ),
                        &res.clean_summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Smart Care",
                        format!(
                            "Smart Care completed with {} failure(s) ({} succeeded, {} freed) • {health_label}",
                            res.clean_summary.failed_count,
                            res.clean_summary.succeeded_count,
                            format_bytes(res.clean_summary.freed_bytes),
                        ),
                        None,
                    );
                } else {
                    let dry_tag = if res.dry_run { " (dry-run)" } else { "" };
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Smart Care",
                        format!(
                            "Smart Care{dry_tag}: {} freed ({} item(s), {} skipped) • {health_label}",
                            format_bytes(res.clean_summary.freed_bytes),
                            res.clean_summary.succeeded_count,
                            res.skipped_non_safe_or_elevated,
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Smart Care applied ({}): {} freed, {} succeeded, {} skipped, {} failed • {health_label}",
                    format_deletion_mode(res.clean_summary.mode),
                    format_bytes(res.clean_summary.freed_bytes),
                    res.clean_summary.succeeded_count,
                    res.skipped_non_safe_or_elevated,
                    res.clean_summary.failed_count,
                );
                self.last_smart_care_result = Some(*res);
                self.busy = false;
            }
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => {
                if summary.mode != DeletionMode::DryRun {
                    self.prune_cleaned_outcomes(&summary);
                }
                if summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::hygiene",
                        &format!(
                            "Hygiene profile '{profile_name}' completed with {} failure(s)",
                            summary.failed_count
                        ),
                        &summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Hygiene",
                        format!(
                            "Profile '{profile_name}' had {} failure(s) ({} succeeded)",
                            summary.failed_count, summary.succeeded_count
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Hygiene",
                        format!(
                            "Profile '{profile_name}': cleaned {} item(s) ({} freed)",
                            summary.succeeded_count,
                            format_bytes(summary.freed_bytes)
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Hygiene profile '{profile_name}' complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
                    format_deletion_mode(summary.mode),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count,
                    summary.skipped_count,
                    summary.failed_count
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                self.status_message = format!(
                    "Orphaned app data: {} entry(s) ({})",
                    entries.len(),
                    format_bytes(total_bytes)
                );
                let present: BTreeSet<String> = entries.iter().map(|e| e.id.clone()).collect();
                self.selected_orphan_ids.retain(|id| present.contains(id));
                self.orphaned_app_data = entries;
                self.busy = false;
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                self.status_message = format!(
                    "Outdated packages: {} update(s) across {} manager(s)",
                    report.packages.len(),
                    report.checked_managers.len()
                );
                self.outdated_report = Some(report);
                self.busy = false;
            }
            CoreEvent::HardwareHealthReady(snapshot) => {
                let battery_summary = snapshot
                    .battery
                    .as_ref()
                    .map(|b| format!("battery {}", b.detail))
                    .unwrap_or_else(|| "no battery".to_string());
                self.status_message = format!(
                    "Hardware health: {} SMART disk(s), {battery_summary}",
                    snapshot.smart_disks.len()
                );
                self.hardware_health = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.status_message =
                    format!("Process network: {} active process(es)", summaries.len());
                self.process_network = summaries;
                self.busy = false;
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                self.status_message = format!(
                    "Media duplicates: {} group(s) ({} reclaimable across {} image(s), {} audio, {} video)",
                    report.groups.len(),
                    format_bytes(report.total_wasted_bytes),
                    report.scanned_images,
                    report.scanned_audio,
                    report.scanned_video
                );
                self.media_duplicates = Some(report);
                self.prune_media_selection();
                self.busy = false;
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.status_message = format!(
                    "Integrity scan: {} broken file(s), {} mismatched extension(s) ({} scanned)",
                    report.broken_files.len(),
                    report.bad_extensions.len(),
                    report.scanned_files
                );
                let present: BTreeSet<PathBuf> = report
                    .broken_files
                    .iter()
                    .map(|e| e.path.clone())
                    .chain(report.bad_extensions.iter().map(|e| e.path.clone()))
                    .collect();
                self.selected_broken_paths
                    .retain(|path| present.contains(path));
                self.broken_files = Some(report);
                self.busy = false;
            }
            CoreEvent::SentinelEventsReady(events) => {
                self.status_message = format!("Sentinel: {} recent event(s)", events.len());
                self.sentinel_events = events;
                self.busy = false;
            }
            CoreEvent::SentinelStatusReady(status) => {
                self.status_message = format!("Sentinel ({}): {}", status.backend, status.detail);
                self.sentinel_status = Some(status);
                self.busy = false;
            }
            CoreEvent::SentinelEventAcknowledged { id } => {
                self.mark_sentinel_event_acknowledged(id);
                self.status_message = format!("Sentinel event #{id} acknowledged");
                self.push_toast(
                    GuiToastLevel::Success,
                    "Sentinel",
                    format!("Acknowledged event #{id}"),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => {
                self.status_message = format!(
                    "Hygiene timer '{profile_name}' ({}): {}",
                    status.backend, status.detail
                );
                self.hygiene_timers.insert(profile_name, status);
                self.busy = false;
            }
            CoreEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            } => {
                self.cleaner_item_outcomes.clear();
                self.clean_banner_visible = false;
                self.status_message = format!(
                    "External volume {}: {} item(s) ({})",
                    root.display(),
                    items.len(),
                    format_bytes(total_bytes)
                );
                let present: BTreeSet<String> = items.iter().map(|i| i.id.clone()).collect();
                self.selected_external_ids.retain(|id| present.contains(id));
                for item in &items {
                    if item.selected_by_default {
                        self.selected_external_ids.insert(item.id.clone());
                    }
                }
                self.external_volume_root = Some(root);
                self.external_items = items;
                self.external_total_bytes = total_bytes;
                self.external_scan_duration_ms = Some(duration_ms);
                self.busy = false;
            }
            CoreEvent::UpdateCheckReady(res) => {
                self.update_checking = false;
                let prev_latest = self
                    .update_check
                    .as_ref()
                    .filter(|u| u.update_available)
                    .map(|u| u.latest_version.as_str());
                if res.update_available && prev_latest != Some(res.latest_version.as_str()) {
                    self.update_banner_dismissed = false;
                }
                self.status_message = if res.update_available {
                    format!("Update available: v{}", res.latest_version)
                } else {
                    format!("Up to date (v{})", res.current_version)
                };
                let lang = self.config.lang;
                if std::mem::take(&mut self.update_prompt_after_check) {
                    if res.update_available {
                        if !self.update_applying && self.confirm_modal.is_none() {
                            self.confirm_modal = Some(build_apply_update_confirm_modal(
                                lang,
                                &res,
                                self.update_method,
                            ));
                        }
                    } else {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "Update",
                            format!(
                                "{} (v{})",
                                tr(lang, "update.up_to_date"),
                                res.current_version
                            ),
                            None,
                        );
                    }
                }
                self.update_check = Some(*res);
                self.busy = false;
            }
            CoreEvent::UpdateProgress(progress) => {
                self.update_applying = progress.stage != UpdateStage::Completed;
                self.status_message = format!(
                    "{} ({:.0}%)",
                    tr(self.config.lang, progress.stage.i18n_key()),
                    progress.overall_fraction() * 100.0
                );
                self.update_progress = Some(progress);
            }
            CoreEvent::UpdateApplied(res) => {
                let lang = self.config.lang;
                self.update_applying = false;
                self.update_banner_dismissed = true;
                self.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Completed,
                    format!("v{} -> v{}", res.previous_version, res.new_version),
                ));
                self.status_message = format!(
                    "{} v{} -> v{}",
                    tr(lang, "update.applied_title"),
                    res.previous_version,
                    res.new_version
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Update",
                    format!(
                        "{} {}",
                        self.status_message,
                        tr(lang, "update.restart_hint")
                    ),
                    None,
                );
                self.last_update_apply = Some(res);
                self.busy = false;
            }
            CoreEvent::TouchIdStatusReady(status) => {
                self.status_message = format!(
                    "Touch ID for sudo: {}",
                    if status.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
                self.touchid_status = Some(status);
                self.sync_touchid_permission();
                self.busy = false;
            }
            CoreEvent::TouchIdUpdated {
                status,
                dry_run,
                detail,
            } => {
                self.elevation_prompt = None;
                let tag = if dry_run { " (dry-run)" } else { "" };
                self.status_message = format!("Touch ID{tag}: {detail}");
                self.push_toast(
                    GuiToastLevel::Info,
                    "Touch ID",
                    self.status_message.clone(),
                    None,
                );
                self.touchid_status = Some(status);
                self.last_touchid_detail = Some(detail);
                self.sync_touchid_permission();
                self.busy = false;
            }
            CoreEvent::SlimCandidatesReady(candidates) => {
                let total_reclaim: u64 = candidates.iter().map(|c| c.reclaimable_bytes).sum();
                self.status_message = format!(
                    "Universal Apps: {} candidate(s), {} reclaimable",
                    candidates.len(),
                    format_bytes(total_reclaim)
                );
                let present: BTreeSet<PathBuf> =
                    candidates.iter().map(|c| c.bundle_path.clone()).collect();
                self.selected_slim_paths
                    .retain(|path| present.contains(path));
                self.slim_candidates = candidates;
                self.busy = false;
            }
            CoreEvent::SlimApplied(outcomes) => {
                self.elevation_prompt = None;
                let succeeded = outcomes.iter().filter(|o| o.error.is_none()).count();
                let failed = outcomes.iter().filter(|o| o.error.is_some()).count();
                self.status_message = format!(
                    "Universal App Slimmer: {succeeded} bundle(s) processed, {failed} failed"
                );
                let level = if failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(level, "App Slimmer", self.status_message.clone(), None);
                self.last_slim_outcomes = outcomes;
                self.busy = false;
            }
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => {
                self.status_message = if permission_notices.is_empty() {
                    format!(
                        "Recovery: {} audit session(s), {} trash item(s)",
                        sessions.len(),
                        items.len()
                    )
                } else {
                    format!(
                        "Recovery: {} audit session(s), {} trash item(s) (Full Disk Access required for ~/.Trash)",
                        sessions.len(),
                        items.len()
                    )
                };
                let live_ids: BTreeSet<String> = items.iter().map(|i| i.id.clone()).collect();
                self.recovery
                    .selected_trash_ids
                    .retain(|id| live_ids.contains(id));
                self.recovery.audit_undo_sessions = sessions;
                self.recovery.trash_items = items;
                self.recovery.trash_permission_notices = permission_notices;
                self.recovery.loaded_once = true;
                self.busy = false;
            }
            CoreEvent::SnapshotsReady(snaps) => {
                self.status_message = format!("Recovery: {} snapshot(s) detected", snaps.len());
                if self
                    .recovery
                    .selected_snapshot_id
                    .as_ref()
                    .is_none_or(|sid| !snaps.iter().any(|s| &s.id == sid))
                {
                    self.recovery.selected_snapshot_id = snaps.first().map(|s| s.id.clone());
                }
                self.recovery.snapshots = snaps;
                self.busy = false;
            }
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => {
                self.recovery.selected_snapshot_id = Some(snapshot_id);
                self.recovery.snapshot_rel_path = rel_path;
                self.recovery.selected_snapshot_paths.clear();
                self.recovery.snapshot_entries = entries;
                self.busy = false;
            }
            CoreEvent::RecoveryDrivesReady(drives) => {
                if self.recovery.selected_source_path.is_none()
                    && let Some(first) = drives.first()
                {
                    self.recovery.selected_source_path = Some(first.device_path.clone());
                }
                self.recovery.drives = drives;
                self.busy = false;
            }
            CoreEvent::DriveInspectionReady(inspection) => {
                self.recovery.selected_source_path = Some(inspection.drive.device_path.clone());
                if let Some(ref notice) = inspection.permission_notice {
                    self.status_message = format!(
                        "Recovery: {} requires elevation to inspect raw sectors",
                        notice.path.display()
                    );
                }
                self.recovery.inspection = Some(*inspection);
                self.busy = false;
            }
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => {
                self.recovery.selected_source_path = Some(source_path);
                self.recovery.sector_hex_offset = offset;
                self.recovery.sector_hex_bytes = bytes;
                self.busy = false;
            }
            CoreEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => {
                if self.recovery.export_dest_dir.as_ref() == Some(&dest_dir) {
                    self.recovery.dest_check =
                        Some((source_path.clone(), dest_dir.clone(), check.clone()));
                }
                if self.recovery.image_dest_path.as_ref() == Some(&dest_dir) {
                    self.recovery.image_dest_check = Some((source_path, dest_dir, check));
                }
                self.busy = false;
            }
            CoreEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => {
                self.recovery.active_session_id = Some(session_id);
                self.recovery.scanning = true;
                self.status_message = format!(
                    "Recovery scan ({}): {} candidate(s)",
                    progress.phase, progress.candidates_found
                );
                self.recovery.scan_progress = Some(progress);
            }
            CoreEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => {
                self.recovery.active_session_id = Some(session_id);
                self.recovery.upsert_candidate(*candidate);
            }
            CoreEvent::RecoveryScanCompleted {
                session_id,
                mut summary,
                virtual_tree,
            } => {
                self.recovery.scanning = false;
                self.recovery.active_session_id = Some(session_id);
                if !summary.candidates.is_empty() {
                    self.recovery
                        .set_candidates(std::mem::take(&mut summary.candidates));
                }
                self.recovery.virtual_tree = virtual_tree;
                if let Some(focused) = self.recovery.focused_candidate_id
                    && !self.recovery.candidate_index.contains_key(&focused)
                {
                    self.recovery.focused_candidate_id = None;
                    self.recovery.preview = None;
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.recovery_preview_pixels = None;
                    }
                }
                #[cfg(feature = "rune-ui")]
                self.widgets.sync_recovery_tree(&self.recovery.virtual_tree);
                self.status_message = format!(
                    "Recovery scan finished: {} candidate(s) on {}",
                    self.recovery.candidates.len(),
                    summary.filesystem
                );
                self.recovery.scan_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::DiskImageProgress(progress) => {
                self.recovery.imaging = true;
                self.status_message = format!(
                    "Disk imaging: {} / {} ({} unreadable)",
                    format_bytes(progress.bytes_done),
                    format_bytes(progress.total_bytes),
                    format_bytes(progress.bytes_unreadable)
                );
                self.recovery.image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.status_message = format!(
                    "Disk image {} ({} written, {} unreadable)",
                    if summary.cancelled {
                        "paused/cancelled"
                    } else {
                        "complete"
                    },
                    format_bytes(summary.bytes_written),
                    format_bytes(summary.bytes_unreadable)
                );
                self.push_toast(
                    level,
                    "Disk Imaging",
                    self.status_message.clone(),
                    Some(summary.image_path.display().to_string()),
                );
                self.recovery.image_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            } => {
                self.recovery.active_session_id = Some(session_id);
                self.recovery.focused_candidate_id = Some(candidate_id);
                #[cfg(feature = "rune-ui")]
                self.widgets.sync_recovery_preview_pixels(&preview);
                self.recovery.preview = Some(preview);
                self.busy = false;
            }
            CoreEvent::RecoveryExportCompleted(summary) => {
                self.recovery.exporting = false;
                let level = if summary.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                let tag = if summary.dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Recovery export{tag}: {} succeeded, {} skipped, {} failed ({})",
                    summary.succeeded,
                    summary.skipped,
                    summary.failed,
                    format_bytes(summary.bytes_written)
                );
                self.push_toast(level, "Recovery", self.status_message.clone(), None);
                self.recovery.last_export_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::RecoverySessionsReady(sessions) => {
                self.recovery.sessions = sessions;
                self.busy = false;
            }
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => {
                let next_source = PathBuf::from(&session.source_path);
                let source_changed =
                    self.recovery.selected_source_path.as_ref() != Some(&next_source);
                self.recovery.active_session_id = Some(session.id.clone());
                self.recovery.selected_source_path = Some(next_source);
                if source_changed {
                    self.recovery.inspection = None;
                    self.recovery.dest_check = None;
                    self.recovery.image_dest_check = None;
                    self.recovery.sector_hex_offset = 0;
                    self.recovery.sector_hex_bytes.clear();
                }
                self.recovery.set_candidates(candidates);
                self.recovery.virtual_tree = virtual_tree;
                #[cfg(feature = "rune-ui")]
                {
                    self.widgets.sync_recovery_tree(&self.recovery.virtual_tree);
                    self.widgets.recovery_preview_pixels = None;
                    if source_changed {
                        self.widgets.recovery_hex_offset_edit.text = "0".to_string();
                    }
                }
                self.recovery.selected_candidate_ids.clear();
                self.recovery.focused_candidate_id = None;
                self.recovery.preview = None;
                self.recovery.scan_summary = None;
                self.recovery.scan_progress = None;
                self.status_message = format!(
                    "Loaded recovery session {}: {} candidate(s)",
                    session.id,
                    self.recovery.candidates.len()
                );
                self.busy = false;
            }
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => {
                if deleted {
                    self.recovery.sessions.retain(|s| s.id != session_id);
                    if self.recovery.active_session_id.as_deref() == Some(session_id.as_str()) {
                        self.recovery.active_session_id = None;
                        self.recovery.clear_candidates();
                        self.recovery.virtual_tree.clear();
                        #[cfg(feature = "rune-ui")]
                        {
                            self.widgets.sync_recovery_tree(&[]);
                            self.widgets.recovery_preview_pixels = None;
                        }
                        self.recovery.selected_candidate_ids.clear();
                        self.recovery.focused_candidate_id = None;
                        self.recovery.preview = None;
                        self.recovery.scan_summary = None;
                        self.recovery.scan_progress = None;
                    }
                    self.status_message = format!("Deleted recovery session {session_id}");
                }
                self.busy = false;
            }
            CoreEvent::CloudStorageReady(summary) => {
                self.status_message = format!(
                    "Cloud storage: {} hydrated ({} file(s), {} placeholders)",
                    format_bytes(summary.total_hydrated_bytes),
                    summary.total_hydrated_files,
                    summary.total_dataless_placeholders
                );
                self.cloud_storage = Some(*summary);
                self.busy = false;
            }
            CoreEvent::ZeroLossDedupeCompleted(report) => {
                let title = broomie_i18n::tr(self.config.lang, "dedupe.reclaimed_zero_loss");
                let summary_msg = format!(
                    "{title}: {} ({} succeeded, {} skipped, {} failed){}",
                    format_bytes(report.total_reclaimed_bytes),
                    report.succeeded_count,
                    report.skipped_unsupported_count,
                    report.failed_count,
                    if report.dry_run { " [Dry-Run]" } else { "" }
                );
                let level = if report.failed_count > 0
                    || (report.skipped_unsupported_count > 0 && report.succeeded_count == 0)
                {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                if !report.dry_run {
                    for item in &report.results {
                        if item.succeeded {
                            self.selected_dupe_paths.remove(&item.target);
                        }
                    }
                }
                self.status_message = summary_msg.clone();
                self.push_toast(level, "Deduplicate", summary_msg, None);
                self.last_zero_loss_dedupe = Some(*report);
                self.busy = false;
            }
            CoreEvent::DiskSnapshotSaved(summary) => {
                let id = summary.id.clone();
                self.disk_snapshots.retain(|s| s.id != id);
                self.disk_snapshots.insert(0, summary.clone());
                self.selected_disk_snapshot_id = Some(id.clone());
                self.status_message = format!(
                    "Saved disk snapshot {id} ({}, {})",
                    summary.root_path,
                    format_bytes(summary.total_bytes)
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Disk Snapshot",
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DiskSnapshotsReady(snapshots) => {
                let keep_sel = self
                    .selected_disk_snapshot_id
                    .as_ref()
                    .is_some_and(|id| snapshots.iter().any(|s| &s.id == id));
                if !keep_sel {
                    self.selected_disk_snapshot_id = snapshots.first().map(|s| s.id.clone());
                }
                self.status_message = format!("Loaded {} disk snapshot(s)", snapshots.len());
                self.disk_snapshots = snapshots;
                self.busy = false;
            }
            CoreEvent::DiskSnapshotDiffReady(diff) => {
                self.status_message = format!(
                    "Disk snapshot diff: {} -> {} (net {})",
                    format_bytes(diff.before_total_bytes),
                    format_bytes(diff.after_total_bytes),
                    format_signed_i128_bytes(diff.net_delta_bytes)
                );
                self.disk_snapshot_diff = Some(*diff);
                self.busy = false;
            }
            CoreEvent::DiskSnapshotDeleted { id, deleted } => {
                if deleted {
                    self.disk_snapshots.retain(|s| s.id != id);
                    if self.selected_disk_snapshot_id.as_deref() == Some(id.as_str()) {
                        self.selected_disk_snapshot_id =
                            self.disk_snapshots.first().map(|s| s.id.clone());
                    }
                    self.status_message = format!("Deleted disk snapshot {id}");
                    self.push_toast(
                        GuiToastLevel::Info,
                        "Disk Snapshot",
                        self.status_message.clone(),
                        None,
                    );
                }
                self.busy = false;
            }
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            } => {
                self.status_message = format!(
                    "Exported ncdu snapshot to {} ({})",
                    out_path.display(),
                    format_bytes(bytes_written)
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Disk Snapshot",
                    self.status_message.clone(),
                    None,
                );
                self.last_disk_snapshot_export = Some((out_path, bytes_written));
                self.busy = false;
            }
            CoreEvent::AppFactoryResetReady { app, remnants } => {
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = format!(
                    "Factory reset for {}: {} remnant(s) ({})",
                    app.name,
                    remnants.len(),
                    format_bytes(total_bytes)
                );
                if remnants.is_empty() {
                    self.push_toast(
                        GuiToastLevel::Info,
                        "Apps",
                        format!("No resettable config/cache remnants found for {}", app.name),
                        None,
                    );
                }
                self.factory_reset_preview = Some((*app, remnants));
                self.busy = false;
            }
            CoreEvent::ForcedUninstallReady { target, remnants } => {
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = format!(
                    "Forced uninstall scan for {}: {} remnant(s) ({})",
                    target.display(),
                    remnants.len(),
                    format_bytes(total_bytes)
                );
                self.forced_uninstall_preview = Some((target, remnants));
                self.busy = false;
            }
            CoreEvent::SentinelLeftoverItemsReady { event_id, items } => {
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                self.status_message = format!(
                    "Sentinel event #{event_id}: {} leftover item(s) ({})",
                    items.len(),
                    format_bytes(total_bytes)
                );
                self.sentinel_leftover_items = Some((event_id, items.clone()));
                if items.is_empty() {
                    self.push_toast(
                        GuiToastLevel::Info,
                        "Sentinel",
                        format!("No cleanable leftover files found for event #{event_id}"),
                        None,
                    );
                } else {
                    let lang = self.config.lang;
                    self.confirm_modal = Some(GuiConfirmModal {
                        title: broomie_i18n::tr(lang, "apps.sentinel_clean_leftovers").to_string(),
                        message: format!(
                            "Move {} leftover item(s) ({}) from Sentinel event #{event_id} to Trash?",
                            items.len(),
                            format_bytes(total_bytes)
                        ),
                        is_danger: false,
                        requires_checkbox: false,
                        danger_acknowledged: false,
                        item_count: items.len(),
                        total_bytes,
                        mode: Some(DeletionMode::Trash),
                        action: GuiConfirmAction::CleanItems {
                            section: GuiSection::JunkRadar,
                            items,
                            mode: DeletionMode::Trash,
                        },
                    });
                }
                self.busy = false;
            }
            CoreEvent::BrowserDomainStorageReady(entries) => {
                self.status_message =
                    format!("Browser domain storage: {} domain(s)", entries.len());
                self.browser_domains = entries;
                self.busy = false;
            }
            CoreEvent::BrowserExtensionsReady(extensions) => {
                let risky = extensions
                    .iter()
                    .filter(|e| !e.risk_flags.is_empty())
                    .count();
                self.status_message = format!(
                    "Browser extensions: {} installed ({risky} flagged)",
                    extensions.len()
                );
                self.browser_extensions = extensions;
                self.busy = false;
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                let failing = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Failing)
                    .count();
                let warning = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Warning)
                    .count();
                self.status_message = format!(
                    "Predictive S.M.A.R.T.: {} drive(s) ({failing} failing, {warning} warning)",
                    reports.len()
                );
                self.predictive_smart_reports = reports;
                self.predictive_smart_trends = trends;
                self.busy = false;
            }
            CoreEvent::CleanupPlanReady(plan) => {
                let sha_short: String = plan.plan_sha256.chars().take(12).collect();
                self.status_message = format!(
                    "Cleanup plan ready: {} item(s) ({}) • sha256:{sha_short}...",
                    plan.items.len(),
                    format_bytes(plan.total_bytes)
                );
                self.last_cleanup_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::AiModelsReady(inventory) => {
                self.status_message = format!(
                    "AI models: {} model(s), {} orphan(s), {} duplicate cluster(s) ({})",
                    inventory.models.len(),
                    inventory.orphan_blobs.len(),
                    inventory.duplicate_clusters.len(),
                    format_bytes(inventory.total_bytes)
                );
                self.ai_models = Some(*inventory);
                self.busy = false;
            }
            CoreEvent::AgentStorageReady(report) => {
                let present: BTreeSet<String> =
                    report.entries.iter().map(|e| e.id.clone()).collect();
                self.selected_agent_storage_ids
                    .retain(|id| present.contains(id));
                for entry in &report.entries {
                    if entry.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(entry.id.clone());
                    }
                }
                self.status_message = format!(
                    "Agent storage: {} store(s) ({})",
                    report.entries.len(),
                    format_bytes(report.total_bytes)
                );
                self.agent_storage = Some(*report);
                self.busy = false;
            }
            CoreEvent::GitHygieneReady(report) => {
                let orphaned = report.worktrees.iter().filter(|w| w.is_orphaned).count();
                self.status_message = format!(
                    "Git hygiene: {} repo(s), {orphaned} orphaned worktree(s) ({})",
                    report.repos.len(),
                    format_bytes(report.total_orphaned_worktree_bytes)
                );
                self.git_hygiene = Some(*report);
                self.busy = false;
            }
            CoreEvent::DevInfraReady(inventory) => {
                let total_entries = inventory.xcode.entries.len()
                    + inventory.android_gradle.entries.len()
                    + inventory.toolchains.entries.len()
                    + inventory.containers.images.len()
                    + inventory.vm_disks.disks.len();
                self.status_message = format!(
                    "Dev infra: {total_entries} entry(s), containers {} reclaimable",
                    format_bytes(inventory.containers.total_reclaimable_bytes)
                );
                self.dev_infra = Some(*inventory);
                self.busy = false;
            }
            CoreEvent::PersistenceAuditReady(report) => {
                self.status_message = format!(
                    "Persistence audit: {} total ({} unsigned, {} invalid, {} missing)",
                    report.total_count,
                    report.unsigned_count,
                    report.invalid_sig_count,
                    report.missing_binary_count
                );
                self.persistence_audit = Some(*report);
                self.busy = false;
            }
            CoreEvent::VirusTotalHashReady(verdict) => {
                let flagged = verdict.malicious + verdict.suspicious;
                let level = if flagged > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Info
                };
                self.status_message = format!("VirusTotal: {}", verdict.detail);
                self.push_toast(level, "VirusTotal", verdict.detail.clone(), None);
                self.last_vt_verdict = Some(verdict);
                self.busy = false;
            }
            CoreEvent::FileMetadataReady(report) => {
                self.status_message = format!(
                    "Metadata inspection: {} finding(s){} ({} removable)",
                    report.findings.len(),
                    if report.has_gps { " [GPS]" } else { "" },
                    format_bytes(report.removable_bytes)
                );
                self.metadata_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::MetadataScrubCompleted(results) => {
                let scrubbed_count = results.iter().filter(|r| r.scrubbed).count();
                let dry_run = results.iter().any(|r| r.dry_run);
                let tag = if dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Metadata scrub{tag}: {} file(s) processed ({scrubbed_count} scrubbed)",
                    results.len()
                );
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    "Metadata Scrubber",
                    self.status_message.clone(),
                    None,
                );
                self.last_scrub_results = results;
                self.busy = false;
            }
            CoreEvent::OsTracesReady(entries) => {
                self.status_message = format!("OS activity traces: {} entry(s)", entries.len());
                self.os_traces = entries;
                self.busy = false;
            }
            CoreEvent::SecretHygieneReady(report) => {
                self.status_message = format!(
                    "Secret hygiene: {} finding(s) across {} scanned file(s) ({} high)",
                    report.findings.len(),
                    report.scanned_files,
                    report.high_count
                );
                self.secret_hygiene = Some(*report);
                self.busy = false;
            }
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode: _,
                new_mode,
                dry_run,
                detail,
            } => {
                if !dry_run
                    && new_mode == Some(0o600)
                    && let Some(report) = &mut self.secret_hygiene
                {
                    for f in &mut report.findings {
                        if f.path == path {
                            f.can_fix_permissions = false;
                            f.redacted_preview = "mode=0600 (fixed)".to_string();
                        }
                    }
                }
                self.status_message = detail.clone();
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    "SSH Permissions",
                    detail,
                    None,
                );
                self.busy = false;
            }
            CoreEvent::PrivacyPermissionsReady(report) => {
                self.status_message =
                    format!("Privacy permissions: {} entry(s)", report.entries.len());
                self.privacy_permissions = Some(*report);
                self.busy = false;
            }
            CoreEvent::VolumeSanitizationReady(profile) => {
                self.status_message = format!(
                    "Volume sanitization: {} (SSD={}, CoW={})",
                    profile.filesystem.as_deref().unwrap_or("unknown"),
                    profile
                        .is_ssd
                        .map(|b| if b { "yes" } else { "no" })
                        .unwrap_or("unknown"),
                    if profile.is_cow_fs { "yes" } else { "no" }
                );
                self.volume_sanitization = Some(profile);
                self.busy = false;
            }
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => {
                self.status_message = format!(
                    "Volume space breakdown: {} scanned / {} used ({} purgeable)",
                    format_bytes(breakdown.scanned_bytes),
                    format_bytes(breakdown.used_bytes),
                    format_bytes(breakdown.purgeable_bytes),
                );
                self.volume_space_breakdown = Some(*breakdown);
                self.busy = false;
            }
            CoreEvent::UniversalUpgradePlanReady(plan) => {
                self.status_message = format!(
                    "Universal upgrade plan: {} ready, {} pinned, {} cooldown, {} manual",
                    plan.ready_count,
                    plan.skipped_pinned_count,
                    plan.skipped_cooldown_count,
                    plan.manual_only_count,
                );
                self.universal_upgrade_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::UniversalUpgradeApplied(res) => {
                let tag = if res.dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Universal upgrade{tag}: {} succeeded, {} failed, {} skipped",
                    res.succeeded, res.failed, res.skipped
                );
                let level = if res.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    level,
                    "Universal Upgrade",
                    self.status_message.clone(),
                    None,
                );
                self.universal_upgrade_result = Some(*res);
                self.busy = false;
            }
            CoreEvent::MachineBundleReady { bundle, saved_path } => {
                let path_note = saved_path
                    .as_ref()
                    .map(|p| format!(" -> {}", p.display()))
                    .unwrap_or_default();
                self.status_message = format!(
                    "Machine bundle exported: {} package(s), {} Sparkle app(s){path_note}",
                    bundle.packages.len(),
                    bundle.sparkle_apps.len(),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Machine Bundle",
                    self.status_message.clone(),
                    saved_path.map(|p| p.display().to_string()),
                );
                self.machine_bundle = Some(*bundle);
                self.busy = false;
            }
            CoreEvent::MachineBundleDiffReady(diff) => {
                self.status_message = format!(
                    "Bundle diff: +{} added, -{} removed, ~{} changed ({} unchanged)",
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len(),
                    diff.unchanged_count,
                );
                self.machine_bundle_diff = Some(*diff);
                self.busy = false;
            }
            CoreEvent::DdrescueProgress(prog) => {
                self.recovery.imaging = true;
                self.status_message = format!(
                    "ddrescue {} pass {}: {} rescued / {} ({} bad)",
                    prog.phase,
                    prog.pass,
                    format_bytes(prog.bytes_rescued),
                    format_bytes(prog.total_bytes),
                    format_bytes(prog.bytes_bad),
                );
                self.recovery.ddrescue_progress = Some(prog);
            }
            CoreEvent::DdrescueCompleted(summary) => {
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.status_message = format!(
                    "ddrescue {} ({} rescued, {} bad, mapfile {})",
                    if summary.cancelled {
                        "paused/cancelled"
                    } else {
                        "complete"
                    },
                    format_bytes(summary.bytes_rescued),
                    format_bytes(summary.bytes_bad),
                    summary.mapfile_path.display(),
                );
                self.push_toast(
                    level,
                    "ddrescue Imager",
                    self.status_message.clone(),
                    Some(summary.mapfile_path.display().to_string()),
                );
                self.recovery.ddrescue_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::LostPartitionsReady(report) => {
                self.status_message = format!(
                    "Lost partition search: {} partition(s) found on {}",
                    report.partitions.len(),
                    report.source_path.display(),
                );
                self.recovery.lost_partitions = Some(*report);
                self.busy = false;
            }
            CoreEvent::ProcessBandwidthReady(snap) => {
                self.status_message = format!(
                    "Process bandwidth: RX {}/s, TX {}/s ({} process(es))",
                    format_bytes(snap.total_rx_bytes_per_sec),
                    format_bytes(snap.total_tx_bytes_per_sec),
                    snap.processes.len(),
                );
                self.process_bandwidth = Some(*snap);
                self.busy = false;
            }
            CoreEvent::DeepSensorsReady(snap) => {
                self.status_message = format!(
                    "Deep sensors: {} GPU(s), {} GPU process(es)",
                    snap.gpus.len(),
                    snap.process_gpu_usage.len(),
                );
                self.deep_sensors = Some(*snap);
                self.busy = false;
            }
            CoreEvent::BootProfileReady(report) => {
                self.status_message = format!(
                    "Boot profile: {} ms ({} phase(s), {} slow service(s))",
                    report.total_boot_ms,
                    report.phases.len(),
                    report.slowest_services.len(),
                );
                self.boot_profile = Some(*report);
                self.busy = false;
            }
            CoreEvent::InstallBaselineReady(snapshot) => {
                self.status_message = format!(
                    "Captured install baseline '{}' ({} entries)",
                    snapshot.label,
                    snapshot.entries.len(),
                );
                self.install_baseline = Some(*snapshot);
                self.busy = false;
            }
            CoreEvent::InstallDiffReady(report) => {
                self.status_message = format!(
                    "Install diff '{}': {} added, {} modified ({})",
                    report.app_name,
                    report.added_paths.len(),
                    report.modified_paths.len(),
                    format_bytes(report.total_added_bytes),
                );
                let rec = InstallTraceRecord {
                    id: report.trace_id.clone(),
                    app_name: report.app_name.clone(),
                    created_at: report.completed_at,
                    roots: report
                        .roots
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                    added_paths: report
                        .added_paths
                        .iter()
                        .map(|p| p.path.to_string_lossy().into_owned())
                        .collect(),
                    modified_paths: report
                        .modified_paths
                        .iter()
                        .map(|p| p.path.to_string_lossy().into_owned())
                        .collect(),
                    total_added_bytes: report.total_added_bytes,
                };
                self.install_traces.retain(|t| t.id != rec.id);
                self.install_traces.insert(0, rec);
                self.install_diff_report = Some(*report);
                self.push_toast(
                    GuiToastLevel::Success,
                    "Install Trace",
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::InstallTracesReady(records) => {
                self.status_message = format!("Loaded {} install trace(s)", records.len());
                self.install_traces = records;
                self.busy = false;
            }
            CoreEvent::InstallTraceDeleted { id, deleted } => {
                if deleted {
                    self.install_traces.retain(|t| t.id != id);
                    self.status_message = format!("Deleted install trace {id}");
                } else {
                    self.status_message = format!("Install trace {id} not found");
                }
                self.busy = false;
            }
            CoreEvent::VaultProtected(outcome) => {
                let item = &outcome.entry;
                let rec = VaultEntryRecord {
                    id: item.id.clone(),
                    original_path: item.original_path.to_string_lossy().into_owned(),
                    vault_path: item.vault_path.to_string_lossy().into_owned(),
                    size_bytes: item.size_bytes,
                    blake3_hex: item.content_hash.clone(),
                    created_at: item.created_at,
                    expires_at: item.expires_at,
                    watched_root: item.watched_root.to_string_lossy().into_owned(),
                    used_cow_clone: item.used_cow_clone,
                };
                self.recovery.vault_entries.retain(|e| e.id != rec.id);
                self.recovery.vault_entries.insert(0, rec);
                self.status_message = format!(
                    "Protected {} in Recovery Vault ({}, {})",
                    item.original_path.display(),
                    format_bytes(item.size_bytes),
                    if item.used_cow_clone {
                        "CoW Reflink"
                    } else {
                        "Full Copy"
                    },
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Recovery Vault",
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_protect = Some(*outcome);
                self.busy = false;
            }
            CoreEvent::VaultEntriesReady(entries) => {
                self.status_message = format!("Loaded {} Recovery Vault entry(s)", entries.len());
                self.recovery.vault_entries = entries;
                self.busy = false;
            }
            CoreEvent::VaultRestored(outcome) => {
                self.status_message = format!(
                    "Vault restore {}: {} ({})",
                    if outcome.dry_run {
                        "preview"
                    } else {
                        "complete"
                    },
                    outcome.destination.display(),
                    format_bytes(outcome.bytes_written),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Recovery Vault",
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_restore = Some(*outcome);
                self.busy = false;
            }
            CoreEvent::VaultPruned(summary) => {
                self.status_message = format!(
                    "Pruned {} expired vault entry(s) ({} freed)",
                    summary.removed_count,
                    format_bytes(summary.freed_bytes),
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    "Recovery Vault",
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_prune = Some(summary);
                self.busy = false;
            }
            CoreEvent::Mp4RepairCompleted(report) => {
                self.status_message = format!(
                    "MP4/MOV repair {}: {} video / {} audio samples ({})",
                    if report.dry_run {
                        "dry-run"
                    } else {
                        "complete"
                    },
                    report.reconstructed_video_samples,
                    report.reconstructed_audio_samples,
                    format_bytes(report.bytes_written),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "MP4 Repair",
                    self.status_message.clone(),
                    Some(report.output_path.display().to_string()),
                );
                self.recovery.last_mp4_repair = Some(*report);
                self.busy = false;
            }
            CoreEvent::SpaceReclaimedAnalyticsReady(analytics) => {
                self.status_message = format!(
                    "Reclaimed analytics ({}d): {} across {} item(s)",
                    analytics.days,
                    format_bytes(analytics.total_bytes),
                    analytics.total_items,
                );
                self.space_reclaimed_analytics = Some(*analytics);
                self.busy = false;
            }
            CoreEvent::SmartCareContextReady(evaluation) => {
                self.status_message = if evaluation.should_run {
                    format!(
                        "Smart Care context ready ({} low-disk alert(s))",
                        evaluation.low_disk_alerts.len()
                    )
                } else {
                    format!(
                        "Smart Care context deferred ({} reason(s), {} low-disk alert(s))",
                        evaluation.defer_reasons.len(),
                        evaluation.low_disk_alerts.len()
                    )
                };
                self.smart_care_context = Some(*evaluation);
                self.busy = false;
            }
            CoreEvent::CleanerMlImported(report) => {
                self.status_message = format!(
                    "CleanerML '{}': {} rule(s) imported, {} warning(s), {} rejected",
                    report.source_label,
                    report.imported_rules.len(),
                    report.warnings.len(),
                    report.rejected_entries.len(),
                );
                let level = if report.rejected_entries.is_empty() {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.push_toast(level, "Rule Linter", self.status_message.clone(), None);
                self.cleanerml_import_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => {
                self.status_message = format!(
                    "Community rule '{}' {} ({} warning(s))",
                    rule_id,
                    if dry_run {
                        "validated (dry-run)"
                    } else {
                        "installed"
                    },
                    warnings.len(),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    "Community Rules",
                    self.status_message.clone(),
                    Some(path.display().to_string()),
                );
                self.community_rule_install_outcome = Some((path, rule_id, warnings, dry_run));
                self.busy = false;
            }
            CoreEvent::PackageOwnershipReady(report) => {
                self.status_message = format!(
                    "Package Lens: {} packaged ({}), {} unpackaged ({})",
                    report.pkg_owned_files,
                    format_bytes(report.pkg_owned_bytes),
                    report.unpackaged_files,
                    format_bytes(report.unpackaged_bytes),
                );
                self.package_ownership = Some(*report);
                self.busy = false;
            }
            CoreEvent::Error(msg) => {
                if let Some(prompt) = &mut self.elevation_prompt
                    && prompt.submitting
                {
                    prompt.submitting = false;
                    prompt.error = Some(msg.clone());
                }
                if let Some(review) = &mut self.uninstall_review
                    && review.scanning
                {
                    review.scanning = false;
                    review.scan_error = Some(msg.clone());
                }
                self.update_checking = false;
                self.update_applying = false;
                self.update_progress = None;
                self.update_prompt_after_check = false;
                self.disk_drill_scanning_path = None;
                self.recovery.scanning = false;
                self.recovery.imaging = false;
                self.recovery.exporting = false;
                let detail = Some(format!(
                    "section={:?}\nbackend={:?}",
                    self.section, self.runtime_info.mode
                ));
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Error,
                    "broomie_gui::core",
                    msg.clone(),
                    detail,
                );
                self.push_diagnostic(entry, true);
                self.status_message = format!("Error: {msg}");
                self.busy = false;
            }
        }
    }

    /// Returns `(page, total_pages, start_idx, end_idx)` clamped to `total_items`.
    pub fn list_page_window(
        &self,
        kind: GuiListKind,
        total_items: usize,
        page_size: usize,
    ) -> (usize, usize, usize, usize) {
        if total_items == 0 || page_size == 0 {
            return (0, 1, 0, 0);
        }
        let total_pages = total_items.div_ceil(page_size);
        let raw = self.list_pages.get(&kind).copied().unwrap_or(0);
        let page = raw.min(total_pages.saturating_sub(1));
        let start = page * page_size;
        let end = (start + page_size).min(total_items);
        (page, total_pages, start, end)
    }

    /// Resets the pagination cursor for `kind` back to page 0.
    pub fn reset_list_page(&mut self, kind: GuiListKind) {
        self.list_pages.remove(&kind);
    }

    /// Applies a coalesced batch of streamed recovery candidates in `O(1)` per item.
    pub fn apply_recovery_candidate_batch(
        &mut self,
        batch: Vec<(String, broomie_core::recovery::RecoveryCandidate)>,
    ) {
        for (session_id, candidate) in batch {
            self.recovery.active_session_id = Some(session_id);
            self.recovery.upsert_candidate(candidate);
        }
    }

    /// Closes any active elevation prompt without authenticating.
    pub fn cancel_elevation_prompt(&mut self) {
        self.elevation_prompt = None;
    }

    /// Rebuilds the zero-I/O permissions baseline when platform profile changes before live probe.
    pub fn sync_permissions_baseline(&mut self) {
        let prev_note = self.permissions_snapshot.last_action_note.take();
        let prev_probed = self.permissions_snapshot.folders_probed;
        let prev_checked = self.permissions_snapshot.checked_at_label.take();
        if prev_checked.is_none() {
            let mut next = SystemPermissionsSnapshot::baseline_for_profile(
                &self.profile,
                self.touchid_status.as_ref(),
            );
            next.last_action_note = prev_note;
            next.folders_probed = prev_probed;
            self.permissions_snapshot = next;
        } else {
            self.permissions_snapshot.last_action_note = prev_note;
            self.permissions_snapshot.checked_at_label = prev_checked;
            self.sync_touchid_permission();
        }
    }

    /// Synchronizes the `TouchIdSudo` entry in [`Self::permissions_snapshot`] with [`Self::touchid_status`].
    pub fn sync_touchid_permission(&mut self) {
        let is_macos = matches!(self.profile.os, OsKind::MacOs { .. });
        let Some(tid) = &self.touchid_status else {
            return;
        };
        if let Some(entry) = self
            .permissions_snapshot
            .entries
            .iter_mut()
            .find(|e| e.id == PermissionId::TouchIdSudo)
        {
            if !is_macos {
                entry.status = PermissionStatus::NotRequired;
                entry.can_grant = false;
            } else if tid.enabled {
                entry.status = PermissionStatus::Granted;
                entry.detail = format!("Active via {}", tid.sudo_local_path.display());
                entry.can_grant = false;
            } else {
                entry.status = PermissionStatus::ActionRequired;
                entry.detail = "Disabled — enable Touch ID for quick sudo confirmation".to_string();
                entry.can_grant = true;
            }
        }
    }

    /// Pushes a floating toast notification, deduplicating active toasts with the same
    /// `(level, message)` by bumping `repeat_count` and refreshing `created_at_ms`.
    pub fn push_toast(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now_ms = now_epoch_ms();

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|toast| toast.level == level && toast.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.created_at_ms = now_ms;
            if detail.is_some() {
                existing.detail = detail;
            }
            return;
        }

        let ttl_ms = match level {
            GuiToastLevel::Info | GuiToastLevel::Success => 4_000,
            GuiToastLevel::Warn => 6_000,
            GuiToastLevel::Error => 8_000,
        };
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.push(GuiToast {
            id,
            level,
            source,
            message,
            detail,
            repeat_count: 1,
            created_at_ms: now_ms,
            ttl_ms,
        });
        while self.toasts.len() > MAX_ACTIVE_TOASTS {
            self.toasts.remove(0);
        }
    }

    /// Dismisses the active toast matching `id`.
    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
    }

    /// Dismisses all active toasts.
    pub fn dismiss_all_toasts(&mut self) {
        self.toasts.clear();
    }

    /// Prunes toasts whose TTL has elapsed as of `now_ms`. Returns `true` if any toast was removed.
    pub fn prune_expired_toasts(&mut self, now_ms: u64) -> bool {
        let before = self.toasts.len();
        self.toasts
            .retain(|toast| now_ms.saturating_sub(toast.created_at_ms) < toast.ttl_ms);
        self.toasts.len() != before
    }

    /// Returns the shortest remaining TTL across active toasts, if any.
    pub fn next_toast_expiry_ms(&self, now_ms: u64) -> Option<u64> {
        self.toasts
            .iter()
            .map(|t| {
                t.created_at_ms
                    .saturating_add(t.ttl_ms)
                    .saturating_sub(now_ms)
                    .max(1)
            })
            .min()
    }
}

/// Returns the current UNIX epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats an OS kind into a concise human-readable label.
pub fn format_os(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Linux (Arch Linux)".to_string(),
            LinuxDistro::Omarchy => "Linux (Omarchy)".to_string(),
            LinuxDistro::Debian => "Linux (Debian)".to_string(),
            LinuxDistro::Ubuntu => "Linux (Ubuntu)".to_string(),
            LinuxDistro::Fedora => "Linux (Fedora)".to_string(),
            LinuxDistro::NixOs => "Linux (NixOS)".to_string(),
            LinuxDistro::OpenSuse => "Linux (openSUSE)".to_string(),
            LinuxDistro::Alpine => "Linux (Alpine Linux)".to_string(),
            LinuxDistro::Other(name) => format!("Linux ({name})"),
        },
        OsKind::MacOs { version } => {
            if version.is_empty() {
                "macOS".to_string()
            } else {
                format!("macOS {version}")
            }
        }
        OsKind::Windows { build } => {
            if build.is_empty() {
                "Windows".to_string()
            } else {
                format!("Windows {build}")
            }
        }
    }
}

/// Formats a [`PrivilegeLevel`] into a human-readable label.
pub fn format_privilege_level(privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::User => "Standard User",
        PrivilegeLevel::Root => "Root (Elevated)",
        PrivilegeLevel::Administrator => "Administrator",
    }
}

/// Formats a [`ScanProfile`] into a human-readable label.
pub fn format_scan_profile(profile: ScanProfile) -> &'static str {
    match profile {
        ScanProfile::Quick => "Quick",
        ScanProfile::Dev => "Developer",
        ScanProfile::Deep => "Deep",
    }
}

/// Formats a [`DeletionMode`] into a human-readable label.
pub fn format_deletion_mode(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => "Dry Run",
        DeletionMode::Trash => "Trash",
        DeletionMode::Permanent => "Permanent",
        DeletionMode::Shred => "Shred",
    }
}

/// Formats a [`ThemeKind`] into its `broomie-i18n` key.
pub fn theme_i18n_key(theme: ThemeKind) -> &'static str {
    match theme {
        ThemeKind::Adaptive => "theme.adaptive",
        ThemeKind::Catppuccin => "theme.catppuccin",
        ThemeKind::TokyoNight => "theme.tokyo_night",
        ThemeKind::Gruvbox => "theme.gruvbox",
        ThemeKind::Dracula => "theme.dracula",
        ThemeKind::Nord => "theme.nord",
        ThemeKind::HighContrast => "theme.high_contrast",
    }
}

/// Formats a [`CleanerCategory`] into a human-readable label.
pub fn format_cleaner_category(category: CleanerCategory) -> &'static str {
    match category {
        CleanerCategory::System => "System",
        CleanerCategory::Browser => "Browser",
        CleanerCategory::App => "Application",
        CleanerCategory::DevGlobal => "Dev Toolchain",
        CleanerCategory::DevProject => "Project Artifact",
        CleanerCategory::Privacy => "Privacy",
        CleanerCategory::AiAgent => "AI Agent",
        CleanerCategory::Remnant => "App Remnant",
        CleanerCategory::Duplicate => "Duplicate",
        CleanerCategory::Disk => "Disk",
    }
}

/// Formats a [`RiskLevel`] into a human-readable label.
pub fn format_risk_level(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Safe",
        RiskLevel::Moderate => "Moderate",
        RiskLevel::Caution => "Caution",
    }
}

/// Formats an [`AgentRole`] into a human-readable label.
pub fn format_agent_role(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Harness => "Agent Harness",
        AgentRole::McpServer => "MCP Server",
        AgentRole::HeadlessBrowser => "Headless Browser",
        AgentRole::Lsp => "Language Server",
        AgentRole::DevServer => "Dev Server",
        AgentRole::Helper => "Helper",
        AgentRole::AcpAdapter => "ACP Adapter",
        AgentRole::SandboxRuntime => "Sandbox Runtime",
        AgentRole::AgentDaemon => "Agent Daemon",
    }
}

/// Structured live status labels rendered into the OS system tray menu and tooltip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuSummary {
    pub health_text: String,
    pub reclaimed_30d_text: String,
    pub low_disk_text: Option<String>,
    pub daemon_text: String,
    pub sentinel_text: String,
    pub open_label: String,
    pub smart_care_label: String,
    pub quit_label: String,
}

/// Formats the live OS system tray tooltip reflecting Health Score, 30-day Space Reclaimed,
/// and Low-Disk Alert status.
pub fn format_tray_tooltip(gui: &GuiState) -> String {
    let lang = gui.active_lang();
    let health = gui
        .health_score()
        .map(|h| {
            format!(
                " • {}: {}/100",
                broomie_i18n::tr(lang, "tray.health_label"),
                h.score
            )
        })
        .unwrap_or_default();
    let reclaimed = gui
        .space_reclaimed_analytics
        .as_ref()
        .map(|a| {
            format!(
                " • {}: {}",
                broomie_i18n::tr(lang, "analytics.total_reclaimed"),
                format_bytes(a.total_bytes)
            )
        })
        .unwrap_or_default();
    let low_disk = gui
        .smart_care_context
        .as_ref()
        .and_then(|ctx| ctx.low_disk_alerts.first())
        .map(|alert| {
            format!(
                " • {}: {} ({:.0}%)",
                broomie_i18n::tr(lang, "smart_care.low_disk_alert"),
                alert.mount_point,
                alert.free_percent
            )
        })
        .unwrap_or_default();
    format!(
        "{}{health}{reclaimed}{low_disk}",
        broomie_i18n::tr(lang, "tray.tooltip")
    )
}

/// Builds localized status and action labels for the OS system tray menu.
pub fn format_tray_menu_summary(gui: &GuiState) -> TrayMenuSummary {
    let lang = gui.active_lang();
    let health_text = gui
        .health_score()
        .map(|h| {
            format!(
                "{}: {}/100",
                broomie_i18n::tr(lang, "tray.health_label"),
                h.score
            )
        })
        .unwrap_or_else(|| format!("{}: —", broomie_i18n::tr(lang, "tray.health_label")));
    let reclaimed_30d_text = gui
        .space_reclaimed_analytics
        .as_ref()
        .map(|a| {
            format!(
                "{} ({}d): {}",
                broomie_i18n::tr(lang, "analytics.total_reclaimed"),
                a.days,
                format_bytes(a.total_bytes)
            )
        })
        .unwrap_or_else(|| {
            format!(
                "{} (30d): —",
                broomie_i18n::tr(lang, "analytics.total_reclaimed")
            )
        });
    let low_disk_text = gui
        .smart_care_context
        .as_ref()
        .filter(|ctx| !ctx.low_disk_alerts.is_empty())
        .map(|ctx| {
            let first = &ctx.low_disk_alerts[0];
            format!(
                "{}: {} ({:.0}% free)",
                broomie_i18n::tr(lang, "smart_care.low_disk_alert"),
                first.mount_point,
                first.free_percent
            )
        });
    let daemon_text = match &gui.runtime_info.mode {
        BackendMode::Daemon { .. } => broomie_i18n::tr(lang, "tray.status_daemon").to_string(),
        BackendMode::Standalone => broomie_i18n::tr(lang, "tray.status_standalone").to_string(),
    };
    let sentinel_text = if gui
        .sentinel_status
        .as_ref()
        .is_some_and(|s| s.service_installed)
    {
        broomie_i18n::tr(lang, "tray.sentinel_active").to_string()
    } else {
        broomie_i18n::tr(lang, "tray.sentinel_off").to_string()
    };

    TrayMenuSummary {
        health_text,
        reclaimed_30d_text,
        low_disk_text,
        daemon_text,
        sentinel_text,
        open_label: broomie_i18n::tr(lang, "tray.open").to_string(),
        smart_care_label: broomie_i18n::tr(lang, "tray.smart_care_scan").to_string(),
        quit_label: broomie_i18n::tr(lang, "tray.quit").to_string(),
    }
}

/// Formats an [`OptimizationCategory`] into a human-readable label.
pub fn format_optimization_category(category: OptimizationCategory) -> &'static str {
    match category {
        OptimizationCategory::Storage => "Storage",
        OptimizationCategory::Filesystem => "Filesystem",
        OptimizationCategory::Virtualization => "Virtualization",
        OptimizationCategory::System => "System",
        OptimizationCategory::Memory => "Memory",
        OptimizationCategory::Container => "Container",
        OptimizationCategory::Developer => "Developer",
    }
}

/// Formats an [`OptimizationRisk`] into a human-readable label.
pub fn format_optimization_risk(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

/// Formats an [`OptimizationOutcome`] into a human-readable label.
pub fn format_optimization_outcome(outcome: OptimizationOutcome) -> &'static str {
    match outcome {
        OptimizationOutcome::Applied => "Applied",
        OptimizationOutcome::DryRun => "Dry Run",
        OptimizationOutcome::Unchanged => "Unchanged",
        OptimizationOutcome::Skipped => "Skipped",
        OptimizationOutcome::Unavailable => "Unavailable",
        OptimizationOutcome::Attention => "Attention",
        OptimizationOutcome::Failed => "Failed",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a human-readable label.
pub fn format_remnant_kind(kind: broomie_core::analyzer::RemnantKind) -> &'static str {
    match kind {
        broomie_core::analyzer::RemnantKind::Config => "Config",
        broomie_core::analyzer::RemnantKind::Cache => "Cache",
        broomie_core::analyzer::RemnantKind::Data => "Data",
        broomie_core::analyzer::RemnantKind::Log => "Log",
        broomie_core::analyzer::RemnantKind::LaunchAgent => "LaunchAgent",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantConfidence`] into a human-readable label.
pub fn format_remnant_confidence(
    confidence: broomie_core::analyzer::RemnantConfidence,
) -> &'static str {
    match confidence {
        broomie_core::analyzer::RemnantConfidence::Low => "Low",
        broomie_core::analyzer::RemnantConfidence::Medium => "Medium",
        broomie_core::analyzer::RemnantConfidence::High => "High",
    }
}

/// Formats a byte count into human-readable IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with explicit sign prefix.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

/// Formats a signed 128-bit byte delta with explicit sign prefix.
pub fn format_signed_i128_bytes(delta: i128) -> String {
    if delta < 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("-{}", format_bytes(mag))
    } else if delta > 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("+{}", format_bytes(mag))
    } else {
        "0 B".to_string()
    }
}

/// Formats a byte rate per second into human-readable units.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Formats a [`ProjectActivityStatus`] badge when present.
pub fn format_activity(activity: Option<&ProjectActivityStatus>) -> &'static str {
    match activity {
        Some(ProjectActivityStatus::Stale { .. }) => "Stale",
        Some(ProjectActivityStatus::Recent { .. }) => "Recent",
        Some(ProjectActivityStatus::Active { .. }) => "Active",
        None => "Standard",
    }
}

/// Formats an [`AgentState`] into a readable badge string.
pub fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => "Active",
        AgentState::TrueZombie => "TrueZombie",
        AgentState::OrphanedHelper => "OrphanedHelper",
        AgentState::Runaway => "Runaway",
    }
}

/// Formats an [`AutoStartBackend`] into an OS-native human-readable mechanism label.
pub fn format_autostart_backend(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => "Linux XDG Autostart",
        AutoStartBackend::MacOsLaunchAgent => "macOS LaunchAgent",
        AutoStartBackend::WindowsRegistryRun => "Windows Registry Run",
    }
}

/// Formats an [`AutoStartMode`] into a human-readable launch mode label.
pub fn format_autostart_mode(mode: AutoStartMode) -> &'static str {
    match mode {
        AutoStartMode::Daemon => "Daemon (Background)",
        AutoStartMode::Gui => "Desktop App",
        AutoStartMode::Sentinel => "Sentinel Watcher",
    }
}

/// Formats a [`BackendMode`] into a compact human-readable runtime mode badge label.
pub fn format_runtime_mode_badge(mode: &BackendMode) -> String {
    match mode {
        BackendMode::Standalone => "Standalone".to_string(),
        BackendMode::Daemon {
            pid, active_jobs, ..
        } => {
            if *active_jobs == 0 {
                format!("Daemon • PID {pid}")
            } else {
                let job_word = if *active_jobs == 1 { "job" } else { "jobs" };
                format!("Daemon • PID {pid} • {active_jobs} {job_word}")
            }
        }
    }
}

/// Independent concurrent execution slots managed by `GuiTaskManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskSlot {
    DashboardInit,
    MonitorInit,
    MonitorTick,
    CleanerScan,
    DevScan,
    DevAiModels,
    DevAgentStorage,
    DevGitHygiene,
    DevInfra,
    DiskTree,
    DiskInsightCleanup,
    LargeFiles,
    Dupes,
    MediaDupes,
    BrokenFiles,
    ExternalScan,
    RecoveryMeta,
    RecoveryScan,
    RecoveryImage,
    RecoveryPreview,
    RecoveryExport,
    Agents,
    Radar,
    Apps,
    Startup,
    Persistence,
    VirusTotal,
    Optimize,
    Hygiene,
    Privacy,
    Plan,
    Update,
    DaemonJobs,
    Mutation,
}

impl TaskSlot {
    /// Stable kebab-case key slug used by UI elements and tests.
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::DashboardInit => "dashboard-init",
            Self::MonitorInit => "monitor-init",
            Self::MonitorTick => "monitor-tick",
            Self::CleanerScan => "cleaner-scan",
            Self::DevScan => "dev-scan",
            Self::DevAiModels => "dev-ai-models",
            Self::DevAgentStorage => "dev-agent-storage",
            Self::DevGitHygiene => "dev-git-hygiene",
            Self::DevInfra => "dev-infra",
            Self::DiskTree => "disk-tree",
            Self::DiskInsightCleanup => "disk-insight-cleanup",
            Self::LargeFiles => "large-files",
            Self::Dupes => "dupes",
            Self::MediaDupes => "media-dupes",
            Self::BrokenFiles => "broken-files",
            Self::ExternalScan => "external-scan",
            Self::RecoveryMeta => "recovery-meta",
            Self::RecoveryScan => "recovery-scan",
            Self::RecoveryImage => "recovery-image",
            Self::RecoveryPreview => "recovery-preview",
            Self::RecoveryExport => "recovery-export",
            Self::Agents => "agents",
            Self::Radar => "radar",
            Self::Apps => "apps",
            Self::Startup => "startup",
            Self::Persistence => "persistence",
            Self::VirusTotal => "virustotal",
            Self::Optimize => "optimize",
            Self::Hygiene => "hygiene",
            Self::Privacy => "privacy",
            Self::Plan => "plan",
            Self::Update => "update",
            Self::DaemonJobs => "daemon-jobs",
            Self::Mutation => "mutation",
        }
    }

    /// Concise human-readable label for this slot (EN/VI).
    pub const fn default_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::DashboardInit, Language::En) => "Dashboard Refresh",
            (Self::DashboardInit, Language::Vi) => "Làm mới Trang chủ",
            (Self::MonitorInit, Language::En) => "Monitor Telemetry Refresh",
            (Self::MonitorInit, Language::Vi) => "Làm mới Giám sát",
            (Self::MonitorTick, Language::En) => "Live Telemetry Poll",
            (Self::MonitorTick, Language::Vi) => "Cập nhật Giám sát",
            (Self::CleanerScan, Language::En) => "Cleaner & Privacy Scan",
            (Self::CleanerScan, Language::Vi) => "Quét dọn dẹp & Quyền riêng tư",
            (Self::DevScan, Language::En) => "Dev & AI Caches Scan",
            (Self::DevScan, Language::Vi) => "Quét bộ nhớ Dev & AI",
            (Self::DevAiModels, Language::En) => "AI Model Inventory Scan",
            (Self::DevAiModels, Language::Vi) => "Quét kho mô hình AI",
            (Self::DevAgentStorage, Language::En) => "Agent Storage Scan",
            (Self::DevAgentStorage, Language::Vi) => "Quét dữ liệu Coding Agent",
            (Self::DevGitHygiene, Language::En) => "Git Hygiene Scan",
            (Self::DevGitHygiene, Language::Vi) => "Quét rác Git",
            (Self::DevInfra, Language::En) => "Dev Infrastructure Scan",
            (Self::DevInfra, Language::Vi) => "Quét hạ tầng Dev",
            (Self::DiskTree, Language::En) => "Disk & Space Lens Scan",
            (Self::DiskTree, Language::Vi) => "Quét ổ đĩa & Không gian",
            (Self::DiskInsightCleanup, Language::En) => "Hidden Space Insight Cleanup",
            (Self::DiskInsightCleanup, Language::Vi) => "Dọn dẹp mục dung lượng ẩn",
            (Self::LargeFiles, Language::En) => "Large & Old Files Scan",
            (Self::LargeFiles, Language::Vi) => "Quét tệp lớn & cũ",
            (Self::Dupes, Language::En) => "Duplicate Files Scan",
            (Self::Dupes, Language::Vi) => "Quét tệp trùng lặp",
            (Self::MediaDupes, Language::En) => "Media Duplicates Scan",
            (Self::MediaDupes, Language::Vi) => "Quét ảnh/video trùng lặp",
            (Self::BrokenFiles, Language::En) => "Broken Files & Hygiene Scan",
            (Self::BrokenFiles, Language::Vi) => "Quét tệp hỏng & rác",
            (Self::ExternalScan, Language::En) => "External Volume Scan",
            (Self::ExternalScan, Language::Vi) => "Quét ổ đĩa ngoài",
            (Self::RecoveryMeta, Language::En) => "Recovery & Trash Audit",
            (Self::RecoveryMeta, Language::Vi) => "Kiểm tra Khôi phục & Thùng rác",
            (Self::RecoveryScan, Language::En) => "Deep Recovery Scan",
            (Self::RecoveryScan, Language::Vi) => "Quét khôi phục chuyên sâu",
            (Self::RecoveryImage, Language::En) => "Disk Imaging / Rescue",
            (Self::RecoveryImage, Language::Vi) => "Sao lưu ảnh đĩa",
            (Self::RecoveryPreview, Language::En) => "Recovery File Preview",
            (Self::RecoveryPreview, Language::Vi) => "Xem trước tệp khôi phục",
            (Self::RecoveryExport, Language::En) => "Recovery Export / Restore",
            (Self::RecoveryExport, Language::Vi) => "Xuất / Khôi phục tệp",
            (Self::Agents, Language::En) => "Coding Agents Scan",
            (Self::Agents, Language::Vi) => "Quét Coding Agents",
            (Self::Radar, Language::En) => "Junk Radar & Audit",
            (Self::Radar, Language::Vi) => "Radar rác & Nhật ký",
            (Self::Apps, Language::En) => "Apps & Remnants Scan",
            (Self::Apps, Language::Vi) => "Quét ứng dụng & tàn dư",
            (Self::Startup, Language::En) => "Startup & Permissions Check",
            (Self::Startup, Language::Vi) => "Kiểm tra Khởi động & Quyền",
            (Self::Persistence, Language::En) => "Persistence Audit",
            (Self::Persistence, Language::Vi) => "Kiểm tra tiến trình nền",
            (Self::VirusTotal, Language::En) => "VirusTotal Hash Lookup",
            (Self::VirusTotal, Language::Vi) => "Tra cứu VirusTotal",
            (Self::Optimize, Language::En) => "System Optimization Scan",
            (Self::Optimize, Language::Vi) => "Quét tối ưu hệ thống",
            (Self::Hygiene, Language::En) => "Auto-Hygiene Operation",
            (Self::Hygiene, Language::Vi) => "Tác vụ tự động dọn dẹp",
            (Self::Privacy, Language::En) => "Privacy & Trace Scan",
            (Self::Privacy, Language::Vi) => "Quét dấu vết & Quyền riêng tư",
            (Self::Plan, Language::En) => "Cleanup Plan Evaluation",
            (Self::Plan, Language::Vi) => "Lập kế hoạch dọn dẹp",
            (Self::Update, Language::En) => "Update Check / Apply",
            (Self::Update, Language::Vi) => "Kiểm tra / Cập nhật",
            (Self::DaemonJobs, Language::En) => "Logs & Daemon Query",
            (Self::DaemonJobs, Language::Vi) => "Truy vấn Nhật ký & Daemon",
            (Self::Mutation, Language::En) => "Cleanup / System Action",
            (Self::Mutation, Language::Vi) => "Dọn dẹp / Thao tác hệ thống",
        }
    }
}

/// Snapshot of an active user-visible task running inside `GuiTaskManager`.
#[derive(Debug, Clone, PartialEq)]
pub struct RunningTaskInfo {
    pub slot: TaskSlot,
    pub label: String,
    pub detail: String,
    pub total_steps: usize,
    pub completed_steps: usize,
    pub started_at_ms: u64,
    pub progress_fraction: Option<f32>,
}

/// Formats an elapsed duration in seconds into a compact human-readable string.
pub fn format_elapsed_secs(elapsed_secs: u64) -> String {
    if elapsed_secs < 60 {
        format!("{elapsed_secs}s")
    } else if elapsed_secs < 3600 {
        format!("{}m {}s", elapsed_secs / 60, elapsed_secs % 60)
    } else {
        format!("{}h {}m", elapsed_secs / 3600, (elapsed_secs % 3600) / 60)
    }
}

impl GuiState {
    /// Returns active user/section tasks currently running (excluding silent `MonitorTick` polls).
    pub fn visible_running_tasks(&self) -> Vec<&RunningTaskInfo> {
        self.running_tasks
            .iter()
            .filter(|t| t.slot != TaskSlot::MonitorTick)
            .collect()
    }

    /// Total number of running operations surfaced in the Jobs drawer, header button, and sidebar pill.
    pub fn active_jobs_and_tasks_count(&self) -> usize {
        let running_daemon_jobs = self
            .background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .count();
        running_daemon_jobs + self.visible_running_tasks().len()
    }
}

/// Computes the `(enabled, mode)` arguments for toggling OS login auto-start from `state`.
///
/// Enabling from a disabled state defaults to [`AutoStartMode::Daemon`]; disabling preserves the
/// currently configured mode when known.
pub fn next_autostart_toggle_target(state: &GuiState) -> (bool, AutoStartMode) {
    let enabled = state
        .auto_start_status
        .as_ref()
        .map(|st| st.enabled)
        .unwrap_or(state.config.start_with_system);
    let next_enabled = !enabled;
    let mode = match &state.auto_start_status {
        Some(st) if st.enabled => st.mode,
        _ => state.selected_autostart_mode,
    };
    (next_enabled, mode)
}
