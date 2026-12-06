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
    AppRemnant, AppSource, BrokenFilesReport, BrowserExtensionInfo, CollectorBasket,
    ConfigReference, DiskColorMode, DiskSnapshotDiff, DiskTreeNode, DuplicateReport,
    HiddenSpaceInsight, HygieneScanReport, InstallDiffReport, InstallSnapshot, InstalledApp,
    LargeFileEntry, MachineBundle, MachineBundleDiff, MediaDuplicateReport, OrphanedAppEntry,
    OutdatedReport, PackageOwnershipReport, PersistenceAuditReport, PersistenceCategory,
    PersistenceScope, PrivacyPermissionsReport, SecretHygieneReport, StartupEntry, UpgradePlan,
    VolumeSpaceBreakdown, ZeroLossDedupeReport,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageKind, AgentStorageReport, AiModelInventory, CleanItem, CleanerCategory,
    CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry, GitHygieneReport,
    GitOptimizeSummary, GitRepoOptimizePreset, ProjectActivityStatus, RiskLevel,
};
use broomie_core::monitor::{
    AgentRole, AgentState, AgentTreeSnapshot, BootPhaseKind, BootProfileReport,
    DeepSensorsSnapshot, HardwareHealthSnapshot, JunkReport, ProcessBandwidthSnapshot,
    ProcessSocketSummary, ReapReport, ResourceSnapshot, SentinelStatus, SmartCareContextEvaluation,
    SmartHealthGrade, SmartPredictiveReport, SmartTrendDelta, TimerStatus,
};
use broomie_core::platform::{
    CloudProvider, DevToolchain, ElevationPassword, ElevationPlan, ElevationTool, LinuxDistro,
    OsKind, PackageManager, PlatformProfile, PrivilegeLevel, TrustStatus,
    VolumeSanitizationProfile,
};
use broomie_core::recovery::{
    EncryptionStatus, PartitionScheme, Recoverability, SnapshotProvider, ValidationLevel,
};
use broomie_core::storage::{
    AuditRecord, DiskSnapshotSummary, InstallTraceRecord, SentinelEventRecord,
    SpaceReclaimedAnalytics, VaultEntryRecord,
};
use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo,
    BackgroundJobInfo, BackgroundJobState, BroomieConfig, CleanItemOutcome, CleanSummary,
    CleanupPlan, CoreBackend, CoreEvent, DaemonStatusInfo, DeletionMode, DevInfraInventory,
    DiagnosticEntry, DiagnosticLevel, ElevationPreference, HiddenSpaceInsightCleanResult,
    InstallPackaging, Language, OptimizationAction, OptimizationApplyResult, OptimizationCategory,
    OptimizationOutcome, OptimizationRecommendation, OptimizationReport, OptimizationRisk,
    OptimizationSeverity, ScanProfile, ScanSummary, SlimCandidate, SlimExecutionOutcome,
    SmartCareApplyResult, SmartCareReport, ThemeKind, TouchIdStatus, UniversalUpgradeApplyResult,
    UpdateApplyResult, UpdateCheckResult, UpdateInstallTarget, UpdateMethod, UpdateProgress,
    UpdateStage, VirusTotalHashVerdict, detect_install_packaging, detect_update_install_target,
    load_logs_cleared_after,
};
use broomie_i18n::tr;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use actions::{FilePickTarget, FolderPickTarget, GuiAction};
pub use agents::FlatAgentRow;
pub use cleaner::{
    AgentStorageSortBy, AiModelSortBy, CargoSweepOption, CleanerCategoryFilter, CleanerSortBy,
    CleanerSubView, CloudSortBy, DevCacheGroup, DevCachesSubView, DevCleanItemMeta, DevEcosystem,
    DevEcosystemStat, DevGroupBy, DevSortBy, DomainFilterMode, DomainSortBy, DomainStorageStats,
    ExternalSortBy, GitHygieneSortBy, RiskFilter, classify_dev_ecosystem,
};
pub use disk::{
    AgeThresholdFilter, BasketPathStatus, DiskSubView, DupesMode, GUI_LARGE_FILE_THRESHOLDS_MB,
};
pub use logs::{GuiLogFilter, GuiLogSessionFilter};
pub use modals::{
    BasketRiskReviewState, CommandPaletteAction, CommandPaletteEntry, CommandPaletteState,
    ElevationTarget, GuiCleanAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiRunningAppsModal, GuiToast, GuiToastLevel,
    UninstallLeftoverChoice, UninstallReviewState, build_apply_update_confirm_modal,
    build_apply_update_confirm_modal_with_background, build_clean_items_confirm_modal,
    build_daemon_busy_force_update_modal, build_empty_trash_confirm_modal,
    build_run_hygiene_confirm_modal, build_smart_care_confirm_modal, build_touchid_confirm_modal,
};
pub use monitor::{MONITOR_HISTORY_CAP, ProcessSort};
pub use permissions::{
    PermissionEntry, PermissionHostProbe, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionProbe, SystemPermissionsSnapshot, grant_all_missing_permissions_with,
    grant_single_permission_with, inspect_system_permissions_with,
};
pub use radar::{RadarSubView, RadarWindow};
pub use recovery::{
    ALL_MEDIA_CATEGORIES, DDRESCUE_SIZE_PRESETS, RecoveryInspectorTarget, RecoveryState,
    RecoverySubTab, RecoveryViewMode, format_ddrescue_size_label, format_sector_hex_dump,
    media_category_label, parse_ddrescue_size_bytes, recoverability_filter_key,
};
pub use tools::{
    AppSortBy, AppsSubView, OptimizeSubView, OrphanSortBy, RemnantConfidenceFilter,
    is_package_pinned, recompute_upgrade_plan_counts,
};

const MAX_ACTIVE_TOASTS: usize = 6;
/// Maximum rows rendered per page in large GUI lists before pagination controls appear.
pub const GUI_LIST_PAGE_SIZE: usize = 50;

/// Identifiers for paginated large lists across GUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuiListKind {
    Cleaner,
    BrowserDomains,
    CloudItems,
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

/// CleanMyMac-style 8-hub top-level sidebar destinations mapping cleanly onto [`GuiSection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuiHub {
    Home,
    Cleanup,
    Storage,
    Recovery,
    MonitorAgents,
    AppsStartup,
    Optimize,
    Settings,
}

impl GuiHub {
    pub const ALL: [GuiHub; 8] = [
        Self::Home,
        Self::Cleanup,
        Self::Storage,
        Self::Recovery,
        Self::MonitorAgents,
        Self::AppsStartup,
        Self::Optimize,
        Self::Settings,
    ];

    /// Maps a [`GuiSection`] to its owning top-level hub (`None` for the pinned footer `Logs`).
    pub const fn from_section(section: GuiSection) -> Option<Self> {
        match section {
            GuiSection::Dashboard => Some(Self::Home),
            GuiSection::Cleaner | GuiSection::DevCaches => Some(Self::Cleanup),
            GuiSection::Disk => Some(Self::Storage),
            GuiSection::Recovery => Some(Self::Recovery),
            GuiSection::Monitor | GuiSection::Agents | GuiSection::JunkRadar => {
                Some(Self::MonitorAgents)
            }
            GuiSection::AppsStartup => Some(Self::AppsStartup),
            GuiSection::Optimize => Some(Self::Optimize),
            GuiSection::Settings | GuiSection::Update => Some(Self::Settings),
            GuiSection::Logs => None,
        }
    }

    /// Primary [`GuiSection`] activated when clicking this hub in the sidebar.
    pub const fn default_section(self) -> GuiSection {
        match self {
            Self::Home => GuiSection::Dashboard,
            Self::Cleanup => GuiSection::Cleaner,
            Self::Storage => GuiSection::Disk,
            Self::Recovery => GuiSection::Recovery,
            Self::MonitorAgents => GuiSection::Monitor,
            Self::AppsStartup => GuiSection::AppsStartup,
            Self::Optimize => GuiSection::Optimize,
            Self::Settings => GuiSection::Settings,
        }
    }

    /// Stable Rune element key for this sidebar hub item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Home => "nav-dashboard",
            Self::Cleanup => "nav-cleaner",
            Self::Storage => "nav-disk",
            Self::Recovery => "nav-recovery",
            Self::MonitorAgents => "nav-monitor",
            Self::AppsStartup => "nav-apps",
            Self::Optimize => "nav-optimize",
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
            (Self::Storage, Language::En) => "Storage",
            (Self::Storage, Language::Vi) => "Lưu trữ",
            (Self::Recovery, Language::En) => "Recovery",
            (Self::Recovery, Language::Vi) => "Khôi phục",
            (Self::MonitorAgents, Language::En) => "Monitor & Agents",
            (Self::MonitorAgents, Language::Vi) => "Giám sát & Agents",
            (Self::AppsStartup, Language::En) => "Apps & Startup",
            (Self::AppsStartup, Language::Vi) => "Ứng dụng & Khởi động",
            (Self::Optimize, Language::En) => "Optimize",
            (Self::Optimize, Language::Vi) => "Tối ưu",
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

/// Chart series identifier inside Monitor for hover tooltips and telemetry cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorChartKind {
    Cpu,
    Memory,
    Network,
    CpuCore,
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
            Self::DevCaches => "Developer Cleanup",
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
    pub settings_save_pending: bool,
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
    pub dev_group_by: DevGroupBy,
    pub collapsed_dev_groups: BTreeSet<String>,
    pub dev_sort_by: DevSortBy,
    pub dev_sort_desc: bool,
    pub ai_model_sort_by: AiModelSortBy,
    pub ai_model_sort_desc: bool,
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
    pub mem_history: VecDeque<f32>,
    pub net_rx_history: VecDeque<f32>,
    pub net_tx_history: VecDeque<f32>,
    pub monitor_live: bool,
    pub process_sort: ProcessSort,
    pub monitor_cpu_chart_hover: Option<usize>,
    pub monitor_mem_chart_hover: Option<usize>,
    pub monitor_net_chart_hover: Option<usize>,
    pub monitor_cpu_core_hover: Option<usize>,

    // Coding Agents
    pub agents: Option<AgentTreeSnapshot>,
    pub cached_flattened_agents: Vec<FlatAgentRow>,
    pub cached_filtered_agent_indices: Vec<usize>,
    pub last_reap: Option<ReapReport>,
    pub agents_anomalies_only: bool,
    pub selected_agent_pid: Option<u32>,
    pub agents_catalog_expanded: bool,
    pub agents_catalog_user_collapsed: bool,
    pub agents_catalog_filter: String,

    // Disk & Space Lens
    pub disk_subview: DiskSubView,
    pub disk_root: PathBuf,
    pub disk_breadcrumb: Vec<String>,
    pub disk_drill_scanning_path: Option<PathBuf>,
    pub disk_drill_scanned_paths: BTreeSet<PathBuf>,
    pub disk_scanned_root: Option<PathBuf>,
    pub disk_rescan_needed: bool,
    pub large_files_scanned_root: Option<PathBuf>,
    pub pending_large_files_root: Option<PathBuf>,
    pub treemap_hovered_path: Option<PathBuf>,
    pub disk_tree: Option<DiskTreeNode>,
    pub treemap_cache: disk::TreemapCache,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub hidden_insight_running: Option<String>,
    pub last_hidden_insight_result: Option<HiddenSpaceInsightCleanResult>,
    pub large_min_size_mb: u64,
    pub large_age_filter: AgeThresholdFilter,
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
    pub disk_color_mode: DiskColorMode,
    pub collector_basket: CollectorBasket,
    pub basket_panel_expanded: bool,
    pub basket_clean_summary: Option<CleanSummary>,
    pub basket_item_outcomes: BTreeMap<PathBuf, CleanItemOutcome>,
    pub basket_risk_review: Option<BasketRiskReviewState>,
    pub preserve_disk_breadcrumb_on_next_scan: bool,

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
    /// True while an automatic background startup `CheckUpdate` is in flight so failures stay quiet.
    pub update_silent_auto_check: bool,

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
        let update_install_target = detect_update_install_target(&exe_path, &profile);
        let update_method = update_install_target.method();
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
            settings_save_pending: false,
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
            dev_group_by: DevGroupBy::default(),
            collapsed_dev_groups: BTreeSet::new(),
            dev_sort_by: DevSortBy::default(),
            dev_sort_desc: DevSortBy::default().default_desc(),
            ai_model_sort_by: AiModelSortBy::default(),
            ai_model_sort_desc: AiModelSortBy::default().default_desc(),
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
            resources: None,
            hardware_health: None,
            predictive_smart_reports: Vec::new(),
            predictive_smart_trends: Vec::new(),
            process_network: Vec::new(),
            process_bandwidth: None,
            deep_sensors: None,
            boot_profile: None,
            cpu_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            mem_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_rx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_tx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            monitor_live: true,
            process_sort: ProcessSort::Cpu,
            monitor_cpu_chart_hover: None,
            monitor_mem_chart_hover: None,
            monitor_net_chart_hover: None,
            monitor_cpu_core_hover: None,
            agents: None,
            cached_flattened_agents: Vec::new(),
            cached_filtered_agent_indices: Vec::new(),
            last_reap: None,
            agents_anomalies_only: false,
            selected_agent_pid: None,
            agents_catalog_expanded: false,
            agents_catalog_user_collapsed: false,
            agents_catalog_filter: String::new(),
            disk_subview: DiskSubView::SpaceLens,
            disk_root: PathBuf::new(),
            disk_breadcrumb: Vec::new(),
            disk_drill_scanning_path: None,
            disk_drill_scanned_paths: BTreeSet::new(),
            disk_scanned_root: None,
            disk_rescan_needed: false,
            large_files_scanned_root: None,
            pending_large_files_root: None,
            treemap_hovered_path: None,
            disk_tree: None,
            treemap_cache: disk::TreemapCache::default(),
            large_files: Vec::new(),
            hidden_space_insights: Vec::new(),
            hidden_insight_running: None,
            last_hidden_insight_result: None,
            large_min_size_mb: 50,
            large_age_filter: AgeThresholdFilter::Any,
            large_files_size_bucket: None,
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
            basket_panel_expanded: true,
            basket_clean_summary: None,
            basket_item_outcomes: BTreeMap::new(),
            basket_risk_review: None,
            preserve_disk_breadcrumb_on_next_scan: false,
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
            update_silent_auto_check: false,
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
            list_pages: BTreeMap::new(),
            #[cfg(feature = "rune-ui")]
            widgets: crate::widgets::GuiWidgets::default(),
        }
    }

    /// Creates an initial [`GuiState`] from an existing [`CoreBackend`].
    pub fn from_backend(backend: &dyn CoreBackend) -> Self {
        let mut state = Self::new(backend.profile(), backend.config());
        state.runtime_info = backend.runtime_info();
        state.backend_read_only = backend.is_read_only();
        let paths = backend.paths();
        state.disk_root = paths.home.clone();
        state.logs_cleared_after = load_logs_cleared_after(&paths);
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

    /// Returns the active [`ElevationPreference`], honoring unsaved draft edits when dirty.
    pub fn active_elevation_preference(&self) -> ElevationPreference {
        if self.settings_dirty {
            self.settings_draft.elevation_preference
        } else {
            self.config.elevation_preference
        }
    }

    /// Localized short label for an [`ElevationPreference`] option.
    pub fn elevation_preference_label(&self, pref: ElevationPreference) -> &'static str {
        let lang = self.active_lang();
        match pref {
            ElevationPreference::Auto => tr(lang, "elevation.pref.auto"),
            ElevationPreference::InAppPassword => tr(lang, "elevation.pref.in_app"),
            ElevationPreference::NativePrompt => tr(lang, "elevation.pref.native"),
        }
    }

    /// Localized description for an [`ElevationPreference`] option.
    pub fn elevation_preference_description(&self, pref: ElevationPreference) -> &'static str {
        let lang = self.active_lang();
        match pref {
            ElevationPreference::Auto => tr(lang, "elevation.pref.auto_desc"),
            ElevationPreference::InAppPassword => tr(lang, "elevation.pref.in_app_desc"),
            ElevationPreference::NativePrompt => tr(lang, "elevation.pref.native_desc"),
        }
    }

    /// Platform-specific native authentication guidance shown in Settings & Permissions.
    pub fn elevation_platform_hint(&self) -> &'static str {
        let lang = self.active_lang();
        match &self.profile.os {
            OsKind::Windows { .. } => tr(lang, "elevation.hint.windows"),
            OsKind::MacOs { .. } => {
                if self.touchid_status.as_ref().is_some_and(|t| t.enabled) {
                    tr(lang, "elevation.hint.macos_touchid")
                } else {
                    tr(lang, "elevation.hint.macos")
                }
            }
            OsKind::Linux(_) => {
                if self
                    .profile
                    .elevation_tools
                    .contains(&ElevationTool::Pkexec)
                {
                    tr(lang, "elevation.hint.linux_polkit")
                } else {
                    tr(lang, "elevation.hint.linux_sudo_only")
                }
            }
        }
    }

    fn elevation_badge_for_authenticated_op(&self) -> (GuiToastLevel, &'static str) {
        let lang = self.active_lang();
        let pref = self.active_elevation_preference();
        if pref == ElevationPreference::NativePrompt || !self.profile.supports_password_elevation()
        {
            (
                GuiToastLevel::Info,
                tr(lang, "elevation.badge.native_ready"),
            )
        } else if self.passwordless_elevation_active {
            (
                GuiToastLevel::Success,
                tr(lang, "elevation.badge.sudo_active"),
            )
        } else if self.session_elevation_password.is_some() {
            (
                GuiToastLevel::Success,
                tr(lang, "elevation.badge.session_cached"),
            )
        } else {
            (
                GuiToastLevel::Warn,
                tr(lang, "elevation.badge.password_prompt"),
            )
        }
    }

    /// Returns the subtle status badge shown in the Confirm Modal for elevated actions.
    pub fn confirm_modal_elevation_badge(&self) -> Option<(GuiToastLevel, &'static str)> {
        let modal = self.confirm_modal.as_ref()?;
        if !modal
            .action
            .requires_elevation(&self.profile, &self.slim_candidates)
        {
            return None;
        }
        Some(self.elevation_badge_for_authenticated_op())
    }

    /// Returns the subtle status badge shown in the Optimization inline confirm box when elevated.
    pub fn optimization_confirm_elevation_badge(
        &self,
        rec: &OptimizationRecommendation,
    ) -> Option<(GuiToastLevel, &'static str)> {
        if self.profile.privilege != PrivilegeLevel::User {
            return None;
        }
        let OptimizationAction::Command {
            requires_elevation: Some(_),
            ..
        } = &rec.action
        else {
            return None;
        };
        Some(self.elevation_badge_for_authenticated_op())
    }

    /// Builds a [`GuiElevationPrompt`] when `action` requires elevation, or `None` otherwise.
    pub fn build_elevation_prompt_for_confirm(
        &self,
        action: &GuiConfirmAction,
    ) -> Option<GuiElevationPrompt> {
        if self.profile.privilege != PrivilegeLevel::User
            || !action.requires_elevation(&self.profile, &self.slim_candidates)
        {
            return None;
        }
        match action {
            GuiConfirmAction::CleanItems { items, mode, .. }
            | GuiConfirmAction::CleanGitWorktrees { items, mode, .. }
            | GuiConfirmAction::CleanMediaDuplicates { items, mode }
            | GuiConfirmAction::CleanExactDuplicates { items, mode }
            | GuiConfirmAction::CleanHygiene { items, mode }
            | GuiConfirmAction::CleanBrokenFiles { items, mode }
            | GuiConfirmAction::CleanOrphans { items, mode }
            | GuiConfirmAction::CleanExternalVolume { items, mode } => {
                if *mode == DeletionMode::DryRun {
                    return None;
                }
                let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
                    .iter()
                    .filter_map(|item| {
                        item.requires_elevation
                            .as_ref()
                            .map(|plan| (item.clone(), plan.clone()))
                    })
                    .collect();
                if elevated_items.is_empty() {
                    return None;
                }
                let password_supported = self.profile.supports_password_elevation()
                    && elevated_items
                        .iter()
                        .all(|(_, plan)| plan.sudo_stdin_command().is_some());
                Some(GuiElevationPrompt {
                    target: ElevationTarget::CleanBatch {
                        items: items.clone(),
                        elevated_items: elevated_items.clone(),
                        mode: *mode,
                    },
                    items: items.clone(),
                    elevated_items,
                    optimization: None,
                    mode: Some(*mode),
                    password_supported,
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::ApplyOptimization {
                recommendation,
                dry_run: false,
            } => {
                let OptimizationAction::Command {
                    requires_elevation: Some(plan),
                    ..
                } = &recommendation.action
                else {
                    return None;
                };
                let password_supported = self.profile.supports_password_elevation()
                    && plan.sudo_stdin_command().is_some();
                Some(GuiElevationPrompt {
                    target: ElevationTarget::Optimize(recommendation.clone()),
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: Some((**recommendation).clone()),
                    mode: None,
                    password_supported,
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::SetTouchId {
                enabled,
                dry_run: false,
            } => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    return None;
                }
                Some(GuiElevationPrompt {
                    target: ElevationTarget::TouchId {
                        enabled: *enabled,
                        dry_run: false,
                    },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: self.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::SlimUniversalApps {
                paths,
                dry_run: false,
            } => Some(GuiElevationPrompt {
                target: ElevationTarget::Slim {
                    paths: paths.clone(),
                    dry_run: false,
                },
                items: Vec::new(),
                elevated_items: Vec::new(),
                optimization: None,
                mode: None,
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            }),
            _ => None,
        }
    }

    /// Clears any buffered TOCTOU password fallback prompt.
    pub fn clear_pending_passwordless_fallback(&mut self) {
        self.pending_passwordless_fallback = None;
    }

    /// Returns `true` when an administrator password is cached in memory for this session.
    #[must_use]
    pub fn has_cached_session_elevation_password(&self) -> bool {
        self.session_elevation_password.is_some()
    }

    /// Returns a zeroizing clone of the in-memory session elevation password, if cached.
    #[must_use]
    pub fn cached_session_elevation_password(&self) -> Option<ElevationPassword> {
        self.session_elevation_password.clone()
    }

    pub(crate) fn clear_pending_elevation_password_only(&mut self) {
        if let Some(mut pending) = self.pending_elevation_password.take() {
            pending.clear();
        }
    }

    /// Clears any in-flight pending elevation password and cached-fallback prompt.
    pub fn clear_pending_elevation_auth(&mut self) {
        self.clear_pending_elevation_password_only();
        self.pending_cached_elevation_fallback = None;
    }

    /// Zeroizes and clears the in-memory cached session elevation password and pending auth state.
    pub fn clear_session_elevation_password(&mut self) {
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.clear();
        }
        self.clear_pending_elevation_auth();
    }

    pub(crate) fn promote_pending_elevation_password(&mut self) {
        if let Some(pwd) = self.pending_elevation_password.take() {
            if let Some(mut prev) = self.session_elevation_password.take() {
                prev.clear();
            }
            if !pwd.is_empty() {
                self.session_elevation_password = Some(pwd);
            }
        }
    }

    /// Opens [`Self::elevation_prompt`] when a non-interactive `sudo -n` dispatch hits auth failure.
    pub fn try_open_passwordless_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_passwordless_fallback.take() else {
            return false;
        };
        self.passwordless_elevation_active = false;
        fallback.submitting = false;
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error = Some(format!(
            "{} ({msg})",
            tr(self.active_lang(), "elevation.fallback.sudo_expired")
        ));
        self.elevation_prompt = Some(fallback);
        true
    }

    /// Opens [`Self::elevation_prompt`] when a cached session password fails auth mid-session.
    pub fn try_open_cached_elevation_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_cached_elevation_fallback.take() else {
            return false;
        };
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.clear();
        }
        self.clear_pending_elevation_password_only();
        fallback.submitting = false;
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error = Some(format!(
            "{} ({msg})",
            tr(self.active_lang(), "elevation.fallback.cached_failed")
        ));
        self.elevation_prompt = Some(fallback);
        true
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
                if std::mem::take(&mut self.clean_safe_auto_prompt_after_scan) {
                    self.open_clean_safe_confirm_modal_or_feedback();
                }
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
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if matches!(summary.mode, DeletionMode::Permanent | DeletionMode::Shred)
                    && summary.failed_count == 0
                    && summary.succeeded_count > 0
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                self.apply_basket_clean_completed(&summary);
                self.apply_clean_completed_event(summary);
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                if let Some(mut cached) = self.session_elevation_password.take() {
                    cached.clear();
                }
                self.clear_pending_elevation_password_only();
                if let Some(prompt) = &mut self.elevation_prompt {
                    self.pending_cached_elevation_fallback = None;
                    prompt.submitting = false;
                    prompt.attempts = prompt.attempts.saturating_add(1);
                    prompt.error = Some(msg.clone());
                } else if !self.try_open_passwordless_fallback(&msg) {
                    self.try_open_cached_elevation_fallback(&msg);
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
                let mut config = config;
                config.ensure_builtin_hygiene_profiles();
                let from_settings_save = std::mem::take(&mut self.settings_save_pending);
                self.config = config.clone();
                if from_settings_save || !self.settings_dirty {
                    self.dev_idle_days = config.idle_days;
                    self.settings_draft = config;
                    self.settings_dirty = false;
                } else {
                    self.settings_draft.pinned_packages = config.pinned_packages.clone();
                    self.settings_draft.whitelist_domains = config.whitelist_domains.clone();
                    self.settings_draft.onboarding_completed = config.onboarding_completed;
                    self.settings_draft.skipped_update_version =
                        config.skipped_update_version.clone();
                    for builtin in &config.hygiene_profiles {
                        if let Some(existing) = self
                            .settings_draft
                            .hygiene_profiles
                            .iter_mut()
                            .find(|p| p.name == builtin.name)
                        {
                            *existing = builtin.clone();
                        } else {
                            self.settings_draft.hygiene_profiles.push(builtin.clone());
                        }
                    }
                }
                self.refresh_dev_sweep_steps();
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
                self.disk_scanned_root = Some(tree.path.clone());
                self.disk_rescan_needed = false;
                self.status_message = format!(
                    "Disk scan ready: {} ({})",
                    tree.name,
                    format_bytes(tree.size_bytes)
                );
                let prev_root = self.disk_root.clone();
                self.disk_root = tree.path.clone();
                if self.preserve_disk_breadcrumb_on_next_scan && prev_root == tree.path {
                    self.preserve_disk_breadcrumb_on_next_scan = false;
                    self.disk_breadcrumb =
                        disk::valid_breadcrumb_prefix(&tree, &self.disk_breadcrumb);
                } else {
                    self.preserve_disk_breadcrumb_on_next_scan = false;
                    self.disk_breadcrumb.clear();
                }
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
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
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
                self.large_files_scanned_root =
                    Some(self.pending_large_files_root.take().unwrap_or_else(|| {
                        if !self.disk_root.as_os_str().is_empty() {
                            self.disk_root.clone()
                        } else {
                            self.disk_scanned_root.clone().unwrap_or_default()
                        }
                    }));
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
                let dropped_match = self
                    .pending_dropped_app_path
                    .as_deref()
                    .and_then(|p| match_installed_app_for_bundle(&apps, p));
                if let Some(matched_id) = dropped_match {
                    self.pending_dropped_app_path = None;
                    self.selected_app_id = Some(matched_id);
                    self.apps_search_query.clear();
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.apps_search_edit.clear();
                        self.widgets.inspector_pane.set_open(true);
                    }
                } else {
                    let keep_selected = self
                        .selected_app_id
                        .as_ref()
                        .is_some_and(|id| apps.iter().any(|a| &a.identifier == id));
                    if !keep_selected {
                        self.selected_app_id = apps.first().map(|a| a.identifier.clone());
                    }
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
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if matches!(
                    res.outcome,
                    OptimizationOutcome::Applied | OptimizationOutcome::Unchanged
                ) {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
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
                self.smart_care_scanning = false;
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = report.safe_reclaimable_bytes;
                let summary_msg = format!(
                    "Smart Care scan ready: {} safe item(s) ({}), {} skipped, {} optimization(s)",
                    safe_count,
                    format_bytes(safe_bytes),
                    report.skipped_non_safe_count,
                    report.optimizations.recommendations.len(),
                );
                self.status_message = summary_msg.clone();
                self.smart_care_report = Some(*report);
                self.busy = false;
                if std::mem::take(&mut self.smart_care_auto_prompt_after_scan) {
                    self.open_smart_care_confirm_modal_or_feedback();
                } else {
                    self.push_toast(
                        if safe_count > 0 {
                            GuiToastLevel::Success
                        } else {
                            GuiToastLevel::Info
                        },
                        "Smart Care",
                        summary_msg,
                        None,
                    );
                }
            }
            CoreEvent::SmartCareApplied(res) => {
                self.smart_care_applying = false;
                self.clean_summary = Some(res.clean_summary.clone());
                if !res.dry_run && res.clean_summary.mode != DeletionMode::DryRun {
                    if res.clean_summary.succeeded_count > 0 {
                        self.recovery.loaded_once = false;
                    }
                    if res.clean_summary.mode == DeletionMode::Trash
                        && res.clean_summary.freed_bytes > 0
                    {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_add(res.clean_summary.freed_bytes);
                        self.recovery_trash_reload_needed = true;
                    }
                    self.prune_cleaned_outcomes(&res.clean_summary);
                    self.post_clean_impact_dismissed = false;
                    if self.last_health_score_before_clean.is_none() {
                        self.last_health_score_before_clean = self
                            .smart_care_report
                            .as_ref()
                            .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                            .or_else(|| self.health_score().map(|h| h.score));
                    }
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
                    let undo_session = if !res.dry_run
                        && res.clean_summary.mode == DeletionMode::Trash
                        && res.clean_summary.succeeded_count > 0
                        && !res.clean_summary.session_id.is_empty()
                    {
                        Some(res.clean_summary.session_id.clone())
                    } else {
                        None
                    };
                    self.push_toast_with_undo(
                        GuiToastLevel::Success,
                        "Smart Care",
                        format!(
                            "Smart Care{dry_tag}: {} freed ({} item(s), {} skipped) • {health_label}",
                            format_bytes(res.clean_summary.freed_bytes),
                            res.clean_summary.succeeded_count,
                            res.skipped_non_safe_or_elevated,
                        ),
                        None,
                        undo_session,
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
                    if summary.succeeded_count > 0 {
                        self.recovery.loaded_once = false;
                    }
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), chrono::Utc::now().to_rfc3339());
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
                if let Some(sel) = &self.selected_orphan_id
                    && !present.contains(sel)
                {
                    self.selected_orphan_id = None;
                }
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
                if let Some(last) = &status.last_run_at {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), last.clone());
                }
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
                self.update_silent_auto_check = false;
                let prev_latest = self
                    .update_check
                    .as_ref()
                    .filter(|u| u.update_available)
                    .map(|u| u.latest_version.as_str());
                let skipped = res.update_available
                    && self.config.is_update_version_skipped(&res.latest_version);
                if res.update_available && skipped {
                    self.update_banner_dismissed = true;
                } else if res.update_available && prev_latest != Some(res.latest_version.as_str()) {
                    self.update_banner_dismissed = false;
                }
                self.status_message = if res.update_available {
                    format!("Update available: v{}", res.latest_version)
                } else {
                    format!("Up to date (v{})", res.current_version)
                };
                let lang = self.active_lang();
                let force_after = std::mem::take(&mut self.update_force_after_check);
                let prompt_after = std::mem::take(&mut self.update_prompt_after_check);
                let latest_snapshot = (*res).clone();
                if force_after || prompt_after {
                    if res.update_available {
                        if !self.update_applying && self.confirm_modal.is_none() {
                            self.update_available_modal = None;
                            self.update_modal_pending = false;
                            let bg_items = self.active_background_work_for_update();
                            self.confirm_modal =
                                Some(build_apply_update_confirm_modal_with_background(
                                    lang,
                                    &res,
                                    self.update_method,
                                    &bg_items,
                                    force_after,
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
                if !(force_after || prompt_after) && self.should_open_update_popup(&latest_snapshot)
                {
                    if self.has_active_modal_for_update_popup() {
                        self.update_modal_pending = true;
                    } else {
                        self.update_available_modal = Some(latest_snapshot);
                        self.update_modal_pending = false;
                    }
                } else if !latest_snapshot.update_available || skipped {
                    self.update_available_modal = None;
                    self.update_modal_pending = false;
                }
                self.busy = false;
            }
            CoreEvent::UpdateProgress(progress) => {
                self.update_applying = progress.stage != UpdateStage::Completed;
                self.status_message = format!(
                    "{} ({:.0}%)",
                    tr(self.active_lang(), progress.stage.i18n_key()),
                    progress.overall_fraction() * 100.0
                );
                self.update_progress = Some(progress);
            }
            CoreEvent::UpdateApplied(res) => {
                let lang = self.active_lang();
                self.update_applying = false;
                self.update_banner_dismissed = true;
                self.update_available_modal = None;
                self.update_modal_pending = false;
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
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if !dry_run {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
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
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if !outcomes.is_empty()
                    && outcomes
                        .iter()
                        .any(|o| o.error.is_none() && o.binaries_slimmed > 0)
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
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
                if self.recovery.trash_items.is_empty()
                    && self.recovery.trash_permission_notices.is_empty()
                {
                    self.post_clean_trash_pending_bytes = 0;
                }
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
                    self.recovery.image_dest_check =
                        Some((source_path.clone(), dest_dir.clone(), check.clone()));
                }
                if self.recovery.trash_restore_dest.as_ref() == Some(&dest_dir) {
                    self.recovery.trash_dest_check = Some((source_path, dest_dir, check));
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
                let title = broomie_i18n::tr(self.active_lang(), "dedupe.reclaimed_zero_loss");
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
                    if report.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                    }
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
                    let lang = self.active_lang();
                    let msg = match lang {
                        Language::En => format!(
                            "Move {} leftover item(s) ({}) from Sentinel event #{event_id} to Trash?",
                            items.len(),
                            format_bytes(total_bytes)
                        ),
                        Language::Vi => format!(
                            "Chuyển {} mục tàn dư ({}) từ sự kiện Sentinel #{event_id} vào Thùng rác?",
                            items.len(),
                            format_bytes(total_bytes)
                        ),
                    };
                    self.confirm_modal = Some(GuiConfirmModal {
                        title: broomie_i18n::tr(lang, "apps.sentinel_clean_leftovers").to_string(),
                        message: msg,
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
                self.prune_domain_selection();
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
                let present: BTreeSet<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| w.is_removable())
                    .map(|w| w.clean_item_id())
                    .collect();
                self.selected_worktree_ids.retain(|id| present.contains(id));
                for wt in &report.worktrees {
                    if wt.is_default_selected() {
                        self.selected_worktree_ids.insert(wt.clean_item_id());
                    }
                }
                let optimizable_repos: BTreeSet<PathBuf> = report
                    .repos
                    .iter()
                    .filter(|r| r.is_safe_to_optimize())
                    .map(|r| r.repo_root.clone())
                    .collect();
                self.selected_git_repo_paths
                    .retain(|p| optimizable_repos.contains(p));
                if let Some(insp) = &self.selected_git_repo_inspect
                    && !report.repos.iter().any(|r| &r.repo_root == insp)
                {
                    self.selected_git_repo_inspect = None;
                }
                let orphaned = report.worktrees.iter().filter(|w| w.is_orphaned).count();
                self.status_message = format!(
                    "Git hygiene: {} repo(s), {orphaned} orphaned worktree(s) ({})",
                    report.repos.len(),
                    format_bytes(report.total_orphaned_worktree_bytes)
                );
                self.git_hygiene = Some(*report);
                self.busy = false;
            }
            CoreEvent::GitReposOptimized(summary) => {
                let msg = if summary.dry_run {
                    format!(
                        "Git optimize dry-run: {} repo(s) previewed (~{} est. reclaimable)",
                        summary.succeeded,
                        format_bytes(summary.total_reclaimed_bytes)
                    )
                } else {
                    format!(
                        "Git optimize: {} succeeded, {} skipped, {} failed ({} -> {}, reclaimed {})",
                        summary.succeeded,
                        summary.skipped,
                        summary.failed,
                        format_bytes(summary.total_before_bytes),
                        format_bytes(summary.total_after_bytes),
                        format_bytes(summary.total_reclaimed_bytes),
                    )
                };
                self.status_message = msg.clone();
                let toast_level = if summary.failed > 0 {
                    GuiToastLevel::Error
                } else if summary.skipped > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    toast_level,
                    tr(self.active_lang(), "git_hygiene.repo.summary_title"),
                    msg,
                    None,
                );
                if !summary.dry_run && summary.succeeded > 0 {
                    self.dev_clean_rescan_needed = Some(DevCachesSubView::GitHygiene);
                }
                self.last_git_optimize_summary = Some(summary);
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
                self.status_message = match self.active_lang() {
                    Language::En => format!(
                        "Boot profile: {} ms ({} phase(s), {} slow service(s))",
                        report.total_boot_ms,
                        report.phases.len(),
                        report.slowest_services.len(),
                    ),
                    Language::Vi => format!(
                        "Hồ sơ khởi động: {} ms ({} giai đoạn, {} dịch vụ chậm)",
                        report.total_boot_ms,
                        report.phases.len(),
                        report.slowest_services.len(),
                    ),
                };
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
            CoreEvent::CollectorBasketRisksReady(reports) => {
                let matches_modal = matches!(
                    &self.confirm_modal,
                    Some(modal) if matches!(
                        &modal.action,
                        GuiConfirmAction::CleanCollectorBasket { items, .. }
                            if items.len() == reports.len()
                                && items.iter().all(|i| reports.iter().any(|r| r.path == i.path))
                    )
                );
                if !matches_modal {
                    return;
                }
                let review = BasketRiskReviewState {
                    scanning: false,
                    reports,
                    error: None,
                };
                let has_markers = review.has_nested_project_markers_or_truncated();
                let any_blocked = review.any_hard_blocked();
                if let Some(modal) = &mut self.confirm_modal
                    && matches!(modal.action, GuiConfirmAction::CleanCollectorBasket { .. })
                {
                    if has_markers {
                        modal.is_danger = true;
                        modal.requires_checkbox = true;
                        modal.danger_acknowledged = false;
                    } else if any_blocked {
                        modal.is_danger = true;
                    }
                }
                self.basket_risk_review = Some(review);
            }
            CoreEvent::ActiveCleanBlockers(report) => {
                if let Some((action, allow_markers)) = self.pending_blocker_check.take() {
                    self.busy = false;
                    if report.groups.is_empty() && report.probe_error.is_none() {
                        self.running_apps_modal = None;
                        self.ready_action_after_blocker_check = Some((action, allow_markers));
                    } else {
                        self.running_apps_modal = Some(GuiRunningAppsModal::from_report(
                            action,
                            allow_markers,
                            report,
                        ));
                    }
                } else if let Some(modal) = &mut self.running_apps_modal {
                    self.busy = false;
                    if report.groups.is_empty() && report.probe_error.is_none() {
                        if let Some(m) = self.running_apps_modal.take() {
                            self.ready_action_after_blocker_check =
                                Some((m.pending_action, m.allow_nested_project_markers));
                        }
                    } else {
                        modal.refresh_report(report);
                    }
                }
            }
            CoreEvent::QuitBlockingProcessesCompleted(quit_report) => {
                if let Some(modal) = &mut self.running_apps_modal {
                    modal.apply_quit_report(quit_report);
                }
            }
            CoreEvent::Error(msg) => {
                self.clear_pending_passwordless_fallback();
                self.clear_pending_elevation_auth();
                if is_blocker_task_error_message(&msg) {
                    self.fail_blocker_inspect(msg.clone());
                }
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
                self.update_force_after_check = false;
                self.update_silent_auto_check = false;
                self.smart_care_scanning = false;
                self.smart_care_applying = false;
                self.smart_care_auto_prompt_after_scan = false;
                self.clean_safe_auto_prompt_after_scan = false;
                self.disk_drill_scanning_path = None;
                self.recovery.scanning = false;
                self.recovery.imaging = false;
                self.recovery.exporting = false;
                let detail = Some(format!(
                    "section={:?}\nbackend={:?}",
                    self.section, self.runtime_info.mode
                ));
                let is_daemon_busy = broomie_core::is_daemon_busy_error_message(&msg);
                let entry = self.make_diagnostic(
                    if is_daemon_busy {
                        DiagnosticLevel::Warn
                    } else {
                        DiagnosticLevel::Error
                    },
                    "broomie_gui::core",
                    msg.clone(),
                    detail,
                );
                self.push_diagnostic(entry, true);
                if is_daemon_busy {
                    self.open_daemon_busy_force_update_modal(&msg);
                } else {
                    self.status_message = format!("Error: {msg}");
                    self.busy = false;
                }
            }
            CoreEvent::TrashEmptied(summary) => {
                self.busy = false;
                let lang = self.active_lang();
                let count_str = summary.items_removed.to_string();
                let size_str = format_bytes(summary.bytes_freed);
                let failed_str = summary.failed_count.to_string();

                let (level, toast_msg) = if summary.dry_run {
                    (
                        GuiToastLevel::Info,
                        broomie_i18n::tr(lang, "recovery.trash.empty_dry_run_toast")
                            .replace("{count}", &count_str)
                            .replace("{size}", &size_str),
                    )
                } else {
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.recovery_trash_reload_needed = true;
                    self.recovery.loaded_once = false;
                    self.recovery.trash_permission_notices = summary.permission_notices.clone();
                    if summary.failed_count == 0 {
                        self.recovery.trash_items.clear();
                        self.recovery.selected_trash_ids.clear();
                        self.recovery.audit_undo_sessions.clear();
                        self.post_clean_trash_pending_bytes = 0;
                        if summary.items_removed == 0 && summary.bytes_freed == 0 {
                            (
                                GuiToastLevel::Info,
                                broomie_i18n::tr(lang, "recovery.trash.empty_already").to_string(),
                            )
                        } else {
                            (
                                GuiToastLevel::Success,
                                broomie_i18n::tr(lang, "recovery.trash.emptied_toast")
                                    .replace("{count}", &count_str)
                                    .replace("{size}", &size_str),
                            )
                        }
                    } else if summary.items_removed > 0 {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_sub(summary.bytes_freed);
                        (
                            GuiToastLevel::Warn,
                            broomie_i18n::tr(lang, "recovery.trash.empty_partial_toast")
                                .replace("{count}", &count_str)
                                .replace("{size}", &size_str)
                                .replace("{failed}", &failed_str),
                        )
                    } else {
                        (
                            GuiToastLevel::Error,
                            broomie_i18n::tr(lang, "recovery.trash.empty_failed_toast")
                                .replace("{failed}", &failed_str),
                        )
                    }
                };
                self.recovery.last_empty_trash_summary = Some(summary);
                self.status_message = toast_msg.clone();
                self.push_toast(
                    level,
                    broomie_i18n::tr(lang, "recovery.trash.empty_btn"),
                    toast_msg,
                    None,
                );
            }
        }
        self.maybe_flush_pending_update_popup();
    }

    /// Returns `true` while another modal, drawer, wizard overlay, or preflight blocker check
    /// is active so the "New Version Available" popup queues until it completes or closes.
    #[must_use]
    pub fn has_active_modal_for_update_popup(&self) -> bool {
        self.onboarding_open
            || self.confirm_modal.is_some()
            || self.running_apps_modal.is_some()
            || self.pending_blocker_check.is_some()
            || self.ready_action_after_blocker_check.is_some()
            || self.elevation_prompt.is_some()
            || self.command_palette.open
            || self.shortcuts_modal_open
            || self.jobs_drawer_open
            || self.log_detail_modal_open
    }

    /// Clears transient confirm-modal and preflight review state cleanly when cancelled or closed.
    pub fn clear_confirm_modal_state(&mut self) {
        self.confirm_modal = None;
        self.uninstall_review = None;
        self.basket_risk_review = None;
        self.pending_blocker_check = None;
        self.ready_action_after_blocker_check = None;
    }

    /// Defers any visible "New Version Available" modal and opens the DaemonBusy force-update modal.
    pub fn open_daemon_busy_force_update_modal(&mut self, msg: &str) {
        if self.update_available_modal.take().is_some() {
            self.update_modal_pending = true;
        }
        let lang = self.active_lang();
        let bg_items = self.active_background_work_for_update();
        self.confirm_modal = Some(build_daemon_busy_force_update_modal(
            lang,
            self.update_check.as_ref(),
            self.update_method,
            &bg_items,
            msg,
        ));
        self.status_message = tr(lang, "update.daemon_busy_redirect").to_string();
        self.busy = false;
    }

    /// Fail-closes an in-flight collector basket preflight risk inspection with `msg`.
    pub fn fail_basket_risk_review(&mut self, msg: impl Into<String>) {
        if let Some(review) = &mut self.basket_risk_review {
            review.scanning = false;
            review.error = Some(msg.into());
        }
    }

    /// Clears pending active-blocker inspection state and surfaces `msg` if the blockers modal is open.
    pub fn fail_blocker_inspect(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.pending_blocker_check = None;
        self.ready_action_after_blocker_check = None;
        self.busy = false;
        if let Some(modal) = &mut self.running_apps_modal {
            modal.busy = false;
            modal.status_error = Some(msg);
        }
    }

    /// Clears active blocker-quit busy state and surfaces `msg` in the running-apps modal.
    pub fn fail_blocker_quit(&mut self, msg: impl Into<String>) {
        if let Some(modal) = &mut self.running_apps_modal {
            modal.busy = false;
            modal.status_error = Some(msg.into());
        }
    }

    /// Applies a `CoreEvent::Error` scoped to a specific active [`TaskSlot`].
    pub fn apply_task_slot_error(&mut self, slot: TaskSlot, msg: impl Into<String>) {
        match slot {
            TaskSlot::BasketRisk => self.fail_basket_risk_review(msg),
            TaskSlot::BlockerInspect => self.fail_blocker_inspect(msg),
            TaskSlot::BlockerQuit => self.fail_blocker_quit(msg),
            _ => {}
        }
    }

    /// Returns `true` when `res` should open the automatic "New Version Available" popup.
    #[must_use]
    pub fn should_open_update_popup(&self, res: &UpdateCheckResult) -> bool {
        if !res.update_available
            || self.update_applying
            || self.last_update_apply.is_some()
            || self.section == GuiSection::Update
            || (self.section == GuiSection::Settings
                && self.settings_tab == SettingsTab::UpdatesAbout)
        {
            return false;
        }
        let latest_norm = broomie_core::strip_v_prefix(&res.latest_version);
        if latest_norm.is_empty() || self.config.is_update_version_skipped(latest_norm) {
            return false;
        }
        if self
            .dismissed_update_version
            .as_deref()
            .is_some_and(|d| broomie_core::strip_v_prefix(d).eq_ignore_ascii_case(latest_norm))
        {
            return false;
        }
        true
    }

    /// Opens the queued "New Version Available" popup once no other blocking overlay remains open.
    pub fn maybe_flush_pending_update_popup(&mut self) {
        if !self.update_modal_pending || self.has_active_modal_for_update_popup() {
            return;
        }
        self.update_modal_pending = false;
        if self.update_available_modal.is_none()
            && let Some(upd) = self.update_check.clone()
            && self.should_open_update_popup(&upd)
        {
            self.update_available_modal = Some(upd);
        }
    }

    /// Dismisses the "New Version Available" popup for the current session ("Remind Me Later").
    pub fn remind_later_update_popup(&mut self) {
        let ver = self
            .update_available_modal
            .as_ref()
            .or(self.update_check.as_ref())
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty());
        if let Some(ver) = ver {
            self.dismissed_update_version = Some(ver);
        }
        self.update_available_modal = None;
        self.update_modal_pending = false;
    }

    /// Marks the currently announced update version as permanently skipped in [`Self::config`].
    pub fn skip_current_update_version(&mut self) {
        let ver = self
            .update_available_modal
            .as_ref()
            .or(self.update_check.as_ref())
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty());
        if let Some(ver) = ver {
            self.config.skipped_update_version = Some(ver.clone());
            self.settings_draft.skipped_update_version = Some(ver);
        }
        self.update_available_modal = None;
        self.update_modal_pending = false;
        self.update_banner_dismissed = true;
    }

    /// Returns `(manager, package, upgrade_command)` when [`Self::update_method`] is
    /// [`UpdateMethod::ExternalPackageManager`].
    #[must_use]
    pub fn external_update_manager_details(&self) -> Option<(String, String, String)> {
        if self.update_method != UpdateMethod::ExternalPackageManager {
            return None;
        }
        if let Some((mgr, pkg, cmd)) = self.update_install_target.external_manager_info() {
            return Some((mgr.to_string(), pkg.to_string(), cmd.to_string()));
        }
        Some((
            "package manager".to_string(),
            "broomie".to_string(),
            "Upgrade via your package manager or download from GitHub Releases.".to_string(),
        ))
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
        self.clear_pending_elevation_auth();
        self.elevation_prompt = None;
        self.maybe_flush_pending_update_popup();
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
        self.push_toast_with_undo(level, source, message, detail, None);
    }

    /// Pushes a floating toast notification with an optional `undo_session_id` (used on live
    /// Trash clean `Success` toasts to expose a 1-click `Undo` button directly in the toast).
    pub fn push_toast_with_undo(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
        undo_session_id: Option<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now_ms = now_epoch_ms();
        let dedupe_key = format!("{level:?}:{message}");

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
            if undo_session_id.is_some() {
                existing.undo_session_id = undo_session_id;
            }
            let existing_id = existing.id;
            let ttl_secs = existing.ttl_ms as f64 / 1_000.0;
            #[cfg(feature = "rune-ui")]
            {
                let _ = self.widgets.toast_stack.step(rune_kit::ToastEvent::Shown {
                    key: dedupe_key,
                    options: existing_id,
                    secs: Some(ttl_secs),
                    now: now_ms as f64 / 1_000.0,
                });
            }
            #[cfg(not(feature = "rune-ui"))]
            let _ = (existing_id, ttl_secs, dedupe_key);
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
            undo_session_id,
        });
        #[cfg(feature = "rune-ui")]
        {
            let _ = self.widgets.toast_stack.step(rune_kit::ToastEvent::Shown {
                key: dedupe_key,
                options: id,
                secs: Some(ttl_ms as f64 / 1_000.0),
                now: now_ms as f64 / 1_000.0,
            });
        }
        #[cfg(not(feature = "rune-ui"))]
        let _ = dedupe_key;
        while self.toasts.len() > MAX_ACTIVE_TOASTS {
            let removed = self.toasts.remove(0);
            #[cfg(feature = "rune-ui")]
            {
                let entry_id = self
                    .widgets
                    .toast_stack
                    .entries()
                    .iter()
                    .find(|e| e.options == removed.id)
                    .map(|e| e.id);
                if let Some(eid) = entry_id {
                    let _ = self
                        .widgets
                        .toast_stack
                        .step(rune_kit::ToastEvent::Dismissed {
                            id: Some(eid),
                            now: now_ms as f64 / 1_000.0,
                        });
                }
                self.widgets.toast_heights.remove(&removed.id);
            }
            let _ = removed;
        }
    }

    /// Dismisses the active toast matching `id`.
    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
        #[cfg(feature = "rune-ui")]
        {
            let now = now_epoch_ms() as f64 / 1_000.0;
            let entry_id = self
                .widgets
                .toast_stack
                .entries()
                .iter()
                .find(|e| e.options == id)
                .map(|e| e.id);
            if let Some(eid) = entry_id {
                let _ = self
                    .widgets
                    .toast_stack
                    .step(rune_kit::ToastEvent::Dismissed { id: Some(eid), now });
            }
            self.widgets.toast_heights.remove(&id);
        }
    }

    /// Dismisses all active toasts.
    pub fn dismiss_all_toasts(&mut self) {
        self.toasts.clear();
        #[cfg(feature = "rune-ui")]
        {
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::Dismissed {
                    id: None,
                    now: now_epoch_ms() as f64 / 1_000.0,
                });
            self.widgets.toast_heights.clear();
        }
    }

    /// Expands the Sonner toast stack and pauses all auto-dismiss timers while hovered.
    pub fn toast_stack_pointer_over(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::PointerOver {
                    now: now_epoch_ms() as f64 / 1_000.0,
                });
        }
    }

    /// Collapses the Sonner toast stack and resumes auto-dismiss timers with their remaining TTL.
    pub fn toast_stack_pointer_left(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            let now_ms = now_epoch_ms();
            let now = now_ms as f64 / 1_000.0;
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::PointerLeft { now });
            // Align GuiToast timestamps with the resumed ToastStack deadlines.
            for entry in self.widgets.toast_stack.entries() {
                if let rune_kit::ToastTimer::Running { due } = entry.timer
                    && let Some(toast) = self.toasts.iter_mut().find(|t| t.id == entry.options)
                {
                    let remaining_ms = ((due - now).max(0.1) * 1_000.0) as u64;
                    toast.created_at_ms = now_ms;
                    toast.ttl_ms = remaining_ms;
                }
            }
        }
    }

    /// Prunes toasts whose TTL has elapsed as of `now_ms`. Returns `true` if any toast was removed.
    /// Auto-pauses while the pointer is hovering over the expanded Sonner toast stack.
    pub fn prune_expired_toasts(&mut self, now_ms: u64) -> bool {
        #[cfg(feature = "rune-ui")]
        {
            if self.widgets.toast_stack.stack().expanded() {
                return false;
            }
        }
        let before = self.toasts.len();
        self.toasts
            .retain(|toast| now_ms.saturating_sub(toast.created_at_ms) < toast.ttl_ms);
        let removed_any = self.toasts.len() != before;
        #[cfg(feature = "rune-ui")]
        if removed_any {
            let live_ids: BTreeSet<u64> = self.toasts.iter().map(|t| t.id).collect();
            let stale_entry_ids: Vec<u64> = self
                .widgets
                .toast_stack
                .entries()
                .iter()
                .filter(|e| !live_ids.contains(&e.options))
                .map(|e| e.id)
                .collect();
            let now = now_ms as f64 / 1_000.0;
            for eid in stale_entry_ids {
                let _ = self
                    .widgets
                    .toast_stack
                    .step(rune_kit::ToastEvent::Dismissed { id: Some(eid), now });
            }
            self.widgets
                .toast_heights
                .retain(|id, _| live_ids.contains(id));
        }
        removed_any
    }

    /// Returns the shortest remaining TTL across active toasts, if any (`None` while paused).
    pub fn next_toast_expiry_ms(&self, now_ms: u64) -> Option<u64> {
        #[cfg(feature = "rune-ui")]
        if self.widgets.toast_stack.stack().expanded() {
            return None;
        }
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

/// Formats a [`DeletionMode`] into a localized label via `broomie-i18n`.
pub fn format_deletion_mode_localized(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

/// Formats a [`ThemeKind`] into its `broomie-i18n` key.
pub fn theme_i18n_key(theme: ThemeKind) -> &'static str {
    match theme {
        ThemeKind::Adaptive => "theme.adaptive",
        ThemeKind::StudioLight => "theme.studio_light",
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

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a localized short badge label.
pub fn format_remnant_kind_localized(
    lang: Language,
    kind: broomie_core::analyzer::RemnantKind,
) -> &'static str {
    match (lang, kind) {
        (Language::En, broomie_core::analyzer::RemnantKind::Config) => "Config",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Config) => "Cấu hình",
        (Language::En, broomie_core::analyzer::RemnantKind::Cache) => "Cache",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Cache) => "Bộ nhớ đệm",
        (Language::En, broomie_core::analyzer::RemnantKind::Data) => "Data",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Data) => "Dữ liệu",
        (Language::En, broomie_core::analyzer::RemnantKind::Log) => "Log",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Log) => "Nhật ký",
        (Language::En, broomie_core::analyzer::RemnantKind::LaunchAgent) => "LaunchAgent",
        (Language::Vi, broomie_core::analyzer::RemnantKind::LaunchAgent) => "Tác nhân nền",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a localized descriptive category label.
pub fn format_remnant_kind_detail(
    lang: Language,
    kind: broomie_core::analyzer::RemnantKind,
) -> &'static str {
    match (lang, kind) {
        (Language::En, broomie_core::analyzer::RemnantKind::Config) => {
            "Preferences & Configuration"
        }
        (Language::Vi, broomie_core::analyzer::RemnantKind::Config) => "Tùy chọn & Cấu hình",
        (Language::En, broomie_core::analyzer::RemnantKind::Cache) => "Application Cache",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Cache) => "Bộ nhớ đệm ứng dụng",
        (Language::En, broomie_core::analyzer::RemnantKind::Data) => "Application Data & Support",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Data) => "Dữ liệu & Hỗ trợ ứng dụng",
        (Language::En, broomie_core::analyzer::RemnantKind::Log) => "Diagnostic Logs",
        (Language::Vi, broomie_core::analyzer::RemnantKind::Log) => "Nhật ký chẩn đoán",
        (Language::En, broomie_core::analyzer::RemnantKind::LaunchAgent) => {
            "Background Launch Agent"
        }
        (Language::Vi, broomie_core::analyzer::RemnantKind::LaunchAgent) => {
            "Tác nhân nền khởi chạy"
        }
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

/// Formats a [`broomie_core::analyzer::RemnantConfidence`] into a localized badge label.
pub fn format_remnant_confidence_localized(
    lang: Language,
    confidence: broomie_core::analyzer::RemnantConfidence,
) -> &'static str {
    match (lang, confidence) {
        (Language::En, broomie_core::analyzer::RemnantConfidence::Low) => "Low",
        (Language::Vi, broomie_core::analyzer::RemnantConfidence::Low) => "Thấp",
        (Language::En, broomie_core::analyzer::RemnantConfidence::Medium) => "Medium",
        (Language::Vi, broomie_core::analyzer::RemnantConfidence::Medium) => "Trung bình",
        (Language::En, broomie_core::analyzer::RemnantConfidence::High) => "High",
        (Language::Vi, broomie_core::analyzer::RemnantConfidence::High) => "Cao",
    }
}

/// Abbreviates `/Users/<name>/...` or `/home/<name>/...` prefixes to `~/...` for readable subtitles.
pub fn abbreviate_home_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    for prefix in ["/Users/", "/home/"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            if let Some(slash) = rest.find('/') {
                return format!("~{}", &rest[slash..]);
            }
            return "~".to_string();
        }
    }
    raw.into_owned()
}

/// Extracts a concise human-readable location bucket (e.g. `~/Library/Application Support`) for a path.
pub fn orphan_location_root(path: &std::path::Path) -> String {
    let abbrev = abbreviate_home_path(path);
    let known_roots = [
        "~/Library/Application Support",
        "~/Library/Containers",
        "~/Library/Group Containers",
        "~/Library/Preferences",
        "~/Library/Caches",
        "~/Library/Logs",
        "~/Library/LaunchAgents",
        "~/Library/Saved Application State",
        "~/Library/WebKit",
        "~/Library/HTTPStorages",
        "~/.config",
        "~/.cache",
        "~/.local/share",
        "~/.local/state",
        "/Library/Application Support",
        "/Library/Preferences",
        "/Library/Caches",
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ];
    for root in known_roots {
        if abbrev == root || abbrev.starts_with(&format!("{root}/")) {
            return root.to_string();
        }
    }
    path.parent().map(abbreviate_home_path).unwrap_or(abbrev)
}

/// Formats an inferred orphan app identifier (including reverse-DNS bundle IDs) into a crisp display title.
pub fn friendly_orphan_title(app_guess: &str) -> String {
    friendly_orphan_title_localized(Language::En, app_guess)
}

/// Formats an inferred orphan app identifier (including reverse-DNS bundle IDs) into a crisp
/// localized display title, translating the empty fallback in EN/VI.
pub fn friendly_orphan_title_localized(lang: Language, app_guess: &str) -> String {
    let trimmed = app_guess.trim();
    if trimmed.is_empty() {
        return tr(lang, "gui.apps.orphans_unknown_app").to_string();
    }
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    let is_rdns_tld = parts.first().is_some_and(|first| {
        matches!(
            first.to_ascii_lowercase().as_str(),
            "com"
                | "org"
                | "net"
                | "io"
                | "app"
                | "dev"
                | "us"
                | "co"
                | "me"
                | "uk"
                | "de"
                | "fr"
                | "jp"
                | "cn"
                | "ai"
                | "tv"
                | "gg"
                | "ch"
                | "eu"
        )
    });
    if parts.len() >= 3 && is_rdns_tld {
        let mut words: Vec<String> = Vec::new();
        for part in &parts[1..] {
            if words
                .last()
                .is_some_and(|prev| prev.eq_ignore_ascii_case(part))
            {
                continue;
            }
            let has_upper = part.chars().any(|c| c.is_ascii_uppercase());
            if has_upper {
                words.push((*part).to_string());
            } else {
                let mut chars = part.chars();
                let mut cap = String::with_capacity(part.len());
                if let Some(first) = chars.next() {
                    cap.push(first.to_ascii_uppercase());
                    cap.push_str(chars.as_str());
                }
                words.push(cap);
            }
        }
        if !words.is_empty() {
            return words.join(" ");
        }
    }
    trimmed.to_string()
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

/// Matches a dropped `.app` bundle path against discovered [`InstalledApp`] entries.
pub(crate) fn match_installed_app_for_bundle(
    apps: &[InstalledApp],
    app_path: &std::path::Path,
) -> Option<String> {
    let stem = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .trim();
    let lower_stem = stem.to_ascii_lowercase();
    apps.iter()
        .find(|a| {
            a.install_path.as_deref() == Some(app_path)
                || (!lower_stem.is_empty() && a.name.to_ascii_lowercase() == lower_stem)
                || (!lower_stem.is_empty() && a.name.to_ascii_lowercase().contains(&lower_stem))
        })
        .map(|a| a.identifier.clone())
}

fn format_cli_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`'))
    {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    } else {
        arg.to_string()
    }
}

/// Formats an [`ElevationPlan`] into its full command preview (`target_program` + `target_args`,
/// falling back to `command` + `args`) so previews never truncate to bare `"pkexec"` / `"sudo"`.
pub fn format_elevation_plan_command(plan: &ElevationPlan) -> String {
    let (prog, args): (&str, &[String]) = if !plan.target_program.trim().is_empty() {
        (&plan.target_program, &plan.target_args)
    } else if let Some((t_prog, t_args)) = plan.target_command() {
        (t_prog, t_args)
    } else {
        (&plan.command, &plan.args)
    };
    let prog = prog.trim();
    if prog.is_empty() {
        return String::new();
    }
    if args.is_empty() {
        prog.to_string()
    } else {
        let rendered_args: Vec<String> = args.iter().map(|a| format_cli_arg(a)).collect();
        format!("{prog} {}", rendered_args.join(" "))
    }
}

/// Formats an [`AppSource`] into a human-readable source badge label.
pub fn format_app_source(source: AppSource) -> &'static str {
    match source {
        AppSource::Pacman => "Pacman",
        AppSource::Apt => "APT",
        AppSource::Dnf => "DNF",
        AppSource::Flatpak => "Flatpak",
        AppSource::Brew => "Homebrew",
        AppSource::MacAppBundle => "macOS App",
        AppSource::WindowsUninstall => "Windows App",
        AppSource::Other => "Other",
    }
}

/// Formats a [`PersistenceCategory`] into a readable localized label.
pub fn format_persistence_category(cat: PersistenceCategory, lang: Language) -> &'static str {
    match (cat, lang) {
        (PersistenceCategory::LoginItem, Language::En) => "Login Item",
        (PersistenceCategory::LoginItem, Language::Vi) => "Mục đăng nhập",
        (PersistenceCategory::LaunchAgent, _) => "LaunchAgent",
        (PersistenceCategory::LaunchDaemon, _) => "LaunchDaemon",
        (PersistenceCategory::SystemExtension, Language::En) => "System Extension",
        (PersistenceCategory::SystemExtension, Language::Vi) => "Phần mở rộng hệ thống",
        (PersistenceCategory::BackgroundTaskBtm, Language::En) => "Background Task",
        (PersistenceCategory::BackgroundTaskBtm, Language::Vi) => "Tác vụ nền",
        (PersistenceCategory::WindowsRunKey, Language::En) => "Registry Run",
        (PersistenceCategory::WindowsRunKey, Language::Vi) => "Registry khởi động",
        (PersistenceCategory::WindowsScheduledTask, Language::En) => "Scheduled Task",
        (PersistenceCategory::WindowsScheduledTask, Language::Vi) => "Tác vụ định kỳ",
        (PersistenceCategory::WindowsService, Language::En) => "Windows Service",
        (PersistenceCategory::WindowsService, Language::Vi) => "Dịch vụ Windows",
        (PersistenceCategory::WindowsShellContextMenu, Language::En) => "Shell Menu",
        (PersistenceCategory::WindowsShellContextMenu, Language::Vi) => "Menu chuột phải",
        (PersistenceCategory::SystemdUserUnit, Language::En) => "systemd User",
        (PersistenceCategory::SystemdUserUnit, Language::Vi) => "systemd Người dùng",
        (PersistenceCategory::SystemdSystemUnit, Language::En) => "systemd System",
        (PersistenceCategory::SystemdSystemUnit, Language::Vi) => "systemd Hệ thống",
        (PersistenceCategory::SystemdTimer, _) => "systemd Timer",
        (PersistenceCategory::XdgAutostart, _) => "XDG Autostart",
        (PersistenceCategory::CronJob, _) => "Cron Job",
        (PersistenceCategory::AgentHook, _) => "Agent Hook",
    }
}

/// Formats a [`PersistenceScope`] into a localized label.
pub fn format_persistence_scope(scope: PersistenceScope, lang: Language) -> &'static str {
    match (scope, lang) {
        (PersistenceScope::User, Language::En) => "User",
        (PersistenceScope::User, Language::Vi) => "Người dùng",
        (PersistenceScope::System, Language::En) => "System",
        (PersistenceScope::System, Language::Vi) => "Hệ thống",
    }
}

/// Formats a [`TrustStatus`] into a localized label.
pub fn format_trust_status(status: TrustStatus, lang: Language) -> &'static str {
    match (status, lang) {
        (TrustStatus::VerifiedOs, Language::En) => "Verified OS",
        (TrustStatus::VerifiedOs, Language::Vi) => "Đã xác minh OS",
        (TrustStatus::VerifiedThirdParty, Language::En) => "Signed",
        (TrustStatus::VerifiedThirdParty, Language::Vi) => "Đã ký",
        (TrustStatus::Unsigned, Language::En) => "Unsigned",
        (TrustStatus::Unsigned, Language::Vi) => "Chưa ký",
        (TrustStatus::InvalidSignature, Language::En) => "Invalid Signature",
        (TrustStatus::InvalidSignature, Language::Vi) => "Chữ ký lỗi",
        (TrustStatus::MissingBinary, Language::En) => "Missing Binary",
        (TrustStatus::MissingBinary, Language::Vi) => "Thiếu tệp thực thi",
        (TrustStatus::Unknown, Language::En) => "Unknown",
        (TrustStatus::Unknown, Language::Vi) => "Không rõ",
    }
}

/// Formats a [`BootPhaseKind`] into a localized label.
pub fn format_boot_phase_kind(kind: BootPhaseKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (BootPhaseKind::Firmware, _) => "Firmware",
        (BootPhaseKind::Bootloader, _) => "Bootloader",
        (BootPhaseKind::Kernel, _) => "Kernel",
        (BootPhaseKind::Initrd, _) => "Initrd",
        (BootPhaseKind::Userspace, Language::En) => "Userspace",
        (BootPhaseKind::Userspace, Language::Vi) => "Không gian người dùng",
        (BootPhaseKind::Service, Language::En) => "Service",
        (BootPhaseKind::Service, Language::Vi) => "Dịch vụ",
        (BootPhaseKind::Graphical, Language::En) => "Graphical",
        (BootPhaseKind::Graphical, Language::Vi) => "Đồ họa",
        (BootPhaseKind::Other, Language::En) => "Other",
        (BootPhaseKind::Other, Language::Vi) => "Khác",
    }
}

/// Formats a [`DevToolchain`] into a clean human-readable tool name.
pub fn format_dev_toolchain(tc: DevToolchain) -> &'static str {
    match tc {
        DevToolchain::Rust => "Rust",
        DevToolchain::Go => "Go",
        DevToolchain::Node => "Node.js",
        DevToolchain::Npm => "npm",
        DevToolchain::Pnpm => "pnpm",
        DevToolchain::Yarn => "Yarn",
        DevToolchain::Bun => "Bun",
        DevToolchain::Python => "Python",
        DevToolchain::Pip => "pip",
        DevToolchain::Uv => "uv",
        DevToolchain::Poetry => "Poetry",
        DevToolchain::Conda => "Conda",
        DevToolchain::Docker => "Docker",
        DevToolchain::Podman => "Podman",
        DevToolchain::Gradle => "Gradle",
        DevToolchain::Maven => "Maven",
        DevToolchain::XcodeBuild => "Xcode",
        DevToolchain::Dotnet => ".NET",
        DevToolchain::Composer => "Composer",
        DevToolchain::Bazel => "Bazel",
        DevToolchain::Ccache => "ccache",
    }
}

/// Formats a [`PackageManager`] into a clean package manager name.
pub fn format_package_manager(pm: PackageManager) -> &'static str {
    match pm {
        PackageManager::Pacman => "pacman",
        PackageManager::Yay => "yay",
        PackageManager::Paru => "paru",
        PackageManager::Apt => "apt",
        PackageManager::Dnf => "dnf",
        PackageManager::Flatpak => "Flatpak",
        PackageManager::Snap => "Snap",
        PackageManager::Nix => "Nix",
        PackageManager::Brew => "Homebrew",
        PackageManager::Winget => "winget",
        PackageManager::Scoop => "Scoop",
        PackageManager::Choco => "Chocolatey",
    }
}

/// Formats an [`AgentStorageKind`] into a localized category label.
pub fn format_agent_storage_kind(kind: AgentStorageKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (AgentStorageKind::CursorStateDb, Language::En) => "Cursor SQLite DB",
        (AgentStorageKind::CursorStateDb, Language::Vi) => "CSDL SQLite Cursor",
        (AgentStorageKind::ClaudeTranscripts, Language::En) => "Session Transcripts",
        (AgentStorageKind::ClaudeTranscripts, Language::Vi) => "Lịch sử phiên Claude",
        (AgentStorageKind::ClaudeFileHistory, Language::En) => "File Snapshots",
        (AgentStorageKind::ClaudeFileHistory, Language::Vi) => "Lịch sử tệp Claude",
        (AgentStorageKind::ClineCheckpoints, Language::En) => "Cline Checkpoints",
        (AgentStorageKind::ClineCheckpoints, Language::Vi) => "Điểm lưu Cline",
        (AgentStorageKind::RooCheckpoints, Language::En) => "Roo Checkpoints",
        (AgentStorageKind::RooCheckpoints, Language::Vi) => "Điểm lưu Roo",
        (AgentStorageKind::CodexLogs, Language::En) => "Codex Logs",
        (AgentStorageKind::CodexLogs, Language::Vi) => "Nhật ký Codex",
        (AgentStorageKind::AiderCache, Language::En) => "Aider Cache",
        (AgentStorageKind::AiderCache, Language::Vi) => "Bộ nhớ đệm Aider",
        (AgentStorageKind::Other, Language::En) => "Agent Storage",
        (AgentStorageKind::Other, Language::Vi) => "Dữ liệu Agent",
    }
}

/// Formats a [`Recoverability`] enum into a localized human-readable label.
pub fn format_recoverability(rec: Recoverability, lang: Language) -> String {
    match rec {
        Recoverability::High => tr(lang, "recovery.score.high").to_string(),
        Recoverability::Partial { intact_pct } => {
            format!("{} ({intact_pct}%)", tr(lang, "recovery.score.partial"))
        }
        Recoverability::Overwritten => tr(lang, "recovery.score.overwritten").to_string(),
        Recoverability::TrimSuspected => tr(lang, "recovery.score.trim_suspected").to_string(),
        Recoverability::Unverified => tr(lang, "recovery.score.unverified").to_string(),
    }
}

/// Formats a [`ValidationLevel`] into a localized label.
pub fn format_validation_level(val: ValidationLevel, lang: Language) -> &'static str {
    match (val, lang) {
        (ValidationLevel::Validated, Language::En) => "Validated",
        (ValidationLevel::Validated, Language::Vi) => "Đã xác thực",
        (ValidationLevel::Heuristic, Language::En) => "Heuristic",
        (ValidationLevel::Heuristic, Language::Vi) => "Suy đoán",
        (ValidationLevel::Unverified, Language::En) => "Unverified",
        (ValidationLevel::Unverified, Language::Vi) => "Chưa xác minh",
    }
}

/// Formats a [`SnapshotProvider`] into a human-readable backend label.
pub fn format_snapshot_provider(prov: SnapshotProvider) -> &'static str {
    match prov {
        SnapshotProvider::Snapper => "Btrfs Snapper",
        SnapshotProvider::Timeshift => "Timeshift",
        SnapshotProvider::Zfs => "ZFS Snapshot",
        SnapshotProvider::ApfsTimeMachine => "APFS Time Machine",
        SnapshotProvider::WindowsVss => "Windows VSS",
    }
}

/// Formats a [`PartitionScheme`] into a readable partition table label.
pub fn format_partition_scheme(scheme: PartitionScheme) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => "Unpartitioned",
        PartitionScheme::Unknown => "Unknown Scheme",
    }
}

/// Formats an [`EncryptionStatus`] into a localized label.
pub fn format_encryption_status(enc: EncryptionStatus, lang: Language) -> String {
    match (enc, lang) {
        (EncryptionStatus::Unencrypted, Language::En) => "Unencrypted".to_string(),
        (EncryptionStatus::Unencrypted, Language::Vi) => "Không mã hóa".to_string(),
        (EncryptionStatus::Luks { version }, _) => format!("LUKS v{version}"),
        (EncryptionStatus::BitLocker, _) => "BitLocker".to_string(),
        (EncryptionStatus::FileVault, _) => "FileVault".to_string(),
        (EncryptionStatus::DmCrypt, _) => "dm-crypt".to_string(),
        (EncryptionStatus::Unknown, Language::En) => "Unknown Encryption".to_string(),
        (EncryptionStatus::Unknown, Language::Vi) => "Không rõ mã hóa".to_string(),
    }
}

/// Formats an [`AgentState`] into a readable badge string.
pub fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => "Active",
        AgentState::TrueZombie => "True Zombie",
        AgentState::OrphanedHelper => "Orphaned Helper",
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
    DiskMeta,
    BasketRisk,
    BlockerInspect,
    BlockerQuit,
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
    RecoveryEmptyTrash,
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
            Self::DiskMeta => "disk-meta",
            Self::BasketRisk => "basket-risk",
            Self::BlockerInspect => "blocker-inspect",
            Self::BlockerQuit => "blocker-quit",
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
            Self::RecoveryEmptyTrash => "recovery-empty-trash",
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
            (Self::DevScan, Language::En) => "Developer Cleanup Scan",
            (Self::DevScan, Language::Vi) => "Quét Dọn dẹp Developer",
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
            (Self::DiskMeta, Language::En) => "Disk Metadata & Insights",
            (Self::DiskMeta, Language::Vi) => "Thông tin ổ đĩa & Dung lượng ẩn",
            (Self::BasketRisk, Language::En) => "Collector Basket Risk Check",
            (Self::BasketRisk, Language::Vi) => "Kiểm tra rủi ro Giỏ thu gom",
            (Self::BlockerInspect, Language::En) => "Running Apps Check",
            (Self::BlockerInspect, Language::Vi) => "Kiểm tra ứng dụng đang chạy",
            (Self::BlockerQuit, Language::En) => "Close Running Apps",
            (Self::BlockerQuit, Language::Vi) => "Đóng ứng dụng đang chạy",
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
            (Self::RecoveryEmptyTrash, Language::En) => "Empty OS Trash",
            (Self::RecoveryEmptyTrash, Language::Vi) => "Dọn Thùng rác hệ thống",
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
    /// Returns the deletion mode active for the current `DevCaches` subview.
    pub fn active_dev_deletion_mode(&self) -> DeletionMode {
        if self.dev_caches_subview == DevCachesSubView::GitHygiene {
            self.git_worktree_deletion_mode
        } else {
            self.dev_deletion_mode
        }
    }

    /// Returns the deletion mode scoped to the active section (`DevCaches` vs global cleanup).
    pub fn active_deletion_mode(&self) -> DeletionMode {
        if self.section == GuiSection::DevCaches {
            self.active_dev_deletion_mode()
        } else {
            self.deletion_mode
        }
    }

    /// Updates the deletion mode for the active section/subview without overwriting peer scopes.
    pub fn set_active_deletion_mode(&mut self, mode: DeletionMode) {
        if self.section == GuiSection::DevCaches {
            if self.dev_caches_subview == DevCachesSubView::GitHygiene {
                self.git_worktree_deletion_mode = mode;
            } else {
                self.dev_deletion_mode = mode;
            }
        } else {
            self.deletion_mode = mode;
        }
    }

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

    /// Returns human-readable descriptions of active non-update background tasks or running daemon
    /// jobs that block a normal (non-forced) self-update.
    pub fn active_background_work_for_update(&self) -> Vec<String> {
        let lang = self.active_lang();
        let mut items = Vec::new();
        let local_tasks: Vec<&RunningTaskInfo> = self
            .visible_running_tasks()
            .into_iter()
            .filter(|t| t.slot != TaskSlot::Update)
            .collect();
        if !local_tasks.is_empty() {
            let preview: Vec<&str> = local_tasks
                .iter()
                .take(2)
                .map(|t| t.label.as_str())
                .collect();
            let suffix = if local_tasks.len() > 2 {
                format!(", +{}", local_tasks.len() - 2)
            } else {
                String::new()
            };
            items.push(format!(
                "{} ({}: {}{})",
                tr(lang, "update.bg_local_tasks"),
                local_tasks.len(),
                preview.join(", "),
                suffix,
            ));
        }

        let running_jobs: Vec<&BackgroundJobInfo> = self
            .background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .collect();
        if !running_jobs.is_empty() {
            let preview: Vec<&str> = running_jobs
                .iter()
                .take(2)
                .map(|j| j.label.as_str())
                .collect();
            let suffix = if running_jobs.len() > 2 {
                format!(", +{}", running_jobs.len() - 2)
            } else {
                String::new()
            };
            items.push(format!(
                "{} ({}: {}{})",
                tr(lang, "update.bg_daemon_jobs"),
                running_jobs.len(),
                preview.join(", "),
                suffix,
            ));
        } else {
            let daemon_active_jobs = match (&self.daemon_status, &self.runtime_info.mode) {
                (Some(info), _) if info.active_jobs > 0 => info.active_jobs,
                (_, BackendMode::Daemon { active_jobs, .. }) if *active_jobs > 0 => *active_jobs,
                _ => 0,
            };
            if daemon_active_jobs > 0 {
                items.push(format!(
                    "{} ({daemon_active_jobs})",
                    tr(lang, "update.bg_daemon_jobs")
                ));
            }
        }
        items
    }
}

impl Drop for GuiState {
    fn drop(&mut self) {
        self.clear_session_elevation_password();
        self.clear_pending_passwordless_fallback();
    }
}

impl GuiState {
    /// Returns configured hygiene profiles, backfilling any missing built-in profiles such as
    /// `dev-cache-sweep` from older config files.
    pub fn ensured_hygiene_profiles(&self) -> Vec<broomie_core::config::HygieneProfile> {
        let mut profiles = self.config.hygiene_profiles.clone();
        for builtin in broomie_core::config::default_hygiene_profiles() {
            if !profiles.iter().any(|p| p.name == builtin.name) {
                profiles.push(builtin);
            }
        }
        profiles
    }

    /// Returns editable draft hygiene profiles, backfilling missing built-in profiles without
    /// altering card order.
    pub fn ensured_draft_hygiene_profiles(&self) -> Vec<broomie_core::config::HygieneProfile> {
        let mut profiles = self.settings_draft.hygiene_profiles.clone();
        for builtin in broomie_core::config::default_hygiene_profiles() {
            if !profiles.iter().any(|p| p.name == builtin.name) {
                profiles.push(builtin);
            }
        }
        profiles
    }

    /// Refreshes the cached `dev-cache-sweep` step/tool availability summary outside `render()`.
    pub fn refresh_dev_sweep_steps(&mut self) {
        let stale_days = self
            .ensured_draft_hygiene_profiles()
            .into_iter()
            .find(|p| p.is_dev_cache_sweep())
            .map(|p| p.effective_stale_days(self.config.idle_days))
            .unwrap_or(broomie_core::DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS);
        self.dev_sweep_steps = broomie_core::inspect_dev_cache_sweep_steps(stale_days);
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

fn is_blocker_task_error_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("inspect_active_clean_blockers")
        || lower.contains("inspectactivecleanblockers")
        || lower.contains("quit_blocking_processes")
        || lower.contains("quitblockingprocesses")
        || lower.contains("active clean blocker")
        || lower.contains("blocking process")
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::cleaners::{CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::{ElevationPlan, ElevationTool, PlatformProfile, PrivilegeLevel};
    use broomie_core::{
        CoreBackend, MockCoreBackend, OptimizationAction, OptimizationCategory,
        OptimizationRecommendation, OptimizationRisk, OptimizationSeverity, OptimizationSummary,
    };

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
}
