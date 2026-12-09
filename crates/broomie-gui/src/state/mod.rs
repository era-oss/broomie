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
use std::path::{Path, PathBuf};

use broomie_core::analyzer::{
    AppRemnant, AppSource, BatchUninstallItem, BatchUninstallReport, BrokenFilesReport,
    BrowserExtensionInfo, BtrfsCompsizeReport, CollectorBasket, ConfigReference, DiskColorMode,
    DiskSizeBasis, DiskSnapshotDiff, DiskTreeNode, DiskTreeScanExtras, DuplicateReport,
    FilenameSanitizeApplyResult, FilenameSanitizeReport, HiddenSpaceInsight, HygieneScanReport,
    InstallDiffReport, InstallSnapshot, InstalledApp, LargeFileEntry, MachineBundle,
    MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport, MediaDuplicateReport,
    MediaElfHygieneReport, OrphanedAppEntry, OutdatedReport, PackageOwnershipReport,
    PersistenceAuditReport, PersistenceCategory, PersistenceScope, PrivacyPermissionsReport,
    PupScanReport, RemoteSshScanReport, SecretHygieneReport, SmartSelectStrategy, StartupEntry,
    UpgradePlan, VolumeSpaceBreakdown, WorktreeReflinkReport, ZeroLossDedupeReport,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageKind, AgentStorageReport, AiModelInventory, CleanItem, CleanerCategory,
    CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry, GitHygieneReport,
    GitOptimizeSummary, GitRepoOptimizePreset, ProjectActivityStatus, RiskLevel,
    Winapp2ImportReport, WipeFreeSpaceReport,
};
use broomie_core::monitor::{
    AgentRole, AgentState, AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup, BootPhaseKind,
    BootProfileReport, CausalForensicsGraph, DeepSensorsSnapshot, EcmpTracerouteReport,
    HardwareHealthSnapshot, JunkReport, McpFirewallReport, NetworkAnomalyAlert,
    NetworkTimelineReport, PcapInspectReport, ProBalancePassReport, ProcessBandwidthSnapshot,
    ProcessSocketSummary, ReapReport, ResourceSnapshot, SentinelStatus, SmartCareContextEvaluation,
    SmartHealthGrade, SmartPredictiveReport, SmartStoryReport, SmartTrendDelta,
    SsdTrimAndBenchmarkReport, TimerStatus, TriggerActionKind, TriggerAlertEvent,
    TriggerComparator, TriggerMetric,
};
use broomie_core::platform::{
    CloudProvider, DevToolchain, ElevationPassword, ElevationPlan, ElevationTool, FileLockReport,
    LinuxDistro, MountedVolumeInfo, OsKind, PackageManager, PickedWindowTarget, PlatformProfile,
    PrivilegeLevel, TrustStatus, VolumeSanitizationProfile,
};
use broomie_core::recovery::{
    EncryptionStatus, PartitionScheme, QuarantineRestoreOutcome, Recoverability, SnapshotProvider,
    ValidationLevel,
};
use broomie_core::script_emit::ScriptFormat;
use broomie_core::storage::{
    AppSleepStateRecord, AuditRecord, DiskSnapshotSummary, InstallTraceRecord,
    QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics, TriggerRuleRecord,
    VaultEntryRecord,
};
use broomie_core::{
    AgentFlightSessionSummary, AutoStartBackend, AutoStartMode, AutoStartStatus, BackendMode,
    BackendRuntimeInfo, BackgroundJobInfo, BackgroundJobState, BroomieConfig, CleanItemOutcome,
    CleanSummary, CleanupPlan, CoreBackend, CoreEvent, DaemonStatusInfo, DatasetPackKind,
    DatasetStatusEntry, DeletionMode, DevInfraInventory, DiagnosticEntry, DiagnosticLevel,
    ElevationPreference, FlightRewindReport, HelperServiceStatus, HiddenSpaceInsightCleanResult,
    InstallPackaging, Language, OptimizationAction, OptimizationApplyResult, OptimizationCategory,
    OptimizationOutcome, OptimizationRecommendation, OptimizationReport, OptimizationRisk,
    OptimizationSeverity, PlainEnglishExplanation, RemoteUpgradePlan, RemoteUpgradeReport,
    ScanProfile, ScanSummary, SignedCleanupProposal, SlimCandidate, SlimExecutionOutcome,
    SmartCareApplyResult, SmartCareReport, ThemeKind, TouchIdStatus, UniversalUpgradeApplyResult,
    UpdateApplyResult, UpdateCheckResult, UpdateInstallTarget, UpdateMethod, UpdateProgress,
    UpdateStage, VerifiedProposalInspection, VirusTotalHashVerdict, WslVhdxCompactReport,
    detect_install_packaging, detect_update_install_target, load_logs_cleared_after,
};
use broomie_i18n::{tr, tr_fmt, tr_pick};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use actions::{FilePickTarget, FolderPickTarget, GuiAction};
pub use agents::{AgentsSubView, FlatAgentRow};
pub use cleaner::{
    AgentStorageSortBy, AiModelSortBy, CargoSweepOption, CleanerCategoryFilter, CleanerSortBy,
    CleanerSubView, CloudSortBy, DevCacheGroup, DevCachesSubView, DevCleanItemMeta, DevEcosystem,
    DevEcosystemStat, DevGroupBy, DevSortBy, DomainFilterMode, DomainSortBy, DomainStorageStats,
    ExternalSortBy, GitHygieneSortBy, RiskFilter, classify_dev_ecosystem,
};
pub use disk::{
    AgeThresholdFilter, BasketPathStatus, CustomDiskHookResultState, DEFAULT_MEDIA_MAX_DISTANCE,
    DiskSessionCacheEntry, DiskSortBy, DiskSubView, DupesMode, GUI_LARGE_FILE_THRESHOLDS_MB,
    LargeFileCategory, LargeFileSortBy, LargeFilesCacheKey, LargeSelectionStats,
    PendingIrreversibleCountdown, SpaceLensAnalyticsCache, SpaceLensViewMode,
    format_compact_parent_path, is_likely_protected_large_path,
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
    build_remote_upgrade_confirm_modal, build_restore_quarantine_confirm_modal,
    build_rewind_flight_confirm_modal, build_run_custom_disk_hook_confirm_modal,
    build_run_hygiene_confirm_modal, build_sleep_app_confirm_modal, build_smart_care_confirm_modal,
    build_snapper_rollback_confirm_modal, build_touchid_confirm_modal,
    build_uninstall_helper_confirm_modal, build_winapp2_import_confirm_modal,
    build_wipe_free_space_confirm_modal,
};
pub use monitor::{MONITOR_HISTORY_CAP, ProcessSort};
pub use permissions::{
    MACOS_SETTINGS_FULL_DISK_ACCESS, PermissionEntry, PermissionHostProbe, PermissionId,
    PermissionRequirement, PermissionStatus, SystemPermissionProbe, SystemPermissionsSnapshot,
    grant_all_missing_permissions_with, grant_single_permission_with,
    inspect_system_permissions_with, inspect_system_permissions_with_lang,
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
    AppsExtensions,
    AppsPersistence,
    Logs,
    Agents,
    AgentsMcpFindings,
    DiskChildren,
    DiskFlatFiles,
    DiskExactDupes,
    DiskMediaDupes,
    DiskSnapshots,
    DiskHygiene,
    DiskHygieneEmptyDirs,
    DiskHygieneBrokenSymlinks,
    DiskHygieneBrokenFiles,
    DiskHygieneBadExtensions,
    RecoverySnapshots,
    RecoveryDeepScan,
    RecoveryQuarantine,
    CleanerPrivacyPerms,
    CleanerPupFindings,
    DiskUnreadablePaths,
    MonitorAppGroups,
}

/// Interface complexity mode (`Standard` streamlined vs `Power` full forensics & tuning).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiUiMode {
    #[default]
    Standard,
    Power,
}

impl GuiUiMode {
    pub const fn is_power(self) -> bool {
        matches!(self, Self::Power)
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Standard => "ui_mode.standard",
            Self::Power => "ui_mode.power",
        }
    }

    pub const fn toggle(self) -> Self {
        match self {
            Self::Standard => Self::Power,
            Self::Power => Self::Standard,
        }
    }
}

impl From<broomie_core::UiMode> for GuiUiMode {
    fn from(mode: broomie_core::UiMode) -> Self {
        match mode {
            broomie_core::UiMode::Standard => Self::Standard,
            broomie_core::UiMode::Power => Self::Power,
        }
    }
}

impl From<GuiUiMode> for broomie_core::UiMode {
    fn from(mode: GuiUiMode) -> Self {
        match mode {
            GuiUiMode::Standard => Self::Standard,
            GuiUiMode::Power => Self::Power,
        }
    }
}

/// Per-section scan freshness metadata used to gate redundant rescans on `GuiAction::Navigate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SectionCacheMeta {
    pub loaded_once: bool,
    pub last_loaded_at: Option<std::time::Instant>,
    pub dirty: bool,
}

impl SectionCacheMeta {
    pub fn mark_loaded(&mut self) {
        self.loaded_once = true;
        self.last_loaded_at = Some(std::time::Instant::now());
        self.dirty = false;
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn needs_refresh(&self, ttl: std::time::Duration) -> bool {
        if !self.loaded_once || self.dirty {
            return true;
        }
        match self.last_loaded_at {
            Some(ts) => ts.elapsed() >= ttl,
            None => true,
        }
    }
}

/// Ephemeral UI state for Disk view controls (histogram hover, snapshot diff selection).
#[derive(Debug, Clone, Default)]
pub struct DiskUiLocalState {
    pub large_hist_hover: Option<usize>,
    pub snapshot_label_preset: usize,
    pub pair_before_id: Option<String>,
    pub pair_after_id: Option<String>,
    pub last_disk_root: PathBuf,
    pub last_snapshot_ids: Vec<String>,
    pub last_large_count: usize,
}

/// Ephemeral context-menu anchor for Space Lens Treemap.
#[derive(Debug, Clone)]
pub struct TreemapContextMenuState {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
    #[cfg(feature = "rune-ui")]
    pub point: rune::PointerPress,
}

#[derive(Debug, Clone, Default)]
struct GuiUiEphemeralInner {
    treemap_ctx_menu: Option<TreemapContextMenuState>,
    treemap_card_hovered: Option<PathBuf>,
    disk_local: DiskUiLocalState,
}

/// Per-instance ephemeral UI state stored on [`GuiState`] (replacing process-global `thread_local!`s).
#[derive(Debug, Default)]
pub struct GuiUiEphemeral {
    inner: std::sync::Mutex<GuiUiEphemeralInner>,
}

impl Clone for GuiUiEphemeral {
    fn clone(&self) -> Self {
        let cloned = self.inner.lock().map(|g| g.clone()).unwrap_or_default();
        Self {
            inner: std::sync::Mutex::new(cloned),
        }
    }
}

impl GuiUiEphemeral {
    pub fn clear_treemap(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_ctx_menu = None;
            guard.treemap_card_hovered = None;
        }
    }

    pub fn treemap_ctx_menu(&self) -> Option<TreemapContextMenuState> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.treemap_ctx_menu.clone())
    }

    pub fn set_treemap_ctx_menu(&self, next: Option<TreemapContextMenuState>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_ctx_menu = next;
        }
    }

    pub fn set_treemap_card_hovered(&self, next: Option<PathBuf>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_card_hovered = next;
        }
    }

    pub fn is_treemap_card_hovered(&self, path: &std::path::Path) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|g| g.treemap_card_hovered.as_deref() == Some(path))
    }

    pub fn sync_disk_local(
        &self,
        disk_root: &std::path::Path,
        large_count: usize,
        cur_ids: Vec<String>,
    ) -> DiskUiLocalState {
        let Ok(mut guard) = self.inner.lock() else {
            return DiskUiLocalState::default();
        };
        let entry = &mut guard.disk_local;
        if entry.last_disk_root != disk_root {
            entry.large_hist_hover = None;
            entry.pair_before_id = None;
            entry.pair_after_id = None;
            entry.snapshot_label_preset = 0;
            entry.last_disk_root = disk_root.to_path_buf();
        }
        if entry.last_large_count != large_count {
            entry.large_hist_hover = None;
            entry.last_large_count = large_count;
        }
        if entry.last_snapshot_ids != cur_ids {
            let had_any_overlap = !entry.last_snapshot_ids.is_empty()
                && entry
                    .last_snapshot_ids
                    .iter()
                    .any(|old| cur_ids.contains(old));
            if !had_any_overlap && !entry.last_snapshot_ids.is_empty() {
                entry.pair_before_id = None;
                entry.pair_after_id = None;
                entry.snapshot_label_preset = 0;
            } else {
                if entry
                    .pair_before_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_before_id = None;
                }
                if entry
                    .pair_after_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_after_id = None;
                }
            }
            entry.last_snapshot_ids = cur_ids;
        }
        entry.clone()
    }

    pub fn update_disk_local(&self, f: impl FnOnce(&mut DiskUiLocalState)) {
        if let Ok(mut guard) = self.inner.lock() {
            f(&mut guard.disk_local);
        }
    }
}

/// 6-Hub top-level sidebar destinations mapping cleanly onto [`GuiSection`] (`Clean` & `Recovery` strictly separate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuiHub {
    Overview,
    Clean,
    Storage,
    Recovery,
    Live,
    System,
}

impl GuiHub {
    pub const ALL: [GuiHub; 6] = [
        Self::Overview,
        Self::Clean,
        Self::Storage,
        Self::Recovery,
        Self::Live,
        Self::System,
    ];

    /// Maps a [`GuiSection`] to its owning top-level hub (`None` for the pinned footer `Logs`).
    pub const fn from_section(section: GuiSection) -> Option<Self> {
        match section {
            GuiSection::Dashboard => Some(Self::Overview),
            GuiSection::Cleaner | GuiSection::DevCaches => Some(Self::Clean),
            GuiSection::Disk => Some(Self::Storage),
            GuiSection::Recovery => Some(Self::Recovery),
            GuiSection::Monitor | GuiSection::Agents | GuiSection::JunkRadar => Some(Self::Live),
            GuiSection::AppsStartup | GuiSection::Optimize | GuiSection::Settings => {
                Some(Self::System)
            }
            GuiSection::Logs => None,
        }
    }

    /// Primary [`GuiSection`] activated when clicking this hub in the sidebar.
    pub const fn default_section(self) -> GuiSection {
        match self {
            Self::Overview => GuiSection::Dashboard,
            Self::Clean => GuiSection::Cleaner,
            Self::Storage => GuiSection::Disk,
            Self::Recovery => GuiSection::Recovery,
            Self::Live => GuiSection::Monitor,
            Self::System => GuiSection::AppsStartup,
        }
    }

    /// Stable Rune element key for this sidebar hub item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Overview => "nav-dashboard",
            Self::Clean => "nav-cleaner",
            Self::Storage => "nav-disk",
            Self::Recovery => "nav-recovery",
            Self::Live => "nav-live",
            Self::System => "nav-settings",
        }
    }

    /// `broomie-i18n` key for the localized hub label.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.hub.overview",
            Self::Clean => "nav.hub.clean",
            Self::Storage => "nav.hub.storage",
            Self::Recovery => "nav.hub.recovery",
            Self::Live => "nav.hub.live",
            Self::System => "nav.hub.system",
        }
    }

    /// Concise localized hub label resolved via `broomie-i18n`.
    pub fn localized_label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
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
    Datasets,
    UpdatesAbout,
    SystemHelper,
}

impl SettingsTab {
    pub const ALL: [Self; 8] = [
        Self::Appearance,
        Self::CleaningVault,
        Self::SmartCareRules,
        Self::DaemonStartup,
        Self::Permissions,
        Self::Datasets,
        Self::UpdatesAbout,
        Self::SystemHelper,
    ];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Appearance => "gui.state.appearance",
            Self::CleaningVault => "settings.tab_cleaning",
            Self::SmartCareRules => "gui.state.smart_care_rules",
            Self::DaemonStartup => "gui.state.daemon_startup",
            Self::Permissions => "gui.state.permissions",
            Self::Datasets => "datasets.tab_label",
            Self::UpdatesAbout => "nav.section.updates_about",
            Self::SystemHelper => "helper.tab_label",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Datasets | Self::SystemHelper)
    }

    #[must_use]
    pub const fn visible_in(self, mode: GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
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

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.section.overview",
            Self::Processes => "gui.state.processes_bandwidth",
            Self::Hardware => "gui.state.hardware_sensors",
            Self::NetworkBoot => "gui.state.sockets_boot",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::NetworkBoot)
    }

    #[must_use]
    pub const fn visible_in(self, mode: GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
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

/// Top-level navigation sections rendered in the `broomie` desktop GUI (12 sections across 6 Hubs + pinned Logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    Logs,
}

impl GuiSection {
    /// Ordered list of all 12 GUI navigation sections.
    pub const ALL: [GuiSection; 12] = [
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
        GuiSection::Logs,
    ];

    /// `broomie-i18n` key for the localized section title.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav.section.dashboard",
            Self::Cleaner => "nav.section.system_privacy",
            Self::DevCaches => "nav.section.dev_ai_caches",
            Self::Disk => "nav.section.disk",
            Self::Recovery => "nav.section.recovery",
            Self::Monitor => "nav.section.monitor",
            Self::Agents => "nav.section.agents",
            Self::JunkRadar => "nav.section.junk_radar_forensics",
            Self::AppsStartup => "nav.section.apps",
            Self::Optimize => "nav.section.optimize_security",
            Self::Settings => "nav.section.settings",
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
            Self::Cleaner => "System & Privacy",
            Self::DevCaches => "Dev & AI Caches",
            Self::Disk => "Disk & Space Lens",
            Self::Recovery => "Recovery",
            Self::Monitor => "Monitor",
            Self::Agents => "Coding Agents",
            Self::JunkRadar => "Junk Radar & Forensics",
            Self::AppsStartup => "Apps & Startup",
            Self::Optimize => "Optimize & Security",
            Self::Settings => "Settings",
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
            Self::Logs => "nav-logs",
        }
    }
}

/// Draft state for authoring a new v0.13.0 Trigger Rule in Monitor.
#[derive(Debug, Clone)]
pub struct TriggerRuleDraft {
    pub name: String,
    pub metric: TriggerMetric,
    pub comparator: TriggerComparator,
    pub threshold_str: String,
    pub sustained_secs_str: String,
    pub cooldown_secs_str: String,
    pub action_kind: TriggerActionKind,
    pub action_target: String,
}

impl Default for TriggerRuleDraft {
    fn default() -> Self {
        Self {
            name: "High CPU Sustained".to_string(),
            metric: TriggerMetric::CpuPercent,
            comparator: TriggerComparator::Gt,
            threshold_str: "90".to_string(),
            sustained_secs_str: "60".to_string(),
            cooldown_secs_str: "300".to_string(),
            action_kind: TriggerActionKind::OsNotification,
            action_target: String::new(),
        }
    }
}

/// Additional stateful `rune::TextEdit` buffers for v0.13.0 sub-panels.
#[cfg(feature = "rune-ui")]
#[derive(Debug, Clone, Default)]
pub struct V13TextEdits {
    pub monitor_port_filter: rune::TextEdit,
    pub file_lock_path: rune::TextEdit,
    pub trigger_name: rune::TextEdit,
    pub trigger_threshold: rune::TextEdit,
    pub trigger_sustained: rune::TextEdit,
    pub trigger_cooldown: rune::TextEdit,
    pub trigger_target: rune::TextEdit,
    pub net_tm_process: rune::TextEdit,
    pub net_tm_country: rune::TextEdit,
    pub winapp2_ini: rune::TextEdit,
    pub winapp2_sha256: rune::TextEdit,
    pub dataset_local_path: rune::TextEdit,
    pub dataset_url: rune::TextEdit,
    pub dataset_sha256: rune::TextEdit,
    pub quarantine_filter: rune::TextEdit,
}

/// Output format for the DriveDx-style RMA Diagnostic Bundle export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RmaExportFormat {
    #[default]
    Zip,
    Pdf,
    Markdown,
    Json,
}

impl RmaExportFormat {
    pub const ALL: [Self; 4] = [Self::Zip, Self::Pdf, Self::Markdown, Self::Json];

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Pdf => "pdf",
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Zip => ".zip",
            Self::Pdf => ".pdf",
            Self::Markdown => ".md",
            Self::Json => ".json",
        }
    }
}

/// Stateful `rune::TextEdit` buffers introduced for v0.14.0 Recovery & Homelab controls.
#[cfg(feature = "rune-ui")]
#[derive(Debug, Clone)]
pub struct V14TextEdits {
    pub ddrescue_domain_map_path: rune::TextEdit,
    pub ddrescue_fill_marker: rune::TextEdit,
    pub keyword_query: rune::TextEdit,
    pub unlock_passphrase: rune::TextEdit,
    pub raid_new_member: rune::TextEdit,
    pub snapper_config: rune::TextEdit,
    pub snapper_pre_id: rune::TextEdit,
    pub snapper_post_id: rune::TextEdit,
    pub remote_ssh_uri: rune::TextEdit,
    pub ecmp_target: rune::TextEdit,
    pub prometheus_bind: rune::TextEdit,
    pub remote_upgrade_hosts: rune::TextEdit,
    pub proposal_uri: rune::TextEdit,
}

#[cfg(feature = "rune-ui")]
impl Default for V14TextEdits {
    fn default() -> Self {
        Self {
            ddrescue_domain_map_path: rune::TextEdit::new(""),
            ddrescue_fill_marker: rune::TextEdit::new(""),
            keyword_query: rune::TextEdit::new(""),
            unlock_passphrase: rune::TextEdit::new(""),
            raid_new_member: rune::TextEdit::new(""),
            snapper_config: rune::TextEdit::new("root"),
            snapper_pre_id: rune::TextEdit::new("1"),
            snapper_post_id: rune::TextEdit::new("2"),
            remote_ssh_uri: rune::TextEdit::new(""),
            ecmp_target: rune::TextEdit::new("1.1.1.1"),
            prometheus_bind: rune::TextEdit::new("127.0.0.1:9100"),
            remote_upgrade_hosts: rune::TextEdit::new(""),
            proposal_uri: rune::TextEdit::new(""),
        }
    }
}

#[cfg(feature = "rune-ui")]
impl Drop for V14TextEdits {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.unlock_passphrase.text.zeroize();
    }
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
    pub cached_cleaner_item_indices: Vec<usize>,
    pub cached_filtered_cleaner_indices: Vec<usize>,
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
    pub fan_rpm: Option<u32>,
    pub boot_profile: Option<BootProfileReport>,
    pub cpu_history: VecDeque<f32>,
    pub mem_history: VecDeque<f32>,
    pub net_rx_history: VecDeque<f32>,
    pub net_tx_history: VecDeque<f32>,
    pub monitor_live: bool,
    pub process_sort: ProcessSort,
    pub cached_sorted_process_indices: Vec<usize>,
    pub cached_process_filter_key: (usize, String, String, ProcessSort),
    pub monitor_cpu_chart_hover: Option<usize>,
    pub monitor_mem_chart_hover: Option<usize>,
    pub monitor_net_chart_hover: Option<usize>,
    pub monitor_cpu_core_hover: Option<usize>,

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
    pub disk_tree: Option<DiskTreeNode>,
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
    pub disk_tree_extras: Option<Box<DiskTreeScanExtras>>,
    pub disk_tree_version: u64,
    pub space_lens_cache: SpaceLensAnalyticsCache,
    pub disk_btrfs_compsize: Option<Box<BtrfsCompsizeReport>>,
    pub disk_selected_ext_filter: Option<String>,
    pub disk_selected_age_ym: Option<(i32, u8)>,
    pub disk_selected_mime_group: Option<String>,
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
        let permissions_snapshot =
            SystemPermissionsSnapshot::baseline_for_profile_localized(&profile, None, init_lang);
        Self {
            section: GuiSection::Dashboard,
            ui_mode: GuiUiMode::from(config.ui_mode),
            section_cache: BTreeMap::new(),
            settings_tab: SettingsTab::Appearance,
            monitor_subview: MonitorSubView::Overview,
            sidebar_vibrancy: false,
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
            cached_cleaner_item_indices: Vec::new(),
            cached_filtered_cleaner_indices: Vec::new(),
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
            fan_rpm: None,
            boot_profile: None,
            cpu_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            mem_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_rx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            net_tx_history: VecDeque::with_capacity(MONITOR_HISTORY_CAP),
            monitor_live: true,
            process_sort: ProcessSort::Cpu,
            cached_sorted_process_indices: Vec::new(),
            cached_process_filter_key: (0, String::new(), String::new(), ProcessSort::Cpu),
            monitor_cpu_chart_hover: None,
            monitor_mem_chart_hover: None,
            monitor_net_chart_hover: None,
            monitor_cpu_core_hover: None,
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
                        allow_permanent_for_elevated: *mode == DeletionMode::Trash,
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
                let profile = summary.profile;
                let merged = cleaner::merge_scan_summary(self.scan_summary.take(), summary);
                self.sync_scan_summary(merged);
                if profile == ScanProfile::Dev {
                    self.mark_section_loaded(GuiSection::DevCaches);
                } else {
                    self.mark_section_loaded(GuiSection::Cleaner);
                }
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
                if summary.has_permanent_deletions()
                    && summary.failed_count == 0
                    && summary.succeeded_count > 0
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                let mutated = summary.mode != DeletionMode::DryRun && summary.succeeded_count > 0;
                if summary.mode != DeletionMode::DryRun && summary.failed_count == 0 {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
                self.apply_basket_clean_completed(&summary);
                self.apply_clean_completed_event(summary);
                if mutated {
                    self.mark_section_dirty(GuiSection::Cleaner);
                    self.mark_section_dirty(GuiSection::DevCaches);
                    self.mark_section_dirty(GuiSection::Disk);
                    self.mark_section_dirty(GuiSection::Recovery);
                    self.mark_section_dirty(GuiSection::AppsStartup);
                }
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
                self.rebuild_process_cache();
                self.mark_section_loaded(GuiSection::Monitor);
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
                self.mark_section_loaded(GuiSection::Agents);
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
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "nav.section.agents"),
                        tr_fmt(
                            lang,
                            "toast.agents.reap_failed",
                            &[
                                ("failed", &report.failed.len().to_string()),
                                ("reaped", &report.reaped_pids.len().to_string()),
                            ],
                        ),
                        None,
                    );
                } else {
                    let lang = self.active_lang();
                    let tag = if report.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    };
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.section.agents"),
                        tr_fmt(
                            lang,
                            "toast.agents.reap_ok",
                            &[
                                ("reaped", &report.reaped_pids.len().to_string()),
                                ("tag", tag),
                            ],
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
                let lang = self.active_lang();
                self.status_message = format!("Saved {count} hot directory snapshots");
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.radar"),
                    tr_fmt(
                        lang,
                        "toast.radar.saved_snapshots",
                        &[("count", &count.to_string())],
                    ),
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
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                let from_settings_save = std::mem::take(&mut self.settings_save_pending);
                if from_settings_save {
                    self.status_message = format!(
                        "Configuration saved (idle threshold {}d, profile {})",
                        config.idle_days,
                        format_scan_profile(config.default_profile)
                    );
                }
                let mut config = config;
                config.ensure_builtin_hygiene_profiles();
                if let Some(learned) = config
                    .media_selection_learning
                    .preferred_strategy
                    .as_deref()
                    .and_then(disk::parse_smart_select_strategy)
                {
                    self.media_smart_strategy = learned;
                }
                self.ui_mode = GuiUiMode::from(config.ui_mode);
                self.config = config.clone();
                if from_settings_save || !self.settings_dirty {
                    self.dev_idle_days = config.idle_days;
                    self.settings_draft = config;
                    self.settings_dirty = false;
                } else {
                    self.settings_draft.ui_mode = config.ui_mode;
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
                self.mark_section_loaded(GuiSection::AppsStartup);
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
                if self.disk_drill_scanning_path.as_deref() == Some(tree.path.as_path())
                    && self.merge_disk_subtree(&tree)
                {
                    self.disk_drill_scanning_path = None;
                    self.disk_expecting_drill_extras = true;
                    self.disk_drill_scanned_paths.insert(tree.path.clone());
                    self.treemap_hovered_path = None;
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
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
                self.disk_expecting_drill_extras = false;
                self.disk_drill_scanned_paths.clear();
                self.disk_rescanning = false;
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
                self.disk_selected_path = None;
                self.disk_children_page = 0;
                self.disk_flat_files_page = 0;
                self.disk_tree_extras = None;
                self.disk_btrfs_compsize = None;
                self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                self.treemap_cache.invalidate();
                self.space_lens_cache.invalidate();
                self.push_disk_session_cache(tree.clone(), None);
                self.disk_tree = Some(tree);
                self.pending_volume_reconcile_after_root_scan = true;
                self.mark_section_loaded(GuiSection::Disk);
                #[cfg(feature = "rune-ui")]
                self.sync_active_disk_tree_widget();
                self.busy = false;
            }
            CoreEvent::DiskTreeExtrasReady(mut extras) => {
                let target_root = self
                    .disk_scanned_root
                    .clone()
                    .unwrap_or_else(|| self.disk_root.clone());
                let is_drill_extras = self.disk_expecting_drill_extras
                    || self
                        .disk_drill_scanning_path
                        .as_ref()
                        .is_some_and(|p| p != &target_root);
                if is_drill_extras {
                    self.disk_expecting_drill_extras = false;
                    if let Some(existing) = self.disk_tree_extras.as_mut() {
                        for (path, flags) in extras.provenance_by_path {
                            *existing.provenance_by_path.entry(path).or_default() |= flags;
                        }
                        let mut newly_added_unreadable = 0u64;
                        for path in extras.unreadable_paths {
                            if !existing.unreadable_paths.contains(&path) {
                                newly_added_unreadable = newly_added_unreadable.saturating_add(1);
                                if existing.unreadable_paths.len()
                                    < broomie_core::analyzer::MAX_UNREADABLE_PATHS
                                {
                                    existing.unreadable_paths.push(path);
                                }
                            }
                        }
                        if existing.permission_denied_count == 0 {
                            existing.permission_denied_count = extras.permission_denied_count;
                        } else {
                            existing.permission_denied_count = existing
                                .permission_denied_count
                                .saturating_add(newly_added_unreadable);
                        }
                        if let Some(entry) = self
                            .disk_session_cache
                            .iter_mut()
                            .find(|e| e.root == target_root)
                        {
                            entry.extras = Some(existing.as_ref().clone());
                        }
                    } else {
                        extras.precompacted_allocated_flat.clear();
                        extras.precompacted_apparent_flat.clear();
                        extras.precompacted_extensions.clear();
                        extras.precompacted_apparent_extensions.clear();
                        extras.precompacted_age_matrix.clear();
                        extras.precompacted_mime_histogram.clear();
                        self.disk_tree_extras = Some(Box::new(extras));
                    }
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                } else {
                    if let Some(entry) = self
                        .disk_session_cache
                        .iter_mut()
                        .find(|e| e.root == target_root)
                    {
                        entry.extras = Some(extras.clone());
                    }
                    self.disk_tree_extras = Some(Box::new(extras));
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                }
            }
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            } => {
                self.disk_hook_running = false;
                self.busy = false;
                self.status_message = tr_fmt(
                    self.active_lang(),
                    "custom_hook.completed_status",
                    &[("id", &hook_id), ("code", &exit_code.to_string())],
                );
                let level = if exit_code == 0 {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.push_toast(
                    level,
                    hook_id.clone(),
                    self.status_message.clone(),
                    if !stderr.is_empty() {
                        Some(stderr.clone())
                    } else if !stdout.is_empty() {
                        Some(stdout.clone())
                    } else {
                        None
                    },
                );
                self.disk_last_hook_result = Some(Box::new(CustomDiskHookResultState {
                    hook_id,
                    target_path,
                    exit_code,
                    stdout,
                    stderr,
                    truncated,
                }));
            }
            CoreEvent::MediaThumbnailReady { path, png_bytes } => {
                self.media_thumbnails_requested.remove(&path);
                if !png_bytes.is_empty() {
                    self.record_media_thumbnail_lru(&path);
                    #[cfg(feature = "rune-ui")]
                    if !self.widgets.media_thumbnail_pixels.contains_key(&path) {
                        self.widgets.sync_media_thumbnail_pixels(&path, &png_bytes);
                    }
                    self.media_thumbnail_cache.insert(path, png_bytes);
                }
            }
            CoreEvent::WslVhdxCompacted(report) => {
                self.wsl_compacting = false;
                self.busy = false;
                self.status_message = tr_fmt(
                    self.active_lang(),
                    "wsl_compact.completed_status",
                    &[
                        ("count", &report.compacted_vhdx_paths.len().to_string()),
                        ("bytes", &format_bytes(report.bytes_reclaimed_estimate)),
                    ],
                );
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "wsl_compact.title"),
                    self.status_message.clone(),
                    report.notes.first().cloned(),
                );
                self.last_wsl_compact_report = Some(Box::new(report));
            }
            CoreEvent::BtrfsCompsizeReady(report) => {
                self.disk_btrfs_compsize = Some(Box::new(report));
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
                    self.large_files_scanned_min_age = None;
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
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "disk.hidden_insights_title"),
                        msg,
                        detail,
                    );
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
                        tr(lang, "disk.hidden_insights_title"),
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
                self.rebuild_large_files_cache();
                let present: BTreeSet<PathBuf> =
                    self.large_files.iter().map(|e| e.path.clone()).collect();
                self.selected_large_paths
                    .retain(|path| present.contains(path));
                if self
                    .large_inspect_path
                    .as_ref()
                    .is_some_and(|path| !present.contains(path))
                {
                    self.large_inspect_path = None;
                }
                self.busy = false;
            }
            CoreEvent::HygieneReady(hygiene) => {
                self.status_message = format!(
                    "Hygiene: {} empty dirs, {} broken symlinks",
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
                );
                let present: BTreeSet<PathBuf> = hygiene
                    .empty_dirs
                    .iter()
                    .chain(hygiene.broken_symlinks.iter())
                    .cloned()
                    .collect();
                self.selected_hygiene_paths.retain(|p| present.contains(p));
                self.hygiene = Some(hygiene);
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
                self.rebuild_audit_cache();
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                let count = entries.len();
                self.merge_diagnostic_logs(entries);
                self.status_message = format!("Loaded {count} diagnostic entries");
                self.mark_section_loaded(GuiSection::Logs);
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.startup"),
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
                self.rebuild_apps_cache();
                self.mark_section_loaded(GuiSection::AppsStartup);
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
                let lang = self.active_lang();
                if let Some(warning) = &official_warning {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        tr(lang, "toast.source.uninstaller"),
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
                        tr(lang, "toast.source.uninstaller"),
                        tr_fmt(
                            lang,
                            "toast.uninstaller.config_refs",
                            &[
                                ("app", &app_identifier),
                                ("count", &refs.len().to_string()),
                                ("file", &first.file.display().to_string()),
                                ("line", &first.line.to_string()),
                            ],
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
                self.mark_section_loaded(GuiSection::Optimize);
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
                let lang = self.active_lang();
                let opt_src = tr(lang, "nav.section.optimize");
                match res.outcome {
                    OptimizationOutcome::Applied => {
                        self.push_toast(
                            GuiToastLevel::Success,
                            opt_src,
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::DryRun => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            opt_src,
                            tr_fmt(
                                lang,
                                "toast.optimize.dry_run",
                                &[("title", &res.title), ("detail", &res.detail)],
                            ),
                            None,
                        );
                    }
                    OptimizationOutcome::Unchanged | OptimizationOutcome::Skipped => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            opt_src,
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Attention | OptimizationOutcome::Unavailable => {
                        self.push_toast(
                            GuiToastLevel::Warn,
                            opt_src,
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
                            opt_src,
                            tr_fmt(
                                lang,
                                "toast.optimize.failed",
                                &[("title", &res.title), ("detail", &res.detail)],
                            ),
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
                self.mark_section_loaded(GuiSection::Dashboard);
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
                let lang = self.active_lang();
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
                        tr(lang, "dash.smart_care_label"),
                        format!(
                            "{} • {health_label}",
                            tr_fmt(
                                lang,
                                "toast.smart_care.failed_summary",
                                &[
                                    ("failed", &res.clean_summary.failed_count.to_string()),
                                    ("succeeded", &res.clean_summary.succeeded_count.to_string()),
                                    ("bytes", &format_bytes(res.clean_summary.freed_bytes)),
                                ],
                            ),
                        ),
                        None,
                    );
                } else {
                    let dry_tag = if res.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    };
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
                        tr(lang, "dash.smart_care_label"),
                        tr_fmt(
                            lang,
                            "toast.smart_care.done_summary",
                            &[
                                ("tag", dry_tag),
                                ("bytes", &format_bytes(res.clean_summary.freed_bytes)),
                                ("count", &res.clean_summary.succeeded_count.to_string()),
                                ("skipped", &res.skipped_non_safe_or_elevated.to_string()),
                                ("health", &health_label),
                            ],
                        ),
                        None,
                        undo_session,
                    );
                }
                self.status_message = format!(
                    "Smart Care applied ({}): {} freed, {} succeeded, {} skipped, {} failed • {health_label}",
                    format_deletion_mode_localized(self.active_lang(), res.clean_summary.mode),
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
                let lang = self.active_lang();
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
                        tr(lang, "toast.source.hygiene"),
                        tr_fmt(
                            lang,
                            "toast.hygiene.failed_summary",
                            &[
                                ("profile", &profile_name),
                                ("failed", &summary.failed_count.to_string()),
                                ("succeeded", &summary.succeeded_count.to_string()),
                                ("bytes", &format_bytes(summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "toast.source.hygiene"),
                        tr_fmt(
                            lang,
                            "toast.hygiene.done_summary",
                            &[
                                ("profile", &profile_name),
                                ("succeeded", &summary.succeeded_count.to_string()),
                                ("bytes", &format_bytes(summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Hygiene profile '{profile_name}' complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
                    format_deletion_mode_localized(self.active_lang(), summary.mode),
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
                self.rebuild_process_cache();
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
                self.reset_list_page(GuiListKind::DiskMediaDupes);
                self.media_thumbnails_requested.clear();
                // Perceptual Media Dupes 2.0 invariant: NEVER auto-select similars on scan.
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
                let lang = self.active_lang();
                self.mark_sentinel_event_acknowledged(id);
                self.status_message = format!("Sentinel event #{id} acknowledged");
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.sentinel"),
                    tr_fmt(lang, "toast.sentinel.acked", &[("id", &id.to_string())]),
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
                            tr(lang, "nav.section.update"),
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
                    tr(lang, "nav.section.update"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "toast.source.touch_id"),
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "toast.source.slimmer"),
                    self.status_message.clone(),
                    None,
                );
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
                self.recovery.rebuild_trash_cache(&self.search_query);
                self.recovery.trash_permission_notices = permission_notices;
                if self.recovery.trash_items.is_empty()
                    && self.recovery.trash_permission_notices.is_empty()
                {
                    self.post_clean_trash_pending_bytes = 0;
                }
                self.recovery.loaded_once = true;
                self.mark_section_loaded(GuiSection::Recovery);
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "recovery.imaging.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "nav.section.recovery"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_export_summary = Some(summary);
                if self
                    .recovery
                    .last_export_summary
                    .as_ref()
                    .is_some_and(|s| !s.dry_run && s.failed == 0)
                {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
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
                        self.large_files_scanned_min_age = None;
                    }
                    for item in &report.results {
                        if item.succeeded {
                            self.selected_dupe_paths.remove(&item.target);
                        }
                    }
                }
                let lang = self.active_lang();
                self.status_message = summary_msg.clone();
                self.push_toast(
                    level,
                    tr(lang, "toast.source.duplicates"),
                    summary_msg,
                    None,
                );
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.disk_snapshot"),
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
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.disk_snapshot"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.disk_snapshot"),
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
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "nav.section.apps"),
                        tr_fmt(lang, "toast.apps.no_reset_remnants", &[("name", &app.name)]),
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
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.sentinel"),
                        tr_fmt(
                            lang,
                            "toast.sentinel.no_cleanable",
                            &[("id", &event_id.to_string())],
                        ),
                        None,
                    );
                } else {
                    let lang = self.active_lang();
                    let count_str = items.len().to_string();
                    let size_str = format_bytes(total_bytes);
                    let id_str = event_id.to_string();
                    let msg = broomie_i18n::tr_args(
                        lang,
                        "gui.state.move_leftover_item_s_from",
                        &[&count_str, &size_str],
                    )
                    .replace("{event_id}", &id_str);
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
                let lang = self.active_lang();
                self.status_message = format!("VirusTotal: {}", verdict.detail);
                self.push_toast(
                    level,
                    tr(lang, "toast.source.virustotal"),
                    verdict.detail.clone(),
                    None,
                );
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
                let lang = self.active_lang();
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "toast.source.metadata_scrubber"),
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
                let lang = self.active_lang();
                self.status_message = detail.clone();
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "toast.source.ssh_permissions"),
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "upgrade.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.machine_bundle"),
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
                if prog.thermal_paused {
                    let temp_str = prog
                        .temperature_c
                        .map(|t| format!("{t:.0}"))
                        .unwrap_or_else(|| "55+".to_string());
                    self.status_message = tr_fmt(
                        self.active_lang(),
                        "ddrescue.thermal_paused_banner",
                        &[("temp", &temp_str)],
                    );
                } else {
                    self.status_message = format!(
                        "ddrescue {} pass {}: {} rescued / {} ({} bad)",
                        prog.phase,
                        prog.pass,
                        format_bytes(prog.bytes_rescued),
                        format_bytes(prog.total_bytes),
                        format_bytes(prog.bytes_bad),
                    );
                }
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "toast.source.ddrescue"),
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
                self.rebuild_process_cache();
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
                let boot_ms_str = report.total_boot_ms.to_string();
                let phases_str = report.phases.len().to_string();
                let slow_str = report.slowest_services.len().to_string();
                self.status_message = broomie_i18n::tr_args(
                    self.active_lang(),
                    "gui.state.boot_profile_ms_phase_s",
                    &[&boot_ms_str, &phases_str, &slow_str],
                );
                self.boot_profile = Some(*report);
                self.mark_section_loaded(GuiSection::Monitor);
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.install_trace"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "vault.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "vault.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "vault.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "recovery.mp4_repair.title"),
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
                let lang = self.active_lang();
                self.push_toast(
                    level,
                    tr(lang, "toast.source.rule_linter"),
                    self.status_message.clone(),
                    None,
                );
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
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "rules.community_packs"),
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
                        | GuiConfirmAction::CleanLargeFiles { items, .. }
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
                    && matches!(
                        modal.action,
                        GuiConfirmAction::CleanCollectorBasket { .. }
                            | GuiConfirmAction::CleanLargeFiles { .. }
                    )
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
                if std::mem::take(&mut self.pending_lock_retry_in_flight) {
                    self.pending_lock_retry_command = None;
                }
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
                self.disk_rescanning = false;
                self.disk_hook_running = false;
                self.wsl_compacting = false;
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
                    self.large_files_scanned_min_age = None;
                    self.recovery_trash_reload_needed = true;
                    self.recovery.loaded_once = false;
                    self.recovery.trash_permission_notices = summary.permission_notices.clone();
                    if summary.failed_count == 0 {
                        self.recovery.trash_items.clear();
                        self.recovery.rebuild_trash_cache(&self.search_query);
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
                if self
                    .recovery
                    .last_empty_trash_summary
                    .as_ref()
                    .is_some_and(|s| !s.dry_run && s.failed_count == 0)
                {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
                self.status_message = toast_msg.clone();
                self.push_toast(
                    level,
                    broomie_i18n::tr(lang, "recovery.trash.empty_btn"),
                    toast_msg,
                    None,
                );
            }
            CoreEvent::AgentUsageReady(report) => {
                self.status_message = format!(
                    "{}: ${:.2} ({:.1}%)",
                    tr(self.active_lang(), "agent_usage.title"),
                    report.totals.estimated_usd,
                    report.totals.prompt_cache_hit_ratio_pct
                );
                self.agent_usage = Some(report);
                self.busy = false;
            }
            CoreEvent::McpSecurityAuditReady(report) => {
                self.status_message = format!(
                    "{}: {} server(s), {} finding(s)",
                    tr(self.active_lang(), "mcp_sec.title"),
                    report.servers.len(),
                    report.findings.len()
                );
                self.mcp_security = Some(report);
                self.busy = false;
            }
            CoreEvent::McpBaselineUpdated { server_id, pinned } => {
                let lang = self.active_lang();
                if let Some(report) = self.mcp_security.as_mut()
                    && let Some(server) =
                        report.servers.iter_mut().find(|s| s.server_id == server_id)
                {
                    server.baseline_status = if pinned {
                        broomie_core::analyzer::McpBaselineStatus::PinnedMatch
                    } else {
                        broomie_core::analyzer::McpBaselineStatus::Unpinned
                    };
                }
                self.status_message = format!(
                    "{}: {server_id}",
                    tr(
                        lang,
                        if pinned {
                            "mcp_sec.baseline_pinned"
                        } else {
                            "mcp_sec.baseline_unpinned"
                        }
                    )
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "mcp_sec.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::McpSecretMigrated(result) => {
                let lang = self.active_lang();
                let level = if result.dry_run {
                    GuiToastLevel::Info
                } else {
                    GuiToastLevel::Success
                };
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "mcp_sec.keychain_migrated_status"),
                    result.env_var,
                    result.keychain_service
                );
                self.push_toast(
                    level,
                    tr(lang, "mcp_sec.title"),
                    self.status_message.clone(),
                    Some(format!(
                        "{} {}",
                        result.rewritten_command,
                        result.rewritten_args.join(" ")
                    )),
                );
                self.last_mcp_secret_migration = Some(result);
                self.busy = false;
            }
            CoreEvent::McpFirewallReady(report) => {
                self.mcp_firewall = Some(report);
                self.busy = false;
            }
            CoreEvent::AgentFlightSessionsReady(sessions) => {
                self.flight_sessions = sessions;
                self.busy = false;
            }
            CoreEvent::AgentFlightSessionUpdated(summary) => {
                if let Some(existing) = self
                    .flight_sessions
                    .iter_mut()
                    .find(|s| s.session_id == summary.session_id)
                {
                    *existing = *summary;
                } else {
                    self.flight_sessions.insert(0, *summary);
                }
                self.busy = false;
            }
            CoreEvent::AgentFlightRewound(report) => {
                let lang = self.active_lang();
                let restored_str = report.restored_count.to_string();
                self.status_message = tr_fmt(
                    lang,
                    "flight.rewind_done",
                    &[("id", &report.session_id), ("restored", &restored_str)],
                );
                self.push_toast(
                    if report.dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "flight.title"),
                    self.status_message.clone(),
                    (!report.notes.is_empty()).then(|| report.notes.join("\n")),
                );
                self.last_flight_rewind = Some(report);
                self.busy = false;
            }
            CoreEvent::WorktreeReflinkDedupeCompleted(report) => {
                let lang = self.active_lang();
                let files_str = report.files_deduplicated.to_string();
                let bytes_str = format_bytes(report.total_reclaimed_bytes);
                self.status_message = tr_fmt(
                    lang,
                    "worktree.dedupe_done",
                    &[("files", &files_str), ("bytes", &bytes_str)],
                );
                self.push_toast(
                    if report.dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "worktree.title"),
                    self.status_message.clone(),
                    (!report.warnings.is_empty()).then(|| report.warnings.join("\n")),
                );
                self.last_worktree_reflink_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalReady(proposal) => {
                self.proposal_uri_draft = proposal.uri.clone();
                #[cfg(feature = "rune-ui")]
                {
                    self.v14_edits.proposal_uri.text = self.proposal_uri_draft.clone();
                }
                self.signed_proposals
                    .retain(|p| p.proposal_hash != proposal.proposal_hash);
                self.signed_proposals.insert(0, *proposal);
                self.status_message = self.proposal_uri_draft.clone();
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalVerified(inspection) => {
                self.proposal_uri_draft = inspection.proposal.uri.clone();
                #[cfg(feature = "rune-ui")]
                {
                    self.v14_edits.proposal_uri.text = self.proposal_uri_draft.clone();
                }
                self.status_message = format!(
                    "{}: {} ({:?})",
                    tr(self.active_lang(), "proposal.title"),
                    inspection.proposal.uri,
                    inspection.status
                );
                self.verified_proposal = Some(inspection);
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalApplied(summary) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} ({} items)",
                    tr(lang, "proposal.status_applied"),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "proposal.title"),
                    self.status_message.clone(),
                    None,
                );
                self.clean_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::CausalForensicsReady(graph) => {
                self.status_message = format!(
                    "{}: {} spike(s)",
                    tr(self.active_lang(), "forensics.title"),
                    graph.spikes.len()
                );
                self.causal_forensics = Some(graph);
                self.busy = false;
            }
            CoreEvent::HelperStatusReady(status) => {
                self.config.helper_opt_in_enabled = status.opt_in_enabled;
                self.settings_draft.helper_opt_in_enabled = status.opt_in_enabled;
                self.helper_status = Some(status);
                self.busy = false;
            }
            CoreEvent::FileLocksReady(report) => {
                self.status_message = format!(
                    "{}: {} holder(s)",
                    tr(self.active_lang(), "locks.title"),
                    report.holders.len()
                );
                self.file_lock_report = Some(report);
                self.busy = false;
            }
            CoreEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            } => {
                let lang = self.active_lang();
                self.file_lock_report = Some(lock_report.clone());
                if lock_report.holders.is_empty() {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                    let detail_key = if lock_report.partial_permission_warning.is_some() {
                        "locks.partial_permission_warn"
                    } else {
                        "locks.no_locks_found"
                    };
                    let msg = if failed_operation.is_empty() {
                        tr(lang, detail_key).to_string()
                    } else {
                        format!("{failed_operation}: {}", tr(lang, detail_key))
                    };
                    self.status_message = msg.clone();
                    self.push_toast(GuiToastLevel::Warn, tr(lang, "locks.title"), msg, None);
                } else {
                    self.confirm_modal = Some(build_auto_locksmith_confirm_modal(
                        lang,
                        failed_operation,
                        target_paths,
                        *lock_report,
                    ));
                }
                self.busy = false;
            }
            CoreEvent::AggregatedAppsReady(groups) => {
                self.aggregated_apps = groups;
                self.busy = false;
            }
            CoreEvent::TriggerRulesReady(rules) => {
                self.trigger_rules = rules;
                self.busy = false;
            }
            CoreEvent::TriggersEvaluated(alerts) => {
                self.trigger_alerts = alerts;
                self.busy = false;
            }
            CoreEvent::AppSleepUpdated(rec) => {
                let lang = self.active_lang();
                let rec = *rec;
                if let Some(existing) = self
                    .app_sleep_states
                    .iter_mut()
                    .find(|s| s.app_id == rec.app_id)
                {
                    *existing = rec.clone();
                } else {
                    self.app_sleep_states.insert(0, rec.clone());
                }
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "sleep.title"),
                    rec.display_name,
                    rec.state
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "sleep.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::AppSleepStatesReady(states) => {
                self.app_sleep_states = states;
                self.busy = false;
            }
            CoreEvent::ProBalancePassReady(report) => {
                let lang = self.active_lang();
                let count_s = report.outcomes.len().to_string();
                self.status_message =
                    tr_fmt(lang, "probalance.status_active", &[("count", &count_s)]);
                self.probalance_last_report = Some(report);
                self.busy = false;
            }
            CoreEvent::NetworkTimelineReady(report) => {
                self.net_tm_bucket_idx = report.buckets.len().checked_sub(1);
                self.network_timeline = Some(report);
                self.busy = false;
            }
            CoreEvent::NetworkAnomaliesReady(alerts) => {
                self.network_anomalies = alerts;
                self.busy = false;
            }
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "pcap.exported_status",
                    &[
                        ("count", &packet_count.to_string()),
                        ("bytes", &format_bytes(bytes_written)),
                        ("path", &out_path.display().to_string()),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "pcap.title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_pcap_export = Some(Box::new((out_path, packet_count, bytes_written)));
                self.busy = false;
            }
            CoreEvent::NetworkPcapInspected(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "pcap.inspected_status",
                    &[
                        ("count", &report.packet_count.to_string()),
                        ("path", &report.magic),
                    ],
                );
                self.last_pcap_inspect = Some(report);
                self.busy = false;
            }
            CoreEvent::Winapp2ImportReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "winapp2.installed_status",
                    &[
                        ("count", &report.imported_rules.len().to_string()),
                        ("sha256", &report.sha256),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "winapp2.title"),
                    self.status_message.clone(),
                    (!report.warnings.is_empty()).then(|| report.warnings.join("\n")),
                );
                self.winapp2_import_report = Some(report);
                self.busy = false;
            }
            CoreEvent::EntityExplained(explanation) => {
                self.status_message = format!("{}: {}", explanation.title, explanation.summary);
                self.last_explanation = Some(explanation);
                self.busy = false;
            }
            CoreEvent::WindowTargetPicked(picked) => {
                let lang = self.active_lang();
                let picked = *picked;
                if let Some(ref target) = picked {
                    let msg = tr_fmt(
                        lang,
                        "uninstaller.hunter_result",
                        &[
                            ("name", &target.process_name),
                            ("pid", &target.pid.to_string()),
                        ],
                    );
                    self.status_message = msg.clone();
                    self.apps_search_query = target
                        .app_identifier
                        .clone()
                        .unwrap_or_else(|| target.process_name.clone());
                    self.rebuild_apps_cache();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "uninstaller.hunter_btn"),
                        msg,
                        target.window_title.clone(),
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        tr(lang, "uninstaller.hunter_btn"),
                        tr(lang, "uninstaller.hunter_unavailable"),
                        None,
                    );
                }
                self.last_picked_window = picked.map(Box::new);
                self.busy = false;
            }
            CoreEvent::BatchUninstallCompleted(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} ok / {} failed / {} manual",
                    tr(lang, "uninstaller.batch_title"),
                    report.succeeded_count,
                    report.failed_count,
                    report.manual_required_count
                );
                self.push_toast(
                    if report.failed_count > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "uninstaller.batch_title"),
                    self.status_message.clone(),
                    None,
                );
                if !report.dry_run {
                    self.batch_uninstall_queue.clear();
                }
                self.last_batch_uninstall = Some(report);
                self.busy = false;
            }
            CoreEvent::FilenameSanitizeReady(report) => {
                self.status_message = format!(
                    "{}: {} candidate(s)",
                    tr(self.active_lang(), "hygiene.sanitizer_title"),
                    report.candidates.len()
                );
                self.filename_sanitize_report = Some(report);
                self.busy = false;
            }
            CoreEvent::FilenameSanitizeApplied(res) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} renamed ({} skipped)",
                    tr(lang, "hygiene.sanitizer_title"),
                    res.renamed_count,
                    res.skipped_collision_count
                );
                self.push_toast(
                    if res.failed_count > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "hygiene.sanitizer_title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_filename_sanitize = Some(res);
                self.busy = false;
            }
            CoreEvent::MediaElfHygieneReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "hygiene.elf_savings_fmt",
                    &[
                        ("count", &report.elf.non_stripped_binaries.len().to_string()),
                        ("bytes", &format_bytes(report.elf.total_strippable_bytes)),
                    ],
                );
                self.media_elf_hygiene = Some(report);
                self.busy = false;
            }
            CoreEvent::WipeFreeSpaceCompleted(report) => {
                let lang = self.active_lang();
                let msg = if report.aborted_or_cancelled {
                    tr(lang, "cleaner.wipe_free_cancelled").to_string()
                } else {
                    tr_fmt(
                        lang,
                        "cleaner.wipe_free_done",
                        &[("bytes", &format_bytes(report.bytes_written))],
                    )
                };
                self.status_message = msg.clone();
                self.push_toast(
                    if report.aborted_or_cancelled {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "cleaner.wipe_free_title"),
                    msg,
                    report.ssd_wear_warning.clone(),
                );
                self.last_wipe_free_report = Some(report);
                self.busy = false;
            }
            CoreEvent::PupScanReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "pup.results_summary",
                    &[
                        ("count", &report.findings.len().to_string()),
                        ("scanned", &report.scanned_files.to_string()),
                    ],
                );
                self.pup_scan_report = Some(report);
                self.busy = false;
            }
            CoreEvent::QuarantineUpdated(rec) => {
                let lang = self.active_lang();
                let rec = *rec;
                self.quarantine_entries.retain(|e| e.id != rec.id);
                self.quarantine_entries.insert(0, rec.clone());
                self.status_message =
                    format!("{}: {}", tr(lang, "quarantine.title"), rec.original_path);
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::QuarantineEntriesReady(entries) => {
                self.quarantine_entries = entries;
                self.busy = false;
            }
            CoreEvent::QuarantineRestored(outcome) => {
                let lang = self.active_lang();
                let entry_id = outcome.entry_id.clone();
                if !outcome.dry_run
                    && let Some(entry) = self
                        .quarantine_entries
                        .iter_mut()
                        .find(|e| e.id == entry_id)
                {
                    entry.status = "restored".to_string();
                }
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "quarantine.restore_btn"),
                    outcome.destination.display(),
                    format_bytes(outcome.bytes_written)
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_quarantine_restore = Some(outcome);
                self.busy = false;
            }
            CoreEvent::QuarantinePurged { entry_id } => {
                let lang = self.active_lang();
                self.quarantine_entries.retain(|e| e.id != entry_id);
                self.status_message = format!("{}: {entry_id}", tr(lang, "quarantine.purge_btn"));
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::MachineBundleVerified(diff) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "Bundle drift: +{} / -{} / ~{}",
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len()
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "upgrade.bundle_diff"),
                    self.status_message.clone(),
                    None,
                );
                self.last_bundle_diff = Some(diff);
                self.busy = false;
            }
            CoreEvent::DatasetStatusReady(entries) => {
                self.dataset_statuses = entries;
                self.busy = false;
            }
            other => {
                self.apply_v14_event(other);
            }
        }
        self.maybe_flush_pending_update_popup();
    }

    #[inline(never)]
    fn apply_v14_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => {
                let lang = self.active_lang();
                let kind_s = format!("{:?}", info.container_kind);
                let msg = tr_fmt(
                    lang,
                    "unlock.unlocked_status",
                    &[("kind", &kind_s), ("id", &session_id)],
                );
                self.recovery.active_unlocked_session_id = Some(session_id);
                self.recovery.unlocked_volume_info = Some(info);
                self.recovery.clear_unlock_secret();
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "unlock.title"),
                    msg,
                    Some(tr(lang, "unlock.zero_disk_note").to_string()),
                );
                self.busy = false;
            }
            CoreEvent::UnlockedVolumeClosed { session_id } => {
                let lang = self.active_lang();
                if self.recovery.active_unlocked_session_id.as_deref() == Some(session_id.as_str())
                {
                    self.recovery.active_unlocked_session_id = None;
                    self.recovery.unlocked_volume_info = None;
                }
                self.recovery.clear_unlock_secret();
                self.status_message = format!("{}: {session_id}", tr(lang, "unlock.close_btn"));
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "unlock.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            } => {
                let lang = self.active_lang();
                self.recovery.ddrescue_domain_mapfile_enabled = true;
                self.recovery.ddrescue_domain_mapfile_path = Some(output_mapfile_path.clone());
                self.recovery.last_domain_mapfile_report = Some(Box::new((
                    output_mapfile_path.clone(),
                    range_count,
                    domain_bytes,
                    total_bytes,
                )));
                self.status_message = format!(
                    "{}: {} ({} / {})",
                    tr(lang, "ddrescue.domain_map_path"),
                    output_mapfile_path.display(),
                    format_bytes(domain_bytes),
                    format_bytes(total_bytes),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "ddrescue.domain_map_path"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DdrescueFillModeCompleted(rep) => {
                let lang = self.active_lang();
                let count_s = rep.bad_ranges_filled.to_string();
                let msg = tr_fmt(lang, "ddrescue.fill_mode_done", &[("sectors", &count_s)]);
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "ddrescue.fill_mode_label"),
                    msg,
                    Some(rep.image_path.display().to_string()),
                );
                self.recovery.last_fill_mode_report = Some(rep);
                self.busy = false;
            }
            CoreEvent::DdrescueBadSectorImpactReady(reports) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} file(s)",
                    tr(lang, "ddrescue.corruption_impact_btn"),
                    reports.len()
                );
                self.recovery.bad_sector_impact_reports = reports;
                self.busy = false;
            }
            CoreEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "forensics.macb_cluster",
                    &[("count", &report.clusters.len().to_string())],
                );
                self.recovery.macb_timeline = Some(report);
                self.recovery.macb_csv = Some(mactime_csv);
                self.busy = false;
            }
            CoreEvent::UnallocatedKeywordSearchReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "forensics.keyword_hits",
                    &[
                        ("count", &report.hits.len().to_string()),
                        ("bytes", &format_bytes(report.bytes_searched)),
                    ],
                );
                self.recovery.keyword_search_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SnapperDiffReady(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: +{} / -{} / ~{}",
                    tr(lang, "snapper.title"),
                    report.created_count,
                    report.deleted_count,
                    report.modified_count
                );
                self.recovery.snapper_diff_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SnapperRollbackCompleted(res) => {
                let lang = self.active_lang();
                self.status_message = if res.dry_run {
                    tr_fmt(
                        lang,
                        "snapper.dry_run_preview",
                        &[("cmd", &res.command_preview)],
                    )
                } else {
                    format!(
                        "{} #{}: {}",
                        tr(lang, "snapper.rollback_btn"),
                        res.snapshot_id,
                        res.detail
                    )
                };
                self.push_toast(
                    if res.succeeded {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "snapper.rollback_btn"),
                    self.status_message.clone(),
                    Some(res.command_preview.clone()),
                );
                self.recovery.snapper_rollback_result = Some(res);
                self.busy = false;
            }
            CoreEvent::ExternalCarvingRulesReloaded { count } => {
                let lang = self.active_lang();
                self.recovery.external_carving_rule_count = count;
                self.status_message = tr_fmt(
                    lang,
                    "carver_rules.custom_rule_count",
                    &[("count", &count.to_string())],
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "carver_rules.external_rules_loaded"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark } => {
                let lang = self.active_lang();
                self.smart_stories = stories;
                self.ssd_benchmark_report = benchmark.map(Box::new);
                self.status_message = format!(
                    "{}: {} drive(s)",
                    tr(lang, "smart_story.title"),
                    self.smart_stories.len()
                );
                self.busy = false;
            }
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => {
                let lang = self.active_lang();
                let grade_s = match new_grade {
                    SmartHealthGrade::Healthy => tr(lang, "smart.healthy"),
                    SmartHealthGrade::Warning => tr(lang, "smart.warning"),
                    SmartHealthGrade::Failing => tr(lang, "smart.failing"),
                    SmartHealthGrade::Unknown => tr(lang, "monitor.smart_unknown"),
                };
                let msg = tr_fmt(
                    lang,
                    "evac.alert_banner",
                    &[("device", &device_id), ("grade", grade_s)],
                );
                self.recovery.smart_transition_alert = Some(Box::new((
                    device_id.clone(),
                    previous_grade,
                    new_grade,
                    reasons.clone(),
                )));
                self.recovery.evacuation_wizard_open = true;
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Error,
                    tr(lang, "evac.wizard_title"),
                    msg,
                    (!reasons.is_empty()).then(|| reasons.join("; ")),
                );
            }
            CoreEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => {
                let lang = self.active_lang();
                let path_s = out_path.display().to_string();
                let msg = tr_fmt(lang, "rma.export_done", &[("path", &path_s)]);
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "rma.export_btn"),
                    msg,
                    None,
                );
                self.last_rma_bundle = Some(Box::new((out_path, device_count)));
                self.busy = false;
            }
            CoreEvent::EmergencyEvacuationPlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} item(s) ({})",
                    tr(lang, "evac.wizard_title"),
                    plan.items.len(),
                    format_bytes(plan.total_bytes)
                );
                self.recovery.evacuation_wizard_open = true;
                self.recovery.evacuation_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::EmergencyEvacuationCompleted(summary) => {
                let lang = self.active_lang();
                let msg = tr_fmt(
                    lang,
                    "evac.done",
                    &[
                        ("count", &summary.files_copied.to_string()),
                        ("bytes", &format_bytes(summary.bytes_copied)),
                        ("dest", &summary.dest_dir.display().to_string()),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if summary.files_failed > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "evac.wizard_title"),
                    msg,
                    None,
                );
                self.recovery.evacuation_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::AcrVideoStitchCompleted(report) => {
                let lang = self.active_lang();
                let msg = tr_fmt(
                    lang,
                    "acr.gops_stitched",
                    &[
                        ("gops", &report.gop_clusters_linked.to_string()),
                        ("streams", &report.output_files.len().to_string()),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(GuiToastLevel::Success, tr(lang, "acr.title"), msg, None);
                self.recovery.acr_stitch_report = Some(report);
                self.busy = false;
            }
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => {
                let lang = self.active_lang();
                self.recovery.raid_session_id = Some(session_id.clone());
                self.status_message = if inspection.degraded {
                    tr_fmt(
                        lang,
                        "raid.degraded_badge",
                        &[(
                            "missing",
                            &inspection.missing_member_slots.len().to_string(),
                        )],
                    )
                } else {
                    format!(
                        "{}: {:?} ({})",
                        tr(lang, "raid.title"),
                        inspection.level,
                        format_bytes(inspection.logical_size_bytes)
                    )
                };
                self.push_toast(
                    if inspection.reconstructable {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "raid.title"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.raid_inspection = Some(inspection);
                self.busy = false;
            }
            CoreEvent::RemoteDiskSshReady(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} ({} entries)",
                    tr(lang, "homelab.ssh_scan_btn"),
                    report.target.host,
                    report.entry_count
                );
                self.remote_ssh_report = Some(report);
                self.busy = false;
            }
            CoreEvent::RemoteUpgradePlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} host(s)",
                    tr(lang, "homelab.remote_upgrade_title"),
                    plan.hosts.len()
                );
                self.remote_upgrade_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::RemoteUpgradeApplied(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} succeeded / {} failed",
                    tr(lang, "homelab.remote_upgrade_title"),
                    report.succeeded_hosts,
                    report.failed_hosts
                );
                self.push_toast(
                    if report.failed_hosts > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "homelab.remote_upgrade_title"),
                    self.status_message.clone(),
                    None,
                );
                self.remote_upgrade_report = Some(report);
                self.busy = false;
            }
            CoreEvent::EcmpTracerouteReady(report) => {
                let lang = self.active_lang();
                let msg = tr_fmt(
                    lang,
                    "ecmp.divergent_paths",
                    &[("paths", &report.distinct_path_count.to_string())],
                );
                self.status_message = msg;
                self.ecmp_report = Some(report);
                self.busy = false;
            }
            CoreEvent::PrometheusMetricsReady { metrics_text } => {
                let lang = self.active_lang();
                self.status_message = tr(lang, "prometheus.title").to_string();
                self.prometheus_metrics_text = Some(metrics_text);
                self.busy = false;
            }
            CoreEvent::NsrlKnownGoodFiltered(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "nsrl.skipped_count",
                    &[("count", &report.skipped_known_good.to_string())],
                );
                self.recovery.nsrl_filter_report = Some(report);
            }
            _ => {}
        }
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
            || self.supported_agents_catalog_open
            || self.triggers_modal_open
            || self.recovery.evacuation_wizard_open
    }

    /// Promotes `path` inside [`Self::media_thumbnail_lru`] and evicts oldest entries past 256
    /// across bytes cache, decoded pixels, and pending request markers uniformly.
    pub fn record_media_thumbnail_lru(&mut self, path: &Path) {
        const CAP: usize = 256;
        self.media_thumbnail_lru.retain(|p| p != path);
        self.media_thumbnail_lru.push_back(path.to_path_buf());
        while self.media_thumbnail_lru.len() > CAP {
            if let Some(old) = self.media_thumbnail_lru.pop_front() {
                self.media_thumbnail_cache.remove(&old);
                self.media_thumbnails_requested.remove(&old);
                #[cfg(feature = "rune-ui")]
                self.widgets.media_thumbnail_pixels.remove(&old);
            }
        }
    }

    /// Returns `true` if a decoded or raw cached thumbnail is present without modifying LRU order.
    pub fn has_media_thumbnail(&self, path: &Path) -> bool {
        #[cfg(feature = "rune-ui")]
        let has_pixels = self.widgets.media_thumbnail_pixels.contains_key(path);
        #[cfg(not(feature = "rune-ui"))]
        let has_pixels = false;
        has_pixels || self.media_thumbnail_cache.contains_key(path)
    }

    /// Returns `true` if a decoded or raw cached thumbnail is present, promoting it in LRU order.
    pub fn has_or_touch_media_thumbnail(&mut self, path: &Path) -> bool {
        let present = self.has_media_thumbnail(path);
        if present {
            self.record_media_thumbnail_lru(path);
        }
        present
    }

    /// Stores off-thread decoded RGBA8 thumbnail pixels into unified bounded LRU state.
    #[cfg(feature = "rune-ui")]
    pub fn insert_media_thumbnail_rgba(
        &mut self,
        path: PathBuf,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) {
        self.media_thumbnails_requested.remove(&path);
        if width == 0 || height == 0 || rgba.is_empty() {
            return;
        }
        self.record_media_thumbnail_lru(&path);
        self.widgets
            .insert_media_thumbnail_rgba(&path, width, height, rgba);
    }

    /// Clears transient confirm-modal and preflight review state cleanly when cancelled or closed.
    pub fn clear_confirm_modal_state(&mut self) {
        self.confirm_modal = None;
        self.uninstall_review = None;
        self.basket_risk_review = None;
        self.pending_blocker_check = None;
        self.ready_action_after_blocker_check = None;
        self.pending_lock_retry_command = None;
        self.pending_lock_retry_in_flight = false;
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

    /// Resolves the planned release asset name, SHA-256 checksum URL, and optional byte size
    /// for `upd` based on [`Self::update_install_target`] (so macOS `.app` displays `.dmg`,
    /// Linux AppImage displays `.AppImage`, and Windows MSI displays `.msi`).
    #[must_use]
    pub fn planned_update_asset_display(
        &self,
        upd: &UpdateCheckResult,
    ) -> (Option<String>, Option<String>, Option<u64>) {
        if let Some(triple) = broomie_core::host_dist_target_triple(&self.profile)
            && let Ok(plan) = broomie_core::plan_update_install(
                upd,
                &self.update_install_target,
                triple,
                broomie_core::UpdatePackage::Gui,
            )
        {
            let name = (!plan.asset_name.is_empty()).then_some(plan.asset_name);
            let sha = (!plan.sha256_url.is_empty()).then_some(plan.sha256_url);
            return (name, sha, plan.asset_size);
        }
        let fallback_size = upd.asset_name.as_deref().and_then(|name| {
            upd.assets
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.size)
        });
        (
            upd.asset_name.clone(),
            upd.sha256_url.clone(),
            fallback_size,
        )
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
        let prev_signing = self.permissions_snapshot.macos_signing.take();
        let prev_stale_tcc = self.permissions_snapshot.stale_tcc_likely;
        if prev_checked.is_none() {
            let mut next = SystemPermissionsSnapshot::baseline_for_profile_localized(
                &self.profile,
                self.touchid_status.as_ref(),
                self.active_lang(),
            );
            next.last_action_note = prev_note;
            next.folders_probed = prev_probed;
            next.macos_signing = prev_signing;
            next.stale_tcc_likely = prev_stale_tcc;
            self.permissions_snapshot = next;
        } else {
            self.permissions_snapshot.last_action_note = prev_note;
            self.permissions_snapshot.checked_at_label = prev_checked;
            self.permissions_snapshot.macos_signing = prev_signing;
            self.permissions_snapshot.stale_tcc_likely = prev_stale_tcc;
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

    /// Removes any existing toast with `source`, then pushes a fresh toast so rapid
    /// mode toggles never stack duplicate notifications.
    pub fn replace_toast_by_source(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        let src = source.into();
        let ids: Vec<u64> = self
            .toasts
            .iter()
            .filter(|t| t.source == src)
            .map(|t| t.id)
            .collect();
        for id in ids {
            self.dismiss_toast(id);
        }
        self.push_toast(level, src, message, detail);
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

/// Formats a [`PrivilegeLevel`] into a localized label via `broomie-i18n`.
pub fn format_privilege_level_localized(lang: Language, privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::User => broomie_i18n::tr(lang, "tui.widget.standard_user"),
        PrivilegeLevel::Root => broomie_i18n::tr(lang, "tui.widget.root_elevated"),
        PrivilegeLevel::Administrator => broomie_i18n::tr(lang, "tui.widget.administrator"),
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
    match kind {
        broomie_core::analyzer::RemnantKind::Config => tr(lang, "gui.state.config"),
        broomie_core::analyzer::RemnantKind::Cache => tr_pick(lang, "Cache", "Bộ nhớ đệm"),
        broomie_core::analyzer::RemnantKind::Data => tr(lang, "gui.state.data"),
        broomie_core::analyzer::RemnantKind::Log => tr(lang, "gui.state.log"),
        broomie_core::analyzer::RemnantKind::LaunchAgent => tr(lang, "gui.state.launchagent"),
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a localized descriptive category label.
pub fn format_remnant_kind_detail(
    lang: Language,
    kind: broomie_core::analyzer::RemnantKind,
) -> &'static str {
    match kind {
        broomie_core::analyzer::RemnantKind::Config => {
            tr(lang, "gui.state.preferences_configuration")
        }
        broomie_core::analyzer::RemnantKind::Cache => tr(lang, "gui.state.application_cache"),
        broomie_core::analyzer::RemnantKind::Data => tr(lang, "gui.state.application_data_support"),
        broomie_core::analyzer::RemnantKind::Log => tr(lang, "gui.state.diagnostic_logs"),
        broomie_core::analyzer::RemnantKind::LaunchAgent => {
            tr(lang, "gui.state.background_launch_agent")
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
        broomie_core::analyzer::RemnantConfidence::Definite => "Definite",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantConfidence`] into a localized badge label.
pub fn format_remnant_confidence_localized(
    lang: Language,
    confidence: broomie_core::analyzer::RemnantConfidence,
) -> &'static str {
    match confidence {
        broomie_core::analyzer::RemnantConfidence::Low => tr(lang, "tools.confidence_low"),
        broomie_core::analyzer::RemnantConfidence::Medium => tr(lang, "gui.state.medium"),
        broomie_core::analyzer::RemnantConfidence::High => tr(lang, "tools.confidence_high"),
        broomie_core::analyzer::RemnantConfidence::Definite => tr(lang, "uninstaller.bcu_definite"),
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
    match cat {
        PersistenceCategory::LoginItem => tr(lang, "gui.state.login_item"),
        PersistenceCategory::LaunchAgent => "LaunchAgent",
        PersistenceCategory::LaunchDaemon => "LaunchDaemon",
        PersistenceCategory::SystemExtension => tr(lang, "gui.state.system_extension"),
        PersistenceCategory::BackgroundTaskBtm => tr(lang, "gui.state.background_task"),
        PersistenceCategory::WindowsRunKey => tr(lang, "gui.state.registry_run"),
        PersistenceCategory::WindowsScheduledTask => tr(lang, "gui.state.scheduled_task"),
        PersistenceCategory::WindowsService => tr(lang, "gui.state.windows_service"),
        PersistenceCategory::WindowsShellContextMenu => tr(lang, "gui.state.shell_menu"),
        PersistenceCategory::SystemdUserUnit => tr(lang, "gui.state.systemd_user"),
        PersistenceCategory::SystemdSystemUnit => tr(lang, "gui.state.systemd_system"),
        PersistenceCategory::SystemdTimer => "systemd Timer",
        PersistenceCategory::XdgAutostart => "XDG Autostart",
        PersistenceCategory::CronJob => "Cron Job",
        PersistenceCategory::AgentHook => "Agent Hook",
    }
}

/// Formats a [`PersistenceScope`] into a localized label.
pub fn format_persistence_scope(scope: PersistenceScope, lang: Language) -> &'static str {
    match scope {
        PersistenceScope::User => tr(lang, "gui.state.user"),
        PersistenceScope::System => tr(lang, "gui.cleaner.cat_system"),
    }
}

/// Formats a [`TrustStatus`] into a localized label.
pub fn format_trust_status(status: TrustStatus, lang: Language) -> &'static str {
    match status {
        TrustStatus::VerifiedOs => tr(lang, "persistence.verified_os"),
        TrustStatus::VerifiedThirdParty => tr(lang, "gui.state.signed"),
        TrustStatus::Unsigned => tr(lang, "persistence.unsigned"),
        TrustStatus::InvalidSignature => tr(lang, "persistence.invalid_sig"),
        TrustStatus::MissingBinary => tr(lang, "gui.state.missing_binary"),
        TrustStatus::Unknown => tr(lang, "monitor.smart_unknown"),
    }
}

/// Formats a [`BootPhaseKind`] into a localized label.
pub fn format_boot_phase_kind(kind: BootPhaseKind, lang: Language) -> &'static str {
    match kind {
        BootPhaseKind::Firmware => "Firmware",
        BootPhaseKind::Bootloader => "Bootloader",
        BootPhaseKind::Kernel => "Kernel",
        BootPhaseKind::Initrd => "Initrd",
        BootPhaseKind::Userspace => tr(lang, "gui.state.userspace"),
        BootPhaseKind::Service => tr(lang, "tools.col_service"),
        BootPhaseKind::Graphical => tr(lang, "gui.state.graphical"),
        BootPhaseKind::Other => tr(lang, "dev.eco.other"),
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
    match kind {
        AgentStorageKind::CursorStateDb => tr(lang, "gui.state.cursor_sqlite_db"),
        AgentStorageKind::ClaudeTranscripts => tr(lang, "gui.state.session_transcripts"),
        AgentStorageKind::ClaudeFileHistory => tr(lang, "gui.state.file_snapshots"),
        AgentStorageKind::ClineCheckpoints => tr(lang, "gui.state.cline_checkpoints"),
        AgentStorageKind::RooCheckpoints => tr(lang, "gui.state.roo_checkpoints"),
        AgentStorageKind::CodexLogs => tr(lang, "gui.state.codex_logs"),
        AgentStorageKind::AiderCache => tr(lang, "gui.state.aider_cache"),
        AgentStorageKind::Other => tr(lang, "gui.state.agent_storage"),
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
    match val {
        ValidationLevel::Validated => tr(lang, "gui.state.validated"),
        ValidationLevel::Heuristic => tr(lang, "gui.state.heuristic"),
        ValidationLevel::Unverified => tr(lang, "recovery.score.unverified"),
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
    match enc {
        EncryptionStatus::Unencrypted => tr(lang, "gui.state.unencrypted").to_string(),
        EncryptionStatus::Luks { version } => format!("LUKS v{version}"),
        EncryptionStatus::BitLocker => "BitLocker".to_string(),
        EncryptionStatus::FileVault => "FileVault".to_string(),
        EncryptionStatus::DmCrypt => "dm-crypt".to_string(),
        EncryptionStatus::Unknown => tr(lang, "gui.state.unknown_encryption").to_string(),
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
        AutoStartBackend::LinuxSystemdUser => "Linux systemd --user",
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
    MonitorProbe,
    CleanerScan,
    SmartCareScan,
    DevScan,
    DevAiModels,
    DevAgentStorage,
    DevGitHygiene,
    DevInfra,
    DiskTree,
    DiskMeta,
    DiskReconcile,
    BasketRisk,
    BlockerInspect,
    BlockerQuit,
    DiskInsightCleanup,
    LargeFiles,
    Dupes,
    MediaDupes,
    MediaThumbnails,
    BrokenFiles,
    HygieneScan,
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
            Self::MonitorProbe => "monitor-probe",
            Self::CleanerScan => "cleaner-scan",
            Self::SmartCareScan => "smart-care-scan",
            Self::DevScan => "dev-scan",
            Self::DevAiModels => "dev-ai-models",
            Self::DevAgentStorage => "dev-agent-storage",
            Self::DevGitHygiene => "dev-git-hygiene",
            Self::DevInfra => "dev-infra",
            Self::DiskTree => "disk-tree",
            Self::DiskMeta => "disk-meta",
            Self::DiskReconcile => "disk-reconcile",
            Self::BasketRisk => "basket-risk",
            Self::BlockerInspect => "blocker-inspect",
            Self::BlockerQuit => "blocker-quit",
            Self::DiskInsightCleanup => "disk-insight-cleanup",
            Self::LargeFiles => "large-files",
            Self::Dupes => "dupes",
            Self::MediaDupes => "media-dupes",
            Self::MediaThumbnails => "media-thumbnails",
            Self::BrokenFiles => "broken-files",
            Self::HygieneScan => "hygiene-scan",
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
    pub fn default_label(self, lang: Language) -> &'static str {
        match self {
            Self::DashboardInit => tr(lang, "gui.state.dashboard_refresh"),
            Self::MonitorInit => tr(lang, "gui.state.monitor_telemetry_refresh"),
            Self::MonitorTick => tr(lang, "gui.state.live_telemetry_poll"),
            Self::MonitorProbe => tr(lang, "gui.state.monitor_network_probe"),
            Self::CleanerScan => tr(lang, "gui.state.cleaner_privacy_scan"),
            Self::SmartCareScan => tr(lang, "dash.smart_care_label"),
            Self::DevScan => tr(lang, "gui.state.developer_cleanup_scan"),
            Self::DevAiModels => tr(lang, "gui.state.ai_model_inventory_scan"),
            Self::DevAgentStorage => tr(lang, "gui.state.agent_storage_scan"),
            Self::DevGitHygiene => tr(lang, "gui.state.git_hygiene_scan"),
            Self::DevInfra => tr(lang, "gui.state.dev_infrastructure_scan"),
            Self::DiskTree => tr(lang, "gui.state.disk_space_lens_scan"),
            Self::DiskMeta => tr(lang, "gui.state.disk_metadata_insights"),
            Self::DiskReconcile => tr(lang, "gui.state.disk_volume_reconcile"),
            Self::BasketRisk => tr(lang, "gui.state.collector_basket_risk_check"),
            Self::BlockerInspect => tr(lang, "gui.state.running_apps_check"),
            Self::BlockerQuit => tr(lang, "gui.state.close_running_apps"),
            Self::DiskInsightCleanup => tr(lang, "gui.state.hidden_space_insight_cleanup"),
            Self::LargeFiles => tr(lang, "gui.state.large_old_files_scan"),
            Self::Dupes => tr(lang, "gui.state.duplicate_files_scan"),
            Self::MediaDupes => tr(lang, "gui.state.media_duplicates_scan"),
            Self::MediaThumbnails => tr(lang, "gui.state.media_thumbnails_load"),
            Self::BrokenFiles => tr(lang, "gui.state.broken_files_hygiene_scan"),
            Self::HygieneScan => tr(lang, "gui.disk.hygiene_section"),
            Self::ExternalScan => tr(lang, "gui.state.external_volume_scan"),
            Self::RecoveryMeta => tr(lang, "gui.state.recovery_trash_audit"),
            Self::RecoveryScan => tr(lang, "gui.state.deep_recovery_scan"),
            Self::RecoveryImage => tr(lang, "gui.state.disk_imaging_rescue"),
            Self::RecoveryPreview => tr(lang, "gui.state.recovery_file_preview"),
            Self::RecoveryExport => tr(lang, "gui.state.recovery_export_restore"),
            Self::RecoveryEmptyTrash => tr(lang, "gui.palette.empty_trash"),
            Self::Agents => tr(lang, "gui.state.coding_agents_scan"),
            Self::Radar => tr(lang, "gui.state.junk_radar_audit"),
            Self::Apps => tr(lang, "gui.state.apps_remnants_scan"),
            Self::Startup => tr(lang, "gui.state.startup_permissions_check"),
            Self::Persistence => tr(lang, "gui.state.persistence_audit"),
            Self::VirusTotal => tr(lang, "gui.state.virustotal_hash_lookup"),
            Self::Optimize => tr(lang, "gui.state.system_optimization_scan"),
            Self::Hygiene => tr(lang, "gui.state.auto_hygiene_operation"),
            Self::Privacy => tr(lang, "gui.state.privacy_trace_scan"),
            Self::Plan => tr(lang, "gui.state.cleanup_plan_evaluation"),
            Self::Update => tr(lang, "gui.state.update_check_apply"),
            Self::DaemonJobs => tr(lang, "gui.state.logs_daemon_query"),
            Self::Mutation => tr(lang, "gui.state.cleanup_system_action"),
        }
    }

    /// Returns `true` for read-only / scanner slots governed by `SpawnPolicy::IgnoreIfRunning`.
    #[must_use]
    pub const fn is_scan_slot(self) -> bool {
        matches!(
            self,
            Self::DashboardInit
                | Self::MonitorInit
                | Self::MonitorTick
                | Self::MonitorProbe
                | Self::CleanerScan
                | Self::SmartCareScan
                | Self::DevScan
                | Self::DevAiModels
                | Self::DevAgentStorage
                | Self::DevGitHygiene
                | Self::DevInfra
                | Self::DiskTree
                | Self::DiskMeta
                | Self::DiskReconcile
                | Self::LargeFiles
                | Self::Dupes
                | Self::MediaDupes
                | Self::BrokenFiles
                | Self::HygieneScan
                | Self::ExternalScan
                | Self::RecoveryMeta
                | Self::RecoveryScan
                | Self::Agents
                | Self::Radar
                | Self::Apps
                | Self::Startup
                | Self::Persistence
                | Self::Optimize
                | Self::Privacy
                | Self::DaemonJobs
        )
    }

    /// Returns `true` for Tier 1 critical mutations, recovery writes, and self-updates.
    #[must_use]
    pub const fn is_mutation_priority(self) -> bool {
        matches!(
            self,
            Self::Mutation
                | Self::Update
                | Self::RecoveryExport
                | Self::RecoveryEmptyTrash
                | Self::RecoveryImage
                | Self::DiskInsightCleanup
                | Self::BlockerQuit
                | Self::Hygiene
        )
    }

    /// Returns `true` for Tier 4 secondary probes that sit below active/background scans.
    #[must_use]
    pub const fn is_secondary_probe_priority(self) -> bool {
        matches!(
            self,
            Self::MonitorInit
                | Self::MonitorProbe
                | Self::Startup
                | Self::DaemonJobs
                | Self::BasketRisk
                | Self::BlockerInspect
                | Self::RecoveryPreview
                | Self::Plan
                | Self::VirusTotal
        )
    }

    /// Returns the primary [`GuiSection`] owning this slot for Tier 2 active-view priority.
    #[must_use]
    pub const fn owning_section(self) -> Option<GuiSection> {
        match self {
            Self::DashboardInit | Self::SmartCareScan => Some(GuiSection::Dashboard),
            Self::CleanerScan | Self::ExternalScan => Some(GuiSection::Cleaner),
            Self::DevScan
            | Self::DevAiModels
            | Self::DevAgentStorage
            | Self::DevGitHygiene
            | Self::DevInfra => Some(GuiSection::DevCaches),
            Self::DiskTree
            | Self::DiskMeta
            | Self::DiskReconcile
            | Self::LargeFiles
            | Self::Dupes
            | Self::MediaDupes
            | Self::BrokenFiles
            | Self::HygieneScan => Some(GuiSection::Disk),
            Self::RecoveryScan | Self::RecoveryMeta => Some(GuiSection::Recovery),
            Self::Agents => Some(GuiSection::Agents),
            Self::Radar => Some(GuiSection::JunkRadar),
            Self::Apps | Self::Persistence => Some(GuiSection::AppsStartup),
            Self::Optimize | Self::Privacy => Some(GuiSection::Optimize),
            Self::MonitorInit | Self::MonitorProbe | Self::MonitorTick => Some(GuiSection::Monitor),
            Self::Startup => Some(GuiSection::Settings),
            Self::DaemonJobs => Some(GuiSection::Logs),
            Self::BasketRisk
            | Self::BlockerInspect
            | Self::BlockerQuit
            | Self::DiskInsightCleanup
            | Self::MediaThumbnails
            | Self::RecoveryImage
            | Self::RecoveryPreview
            | Self::RecoveryExport
            | Self::RecoveryEmptyTrash
            | Self::VirusTotal
            | Self::Hygiene
            | Self::Plan
            | Self::Update
            | Self::Mutation => None,
        }
    }

    /// Returns `true` when this slot is silent and must never surface on the bottom progress bar.
    #[must_use]
    pub const fn is_silent_on_bottom_bar(self) -> bool {
        matches!(self, Self::MonitorTick | Self::MediaThumbnails)
    }
}

/// Calm 2.5s post-completion notice rendered on the unified bottom progress bar after the last
/// active job completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedJobNotice {
    pub label: String,
    pub duration_secs: u64,
    pub cancelled: bool,
    pub failed: bool,
    pub expires_at_ms: u64,
}

/// Source identity of the primary item shown on the unified bottom progress bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BottomProgressSource {
    LocalGuiSlot(TaskSlot),
    DaemonJob(String),
    SyntheticUpdate,
}

/// View-model snapshot rendered by [`crate::components::progress_bar::render_bottom_progress_bar`].
#[derive(Debug, Clone, PartialEq)]
pub enum BottomProgressView {
    Running {
        source: BottomProgressSource,
        title: String,
        detail: String,
        progress_fraction: Option<f32>,
        elapsed_secs: u64,
        total_active: usize,
        cancellable: bool,
    },
    Completed(CompletedJobNotice),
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

    /// Returns active user/section tasks currently running (excluding silent background slots
    /// such as `MonitorTick` and `MediaThumbnails`).
    pub fn visible_running_tasks(&self) -> Vec<&RunningTaskInfo> {
        self.running_tasks
            .iter()
            .filter(|t| !t.slot.is_silent_on_bottom_bar())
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

    /// Clears `last_completed_job` once `now_ms >= expires_at_ms`, returning `true` when changed.
    pub fn prune_expired_completed_job(&mut self, now_ms: u64) -> bool {
        if self
            .last_completed_job
            .as_ref()
            .is_some_and(|n| now_ms >= n.expires_at_ms)
        {
            self.last_completed_job = None;
            true
        } else {
            false
        }
    }

    /// Returns `true` when the unified bottom progress bar should be mounted (nonzero height).
    #[must_use]
    pub fn has_visible_bottom_progress(&self) -> bool {
        self.bottom_progress_snapshot(now_epoch_ms()).is_some()
    }

    /// Selects the highest-priority active job (4-tier deterministic selector) or recent 2.5s
    /// completion notice for the unified bottom progress bar.
    #[must_use]
    pub fn bottom_progress_snapshot(&self, now_ms: u64) -> Option<BottomProgressView> {
        use std::cmp::Reverse;

        struct Candidate {
            source: BottomProgressSource,
            priority: u8,
            title: String,
            detail: String,
            progress_fraction: Option<f32>,
            elapsed_secs: u64,
            cancellable: bool,
            started_order: u64,
            stable_key: String,
        }

        let lang = self.active_lang();
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut has_local_update_slot = false;

        for task in &self.running_tasks {
            if task.slot.is_silent_on_bottom_bar() {
                continue;
            }
            if task.slot == TaskSlot::Update {
                has_local_update_slot = true;
            }
            let priority = if task.slot.is_mutation_priority() {
                100
            } else if task.slot.is_secondary_probe_priority() {
                20
            } else if task.slot.owning_section() == Some(self.section) {
                70
            } else {
                40
            };
            let title = if task.total_steps > 1 || task.label.trim().is_empty() {
                task.slot.default_label(lang).to_string()
            } else {
                task.label.clone()
            };
            let cancellable = if task.slot == TaskSlot::Update {
                self.update_progress.as_ref().is_none_or(|p| {
                    matches!(
                        p.stage,
                        broomie_core::UpdateStage::Checking
                            | broomie_core::UpdateStage::Downloading
                    )
                })
            } else {
                true
            };
            candidates.push(Candidate {
                source: BottomProgressSource::LocalGuiSlot(task.slot),
                priority,
                title,
                detail: task.detail.clone(),
                progress_fraction: task.progress_fraction.map(|f| f.clamp(0.0, 1.0)),
                elapsed_secs: now_ms.saturating_sub(task.started_at_ms) / 1000,
                cancellable,
                started_order: task.started_at_ms,
                stable_key: format!("0:{}", task.slot.key_slug()),
            });
        }

        if self.update_applying && !has_local_update_slot {
            let (progress_fraction, detail) = if let Some(p) = &self.update_progress {
                let frac = p.overall_fraction().clamp(0.0, 1.0);
                let det = match p.total_bytes {
                    Some(total) if p.stage == broomie_core::UpdateStage::Downloading => tr_fmt(
                        lang,
                        "tasks.update_downloading",
                        &[
                            ("done", &format_bytes(p.downloaded_bytes)),
                            ("total", &format_bytes(total)),
                        ],
                    ),
                    _ => tr(lang, p.stage.i18n_key()).to_string(),
                };
                (Some(frac), det)
            } else {
                (None, String::new())
            };
            candidates.push(Candidate {
                source: BottomProgressSource::SyntheticUpdate,
                priority: 100,
                title: tr(lang, "update.applying").to_string(),
                detail,
                progress_fraction,
                elapsed_secs: 0,
                cancellable: false,
                started_order: 0,
                stable_key: "1:synthetic-update".to_string(),
            });
        }

        let now_utc = chrono::Utc::now();
        for job in &self.background_jobs {
            if job.state != BackgroundJobState::Running {
                continue;
            }
            let elapsed_secs = (now_utc - job.started_at).num_seconds().max(0) as u64;
            let started_ms = job.started_at.timestamp_millis().max(0) as u64;
            candidates.push(Candidate {
                source: BottomProgressSource::DaemonJob(job.job_id.clone()),
                priority: 20,
                title: job.label.clone(),
                detail: format!(
                    "{} • {} {}",
                    tr(lang, "jobs.status_running"),
                    job.event_count,
                    tr(lang, "jobs.events_suffix")
                ),
                progress_fraction: None,
                elapsed_secs,
                cancellable: true,
                started_order: started_ms,
                stable_key: format!("2:{}", job.job_id),
            });
        }

        let total_active = candidates.len();
        if total_active > 0 {
            candidates.sort_by(|a, b| {
                (
                    Reverse(a.priority),
                    Reverse(a.progress_fraction.is_some()),
                    a.started_order,
                    &a.stable_key,
                )
                    .cmp(&(
                        Reverse(b.priority),
                        Reverse(b.progress_fraction.is_some()),
                        b.started_order,
                        &b.stable_key,
                    ))
            });
            let primary = candidates.into_iter().next()?;
            return Some(BottomProgressView::Running {
                source: primary.source,
                title: primary.title,
                detail: primary.detail,
                progress_fraction: primary.progress_fraction,
                elapsed_secs: primary.elapsed_secs,
                total_active,
                cancellable: primary.cancellable,
            });
        }

        if let Some(notice) = &self.last_completed_job
            && now_ms < notice.expires_at_ms
        {
            return Some(BottomProgressView::Completed(notice.clone()));
        }

        None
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

    /// Marks `section` cache as freshly loaded at `Instant::now()`.
    pub fn mark_section_loaded(&mut self, section: GuiSection) {
        self.section_cache.entry(section).or_default().mark_loaded();
    }

    /// Marks `section` cache dirty so the next `Navigate` triggers a refresh.
    pub fn mark_section_dirty(&mut self, section: GuiSection) {
        self.section_cache.entry(section).or_default().mark_dirty();
    }

    /// Returns `true` when `section` has never loaded, is marked dirty, or exceeded its TTL.
    pub fn section_needs_refresh(&self, section: GuiSection) -> bool {
        let ttl = match section {
            GuiSection::Dashboard
            | GuiSection::Monitor
            | GuiSection::Agents
            | GuiSection::Logs
            | GuiSection::Settings => std::time::Duration::from_secs(30),
            GuiSection::Cleaner
            | GuiSection::DevCaches
            | GuiSection::Disk
            | GuiSection::Recovery
            | GuiSection::JunkRadar
            | GuiSection::AppsStartup
            | GuiSection::Optimize => std::time::Duration::from_secs(300),
        };
        self.section_cache
            .get(&section)
            .is_none_or(|meta| meta.needs_refresh(ttl))
    }

    /// Lightweight fingerprint of telemetry shown in live monitor charts/badges so background ticks
    /// can skip redundant UI redraws when values have not changed meaningfully.
    pub fn resources_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        if let Some(r) = &self.resources {
            ((r.cpu_total_percent * 10.0) as i64).hash(&mut h);
            r.mem_used_bytes.hash(&mut h);
            r.swap_used_bytes.hash(&mut h);
            r.net_rx_bytes_per_sec.to_bits().hash(&mut h);
            r.net_tx_bytes_per_sec.to_bits().hash(&mut h);
            r.load_avg[0].to_bits().hash(&mut h);
            r.top_processes.len().hash(&mut h);
            for p in r.top_processes.iter().take(12) {
                p.pid.hash(&mut h);
                ((p.cpu_percent * 10.0) as i64).hash(&mut h);
                p.mem_bytes.hash(&mut h);
            }
            r.disks.len().hash(&mut h);
            for d in &r.disks {
                d.read_bytes_per_sec.to_bits().hash(&mut h);
                d.write_bytes_per_sec.to_bits().hash(&mut h);
            }
        }
        self.cpu_history.len().hash(&mut h);
        if let Some(last) = self.cpu_history.back() {
            last.to_bits().hash(&mut h);
        }
        self.mem_history.len().hash(&mut h);
        if let Some(last) = self.mem_history.back() {
            last.to_bits().hash(&mut h);
        }
        self.deep_sensors
            .as_ref()
            .map(|d| {
                (
                    d.gpus.len(),
                    d.apple_silicon.is_some(),
                    d.linux_psi.is_some(),
                )
            })
            .hash(&mut h);
        h.finish()
    }

    /// Lightweight fingerprint of Coding Agents snapshot to avoid redundant UI redraws on unchanged polls.
    pub fn agents_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        if let Some(a) = &self.agents {
            a.total_agents.hash(&mut h);
            a.active_count.hash(&mut h);
            a.zombie_count.hash(&mut h);
            a.orphan_count.hash(&mut h);
            a.runaway_count.hash(&mut h);
            a.roots.len().hash(&mut h);
            for row in self.cached_flattened_agents.iter().take(16) {
                row.pid.hash(&mut h);
                ((row.cpu_percent * 10.0) as i64).hash(&mut h);
                row.memory_bytes.hash(&mut h);
                std::mem::discriminant(&row.state).hash(&mut h);
            }
        }
        h.finish()
    }

    /// Lightweight fingerprint of active network socket/connection counts.
    pub fn process_network_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.process_network.len().hash(&mut h);
        for c in self.process_network.iter().take(12) {
            c.pid.hash(&mut h);
            c.tcp_established.hash(&mut h);
            c.tcp_listen.hash(&mut h);
            c.udp_sockets.hash(&mut h);
        }
        h.finish()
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
