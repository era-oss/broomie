use std::path::PathBuf;

use broomie_core::analyzer::{DedupeAction, DiskColorMode};
use broomie_core::cleaners::RiskLevel;
use broomie_core::monitor::ReapAction;
use broomie_core::platform::CloudProvider;
use broomie_core::recovery::{ConflictPolicy, MediaCategory, ScanMode};
use broomie_core::{
    AutoStartMode, DeletionMode, ElevationPreference, Language, OptimizationCategory,
    OptimizationSeverity, ScanProfile, ThemeKind,
};

use super::cleaner::{
    AgentStorageSortBy, AiModelSortBy, CargoSweepOption, CleanerCategoryFilter, CleanerSortBy,
    CleanerSubView, CloudSortBy, DevCachesSubView, DevEcosystem, DevSortBy, DomainFilterMode,
    DomainSortBy, ExternalSortBy, GitHygieneSortBy, RiskFilter,
};
use super::disk::{AgeThresholdFilter, DiskSubView, DupesMode};
use super::logs::{GuiLogFilter, GuiLogSessionFilter};
use super::modals::CommandPaletteAction;
use super::monitor::ProcessSort;
use super::permissions::PermissionId;
use super::radar::{RadarSubView, RadarWindow};
use super::recovery::{RecoveryInspectorTarget, RecoverySubTab, RecoveryViewMode};
use super::tools::{
    AppSortBy, AppsSubView, OptimizeSubView, OrphanSortBy, RemnantConfidenceFilter,
};
use super::{GuiListKind, GuiSection, MonitorChartKind, MonitorSubView, SettingsTab, TaskSlot};

/// Unified action enum dispatched by all 13 views, global overlays, keyboard shortcuts, and tray.
#[derive(Debug, Clone)]
pub enum GuiAction {
    // Navigation & Shell
    Navigate(GuiSection),
    RefreshActiveSection,
    CancelActiveSlot,
    SetSearchQuery(String),
    ToggleCommandPalette,
    CloseCommandPalette,
    SetCommandPaletteQuery(String),
    ExecutePaletteAction(CommandPaletteAction),
    ToggleJobsDrawer,
    CloseJobsDrawer,
    SetListPage {
        kind: GuiListKind,
        page: usize,
    },

    // Deletion mode & Modals
    SetDeletionMode(DeletionMode),
    SetConfirmDangerAck(bool),
    ConfirmModalExecute,
    ConfirmModalCancel,

    // Elevation
    RequestElevateItem(String),
    SubmitPasswordElevation,
    SubmitNativeElevation,
    CancelElevation,
    ClearSessionElevationPassword,

    // Toasts
    DismissToast(u64),
    OpenLogsFromToast(u64),
    ToastStackPointerOver,
    ToastStackPointerLeft,
    ToastStackUndo {
        toast_id: u64,
        session_id: String,
    },

    // Clipboard & Native File Pickers
    CopyText {
        text: String,
        toast_message: String,
    },
    PickFolder(FolderPickTarget),
    PickFile(FilePickTarget),
    PickSaveDiskImage,
    PickExportReportPath,

    // Dashboard & Smart Care & AutoStart
    SmartCareScan,
    SmartCarePreviewDryRun,
    SmartCareRunSafeFixes,
    ToggleAutoStart,
    SetAutoStartMode(AutoStartMode),

    // Cleaner & External Volume
    SetCleanerCategoryFilter(CleanerCategoryFilter),
    SetCleanerRiskFilter(RiskFilter),
    ToggleCleanerAdminOnly,
    SetCleanerSortBy(CleanerSortBy),
    ToggleCleanerSortDir,
    ToggleCleanItem(String),
    SelectSafeCleanerItems,
    RequestCleanSafeItems,
    ToggleSelectAllCleanerItems,
    ClearCleanerSelection,
    RequestCleanCleaner,
    DismissCleanBanner,
    SetExternalVolumeRoot(PathBuf),
    ScanExternalVolume,
    SetExternalSortBy(ExternalSortBy),
    ToggleExternalSortDir,
    ToggleExternalItem(String),
    ToggleSelectAllExternalItems,
    RequestCleanExternalVolume,

    // Developer Cleanup
    SetDevCachesSubView(DevCachesSubView),
    SetDevEcosystemFilter(DevEcosystem),
    SetDevSortBy(DevSortBy),
    ToggleDevSortDir,
    SetAiModelSortBy(AiModelSortBy),
    ToggleAiModelSortDir,
    SetAgentStorageSortBy(AgentStorageSortBy),
    ToggleAgentStorageSortDir,
    SetGitHygieneSortBy(GitHygieneSortBy),
    ToggleGitHygieneSortDir,
    SetDevIdleDays(u64),
    ToggleDevIncludeRecent,
    SetDevSweepOption(CargoSweepOption),
    ScanDevCaches,
    SelectSafeStaleDevItems,
    ToggleSelectAllDevCacheItems,
    ClearDevCacheSelection,
    RequestDryRunDevCaches,
    RequestCleanDevCaches,
    DismissDevCleanReport,
    ToggleDevCleanReportDetails,
    ScanAiModels,
    DedupeAiClusterReflink {
        keep: PathBuf,
        targets: Vec<PathBuf>,
    },
    RequestCleanAiOrphans,
    ScanAgentStorage,
    ToggleAgentStorageEntry(String),
    ToggleSelectAllAgentStorage,
    RequestCleanAgentStorage,
    ScanGitHygiene,
    ToggleWorktreeSelection(String),
    ToggleSelectAllWorktrees,
    RequestCleanSelectedWorktrees,
    ScanDevInfra,

    // Disk & Space Lens
    SetDiskSubView(DiskSubView),
    SetDiskRoot(PathBuf),
    ScanDiskRoot,
    SubmitDiskBackgroundJob,
    DrillIntoDiskPath(PathBuf),
    NavigateDiskBreadcrumb(usize),
    SetDiskTreemapHover(Option<PathBuf>),
    SetLargeMinSizeMb(u64),
    SetLargeAgeFilter(AgeThresholdFilter),
    ToggleLargeFile(PathBuf),
    RequestCleanLargeFiles,
    SetDupesMode(DupesMode),
    ScanExactDuplicates,
    ToggleExactDuplicate(PathBuf),
    RequestCleanExactDuplicates,
    ToggleHygienePath(PathBuf),
    RequestCleanHygiene,
    SetMediaMaxDistance(u32),
    ToggleMediaIncludeVideo,
    ScanMediaDuplicates,
    ToggleMediaDuplicate(PathBuf),
    RequestCleanMediaDuplicates,
    ScanBrokenFiles,
    ToggleBrokenFile(PathBuf),
    RequestCleanBrokenFiles,
    RequestDedupeZeroLoss {
        action: DedupeAction,
    },
    SaveDiskSnapshot {
        label: Option<String>,
    },
    RefreshDiskSnapshots,
    SelectDiskSnapshot(Option<String>),
    DiffDiskSnapshotVsLive {
        before_id: String,
    },
    DiffDiskSnapshots {
        before_id: String,
        after_id: Option<String>,
    },
    ExportDiskSnapshotNcdu {
        snapshot_id: Option<String>,
        out_path: Option<PathBuf>,
    },
    RequestDeleteDiskSnapshot(String),
    InspectVolumeSpaceBreakdown,
    SetDiskColorMode(DiskColorMode),
    ToggleCollectorBasketItem {
        path: PathBuf,
        size_bytes: u64,
        is_dir: bool,
    },
    RemoveFromCollectorBasket(PathBuf),
    ClearCollectorBasket,
    ToggleBasketPanelExpanded,
    DismissBasketCleanSummary,
    RequestCleanCollectorBasket,
    RequestCleanHiddenSpaceInsight(usize),
    ReviewHiddenSpaceInsight(usize),
    DismissHiddenSpaceInsightResult,

    // Cloud Storage, Browser Privacy & v0.4.0 Privacy/Plan (F02 / F14 / F15 / F22a)
    ScanCloudStorage,
    ScanCloudCleanItems,
    SetCloudSearchQuery(String),
    SetCloudProviderFilter(Option<CloudProvider>),
    SetCloudSortBy(CloudSortBy),
    ToggleCloudSortDir,
    ToggleSelectAllCloudItems,
    RequestCleanCloudItems,
    SelectCleanerItem(Option<String>),
    InspectBrowserDomainStorage,
    ToggleDomainAllowlist(String),
    SetDomainSearchQuery(String),
    SetDomainFilterMode(DomainFilterMode),
    SetDomainBrowserFilter(Option<String>),
    SetDomainSortBy(DomainSortBy),
    ToggleDomainSortDir,
    ToggleDomainSelection(String),
    ToggleSelectAllDomains,
    ClearDomainSelection,
    BatchSetDomainAllowlist {
        domains: Vec<String>,
        protect: bool,
    },
    SelectBrowserDomain(Option<String>),
    RequestCleanBrowserPrivacy,
    ListBrowserExtensions,
    GenerateCleanupPlan,
    DryRunCleanupPlan,
    TogglePrivacyHygieneDrawer,
    ProbeVolumeSanitization,
    ScanOsTraces,
    RequestCleanOsTraces,
    AuditSecretHygiene,
    RequestFixSshKeyPermissions {
        path: PathBuf,
        dry_run: bool,
    },
    AuditPrivacyPermissions,
    InspectFileMetadata(PathBuf),
    RequestScrubFileMetadata {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },

    // Monitor
    ToggleMonitorLive,
    RefreshMonitorNow,
    SamplePredictiveSmart,
    RefreshProcessBandwidth,
    RefreshDeepSensors,
    RefreshBootProfile,
    SetProcessSort(ProcessSort),

    // Coding Agents
    ToggleAgentsAnomaliesOnly,
    SelectAgentPid(Option<u32>),
    RequestReapAgents {
        action: ReapAction,
        dry_run: bool,
    },

    // Junk Radar & Sentinel & Audit
    SetRadarSubView(RadarSubView),
    SetRadarWindow(RadarWindow),
    TakeJunkSnapshot,
    InstallRadarTimer,
    UninstallRadarTimer,
    ToggleSentinelService,
    AcknowledgeSentinelEvent(i64),
    BuildSentinelLeftoverItems(i64),
    InspectSentinelAppInUninstaller(String),
    RefreshAuditLogs,
    SetAuditModeFilter(Option<String>),
    SetAuditOutcomeFilter(Option<String>),
    SelectAuditRecord(Option<i64>),

    // Apps & Startup
    SetAppsSubView(AppsSubView),
    SelectInstalledApp(Option<String>),
    SetAppsSearchQuery(String),
    SetAppsSortBy(AppSortBy),
    ToggleAppsSortDir,
    SetAppsSourceFilter(Option<String>),
    ToggleUninstallKeepData,
    ToggleUninstallRemnantsOnly,
    RequestUninstallApp,
    ToggleUninstallLeftover(usize),
    SetAllUninstallLeftovers(bool),
    ScanAppFactoryReset,
    RequestCleanFactoryResetRemnants,
    ScanForcedUninstall(PathBuf),
    RequestCleanForcedUninstallRemnants,
    SetOrphanConfidenceFilter(Option<RemnantConfidenceFilter>),
    SetOrphanKindFilter(Option<broomie_core::analyzer::RemnantKind>),
    SetOrphanSearchQuery(String),
    SetOrphanSortBy(OrphanSortBy),
    ToggleOrphanSortDir,
    ResetOrphanFilters,
    InspectOrphanEntry(String),
    ToggleOrphanEntry(String),
    SelectHighConfidenceOrphans,
    ToggleSelectAllOrphans,
    ClearOrphanSelection,
    RequestCleanOrphans,
    RequestCleanSingleOrphan(String),
    SetOutdatedManagerFilter(Option<String>),
    TogglePackagePin {
        manager: String,
        name: String,
    },
    PlanUniversalUpgrade,
    RequestApplyUniversalUpgrade {
        dry_run: bool,
    },
    ExportMachineBundle {
        out_path: Option<PathBuf>,
    },
    DiffMachineBundles {
        baseline_path: PathBuf,
    },
    SetStartupEnabled {
        id: String,
        enabled: bool,
    },
    AuditPersistence,
    TogglePersistenceHideVerifiedOs,
    LookupVirusTotalHash(String),

    // Optimize, Auto-Hygiene & Utilities
    SetOptimizeSubView(OptimizeSubView),
    SetOptCategoryFilter(Option<OptimizationCategory>),
    SetOptSeverityFilter(Option<OptimizationSeverity>),
    ToggleOptActionableOnly,
    SelectOptimization(String),
    DryRunOptimization(String),
    RequestApplyOptimization(String),
    ConfirmPendingOptimization,
    CancelPendingOptimization,
    ToggleHygieneProfileEnabled(String),
    SetHygieneProfileInterval {
        profile_name: String,
        interval_hours: u64,
    },
    SetHygieneSchedule {
        profile_name: String,
        enabled: bool,
        interval_hours: u64,
        stale_days: Option<u64>,
    },
    SetHygieneStaleDays {
        profile_name: String,
        stale_days: u64,
    },
    OpenDevCacheSweepSchedule,
    RunHygieneProfile {
        profile_name: String,
        dry_run: bool,
    },
    InstallHygieneTimer {
        profile_name: String,
        interval_hours: Option<u64>,
    },
    UninstallHygieneTimer(String),
    RefreshDoctor,
    RefreshTouchIdStatus,
    RunTouchId {
        enabled: bool,
        dry_run: bool,
    },
    SetSlimRoot(PathBuf),
    ScanUniversalApps,
    ToggleSlimCandidate(PathBuf),
    DryRunSlimSelected,
    RequestApplySlimSelected,

    // Settings & Updates
    SetThemePreview(ThemeKind),
    SetLanguagePreview(Language),
    SetDefaultScanProfile(ScanProfile),
    SetSettingsIdleDays(u64),
    AddExcludePattern(String),
    RemoveExcludePattern(usize),
    AddWhitelistDomain(String),
    RemoveWhitelistDomain(usize),
    SetRunawayCpuPercent(f32),
    SetRunawayRssMb(u64),
    SetRadarIntervalMinutes(u64),
    ToggleDaemonAutoStart,
    SetDaemonIdleTimeoutSecs(u64),
    ToggleDaemonEmbedSentinel,
    ToggleMinimizeToTray,
    SetVirusTotalApiKey(String),
    ClearVirusTotalApiKey,
    SetMinReleaseAgeDays(u32),
    TogglePreUpgradeSnapshot,
    TogglePacketBandwidthProbe,
    SetElevationPreference(ElevationPreference),
    SaveSettings,
    ResetSettingsDraft,
    RefreshPermissions,
    GrantPermission(PermissionId),
    GrantAllPermissions,
    CheckForUpdates,
    /// One-click self-update: check GitHub Releases, then open the confirm dialog if newer.
    CheckAndUpdate,
    ApplyVerifiedUpdate,
    ForceApplyUpdate,
    ConfirmForceUpdate,
    /// Relaunch into the freshly installed version (runs pending installer on Windows).
    RestartAfterUpdate,
    DismissUpdateBanner,

    // Daemon Background Jobs
    RefreshDaemonJobs,
    AttachBackgroundJob(String),
    CancelBackgroundJob(String),
    CancelRunningTask(TaskSlot),
    RequestStopDaemon,

    // Error Logs
    SetLogFilter(GuiLogFilter),
    SetLogSessionFilter(GuiLogSessionFilter),
    SelectLog(u64),
    ToggleLogRawDetail(u64),
    CloseLogDetailModal,
    ClearLogs,
    ReloadFileLogs,
    CopyBugReport,

    // Data Recovery & Disk Imaging
    SetRecoverySubTab(RecoverySubTab),
    SetRecoveryViewMode(RecoveryViewMode),
    ToggleRecoveryDryRun,
    SetRecoveryConflictPolicy(ConflictPolicy),
    RefreshRecoveryTrash,
    SetRecoveryTrashSearch(String),
    ToggleTrashItem(String),
    SelectAllTrashItems,
    ClearTrashSelection,
    SetRecoveryTrashRestoreDest(Option<PathBuf>),
    RequestUndoAuditSession(String),
    RequestRestoreSelectedTrash,
    RequestEmptyTrash,
    RefreshRecoverySnapshots,
    SelectRecoverySnapshot(String),
    BrowseSnapshotPath(PathBuf),
    NavigateSnapshotParent,
    ToggleSnapshotEntry(PathBuf),
    SetRecoverySnapshotRestoreDest(Option<PathBuf>),
    RequestRestoreSelectedSnapshot,
    RefreshRecoveryDrives,
    SelectRecoverySource(PathBuf),
    SetRecoveryScanMode(ScanMode),
    ToggleRecoveryCategory(MediaCategory),
    ClearRecoveryCategories,
    SetRecoveryAllowFailingDrive(bool),
    RequestOverrideFailingDrive,
    StartRecoveryScan,
    SubmitRecoveryScanBackgroundJob,
    CancelRecoveryScan,
    SetRecoveryCandidateSearch(String),
    SetRecoveryRecoverabilityFilter(Option<String>),
    ToggleRecoveryCandidate(u64),
    SelectAllRecoveryCandidates,
    ClearRecoveryCandidates,
    FocusRecoveryCandidate(u64),
    SetRecoveryExportDest(PathBuf),
    ToggleRecoveryAllowUnknownDest,
    RequestExportRecoveryCandidates,
    SetRecoveryImageDest(PathBuf),
    SetRecoveryImageMapPath(Option<PathBuf>),
    ToggleRecoveryImageAllowUnknownDest,
    ToggleDdrescueMode,
    SetDdrescueRetries(u32),
    SetDdrescueBlockSize(Option<String>),
    SetDdrescueSkipSize(Option<String>),
    ToggleDdrescueForce,
    StartDdrescueImage,
    SearchLostPartitions,
    ScanLostPartition {
        start_offset: u64,
        size_bytes: u64,
    },
    StartRecoveryDiskImage,
    SubmitRecoveryImageBackgroundJob,
    CancelRecoveryDiskImage,
    RefreshRecoverySessions,
    LoadRecoverySession(String),
    ResumeRecoverySession(String),
    RequestDeleteRecoverySession(String),
    StepRecoveryHexSector(i64),
    SetRecoveryHexOffset(u64),

    // v0.6.0: F12 Install Trace
    SetInstallTraceAppName(String),
    CaptureInstallBaseline {
        label: String,
    },
    DiffInstallTrace {
        app_name: String,
    },
    RefreshInstallTraces,
    RequestDeleteInstallTrace(String),
    CleanInstallTrace(String),

    // v0.6.0: F18 Opt-In CoW Recovery Vault
    RefreshVaultEntries,
    SetVaultProtectPath(PathBuf),
    RequestProtectFileInVault {
        path: PathBuf,
        watched_root: Option<PathBuf>,
    },
    RequestRestoreVaultEntry {
        entry_id: String,
        dest_override: Option<PathBuf>,
    },
    RequestPruneVaultExpired,
    ToggleVaultEnabled,
    SetVaultMaxQuotaMb(u64),
    SetVaultRetentionDays(u32),

    // v0.6.0: F19 Reference-Guided MP4/MOV Repair
    SetMp4BrokenPath(PathBuf),
    SetMp4ReferencePath(PathBuf),
    SetMp4OutputPath(PathBuf),
    RunMp4Repair {
        dry_run: bool,
    },

    // v0.6.0: F21 Analytics & Context-Aware Smart Care
    RefreshSpaceReclaimedAnalytics {
        days: i64,
    },
    EvaluateSmartCareContext,
    ToggleSmartCareScheduleEnabled,
    ToggleSmartCareDeferBattery,
    ToggleSmartCareDeferActiveAgents,
    SetSmartCareQuietHours {
        start: Option<u8>,
        end: Option<u8>,
    },
    SetSmartCareLowDiskThreshold(u8),

    // v0.6.0: F22b CleanerML / Community Rules & Package Disk Ownership Lens
    SetCleanerMlXml(String),
    ImportCleanerMlXml {
        source_label: String,
        xml: String,
    },
    SetCommunityRuleFilename(String),
    SetCommunityRuleToml(String),
    InstallCommunityRulePack {
        filename: String,
        raw_toml: String,
        dry_run: bool,
    },
    InspectPackageDiskOwnership,

    // Redesigned Shell & Navigation Controls
    SetSettingsTab(SettingsTab),
    SetMonitorSubView(MonitorSubView),
    ToggleSidebarVibrancy,
    ToggleInspector,

    // Navigation Sub-views, Inspectors, Overlays & Keyboard Shortcuts
    SetCleanerSubView(CleanerSubView),
    InspectCleanerItem(String),
    InspectDevItem(String),
    InspectRecoveryItem(RecoveryInspectorTarget),
    ToggleDevSettingsPopover,
    CloseDevSettingsPopover,
    SetDashboardChartHover(Option<usize>),
    SetLargeFilesSizeBucket(Option<usize>),
    SetMonitorChartHover {
        chart: MonitorChartKind,
        idx: Option<usize>,
    },
    DismissPostCleanImpact,
    ToggleAgentsCatalogExpanded,
    SetAgentsCatalogFilter(String),
    ToggleShortcutsModal,
    CloseShortcutsModal,
    OpenOnboarding,
    SetOnboardingStep(u8),
    CompleteOnboarding,
    SkipOnboarding,
    SetOnboardingDeletionMode(DeletionMode),
    DropFiles(Vec<PathBuf>),
    SetDragDropHover(bool),
    CopyPathToClipboard(PathBuf),
    RevealPath(PathBuf),
    KeyboardNavMove(i32),
    KeyboardNavToggle,
    KeyboardNavActivate,
    KeyboardNavBack,
    CommandPaletteMove(i32),
    CommandPaletteActivate,
}

/// Target slot for a native folder-picker dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderPickTarget {
    DiskRoot,
    ExternalVolume,
    SettingsExclude,
    SlimRoot,
    RecoveryTrashDest,
    RecoverySnapshotDest,
    RecoveryExportDest,
}

/// Target slot for a native file-picker dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePickTarget {
    RecoveryDiskImageSource,
    RecoveryDiskImageResumeMap,
    MetadataInspect,
    MachineBundleBaseline,
    VaultProtectFile,
    Mp4BrokenFile,
    Mp4ReferenceFile,
    CleanerMlXmlFile,
}

/// Risk level filter alias for clean type exports.
pub type CleanerRiskFilterValue = RiskLevel;
