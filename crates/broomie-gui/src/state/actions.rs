use std::path::PathBuf;

use broomie_core::analyzer::{
    BatchUninstallItem, DedupeAction, DiskColorMode, DiskSizeBasis, SmartSelectStrategy,
};
use broomie_core::cleaners::{KvCacheQuant, RiskLevel};
use broomie_core::monitor::{ForensicsRemediationAction, LocalLlmRuntimeKind, ReapAction};
use broomie_core::platform::CloudProvider;
use broomie_core::recovery::{
    ConflictPolicy, MdatStrategy, MediaCategory, ScanMode, VirtualRaidLayout, VirtualRaidLevel,
};
use broomie_core::script_emit::ScriptFormat;
use broomie_core::storage::TriggerRuleRecord;
use broomie_core::{
    AutoStartMode, DatasetPackKind, DeletionMode, ElevationPreference, ExplainerKind, Language,
    LlmNetworkPolicy, LlmProtocol, McpClientSelection, OnboardingPersona, OptimizationCategory,
    OptimizationSeverity, PreMutationMode, ScanProfile, ThemeKind, UpdateChannel,
};

use super::agents::{AgentsSubView, McpSetupProfileChoice};

use super::cleaner::{
    AgentStorageAgeFilter, AgentStorageSortBy, AiModelSortBy, CargoSweepOption,
    CleanerCategoryFilter, CleanerSortBy, CleanerSubView, CloudSortBy, DevCachesSubView,
    DevEcosystem, DevGroupBy, DevSortBy, DomainFilterMode, DomainSortBy, ExternalSortBy,
    GitHygieneSortBy, RiskFilter,
};
use super::disk::{
    AgeThresholdFilter, DiskSortBy, DiskSubView, DupesMode, LargeFileCategory, LargeFileSortBy,
    SpaceLensViewMode,
};
use super::logs::{GuiLogFilter, GuiLogSessionFilter};
use super::modals::CommandPaletteAction;
use super::monitor::{
    MonitorPreset, MonitorRefreshCadence, MonitorTimeWindow, ProcessQuickFilter, ProcessSort,
    ProcessViewMode, SortDirection,
};
use super::permissions::PermissionId;
use super::radar::{RadarSubView, RadarWindow};
use super::recovery::{RecoveryInspectorTarget, RecoverySubTab, RecoveryViewMode};
use super::tools::{
    AppSortBy, AppsSubView, OptimizeSubView, OrphanSortBy, RemnantConfidenceFilter,
};
use super::{
    GuiGuidedRecipe, GuiListKind, GuiNavContext, GuiSection, GuiUiMode, MonitorChartKind,
    MonitorSubView, RmaExportFormat, SettingsTab, SocketStateFilter, TaskSlot,
};
use broomie_core::monitor::MonitorExportFormat;

/// Unified action enum dispatched by all 12 views, global overlays, keyboard shortcuts, and tray.
#[derive(Debug, Clone)]
pub enum GuiAction {
    // Navigation & Shell
    Navigate(GuiSection),
    NavigateContext {
        section: GuiSection,
        context: Box<GuiNavContext>,
    },
    RunGuidedRecipe(GuiGuidedRecipe),
    OpenSettingsTab(SettingsTab),
    SetUiMode(GuiUiMode),
    ToggleUiMode,
    RefreshActiveSection,
    CancelActiveSlot,
    SetSearchQuery(String),
    ToggleCommandPalette,
    CloseCommandPalette,
    SetCommandPaletteQuery(String),
    ExecutePaletteAction(CommandPaletteAction),
    ToggleJobsDrawer,
    OpenJobsDrawer,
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
    ToggleRunningAppGroup(String),
    RunningAppsQuitSelected {
        force: bool,
    },
    RunningAppsSkipRunningAndClean,
    RunningAppsRecheck,
    RunningAppsCancel,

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
    RefreshContextMenus,
    ToggleContextMenus,

    // Cleaner & External Volume
    SetCleanerCategoryFilter(CleanerCategoryFilter),
    SetCleanerRiskFilter(RiskFilter),
    ToggleCleanerAdminOnly,
    ResetCleanerFilters,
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
    SetDevGroupBy(DevGroupBy),
    ResetDevCacheFilters,
    ToggleDevGroupCollapsed(String),
    SetAllDevGroupsExpanded(bool),
    ToggleSelectDevGroup(String),
    SetDevSortBy(DevSortBy),
    ToggleDevSortDir,
    SetAiModelSortBy(AiModelSortBy),
    ToggleAiModelSortDir,
    SetAgentStorageAgeFilter(AgentStorageAgeFilter),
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
    SetGitHygieneDryRun(bool),
    ToggleWorktreeSelection(String),
    ToggleSelectAllWorktrees,
    RequestCleanSelectedWorktrees,
    RequestCleanSingleWorktree(String),
    ToggleGitRepoSelection(PathBuf),
    ToggleSelectBloatedGitRepos,
    SetGitRepoOptimizePreset {
        repo_root: PathBuf,
        preset: broomie_core::cleaners::GitRepoOptimizePreset,
    },
    InspectGitRepo(PathBuf),
    RequestOptimizeGitRepos {
        repo_roots: Option<Vec<PathBuf>>,
        dry_run: bool,
    },
    DismissGitOptimizeSummary,
    ScanDevInfra,
    SetDockerRuntimeFilter(Option<String>),
    SelectSafeDockerItems,
    ToggleSelectAllDockerItems,
    ClearDockerSelection,
    OpenDevInfraFromDocker,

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
    SetLargeSearchQuery(String),
    SetLargeCategoryFilter(Option<LargeFileCategory>),
    SetLargeSortBy(LargeFileSortBy),
    ToggleLargeSortDir,
    ToggleLargeIncludeCloudPlaceholders,
    ResetLargeFileFilters,
    ToggleLargeHistogramCollapsed,
    SelectLargeInspectPath(Option<PathBuf>),
    ToggleSelectVisibleLargeFiles,
    SelectOldLargeFiles {
        min_age_days: u64,
    },
    ClearLargeFileSelection,
    ToggleLargeFile(PathBuf),
    RequestCleanLargeFiles,
    RequestCleanSingleLargeFile(PathBuf),
    PreviewLargeFile(PathBuf),
    SetDupesMode(DupesMode),
    ScanExactDuplicates,
    ScanHygiene,
    ToggleExactDuplicate(PathBuf),
    RequestCleanExactDuplicates,
    ToggleHygienePath(PathBuf),
    RequestCleanHygiene,
    SetMediaMaxDistance(u32),
    ToggleMediaIncludeVideo,
    ResetMediaDuplicateFilters,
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
    ToggleProcessSortDirection,
    SetProcessSortDirection(SortDirection),
    SetProcessViewMode(ProcessViewMode),
    SetProcessQuickFilter(ProcessQuickFilter),
    ToggleProcessTreeBranch(u32),
    SetHardwareSubTab(super::HardwareSubTab),
    SetNetworkSubTab(super::NetworkSubTab),
    SetAutomationSubTab(super::AutomationSubTab),
    SetProcessSparklineMetric(super::ProcessSparklineMetric),
    ToggleMonitorInspectorSection(super::MonitorInspectorSection),
    SetMonitorTimeWindow(MonitorTimeWindow),
    SetMonitorRefreshCadence(MonitorRefreshCadence),
    SelectMonitorProcess(Option<u32>),
    RequestQuitMonitorProcess {
        pid: u32,
        name: String,
        force: bool,
    },
    JumpToFileLocksmithWithProcess {
        pid: u32,
        name: String,
        path: Option<String>,
    },
    ApplyMonitorPreset(MonitorPreset),
    ExportMonitorSnapshot {
        format: MonitorExportFormat,
    },
    MonitorJumpProcessesByRam,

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
    ResetOptimizeFilters,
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
    ToggleAutoCheckUpdates,
    ResetSkippedUpdateVersion,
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
    StabilizeMacosSigning,
    CheckForUpdates,
    /// One-click self-update: check GitHub Releases, then open the confirm dialog if newer.
    CheckAndUpdate,
    ApplyVerifiedUpdate,
    /// Direct "Update Now" from the "New Version Available" modal (skips second confirmation when idle).
    ApplyVerifiedUpdateFromPopup,
    /// Downloads and verifies the staged update, then tears down and relaunches automatically.
    DownloadAndRestartUpdate,
    /// Switches the release update channel (`Stable` vs `Beta`).
    SetUpdateChannel(UpdateChannel),
    /// Dismisses a post-update rollback alert banner shown after a failed relaunch rollback.
    DismissPostUpdateRollbackBanner,
    ForceApplyUpdate,
    ConfirmForceUpdate,
    /// Relaunch into the freshly installed version (runs pending installer on Windows).
    RestartAfterUpdate,
    DismissUpdateBanner,
    RemindLaterUpdatePopup,
    SkipUpdateVersion,
    OpenUpdateReleaseUrl,
    CopyExternalUpgradeCommand,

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
    CopyAllBugReports,
    SaveDiagnosticReport,

    // Data Recovery & Disk Imaging
    SetRecoverySubTab(RecoverySubTab),
    OpenRecoveryPowerDeepScan,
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
    ToggleFilterMenu(String),
    CloseFilterMenu,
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

    // v0.11.0: Space Lens 3.0 Evolutionary Overlay, Media Dupes 2.0, Countdown & WSL Compaction
    SetSpaceLensViewMode(SpaceLensViewMode),
    SetDiskSizeBasis(DiskSizeBasis),
    SetDiskSortBy(DiskSortBy),
    ToggleDiskSortDir,
    SetDiskSelectedPath(Option<PathBuf>),
    ToggleDiskTreemapOtherExpanded,
    ToggleDiskWideTree,
    ToggleDiskUnreadableDrawer,
    ToggleDiskIncludeReadonlyMounts,
    RefreshMountedVolumes,
    SelectMountedVolume(PathBuf),
    SwitchDiskSessionCache(PathBuf),
    OpenPrivacySettings,
    RevealAppBundle,
    MillerMoveColumn(i32),
    MillerMoveRow(i32),
    SetDiskExtensionFilter(Option<String>),
    SetDiskAgeYmFilter(Option<(i32, u8)>),
    SetDiskMimeGroupFilter(Option<String>),
    ClearSpaceLensFilters,
    ExportDiskSnapshotNcdu2 {
        root: Option<PathBuf>,
        out_path: Option<PathBuf>,
    },
    InspectBtrfsCompsize(Option<PathBuf>),
    SetCustomDiskHookLabelDraft(String),
    SetCustomDiskHookTemplateDraft(String),
    SaveCustomDiskHook,
    DeleteCustomDiskHook(String),
    RunCustomDiskHook {
        hook_id: String,
        command_template: String,
        target_path: PathBuf,
    },
    SelectMediaSimilars(SmartSelectStrategy),
    SelectAllMediaNonKeep,
    ApplyMediaLearningPreference(bool),
    LoadVisibleMediaThumbnails,
    RetryVisibleMediaThumbnails,
    TickIrreversibleCountdown,
    CancelIrreversibleCountdown,
    FlushIrreversibleCountdownNow,
    CompactWslVhdx {
        prune_docker: bool,
        distros: Vec<String>,
    },

    // v0.12.0: AI Command Center 2.0, Forensics, Worktree Reflinks & System Helper
    SetAgentsSubView(AgentsSubView),
    OpenSupportedAgentsCatalog,
    CloseSupportedAgentsCatalog,
    ScanAgentUsage {
        persist_offsets: bool,
    },
    AuditMcpSecurity {
        probe_live_schemas: bool,
    },
    ToggleMcpProbeLive,
    DetectMcpClientTargets,
    SetMcpSetupProfile(McpSetupProfileChoice),
    InstallMcpClientConfigs {
        selection: McpClientSelection,
        profile: McpSetupProfileChoice,
        dry_run: bool,
        uninstall: bool,
    },
    PinMcpBaseline {
        server_id: String,
        approve: bool,
    },
    MigrateMcpSecret {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    SetSecretCelFilter(Option<String>),
    ToggleSecretVerifyLive,
    AuditSecretHygieneAdvanced,
    SampleMcpFirewall,
    RefreshAgentFlightSessions,
    CaptureAgentFlightCheckpoint(u32),
    RequestRewindAgentFlightSession {
        session_id: String,
        harness_id: String,
        checkpoint_file_count: usize,
    },
    DryRunRewindAgentFlightSession {
        session_id: String,
    },
    ToggleAgentFlightRecorderEnabled,
    ToggleMcpFirewallEnabled,
    ToggleTerminateOnFlightRewind,
    ProposeSignedCleanupPlan {
        profile: ScanProfile,
        summary: String,
    },
    VerifySignedCleanupProposal {
        uri_or_hash: String,
    },
    SetProposalUriDraft(String),
    RequestApplySignedProposal,
    DryRunSignedProposal {
        proposal_hash: String,
    },
    BuildCausalForensicsGraph {
        since_hours: i64,
    },
    RequestForensicsRemediate(ForensicsRemediationAction),
    ToggleDiskReflinkOverlay,
    RequestDeduplicateWorktreeReflinks {
        repo_root: Option<PathBuf>,
    },
    DryRunDeduplicateWorktreeReflinks {
        repo_root: Option<PathBuf>,
    },
    RefreshHelperStatus,
    ToggleHelperOptIn,
    RequestInstallHelperService,
    RequestUninstallHelperService,
    DryRunInstallHelperService,

    // v0.13.0: Ambient Tray Popover, 15s Screen Clean, Locksmith, App Aggregation, Triggers, Sleep, ProBalance, Network Time Machine, Winapp2, Explainer, Uninstaller 2.0, Hygiene, PUP, Quarantine Vault & Datasets
    ToggleTrayPopover,
    ShowTrayPopover,
    HideTrayPopover,
    ToggleTrayPopoverEnabled,
    ToggleTrayFloatingWidget,
    ToggleTrayNotifications,
    StartScreenCleanMode,
    StopScreenCleanMode {
        cancelled: bool,
    },
    KillProcessPid(u32),
    SafeRenicePid {
        pid: u32,
        nice: i8,
    },
    SetMonitorAppsView(bool),
    ToggleMonitorShowBgServices,
    SetMonitorPortFilter(String),
    RefreshAggregatedApps,
    SetFileLockInspectPath(String),
    InspectFileLocks(Vec<PathBuf>),
    ToggleTriggersModal(bool),
    RefreshTriggerRules,
    EvaluateTriggersNow,
    UpsertTriggerRule(Box<TriggerRuleRecord>),
    DeleteTriggerRule(String),
    SetTriggerDraftName(String),
    SetTriggerDraftMetric(broomie_core::monitor::TriggerMetric),
    SetTriggerDraftComparator(broomie_core::monitor::TriggerComparator),
    SetTriggerDraftThreshold(String),
    SetTriggerDraftSustainedSecs(String),
    SetTriggerDraftCooldownSecs(String),
    SetTriggerDraftActionKind(broomie_core::monitor::TriggerActionKind),
    SetTriggerDraftActionTarget(String),
    SaveTriggerRuleDraft,
    RequestSleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
    },
    WakeApp(String),
    RefreshAppSleepStates,
    ToggleProBalanceEnabled,
    SetProBalanceThreshold(f32),
    SetProBalanceSustainedSecs(u64),
    SetProBalanceTargetNice(i8),
    ToggleProBalanceFgPressure,
    RunProBalancePass {
        dry_run: bool,
    },
    SetNetworkTimeMachineWindow(i64),
    SetNetworkTimeMachineBucket(Option<usize>),
    SetNetworkTimeMachineProcessFilter(String),
    SetNetworkTimeMachineCountryFilter(String),
    RefreshNetworkTimeMachine,
    RefreshNetworkAnomalies,
    ToggleNetworkSilentMode,
    ExportNetworkPcap {
        out_path: Option<PathBuf>,
        max_packets: usize,
    },
    InspectNetworkPcap {
        path: PathBuf,
        limit: usize,
    },
    EmitCleanAuditScript {
        format: ScriptFormat,
    },
    ToggleWinapp2Panel(bool),
    SetWinapp2IniDraft(String),
    SetWinapp2Sha256Draft(String),
    RequestImportWinapp2Ini {
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
    },
    ImportWinapp2Ini {
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
        dry_run: bool,
    },
    SetWipeFreeTargetDir(PathBuf),
    SetWipeFreeMaxMb(u64),
    ToggleWipeFreeZeroFill,
    RequestWipeFreeSpace {
        dry_run: bool,
    },
    ExplainEntity {
        kind: ExplainerKind,
        identifier: String,
        detail: Option<String>,
        use_ai_fallback: bool,
    },
    AskAiForLastExplanation,
    ToggleExplainerAiOptIn,
    PickWindowTarget,
    AddToBatchUninstallQueue(Box<BatchUninstallItem>),
    RemoveFromBatchUninstallQueue(String),
    ClearBatchUninstallQueue,
    RequestRunBatchSilentUninstall {
        dry_run: bool,
    },
    SetHygieneScanRoot(PathBuf),
    ScanFilenameSanitize,
    RequestApplyFilenameSanitize {
        dry_run: bool,
    },
    ScanCorruptedVideosAndElf,
    ScanPupThreats,
    RequestQuarantineFile {
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
    },
    RefreshQuarantineEntries,
    RequestRestoreQuarantinedFile {
        entry_id: String,
        original_path: PathBuf,
        dest_override: Option<PathBuf>,
        size_bytes: u64,
        dry_run: bool,
    },
    RequestPurgeQuarantinedFile {
        entry_id: String,
        size_bytes: u64,
    },
    VerifyMachineBundle {
        baseline_path: PathBuf,
    },
    RefreshDatasetStatuses,
    SetDatasetSelectedKind(DatasetPackKind),
    SetDatasetLocalPathDraft(String),
    SetDatasetUrlDraft(String),
    SetDatasetSha256Draft(String),
    InstallSelectedDatasetPack,
    SyncCatalogDatasetPack(DatasetPackKind),

    // v0.14.0 Recovery Stage A: ddrescue domain mapfile, fill-mode, bad-sector impact & thermal pause
    ToggleDdrescueDomainMapfile,
    SetDdrescueDomainMapfilePath(Option<PathBuf>),
    ToggleDdrescueAllocatedDomainFromFs,
    GenerateDdrescueDomainMapfile,
    SetDdrescueFillModeMarker(String),
    RequestApplyDdrescueFillMode {
        dry_run: bool,
    },
    AnalyzeDdrescueBadSectorImpact,
    SetDdrescueThermalPauseCelsius(Option<i32>),
    SetDdrescueThermalResumeCelsius(Option<i32>),

    // v0.14.0 Emergency Pre-Failure Evacuation Wizard
    ToggleEvacuationWizard(bool),
    SetEvacuationDestDir(Option<PathBuf>),
    ToggleEvacuationItem(usize),
    ToggleEvacuationDiskImageFallback,
    PlanEmergencyEvacuation,
    RequestExecuteEmergencyEvacuation {
        dry_run: bool,
    },

    // v0.14.0 Recovery Stage B/C: Streaming Untrunc, ACR, MACB, Keywords, NSRL, Rules, Unlock & RAID
    SetMp4MdatStrategy(MdatStrategy),
    RunMp4RepairStreaming {
        dry_run: bool,
    },
    SetAcrOutputDir(Option<PathBuf>),
    ToggleAcrIncludeLrvProxy,
    StitchCameraVideoAcr {
        dry_run: bool,
    },
    SetMacbClusterWindowSecs(i64),
    BuildRecoveryMacbTimeline,
    ExportMacbTimelineCsv(PathBuf),
    SetKeywordSearchQuery(String),
    ToggleKeywordSearchRegex,
    ToggleKeywordSearchFreeMap,
    SearchUnallocatedKeywords,
    ToggleNsrlSkipKnownGood,
    ReloadExternalCarvingRules,
    SetUnlockPassphraseDraft(String),
    ToggleUnlockUseRecoveryKey,
    UnlockEncryptedVolume,
    CloseUnlockedVolume,
    SetRaidLevel(VirtualRaidLevel),
    SetRaidLayout(VirtualRaidLayout),
    SetRaidChunkSizeBytes(u64),
    SetRaidMemberNewDraft(String),
    AddRaidMemberPath(Option<PathBuf>),
    ToggleRaidMemberMissingSlot(usize),
    RemoveRaidMemberSlot(usize),
    ScanVirtualRaid {
        run_scan: bool,
    },

    // v0.14.0 Snapper Diff & Rollback
    SetSnapperConfigName(String),
    SetSnapperPreIdDraft(String),
    SetSnapperPostIdDraft(String),
    DiffSnapperSnapshots,
    RequestRollbackSnapperSnapshot {
        config_name: String,
        snapshot_id: u64,
        dry_run: bool,
    },

    // v0.14.0 Disk, SMART Story/Benchmark, RMA, SSH Remote, ECMP & Prometheus
    SetRemoteSshUri(String),
    ScanRemoteDiskSsh,
    ProbeSmartStoryAndBenchmark {
        run_benchmark: bool,
        benchmark_dir: Option<PathBuf>,
    },
    SetRmaExportFormat(RmaExportFormat),
    ExportRmaDiagnosticBundle {
        out_path: PathBuf,
    },
    SetEcmpTargetHost(String),
    RunEcmpTraceroute,
    SetPrometheusBindDraft(String),
    ApplyPrometheusBindSetting,
    RenderPrometheusMetrics,
    SetRemoteUpgradeHostsDraft(String),
    PlanRemoteUpgrade,
    ApplyRemoteUpgrade {
        dry_run: bool,
    },

    // External BYOK LLM Settings (M3 Wave 3C)
    SelectLlmProfile(String),
    AddLlmPresetProfile(String),
    DeleteLlmProfile(String),
    SetLlmProfileProtocol {
        id: String,
        protocol: LlmProtocol,
    },
    SetLlmProfileBaseUrlDraft(String),
    ApplyLlmProfileBaseUrl,
    SetLlmProfileModelDraft(String),
    ApplyLlmProfileModel,
    PickLlmFetchedModel(String),
    SetLlmProfileNetworkPolicy {
        id: String,
        policy: LlmNetworkPolicy,
    },
    ToggleLlmProfileZeroRetention(String),
    SetLlmApiKeyDraft(String),
    SaveLlmProfileApiKey,
    ClearLlmProfileApiKey,
    FetchLlmProfileModels,
    TestLlmProfileConnection,

    // Track A/B Smart Surface-Fit (M3 Wave 3C)
    SetPreMutationMode(PreMutationMode),
    VerifyAuditChain,
    RollbackPreMutationSnapshot {
        snapshot_id: String,
    },
    RefreshBackupAudit,
    AssessAiModelsVramFit,
    SetVramAdvisorContext(u64),
    SetVramAdvisorKvQuant(KvCacheQuant),
    SetVramAdvisorParallel(u64),
    InspectLiveLocalLlms,
    UnloadLocalLlmModel {
        runtime: LocalLlmRuntimeKind,
        model_name: String,
    },
    DedupeAllAiModelWeights,
    EvaluateAgentQuotas,
    RefreshAgentIngestSessions,

    // Track C & D Smart Surface-Fit (M4 Wave 4C)
    ForecastDiskExhaustion,
    InspectStoragePools,
    InspectNixGcRoots,
    RunFleetStatus,
    RunFleetProposals,
    SetFleetTagFilter(String),

    // Track E UI Polish (M5 Wave 5A)
    SetUiFontScale(f32),
    StepUiFontScale(i32),
    ResetUiFontScale,
    SetUiReducedMotion(bool),
    ToggleUiReducedMotion,
    ExportViewSnapshot {
        view: SnapshotViewKind,
        format: SnapshotExportFormat,
    },

    // Policy Envelopes (M5 Wave 5B)
    InspectPolicyEnvelopes,
    EvaluatePolicyEnvelopeDryRun {
        envelope_id: String,
    },
    RevokePolicyEnvelope {
        envelope_id: String,
    },

    // Monitor Phase 3 (OTLP, Alert Sinks, Live Wi-Fi / LAN Context)
    PushOtlpMetricsNow,
    TestAlertSinksNow,
    SampleNetworkContext,

    // Monitor Phase 4 (Dev Ports, Sleep Blockers, Pinned PIDs, Socket Inspector, Boot CSV)
    TogglePinMonitorProcess {
        pid: u32,
        name: String,
    },
    ToggleProcessPinnedOnly,
    RefreshSleepBlockers,
    RefreshSocketInspection,
    SetSocketStateFilter(SocketStateFilter),
    SetDevPortsFilter(String),
    JumpToProcessPortFilter(u16),
    ExportBootProfileCsv,

    // M2 UX/IA: Onboarding Persona & GUI Parity (Policy-as-Code, Fleet Import, Community Rule Pack)
    SetOnboardingPersona(OnboardingPersona),
    SetPolicyCodePath(String),
    ValidatePolicyCode,
    DiffPolicyCode,
    SetPolicyEnvelopeIdDraft(String),
    SetPolicyEnvelopeCategoriesDraft(String),
    SetPolicyEnvelopeMaxMbDraft(String),
    SetPolicyEnvelopeDaysDraft(String),
    TogglePolicyEnvelopeRequireSnapshot,
    SignPolicyEnvelopeDraft,
    ImportFleetTargetsSsh,
    ImportFleetTargetsTailscale,
    SetCommunityRulePackSource(String),
    SetCommunityRulePackPubkey(String),
    SyncCommunityRulePack {
        dry_run: bool,
    },
}

impl GuiAction {
    /// Convenience constructor for contextual cross-module deep-link navigation.
    #[must_use]
    pub fn navigate_with_context(section: GuiSection, context: GuiNavContext) -> Self {
        Self::NavigateContext {
            section,
            context: Box::new(context),
        }
    }
}

/// View surface supported by SVG & PNG snapshot export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotViewKind {
    Dashboard,
    Monitor,
    SpaceLens,
}

/// Output image format for GUI view snapshot export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportFormat {
    Svg,
    Png,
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
    HygieneRoot,
    WipeFreeDir,
    RecoveryAcrOutputDir,
    EmergencyEvacuationDest,
    SsdBenchmarkDir,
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
    Winapp2IniFile,
    DatasetLocalPackFile,
    NetworkPcapInspectFile,
    MachineBundleVerifyFile,
    RecoveryDomainMapfile,
    ExternalCarvingRulesToml,
    VirtualRaidMemberFile,
    RmaBundleSaveFile,
    MacbCsvSaveFile,
}

/// Risk level filter alias for clean type exports.
pub type CleanerRiskFilterValue = RiskLevel;
