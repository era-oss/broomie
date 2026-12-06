use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, BasketItem, BrokenFilesReport, BrowserExtensionInfo, ConfigReference, DedupeAction,
    DiskSnapshotDiff, DiskTreeNode, DuplicateReport, HiddenSpaceInsight, HygieneScanReport,
    InstalledApp, LargeFileEntry, LargeOldFilter, MachineBundle, MachineBundleDiff,
    MediaDuplicateReport, OrphanedAppEntry, OutdatedReport, StartupEntry, UpgradePlan,
    UpgradePolicy, VolumeSpaceBreakdown, ZeroLossDedupeReport,
};
use broomie_cleaners::{CleanItem, CloudStorageSummary, DomainStorageEntry, ScanFilter};
use broomie_monitor::{
    AgentTreeSnapshot, BootProfileReport, DeepSensorsSnapshot, HardwareHealthSnapshot, JunkReport,
    ProcessBandwidthSnapshot, ProcessSocketSummary, ReapAction, ReapReport, ResourceSnapshot,
    SentinelStatus, SmartPredictiveReport, SmartTrendDelta, TimerStatus,
};
use broomie_platform::{ElevationCredential, PlatformProfile, StandardPaths};
use broomie_recovery::{
    AuditUndoSession, ConflictPolicy, DdrescueOptions, DdrescueProgress, DdrescueSummary,
    DestinationCheck, DiskImageProgress, DiskImageSummary, DriveEntry, DriveInspection,
    EmptyTrashSummary, Extent, LostPartitionReport, MediaCategory, PreviewPayload,
    RecoveryCandidate, RecoveryExportSummary, RecoveryScanConfig, RecoveryScanProgress,
    RecoveryScanSummary, ScanMode, SnapshotEntry, SnapshotInfo, TrashItem, TrashPermissionNotice,
    VirtualTreeNode,
};
use broomie_storage::{AuditRecord, DiskSnapshotSummary, SentinelEventRecord};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, AutoStartStatus};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::daemon::DaemonEndpoint;
use crate::daemon::protocol::{BackgroundJobInfo, DaemonStatusInfo};
use crate::diagnostics::DiagnosticEntry;
use crate::error::BroomieError;
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
use crate::plan::CleanupPlan;
use crate::slim::{SlimCandidate, SlimExecutionOutcome};
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};
use crate::touchid::TouchIdStatus;
use crate::update::{UpdateApplyResult, UpdateCheckResult, UpdatePackage};
use crate::update_install::UpdateProgress;
use crate::upgrade::UniversalUpgradeApplyResult;

/// Summary emitted after a cleaner scan completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub profile: ScanProfile,
    pub items: Vec<CleanItem>,
    pub total_bytes: u64,
    pub selected_bytes: u64,
    pub duration_ms: u64,
}

/// Per-item execution result produced by [`crate::SafetyGuard::execute_clean`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanItemOutcome {
    pub item_id: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub outcome: String,
    pub error: Option<String>,
}

/// Summary emitted after a clean batch completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanSummary {
    pub session_id: String,
    pub mode: DeletionMode,
    pub freed_bytes: u64,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub outcomes: Vec<CleanItemOutcome>,
}

/// Summary DTO for a persisted recovery scan/imaging session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySessionSummary {
    pub id: String,
    pub source_path: String,
    pub source_kind: String,
    pub filesystem: String,
    pub scan_mode: String,
    pub tier_mask: u32,
    pub total_bytes: u64,
    pub scanned_bytes: u64,
    pub status: String,
    pub bad_ranges: Vec<Extent>,
    pub candidate_count: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Aggregated developer infrastructure inventory (Xcode, Android/Gradle, Toolchains, Containers, VM disks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevInfraInventory {
    pub xcode: broomie_cleaners::XcodeInventory,
    pub android_gradle: broomie_cleaners::AndroidGradleInventory,
    pub toolchains: broomie_cleaners::ToolchainInventory,
    pub containers: broomie_cleaners::ContainerInventory,
    pub vm_disks: broomie_cleaners::VmDiskInventory,
}

/// Opt-in VirusTotal v3 SHA-256 file reputation verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirusTotalHashVerdict {
    pub sha256: String,
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub permalink: String,
    pub detail: String,
}

/// Commands dispatched by UI/CLI/MCP frontends to a [`CoreBackend`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CoreCommand {
    DetectPlatform,
    ScanCleaners {
        profile: ScanProfile,
        filter: Option<ScanFilter>,
        idle_days_override: Option<u64>,
        include_recent_projects: bool,
        #[serde(default)]
        sweep_days: Option<u64>,
    },
    CleanItems {
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
    },
    CleanItemsElevated {
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        #[serde(skip)]
        credential: ElevationCredential,
    },
    RecordElevatedAudit {
        item: Box<CleanItem>,
        outcome: String,
        error: Option<String>,
    },
    SampleResources,
    ScanAgents,
    ReapAgents {
        action: ReapAction,
        dry_run: bool,
    },
    ScanDisk {
        root: PathBuf,
        max_depth: Option<usize>,
    },
    ListHiddenSpaceInsights,
    RunHiddenSpaceInsightCleanup {
        insight_id: String,
        action: HiddenSpaceInsightAction,
    },
    FindLargeOld {
        root: PathBuf,
        filter: LargeOldFilter,
    },
    FindDuplicates {
        root: PathBuf,
        min_size_bytes: u64,
        include_empty_broken: bool,
    },
    FindMediaDuplicates {
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
    },
    ScanBrokenFiles {
        root: PathBuf,
        check_bad_extensions: bool,
    },
    ListSentinelEvents {
        limit: usize,
    },
    SentinelStatus,
    InstallSentinelService,
    UninstallSentinelService,
    TakeJunkSnapshot,
    GenerateJunkReport {
        since_hours: i64,
    },
    InstallRadarTimer {
        interval_minutes: u64,
    },
    UninstallRadarTimer,
    ListAuditLogs {
        limit: usize,
    },
    ListDiagnosticLogs {
        limit: usize,
    },
    ClearDiagnosticLogs {
        #[serde(default)]
        cleared_after: Option<DateTime<Utc>>,
    },
    ListStartup,
    SetStartupEnabled {
        entry: StartupEntry,
        enabled: bool,
    },
    GetAutoStartStatus,
    SetAutoStart {
        enabled: bool,
        mode: AutoStartMode,
    },
    ListInstalledApps,
    FindAppRemnants {
        app_filter: Option<String>,
    },
    ScanAppLeftovers {
        app_identifier: String,
    },
    UninstallApp {
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        #[serde(default)]
        keep_data: bool,
        #[serde(default)]
        selected_remnant_paths: Option<Vec<PathBuf>>,
    },
    ScanOrphanedAppData,
    ScanOutdatedPackages,
    SampleHardwareHealth,
    SampleProcessNetwork {
        top: usize,
    },
    ScanOptimizations,
    ApplyOptimization {
        recommendation: Box<OptimizationRecommendation>,
        dry_run: bool,
        #[serde(skip)]
        credential: ElevationCredential,
    },
    RunSmartCareScan,
    ApplySmartCareSafe {
        items: Vec<CleanItem>,
        dry_run: bool,
    },
    RunHygieneProfile {
        profile_name: String,
        dry_run: bool,
    },
    RadarTimerStatus,
    AcknowledgeSentinelEvent {
        id: i64,
    },
    HygieneTimerStatus {
        profile_name: String,
    },
    InstallHygieneTimer {
        profile_name: String,
        interval_hours: Option<u64>,
    },
    UninstallHygieneTimer {
        profile_name: String,
    },
    SetHygieneSchedule {
        profile_name: String,
        enabled: bool,
        interval_hours: u64,
        #[serde(default)]
        stale_days: Option<u64>,
    },
    ScanExternalVolume {
        root: PathBuf,
    },
    CheckUpdate {
        repo: String,
        target_package: UpdatePackage,
        #[serde(default)]
        force: bool,
        /// Optional client binary version (e.g. `broomie-gui` vs `broomie-daemon` skew).
        /// When omitted, the backend falls back to its own `CARGO_PKG_VERSION`.
        #[serde(default)]
        current_version: Option<String>,
    },
    ApplyUpdate {
        repo: String,
        target_package: UpdatePackage,
        #[serde(default)]
        force: bool,
    },
    GetTouchIdStatus,
    SetTouchId {
        enabled: bool,
        dry_run: bool,
        #[serde(skip)]
        credential: ElevationCredential,
    },
    ScanUniversalApps {
        root: Option<PathBuf>,
    },
    SlimUniversalApps {
        paths: Vec<PathBuf>,
        dry_run: bool,
        #[serde(skip)]
        credential: ElevationCredential,
    },
    ScanTrashAndAuditUndo,
    RestoreTrashItems {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    EmptyTrash {
        dry_run: bool,
    },
    ListSnapshots,
    BrowseSnapshotDir {
        snapshot_id: String,
        rel_path: PathBuf,
    },
    RestoreSnapshotItems {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    ListRecoveryDrives,
    InspectRecoverySource {
        source_path: PathBuf,
    },
    ReadRecoverySourceHex {
        source_path: PathBuf,
        offset: u64,
        length: usize,
    },
    CheckRecoveryDestination {
        source_path: PathBuf,
        dest_dir: PathBuf,
    },
    StartRecoveryScan {
        source_path: PathBuf,
        mode: ScanMode,
        categories: Vec<MediaCategory>,
        resume_session_id: Option<String>,
        #[serde(default)]
        allow_failing_drive: bool,
    },
    CreateDiskImage {
        source_path: PathBuf,
        dest_img_path: PathBuf,
        resume_map_path: Option<PathBuf>,
        allow_unknown_destination: bool,
    },
    PreviewRecoveryCandidate {
        session_id: String,
        candidate_id: u64,
    },
    ExportRecoveryCandidates {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        allow_unknown_destination: bool,
        dry_run: bool,
    },
    ListRecoverySessions {
        limit: usize,
    },
    LoadRecoverySession {
        session_id: String,
        category: Option<MediaCategory>,
        recoverability: Option<String>,
        search: Option<String>,
        limit: usize,
        offset: usize,
    },
    DeleteRecoverySession {
        session_id: String,
    },
    SaveConfig(BroomieConfig),
    // v0.3.0 commands
    ScanCloudStorage,
    DeduplicateGroupZeroLoss {
        keep: PathBuf,
        targets: Vec<PathBuf>,
        action: DedupeAction,
        dry_run: bool,
    },
    SaveDiskSnapshot {
        root: PathBuf,
        label: Option<String>,
        max_depth: Option<usize>,
    },
    ListDiskSnapshots {
        root: Option<PathBuf>,
        limit: usize,
    },
    DiffDiskSnapshots {
        before_id: String,
        after_id: Option<String>,
        root: Option<PathBuf>,
        max_entries: usize,
    },
    DeleteDiskSnapshot {
        id: String,
    },
    ExportDiskSnapshotNcdu {
        snapshot_id: Option<String>,
        root: Option<PathBuf>,
        out_path: PathBuf,
    },
    ScanAppFactoryReset {
        app: Box<InstalledApp>,
    },
    ScanForcedUninstall {
        target: PathBuf,
    },
    BuildSentinelLeftoverItems {
        event_id: i64,
    },
    InspectBrowserDomainStorage,
    ListBrowserExtensions,
    SamplePredictiveSmart,
    // v0.4.0 commands
    GenerateCleanupPlan {
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        filter: Option<ScanFilter>,
    },
    ScanAiModels,
    ScanAgentStorage,
    ScanGitHygiene {
        roots: Vec<PathBuf>,
    },
    OptimizeGitRepos {
        targets: Vec<broomie_cleaners::GitRepoOptimizeRequest>,
        dry_run: bool,
    },
    ScanDevInfra,
    AuditPersistence {
        hide_verified_os: bool,
    },
    LookupVirusTotalHash {
        sha256: String,
    },
    InspectFileMetadata {
        path: PathBuf,
    },
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    ScanOsTraces,
    AuditSecretHygiene {
        max_files: usize,
    },
    FixSshKeyPermissions {
        path: PathBuf,
        dry_run: bool,
    },
    AuditPrivacyPermissions,
    ProbeVolumeSanitization {
        path: PathBuf,
    },
    // v0.5.0 commands
    InspectVolumeSpaceBreakdown {
        root: PathBuf,
        scanned_bytes: u64,
        cloud_apparent_bytes: u64,
    },
    InspectCollectorBasketRisks {
        items: Vec<BasketItem>,
    },
    CleanCollectorBasket {
        items: Vec<BasketItem>,
        mode: DeletionMode,
        #[serde(default)]
        allow_nested_project_markers: bool,
    },
    PlanUniversalUpgrade {
        policy_override: Option<UpgradePolicy>,
    },
    ApplyUniversalUpgrade {
        plan: Box<UpgradePlan>,
        dry_run: bool,
    },
    ExportMachineBundle {
        out_path: Option<PathBuf>,
    },
    DiffMachineBundles {
        baseline_path: PathBuf,
    },
    CreateDdrescueImage {
        source_path: PathBuf,
        image_path: PathBuf,
        mapfile_path: PathBuf,
        options: DdrescueOptions,
    },
    SearchLostPartitions {
        source_path: PathBuf,
    },
    ScanLostPartition {
        source_path: PathBuf,
        partition_offset: u64,
        partition_length: u64,
        config: Box<RecoveryScanConfig>,
    },
    SampleProcessBandwidth {
        enable_packet_probe: Option<bool>,
    },
    SampleDeepSensors,
    ProfileBootTime,
    // v0.6.0 commands
    CaptureInstallBaseline {
        label: String,
        roots: Option<Vec<PathBuf>>,
    },
    DiffAndSaveInstallTrace {
        app_name: String,
        before: Box<broomie_analyzer::InstallSnapshot>,
    },
    ListInstallTraces {
        limit: usize,
    },
    DeleteInstallTrace {
        id: String,
    },
    ProtectFileInVault {
        path: PathBuf,
        watched_root: Option<PathBuf>,
    },
    ListVaultEntries {
        limit: usize,
    },
    RestoreVaultEntry {
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    PruneVaultExpired,
    RepairMp4WithReference {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
        dry_run: bool,
    },
    GetSpaceReclaimedAnalytics {
        days: i64,
    },
    EvaluateSmartCareContext {
        policy_override: Option<broomie_monitor::SmartCareSchedulePolicy>,
    },
    ImportCleanerMlXml {
        source_label: String,
        xml: String,
    },
    InstallCommunityRulePack {
        filename: String,
        raw_toml: String,
        dry_run: bool,
    },
    InspectPackageDiskOwnership {
        root: PathBuf,
        max_files: usize,
    },
    InspectActiveCleanBlockers {
        items: Vec<CleanItem>,
    },
    QuitBlockingProcesses {
        targets: Vec<crate::process_quit::QuitProcessTarget>,
        force: bool,
    },
}

impl CoreCommand {
    /// Returns `(module, feature_action)` describing which subsystem and user feature
    /// initiated this command, used to enrich error logs and Markdown diagnostic reports.
    pub fn feature_context(&self) -> (&'static str, &'static str) {
        match self {
            Self::DetectPlatform => ("broomie_platform::detect", "Platform -> DetectPlatform"),
            Self::ScanCleaners { .. } => {
                ("broomie_cleaners", "Cleaner / Dev Caches -> ScanCleaners")
            }
            Self::CleanItems { .. } => ("broomie_core::safety", "Cleaner -> CleanItems"),
            Self::CleanItemsElevated { .. } => {
                ("broomie_core::safety", "Cleaner -> CleanItemsElevated")
            }
            Self::RecordElevatedAudit { .. } => {
                ("broomie_storage::audit", "Audit -> RecordElevatedAudit")
            }
            Self::SampleResources => ("broomie_monitor::resources", "Monitor -> SampleResources"),
            Self::ScanAgents => ("broomie_monitor::agents", "Coding Agents -> ScanAgents"),
            Self::ReapAgents { .. } => ("broomie_monitor::agents", "Coding Agents -> ReapAgents"),
            Self::ScanDisk { .. } => (
                "broomie_analyzer::disk_tree",
                "Disk / Space Lens -> ScanDisk",
            ),
            Self::ListHiddenSpaceInsights => (
                "broomie_analyzer::disk_tree",
                "Disk / Space Lens -> ListHiddenSpaceInsights",
            ),
            Self::RunHiddenSpaceInsightCleanup { .. } => (
                "broomie_core::hidden_insights",
                "Disk / Space Lens -> RunHiddenSpaceInsightCleanup",
            ),
            Self::FindLargeOld { .. } => ("broomie_analyzer::disk_tree", "Disk -> FindLargeOld"),
            Self::FindDuplicates { .. } => {
                ("broomie_analyzer::duplicates", "Disk -> FindDuplicates")
            }
            Self::FindMediaDuplicates { .. } => (
                "broomie_analyzer::media_dedupe",
                "Disk -> FindMediaDuplicates",
            ),
            Self::ScanBrokenFiles { .. } => {
                ("broomie_analyzer::hygiene_deep", "Disk -> ScanBrokenFiles")
            }
            Self::ListSentinelEvents { .. } => (
                "broomie_storage::sentinel",
                "Sentinel -> ListSentinelEvents",
            ),
            Self::SentinelStatus => ("broomie_monitor::sentinel", "Sentinel -> SentinelStatus"),
            Self::InstallSentinelService => (
                "broomie_monitor::sentinel",
                "Sentinel -> InstallSentinelService",
            ),
            Self::UninstallSentinelService => (
                "broomie_monitor::sentinel",
                "Sentinel -> UninstallSentinelService",
            ),
            Self::TakeJunkSnapshot => (
                "broomie_monitor::junk_radar",
                "Junk Radar -> TakeJunkSnapshot",
            ),
            Self::GenerateJunkReport { .. } => (
                "broomie_monitor::junk_radar",
                "Junk Radar -> GenerateJunkReport",
            ),
            Self::InstallRadarTimer { .. } => (
                "broomie_monitor::junk_radar",
                "Junk Radar -> InstallRadarTimer",
            ),
            Self::UninstallRadarTimer => (
                "broomie_monitor::junk_radar",
                "Junk Radar -> UninstallRadarTimer",
            ),
            Self::ListAuditLogs { .. } => ("broomie_storage::audit", "Logs -> ListAuditLogs"),
            Self::ListDiagnosticLogs { .. } => (
                "broomie_core::diagnostics",
                "Error Logs -> ListDiagnosticLogs",
            ),
            Self::ClearDiagnosticLogs { .. } => (
                "broomie_core::diagnostics",
                "Error Logs -> ClearDiagnosticLogs",
            ),
            Self::ListStartup => ("broomie_analyzer::startup", "Apps & Startup -> ListStartup"),
            Self::SetStartupEnabled { .. } => (
                "broomie_analyzer::startup",
                "Apps & Startup -> SetStartupEnabled",
            ),
            Self::GetAutoStartStatus => {
                ("broomie_core::autostart", "Settings -> GetAutoStartStatus")
            }
            Self::SetAutoStart { .. } => ("broomie_core::autostart", "Settings -> SetAutoStart"),
            Self::ListInstalledApps => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Uninstaller -> ListInstalledApps",
            ),
            Self::FindAppRemnants { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Uninstaller -> FindAppRemnants",
            ),
            Self::ScanAppLeftovers { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Uninstaller -> ScanAppLeftovers",
            ),
            Self::UninstallApp { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Uninstaller -> UninstallApp",
            ),
            Self::ScanOrphanedAppData => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Orphans -> ScanOrphanedAppData",
            ),
            Self::ScanOutdatedPackages => (
                "broomie_analyzer::outdated",
                "Apps & Startup / Outdated -> ScanOutdatedPackages",
            ),
            Self::SampleHardwareHealth => (
                "broomie_monitor::hardware",
                "Monitor -> SampleHardwareHealth",
            ),
            Self::SampleProcessNetwork { .. } => (
                "broomie_monitor::network",
                "Monitor -> SampleProcessNetwork",
            ),
            Self::ScanOptimizations => ("broomie_core::optimizer", "Optimize -> ScanOptimizations"),
            Self::ApplyOptimization { .. } => {
                ("broomie_core::optimizer", "Optimize -> ApplyOptimization")
            }
            Self::RunSmartCareScan => {
                ("broomie_core::smart_care", "Smart Care -> RunSmartCareScan")
            }
            Self::ApplySmartCareSafe { .. } => (
                "broomie_core::smart_care",
                "Smart Care -> ApplySmartCareSafe",
            ),
            Self::RunHygieneProfile { .. } => {
                ("broomie_core::hygiene", "Auto-Hygiene -> RunHygieneProfile")
            }
            Self::RadarTimerStatus => (
                "broomie_monitor::junk_radar",
                "Junk Radar -> RadarTimerStatus",
            ),
            Self::AcknowledgeSentinelEvent { .. } => (
                "broomie_storage::sentinel",
                "Sentinel -> AcknowledgeSentinelEvent",
            ),
            Self::HygieneTimerStatus { .. } => (
                "broomie_core::hygiene",
                "Auto-Hygiene -> HygieneTimerStatus",
            ),
            Self::InstallHygieneTimer { .. } => (
                "broomie_core::hygiene",
                "Auto-Hygiene -> InstallHygieneTimer",
            ),
            Self::UninstallHygieneTimer { .. } => (
                "broomie_core::hygiene",
                "Auto-Hygiene -> UninstallHygieneTimer",
            ),
            Self::SetHygieneSchedule { .. } => (
                "broomie_core::hygiene",
                "Auto-Hygiene -> SetHygieneSchedule",
            ),
            Self::ScanExternalVolume { .. } => (
                "broomie_cleaners::system::external",
                "Cleaner / External Volume -> ScanExternalVolume",
            ),
            Self::CheckUpdate { .. } => ("broomie_core::update", "Update -> CheckUpdate"),
            Self::ApplyUpdate { .. } => ("broomie_core::update", "Update -> ApplyUpdate"),
            Self::GetTouchIdStatus => ("broomie_core::touchid", "Utilities -> GetTouchIdStatus"),
            Self::SetTouchId { .. } => ("broomie_core::touchid", "Utilities -> SetTouchId"),
            Self::ScanUniversalApps { .. } => (
                "broomie_core::slim",
                "Utilities / App Slimmer -> ScanUniversalApps",
            ),
            Self::SlimUniversalApps { .. } => (
                "broomie_core::slim",
                "Utilities / App Slimmer -> SlimUniversalApps",
            ),
            Self::ScanTrashAndAuditUndo => (
                "broomie_recovery::trash_undo",
                "Recovery / Trash & Undo -> ScanTrashAndAuditUndo",
            ),
            Self::RestoreTrashItems { .. } => (
                "broomie_recovery::trash_undo",
                "Recovery / Trash & Undo -> RestoreTrashItems",
            ),
            Self::EmptyTrash { .. } => (
                "broomie_recovery::trash_undo",
                "Recovery / Trash & Undo -> EmptyTrash",
            ),
            Self::ListSnapshots => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> ListSnapshots",
            ),
            Self::BrowseSnapshotDir { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> BrowseSnapshotDir",
            ),
            Self::RestoreSnapshotItems { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> RestoreSnapshotItems",
            ),
            Self::ListRecoveryDrives => (
                "broomie_recovery::drives",
                "Recovery / Drives -> ListRecoveryDrives",
            ),
            Self::InspectRecoverySource { .. } => (
                "broomie_recovery::drives",
                "Recovery / Drives -> InspectRecoverySource",
            ),
            Self::ReadRecoverySourceHex { .. } => (
                "broomie_recovery::drives",
                "Recovery / Hex Viewer -> ReadRecoverySourceHex",
            ),
            Self::CheckRecoveryDestination { .. } => (
                "broomie_recovery::drives",
                "Recovery -> CheckRecoveryDestination",
            ),
            Self::StartRecoveryScan { .. } => (
                "broomie_recovery::scan",
                "Recovery / Deep Scan -> StartRecoveryScan",
            ),
            Self::CreateDiskImage { .. } => (
                "broomie_recovery::io_engine",
                "Recovery / Disk Imaging -> CreateDiskImage",
            ),
            Self::PreviewRecoveryCandidate { .. } => (
                "broomie_recovery::preview",
                "Recovery / Preview -> PreviewRecoveryCandidate",
            ),
            Self::ExportRecoveryCandidates { .. } => (
                "broomie_recovery::carver",
                "Recovery / Export -> ExportRecoveryCandidates",
            ),
            Self::ListRecoverySessions { .. } => (
                "broomie_storage::recovery",
                "Recovery / Sessions -> ListRecoverySessions",
            ),
            Self::LoadRecoverySession { .. } => (
                "broomie_storage::recovery",
                "Recovery / Sessions -> LoadRecoverySession",
            ),
            Self::DeleteRecoverySession { .. } => (
                "broomie_storage::recovery",
                "Recovery / Sessions -> DeleteRecoverySession",
            ),
            Self::SaveConfig(_) => ("broomie_core::config", "Settings -> SaveConfig"),
            Self::ScanCloudStorage => (
                "broomie_cleaners::cloud",
                "Disk / Cloud Storage -> ScanCloudStorage",
            ),
            Self::DeduplicateGroupZeroLoss { .. } => (
                "broomie_analyzer::reflink",
                "Disk / Dedupe -> DeduplicateGroupZeroLoss",
            ),
            Self::SaveDiskSnapshot { .. } => (
                "broomie_analyzer::disk_snapshot",
                "Disk / Snapshots -> SaveDiskSnapshot",
            ),
            Self::ListDiskSnapshots { .. } => (
                "broomie_storage::disk_snapshot",
                "Disk / Snapshots -> ListDiskSnapshots",
            ),
            Self::DiffDiskSnapshots { .. } => (
                "broomie_analyzer::disk_snapshot",
                "Disk / Snapshots -> DiffDiskSnapshots",
            ),
            Self::DeleteDiskSnapshot { .. } => (
                "broomie_storage::disk_snapshot",
                "Disk / Snapshots -> DeleteDiskSnapshot",
            ),
            Self::ExportDiskSnapshotNcdu { .. } => (
                "broomie_analyzer::disk_snapshot",
                "Disk / Snapshots -> ExportDiskSnapshotNcdu",
            ),
            Self::ScanAppFactoryReset { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Factory Reset -> ScanAppFactoryReset",
            ),
            Self::ScanForcedUninstall { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps & Startup / Forced Uninstall -> ScanForcedUninstall",
            ),
            Self::BuildSentinelLeftoverItems { .. } => (
                "broomie_core::sentinel",
                "Sentinel -> BuildSentinelLeftoverItems",
            ),
            Self::InspectBrowserDomainStorage => (
                "broomie_cleaners::privacy",
                "Privacy -> InspectBrowserDomainStorage",
            ),
            Self::ListBrowserExtensions => (
                "broomie_analyzer::browser_extensions",
                "Apps & Startup / Extensions -> ListBrowserExtensions",
            ),
            Self::SamplePredictiveSmart => (
                "broomie_monitor::hardware",
                "Monitor / S.M.A.R.T. -> SamplePredictiveSmart",
            ),
            Self::GenerateCleanupPlan { .. } => (
                "broomie_core::plan",
                "Cleaner / Plan -> GenerateCleanupPlan",
            ),
            Self::ScanAiModels => (
                "broomie_cleaners::ai_models",
                "Dev / AI Models -> ScanAiModels",
            ),
            Self::ScanAgentStorage => (
                "broomie_cleaners::agent_storage",
                "Dev / Agent Storage -> ScanAgentStorage",
            ),
            Self::ScanGitHygiene { .. } => (
                "broomie_cleaners::git_hygiene",
                "Dev / Git Hygiene -> ScanGitHygiene",
            ),
            Self::OptimizeGitRepos { .. } => (
                "broomie_cleaners::git_hygiene",
                "Dev / Git Hygiene -> OptimizeGitRepos",
            ),
            Self::ScanDevInfra => ("broomie_cleaners::dev_infra", "Dev / Infra -> ScanDevInfra"),
            Self::AuditPersistence { .. } => (
                "broomie_analyzer::persistence",
                "Security / Persistence -> AuditPersistence",
            ),
            Self::LookupVirusTotalHash { .. } => (
                "broomie_core::virustotal",
                "Security / VirusTotal -> LookupVirusTotalHash",
            ),
            Self::InspectFileMetadata { .. } => (
                "broomie_cleaners::privacy",
                "Privacy / EXIF -> InspectFileMetadata",
            ),
            Self::ScrubFileMetadata { .. } => (
                "broomie_cleaners::privacy",
                "Privacy / EXIF -> ScrubFileMetadata",
            ),
            Self::ScanOsTraces => (
                "broomie_cleaners::privacy",
                "Privacy / OS Traces -> ScanOsTraces",
            ),
            Self::AuditSecretHygiene { .. } => (
                "broomie_analyzer::secret_hygiene",
                "Security / Secret Audit -> AuditSecretHygiene",
            ),
            Self::FixSshKeyPermissions { .. } => (
                "broomie_core::tools_optimize",
                "Security / SSH -> FixSshKeyPermissions",
            ),
            Self::AuditPrivacyPermissions => (
                "broomie_analyzer::privacy_audit",
                "Privacy / Permissions -> AuditPrivacyPermissions",
            ),
            Self::ProbeVolumeSanitization { .. } => (
                "broomie_platform::trust",
                "Privacy / Sanitization -> ProbeVolumeSanitization",
            ),
            Self::InspectVolumeSpaceBreakdown { .. } => (
                "broomie_analyzer::space_lens",
                "Disk / Space Lens -> InspectVolumeSpaceBreakdown",
            ),
            Self::InspectCollectorBasketRisks { .. } => (
                "broomie_core::safety",
                "Disk / Collector Basket -> InspectCollectorBasketRisks",
            ),
            Self::CleanCollectorBasket { .. } => (
                "broomie_analyzer::space_lens",
                "Disk / Collector Basket -> CleanCollectorBasket",
            ),
            Self::PlanUniversalUpgrade { .. } => (
                "broomie_analyzer::upgrade",
                "Apps / Universal Upgrade -> PlanUniversalUpgrade",
            ),
            Self::ApplyUniversalUpgrade { .. } => (
                "broomie_core::upgrade",
                "Apps / Universal Upgrade -> ApplyUniversalUpgrade",
            ),
            Self::ExportMachineBundle { .. } => (
                "broomie_analyzer::upgrade",
                "Apps / Machine Bundle -> ExportMachineBundle",
            ),
            Self::DiffMachineBundles { .. } => (
                "broomie_analyzer::upgrade",
                "Apps / Machine Bundle -> DiffMachineBundles",
            ),
            Self::CreateDdrescueImage { .. } => (
                "broomie_recovery::io_engine",
                "Recovery / ddrescue Imager -> CreateDdrescueImage",
            ),
            Self::SearchLostPartitions { .. } => (
                "broomie_recovery::partitions",
                "Recovery / Lost Partitions -> SearchLostPartitions",
            ),
            Self::ScanLostPartition { .. } => (
                "broomie_recovery::partitions",
                "Recovery / Lost Partitions -> ScanLostPartition",
            ),
            Self::SampleProcessBandwidth { .. } => (
                "broomie_monitor::network",
                "Monitor / Bandwidth -> SampleProcessBandwidth",
            ),
            Self::SampleDeepSensors => (
                "broomie_monitor::sensors",
                "Monitor / Deep Sensors -> SampleDeepSensors",
            ),
            Self::ProfileBootTime => (
                "broomie_monitor::boot_profile",
                "Monitor / Boot Profiler -> ProfileBootTime",
            ),
            Self::CaptureInstallBaseline { .. } => (
                "broomie_analyzer::install_trace",
                "Apps & Startup / Install Trace -> CaptureInstallBaseline",
            ),
            Self::DiffAndSaveInstallTrace { .. } => (
                "broomie_analyzer::install_trace",
                "Apps & Startup / Install Trace -> DiffAndSaveInstallTrace",
            ),
            Self::ListInstallTraces { .. } => (
                "broomie_storage::install_traces",
                "Apps & Startup / Install Trace -> ListInstallTraces",
            ),
            Self::DeleteInstallTrace { .. } => (
                "broomie_storage::install_traces",
                "Apps & Startup / Install Trace -> DeleteInstallTrace",
            ),
            Self::ProtectFileInVault { .. } => (
                "broomie_recovery::vault",
                "Recovery / Vault -> ProtectFileInVault",
            ),
            Self::ListVaultEntries { .. } => (
                "broomie_storage::vault",
                "Recovery / Vault -> ListVaultEntries",
            ),
            Self::RestoreVaultEntry { .. } => (
                "broomie_recovery::vault",
                "Recovery / Vault -> RestoreVaultEntry",
            ),
            Self::PruneVaultExpired => (
                "broomie_recovery::vault",
                "Recovery / Vault -> PruneVaultExpired",
            ),
            Self::RepairMp4WithReference { .. } => (
                "broomie_recovery::mp4_repair",
                "Recovery / MP4 Repair -> RepairMp4WithReference",
            ),
            Self::GetSpaceReclaimedAnalytics { .. } => (
                "broomie_storage::analytics",
                "Smart Care / Analytics -> GetSpaceReclaimedAnalytics",
            ),
            Self::EvaluateSmartCareContext { .. } => (
                "broomie_monitor::context_guard",
                "Smart Care / Context Guard -> EvaluateSmartCareContext",
            ),
            Self::ImportCleanerMlXml { .. } => (
                "broomie_cleaners::cleanerml",
                "Cleaner / Community Rules -> ImportCleanerMlXml",
            ),
            Self::InstallCommunityRulePack { .. } => (
                "broomie_cleaners::cleanerml",
                "Cleaner / Community Rules -> InstallCommunityRulePack",
            ),
            Self::InspectPackageDiskOwnership { .. } => (
                "broomie_analyzer::pkg_lens",
                "Disk / Package Lens -> InspectPackageDiskOwnership",
            ),
            Self::InspectActiveCleanBlockers { .. } => (
                "broomie_core::process_quit",
                "Cleaner -> InspectActiveCleanBlockers",
            ),
            Self::QuitBlockingProcesses { .. } => (
                "broomie_core::process_quit",
                "Cleaner -> QuitBlockingProcesses",
            ),
        }
    }
}

/// Asynchronous events emitted by a [`CoreBackend`] in response to [`CoreCommand`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CoreEvent {
    PlatformDetected(Box<PlatformProfile>),
    ScanProgress {
        module_id: String,
        scanned_files: u64,
        found_bytes: u64,
    },
    ScanCompleted(ScanSummary),
    CleanProgress {
        completed: usize,
        total: usize,
        freed_bytes: u64,
    },
    CleanCompleted(CleanSummary),
    ElevationAuthFailed(String),
    ResourceTick(Box<ResourceSnapshot>),
    AgentTick(AgentTreeSnapshot),
    AgentsReaped(ReapReport),
    DiskTreeReady(DiskTreeNode),
    HiddenSpaceInsightsReady(Vec<HiddenSpaceInsight>),
    HiddenSpaceInsightCleaned(HiddenSpaceInsightCleanResult),
    LargeOldReady(Vec<LargeFileEntry>),
    DuplicatesReady {
        duplicates: DuplicateReport,
        hygiene: HygieneScanReport,
    },
    MediaDuplicatesReady(MediaDuplicateReport),
    BrokenFilesReady(BrokenFilesReport),
    SentinelEventsReady(Vec<SentinelEventRecord>),
    SentinelStatusReady(SentinelStatus),
    JunkSnapshotSaved {
        count: usize,
    },
    JunkReportReady(JunkReport),
    RadarTimerUpdated(TimerStatus),
    AuditLogsReady(Vec<AuditRecord>),
    DiagnosticLogsReady(Vec<DiagnosticEntry>),
    StartupListReady(Vec<StartupEntry>),
    StartupUpdated {
        id: String,
        enabled: bool,
    },
    AutoStartStatusReady(AutoStartStatus),
    UninstallerReady {
        apps: Vec<InstalledApp>,
        remnants: Vec<AppRemnant>,
    },
    AppLeftoversReady {
        app_identifier: String,
        remnants: Vec<AppRemnant>,
    },
    UninstallConfigRefsReady {
        app_identifier: String,
        refs: Vec<ConfigReference>,
        official_warning: Option<String>,
    },
    OrphanedAppDataReady(Vec<OrphanedAppEntry>),
    OutdatedPackagesReady(OutdatedReport),
    HardwareHealthReady(HardwareHealthSnapshot),
    ProcessNetworkReady(Vec<ProcessSocketSummary>),
    OptimizationsReady(OptimizationReport),
    OptimizationApplied(OptimizationApplyResult),
    SmartCareReady(Box<SmartCareReport>),
    SmartCareApplied(Box<SmartCareApplyResult>),
    HygieneProfileCompleted {
        profile_name: String,
        summary: CleanSummary,
    },
    SentinelEventAcknowledged {
        id: i64,
    },
    HygieneTimerUpdated {
        profile_name: String,
        status: TimerStatus,
    },
    ExternalVolumeScanned {
        root: PathBuf,
        items: Vec<CleanItem>,
        total_bytes: u64,
        duration_ms: u64,
    },
    UpdateCheckReady(Box<UpdateCheckResult>),
    UpdateApplied(UpdateApplyResult),
    /// Live self-update progress (download bytes, verification, installation stage).
    UpdateProgress(UpdateProgress),
    TouchIdStatusReady(TouchIdStatus),
    TouchIdUpdated {
        status: TouchIdStatus,
        dry_run: bool,
        detail: String,
    },
    SlimCandidatesReady(Vec<SlimCandidate>),
    SlimApplied(Vec<SlimExecutionOutcome>),
    TrashUndoReady {
        sessions: Vec<AuditUndoSession>,
        items: Vec<TrashItem>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        permission_notices: Vec<TrashPermissionNotice>,
    },
    TrashEmptied(EmptyTrashSummary),
    SnapshotsReady(Vec<SnapshotInfo>),
    SnapshotEntriesReady {
        snapshot_id: String,
        rel_path: PathBuf,
        entries: Vec<SnapshotEntry>,
    },
    RecoveryDrivesReady(Vec<DriveEntry>),
    DriveInspectionReady(Box<DriveInspection>),
    RecoverySourceHexReady {
        source_path: PathBuf,
        offset: u64,
        bytes: Vec<u8>,
    },
    RecoveryDestinationChecked {
        source_path: PathBuf,
        dest_dir: PathBuf,
        check: DestinationCheck,
    },
    RecoveryScanProgress {
        session_id: String,
        progress: RecoveryScanProgress,
    },
    RecoveryCandidateFound {
        session_id: String,
        candidate: Box<RecoveryCandidate>,
    },
    RecoveryScanCompleted {
        session_id: String,
        summary: Box<RecoveryScanSummary>,
        virtual_tree: Vec<VirtualTreeNode>,
    },
    DiskImageProgress(DiskImageProgress),
    DiskImageCompleted(DiskImageSummary),
    RecoveryPreviewReady {
        session_id: String,
        candidate_id: u64,
        preview: PreviewPayload,
    },
    RecoveryExportCompleted(RecoveryExportSummary),
    RecoverySessionsReady(Vec<RecoverySessionSummary>),
    RecoverySessionLoaded {
        session: Box<RecoverySessionSummary>,
        candidates: Vec<RecoveryCandidate>,
        virtual_tree: Vec<VirtualTreeNode>,
    },
    RecoverySessionDeleted {
        session_id: String,
        deleted: bool,
    },
    ConfigUpdated(BroomieConfig),
    // v0.3.0 events
    CloudStorageReady(Box<CloudStorageSummary>),
    ZeroLossDedupeCompleted(Box<ZeroLossDedupeReport>),
    DiskSnapshotSaved(DiskSnapshotSummary),
    DiskSnapshotsReady(Vec<DiskSnapshotSummary>),
    DiskSnapshotDiffReady(Box<DiskSnapshotDiff>),
    DiskSnapshotDeleted {
        id: String,
        deleted: bool,
    },
    DiskSnapshotExported {
        out_path: PathBuf,
        bytes_written: u64,
    },
    AppFactoryResetReady {
        app: Box<InstalledApp>,
        remnants: Vec<AppRemnant>,
    },
    ForcedUninstallReady {
        target: PathBuf,
        remnants: Vec<AppRemnant>,
    },
    SentinelLeftoverItemsReady {
        event_id: i64,
        items: Vec<CleanItem>,
    },
    BrowserDomainStorageReady(Vec<DomainStorageEntry>),
    BrowserExtensionsReady(Vec<BrowserExtensionInfo>),
    PredictiveSmartReady {
        reports: Vec<SmartPredictiveReport>,
        trends: Vec<SmartTrendDelta>,
    },
    // v0.4.0 events
    CleanupPlanReady(Box<CleanupPlan>),
    AiModelsReady(Box<broomie_cleaners::AiModelInventory>),
    AgentStorageReady(Box<broomie_cleaners::AgentStorageReport>),
    GitHygieneReady(Box<broomie_cleaners::GitHygieneReport>),
    GitReposOptimized(broomie_cleaners::GitOptimizeSummary),
    DevInfraReady(Box<DevInfraInventory>),
    PersistenceAuditReady(Box<broomie_analyzer::PersistenceAuditReport>),
    VirusTotalHashReady(VirusTotalHashVerdict),
    FileMetadataReady(Box<broomie_cleaners::privacy::FileMetadataReport>),
    MetadataScrubCompleted(Vec<broomie_cleaners::privacy::MetadataScrubResult>),
    OsTracesReady(Vec<broomie_cleaners::privacy::OsTraceEntry>),
    SecretHygieneReady(Box<broomie_analyzer::SecretHygieneReport>),
    SshKeyPermissionsFixed {
        path: PathBuf,
        previous_mode: Option<u32>,
        new_mode: Option<u32>,
        dry_run: bool,
        detail: String,
    },
    PrivacyPermissionsReady(Box<broomie_analyzer::PrivacyPermissionsReport>),
    VolumeSanitizationReady(broomie_platform::VolumeSanitizationProfile),
    // v0.5.0 events
    VolumeSpaceBreakdownReady(Box<VolumeSpaceBreakdown>),
    UniversalUpgradePlanReady(Box<UpgradePlan>),
    UniversalUpgradeApplied(Box<UniversalUpgradeApplyResult>),
    MachineBundleReady {
        bundle: Box<MachineBundle>,
        saved_path: Option<PathBuf>,
    },
    MachineBundleDiffReady(Box<MachineBundleDiff>),
    DdrescueProgress(DdrescueProgress),
    DdrescueCompleted(Box<DdrescueSummary>),
    LostPartitionsReady(Box<LostPartitionReport>),
    ProcessBandwidthReady(Box<ProcessBandwidthSnapshot>),
    DeepSensorsReady(Box<DeepSensorsSnapshot>),
    BootProfileReady(Box<BootProfileReport>),
    // v0.6.0 events
    InstallBaselineReady(Box<broomie_analyzer::InstallSnapshot>),
    InstallDiffReady(Box<broomie_analyzer::InstallDiffReport>),
    InstallTracesReady(Vec<broomie_storage::InstallTraceRecord>),
    InstallTraceDeleted {
        id: String,
        deleted: bool,
    },
    VaultProtected(Box<broomie_recovery::VaultProtectOutcome>),
    VaultEntriesReady(Vec<broomie_storage::VaultEntryRecord>),
    VaultRestored(Box<broomie_recovery::VaultRestoreOutcome>),
    VaultPruned(broomie_recovery::VaultPruneSummary),
    Mp4RepairCompleted(Box<broomie_recovery::Mp4RepairReport>),
    SpaceReclaimedAnalyticsReady(Box<broomie_storage::SpaceReclaimedAnalytics>),
    SmartCareContextReady(Box<broomie_monitor::SmartCareContextEvaluation>),
    CleanerMlImported(Box<broomie_cleaners::CleanerMlImportReport>),
    CommunityRuleInstalled {
        path: PathBuf,
        rule_id: String,
        warnings: Vec<String>,
        dry_run: bool,
    },
    PackageOwnershipReady(Box<broomie_analyzer::PackageOwnershipReport>),
    CollectorBasketRisksReady(Vec<crate::safety::BasketItemRiskReport>),
    ActiveCleanBlockers(crate::process_quit::ActiveCleanBlockersReport),
    QuitBlockingProcessesCompleted(crate::process_quit::QuitBlockingReport),
    Error(String),
}

/// Optional daemon management interface exposed by daemon-backed [`CoreBackend`] instances.
#[async_trait]
pub trait DaemonControl: Send + Sync {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, BroomieError>;
    async fn list_background_jobs(&self) -> Result<Vec<BackgroundJobInfo>, BroomieError>;
    async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, BroomieError>;
    async fn attach_background_job(
        &self,
        job_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<BackgroundJobInfo, BroomieError>;
    async fn cancel_background_job(&self, job_id: String) -> Result<bool, BroomieError>;
    async fn request_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), BroomieError>;

    /// Returns the IPC endpoint of the connected daemon when known.
    fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
        None
    }

    /// Returns the OS process ID of the connected daemon when known.
    fn daemon_pid(&self) -> Option<u32> {
        None
    }
}

/// UI-agnostic async execution contract implemented by [`crate::RealCoreBackend`] and `MockCoreBackend`.
#[async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError>;

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> BroomieConfig;
    fn paths(&self) -> StandardPaths;

    /// Returns `true` if `sudo` can run non-interactively (cached credential or `NOPASSWD`).
    fn has_passwordless_elevation(&self) -> bool {
        false
    }

    /// Returns `true` when this backend rejects mutating operations (read-only safety mode).
    fn is_read_only(&self) -> bool {
        false
    }

    /// Returns runtime metadata describing whether this backend is standalone or connected to a daemon.
    fn runtime_info(&self) -> BackendRuntimeInfo {
        BackendRuntimeInfo {
            mode: BackendMode::Standalone,
            build_id: crate::daemon::build_id().to_string(),
        }
    }

    /// Returns a [`DaemonControl`] handle when this backend is connected to the Broomie daemon.
    fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        None
    }
}

/// Execution mode reported by [`CoreBackend::runtime_info`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendMode {
    Standalone,
    Daemon {
        pid: u32,
        uptime_secs: u64,
        active_jobs: usize,
        persistent: bool,
        socket_path: String,
    },
}

/// Runtime metadata describing the active [`CoreBackend`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendRuntimeInfo {
    pub mode: BackendMode,
    pub build_id: String,
}
