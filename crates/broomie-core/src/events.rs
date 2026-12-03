use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, BrokenFilesReport, BrowserExtensionInfo, ConfigReference, DedupeAction,
    DiskSnapshotDiff, DiskTreeNode, DuplicateReport, HiddenSpaceInsight, HygieneScanReport,
    InstalledApp, LargeFileEntry, LargeOldFilter, MediaDuplicateReport, OrphanedAppEntry,
    OutdatedReport, StartupEntry, ZeroLossDedupeReport,
};
use broomie_cleaners::{CleanItem, CloudStorageSummary, DomainStorageEntry, ScanFilter};
use broomie_monitor::{
    AgentTreeSnapshot, HardwareHealthSnapshot, JunkReport, ProcessSocketSummary, ReapAction,
    ReapReport, ResourceSnapshot, SentinelStatus, SmartPredictiveReport, SmartTrendDelta,
    TimerStatus,
};
use broomie_platform::{ElevationCredential, PlatformProfile, StandardPaths};
use broomie_recovery::{
    AuditUndoSession, ConflictPolicy, DestinationCheck, DiskImageProgress, DiskImageSummary,
    DriveEntry, DriveInspection, Extent, MediaCategory, PreviewPayload, RecoveryCandidate,
    RecoveryExportSummary, RecoveryScanProgress, RecoveryScanSummary, ScanMode, SnapshotEntry,
    SnapshotInfo, TrashItem, VirtualTreeNode,
};
use broomie_storage::{AuditRecord, DiskSnapshotSummary, SentinelEventRecord};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, AutoStartStatus};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::daemon::protocol::{BackgroundJobInfo, DaemonStatusInfo};
use crate::diagnostics::DiagnosticEntry;
use crate::error::BroomieError;
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
use crate::plan::CleanupPlan;
use crate::slim::{SlimCandidate, SlimExecutionOutcome};
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};
use crate::touchid::TouchIdStatus;
use crate::update::{UpdateApplyResult, UpdateCheckResult, UpdatePackage};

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
    UninstallApp {
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        #[serde(default)]
        keep_data: bool,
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
    ScanExternalVolume {
        root: PathBuf,
    },
    CheckUpdate {
        repo: String,
        target_package: UpdatePackage,
        #[serde(default)]
        force: bool,
    },
    ApplyUpdate {
        repo: String,
        target_package: UpdatePackage,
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
    },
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
