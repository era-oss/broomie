use std::path::PathBuf;

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, BrokenFilesReport, ConfigReference, DiskTreeNode, DuplicateReport,
    HiddenSpaceInsight, HygieneScanReport, InstalledApp, LargeFileEntry, LargeOldFilter,
    MediaDuplicateReport, OrphanedAppEntry, OutdatedReport, StartupEntry,
};
use broomie_cleaners::{CleanItem, ScanFilter};
use broomie_monitor::{
    AgentTreeSnapshot, HardwareHealthSnapshot, JunkReport, ProcessSocketSummary, ReapAction,
    ReapReport, ResourceSnapshot, SentinelStatus, TimerStatus,
};
use broomie_platform::{ElevationCredential, PlatformProfile, StandardPaths};
use broomie_storage::{AuditRecord, SentinelEventRecord};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, AutoStartStatus};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::diagnostics::DiagnosticEntry;
use crate::error::BroomieError;
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};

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

/// Commands dispatched by UI/CLI/MCP frontends to a [`CoreBackend`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CoreCommand {
    DetectPlatform,
    ScanCleaners {
        profile: ScanProfile,
        filter: Option<ScanFilter>,
        idle_days_override: Option<u64>,
        include_recent_projects: bool,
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
        item: CleanItem,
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
        recommendation: OptimizationRecommendation,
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
    SaveConfig(BroomieConfig),
}

/// Asynchronous events emitted by a [`CoreBackend`] in response to [`CoreCommand`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CoreEvent {
    PlatformDetected(PlatformProfile),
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
    ResourceTick(ResourceSnapshot),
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
    SmartCareReady(SmartCareReport),
    SmartCareApplied(SmartCareApplyResult),
    HygieneProfileCompleted {
        profile_name: String,
        summary: CleanSummary,
    },
    ConfigUpdated(BroomieConfig),
    Error(String),
}

/// UI-agnostic async execution contract implemented by [`crate::RealCoreBackend`] and [`crate::MockCoreBackend`].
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
