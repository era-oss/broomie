use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, BasketItem, BatchUninstallItem, BatchUninstallReport, BrokenFilesReport,
    BrowserExtensionInfo, BtrfsCompsizeReport, ConfigReference, DedupeAction, DiskSnapshotDiff,
    DiskTreeNode, DiskTreeScanExtras, DuplicateReport, FilenameSanitizeApplyResult,
    FilenameSanitizeReport, HiddenSpaceInsight, HygieneScanReport, InstalledApp, LargeFileEntry,
    LargeOldFilter, MachineBundle, MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport,
    MediaDuplicateReport, MediaElfHygieneReport, OrphanedAppEntry, OutdatedReport, PupScanReport,
    RemoteSshScanReport, StartupEntry, UpgradePlan, UpgradePolicy, VolumeSpaceBreakdown,
    WorktreeReflinkReport, ZeroLossDedupeReport,
};
use broomie_cleaners::{
    CleanItem, CloudStorageSummary, DomainStorageEntry, ScanFilter, Winapp2ImportReport,
    WipeFreeSpaceOptions, WipeFreeSpaceReport,
};
use broomie_helper::HelperCapabilities;
use broomie_monitor::{
    AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup, BootProfileReport,
    CausalForensicsGraph, DeepSensorsSnapshot, EcmpProbeConfig, EcmpTracerouteReport,
    HardwareHealthSnapshot, JunkReport, McpFirewallReport, NetworkAnomalyAlert,
    NetworkTimelineReport, PcapInspectReport, ProBalancePassReport, ProcessBandwidthSnapshot,
    ProcessSocketSummary, ReapAction, ReapReport, ResourceSnapshot, SentinelStatus,
    SmartHealthGrade, SmartPredictiveReport, SmartStoryReport, SmartTrendDelta,
    SsdTrimAndBenchmarkReport, TimerStatus, TriggerAlertEvent,
};
use broomie_platform::{
    ElevationCredential, FileLockReport, PickedWindowTarget, PlatformProfile, StandardPaths,
};
use broomie_recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, ConflictPolicy, DdrescueOptions,
    DdrescueProgress, DdrescueSummary, DestinationCheck, DiskImageProgress, DiskImageSummary,
    DriveEntry, DriveInspection, EmergencyEvacuationPlan, EmergencyEvacuationSummary,
    EmptyTrashSummary, Extent, FileCorruptionReport, FillModeReport, KeywordSearchReport,
    KeywordSearchRequest, LostPartitionReport, MacbTimelineReport, MdatStrategy, MediaCategory,
    NsrlFilterReport, PreviewPayload, QuarantineRestoreOutcome, RecoveryCandidate,
    RecoveryExportSummary, RecoveryScanConfig, RecoveryScanProgress, RecoveryScanSummary, ScanMode,
    SnapperDiffReport, SnapperRollbackResult, SnapshotEntry, SnapshotInfo, TrashItem,
    TrashPermissionNotice, UnlockCredential, UnlockVolumeInfo, VirtualRaidConfig,
    VirtualRaidInspection, VirtualTreeNode,
};
use broomie_storage::{
    AppSleepStateRecord, AuditRecord, DiskSnapshotSummary, QuarantineEntryRecord,
    SentinelEventRecord, TriggerRuleRecord,
};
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
use crate::explainer::{ExplainerKind, PlainEnglishExplanation};
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
use crate::plan::CleanupPlan;
use crate::proposal::{SignedCleanupProposal, VerifiedProposalInspection};
use crate::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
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

impl CleanSummary {
    /// Returns `(trashed_count, trashed_bytes)` for outcomes actually moved to OS Trash.
    ///
    /// When `outcomes` is empty (for synthetic test summaries), falls back to
    /// `(succeeded_count, freed_bytes)` while `mode == DeletionMode::Trash`.
    #[must_use]
    pub fn trashed_totals(&self) -> (usize, u64) {
        if self.mode != DeletionMode::Trash {
            return (0, 0);
        }
        if self.outcomes.is_empty() {
            return (self.succeeded_count, self.freed_bytes);
        }
        self.outcomes
            .iter()
            .fold((0usize, 0u64), |(cnt, bytes), o| {
                if o.outcome == "Trashed" && o.error.is_none() {
                    (cnt + 1, bytes.saturating_add(o.size_bytes))
                } else {
                    (cnt, bytes)
                }
            })
    }

    /// Returns `true` when permanent/shred mode or an elevated `"Deleted"` outcome succeeded.
    #[must_use]
    pub fn has_permanent_deletions(&self) -> bool {
        matches!(self.mode, DeletionMode::Permanent | DeletionMode::Shred)
            || self
                .outcomes
                .iter()
                .any(|o| o.outcome == "Deleted" && o.error.is_none())
    }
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

/// Summary report emitted after compacting WSL2 / Docker `.vhdx` virtual disks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslVhdxCompactReport {
    pub pruned_docker: bool,
    pub wsl_shutdown: bool,
    pub compacted_vhdx_paths: Vec<PathBuf>,
    pub bytes_reclaimed_estimate: u64,
    pub sparse_vhd_enabled: bool,
    pub notes: Vec<String>,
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

/// Summary DTO for a recorded Agent Flight Recorder session (`agent_flight_sessions`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentFlightSessionSummary {
    pub session_id: String,
    pub pid: u32,
    pub harness_id: String,
    pub autonomy_flags: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: String,
    pub checkpoint_file_count: usize,
    pub checkpoint_total_bytes: u64,
    pub total_tokens: u64,
    pub estimated_usd: f64,
    pub disk_written_bytes: u64,
    pub outbound_sockets: u64,
    pub files_mutated: u64,
    pub summary: String,
}

/// Summary report emitted after rewinding (or dry-run previewing) an Agent Flight Recorder session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightRewindReport {
    pub session_id: String,
    pub dry_run: bool,
    pub terminated_agent: bool,
    pub restored_count: usize,
    pub skipped_count: usize,
    pub restored_paths: Vec<PathBuf>,
    pub blocked_paths: Vec<String>,
    pub notes: Vec<String>,
}

/// Status and lifecycle metadata for the opt-in `broomie-helper` privileged system service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperServiceStatus {
    pub opt_in_enabled: bool,
    pub binary_path: Option<PathBuf>,
    pub socket_endpoint: String,
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    pub protocol_version: Option<u32>,
    pub ebpf_mode: String,
    pub capabilities: Option<HelperCapabilities>,
    pub rendered_service_template: Option<String>,
    pub notes: Vec<String>,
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
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_permanent_for_elevated: bool,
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
    ScanHygiene {
        root: PathBuf,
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
        #[serde(default)]
        unlocked_session_id: Option<String>,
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
        #[serde(default)]
        unlocked_session_id: Option<String>,
        #[serde(default)]
        nsrl_skip_known_good: Option<bool>,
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
        #[serde(default)]
        unlocked_session_id: Option<String>,
    },
    ExportRecoveryCandidates {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        allow_unknown_destination: bool,
        dry_run: bool,
        #[serde(default)]
        unlocked_session_id: Option<String>,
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
        #[serde(default)]
        unlocked_session_id: Option<String>,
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
    // v0.11.0 commands
    RunCustomDiskHook {
        hook_id: String,
        command_template: String,
        target_path: PathBuf,
    },
    LoadMediaThumbnail {
        path: PathBuf,
        max_dim: u32,
    },
    CompactWslVhdx {
        prune_docker: bool,
        distros: Vec<String>,
    },
    ExportDiskSnapshotNcdu2 {
        root: PathBuf,
        out_path: PathBuf,
    },
    InspectBtrfsCompsize {
        path: PathBuf,
    },
    // v0.12.0 commands
    ScanAgentUsage {
        persist_offsets: bool,
    },
    AuditMcpSecurity {
        probe_live_schemas: bool,
        #[serde(default)]
        project_roots: Vec<PathBuf>,
    },
    AuditSecretHygieneAdvanced {
        max_files: usize,
        #[serde(default)]
        cel_filter: Option<String>,
        #[serde(default)]
        verify_live: bool,
    },
    PinMcpBaseline {
        server_id: String,
        approve: bool,
    },
    MigrateMcpSecretToKeychain {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    SampleMcpFirewall,
    ListAgentFlightSessions {
        limit: usize,
    },
    CaptureAgentFlightCheckpoint {
        pid: u32,
    },
    RewindAgentFlightSession {
        session_id: String,
        terminate_agent: bool,
        dry_run: bool,
    },
    DeduplicateWorktreeReflinks {
        #[serde(default)]
        repo_root: Option<PathBuf>,
        dry_run: bool,
    },
    ProposeSignedCleanupPlan {
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        summary: String,
        persist: bool,
    },
    VerifySignedCleanupProposal {
        uri_or_hash: String,
        #[serde(default)]
        raw_json: Option<String>,
    },
    ApplySignedCleanupProposal {
        proposal_hash: String,
        dry_run: bool,
    },
    BuildCausalForensicsGraph {
        since_hours: i64,
    },
    GetHelperStatus,
    InstallHelperService {
        dry_run: bool,
    },
    UninstallHelperService {
        dry_run: bool,
    },
    // v0.13.0 commands
    InspectFileLocks {
        target_paths: Vec<PathBuf>,
    },
    SampleAggregatedApps {
        include_background_services: bool,
    },
    ListTriggerRules,
    UpsertTriggerRule {
        rule: TriggerRuleRecord,
    },
    DeleteTriggerRule {
        id: String,
    },
    EvaluateTriggersNow,
    SleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
        dry_run: bool,
    },
    WakeApp {
        app_id: String,
        dry_run: bool,
    },
    ListAppSleepStates,
    RunProBalancePass {
        dry_run: bool,
    },
    SampleNetworkTimeline {
        since_hours: i64,
        bucket_secs: u32,
        process_filter: Option<String>,
        country_filter: Option<String>,
    },
    SampleNetworkAnomalies,
    ExportNetworkPcap {
        out_path: PathBuf,
        max_packets: usize,
    },
    InspectNetworkPcap {
        path: PathBuf,
        limit: usize,
    },
    ImportWinapp2Ini {
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
        dry_run: bool,
    },
    ExplainEntity {
        kind: ExplainerKind,
        identifier: String,
        detail: Option<String>,
        #[serde(default)]
        use_ai_fallback: bool,
    },
    PickWindowTarget,
    RunBatchSilentUninstall {
        items: Vec<BatchUninstallItem>,
        dry_run: bool,
    },
    ScanFilenameSanitize {
        root: PathBuf,
    },
    ApplyFilenameSanitize {
        report: Box<FilenameSanitizeReport>,
        dry_run: bool,
    },
    ScanCorruptedVideosAndElf {
        root: PathBuf,
        min_elf_bytes: u64,
    },
    WipeFreeSpace {
        options: WipeFreeSpaceOptions,
    },
    ScanPupThreats {
        custom_roots: Vec<PathBuf>,
    },
    QuarantineFile {
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
    },
    ListQuarantineEntries {
        status_filter: Option<String>,
        limit: usize,
    },
    RestoreQuarantinedFile {
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    PurgeQuarantinedFile {
        entry_id: String,
    },
    VerifyMachineBundle {
        baseline_path: PathBuf,
    },
    InstallDatasetPack {
        kind: DatasetPackKind,
        local_path: Option<PathBuf>,
        url: Option<String>,
        expected_sha256: Option<String>,
    },
    ListDatasetStatuses,
    // v0.14.0 commands
    UnlockEncryptedVolume {
        source_path: PathBuf,
        #[serde(default)]
        partition_offset: Option<u64>,
        #[serde(default)]
        partition_length: Option<u64>,
        #[serde(skip)]
        credential: UnlockCredential,
    },
    CloseUnlockedVolume {
        session_id: String,
    },
    GenerateDdrescueDomainMapfile {
        source_path: PathBuf,
        output_mapfile_path: PathBuf,
        #[serde(default = "default_true")]
        rescue_allocated_only: bool,
        #[serde(default)]
        unlocked_session_id: Option<String>,
    },
    ApplyDdrescueFillMode {
        image_path: PathBuf,
        mapfile_path: PathBuf,
        marker: String,
        dry_run: bool,
    },
    AnalyzeDdrescueBadSectorImpact {
        mapfile_path: PathBuf,
        session_id: String,
    },
    RepairMp4Streaming {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
        #[serde(default)]
        strategy: MdatStrategy,
        dry_run: bool,
    },
    BuildRecoveryMacbTimeline {
        session_id: String,
        #[serde(default = "default_macb_cluster_window_secs")]
        cluster_window_secs: i64,
    },
    SearchUnallocatedKeywords {
        source_path: PathBuf,
        request: KeywordSearchRequest,
        #[serde(default = "default_true")]
        use_free_map: bool,
        #[serde(default)]
        unlocked_session_id: Option<String>,
    },
    DiffSnapperSnapshots {
        config_name: String,
        pre_id: u64,
        post_id: u64,
    },
    RollbackSnapperSnapshot {
        config_name: String,
        snapshot_id: u64,
        dry_run: bool,
    },
    ReloadExternalCarvingRules {
        #[serde(default)]
        user_path: Option<PathBuf>,
    },
    ProbeSmartStoryAndBenchmark {
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        run_benchmark: bool,
        #[serde(default)]
        benchmark_dir: Option<PathBuf>,
    },
    ExportRmaDiagnosticBundle {
        out_path: PathBuf,
        #[serde(default)]
        device_id: Option<String>,
    },
    PlanEmergencyEvacuation {
        device_id: String,
        source_mount: PathBuf,
        #[serde(default)]
        dest_dir: Option<PathBuf>,
    },
    ExecuteEmergencyEvacuation {
        plan: Box<EmergencyEvacuationPlan>,
        dest_dir: PathBuf,
        #[serde(default)]
        allow_unknown_destination: bool,
        #[serde(default)]
        include_disk_image_fallback: bool,
        dry_run: bool,
    },
    StitchCameraVideoAcr {
        source_path: PathBuf,
        output_dir: PathBuf,
        options: AcrStitchOptions,
        #[serde(default)]
        unlocked_session_id: Option<String>,
    },
    ScanVirtualRaid {
        config: VirtualRaidConfig,
        #[serde(default)]
        mode: Option<ScanMode>,
        #[serde(default)]
        categories: Vec<MediaCategory>,
        #[serde(default)]
        unlocked_session_id: Option<String>,
        #[serde(default)]
        run_scan: bool,
    },
    ScanRemoteDiskSsh {
        target_uri: String,
    },
    PlanRemoteUpgrade {
        hosts: Vec<String>,
        #[serde(default)]
        pre_hook: Option<String>,
        #[serde(default)]
        post_hook: Option<String>,
    },
    ApplyRemoteUpgrade {
        hosts: Vec<String>,
        #[serde(default)]
        pre_hook: Option<String>,
        #[serde(default)]
        post_hook: Option<String>,
        #[serde(default)]
        confirmed: bool,
        dry_run: bool,
    },
    RunEcmpTraceroute {
        config: EcmpProbeConfig,
    },
    RenderPrometheusMetrics,
}

const fn default_true() -> bool {
    true
}

const fn default_macb_cluster_window_secs() -> i64 {
    300
}

/// Optional offline dataset packs installable on-demand via `InstallDatasetPack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetPackKind {
    GeoIpCountryMmdb,
    GeoIpAsnMmdb,
    Winapp2Ini,
    NsrlBloomFilter,
}

impl DatasetPackKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GeoIpCountryMmdb => "geoip_country_mmdb",
            Self::GeoIpAsnMmdb => "geoip_asn_mmdb",
            Self::Winapp2Ini => "winapp2_ini",
            Self::NsrlBloomFilter => "nsrl_bloom_filter",
        }
    }
}

/// Local availability status for an optional v0.13.0 offline dataset pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetStatusEntry {
    pub kind: DatasetPackKind,
    pub name: String,
    pub installed: bool,
    pub path: Option<PathBuf>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub note: Option<String>,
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
            Self::ScanHygiene { .. } => ("broomie_analyzer::duplicates", "Disk -> ScanHygiene"),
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
            Self::RunCustomDiskHook { .. } => (
                "broomie_core::safety",
                "Disk / Space Lens -> RunCustomDiskHook",
            ),
            Self::LoadMediaThumbnail { .. } => (
                "broomie_analyzer::media_dedupe",
                "Disk / Media Dupes -> LoadMediaThumbnail",
            ),
            Self::CompactWslVhdx { .. } => (
                "broomie_core::optimizer::windows",
                "Optimize -> CompactWslVhdx",
            ),
            Self::ExportDiskSnapshotNcdu2 { .. } => (
                "broomie_analyzer::disk_snapshot",
                "Disk / Snapshots -> ExportDiskSnapshotNcdu2",
            ),
            Self::InspectBtrfsCompsize { .. } => (
                "broomie_analyzer::btrfs",
                "Disk / Btrfs -> InspectBtrfsCompsize",
            ),
            Self::ScanAgentUsage { .. } => {
                ("broomie_monitor::agents::usage", "Agents -> ScanAgentUsage")
            }
            Self::AuditMcpSecurity { .. } => (
                "broomie_analyzer::mcp_security",
                "Agents / Security -> AuditMcpSecurity",
            ),
            Self::AuditSecretHygieneAdvanced { .. } => (
                "broomie_analyzer::secret_hygiene",
                "Privacy / Security -> AuditSecretHygieneAdvanced",
            ),
            Self::PinMcpBaseline { .. } => (
                "broomie_storage::mcp_baselines",
                "Agents / Security -> PinMcpBaseline",
            ),
            Self::MigrateMcpSecretToKeychain { .. } => (
                "broomie_analyzer::mcp_security",
                "Agents / Security -> MigrateMcpSecretToKeychain",
            ),
            Self::SampleMcpFirewall => (
                "broomie_monitor::agents::mcp_firewall",
                "Agents / Security -> SampleMcpFirewall",
            ),
            Self::ListAgentFlightSessions { .. } => (
                "broomie_core::engine::flight_recorder",
                "Agents / Flight Recorder -> ListAgentFlightSessions",
            ),
            Self::CaptureAgentFlightCheckpoint { .. } => (
                "broomie_core::engine::flight_recorder",
                "Agents / Flight Recorder -> CaptureAgentFlightCheckpoint",
            ),
            Self::RewindAgentFlightSession { .. } => (
                "broomie_core::engine::flight_recorder",
                "Agents / Flight Recorder -> RewindAgentFlightSession",
            ),
            Self::DeduplicateWorktreeReflinks { .. } => (
                "broomie_analyzer::reflink",
                "Dev / Worktrees -> DeduplicateWorktreeReflinks",
            ),
            Self::ProposeSignedCleanupPlan { .. } => (
                "broomie_core::proposal",
                "Plan / Proposals -> ProposeSignedCleanupPlan",
            ),
            Self::VerifySignedCleanupProposal { .. } => (
                "broomie_core::proposal",
                "Plan / Proposals -> VerifySignedCleanupProposal",
            ),
            Self::ApplySignedCleanupProposal { .. } => (
                "broomie_core::proposal",
                "Plan / Proposals -> ApplySignedCleanupProposal",
            ),
            Self::BuildCausalForensicsGraph { .. } => (
                "broomie_monitor::causal_forensics",
                "Radar / Forensics -> BuildCausalForensicsGraph",
            ),
            Self::GetHelperStatus => (
                "broomie_helper::client",
                "Settings / Helper -> GetHelperStatus",
            ),
            Self::InstallHelperService { .. } => (
                "broomie_helper::templates",
                "Settings / Helper -> InstallHelperService",
            ),
            Self::UninstallHelperService { .. } => (
                "broomie_helper::templates",
                "Settings / Helper -> UninstallHelperService",
            ),
            Self::InspectFileLocks { .. } => (
                "broomie_platform::locks",
                "Tools / Locksmith -> InspectFileLocks",
            ),
            Self::SampleAggregatedApps { .. } => (
                "broomie_monitor::app_groups",
                "Monitor / Apps -> SampleAggregatedApps",
            ),
            Self::ListTriggerRules => (
                "broomie_storage::trigger_rules",
                "Radar / Triggers -> ListTriggerRules",
            ),
            Self::UpsertTriggerRule { .. } => (
                "broomie_storage::trigger_rules",
                "Radar / Triggers -> UpsertTriggerRule",
            ),
            Self::DeleteTriggerRule { .. } => (
                "broomie_storage::trigger_rules",
                "Radar / Triggers -> DeleteTriggerRule",
            ),
            Self::EvaluateTriggersNow => (
                "broomie_monitor::triggers",
                "Radar / Triggers -> EvaluateTriggersNow",
            ),
            Self::SleepApp { .. } => ("broomie_core::sleep_mode", "Monitor / Sleep -> SleepApp"),
            Self::WakeApp { .. } => ("broomie_core::sleep_mode", "Monitor / Sleep -> WakeApp"),
            Self::ListAppSleepStates => (
                "broomie_core::sleep_mode",
                "Monitor / Sleep -> ListAppSleepStates",
            ),
            Self::RunProBalancePass { .. } => (
                "broomie_monitor::probalance",
                "Monitor / ProBalance -> RunProBalancePass",
            ),
            Self::SampleNetworkTimeline { .. } => (
                "broomie_monitor::network_intel",
                "Monitor / Network -> SampleNetworkTimeline",
            ),
            Self::SampleNetworkAnomalies => (
                "broomie_monitor::network_anomalies",
                "Monitor / Network -> SampleNetworkAnomalies",
            ),
            Self::ExportNetworkPcap { .. } => (
                "broomie_monitor::pcap",
                "Monitor / Network -> ExportNetworkPcap",
            ),
            Self::InspectNetworkPcap { .. } => (
                "broomie_monitor::pcap",
                "Monitor / Network -> InspectNetworkPcap",
            ),
            Self::ImportWinapp2Ini { .. } => (
                "broomie_cleaners::winapp2",
                "Clean / Rules -> ImportWinapp2Ini",
            ),
            Self::ExplainEntity { .. } => (
                "broomie_core::explainer",
                "Tools / Explainer -> ExplainEntity",
            ),
            Self::PickWindowTarget => (
                "broomie_platform::window_pick",
                "Monitor / WindowPicker -> PickWindowTarget",
            ),
            Self::RunBatchSilentUninstall { .. } => (
                "broomie_analyzer::uninstaller",
                "Apps / BatchUninstall -> RunBatchSilentUninstall",
            ),
            Self::ScanFilenameSanitize { .. } => (
                "broomie_analyzer::hygiene_deep",
                "Hygiene / Sanitize -> ScanFilenameSanitize",
            ),
            Self::ApplyFilenameSanitize { .. } => (
                "broomie_analyzer::hygiene_deep",
                "Hygiene / Sanitize -> ApplyFilenameSanitize",
            ),
            Self::ScanCorruptedVideosAndElf { .. } => (
                "broomie_analyzer::hygiene_deep",
                "Hygiene / MediaElf -> ScanCorruptedVideosAndElf",
            ),
            Self::WipeFreeSpace { .. } => (
                "broomie_cleaners::wipe_free",
                "Tools / WipeFreeSpace -> WipeFreeSpace",
            ),
            Self::ScanPupThreats { .. } => (
                "broomie_analyzer::malware_scan",
                "Security / PupScan -> ScanPupThreats",
            ),
            Self::QuarantineFile { .. } => (
                "broomie_recovery::quarantine",
                "Security / Quarantine -> QuarantineFile",
            ),
            Self::ListQuarantineEntries { .. } => (
                "broomie_recovery::quarantine",
                "Security / Quarantine -> ListQuarantineEntries",
            ),
            Self::RestoreQuarantinedFile { .. } => (
                "broomie_recovery::quarantine",
                "Security / Quarantine -> RestoreQuarantinedFile",
            ),
            Self::PurgeQuarantinedFile { .. } => (
                "broomie_recovery::quarantine",
                "Security / Quarantine -> PurgeQuarantinedFile",
            ),
            Self::VerifyMachineBundle { .. } => (
                "broomie_analyzer::upgrade",
                "Tools / Bundle -> VerifyMachineBundle",
            ),
            Self::InstallDatasetPack { .. } => (
                "broomie_core::v13",
                "Settings / Datasets -> InstallDatasetPack",
            ),
            Self::ListDatasetStatuses => (
                "broomie_core::v13",
                "Settings / Datasets -> ListDatasetStatuses",
            ),
            Self::UnlockEncryptedVolume { .. } => (
                "broomie_recovery::crypto_unlock",
                "Recovery / Encrypted Unlock -> UnlockEncryptedVolume",
            ),
            Self::CloseUnlockedVolume { .. } => (
                "broomie_recovery::crypto_unlock",
                "Recovery / Encrypted Unlock -> CloseUnlockedVolume",
            ),
            Self::GenerateDdrescueDomainMapfile { .. } => (
                "broomie_recovery::io_engine",
                "Recovery / ddrescue Domain -> GenerateDdrescueDomainMapfile",
            ),
            Self::ApplyDdrescueFillMode { .. } => (
                "broomie_recovery::io_engine",
                "Recovery / ddrescue Fill -> ApplyDdrescueFillMode",
            ),
            Self::AnalyzeDdrescueBadSectorImpact { .. } => (
                "broomie_recovery::io_engine",
                "Recovery / ddrescue Impact -> AnalyzeDdrescueBadSectorImpact",
            ),
            Self::RepairMp4Streaming { .. } => (
                "broomie_recovery::mp4_repair",
                "Recovery / Streaming MP4 Repair -> RepairMp4Streaming",
            ),
            Self::BuildRecoveryMacbTimeline { .. } => (
                "broomie_recovery::forensics",
                "Recovery / MACB Timeline -> BuildRecoveryMacbTimeline",
            ),
            Self::SearchUnallocatedKeywords { .. } => (
                "broomie_recovery::forensics",
                "Recovery / Keyword Search -> SearchUnallocatedKeywords",
            ),
            Self::DiffSnapperSnapshots { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> DiffSnapperSnapshots",
            ),
            Self::RollbackSnapperSnapshot { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> RollbackSnapperSnapshot",
            ),
            Self::ReloadExternalCarvingRules { .. } => (
                "broomie_recovery::carver",
                "Recovery / Carving Rules -> ReloadExternalCarvingRules",
            ),
            Self::ProbeSmartStoryAndBenchmark { .. } => (
                "broomie_monitor::hardware",
                "Monitor / SMART Story -> ProbeSmartStoryAndBenchmark",
            ),
            Self::ExportRmaDiagnosticBundle { .. } => (
                "broomie_monitor::hardware",
                "Monitor / RMA Bundle -> ExportRmaDiagnosticBundle",
            ),
            Self::PlanEmergencyEvacuation { .. } => (
                "broomie_core::v14",
                "Recovery / Evacuation -> PlanEmergencyEvacuation",
            ),
            Self::ExecuteEmergencyEvacuation { .. } => (
                "broomie_core::v14",
                "Recovery / Evacuation -> ExecuteEmergencyEvacuation",
            ),
            Self::StitchCameraVideoAcr { .. } => (
                "broomie_recovery::acr_stitcher",
                "Recovery / ACR Video Stitch -> StitchCameraVideoAcr",
            ),
            Self::ScanVirtualRaid { .. } => (
                "broomie_recovery::virtual_raid",
                "Recovery / Virtual RAID -> ScanVirtualRaid",
            ),
            Self::ScanRemoteDiskSsh { .. } => (
                "broomie_analyzer::remote_ssh",
                "Disk / Remote SSH -> ScanRemoteDiskSsh",
            ),
            Self::PlanRemoteUpgrade { .. } => (
                "broomie_core::remote_upgrade",
                "Apps / Remote Upgrade -> PlanRemoteUpgrade",
            ),
            Self::ApplyRemoteUpgrade { .. } => (
                "broomie_core::remote_upgrade",
                "Apps / Remote Upgrade -> ApplyRemoteUpgrade",
            ),
            Self::RunEcmpTraceroute { .. } => (
                "broomie_monitor::ecmp",
                "Monitor / ECMP Traceroute -> RunEcmpTraceroute",
            ),
            Self::RenderPrometheusMetrics => (
                "broomie_monitor::prometheus",
                "Monitor / Prometheus -> RenderPrometheusMetrics",
            ),
        }
    }
}

/// Asynchronous events emitted by a [`CoreBackend`] in response to [`CoreCommand`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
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
    HygieneReady(HygieneScanReport),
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
    // v0.11.0 events
    DiskTreeExtrasReady(DiskTreeScanExtras),
    CustomDiskHookCompleted {
        hook_id: String,
        target_path: PathBuf,
        exit_code: i32,
        stdout: String,
        stderr: String,
        truncated: bool,
    },
    MediaThumbnailReady {
        path: PathBuf,
        png_bytes: Vec<u8>,
    },
    WslVhdxCompacted(WslVhdxCompactReport),
    BtrfsCompsizeReady(BtrfsCompsizeReport),
    // v0.12.0 events
    AgentUsageReady(Box<AgentUsageReport>),
    McpSecurityAuditReady(Box<McpSecurityReport>),
    McpBaselineUpdated {
        server_id: String,
        pinned: bool,
    },
    McpSecretMigrated(Box<McpSecretMigrationResult>),
    McpFirewallReady(Box<McpFirewallReport>),
    AgentFlightSessionsReady(Vec<AgentFlightSessionSummary>),
    AgentFlightSessionUpdated(Box<AgentFlightSessionSummary>),
    AgentFlightRewound(Box<FlightRewindReport>),
    WorktreeReflinkDedupeCompleted(Box<WorktreeReflinkReport>),
    SignedCleanupProposalReady(Box<SignedCleanupProposal>),
    SignedCleanupProposalVerified(Box<VerifiedProposalInspection>),
    SignedCleanupProposalApplied(Box<CleanSummary>),
    CausalForensicsReady(Box<CausalForensicsGraph>),
    HelperStatusReady(Box<HelperServiceStatus>),
    // v0.13.0 events
    FileLocksReady(Box<FileLockReport>),
    FileLocksDetectedForFailure {
        failed_operation: String,
        target_paths: Vec<PathBuf>,
        lock_report: Box<FileLockReport>,
    },
    AggregatedAppsReady(Vec<AggregatedAppGroup>),
    TriggerRulesReady(Vec<TriggerRuleRecord>),
    TriggersEvaluated(Vec<TriggerAlertEvent>),
    AppSleepUpdated(Box<AppSleepStateRecord>),
    AppSleepStatesReady(Vec<AppSleepStateRecord>),
    ProBalancePassReady(Box<ProBalancePassReport>),
    NetworkTimelineReady(Box<NetworkTimelineReport>),
    NetworkAnomaliesReady(Vec<NetworkAnomalyAlert>),
    NetworkPcapExported {
        out_path: PathBuf,
        packet_count: usize,
        bytes_written: u64,
    },
    NetworkPcapInspected(Box<PcapInspectReport>),
    Winapp2ImportReady(Box<Winapp2ImportReport>),
    EntityExplained(Box<PlainEnglishExplanation>),
    WindowTargetPicked(Box<Option<PickedWindowTarget>>),
    BatchUninstallCompleted(Box<BatchUninstallReport>),
    FilenameSanitizeReady(Box<FilenameSanitizeReport>),
    FilenameSanitizeApplied(Box<FilenameSanitizeApplyResult>),
    MediaElfHygieneReady(Box<MediaElfHygieneReport>),
    WipeFreeSpaceCompleted(Box<WipeFreeSpaceReport>),
    PupScanReady(Box<PupScanReport>),
    QuarantineUpdated(Box<QuarantineEntryRecord>),
    QuarantineEntriesReady(Vec<QuarantineEntryRecord>),
    QuarantineRestored(Box<QuarantineRestoreOutcome>),
    QuarantinePurged {
        entry_id: String,
    },
    MachineBundleVerified(Box<MachineBundleDiff>),
    DatasetStatusReady(Vec<DatasetStatusEntry>),
    // v0.14.0 events
    EncryptedVolumeUnlocked {
        session_id: String,
        info: Box<UnlockVolumeInfo>,
    },
    UnlockedVolumeClosed {
        session_id: String,
    },
    DdrescueDomainMapfileReady {
        output_mapfile_path: PathBuf,
        range_count: usize,
        domain_bytes: u64,
        total_bytes: u64,
    },
    DdrescueFillModeCompleted(Box<FillModeReport>),
    DdrescueBadSectorImpactReady(Vec<FileCorruptionReport>),
    RecoveryMacbTimelineReady {
        report: Box<MacbTimelineReport>,
        mactime_csv: String,
    },
    UnallocatedKeywordSearchReady(Box<KeywordSearchReport>),
    SnapperDiffReady(Box<SnapperDiffReport>),
    SnapperRollbackCompleted(Box<SnapperRollbackResult>),
    ExternalCarvingRulesReloaded {
        count: usize,
    },
    SmartStoryAndBenchmarkReady {
        stories: Vec<SmartStoryReport>,
        benchmark: Option<SsdTrimAndBenchmarkReport>,
    },
    SmartFailureTransitionAlert {
        device_id: String,
        previous_grade: SmartHealthGrade,
        new_grade: SmartHealthGrade,
        reasons: Vec<String>,
    },
    RmaDiagnosticBundleExported {
        out_path: PathBuf,
        device_count: usize,
    },
    EmergencyEvacuationPlanReady(Box<EmergencyEvacuationPlan>),
    EmergencyEvacuationCompleted(Box<EmergencyEvacuationSummary>),
    AcrVideoStitchCompleted(Box<AcrStitchReport>),
    VirtualRaidReady {
        session_id: String,
        inspection: Box<VirtualRaidInspection>,
    },
    RemoteDiskSshReady(Box<RemoteSshScanReport>),
    RemoteUpgradePlanReady(Box<RemoteUpgradePlan>),
    RemoteUpgradeApplied(Box<RemoteUpgradeReport>),
    EcmpTracerouteReady(Box<EcmpTracerouteReport>),
    PrometheusMetricsReady {
        metrics_text: String,
    },
    NsrlKnownGoodFiltered(Box<NsrlFilterReport>),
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

/// Canonical single-flight key for read-only / scanner [`CoreCommand`]s.
///
/// Returns `None` for mutations, write actions, and interactive point-queries so they are
/// never dropped or deduplicated as background scans.
#[must_use]
pub fn scan_dedup_key(cmd: &CoreCommand) -> Option<&'static str> {
    match cmd {
        // Cleaner & SmartCare
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            ..
        } => Some("scan.dev_caches"),
        CoreCommand::ScanCleaners { .. } => Some("scan.cleaners"),
        CoreCommand::RunSmartCareScan => Some("scan.smart_care"),
        CoreCommand::ScanExternalVolume { .. } => Some("scan.external_volume"),
        CoreCommand::ScanCloudStorage => Some("scan.cloud_storage"),
        CoreCommand::InspectBrowserDomainStorage => Some("scan.browser_domains"),
        CoreCommand::ScanOsTraces => Some("scan.os_traces"),
        CoreCommand::ScanPupThreats { .. } => Some("scan.pup_threats"),
        // Dev & AI
        CoreCommand::ScanAiModels => Some("scan.ai_models"),
        CoreCommand::ScanAgentStorage => Some("scan.agent_storage"),
        CoreCommand::ScanGitHygiene { .. } => Some("scan.git_hygiene"),
        CoreCommand::ScanDevInfra => Some("scan.dev_infra"),
        // Disk & Storage
        CoreCommand::ScanDisk { .. } => Some("scan.disk_tree"),
        CoreCommand::FindLargeOld { .. } => Some("scan.large_old"),
        CoreCommand::FindDuplicates { .. } => Some("scan.duplicates"),
        CoreCommand::FindMediaDuplicates { .. } => Some("scan.media_duplicates"),
        CoreCommand::ScanBrokenFiles { .. } => Some("scan.broken_files"),
        CoreCommand::ScanHygiene { .. } => Some("scan.hygiene"),
        CoreCommand::ScanCorruptedVideosAndElf { .. } => Some("scan.media_elf_hygiene"),
        CoreCommand::ScanFilenameSanitize { .. } => Some("scan.filename_sanitize"),
        CoreCommand::ListHiddenSpaceInsights => Some("scan.hidden_insights"),
        CoreCommand::InspectVolumeSpaceBreakdown { .. } => Some("scan.volume_breakdown"),
        CoreCommand::InspectPackageDiskOwnership { .. } => Some("scan.pkg_ownership"),
        CoreCommand::InspectBtrfsCompsize { .. } => Some("scan.btrfs_compsize"),
        CoreCommand::ScanRemoteDiskSsh { .. } => Some("scan.remote_disk_ssh"),
        // Recovery (scans/audits only — exports/imaging/empty-trash are mutations)
        CoreCommand::ScanTrashAndAuditUndo => Some("scan.recovery_trash"),
        CoreCommand::ListSnapshots => Some("scan.recovery_snapshots"),
        CoreCommand::ListRecoveryDrives => Some("scan.recovery_drives"),
        CoreCommand::StartRecoveryScan { .. } | CoreCommand::ScanLostPartition { .. } => {
            Some("scan.recovery_deep")
        }
        CoreCommand::SearchLostPartitions { .. } => Some("scan.recovery_partitions"),
        CoreCommand::ScanVirtualRaid { .. } => Some("scan.recovery_raid"),
        CoreCommand::SearchUnallocatedKeywords { .. } => Some("scan.recovery_keywords"),
        // Apps, Orphans, Outdated, Upgrades, Startup, Persistence
        CoreCommand::ListInstalledApps => Some("scan.apps_installed"),
        CoreCommand::FindAppRemnants { .. } | CoreCommand::ScanAppLeftovers { .. } => {
            Some("scan.app_remnants")
        }
        CoreCommand::ScanAppFactoryReset { .. } => Some("scan.app_factory_reset"),
        CoreCommand::ScanForcedUninstall { .. } => Some("scan.forced_uninstall"),
        CoreCommand::ScanOrphanedAppData => Some("scan.orphans"),
        CoreCommand::ScanOutdatedPackages => Some("scan.outdated"),
        CoreCommand::PlanUniversalUpgrade { .. } => Some("scan.upgrade_plan"),
        CoreCommand::PlanRemoteUpgrade { .. } => Some("scan.remote_upgrade_plan"),
        CoreCommand::ListStartup => Some("scan.startup"),
        CoreCommand::ListBrowserExtensions => Some("scan.browser_extensions"),
        CoreCommand::AuditPersistence { .. } => Some("scan.persistence"),
        CoreCommand::ScanUniversalApps { .. } => Some("scan.universal_apps"),
        // Optimize, Privacy & Security
        CoreCommand::ScanOptimizations => Some("scan.optimizations"),
        CoreCommand::AuditSecretHygiene { .. } | CoreCommand::AuditSecretHygieneAdvanced { .. } => {
            Some("scan.secret_hygiene")
        }
        CoreCommand::AuditPrivacyPermissions => Some("scan.privacy_permissions"),
        // Agents, Radar & Monitor
        CoreCommand::ScanAgents => Some("scan.agents"),
        CoreCommand::ScanAgentUsage { .. } => Some("scan.agent_usage"),
        CoreCommand::AuditMcpSecurity { .. } => Some("scan.mcp_security"),
        CoreCommand::SampleMcpFirewall => Some("scan.mcp_firewall"),
        CoreCommand::GenerateJunkReport { .. } => Some("scan.junk_radar"),
        CoreCommand::BuildCausalForensicsGraph { .. } => Some("scan.causal_forensics"),
        CoreCommand::SampleResources => Some("scan.resources"),
        CoreCommand::SampleProcessNetwork { .. } => Some("scan.process_network"),
        CoreCommand::SampleProcessBandwidth { .. } => Some("scan.process_bandwidth"),
        CoreCommand::SampleAggregatedApps { .. } => Some("scan.aggregated_apps"),
        CoreCommand::SampleNetworkTimeline { .. } => Some("scan.network_timeline"),
        CoreCommand::SampleNetworkAnomalies => Some("scan.network_anomalies"),
        CoreCommand::SampleHardwareHealth => Some("scan.hardware_health"),
        CoreCommand::SamplePredictiveSmart => Some("scan.predictive_smart"),
        CoreCommand::SampleDeepSensors => Some("scan.deep_sensors"),
        CoreCommand::ProbeSmartStoryAndBenchmark {
            run_benchmark: false,
            ..
        } => Some("scan.smart_story"),
        CoreCommand::ProfileBootTime => Some("scan.boot_profile"),
        CoreCommand::RunEcmpTraceroute { .. } => Some("scan.ecmp_traceroute"),
        CoreCommand::CheckUpdate { .. } => Some("scan.update_check"),
        // Mutations, writes, and interactive point-queries are NEVER deduplicated.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_dedup_key_classifies_scanners_and_never_drops_mutations() {
        // Scanners & probes return canonical keys.
        assert_eq!(
            scan_dedup_key(&CoreCommand::ScanCleaners {
                profile: ScanProfile::Quick,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            }),
            Some("scan.cleaners")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::ScanCleaners {
                profile: ScanProfile::Dev,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            }),
            Some("scan.dev_caches")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::RunSmartCareScan),
            Some("scan.smart_care")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::ScanDisk {
                root: PathBuf::from("/tmp"),
                max_depth: None,
            }),
            Some("scan.disk_tree")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::FindLargeOld {
                root: PathBuf::from("/tmp"),
                filter: LargeOldFilter::default(),
            }),
            Some("scan.large_old")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::FindDuplicates {
                root: PathBuf::from("/tmp"),
                min_size_bytes: 1024,
                include_empty_broken: false,
            }),
            Some("scan.duplicates")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::ScanAgents),
            Some("scan.agents")
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::CheckUpdate {
                repo: "test/repo".to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
                current_version: None,
            }),
            Some("scan.update_check")
        );

        // Mutations and writes MUST return None so they are never dropped.
        assert_eq!(
            scan_dedup_key(&CoreCommand::CleanItems {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
            }),
            None
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::CleanCollectorBasket {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_nested_project_markers: false,
            }),
            None
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::SaveConfig(BroomieConfig::default())),
            None
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::ApplyUpdate {
                repo: "test/repo".to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
            }),
            None
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::EmptyTrash { dry_run: true }),
            None
        );
        assert_eq!(
            scan_dedup_key(&CoreCommand::CreateDiskImage {
                source_path: PathBuf::from("/dev/null"),
                dest_img_path: PathBuf::from("/tmp/out.img"),
                resume_map_path: None,
                allow_unknown_destination: false,
            }),
            None
        );
    }
}
