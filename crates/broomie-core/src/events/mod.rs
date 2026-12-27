use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, BasketItem, BatchUninstallItem, BatchUninstallReport, BrokenFilesReport,
    BrowserExtensionInfo, BtrfsCompsizeReport, ConfigReference, DedupeAction, DiskSnapshotDiff,
    DiskTreeNode, DiskTreeScanExtras, DuplicateReport, FilenameSanitizeApplyResult,
    FilenameSanitizeReport, FleetProposalsReport, FleetStatusReport, HiddenSpaceInsight,
    HygieneScanReport, InstalledApp, LargeFileEntry, LargeOldFilter, MachineBundle,
    MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport, MediaDuplicateReport,
    MediaElfHygieneReport, OrphanedAppEntry, OutdatedReport, PupScanReport, RcloneScanReport,
    RemoteSshScanReport, StartupEntry, UpgradePlan, UpgradePolicy, VolumeSpaceBreakdown,
    WorktreeReflinkReport, ZeroLossDedupeReport,
};
use broomie_cleaners::{
    AiModelDuplicateCluster, AiModelReflinkDedupeReport, CleanItem, CleanerCategory,
    CloudStorageSummary, DomainStorageEntry, NixGcRootPinReport, ScanFilter, Winapp2ImportReport,
    WipeFreeSpaceOptions, WipeFreeSpaceReport,
};
use broomie_monitor::{
    AgentQuotaReport, AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup,
    BackupCoverageAuditReport, BackupHealthReport, BootProfileReport, BootServiceDelta,
    CausalForensicsGraph, DeepSensorsSnapshot, DiskForecastReport, EcmpProbeConfig,
    EcmpTracerouteReport, HardwareHealthSnapshot, JunkReport, McpFirewallReport,
    MonitorExportFormat, NetworkAnomalyAlert, NetworkTimelineReport, PcapInspectReport,
    PoolHealthReport, ProBalancePassReport, ProcessBandwidthSnapshot, ProcessDetailSnapshot,
    ProcessSocketSummary, ReapAction, ReapReport, ResourceSnapshot, SentinelStatus,
    SleepBlockerEntry, SmartDegradationVelocity, SmartExtendedDiagnostics, SmartHealthGrade,
    SmartPredictiveReport, SmartStoryReport, SmartTrendDelta, SocketInspectionSnapshot,
    SsdTrimAndBenchmarkReport, TimerStatus, TriggerAlertEvent,
};
use broomie_platform::{
    ElevationCredential, FileLockReport, PickedWindowTarget, PlatformProfile, StandardPaths,
};
use broomie_recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, ConflictPolicy, DdrescueOptions,
    DdrescueProgress, DdrescueSummary, DestinationCheck, DiskImageProgress, DiskImageSummary,
    DriveEntry, DriveInspection, EmergencyEvacuationPlan, EmergencyEvacuationSummary,
    EmptyTrashSummary, FileCorruptionReport, FillModeReport, KeywordSearchReport,
    KeywordSearchRequest, LostPartitionReport, MacbTimelineReport, MdatStrategy, MediaCategory,
    NsrlFilterReport, PreMutationRollbackResult, PreviewPayload, QuarantineRestoreOutcome,
    RecoveryCandidate, RecoveryExportSummary, RecoveryScanConfig, RecoveryScanProgress,
    RecoveryScanSummary, ScanMode, SnapperDiffReport, SnapperRollbackResult, SnapshotEntry,
    SnapshotHistoryQuery, SnapshotHistoryReport, SnapshotInfo, SnapshotRef, SurfaceScanOptions,
    SurfaceScanReport, TrashItem, TrashPermissionNotice, UnifiedSnapshotDiffReport,
    UnlockCredential, UnlockVolumeInfo, VaultThinningPreview, VirtualRaidConfig,
    VirtualRaidInspection, VirtualTreeNode,
};
use broomie_storage::{
    AppSleepStateRecord, AuditChainVerificationReport, AuditRecord, BackupDrillRunRecord,
    DiskSnapshotSummary, QuarantineEntryRecord, SentinelEventRecord, SmartHistorySampleRecord,
    TriggerRuleRecord,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, AutoStartStatus};
use crate::backup_drill::{BackupDrillReport, BackupDrillRequest};
use crate::ci_clean::{CiCleanReport, CiCleanRequest};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::daemon::DaemonEndpoint;
use crate::daemon::protocol::{BackgroundJobInfo, DaemonPushEvent, DaemonStatusInfo, DaemonTopic};
use crate::diagnostics::DiagnosticEntry;
use crate::error::BroomieError;
use crate::explainer::{ExplainerKind, PlainEnglishExplanation};
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
use crate::llm::{LlmModelDescriptor, LlmProbeResult};
use crate::mcp_install::{McpClientTargetStatus, McpInstallReport, McpInstallRequest};
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
use crate::plan::CleanupPlan;
use crate::policy_code::{PolicyDiffReport, PolicyValidationReport};
use crate::policy_envelope::{
    PolicyEnvelopeDraft, PolicyEnvelopeEvalReport, PolicyEnvelopeListReport, SignedPolicyEnvelope,
};
use crate::proposal::{SignedCleanupProposal, VerifiedProposalInspection};
use crate::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
use crate::slim::{SlimCandidate, SlimExecutionOutcome};
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};
use crate::touchid::TouchIdStatus;
use crate::update::{UpdateApplyResult, UpdateCheckResult, UpdatePackage};
use crate::update_install::UpdateProgress;
use crate::upgrade::UniversalUpgradeApplyResult;

pub mod agents;
pub mod clean;
pub mod disk;
pub mod homelab;
pub mod monitor;
pub mod policy;
pub mod recovery;
pub mod system;

pub use agents::{
    AgentFlightSessionSummary, AgentsCommand, AgentsEvent, FlightRewindReport, HelperEbpfMode,
    HelperServiceCapabilities, HelperServiceStatus,
};
pub use clean::{
    CleanCommand, CleanEvent, CleanItemOutcome, CleanSummary, ScanSummary, scan_dedup_key,
};
pub use disk::{AiModelsVramReport, DiskCommand, DiskEvent};
pub use homelab::{
    CommunityRulePackSyncReport, FleetImportReport, FleetImportSource, HomelabCommand, HomelabEvent,
};
pub use monitor::{
    AlertSinkTestStatus, AutomationEvent, MAX_AUTOMATION_TIMELINE_LEN, MonitorCommand,
    MonitorEvent, NetworkContextSnapshot, OtlpPushReport,
};
pub use policy::{AccessClass, CommandDomain, CommandPolicy};
pub use recovery::{RecoveryCommand, RecoveryEvent, RecoverySessionSummary};
pub use system::{
    DatasetPackKind, DatasetStatusEntry, DevInfraInventory, SystemCommand, SystemEvent,
    VirusTotalHashVerdict, WslVhdxCompactReport,
};

pub(super) const fn default_true() -> bool {
    true
}

pub(super) const fn default_macb_cluster_window_secs() -> i64 {
    300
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
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_permanent_for_elevated: bool,
    },
    RecordElevatedAudit {
        item: Box<CleanItem>,
        outcome: String,
        error: Option<String>,
    },
    SampleResources,
    SampleResourcesLite,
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
        #[serde(skip)]
        credential: ElevationCredential,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_permanent_for_elevated: bool,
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
        #[serde(default)]
        scheduled: bool,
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
        #[serde(default)]
        run_hour: Option<u8>,
        #[serde(default)]
        run_weekday: Option<u8>,
    },
    SetHygieneProfileCategories {
        profile_name: String,
        categories: Vec<CleanerCategory>,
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
    SaveConfig(Box<BroomieConfig>),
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
    FetchPackageReleaseNotes {
        manager: String,
        name: String,
        url: String,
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
    DetectMcpClientTargets,
    InstallMcpClientConfigs {
        request: McpInstallRequest,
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
    RestoreAllAppSleep {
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
        #[serde(default)]
        trim_installed: bool,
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
    ScanRcloneDisk {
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
    /// Probes host system permissions, Full Disk Access, Touch ID, and folder access.
    ProbeSystemPermissions,
    RollbackPreMutationSnapshot {
        snapshot_ref: SnapshotRef,
    },
    TestLlmProfile {
        profile_id: String,
    },
    ListLlmModels {
        profile_id: String,
    },
    VerifyAuditChain,
    AuditBackups,
    AssessAiModelsVramFit,
    AssessAiModelsVramFitWithOptions {
        options: broomie_cleaners::VramCalculationOptions,
        #[serde(default)]
        model_path: Option<PathBuf>,
    },
    InspectLiveLocalLlms,
    UnloadLocalLlmModel {
        runtime: broomie_monitor::LocalLlmRuntimeKind,
        model_name: String,
        dry_run: bool,
    },
    DedupeAiModelWeights {
        #[serde(default)]
        clusters: Option<Vec<AiModelDuplicateCluster>>,
        dry_run: bool,
    },
    EvaluateAgentQuotas,
    ListAgentIngestSessions {
        #[serde(default = "default_ingest_sessions_limit")]
        limit: usize,
    },
    // M4 Track C & D commands
    ForecastDiskExhaustion {
        #[serde(default)]
        mount: Option<String>,
        #[serde(default)]
        lookback_days: Option<u32>,
    },
    InspectStoragePools,
    InspectNixGcRoots,
    RunFleetStatus {
        #[serde(default)]
        inventory_path: Option<PathBuf>,
        #[serde(default)]
        tag: Option<String>,
    },
    RunFleetProposals {
        #[serde(default)]
        inventory_path: Option<PathBuf>,
        #[serde(default)]
        tag: Option<String>,
    },
    ImportFleetTargets {
        source: FleetImportSource,
        #[serde(default)]
        inventory_path: Option<PathBuf>,
    },
    SyncCommunityRulePack {
        source: String,
        #[serde(default)]
        pinned_pubkey_hex: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    ValidatePolicyCode {
        path: PathBuf,
        #[serde(default)]
        repo_root: Option<PathBuf>,
    },
    DiffPolicyCode {
        path: PathBuf,
        #[serde(default)]
        repo_root: Option<PathBuf>,
    },
    RunCiClean(CiCleanRequest),
    // M5 Track E commands
    InspectPolicyEnvelopes,
    SignPolicyEnvelope(PolicyEnvelopeDraft),
    EvaluatePolicyEnvelopeDryRun {
        envelope_id: String,
    },
    RevokePolicyEnvelope {
        envelope_id: String,
    },
    // Wave 5A Monitor deep process inspector, safe process quit & snapshot export
    InspectProcessDetail {
        pid: u32,
    },
    QuitProcess {
        pid: u32,
        force: bool,
    },
    ExportMonitorSnapshot {
        path: PathBuf,
        format: MonitorExportFormat,
    },
    PushOtlpMetricsNow,
    TestAlertSinksNow,
    SampleNetworkContext,
    SamplePublicIp {
        force: bool,
    },
    GetNetworkUsage,
    ResetNetworkUsage,
    ExportNetworkUsageReport {
        path: PathBuf,
        format: broomie_monitor::NetworkUsageExportFormat,
    },
    SampleSleepBlockers,
    SampleSocketInspection,
    SampleBootProfileDeltas,
    ExportBootProfileCsv {
        path: PathBuf,
    },
    // M4 Wave 4A Resilience, Unified Snapshot Diff, SMART History & O_RDONLY Surface Scan
    RunBackupDrill(BackupDrillRequest),
    ListBackupDrillRuns {
        #[serde(default)]
        tool_kind: Option<String>,
        limit: usize,
    },
    AuditBackupCoverage,
    QuerySmartHistory {
        #[serde(default)]
        device_id: Option<String>,
        limit: usize,
    },
    RunSmartSurfaceScan {
        source_path: PathBuf,
        #[serde(default)]
        options: SurfaceScanOptions,
    },
    SearchSnapshotHistory {
        query: SnapshotHistoryQuery,
    },
    DiffUnifiedSnapshots {
        base_snapshot_id: String,
        target_snapshot_id: String,
        #[serde(default)]
        max_entries: usize,
    },
    PreviewVaultThinning {
        incoming_bytes: u64,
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
    ConfigUpdated(Box<BroomieConfig>),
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
    McpClientTargetsReady(Vec<McpClientTargetStatus>),
    McpClientConfigsInstalled(Box<McpInstallReport>),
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
    AppSleepRestoreAllReady(Box<crate::sleep_mode::AppSleepRestoreAllReport>),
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
    RcloneDiskScanReady(Box<RcloneScanReport>),
    PackageReleaseNotesReady {
        manager: String,
        name: String,
        url: String,
        notes: Option<String>,
        error: Option<String>,
    },
    RemoteUpgradePlanReady(Box<RemoteUpgradePlan>),
    RemoteUpgradeApplied(Box<RemoteUpgradeReport>),
    EcmpTracerouteReady(Box<EcmpTracerouteReport>),
    PrometheusMetricsReady {
        metrics_text: String,
    },
    NsrlKnownGoodFiltered(Box<NsrlFilterReport>),
    PreMutationSnapshotRolledBack(Box<PreMutationRollbackResult>),
    LlmProfileTested(Box<LlmProbeResult>),
    LlmModelsListed {
        profile_id: String,
        models: Vec<LlmModelDescriptor>,
    },
    AuditChainVerified(AuditChainVerificationReport),
    BackupsAudited(Box<BackupHealthReport>),
    AiModelsVramAssessed(Box<AiModelsVramReport>),
    LiveLocalLlmsReady(Box<broomie_monitor::LiveLocalLlmSnapshot>),
    LocalLlmModelUnloaded(Box<broomie_monitor::LlmUnloadOutcome>),
    AiModelWeightsDeduped(Box<AiModelReflinkDedupeReport>),
    AgentQuotasEvaluated(Box<AgentQuotaReport>),
    AgentIngestSessionsReady(Box<crate::agent_ingest::AgentIngestReport>),
    // M4 Track C & D events
    DiskForecastReady(Box<DiskForecastReport>),
    StoragePoolsInspected(Box<PoolHealthReport>),
    NixGcRootsInspected(Box<NixGcRootPinReport>),
    FleetStatusReady(Box<FleetStatusReport>),
    FleetProposalsReady(Box<FleetProposalsReport>),
    FleetTargetsImported(Box<FleetImportReport>),
    CommunityRulePackSynced(Box<CommunityRulePackSyncReport>),
    PolicyCodeValidated(Box<PolicyValidationReport>),
    PolicyCodeDiffed(Box<PolicyDiffReport>),
    CiCleanCompleted(Box<CiCleanReport>),
    // M5 Track E events
    PolicyEnvelopesListed(Box<PolicyEnvelopeListReport>),
    PolicyEnvelopeSigned(Box<SignedPolicyEnvelope>),
    PolicyEnvelopeDryRunReady(Box<PolicyEnvelopeEvalReport>),
    PolicyEnvelopeRevoked {
        envelope_id: String,
    },
    // Wave 5A Monitor deep process inspector, safe process quit & snapshot export
    ProcessDetailReady(Box<ProcessDetailSnapshot>),
    ProcessQuitResult {
        pid: u32,
        force: bool,
        succeeded: bool,
        message: String,
    },
    MonitorSnapshotExported {
        path: PathBuf,
        format: MonitorExportFormat,
        bytes_written: u64,
    },
    OtlpPushCompleted(OtlpPushReport),
    AlertSinksTested {
        results: Vec<AlertSinkTestStatus>,
        tested_at: DateTime<Utc>,
    },
    NetworkContextReady(Box<NetworkContextSnapshot>),
    PublicIpReady {
        ip: Option<String>,
        sampled_at: DateTime<Utc>,
    },
    NetworkUsageUpdated(broomie_monitor::NetworkUsageSnapshot),
    NetworkUsageExported {
        path: PathBuf,
        format: broomie_monitor::NetworkUsageExportFormat,
    },
    SleepBlockersReady(Vec<SleepBlockerEntry>),
    SocketInspectionReady(Box<SocketInspectionSnapshot>),
    BootProfileDeltasReady(Vec<BootServiceDelta>),
    BootProfileCsvExported {
        path: PathBuf,
        bytes_written: u64,
    },
    // M4 Wave 4A Resilience, Unified Snapshot Diff, SMART History & O_RDONLY Surface Scan
    BackupDrillCompleted(Box<BackupDrillReport>),
    BackupDrillRunsListed(Vec<BackupDrillRunRecord>),
    BackupCoverageAudited(Box<BackupCoverageAuditReport>),
    SmartHistoryReady {
        samples: Vec<SmartHistorySampleRecord>,
        velocities: Vec<SmartDegradationVelocity>,
        extended: Vec<SmartExtendedDiagnostics>,
    },
    SmartSurfaceScanReady(Box<SurfaceScanReport>),
    SnapshotHistoryReady(Box<SnapshotHistoryReport>),
    UnifiedSnapshotDiffReady(Box<UnifiedSnapshotDiffReport>),
    VaultThinningPreviewReady(Box<VaultThinningPreview>),
    AutomationEventRecorded(AutomationEvent),
    Error(String),
    SystemPermissionsProbed(broomie_platform::permissions::SystemPermissionsSnapshot),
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

    /// Returns `true` when the connected daemon is a GUI-managed `--broomie-daemon-child`
    /// helper process (rather than an external CLI/service daemon).
    fn is_gui_managed_child(&self) -> bool {
        false
    }

    /// Subscribes to daemon Pub/Sub push events for `topics` (empty = all topics).
    async fn subscribe_events(
        &self,
        _topics: Vec<DaemonTopic>,
    ) -> Result<tokio::sync::broadcast::Receiver<DaemonPushEvent>, BroomieError> {
        Err(BroomieError::Other(
            "daemon push event subscription is not supported by this backend".to_string(),
        ))
    }

    /// Unsubscribes from daemon Pub/Sub push events for `topics` (empty = all topics).
    async fn unsubscribe_events(
        &self,
        _topics: Vec<DaemonTopic>,
    ) -> Result<Vec<DaemonTopic>, BroomieError> {
        Ok(Vec::new())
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

    /// Dispatches a completion/failure alert for a daemon background job (no-op for read-only/mock backends).
    fn notify_background_job_finished(&self, _title: String, _message: String, _is_failure: bool) {}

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

    /// Returns a shared writable [`broomie_storage::StorageDb`] handle when backed by one.
    fn storage_arc(&self) -> Option<Arc<broomie_storage::StorageDb>> {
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

const fn default_ingest_sessions_limit() -> usize {
    25
}
