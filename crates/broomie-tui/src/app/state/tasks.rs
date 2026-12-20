use std::cmp::Reverse;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use broomie_core::cleaners::CleanItem;
use broomie_core::platform::ElevationPlan;
use broomie_core::{
    BackendMode, BackgroundJobInfo, BackgroundJobState, BreadcrumbKind, CoreCommand, DeletionMode,
    DiagnosticCounts, DiagnosticEntry, DiagnosticEnvironment, DiagnosticLevel, DiagnosticOrigin,
    Language, UpdateInstallTarget, UpdatePackage, current_build_target, current_git_sha,
    current_session_id, global_breadcrumbs, is_benign_upstream_diagnostic,
    is_resolved_historical_schema_warning, record_breadcrumb,
};
use chrono::Utc;

use crate::app::permissions::PermissionId;
use crate::app::runtime::TaskKind;
use crate::components::toasts::{MAX_QUEUED_TOASTS, ToastNotification, toast_ttl};
use crate::i18n::{tr, tr_fmt};

use super::*;

/// Side-effect returned by [`AppState::apply_action`] for the runtime loop to execute.
#[derive(Debug, Clone)]
pub enum TuiEffect {
    DispatchCore(CoreCommand),
    RunElevated {
        item: Box<CleanItem>,
        plan: Box<ElevationPlan>,
    },
    RunElevatedCore(CoreCommand),
    CopyClipboard(String),
    ImportCleanerMlFile(PathBuf),
    InstallRulePackFile {
        path: PathBuf,
        dry_run: bool,
    },
    ExportCleanReportMarkdown(PathBuf),
    ExportCleanupPlanJson(PathBuf),
    VerifyCleanupPlanJson(PathBuf),
    EmitCleanupScript {
        path: PathBuf,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    ImportWinapp2File {
        path: PathBuf,
        expected_sha256: Option<String>,
        dry_run: bool,
    },
    RefreshDaemonJobs,
    SilentRefreshDaemonJobs,
    CancelDaemonJob(String),
    CancelActiveTask(TaskKind),
    ShutdownDaemon {
        graceful: bool,
    },
    PrepareAndApplyForceUpdate {
        repo: String,
        target_package: UpdatePackage,
    },
    PrepareAndApplyNormalUpdate {
        repo: String,
        target_package: UpdatePackage,
    },
    ProbeSystemPermissions {
        probe_user_folders: bool,
    },
    ProbePasswordlessElevation {
        probe_gen: u64,
    },
    ResolveElevationAfterConfirm(Box<ElevationModal>),
    GrantSystemPermission(PermissionId),
    StabilizeMacosSigning,
    InspectDevCacheSweepSteps {
        stale_days: u64,
    },
    Quit,
}

/// Foreground task slots used to keep `is_busy` accurate across concurrent commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BusyOp {
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    HygieneTimer,
    TouchId,
    UniversalApps,
    DaemonControl,
    Reap,
    DiskTree,
    DiskLargeOld,
    DiskDuplicates,
    DiskMediaDuplicates,
    DiskBrokenFiles,
    ZeroLossDedupe,
    DiskSnapshotSave,
    DiskSnapshotDiff,
    DiskSnapshotDelete,
    DiskSnapshotExport,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    AppFactoryReset,
    ForcedUninstall,
    SentinelStatus,
    SentinelService,
    SentinelEvents,
    SentinelLeftovers,
    AutoStartStatus,
    AutoStartSet,
    Optimizations,
    ApplyOptimization,
    Uninstall,
    UpdateCheck,
    UpdateApply,
    RecoveryTrash,
    RecoveryEmptyTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
    CleanupPlan,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
    PersistenceAudit,
    VirusTotalLookup,
    FileMetadataInspect,
    FileMetadataScrub,
    OsTraces,
    SecretHygiene,
    FixSshPermissions,
    PrivacyPermissions,
    VolumeSpaceBreakdown,
    UniversalUpgradePlan,
    UniversalUpgradeApply,
    MachineBundleExport,
    MachineBundleDiff,
    RecoveryDdrescue,
    RecoveryLostPartitions,
    InstallBaseline,
    InstallDiff,
    InstallTraces,
    InstallTraceDelete,
    VaultProtect,
    VaultList,
    VaultRestore,
    VaultPrune,
    Mp4Repair,
    SpaceReclaimedAnalytics,
    SmartCareContext,
    CleanerMlImport,
    CommunityRuleInstall,
    PackageOwnership,
    AgentUsage,
    McpSecurity,
    McpPinBaseline,
    McpSecretMigrate,
    McpFirewall,
    FlightSessions,
    FlightCheckpoint,
    FlightRewind,
    WorktreeReflink,
    ProposalPropose,
    ProposalVerify,
    ProposalApply,
    CausalForensics,
    HelperStatus,
    HelperInstall,
    // v0.13.0 ops
    FileLocks,
    AggregatedApps,
    TriggerRules,
    TriggersEvaluate,
    AppSleep,
    ProBalance,
    NetworkTimeline,
    NetworkAnomalies,
    NetworkPcap,
    Winapp2Import,
    ExplainEntity,
    PickWindowTarget,
    BatchUninstall,
    FilenameSanitize,
    MediaElfHygiene,
    WipeFreeSpace,
    PupScan,
    Quarantine,
    BundleVerify,
    DatasetStatus,
    // v0.14.0 ops
    RecoveryUnlockVolume,
    RecoveryDdrescueDomainMap,
    RecoveryDdrescueFill,
    RecoveryBadSectorImpact,
    RecoveryMacbTimeline,
    RecoveryKeywordSearch,
    RecoverySnapperDiff,
    RecoverySnapperRollback,
    RecoveryCarvingRules,
    SmartStoryBenchmark,
    RmaDiagnosticExport,
    EmergencyEvacuationPlan,
    EmergencyEvacuationRun,
    AcrVideoStitch,
    VirtualRaidScan,
    RemoteDiskSsh,
    RemoteUpgradePlan,
    RemoteUpgradeApply,
    EcmpTraceroute,
    PrometheusMetrics,
    // M4 Track C & D ops
    DiskForecast,
    StoragePools,
    NixGcRoots,
    FleetStatus,
    FleetProposals,
    QuitProcess,
    ExportMonitorSnapshot,
    ExportBootProfileCsv,
    PushOtlpMetrics,
    TestAlertSinks,
}

impl BusyOp {
    /// Returns `true` for Tier 1 critical mutations, recovery writes, and self-updates.
    pub fn is_mutation_priority(self) -> bool {
        matches!(
            self,
            Self::Clean
                | Self::SmartCareApply
                | Self::HygieneProfile
                | Self::UpdateApply
                | Self::RecoveryExport
                | Self::RecoveryEmptyTrash
                | Self::RecoveryImage
                | Self::RecoveryDdrescue
                | Self::Uninstall
                | Self::BatchUninstall
                | Self::ApplyOptimization
                | Self::UniversalUpgradeApply
                | Self::WipeFreeSpace
                | Self::EmergencyEvacuationRun
                | Self::RemoteUpgradeApply
                | Self::AppFactoryReset
                | Self::ForcedUninstall
                | Self::ZeroLossDedupe
                | Self::WorktreeReflink
                | Self::FixSshPermissions
                | Self::FileMetadataScrub
                | Self::Quarantine
                | Self::VaultRestore
                | Self::VaultPrune
                | Self::Mp4Repair
                | Self::AcrVideoStitch
                | Self::Reap
                | Self::ProposalApply
                | Self::RecoverySnapperRollback
                | Self::McpSecretMigrate
                | Self::QuitProcess
        )
    }

    /// Returns `true` when this task belongs to the user's currently active tab (Tier 2).
    pub fn belongs_to_tab(self, tab: TabId) -> bool {
        match tab {
            TabId::Dashboard => matches!(
                self,
                Self::CleanerScan
                    | Self::SmartCareScan
                    | Self::Optimizations
                    | Self::SpaceReclaimedAnalytics
                    | Self::SmartCareContext
            ),
            TabId::Cleaner => matches!(
                self,
                Self::CleanerScan
                    | Self::ExternalVolumeScan
                    | Self::SmartCareScan
                    | Self::OsTraces
                    | Self::PupScan
                    | Self::CleanerMlImport
                    | Self::CommunityRuleInstall
            ),
            TabId::DevCaches => matches!(
                self,
                Self::CleanerScan
                    | Self::AiModels
                    | Self::AgentStorage
                    | Self::GitHygiene
                    | Self::DevInfra
            ),
            TabId::Disk => matches!(
                self,
                Self::DiskTree
                    | Self::DiskLargeOld
                    | Self::DiskDuplicates
                    | Self::DiskMediaDuplicates
                    | Self::DiskBrokenFiles
                    | Self::DiskSnapshotSave
                    | Self::DiskSnapshotDiff
                    | Self::DiskSnapshotDelete
                    | Self::DiskSnapshotExport
                    | Self::VolumeSpaceBreakdown
                    | Self::PackageOwnership
                    | Self::FilenameSanitize
                    | Self::MediaElfHygiene
                    | Self::RemoteDiskSsh
            ),
            TabId::Apps => matches!(
                self,
                Self::ToolsApps
                    | Self::ToolsInstalledApps
                    | Self::ToolsOrphans
                    | Self::ToolsOutdated
                    | Self::ToolsStartup
                    | Self::UniversalUpgradePlan
                    | Self::RemoteUpgradePlan
                    | Self::InstallBaseline
                    | Self::InstallDiff
                    | Self::InstallTraces
                    | Self::InstallTraceDelete
                    | Self::BundleVerify
                    | Self::PersistenceAudit
                    | Self::UniversalApps
            ),
            TabId::Optimize => matches!(
                self,
                Self::Optimizations
                    | Self::SecretHygiene
                    | Self::PrivacyPermissions
                    | Self::HygieneTimer
                    | Self::TouchId
                    | Self::FileMetadataInspect
            ),
            TabId::Recovery => matches!(
                self,
                Self::RecoveryTrash
                    | Self::RecoverySnapshots
                    | Self::RecoverySnapshotBrowse
                    | Self::RecoveryDrives
                    | Self::RecoverySourceInspect
                    | Self::RecoveryScan
                    | Self::RecoverySessions
                    | Self::RecoverySessionLoad
                    | Self::RecoverySessionDelete
                    | Self::RecoveryLostPartitions
                    | Self::RecoveryUnlockVolume
                    | Self::RecoveryDdrescueDomainMap
                    | Self::RecoveryDdrescueFill
                    | Self::RecoveryBadSectorImpact
                    | Self::RecoveryMacbTimeline
                    | Self::RecoveryKeywordSearch
                    | Self::RecoverySnapperDiff
                    | Self::RecoveryCarvingRules
                    | Self::VaultProtect
                    | Self::VaultList
                    | Self::EmergencyEvacuationPlan
            ),
            TabId::Monitor => matches!(
                self,
                Self::NetworkTimeline
                    | Self::NetworkAnomalies
                    | Self::NetworkPcap
                    | Self::TriggerRules
                    | Self::TriggersEvaluate
                    | Self::AppSleep
                    | Self::ProBalance
                    | Self::FileLocks
                    | Self::AggregatedApps
                    | Self::SmartStoryBenchmark
                    | Self::RmaDiagnosticExport
                    | Self::EcmpTraceroute
                    | Self::PrometheusMetrics
                    | Self::PushOtlpMetrics
                    | Self::TestAlertSinks
                    | Self::PickWindowTarget
            ),
            TabId::Agents => matches!(
                self,
                Self::AgentsScan
                    | Self::AgentUsage
                    | Self::McpSecurity
                    | Self::McpPinBaseline
                    | Self::McpFirewall
                    | Self::FlightSessions
                    | Self::FlightCheckpoint
                    | Self::FlightRewind
                    | Self::ProposalPropose
                    | Self::ProposalVerify
            ),
            TabId::JunkRadar => matches!(
                self,
                Self::Snapshot
                    | Self::JunkReport
                    | Self::RadarTimer
                    | Self::SentinelStatus
                    | Self::SentinelService
                    | Self::SentinelEvents
                    | Self::SentinelLeftovers
                    | Self::AuditLogs
                    | Self::CausalForensics
            ),
            TabId::Settings => matches!(
                self,
                Self::AutoStartStatus
                    | Self::AutoStartSet
                    | Self::DiagnosticLogs
                    | Self::DatasetStatus
                    | Self::HelperStatus
                    | Self::HelperInstall
                    | Self::DaemonControl
                    | Self::Winapp2Import
                    | Self::VirusTotalLookup
                    | Self::ExplainEntity
            ),
            TabId::Schedules => matches!(self, Self::HygieneProfile | Self::HygieneTimer),
            TabId::Update => matches!(self, Self::UpdateCheck),
            TabId::About => false,
        }
    }

    /// Returns `true` for Tier 4 background/secondary probes.
    pub fn is_secondary_probe(self) -> bool {
        matches!(
            self,
            Self::DaemonControl
                | Self::HelperStatus
                | Self::SentinelStatus
                | Self::AutoStartStatus
                | Self::DiagnosticLogs
                | Self::SpaceReclaimedAnalytics
                | Self::SmartCareContext
        )
    }

    /// Returns `true` when this task supports explicit user cancellation.
    pub fn is_cancellable_task(self) -> bool {
        !matches!(self, Self::DaemonControl)
    }

    /// Returns the canonical [`TaskKind`] associated with this [`BusyOp`].
    pub fn default_task_kind(self) -> TaskKind {
        match self {
            Self::CleanerScan => TaskKind::CleanerScan,
            Self::ExternalVolumeScan => TaskKind::ExternalVolumeScan,
            Self::SmartCareScan => TaskKind::SmartCareScan,
            Self::Clean => TaskKind::Clean,
            Self::SmartCareApply => TaskKind::SmartCareApply,
            Self::HygieneProfile => TaskKind::HygieneProfile,
            Self::HygieneTimer => TaskKind::HygieneTimerStatus,
            Self::TouchId => TaskKind::TouchIdStatus,
            Self::UniversalApps => TaskKind::UniversalAppsScan,
            Self::DaemonControl => TaskKind::GetHelperStatus,
            Self::Reap => TaskKind::Reap,
            Self::DiskTree => TaskKind::DiskTree,
            Self::DiskLargeOld => TaskKind::DiskLargeOld,
            Self::DiskDuplicates => TaskKind::DiskDuplicates,
            Self::DiskMediaDuplicates => TaskKind::MediaDuplicates,
            Self::DiskBrokenFiles => TaskKind::BrokenFiles,
            Self::ZeroLossDedupe => TaskKind::ZeroLossDedupe,
            Self::DiskSnapshotSave => TaskKind::SaveDiskSnapshot,
            Self::DiskSnapshotDiff => TaskKind::DiffDiskSnapshots,
            Self::DiskSnapshotDelete => TaskKind::DeleteDiskSnapshot,
            Self::DiskSnapshotExport => TaskKind::ExportDiskSnapshotNcdu,
            Self::AgentsScan => TaskKind::AgentsScan,
            Self::Snapshot => TaskKind::Snapshot,
            Self::JunkReport => TaskKind::JunkReport,
            Self::RadarTimer => TaskKind::RadarTimerStatus,
            Self::AuditLogs => TaskKind::AuditLogs,
            Self::DiagnosticLogs => TaskKind::DiagnosticLogs,
            Self::ToolsApps => TaskKind::ToolsApps,
            Self::ToolsInstalledApps => TaskKind::ToolsInstalledApps,
            Self::ToolsOrphans => TaskKind::ToolsOrphans,
            Self::ToolsOutdated => TaskKind::ToolsOutdated,
            Self::ToolsStartup => TaskKind::ToolsStartup,
            Self::AppFactoryReset => TaskKind::AppFactoryReset,
            Self::ForcedUninstall => TaskKind::ForcedUninstall,
            Self::SentinelStatus => TaskKind::SentinelStatus,
            Self::SentinelService => TaskKind::SentinelService,
            Self::SentinelEvents => TaskKind::SentinelEvents,
            Self::SentinelLeftovers => TaskKind::SentinelLeftovers,
            Self::AutoStartStatus => TaskKind::AutoStartStatus,
            Self::AutoStartSet => TaskKind::AutoStartSet,
            Self::Optimizations => TaskKind::ScanOptimizations,
            Self::ApplyOptimization => TaskKind::ApplyOptimization,
            Self::Uninstall => TaskKind::Uninstall,
            Self::UpdateCheck => TaskKind::UpdateCheck,
            Self::UpdateApply => TaskKind::UpdateApply,
            Self::RecoveryTrash => TaskKind::RecoveryTrash,
            Self::RecoveryEmptyTrash => TaskKind::RecoveryEmptyTrash,
            Self::RecoverySnapshots => TaskKind::RecoverySnapshots,
            Self::RecoverySnapshotBrowse => TaskKind::RecoverySnapshotBrowse,
            Self::RecoveryDrives => TaskKind::RecoveryDrives,
            Self::RecoverySourceInspect => TaskKind::RecoverySourceInspect,
            Self::RecoveryScan => TaskKind::RecoveryScan,
            Self::RecoveryExport => TaskKind::RecoveryExport,
            Self::RecoveryImage => TaskKind::RecoveryImage,
            Self::RecoverySessions => TaskKind::RecoverySessions,
            Self::RecoverySessionLoad => TaskKind::RecoverySessionLoad,
            Self::RecoverySessionDelete => TaskKind::RecoverySessionDelete,
            Self::CleanupPlan => TaskKind::GenerateCleanupPlan,
            Self::AiModels => TaskKind::ScanAiModels,
            Self::AgentStorage => TaskKind::ScanAgentStorage,
            Self::GitHygiene => TaskKind::ScanGitHygiene,
            Self::DevInfra => TaskKind::ScanDevInfra,
            Self::PersistenceAudit => TaskKind::AuditPersistence,
            Self::VirusTotalLookup => TaskKind::LookupVirusTotalHash,
            Self::FileMetadataInspect => TaskKind::InspectFileMetadata,
            Self::FileMetadataScrub => TaskKind::ScrubFileMetadata,
            Self::OsTraces => TaskKind::ScanOsTraces,
            Self::SecretHygiene => TaskKind::AuditSecretHygiene,
            Self::FixSshPermissions => TaskKind::FixSshKeyPermissions,
            Self::PrivacyPermissions => TaskKind::AuditPrivacyPermissions,
            Self::VolumeSpaceBreakdown => TaskKind::InspectVolumeSpaceBreakdown,
            Self::UniversalUpgradePlan => TaskKind::PlanUniversalUpgrade,
            Self::UniversalUpgradeApply => TaskKind::ApplyUniversalUpgrade,
            Self::MachineBundleExport => TaskKind::ExportMachineBundle,
            Self::MachineBundleDiff => TaskKind::DiffMachineBundles,
            Self::RecoveryDdrescue => TaskKind::CreateDdrescueImage,
            Self::RecoveryLostPartitions => TaskKind::SearchLostPartitions,
            Self::InstallBaseline => TaskKind::CaptureInstallBaseline,
            Self::InstallDiff => TaskKind::DiffAndSaveInstallTrace,
            Self::InstallTraces => TaskKind::ListInstallTraces,
            Self::InstallTraceDelete => TaskKind::DeleteInstallTrace,
            Self::VaultProtect => TaskKind::ProtectFileInVault,
            Self::VaultList => TaskKind::ListVaultEntries,
            Self::VaultRestore => TaskKind::RestoreVaultEntry,
            Self::VaultPrune => TaskKind::PruneVaultExpired,
            Self::Mp4Repair => TaskKind::RepairMp4WithReference,
            Self::SpaceReclaimedAnalytics => TaskKind::GetSpaceReclaimedAnalytics,
            Self::SmartCareContext => TaskKind::EvaluateSmartCareContext,
            Self::CleanerMlImport => TaskKind::ImportCleanerMlXml,
            Self::CommunityRuleInstall => TaskKind::InstallCommunityRulePack,
            Self::PackageOwnership => TaskKind::InspectPackageDiskOwnership,
            Self::AgentUsage => TaskKind::ScanAgentUsage,
            Self::McpSecurity => TaskKind::AuditMcpSecurity,
            Self::McpPinBaseline => TaskKind::PinMcpBaseline,
            Self::McpSecretMigrate => TaskKind::MigrateMcpSecret,
            Self::McpFirewall => TaskKind::SampleMcpFirewall,
            Self::FlightSessions => TaskKind::ListAgentFlightSessions,
            Self::FlightCheckpoint => TaskKind::CaptureAgentFlightCheckpoint,
            Self::FlightRewind => TaskKind::RewindAgentFlightSession,
            Self::WorktreeReflink => TaskKind::DeduplicateWorktreeReflinks,
            Self::ProposalPropose => TaskKind::ProposeSignedCleanupPlan,
            Self::ProposalVerify => TaskKind::VerifySignedCleanupProposal,
            Self::ProposalApply => TaskKind::ApplySignedCleanupProposal,
            Self::CausalForensics => TaskKind::BuildCausalForensicsGraph,
            Self::HelperStatus => TaskKind::GetHelperStatus,
            Self::HelperInstall => TaskKind::InstallHelperService,
            Self::FileLocks => TaskKind::InspectFileLocks,
            Self::AggregatedApps => TaskKind::SampleAggregatedApps,
            Self::TriggerRules => TaskKind::ListTriggerRules,
            Self::TriggersEvaluate => TaskKind::EvaluateTriggersNow,
            Self::AppSleep => TaskKind::ListAppSleepStates,
            Self::ProBalance => TaskKind::RunProBalancePass,
            Self::NetworkTimeline => TaskKind::SampleNetworkTimeline,
            Self::NetworkAnomalies => TaskKind::SampleNetworkAnomalies,
            Self::NetworkPcap => TaskKind::InspectNetworkPcap,
            Self::Winapp2Import => TaskKind::ImportWinapp2Ini,
            Self::ExplainEntity => TaskKind::ExplainEntity,
            Self::PickWindowTarget => TaskKind::PickWindowTarget,
            Self::BatchUninstall => TaskKind::RunBatchSilentUninstall,
            Self::FilenameSanitize => TaskKind::ScanFilenameSanitize,
            Self::MediaElfHygiene => TaskKind::ScanCorruptedVideosAndElf,
            Self::WipeFreeSpace => TaskKind::WipeFreeSpace,
            Self::PupScan => TaskKind::ScanPupThreats,
            Self::Quarantine => TaskKind::ListQuarantineEntries,
            Self::BundleVerify => TaskKind::VerifyMachineBundle,
            Self::DatasetStatus => TaskKind::ListDatasetStatuses,
            Self::RecoveryUnlockVolume => TaskKind::UnlockEncryptedVolume,
            Self::RecoveryDdrescueDomainMap => TaskKind::GenerateDdrescueDomainMapfile,
            Self::RecoveryDdrescueFill => TaskKind::ApplyDdrescueFillMode,
            Self::RecoveryBadSectorImpact => TaskKind::AnalyzeDdrescueBadSectorImpact,
            Self::RecoveryMacbTimeline => TaskKind::BuildRecoveryMacbTimeline,
            Self::RecoveryKeywordSearch => TaskKind::SearchUnallocatedKeywords,
            Self::RecoverySnapperDiff => TaskKind::DiffSnapperSnapshots,
            Self::RecoverySnapperRollback => TaskKind::RollbackSnapperSnapshot,
            Self::RecoveryCarvingRules => TaskKind::ReloadExternalCarvingRules,
            Self::SmartStoryBenchmark => TaskKind::ProbeSmartStoryAndBenchmark,
            Self::RmaDiagnosticExport => TaskKind::ExportRmaDiagnosticBundle,
            Self::EmergencyEvacuationPlan => TaskKind::PlanEmergencyEvacuation,
            Self::EmergencyEvacuationRun => TaskKind::ExecuteEmergencyEvacuation,
            Self::AcrVideoStitch => TaskKind::StitchCameraVideoAcr,
            Self::VirtualRaidScan => TaskKind::ScanVirtualRaid,
            Self::RemoteDiskSsh => TaskKind::ScanRemoteDiskSsh,
            Self::RemoteUpgradePlan => TaskKind::PlanRemoteUpgrade,
            Self::RemoteUpgradeApply => TaskKind::ApplyRemoteUpgrade,
            Self::EcmpTraceroute => TaskKind::RunEcmpTraceroute,
            Self::PrometheusMetrics => TaskKind::RenderPrometheusMetrics,
            Self::DiskForecast => TaskKind::ForecastDiskExhaustion,
            Self::StoragePools => TaskKind::InspectStoragePools,
            Self::NixGcRoots => TaskKind::InspectNixGcRoots,
            Self::FleetStatus => TaskKind::RunFleetStatus,
            Self::FleetProposals => TaskKind::RunFleetProposals,
            Self::QuitProcess => TaskKind::QuitProcess,
            Self::ExportMonitorSnapshot => TaskKind::ExportMonitorSnapshot,
            Self::ExportBootProfileCsv => TaskKind::ExportBootProfileCsv,
            Self::PushOtlpMetrics => TaskKind::PushOtlpMetricsNow,
            Self::TestAlertSinks => TaskKind::TestAlertSinksNow,
        }
    }

    /// Returns a concise localized display title for the unified bottom progress bar.
    pub fn display_title(self, lang: Language) -> String {
        let key = match self {
            Self::CleanerScan | Self::ExternalVolumeScan | Self::OsTraces | Self::PupScan => {
                "tab.cleaner"
            }
            Self::SmartCareScan | Self::SmartCareApply | Self::SmartCareContext => "tab.dashboard",
            Self::Clean | Self::WipeFreeSpace => "status.cleaning",
            Self::Reap => "status.reaping",
            Self::Uninstall
            | Self::BatchUninstall
            | Self::AppFactoryReset
            | Self::ForcedUninstall => "status.uninstalling",
            Self::ApplyOptimization | Self::HygieneProfile | Self::ProBalance => {
                "status.optimizing"
            }
            Self::DiskTree => "disk.tree",
            Self::DiskLargeOld => "disk.large_old",
            Self::DiskDuplicates | Self::ZeroLossDedupe => "disk.duplicates",
            Self::DiskMediaDuplicates => "disk.media_duplicates",
            Self::DiskBrokenFiles => "disk.empty_broken",
            Self::AiModels
            | Self::AgentStorage
            | Self::GitHygiene
            | Self::DevInfra
            | Self::NixGcRoots => "tab.dev_caches",
            Self::RecoveryDdrescue
            | Self::RecoveryDdrescueDomainMap
            | Self::RecoveryDdrescueFill => "recovery.ddrescue.title",
            Self::RecoveryScan
            | Self::RecoveryImage
            | Self::RecoveryExport
            | Self::RecoveryTrash
            | Self::RecoveryEmptyTrash
            | Self::RecoverySnapshots
            | Self::RecoverySnapshotBrowse
            | Self::RecoveryDrives
            | Self::RecoverySourceInspect
            | Self::RecoverySessions
            | Self::RecoverySessionLoad
            | Self::RecoverySessionDelete
            | Self::RecoveryLostPartitions
            | Self::RecoveryUnlockVolume
            | Self::RecoveryBadSectorImpact
            | Self::RecoveryMacbTimeline
            | Self::RecoveryKeywordSearch
            | Self::RecoverySnapperDiff
            | Self::RecoverySnapperRollback
            | Self::RecoveryCarvingRules
            | Self::EmergencyEvacuationPlan
            | Self::EmergencyEvacuationRun
            | Self::VirtualRaidScan => "tab.recovery",
            Self::UpdateCheck => "update.checking",
            Self::UpdateApply => "update.progress_title",
            Self::AgentsScan
            | Self::AgentUsage
            | Self::McpSecurity
            | Self::McpPinBaseline
            | Self::McpSecretMigrate
            | Self::McpFirewall
            | Self::FlightSessions
            | Self::FlightCheckpoint
            | Self::FlightRewind
            | Self::ProposalPropose
            | Self::ProposalVerify
            | Self::ProposalApply => "tab.agents",
            Self::JunkReport | Self::Snapshot | Self::RadarTimer | Self::CausalForensics => {
                "tab.junk_radar"
            }
            Self::ToolsApps
            | Self::ToolsInstalledApps
            | Self::ToolsOrphans
            | Self::ToolsOutdated
            | Self::ToolsStartup
            | Self::UniversalUpgradePlan
            | Self::UniversalUpgradeApply
            | Self::RemoteUpgradePlan
            | Self::RemoteUpgradeApply
            | Self::PersistenceAudit => "nav.section.apps_uninstaller",
            Self::FleetStatus
            | Self::FleetProposals
            | Self::QuitProcess
            | Self::ExportMonitorSnapshot
            | Self::ExportBootProfileCsv
            | Self::PushOtlpMetrics
            | Self::TestAlertSinks => "tab.monitor",
            Self::Optimizations | Self::SecretHygiene | Self::PrivacyPermissions => {
                "nav.section.optimize_short"
            }
            Self::DiskForecast | Self::StoragePools => "tab.monitor",
            Self::DiagnosticLogs | Self::AuditLogs => "tab.logs",
            Self::DaemonControl => "hud.jobs",
            _ => "status.scanning",
        };
        tr(lang, key).to_string()
    }
}

/// Structured active local TUI task displayed in the unified bottom progress bar and Jobs overlay.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveTuiTask {
    pub op: BusyOp,
    pub kind: TaskKind,
    pub label: String,
    pub detail: String,
    pub started_at: Instant,
    pub progress_fraction: Option<f32>,
    pub cancellable: bool,
    pub started_order: u64,
}

/// Brief 2.5s completion flash notice shown after the last visible task finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedTuiJobNotice {
    pub label: String,
    pub duration_secs: u64,
    pub cancelled: bool,
    pub failed: bool,
    pub expires_at: Instant,
}

/// Origin of the primary item selected for the unified bottom progress bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiBottomJobSource {
    LocalTuiOp(BusyOp, TaskKind),
    DaemonJob(String),
    SyntheticBusy,
    CompletedNotice,
}

/// Snapshot rendered by the single 1-row unified bottom progress bar.
#[derive(Debug, Clone, PartialEq)]
pub struct TuiBottomProgressView {
    pub source: TuiBottomJobSource,
    pub priority: u8,
    pub title: String,
    pub detail: String,
    pub progress_fraction: Option<f32>,
    pub elapsed_secs: u64,
    pub cancellable: bool,
    pub active_count: usize,
    pub completed_notice: Option<CompletedTuiJobNotice>,
}

/// Formats an elapsed duration compactly (`4s` / `1m 12s`).
pub fn format_elapsed_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}m {rem:02}s")
    }
}

/// Summary of the most recent SSH key permission fix operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPermFixSummary {
    pub path: PathBuf,
    pub previous_mode: Option<u32>,
    pub new_mode: Option<u32>,
    pub dry_run: bool,
    pub detail: String,
}

impl AppState {
    pub fn set_banner(&mut self, level: StatusLevel, message: impl Into<String>) {
        let msg = message.into();
        if matches!(
            level,
            StatusLevel::Error | StatusLevel::Warning | StatusLevel::Success
        ) {
            self.push_toast(level, "broomie", msg.clone());
        }
        self.status_banner = Some(StatusBanner {
            level,
            message: msg,
        });
    }

    pub(in crate::app) fn set_banner_only(
        &mut self,
        level: StatusLevel,
        message: impl Into<String>,
    ) {
        self.status_banner = Some(StatusBanner {
            level,
            message: message.into(),
        });
    }

    /// Returns the active Large/Old file size threshold in MiB.
    pub fn large_threshold_mb(&self) -> u64 {
        LARGE_FILE_THRESHOLDS_MB[self.large_threshold_idx % LARGE_FILE_THRESHOLDS_MB.len()]
    }

    /// Returns the active Large/Old file size threshold in bytes.
    pub fn large_threshold_bytes(&self) -> u64 {
        self.large_threshold_mb() * 1024 * 1024
    }

    /// Pushes a floating toast notification, deduplicating identical active `(level, message)` toasts.
    pub fn push_toast(
        &mut self,
        level: StatusLevel,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now = Instant::now();
        let expires_at = now + toast_ttl(level);

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|t| t.level == level && t.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.expires_at = expires_at;
            existing.source = source;
            return;
        }

        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.insert(
            0,
            ToastNotification {
                id,
                level,
                source,
                message,
                repeat_count: 1,
                expires_at,
            },
        );
        self.toasts.truncate(MAX_QUEUED_TOASTS);
    }

    /// Records a diagnostic entry newest-first (capped at 500), updating unread error badge and optional toast.
    pub fn push_diagnostic(&mut self, entry: DiagnosticEntry, emit_toast: bool) {
        if is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message) {
            return;
        }
        const BURST_WINDOW_SECS: i64 = 60;

        if entry.id > 0
            && let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| e.id == entry.id)
        {
            existing.occurrence_count = existing.occurrence_count.max(entry.occurrence_count);
            existing.first_seen_at = match (existing.first_seen_at, entry.first_seen_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            existing.last_seen_at = match (existing.last_seen_at, entry.last_seen_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            existing.timestamp = existing.timestamp.max(entry.timestamp);
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if existing.os_errno.is_none() {
                existing.os_errno = entry.os_errno;
            }
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            return;
        }

        let burst_match = self.diagnostic_logs.iter_mut().take(32).find(|e| {
            !e.is_persisted_history()
                && !entry.is_persisted_history()
                && e.level == entry.level
                && e.source == entry.source
                && e.message == entry.message
                && e.category == entry.category
                && e.callsite == entry.callsite
                && entry
                    .timestamp
                    .signed_duration_since(e.timestamp)
                    .num_seconds()
                    .abs()
                    <= BURST_WINDOW_SECS
        });
        if let Some(existing) = burst_match {
            let bump = entry.occurrence_count.max(1);
            existing.occurrence_count = existing.occurrence_count.saturating_add(bump);
            let earliest = existing
                .first_seen_at
                .unwrap_or(existing.timestamp)
                .min(entry.first_seen_at.unwrap_or(entry.timestamp));
            let latest = existing
                .last_seen_at
                .unwrap_or(existing.timestamp)
                .max(entry.last_seen_at.unwrap_or(entry.timestamp));
            existing.first_seen_at = Some(earliest);
            existing.last_seen_at = Some(latest);
            existing.timestamp = latest;
            if existing.detail.is_none() {
                existing.detail = entry.detail;
            }
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if existing.os_errno.is_none() {
                existing.os_errno = entry.os_errno;
            }
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            if existing.session_id.is_none() {
                existing.session_id = entry.session_id;
            }
            return;
        }

        if entry.level == DiagnosticLevel::Error && !self.showing_logs_view() {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }

        if emit_toast {
            match entry.level {
                DiagnosticLevel::Error => {
                    self.push_toast(
                        StatusLevel::Error,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Warn => {
                    self.push_toast(
                        StatusLevel::Warning,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Info => {}
            }
        }

        self.diagnostic_logs.insert(0, entry);
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.showing_logs_view() {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.mark_logs_selection_dirty();
        }
    }

    pub(in crate::app) fn merge_historical_diagnostics(&mut self, entries: Vec<DiagnosticEntry>) {
        for entry in entries {
            if let Some(cleared_at) = self.logs_cleared_after
                && entry.timestamp <= cleared_at
            {
                continue;
            }
            if is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message) {
                continue;
            }
            if is_resolved_historical_schema_warning(
                &entry,
                broomie_core::storage::LATEST_SCHEMA_VERSION,
            ) || broomie_core::is_retired_persisted_warning(&entry)
            {
                continue;
            }
            if entry.is_persisted_history() && entry.level < DiagnosticLevel::Warn {
                continue;
            }
            if entry.id > 0
                && let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| {
                    e.id == entry.id
                        && e.level == entry.level
                        && e.source == entry.source
                        && e.message == entry.message
                })
            {
                existing.occurrence_count = existing.occurrence_count.max(entry.occurrence_count);
                existing.first_seen_at = existing.first_seen_at.or(entry.first_seen_at);
                existing.last_seen_at = existing.last_seen_at.or(entry.last_seen_at);
                if existing.callsite.is_none() {
                    existing.callsite = entry.callsite;
                }
                if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                    existing.span_trace = entry.span_trace;
                }
                continue;
            }
            let duplicate = self.diagnostic_logs.iter().any(|e| {
                e.origin == entry.origin
                    && e.level == entry.level
                    && e.source == entry.source
                    && e.message == entry.message
            });
            if !duplicate {
                self.diagnostic_logs.push(entry);
            }
        }
        self.diagnostic_logs
            .sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.showing_logs_view() {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.mark_logs_selection_dirty();
        }
    }

    /// Builds a zero-I/O [`DiagnosticEnvironment`] snapshot from cached TUI state.
    pub fn build_diagnostic_environment(&self) -> DiagnosticEnvironment {
        let runtime_mode = match &self.runtime_info.mode {
            BackendMode::Standalone => "Standalone".to_string(),
            BackendMode::Daemon {
                pid,
                active_jobs,
                persistent,
                ..
            } => format!("Daemon (pid={pid}, jobs={active_jobs}, persistent={persistent})"),
        };
        let install_source = match &self.update_install_target {
            UpdateInstallTarget::StandaloneBinary { .. } => "StandaloneBinary".to_string(),
            UpdateInstallTarget::MacAppBundle { .. } => "MacAppBundle".to_string(),
            UpdateInstallTarget::LinuxAppImage { .. } => "LinuxAppImage".to_string(),
            UpdateInstallTarget::WindowsInstaller { .. } => "WindowsInstaller".to_string(),
            UpdateInstallTarget::Homebrew { formula, .. } => format!("Homebrew({formula})"),
            UpdateInstallTarget::ExternalPackageManager { manager, .. } => {
                format!("External({manager})")
            }
        };
        let macos_signing_mode = self
            .system_permissions
            .macos_signature
            .as_ref()
            .map(|sig| format!("{:?}", sig.kind));
        let tcc_fda_status = if self.system_permissions.is_macos {
            self.system_permissions
                .entries
                .iter()
                .find(|e| e.id == PermissionId::FullDiskAccess)
                .map(|e| format!("{:?}", e.status))
        } else {
            None
        };
        let active_view = self.active_view_breadcrumb_label();
        DiagnosticEnvironment {
            ui_frontend: "TUI".to_string(),
            build_id: self.runtime_info.build_id.clone(),
            git_sha: current_git_sha(),
            build_target: current_build_target(),
            session_id: current_session_id().to_string(),
            schema_version: broomie_core::storage::LATEST_SCHEMA_VERSION,
            runtime_mode,
            install_source,
            macos_signing_mode,
            tcc_fda_status,
            ui_mode: if self.is_power_mode() {
                "Power".to_string()
            } else {
                "Standard".to_string()
            },
            active_view,
            locale: if self.language == Language::Vi {
                "vi".to_string()
            } else {
                "en".to_string()
            },
            breadcrumbs: global_breadcrumbs().snapshot(),
        }
    }

    pub(in crate::app) fn active_view_breadcrumb_label(&self) -> String {
        match self.active_tab {
            TabId::Dashboard => "Dashboard".to_string(),
            TabId::Cleaner => format!("Cleaner -> {:?}", self.cleaner_subview),
            TabId::DevCaches => format!("DevCaches -> {:?}", self.dev_subview),
            TabId::Disk => format!("Storage -> {:?}", self.disk_subview),
            TabId::Schedules => "Schedules".to_string(),
            TabId::Apps => format!("Apps -> {:?}", self.tools_subview),
            TabId::Optimize => format!("Optimize -> {:?}", self.tools_subview),
            TabId::Recovery => format!("Recovery -> {:?}", self.recovery_subview),
            TabId::Monitor => format!("Monitor -> {:?}", self.monitor_subview),
            TabId::Agents => format!("Agents -> {:?}", self.agents_subview),
            TabId::JunkRadar => format!("JunkRadar -> {:?}", self.radar_subview),
            TabId::Settings => "Settings".to_string(),
            TabId::Update => "Update".to_string(),
            TabId::About => "About".to_string(),
        }
    }

    pub(in crate::app) fn record_nav_breadcrumb(&self) {
        record_breadcrumb(BreadcrumbKind::Nav, self.active_view_breadcrumb_label());
    }

    /// Removes expired toasts and expired live Trash Undo banners, returning `true` if UI state changed.
    pub fn prune_expired_toasts(&mut self, now: Instant) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|t| t.expires_at > now);
        let mut changed = self.toasts.len() != before;
        if changed && self.toasts.is_empty() {
            self.toast_areas.clear();
        }
        if let Some(banner) = &self.active_undo_banner
            && banner.expires_at <= now
            && !self.pending_quick_undo
        {
            self.active_undo_banner = None;
            changed = true;
        }
        changed
    }

    /// Dismisses all currently active toast notifications.
    pub fn dismiss_toasts(&mut self) {
        self.toasts.clear();
        self.toast_areas.clear();
    }

    /// Returns severity counts for diagnostic logs currently held in TUI state.
    pub fn diagnostic_counts(&self) -> DiagnosticCounts {
        let mut counts = DiagnosticCounts::default();
        for entry in &self.diagnostic_logs {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }

    pub fn diagnostic_origin_counts(&self) -> (usize, usize) {
        let mut live = 0usize;
        let mut history = 0usize;
        for entry in &self.diagnostic_logs {
            if entry.is_persisted_history() {
                history += 1;
            } else {
                live += 1;
            }
        }
        (live, history)
    }

    pub fn filtered_diagnostic_logs(&self) -> Vec<&DiagnosticEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.diagnostic_logs
            .iter()
            .filter(|entry| match self.log_filter {
                LogFilter::All => true,
                LogFilter::Errors => entry.level == DiagnosticLevel::Error,
                LogFilter::Warnings => entry.level == DiagnosticLevel::Warn,
            })
            .filter(|entry| match self.log_session_filter {
                LogSessionFilter::All => true,
                LogSessionFilter::CurrentSession => !entry.is_persisted_history(),
                LogSessionFilter::History => entry.is_persisted_history(),
            })
            .filter(|entry| {
                needle.is_empty()
                    || entry.source.to_ascii_lowercase().contains(&needle)
                    || entry.message.to_ascii_lowercase().contains(&needle)
                    || entry.level.as_str().to_ascii_lowercase().contains(&needle)
                    || entry
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Records a core error into diagnostic logs, toast stack, and Mini-HUD status banner.
    pub fn record_core_error(&mut self, msg: String) {
        self.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: "core".to_string(),
                message: msg.clone(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            },
            true,
        );
        self.set_banner_only(StatusLevel::Error, msg);
    }

    /// Records a core error enriched with originating subsystem module, feature, tab, task, and backend mode.
    pub fn record_structured_core_error(
        &mut self,
        module: &str,
        feature: &str,
        task: &str,
        msg: String,
    ) {
        let backend_label = match &self.runtime_info.mode {
            BackendMode::Standalone => "Standalone".to_string(),
            BackendMode::Daemon {
                pid, socket_path, ..
            } => format!("Daemon(pid={pid}, socket={socket_path})"),
        };
        let detail = format!(
            "module={module}\nfeature={feature}\ntab={:?}\ntask={task}\nbackend={backend_label}",
            self.active_tab
        );
        self.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: module.to_string(),
                message: msg.clone(),
                detail: Some(detail),
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            },
            true,
        );
        self.set_banner_only(StatusLevel::Error, msg);
    }

    /// Returns `true` when at least one detached daemon job is currently `Running`.
    pub fn has_running_daemon_jobs(&self) -> bool {
        self.daemon_background_jobs
            .iter()
            .any(|j| j.state == BackgroundJobState::Running)
    }

    /// Replaces `daemon_background_jobs` with the latest snapshot, returning `true` when the list
    /// changed and recording a 2.5s completion notice if the last running daemon job finished
    /// while no local operations remain active.
    pub fn apply_daemon_jobs_snapshot(&mut self, jobs: Vec<BackgroundJobInfo>) -> bool {
        if self.daemon_background_jobs == jobs {
            return false;
        }
        let prev_running: Vec<BackgroundJobInfo> = self
            .daemon_background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .cloned()
            .collect();
        self.daemon_background_jobs = jobs;
        if self.has_running_daemon_jobs() {
            self.last_completed_job = None;
        } else if !prev_running.is_empty() && !self.is_busy && self.active_tasks.is_empty() {
            let transitioned = prev_running
                .iter()
                .filter_map(|prev| {
                    self.daemon_background_jobs.iter().find(|cur| {
                        cur.job_id == prev.job_id && cur.state != BackgroundJobState::Running
                    })
                })
                .max_by_key(|cur| cur.finished_at.unwrap_or(cur.started_at));
            let notice_source = transitioned.cloned().or_else(|| {
                prev_running
                    .into_iter()
                    .find(|prev| {
                        !self
                            .daemon_background_jobs
                            .iter()
                            .any(|cur| cur.job_id == prev.job_id)
                    })
                    .map(|mut prev| {
                        prev.state = BackgroundJobState::Completed;
                        prev.finished_at = Some(Utc::now());
                        prev
                    })
            });
            if let Some(job) = notice_source {
                let label = if job.label.trim().is_empty() {
                    tr(self.language, "jobs.title").to_string()
                } else {
                    job.label
                };
                let end = job.finished_at.unwrap_or_else(Utc::now);
                let duration_secs = (end - job.started_at).num_seconds().max(0) as u64;
                self.last_completed_job = Some(CompletedTuiJobNotice {
                    label,
                    duration_secs,
                    cancelled: job.state == BackgroundJobState::Cancelled,
                    failed: job.state == BackgroundJobState::Failed,
                    expires_at: Instant::now() + Duration::from_millis(2500),
                });
            }
        }
        self.mark_dirty_and_clamp_selections();
        true
    }

    /// Returns `true` when `op` is currently running in-flight locally.
    pub fn is_busy_op_active(&self, op: BusyOp) -> bool {
        self.busy_ops.contains(&op) || self.active_tasks.iter().any(|t| t.op == op)
    }

    /// Returns `true` when a detached daemon job with matching `dedup_key` is `Running`.
    pub fn has_running_daemon_job_for_key(&self, key: &str) -> bool {
        self.daemon_background_jobs
            .iter()
            .any(|j| j.state == BackgroundJobState::Running && j.dedup_key.as_deref() == Some(key))
    }

    /// Returns `true` when the 1-row unified bottom progress bar should be allocated.
    pub fn has_visible_bottom_progress(&self) -> bool {
        !self.active_tasks.is_empty()
            || self.is_busy
            || self.has_running_daemon_jobs()
            || self
                .last_completed_job
                .as_ref()
                .is_some_and(|n| Instant::now() < n.expires_at)
    }

    /// Clears `last_completed_job` once its 2.5s expiry has elapsed.
    pub fn prune_expired_completed_job(&mut self, now: Instant) -> bool {
        if let Some(notice) = &self.last_completed_job
            && now >= notice.expires_at
        {
            self.last_completed_job = None;
            return true;
        }
        false
    }

    /// Total rows shown in the `[L]` / `F9` Jobs overlay (active local tasks + daemon jobs).
    pub fn overlay_jobs_count(&self) -> usize {
        self.active_tasks.len() + self.daemon_background_jobs.len()
    }

    /// Inserts or refreshes a structured [`ActiveTuiTask`] while preserving `started_at`.
    pub fn upsert_active_task(
        &mut self,
        op: BusyOp,
        kind: TaskKind,
        label: Option<String>,
        detail: Option<String>,
        progress_fraction: Option<f32>,
    ) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        self.last_completed_job = None;
        let scanning_fallback = tr(self.language, "status.scanning");
        let resolved_label = label
            .as_deref()
            .filter(|l| !l.trim().is_empty() && *l != scanning_fallback)
            .map(ToString::to_string)
            .unwrap_or_else(|| op.display_title(self.language));

        if let Some(task) = self.active_tasks.iter_mut().find(|t| t.op == op) {
            task.kind = kind;
            if let Some(lbl) = label.filter(|l| !l.trim().is_empty() && l != scanning_fallback) {
                task.label = lbl;
            }
            if let Some(d) = detail {
                task.detail = d;
            }
            if progress_fraction.is_some() {
                task.progress_fraction = progress_fraction;
            }
        } else {
            self.next_task_order = self.next_task_order.saturating_add(1);
            self.active_tasks.push(ActiveTuiTask {
                op,
                kind,
                label: resolved_label,
                detail: detail.unwrap_or_default(),
                started_at: Instant::now(),
                progress_fraction,
                cancellable: op.is_cancellable_task(),
                started_order: self.next_task_order,
            });
        }
    }

    /// Updates live detail and optional determinate progress fraction for `op`.
    pub fn update_active_task_progress(
        &mut self,
        op: BusyOp,
        detail: String,
        progress_fraction: Option<f32>,
    ) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        if self.busy_label.is_none() {
            self.busy_label = Some(op.display_title(self.language));
        }
        // Preserve the spawned TaskKind (e.g. ScanLostPartition sharing BusyOp::RecoveryScan)
        // so cancellation and tracker cleanup target the actual running task.
        let kind = self
            .active_tasks
            .iter()
            .find(|t| t.op == op)
            .map_or_else(|| op.default_task_kind(), |t| t.kind);
        self.upsert_active_task(op, kind, None, Some(detail), progress_fraction);
    }

    /// Removes active task(s) matching `kind` upon explicit cancellation.
    pub fn cancel_active_task_by_kind(&mut self, kind: TaskKind) {
        let mut removed: Option<ActiveTuiTask> = None;
        let mut idx = 0;
        while idx < self.active_tasks.len() {
            if self.active_tasks[idx].kind == kind {
                let task = self.active_tasks.remove(idx);
                self.busy_ops.remove(&task.op);
                if removed.is_none() {
                    removed = Some(task);
                }
            } else {
                idx += 1;
            }
        }
        if let Some(op) = kind.busy_op() {
            self.busy_ops.remove(&op);
        }
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
            if let Some(task) = removed
                && !self.has_running_daemon_jobs()
            {
                self.last_completed_job = Some(CompletedTuiJobNotice {
                    label: task.label,
                    duration_secs: task.started_at.elapsed().as_secs(),
                    cancelled: true,
                    failed: false,
                    expires_at: Instant::now() + Duration::from_millis(2500),
                });
            }
        }
        self.mark_logs_selection_dirty();
        self.clamp_selections();
    }

    /// Finishes `op` with explicit cancellation/failure outcome, recording a 2.5s notice if it was the last visible job.
    pub fn finish_busy_with_outcome(&mut self, op: BusyOp, cancelled: bool, failed: bool) {
        let removed_op = self.busy_ops.remove(&op);
        let removed = if let Some(pos) = self.active_tasks.iter().position(|t| t.op == op) {
            Some(self.active_tasks.remove(pos))
        } else {
            None
        };
        if !removed_op && removed.is_none() {
            return;
        }
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
            if let Some(task) = removed
                && !self.has_running_daemon_jobs()
            {
                let elapsed_ms = task.started_at.elapsed().as_millis();
                if !matches!(task.op, BusyOp::DaemonControl)
                    && (elapsed_ms >= 400 || task.op.is_mutation_priority() || cancelled || failed)
                {
                    self.last_completed_job = Some(CompletedTuiJobNotice {
                        label: task.label,
                        duration_secs: task.started_at.elapsed().as_secs(),
                        cancelled,
                        failed,
                        expires_at: Instant::now() + Duration::from_millis(2500),
                    });
                }
            }
        }
        self.mark_logs_selection_dirty();
        self.clamp_selections();
    }

    /// Computes the primary item for the single 1-row unified bottom progress bar using deterministic 4-tier priority.
    pub fn bottom_progress_snapshot(&self) -> Option<TuiBottomProgressView> {
        struct Candidate {
            priority: u8,
            has_progress: bool,
            started_order: u64,
            stable_key: String,
            source: TuiBottomJobSource,
            title: String,
            detail: String,
            progress_fraction: Option<f32>,
            elapsed_secs: u64,
            cancellable: bool,
        }

        let mut candidates: Vec<Candidate> =
            Vec::with_capacity(self.active_tasks.len() + self.daemon_background_jobs.len() + 1);

        for task in &self.active_tasks {
            let priority = if task.op.is_mutation_priority() {
                100
            } else if task.op.belongs_to_tab(self.active_tab) {
                70
            } else if !task.op.is_secondary_probe() {
                40
            } else {
                20
            };
            candidates.push(Candidate {
                priority,
                has_progress: task.progress_fraction.is_some(),
                started_order: task.started_order,
                stable_key: format!("local:{:?}", task.op),
                source: TuiBottomJobSource::LocalTuiOp(task.op, task.kind),
                title: task.label.clone(),
                detail: task.detail.clone(),
                progress_fraction: task.progress_fraction,
                elapsed_secs: task.started_at.elapsed().as_secs(),
                cancellable: task.cancellable,
            });
        }

        let now_utc = Utc::now();
        for job in &self.daemon_background_jobs {
            if job.state != BackgroundJobState::Running {
                continue;
            }
            let elapsed_secs = (now_utc - job.started_at).num_seconds().max(0) as u64;
            let started_order = job.started_at.timestamp_millis().max(0) as u64;
            let detail = format!(
                "{} {}",
                job.event_count,
                tr(self.language, "jobs.events_suffix")
            );
            candidates.push(Candidate {
                priority: 20,
                has_progress: false,
                started_order,
                stable_key: format!("daemon:{}", job.job_id),
                source: TuiBottomJobSource::DaemonJob(job.job_id.clone()),
                title: job.label.clone(),
                detail,
                progress_fraction: None,
                elapsed_secs,
                cancellable: true,
            });
        }

        if candidates.is_empty() && self.is_busy {
            let title = self
                .busy_label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| tr(self.language, "status.scanning").to_string());
            candidates.push(Candidate {
                priority: 40,
                has_progress: false,
                started_order: 0,
                stable_key: "synthetic:busy".to_string(),
                source: TuiBottomJobSource::SyntheticBusy,
                title,
                detail: String::new(),
                progress_fraction: None,
                elapsed_secs: 0,
                cancellable: false,
            });
        }

        if !candidates.is_empty() {
            let active_count = candidates.len();
            candidates.sort_by(|a, b| {
                (
                    Reverse(a.priority),
                    Reverse(a.has_progress),
                    a.started_order,
                    &a.stable_key,
                )
                    .cmp(&(
                        Reverse(b.priority),
                        Reverse(b.has_progress),
                        b.started_order,
                        &b.stable_key,
                    ))
            });
            let best = candidates.into_iter().next()?;
            return Some(TuiBottomProgressView {
                source: best.source,
                priority: best.priority,
                title: best.title,
                detail: best.detail,
                progress_fraction: best.progress_fraction,
                elapsed_secs: best.elapsed_secs,
                cancellable: best.cancellable,
                active_count,
                completed_notice: None,
            });
        }

        if let Some(notice) = &self.last_completed_job
            && Instant::now() < notice.expires_at
        {
            let title = if notice.failed {
                tr_fmt(
                    self.language,
                    "progress.bar.failed_fmt",
                    &[("label", &notice.label)],
                )
            } else if notice.cancelled {
                tr_fmt(
                    self.language,
                    "progress.bar.cancelled_fmt",
                    &[("label", &notice.label)],
                )
            } else {
                let elapsed = format_elapsed_compact(notice.duration_secs);
                tr_fmt(
                    self.language,
                    "progress.bar.done_fmt",
                    &[("label", &notice.label), ("elapsed", &elapsed)],
                )
            };
            return Some(TuiBottomProgressView {
                source: TuiBottomJobSource::CompletedNotice,
                priority: 0,
                title,
                detail: String::new(),
                progress_fraction: Some(1.0),
                elapsed_secs: notice.duration_secs,
                cancellable: false,
                active_count: 0,
                completed_notice: Some(notice.clone()),
            });
        }

        None
    }

    pub(in crate::app) fn start_busy(&mut self, op: BusyOp, label: Option<String>) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        self.upsert_active_task(op, op.default_task_kind(), label.clone(), None, None);
        if let Some(lbl) = label {
            self.busy_label = Some(lbl);
        } else if self.busy_label.is_none() {
            self.busy_label = Some(tr(self.language, "status.scanning").to_string());
        }
    }

    pub(in crate::app) fn finish_busy(&mut self, op: BusyOp) {
        self.finish_busy_with_outcome(op, false, false);
    }

    /// Removes `op` from local busy tracking without recording a completion flash notice,
    /// used when a spawn was skipped because an identical daemon job is already active.
    pub(in crate::app) fn clear_unspawned_busy_op(&mut self, op: BusyOp) {
        self.busy_ops.remove(&op);
        self.active_tasks.retain(|t| t.op != op);
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
        }
        self.mark_logs_selection_dirty();
        self.clamp_selections();
    }

    pub(in crate::app) fn clear_busy(&mut self) {
        self.busy_ops.clear();
        self.active_tasks.clear();
        self.is_busy = false;
        self.busy_label = None;
    }

    pub(in crate::app) fn clear_non_update_busy(&mut self) {
        self.busy_ops
            .retain(|op| matches!(op, BusyOp::UpdateCheck | BusyOp::UpdateApply));
        self.active_tasks
            .retain(|t| matches!(t.op, BusyOp::UpdateCheck | BusyOp::UpdateApply));
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
        }
    }
}
