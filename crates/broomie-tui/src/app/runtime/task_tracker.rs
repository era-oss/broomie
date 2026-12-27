use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use broomie_core::{
    BreadcrumbKind, BroomieError, CoreBackend, CoreCommand, CoreEvent, Language, record_breadcrumb,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::app::state::BusyOp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskKind {
    DetectPlatform,
    Resources,
    HardwareHealth,
    ProcessNetwork,
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    ElevatedAudit,
    Reap,
    DiskTree,
    HiddenSpaceInsights,
    HiddenSpaceInsightCleanup,
    DiskLargeOld,
    DiskDuplicates,
    MediaDuplicates,
    BrokenFiles,
    HygieneScan,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    RadarTimerStatus,
    HygieneTimerStatus,
    HygieneTimerSet,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    SentinelStatus,
    SentinelEvents,
    SentinelAcknowledge,
    SentinelService,
    AutoStartStatus,
    AutoStartSet,
    TouchIdStatus,
    TouchIdSet,
    UniversalAppsScan,
    UniversalAppsSlim,
    Uninstall,
    StartupToggle,
    ScanOptimizations,
    ApplyOptimization,
    UpdateCheck,
    UpdateApply,
    SaveConfig,
    RecoveryTrash,
    RecoveryEmptyTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoverySourceHex,
    RecoveryDestCheck,
    RecoveryPreview,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
    CloudStorage,
    ZeroLossDedupe,
    SaveDiskSnapshot,
    ListDiskSnapshots,
    DiffDiskSnapshots,
    DeleteDiskSnapshot,
    ExportDiskSnapshotNcdu,
    AppFactoryReset,
    ForcedUninstall,
    SentinelLeftovers,
    BrowserDomainStorage,
    BrowserExtensions,
    PredictiveSmart,
    GenerateCleanupPlan,
    ScanAiModels,
    ScanAgentStorage,
    ScanGitHygiene,
    OptimizeGitRepos,
    ScanDevInfra,
    AuditPersistence,
    LookupVirusTotalHash,
    InspectFileMetadata,
    ScrubFileMetadata,
    ScanOsTraces,
    AuditSecretHygiene,
    FixSshKeyPermissions,
    AuditPrivacyPermissions,
    ProbeVolumeSanitization,
    InspectVolumeSpaceBreakdown,
    InspectCollectorBasketRisks,
    CleanCollectorBasket,
    PlanUniversalUpgrade,
    ApplyUniversalUpgrade,
    ExportMachineBundle,
    DiffMachineBundles,
    CreateDdrescueImage,
    SearchLostPartitions,
    ScanLostPartition,
    SampleProcessBandwidth,
    SampleDeepSensors,
    ProfileBootTime,
    CaptureInstallBaseline,
    DiffAndSaveInstallTrace,
    ListInstallTraces,
    DeleteInstallTrace,
    ProtectFileInVault,
    ListVaultEntries,
    RestoreVaultEntry,
    PruneVaultExpired,
    RepairMp4WithReference,
    GetSpaceReclaimedAnalytics,
    EvaluateSmartCareContext,
    ImportCleanerMlXml,
    InstallCommunityRulePack,
    InspectPackageDiskOwnership,
    InspectActiveCleanBlockers,
    QuitBlockingProcesses,
    RunCustomDiskHook,
    LoadMediaThumbnail,
    CompactWslVhdx,
    ExportDiskSnapshotNcdu2,
    InspectBtrfsCompsize,
    ScanAgentUsage,
    AuditMcpSecurity,
    PinMcpBaseline,
    MigrateMcpSecret,
    SampleMcpFirewall,
    ListAgentFlightSessions,
    CaptureAgentFlightCheckpoint,
    RewindAgentFlightSession,
    DeduplicateWorktreeReflinks,
    ProposeSignedCleanupPlan,
    VerifySignedCleanupProposal,
    ApplySignedCleanupProposal,
    BuildCausalForensicsGraph,
    GetHelperStatus,
    InstallHelperService,
    UninstallHelperService,
    // v0.13.0 task kinds
    InspectFileLocks,
    SampleAggregatedApps,
    ListTriggerRules,
    UpsertTriggerRule,
    DeleteTriggerRule,
    EvaluateTriggersNow,
    SleepApp,
    WakeApp,
    RestoreAllAppSleep,
    ListAppSleepStates,
    RunProBalancePass,
    SampleNetworkTimeline,
    SampleNetworkAnomalies,
    ExportNetworkPcap,
    InspectNetworkPcap,
    ImportWinapp2Ini,
    ExplainEntity,
    PickWindowTarget,
    RunBatchSilentUninstall,
    ScanFilenameSanitize,
    ApplyFilenameSanitize,
    ScanCorruptedVideosAndElf,
    WipeFreeSpace,
    ScanPupThreats,
    QuarantineFile,
    ListQuarantineEntries,
    RestoreQuarantinedFile,
    PurgeQuarantinedFile,
    VerifyMachineBundle,
    InstallDatasetPack,
    ListDatasetStatuses,
    // v0.14.0 tasks
    UnlockEncryptedVolume,
    CloseUnlockedVolume,
    GenerateDdrescueDomainMapfile,
    ApplyDdrescueFillMode,
    AnalyzeDdrescueBadSectorImpact,
    RepairMp4Streaming,
    BuildRecoveryMacbTimeline,
    SearchUnallocatedKeywords,
    DiffSnapperSnapshots,
    RollbackSnapperSnapshot,
    ReloadExternalCarvingRules,
    ProbeSmartStoryAndBenchmark,
    ExportRmaDiagnosticBundle,
    PlanEmergencyEvacuation,
    ExecuteEmergencyEvacuation,
    StitchCameraVideoAcr,
    ScanVirtualRaid,
    ScanRemoteDiskSsh,
    PlanRemoteUpgrade,
    ApplyRemoteUpgrade,
    RunEcmpTraceroute,
    RenderPrometheusMetrics,
    ProbeSystemPermissions,
    RollbackPreMutationSnapshot,
    TestLlmProfile,
    ListLlmModels,
    VerifyAuditChain,
    AuditBackups,
    AssessAiModelsVramFit,
    DedupeAiModelWeights,
    EvaluateAgentQuotas,
    ListAgentIngestSessions,
    ForecastDiskExhaustion,
    InspectStoragePools,
    InspectNixGcRoots,
    RunFleetStatus,
    RunFleetProposals,
    ImportFleetTargets,
    SyncCommunityRulePack,
    ValidatePolicyCode,
    DiffPolicyCode,
    RunCiClean,
    InspectPolicyEnvelopes,
    SignPolicyEnvelope,
    EvaluatePolicyEnvelopeDryRun,
    RevokePolicyEnvelope,
    InspectProcessDetail,
    QuitProcess,
    ExportMonitorSnapshot,
    PushOtlpMetricsNow,
    TestAlertSinksNow,
    SampleNetworkContext,
    SamplePublicIp,
    GetNetworkUsage,
    ResetNetworkUsage,
    ExportNetworkUsageReport,
    SampleSleepBlockers,
    SampleSocketInspection,
    SampleBootProfileDeltas,
    ExportBootProfileCsv,
    RunBackupDrill,
    ListBackupDrillRuns,
    AuditBackupCoverage,
    QuerySmartHistory,
    RunSmartSurfaceScan,
    SearchSnapshotHistory,
    DiffUnifiedSnapshots,
    PreviewVaultThinning,
}

impl TaskKind {
    pub(in crate::app) fn from_command(cmd: &CoreCommand) -> Self {
        match cmd {
            CoreCommand::DetectPlatform => Self::DetectPlatform,
            CoreCommand::FindAppRemnants { .. } | CoreCommand::ScanAppLeftovers { .. } => {
                Self::ToolsApps
            }
            CoreCommand::ListInstalledApps => Self::ToolsInstalledApps,
            CoreCommand::ScanOrphanedAppData => Self::ToolsOrphans,
            CoreCommand::ScanOutdatedPackages => Self::ToolsOutdated,
            CoreCommand::SampleResources | CoreCommand::SampleResourcesLite => Self::Resources,
            CoreCommand::SampleHardwareHealth => Self::HardwareHealth,
            CoreCommand::SampleProcessNetwork { .. } => Self::ProcessNetwork,
            CoreCommand::ScanCleaners { .. } => Self::CleanerScan,
            CoreCommand::ScanExternalVolume { .. } => Self::ExternalVolumeScan,
            CoreCommand::RunSmartCareScan => Self::SmartCareScan,
            CoreCommand::CleanItems { .. } | CoreCommand::CleanItemsElevated { .. } => Self::Clean,
            CoreCommand::ApplySmartCareSafe { .. } => Self::SmartCareApply,
            CoreCommand::RunHygieneProfile { .. } => Self::HygieneProfile,
            CoreCommand::RecordElevatedAudit { .. } => Self::ElevatedAudit,
            CoreCommand::ReapAgents { .. } => Self::Reap,
            CoreCommand::ScanDisk { .. } => Self::DiskTree,
            CoreCommand::ListHiddenSpaceInsights => Self::HiddenSpaceInsights,
            CoreCommand::RunHiddenSpaceInsightCleanup { .. } => Self::HiddenSpaceInsightCleanup,
            CoreCommand::FindLargeOld { .. } => Self::DiskLargeOld,
            CoreCommand::FindDuplicates { .. } => Self::DiskDuplicates,
            CoreCommand::FindMediaDuplicates { .. } => Self::MediaDuplicates,
            CoreCommand::ScanBrokenFiles { .. } => Self::BrokenFiles,
            CoreCommand::ScanHygiene { .. } => Self::HygieneScan,
            CoreCommand::ListSentinelEvents { .. } => Self::SentinelEvents,
            CoreCommand::AcknowledgeSentinelEvent { .. } => Self::SentinelAcknowledge,
            CoreCommand::SentinelStatus => Self::SentinelStatus,
            CoreCommand::InstallSentinelService | CoreCommand::UninstallSentinelService => {
                Self::SentinelService
            }
            CoreCommand::ScanAgents => Self::AgentsScan,
            CoreCommand::TakeJunkSnapshot => Self::Snapshot,
            CoreCommand::GenerateJunkReport { .. } => Self::JunkReport,
            CoreCommand::InstallRadarTimer { .. } | CoreCommand::UninstallRadarTimer => {
                Self::RadarTimer
            }
            CoreCommand::RadarTimerStatus => Self::RadarTimerStatus,
            CoreCommand::HygieneTimerStatus { .. } => Self::HygieneTimerStatus,
            CoreCommand::InstallHygieneTimer { .. }
            | CoreCommand::UninstallHygieneTimer { .. }
            | CoreCommand::SetHygieneSchedule { .. }
            | CoreCommand::SetHygieneProfileCategories { .. } => Self::HygieneTimerSet,
            CoreCommand::CheckUpdate { .. } => Self::UpdateCheck,
            CoreCommand::ApplyUpdate { .. } => Self::UpdateApply,
            CoreCommand::GetTouchIdStatus => Self::TouchIdStatus,
            CoreCommand::SetTouchId { .. } => Self::TouchIdSet,
            CoreCommand::ScanUniversalApps { .. } => Self::UniversalAppsScan,
            CoreCommand::SlimUniversalApps { .. } => Self::UniversalAppsSlim,
            CoreCommand::ListAuditLogs { .. } => Self::AuditLogs,
            CoreCommand::ListDiagnosticLogs { .. } | CoreCommand::ClearDiagnosticLogs { .. } => {
                Self::DiagnosticLogs
            }
            CoreCommand::ListStartup => Self::ToolsStartup,
            CoreCommand::UninstallApp { .. } => Self::Uninstall,
            CoreCommand::SetStartupEnabled { .. } => Self::StartupToggle,
            CoreCommand::GetAutoStartStatus => Self::AutoStartStatus,
            CoreCommand::SetAutoStart { .. } => Self::AutoStartSet,
            CoreCommand::ScanOptimizations => Self::ScanOptimizations,
            CoreCommand::ApplyOptimization { .. } => Self::ApplyOptimization,
            CoreCommand::SaveConfig(_) => Self::SaveConfig,
            CoreCommand::ScanTrashAndAuditUndo => Self::RecoveryTrash,
            CoreCommand::EmptyTrash { .. } => Self::RecoveryEmptyTrash,
            CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ExportRecoveryCandidates { .. } => Self::RecoveryExport,
            CoreCommand::ListSnapshots => Self::RecoverySnapshots,
            CoreCommand::BrowseSnapshotDir { .. } => Self::RecoverySnapshotBrowse,
            CoreCommand::ListRecoveryDrives => Self::RecoveryDrives,
            CoreCommand::InspectRecoverySource { .. } => Self::RecoverySourceInspect,
            CoreCommand::ReadRecoverySourceHex { .. } => Self::RecoverySourceHex,
            CoreCommand::CheckRecoveryDestination { .. } => Self::RecoveryDestCheck,
            CoreCommand::PreviewRecoveryCandidate { .. } => Self::RecoveryPreview,
            CoreCommand::StartRecoveryScan { .. } => Self::RecoveryScan,
            CoreCommand::CreateDiskImage { .. } => Self::RecoveryImage,
            CoreCommand::ListRecoverySessions { .. } => Self::RecoverySessions,
            CoreCommand::LoadRecoverySession { .. } => Self::RecoverySessionLoad,
            CoreCommand::DeleteRecoverySession { .. } => Self::RecoverySessionDelete,
            CoreCommand::ScanCloudStorage => Self::CloudStorage,
            CoreCommand::DeduplicateGroupZeroLoss { .. } => Self::ZeroLossDedupe,
            CoreCommand::SaveDiskSnapshot { .. } => Self::SaveDiskSnapshot,
            CoreCommand::ListDiskSnapshots { .. } => Self::ListDiskSnapshots,
            CoreCommand::DiffDiskSnapshots { .. } => Self::DiffDiskSnapshots,
            CoreCommand::DeleteDiskSnapshot { .. } => Self::DeleteDiskSnapshot,
            CoreCommand::ExportDiskSnapshotNcdu { .. } => Self::ExportDiskSnapshotNcdu,
            CoreCommand::ScanAppFactoryReset { .. } => Self::AppFactoryReset,
            CoreCommand::ScanForcedUninstall { .. } => Self::ForcedUninstall,
            CoreCommand::BuildSentinelLeftoverItems { .. } => Self::SentinelLeftovers,
            CoreCommand::InspectBrowserDomainStorage => Self::BrowserDomainStorage,
            CoreCommand::ListBrowserExtensions => Self::BrowserExtensions,
            CoreCommand::SamplePredictiveSmart => Self::PredictiveSmart,
            CoreCommand::GenerateCleanupPlan { .. } => Self::GenerateCleanupPlan,
            CoreCommand::ScanAiModels => Self::ScanAiModels,
            CoreCommand::ScanAgentStorage => Self::ScanAgentStorage,
            CoreCommand::ScanGitHygiene { .. } => Self::ScanGitHygiene,
            CoreCommand::OptimizeGitRepos { .. } => Self::OptimizeGitRepos,
            CoreCommand::ScanDevInfra => Self::ScanDevInfra,
            CoreCommand::AuditPersistence { .. } => Self::AuditPersistence,
            CoreCommand::LookupVirusTotalHash { .. } => Self::LookupVirusTotalHash,
            CoreCommand::InspectFileMetadata { .. } => Self::InspectFileMetadata,
            CoreCommand::ScrubFileMetadata { .. } => Self::ScrubFileMetadata,
            CoreCommand::ScanOsTraces => Self::ScanOsTraces,
            CoreCommand::AuditSecretHygiene { .. } => Self::AuditSecretHygiene,
            CoreCommand::FixSshKeyPermissions { .. } => Self::FixSshKeyPermissions,
            CoreCommand::AuditPrivacyPermissions => Self::AuditPrivacyPermissions,
            CoreCommand::ProbeVolumeSanitization { .. } => Self::ProbeVolumeSanitization,
            CoreCommand::InspectVolumeSpaceBreakdown { .. } => Self::InspectVolumeSpaceBreakdown,
            CoreCommand::InspectCollectorBasketRisks { .. } => Self::InspectCollectorBasketRisks,
            CoreCommand::CleanCollectorBasket { .. } => Self::CleanCollectorBasket,
            CoreCommand::PlanUniversalUpgrade { .. }
            | CoreCommand::FetchPackageReleaseNotes { .. } => Self::PlanUniversalUpgrade,
            CoreCommand::ApplyUniversalUpgrade { .. } => Self::ApplyUniversalUpgrade,
            CoreCommand::ExportMachineBundle { .. } => Self::ExportMachineBundle,
            CoreCommand::DiffMachineBundles { .. } => Self::DiffMachineBundles,
            CoreCommand::CreateDdrescueImage { .. } => Self::CreateDdrescueImage,
            CoreCommand::SearchLostPartitions { .. } => Self::SearchLostPartitions,
            CoreCommand::ScanLostPartition { .. } => Self::ScanLostPartition,
            CoreCommand::SampleProcessBandwidth { .. } => Self::SampleProcessBandwidth,
            CoreCommand::SampleDeepSensors => Self::SampleDeepSensors,
            CoreCommand::ProfileBootTime => Self::ProfileBootTime,
            CoreCommand::CaptureInstallBaseline { .. } => Self::CaptureInstallBaseline,
            CoreCommand::DiffAndSaveInstallTrace { .. } => Self::DiffAndSaveInstallTrace,
            CoreCommand::ListInstallTraces { .. } => Self::ListInstallTraces,
            CoreCommand::DeleteInstallTrace { .. } => Self::DeleteInstallTrace,
            CoreCommand::ProtectFileInVault { .. } => Self::ProtectFileInVault,
            CoreCommand::ListVaultEntries { .. } => Self::ListVaultEntries,
            CoreCommand::RestoreVaultEntry { .. } => Self::RestoreVaultEntry,
            CoreCommand::PruneVaultExpired => Self::PruneVaultExpired,
            CoreCommand::RepairMp4WithReference { .. } => Self::RepairMp4WithReference,
            CoreCommand::GetSpaceReclaimedAnalytics { .. } => Self::GetSpaceReclaimedAnalytics,
            CoreCommand::EvaluateSmartCareContext { .. } => Self::EvaluateSmartCareContext,
            CoreCommand::ImportCleanerMlXml { .. } => Self::ImportCleanerMlXml,
            CoreCommand::InstallCommunityRulePack { .. } => Self::InstallCommunityRulePack,
            CoreCommand::InspectPackageDiskOwnership { .. } => Self::InspectPackageDiskOwnership,
            CoreCommand::InspectActiveCleanBlockers { .. } => Self::InspectActiveCleanBlockers,
            CoreCommand::QuitBlockingProcesses { .. } => Self::QuitBlockingProcesses,
            CoreCommand::RunCustomDiskHook { .. } => Self::RunCustomDiskHook,
            CoreCommand::LoadMediaThumbnail { .. } => Self::LoadMediaThumbnail,
            CoreCommand::CompactWslVhdx { .. } => Self::CompactWslVhdx,
            CoreCommand::ExportDiskSnapshotNcdu2 { .. } => Self::ExportDiskSnapshotNcdu2,
            CoreCommand::InspectBtrfsCompsize { .. } => Self::InspectBtrfsCompsize,
            CoreCommand::ScanAgentUsage { .. } => Self::ScanAgentUsage,
            CoreCommand::AuditMcpSecurity { .. } => Self::AuditMcpSecurity,
            CoreCommand::AuditSecretHygieneAdvanced { .. } => Self::AuditSecretHygiene,
            CoreCommand::PinMcpBaseline { .. } => Self::PinMcpBaseline,
            CoreCommand::MigrateMcpSecretToKeychain { .. } => Self::MigrateMcpSecret,
            CoreCommand::DetectMcpClientTargets | CoreCommand::InstallMcpClientConfigs { .. } => {
                Self::AuditMcpSecurity
            }
            CoreCommand::SampleMcpFirewall => Self::SampleMcpFirewall,
            CoreCommand::ListAgentFlightSessions { .. } => Self::ListAgentFlightSessions,
            CoreCommand::CaptureAgentFlightCheckpoint { .. } => Self::CaptureAgentFlightCheckpoint,
            CoreCommand::RewindAgentFlightSession { .. } => Self::RewindAgentFlightSession,
            CoreCommand::DeduplicateWorktreeReflinks { .. } => Self::DeduplicateWorktreeReflinks,
            CoreCommand::ProposeSignedCleanupPlan { .. } => Self::ProposeSignedCleanupPlan,
            CoreCommand::VerifySignedCleanupProposal { .. } => Self::VerifySignedCleanupProposal,
            CoreCommand::ApplySignedCleanupProposal { .. } => Self::ApplySignedCleanupProposal,
            CoreCommand::BuildCausalForensicsGraph { .. } => Self::BuildCausalForensicsGraph,
            CoreCommand::GetHelperStatus => Self::GetHelperStatus,
            CoreCommand::InstallHelperService { .. } => Self::InstallHelperService,
            CoreCommand::UninstallHelperService { .. } => Self::UninstallHelperService,
            CoreCommand::InspectFileLocks { .. } => Self::InspectFileLocks,
            CoreCommand::SampleAggregatedApps { .. } => Self::SampleAggregatedApps,
            CoreCommand::ListTriggerRules => Self::ListTriggerRules,
            CoreCommand::UpsertTriggerRule { .. } => Self::UpsertTriggerRule,
            CoreCommand::DeleteTriggerRule { .. } => Self::DeleteTriggerRule,
            CoreCommand::EvaluateTriggersNow => Self::EvaluateTriggersNow,
            CoreCommand::SleepApp { .. } => Self::SleepApp,
            CoreCommand::WakeApp { .. } => Self::WakeApp,
            CoreCommand::RestoreAllAppSleep { .. } => Self::RestoreAllAppSleep,
            CoreCommand::ListAppSleepStates => Self::ListAppSleepStates,
            CoreCommand::RunProBalancePass { .. } => Self::RunProBalancePass,
            CoreCommand::SampleNetworkTimeline { .. } => Self::SampleNetworkTimeline,
            CoreCommand::SampleNetworkAnomalies => Self::SampleNetworkAnomalies,
            CoreCommand::ExportNetworkPcap { .. } => Self::ExportNetworkPcap,
            CoreCommand::InspectNetworkPcap { .. } => Self::InspectNetworkPcap,
            CoreCommand::ImportWinapp2Ini { .. } => Self::ImportWinapp2Ini,
            CoreCommand::ExplainEntity { .. } => Self::ExplainEntity,
            CoreCommand::PickWindowTarget => Self::PickWindowTarget,
            CoreCommand::RunBatchSilentUninstall { .. } => Self::RunBatchSilentUninstall,
            CoreCommand::ScanFilenameSanitize { .. } => Self::ScanFilenameSanitize,
            CoreCommand::ApplyFilenameSanitize { .. } => Self::ApplyFilenameSanitize,
            CoreCommand::ScanCorruptedVideosAndElf { .. } => Self::ScanCorruptedVideosAndElf,
            CoreCommand::WipeFreeSpace { .. } => Self::WipeFreeSpace,
            CoreCommand::ScanPupThreats { .. } => Self::ScanPupThreats,
            CoreCommand::QuarantineFile { .. } => Self::QuarantineFile,
            CoreCommand::ListQuarantineEntries { .. } => Self::ListQuarantineEntries,
            CoreCommand::RestoreQuarantinedFile { .. } => Self::RestoreQuarantinedFile,
            CoreCommand::PurgeQuarantinedFile { .. } => Self::PurgeQuarantinedFile,
            CoreCommand::VerifyMachineBundle { .. } => Self::VerifyMachineBundle,
            CoreCommand::InstallDatasetPack { .. } => Self::InstallDatasetPack,
            CoreCommand::ListDatasetStatuses => Self::ListDatasetStatuses,
            CoreCommand::UnlockEncryptedVolume { .. } => Self::UnlockEncryptedVolume,
            CoreCommand::CloseUnlockedVolume { .. } => Self::CloseUnlockedVolume,
            CoreCommand::GenerateDdrescueDomainMapfile { .. } => {
                Self::GenerateDdrescueDomainMapfile
            }
            CoreCommand::ApplyDdrescueFillMode { .. } => Self::ApplyDdrescueFillMode,
            CoreCommand::AnalyzeDdrescueBadSectorImpact { .. } => {
                Self::AnalyzeDdrescueBadSectorImpact
            }
            CoreCommand::RepairMp4Streaming { .. } => Self::RepairMp4Streaming,
            CoreCommand::BuildRecoveryMacbTimeline { .. } => Self::BuildRecoveryMacbTimeline,
            CoreCommand::SearchUnallocatedKeywords { .. } => Self::SearchUnallocatedKeywords,
            CoreCommand::DiffSnapperSnapshots { .. } => Self::DiffSnapperSnapshots,
            CoreCommand::RollbackSnapperSnapshot { .. } => Self::RollbackSnapperSnapshot,
            CoreCommand::ReloadExternalCarvingRules { .. } => Self::ReloadExternalCarvingRules,
            CoreCommand::ProbeSmartStoryAndBenchmark { .. } => Self::ProbeSmartStoryAndBenchmark,
            CoreCommand::ExportRmaDiagnosticBundle { .. } => Self::ExportRmaDiagnosticBundle,
            CoreCommand::PlanEmergencyEvacuation { .. } => Self::PlanEmergencyEvacuation,
            CoreCommand::ExecuteEmergencyEvacuation { .. } => Self::ExecuteEmergencyEvacuation,
            CoreCommand::StitchCameraVideoAcr { .. } => Self::StitchCameraVideoAcr,
            CoreCommand::ScanVirtualRaid { .. } => Self::ScanVirtualRaid,
            CoreCommand::ScanRemoteDiskSsh { .. } | CoreCommand::ScanRcloneDisk { .. } => {
                Self::ScanRemoteDiskSsh
            }
            CoreCommand::PlanRemoteUpgrade { .. } => Self::PlanRemoteUpgrade,
            CoreCommand::ApplyRemoteUpgrade { .. } => Self::ApplyRemoteUpgrade,
            CoreCommand::RunEcmpTraceroute { .. } => Self::RunEcmpTraceroute,
            CoreCommand::RenderPrometheusMetrics => Self::RenderPrometheusMetrics,
            CoreCommand::ProbeSystemPermissions => Self::ProbeSystemPermissions,
            CoreCommand::RollbackPreMutationSnapshot { .. } => Self::RollbackPreMutationSnapshot,
            CoreCommand::TestLlmProfile { .. } => Self::TestLlmProfile,
            CoreCommand::ListLlmModels { .. } => Self::ListLlmModels,
            CoreCommand::VerifyAuditChain => Self::VerifyAuditChain,
            CoreCommand::AuditBackups => Self::AuditBackups,
            CoreCommand::AssessAiModelsVramFit
            | CoreCommand::AssessAiModelsVramFitWithOptions { .. } => Self::AssessAiModelsVramFit,
            CoreCommand::InspectLiveLocalLlms | CoreCommand::UnloadLocalLlmModel { .. } => {
                Self::AssessAiModelsVramFit
            }
            CoreCommand::DedupeAiModelWeights { .. } => Self::DedupeAiModelWeights,
            CoreCommand::EvaluateAgentQuotas => Self::EvaluateAgentQuotas,
            CoreCommand::ListAgentIngestSessions { .. } => Self::ListAgentIngestSessions,
            CoreCommand::ForecastDiskExhaustion { .. } => Self::ForecastDiskExhaustion,
            CoreCommand::InspectStoragePools => Self::InspectStoragePools,
            CoreCommand::InspectNixGcRoots => Self::InspectNixGcRoots,
            CoreCommand::RunFleetStatus { .. } => Self::RunFleetStatus,
            CoreCommand::RunFleetProposals { .. } => Self::RunFleetProposals,
            CoreCommand::ImportFleetTargets { .. } => Self::ImportFleetTargets,
            CoreCommand::SyncCommunityRulePack { .. } => Self::SyncCommunityRulePack,
            CoreCommand::ValidatePolicyCode { .. } => Self::ValidatePolicyCode,
            CoreCommand::DiffPolicyCode { .. } => Self::DiffPolicyCode,
            CoreCommand::RunCiClean(_) => Self::RunCiClean,
            CoreCommand::InspectPolicyEnvelopes => Self::InspectPolicyEnvelopes,
            CoreCommand::SignPolicyEnvelope(_) => Self::SignPolicyEnvelope,
            CoreCommand::EvaluatePolicyEnvelopeDryRun { .. } => Self::EvaluatePolicyEnvelopeDryRun,
            CoreCommand::RevokePolicyEnvelope { .. } => Self::RevokePolicyEnvelope,
            CoreCommand::InspectProcessDetail { .. } => Self::InspectProcessDetail,
            CoreCommand::QuitProcess { .. } => Self::QuitProcess,
            CoreCommand::ExportMonitorSnapshot { .. } => Self::ExportMonitorSnapshot,
            CoreCommand::PushOtlpMetricsNow => Self::PushOtlpMetricsNow,
            CoreCommand::TestAlertSinksNow => Self::TestAlertSinksNow,
            CoreCommand::SampleNetworkContext => Self::SampleNetworkContext,
            CoreCommand::SamplePublicIp { .. } => Self::SamplePublicIp,
            CoreCommand::GetNetworkUsage => Self::GetNetworkUsage,
            CoreCommand::ResetNetworkUsage => Self::ResetNetworkUsage,
            CoreCommand::ExportNetworkUsageReport { .. } => Self::ExportNetworkUsageReport,
            CoreCommand::SampleSleepBlockers => Self::SampleSleepBlockers,
            CoreCommand::SampleSocketInspection => Self::SampleSocketInspection,
            CoreCommand::SampleBootProfileDeltas => Self::SampleBootProfileDeltas,
            CoreCommand::ExportBootProfileCsv { .. } => Self::ExportBootProfileCsv,
            CoreCommand::RunBackupDrill(_) => Self::RunBackupDrill,
            CoreCommand::ListBackupDrillRuns { .. } => Self::ListBackupDrillRuns,
            CoreCommand::AuditBackupCoverage => Self::AuditBackupCoverage,
            CoreCommand::QuerySmartHistory { .. } => Self::QuerySmartHistory,
            CoreCommand::RunSmartSurfaceScan { .. } => Self::RunSmartSurfaceScan,
            CoreCommand::SearchSnapshotHistory { .. } => Self::SearchSnapshotHistory,
            CoreCommand::DiffUnifiedSnapshots { .. } => Self::DiffUnifiedSnapshots,
            CoreCommand::PreviewVaultThinning { .. } => Self::PreviewVaultThinning,
        }
    }

    fn is_cancellable_scan(self) -> bool {
        matches!(
            self,
            Self::HardwareHealth
                | Self::ProcessNetwork
                | Self::CleanerScan
                | Self::ExternalVolumeScan
                | Self::SmartCareScan
                | Self::DiskTree
                | Self::HiddenSpaceInsights
                | Self::DiskLargeOld
                | Self::DiskDuplicates
                | Self::MediaDuplicates
                | Self::BrokenFiles
                | Self::HygieneScan
                | Self::AgentsScan
                | Self::JunkReport
                | Self::RadarTimerStatus
                | Self::AuditLogs
                | Self::DiagnosticLogs
                | Self::ToolsApps
                | Self::ToolsInstalledApps
                | Self::ToolsOrphans
                | Self::ToolsOutdated
                | Self::ToolsStartup
                | Self::SentinelStatus
                | Self::SentinelEvents
                | Self::AutoStartStatus
                | Self::TouchIdStatus
                | Self::UniversalAppsScan
                | Self::ScanOptimizations
                | Self::UpdateCheck
                | Self::RecoveryTrash
                | Self::RecoverySnapshots
                | Self::RecoverySnapshotBrowse
                | Self::RecoveryDrives
                | Self::RecoverySourceInspect
                | Self::RecoverySourceHex
                | Self::RecoveryDestCheck
                | Self::RecoveryPreview
                | Self::RecoveryScan
                | Self::RecoverySessions
                | Self::RecoverySessionLoad
                | Self::CloudStorage
                | Self::ListDiskSnapshots
                | Self::DiffDiskSnapshots
                | Self::AppFactoryReset
                | Self::ForcedUninstall
                | Self::SentinelLeftovers
                | Self::BrowserDomainStorage
                | Self::BrowserExtensions
                | Self::PredictiveSmart
                | Self::GenerateCleanupPlan
                | Self::ScanAiModels
                | Self::ScanAgentStorage
                | Self::ScanGitHygiene
                | Self::ScanDevInfra
                | Self::AuditPersistence
                | Self::LookupVirusTotalHash
                | Self::InspectFileMetadata
                | Self::ScanOsTraces
                | Self::AuditSecretHygiene
                | Self::AuditPrivacyPermissions
                | Self::ProbeVolumeSanitization
                | Self::InspectVolumeSpaceBreakdown
                | Self::InspectCollectorBasketRisks
                | Self::PlanUniversalUpgrade
                | Self::ExportMachineBundle
                | Self::DiffMachineBundles
                | Self::SearchLostPartitions
                | Self::ScanLostPartition
                | Self::SampleProcessBandwidth
                | Self::SampleDeepSensors
                | Self::ProfileBootTime
                | Self::CaptureInstallBaseline
                | Self::ListInstallTraces
                | Self::ListVaultEntries
                | Self::GetSpaceReclaimedAnalytics
                | Self::EvaluateSmartCareContext
                | Self::InspectPackageDiskOwnership
                | Self::InspectActiveCleanBlockers
                | Self::LoadMediaThumbnail
                | Self::InspectBtrfsCompsize
                | Self::ScanAgentUsage
                | Self::AuditMcpSecurity
                | Self::SampleMcpFirewall
                | Self::ListAgentFlightSessions
                | Self::VerifySignedCleanupProposal
                | Self::BuildCausalForensicsGraph
                | Self::GetHelperStatus
                | Self::InspectFileLocks
                | Self::SampleAggregatedApps
                | Self::ListTriggerRules
                | Self::EvaluateTriggersNow
                | Self::ListAppSleepStates
                | Self::SampleNetworkTimeline
                | Self::SampleNetworkAnomalies
                | Self::SampleNetworkContext
                | Self::SamplePublicIp
                | Self::GetNetworkUsage
                | Self::ResetNetworkUsage
                | Self::ExportNetworkUsageReport
                | Self::SampleSleepBlockers
                | Self::SampleSocketInspection
                | Self::SampleBootProfileDeltas
                | Self::InspectNetworkPcap
                | Self::ExplainEntity
                | Self::PickWindowTarget
                | Self::ScanFilenameSanitize
                | Self::ScanCorruptedVideosAndElf
                | Self::ScanPupThreats
                | Self::ListQuarantineEntries
                | Self::VerifyMachineBundle
                | Self::ListDatasetStatuses
                | Self::GenerateDdrescueDomainMapfile
                | Self::AnalyzeDdrescueBadSectorImpact
                | Self::BuildRecoveryMacbTimeline
                | Self::SearchUnallocatedKeywords
                | Self::DiffSnapperSnapshots
                | Self::ReloadExternalCarvingRules
                | Self::ProbeSmartStoryAndBenchmark
                | Self::PlanEmergencyEvacuation
                | Self::ScanVirtualRaid
                | Self::ScanRemoteDiskSsh
                | Self::PlanRemoteUpgrade
                | Self::RunEcmpTraceroute
                | Self::RenderPrometheusMetrics
                | Self::ProbeSystemPermissions
                | Self::TestLlmProfile
                | Self::ListLlmModels
                | Self::VerifyAuditChain
                | Self::AuditBackups
                | Self::ListBackupDrillRuns
                | Self::AuditBackupCoverage
                | Self::QuerySmartHistory
                | Self::RunSmartSurfaceScan
                | Self::SearchSnapshotHistory
                | Self::DiffUnifiedSnapshots
                | Self::PreviewVaultThinning
                | Self::AssessAiModelsVramFit
                | Self::EvaluateAgentQuotas
                | Self::ListAgentIngestSessions
                | Self::ForecastDiskExhaustion
                | Self::InspectStoragePools
                | Self::InspectNixGcRoots
                | Self::RunFleetStatus
                | Self::RunFleetProposals
                | Self::ValidatePolicyCode
                | Self::DiffPolicyCode
                | Self::InspectPolicyEnvelopes
                | Self::EvaluatePolicyEnvelopeDryRun
        )
    }

    pub fn busy_op(self) -> Option<BusyOp> {
        match self {
            Self::CleanerScan => Some(BusyOp::CleanerScan),
            Self::ExternalVolumeScan => Some(BusyOp::ExternalVolumeScan),
            Self::SmartCareScan => Some(BusyOp::SmartCareScan),
            Self::Clean => Some(BusyOp::Clean),
            Self::SmartCareApply => Some(BusyOp::SmartCareApply),
            Self::HygieneProfile => Some(BusyOp::HygieneProfile),
            Self::Reap => Some(BusyOp::Reap),
            Self::DiskTree => Some(BusyOp::DiskTree),
            Self::DiskLargeOld => Some(BusyOp::DiskLargeOld),
            Self::DiskDuplicates => Some(BusyOp::DiskDuplicates),
            Self::MediaDuplicates => Some(BusyOp::DiskMediaDuplicates),
            Self::BrokenFiles => Some(BusyOp::DiskBrokenFiles),
            Self::HygieneScan => Some(BusyOp::DiskDuplicates),
            Self::AgentsScan => Some(BusyOp::AgentsScan),
            Self::Snapshot => Some(BusyOp::Snapshot),
            Self::JunkReport => Some(BusyOp::JunkReport),
            Self::RadarTimer | Self::RadarTimerStatus => Some(BusyOp::RadarTimer),
            Self::HygieneTimerStatus | Self::HygieneTimerSet => Some(BusyOp::HygieneTimer),
            Self::TouchIdStatus | Self::TouchIdSet => Some(BusyOp::TouchId),
            Self::UniversalAppsScan | Self::UniversalAppsSlim => Some(BusyOp::UniversalApps),
            Self::AuditLogs => Some(BusyOp::AuditLogs),
            Self::DiagnosticLogs => Some(BusyOp::DiagnosticLogs),
            Self::ToolsApps => Some(BusyOp::ToolsApps),
            Self::ToolsInstalledApps => Some(BusyOp::ToolsInstalledApps),
            Self::ToolsOrphans => Some(BusyOp::ToolsOrphans),
            Self::ToolsOutdated => Some(BusyOp::ToolsOutdated),
            Self::ToolsStartup => Some(BusyOp::ToolsStartup),
            Self::SentinelStatus => Some(BusyOp::SentinelStatus),
            Self::SentinelService => Some(BusyOp::SentinelService),
            Self::SentinelEvents => Some(BusyOp::SentinelEvents),
            Self::AutoStartStatus => Some(BusyOp::AutoStartStatus),
            Self::AutoStartSet => Some(BusyOp::AutoStartSet),
            Self::Uninstall => Some(BusyOp::Uninstall),
            Self::ScanOptimizations => Some(BusyOp::Optimizations),
            Self::ApplyOptimization => Some(BusyOp::ApplyOptimization),
            Self::UpdateCheck => Some(BusyOp::UpdateCheck),
            Self::UpdateApply => Some(BusyOp::UpdateApply),
            Self::RecoveryTrash => Some(BusyOp::RecoveryTrash),
            Self::RecoveryEmptyTrash => Some(BusyOp::RecoveryEmptyTrash),
            Self::RecoverySnapshots => Some(BusyOp::RecoverySnapshots),
            Self::RecoverySnapshotBrowse => Some(BusyOp::RecoverySnapshotBrowse),
            Self::RecoveryDrives => Some(BusyOp::RecoveryDrives),
            Self::RecoverySourceInspect => Some(BusyOp::RecoverySourceInspect),
            Self::RecoveryScan => Some(BusyOp::RecoveryScan),
            Self::RecoveryExport => Some(BusyOp::RecoveryExport),
            Self::RecoveryImage => Some(BusyOp::RecoveryImage),
            Self::RecoverySessions => Some(BusyOp::RecoverySessions),
            Self::RecoverySessionLoad => Some(BusyOp::RecoverySessionLoad),
            Self::RecoverySessionDelete => Some(BusyOp::RecoverySessionDelete),
            Self::ZeroLossDedupe => Some(BusyOp::ZeroLossDedupe),
            Self::SaveDiskSnapshot => Some(BusyOp::DiskSnapshotSave),
            Self::DiffDiskSnapshots => Some(BusyOp::DiskSnapshotDiff),
            Self::DeleteDiskSnapshot => Some(BusyOp::DiskSnapshotDelete),
            Self::ExportDiskSnapshotNcdu => Some(BusyOp::DiskSnapshotExport),
            Self::AppFactoryReset => Some(BusyOp::AppFactoryReset),
            Self::ForcedUninstall => Some(BusyOp::ForcedUninstall),
            Self::SentinelLeftovers => Some(BusyOp::SentinelLeftovers),
            Self::GenerateCleanupPlan => Some(BusyOp::CleanupPlan),
            Self::ScanAiModels => Some(BusyOp::AiModels),
            Self::ScanAgentStorage => Some(BusyOp::AgentStorage),
            Self::ScanGitHygiene | Self::OptimizeGitRepos => Some(BusyOp::GitHygiene),
            Self::ScanDevInfra => Some(BusyOp::DevInfra),
            Self::AuditPersistence => Some(BusyOp::PersistenceAudit),
            Self::LookupVirusTotalHash => Some(BusyOp::VirusTotalLookup),
            Self::InspectFileMetadata => Some(BusyOp::FileMetadataInspect),
            Self::ScrubFileMetadata => Some(BusyOp::FileMetadataScrub),
            Self::ScanOsTraces => Some(BusyOp::OsTraces),
            Self::AuditSecretHygiene => Some(BusyOp::SecretHygiene),
            Self::FixSshKeyPermissions => Some(BusyOp::FixSshPermissions),
            Self::AuditPrivacyPermissions => Some(BusyOp::PrivacyPermissions),
            Self::InspectVolumeSpaceBreakdown => Some(BusyOp::VolumeSpaceBreakdown),
            Self::InspectCollectorBasketRisks => None,
            Self::CleanCollectorBasket => Some(BusyOp::Clean),
            Self::PlanUniversalUpgrade => Some(BusyOp::UniversalUpgradePlan),
            Self::ApplyUniversalUpgrade => Some(BusyOp::UniversalUpgradeApply),
            Self::ExportMachineBundle => Some(BusyOp::MachineBundleExport),
            Self::DiffMachineBundles => Some(BusyOp::MachineBundleDiff),
            Self::CreateDdrescueImage => Some(BusyOp::RecoveryDdrescue),
            Self::SearchLostPartitions => Some(BusyOp::RecoveryLostPartitions),
            Self::ScanLostPartition => Some(BusyOp::RecoveryScan),
            Self::CaptureInstallBaseline => Some(BusyOp::InstallBaseline),
            Self::DiffAndSaveInstallTrace => Some(BusyOp::InstallDiff),
            Self::ListInstallTraces => Some(BusyOp::InstallTraces),
            Self::DeleteInstallTrace => Some(BusyOp::InstallTraceDelete),
            Self::ProtectFileInVault => Some(BusyOp::VaultProtect),
            Self::ListVaultEntries => Some(BusyOp::VaultList),
            Self::RestoreVaultEntry => Some(BusyOp::VaultRestore),
            Self::PruneVaultExpired => Some(BusyOp::VaultPrune),
            Self::RepairMp4WithReference => Some(BusyOp::Mp4Repair),
            Self::GetSpaceReclaimedAnalytics => Some(BusyOp::SpaceReclaimedAnalytics),
            Self::EvaluateSmartCareContext => Some(BusyOp::SmartCareContext),
            Self::ImportCleanerMlXml => Some(BusyOp::CleanerMlImport),
            Self::InstallCommunityRulePack => Some(BusyOp::CommunityRuleInstall),
            Self::InspectPackageDiskOwnership => Some(BusyOp::PackageOwnership),
            Self::ExportDiskSnapshotNcdu2 => Some(BusyOp::DiskSnapshotExport),
            Self::ScanAgentUsage => Some(BusyOp::AgentUsage),
            Self::AuditMcpSecurity => Some(BusyOp::McpSecurity),
            Self::PinMcpBaseline => Some(BusyOp::McpPinBaseline),
            Self::MigrateMcpSecret => Some(BusyOp::McpSecretMigrate),
            Self::SampleMcpFirewall => Some(BusyOp::McpFirewall),
            Self::ListAgentFlightSessions => Some(BusyOp::FlightSessions),
            Self::CaptureAgentFlightCheckpoint => Some(BusyOp::FlightCheckpoint),
            Self::RewindAgentFlightSession => Some(BusyOp::FlightRewind),
            Self::DeduplicateWorktreeReflinks => Some(BusyOp::WorktreeReflink),
            Self::ProposeSignedCleanupPlan => Some(BusyOp::ProposalPropose),
            Self::VerifySignedCleanupProposal => Some(BusyOp::ProposalVerify),
            Self::ApplySignedCleanupProposal => Some(BusyOp::ProposalApply),
            Self::BuildCausalForensicsGraph => Some(BusyOp::CausalForensics),
            Self::GetHelperStatus => Some(BusyOp::HelperStatus),
            Self::InstallHelperService | Self::UninstallHelperService => {
                Some(BusyOp::HelperInstall)
            }
            Self::InspectFileLocks => Some(BusyOp::FileLocks),
            Self::SampleAggregatedApps => Some(BusyOp::AggregatedApps),
            Self::ListTriggerRules | Self::UpsertTriggerRule | Self::DeleteTriggerRule => {
                Some(BusyOp::TriggerRules)
            }
            Self::EvaluateTriggersNow => Some(BusyOp::TriggersEvaluate),
            Self::SleepApp
            | Self::WakeApp
            | Self::RestoreAllAppSleep
            | Self::ListAppSleepStates => Some(BusyOp::AppSleep),
            Self::RunProBalancePass => Some(BusyOp::ProBalance),
            Self::SampleNetworkTimeline => Some(BusyOp::NetworkTimeline),
            Self::SampleNetworkAnomalies => Some(BusyOp::NetworkAnomalies),
            Self::ExportNetworkPcap | Self::InspectNetworkPcap => Some(BusyOp::NetworkPcap),
            Self::ImportWinapp2Ini => Some(BusyOp::Winapp2Import),
            Self::ExplainEntity => Some(BusyOp::ExplainEntity),
            Self::PickWindowTarget => Some(BusyOp::PickWindowTarget),
            Self::RunBatchSilentUninstall => Some(BusyOp::BatchUninstall),
            Self::ScanFilenameSanitize | Self::ApplyFilenameSanitize => {
                Some(BusyOp::FilenameSanitize)
            }
            Self::ScanCorruptedVideosAndElf => Some(BusyOp::MediaElfHygiene),
            Self::WipeFreeSpace => Some(BusyOp::WipeFreeSpace),
            Self::ScanPupThreats => Some(BusyOp::PupScan),
            Self::QuarantineFile
            | Self::ListQuarantineEntries
            | Self::RestoreQuarantinedFile
            | Self::PurgeQuarantinedFile => Some(BusyOp::Quarantine),
            Self::VerifyMachineBundle => Some(BusyOp::BundleVerify),
            Self::InstallDatasetPack | Self::ListDatasetStatuses => Some(BusyOp::DatasetStatus),
            Self::InspectActiveCleanBlockers
            | Self::QuitBlockingProcesses
            | Self::RunCustomDiskHook
            | Self::LoadMediaThumbnail
            | Self::CompactWslVhdx
            | Self::InspectBtrfsCompsize => None,
            Self::DetectPlatform
            | Self::Resources
            | Self::HardwareHealth
            | Self::ProcessNetwork
            | Self::SampleProcessBandwidth
            | Self::SampleDeepSensors
            | Self::ProfileBootTime
            | Self::HiddenSpaceInsights
            | Self::HiddenSpaceInsightCleanup
            | Self::CloudStorage
            | Self::ListDiskSnapshots
            | Self::BrowserDomainStorage
            | Self::BrowserExtensions
            | Self::PredictiveSmart
            | Self::ProbeVolumeSanitization
            | Self::ElevatedAudit
            | Self::SentinelAcknowledge
            | Self::StartupToggle
            | Self::SaveConfig
            | Self::RecoverySourceHex
            | Self::RecoveryDestCheck
            | Self::RecoveryPreview => None,
            Self::UnlockEncryptedVolume => Some(BusyOp::RecoveryUnlockVolume),
            Self::CloseUnlockedVolume => None,
            Self::GenerateDdrescueDomainMapfile => Some(BusyOp::RecoveryDdrescueDomainMap),
            Self::ApplyDdrescueFillMode => Some(BusyOp::RecoveryDdrescueFill),
            Self::AnalyzeDdrescueBadSectorImpact => Some(BusyOp::RecoveryBadSectorImpact),
            Self::RepairMp4Streaming => Some(BusyOp::Mp4Repair),
            Self::BuildRecoveryMacbTimeline => Some(BusyOp::RecoveryMacbTimeline),
            Self::SearchUnallocatedKeywords => Some(BusyOp::RecoveryKeywordSearch),
            Self::DiffSnapperSnapshots => Some(BusyOp::RecoverySnapperDiff),
            Self::RollbackSnapperSnapshot => Some(BusyOp::RecoverySnapperRollback),
            Self::ReloadExternalCarvingRules => Some(BusyOp::RecoveryCarvingRules),
            Self::ProbeSmartStoryAndBenchmark => Some(BusyOp::SmartStoryBenchmark),
            Self::ExportRmaDiagnosticBundle => Some(BusyOp::RmaDiagnosticExport),
            Self::PlanEmergencyEvacuation => Some(BusyOp::EmergencyEvacuationPlan),
            Self::ExecuteEmergencyEvacuation => Some(BusyOp::EmergencyEvacuationRun),
            Self::StitchCameraVideoAcr => Some(BusyOp::AcrVideoStitch),
            Self::ScanVirtualRaid => Some(BusyOp::VirtualRaidScan),
            Self::ScanRemoteDiskSsh => Some(BusyOp::RemoteDiskSsh),
            Self::PlanRemoteUpgrade => Some(BusyOp::RemoteUpgradePlan),
            Self::ApplyRemoteUpgrade => Some(BusyOp::RemoteUpgradeApply),
            Self::RunEcmpTraceroute => Some(BusyOp::EcmpTraceroute),
            Self::RenderPrometheusMetrics => Some(BusyOp::PrometheusMetrics),
            Self::ProbeSystemPermissions
            | Self::RollbackPreMutationSnapshot
            | Self::TestLlmProfile
            | Self::ListLlmModels
            | Self::VerifyAuditChain
            | Self::AuditBackups
            | Self::RunBackupDrill
            | Self::ListBackupDrillRuns
            | Self::AuditBackupCoverage
            | Self::QuerySmartHistory
            | Self::RunSmartSurfaceScan
            | Self::SearchSnapshotHistory
            | Self::DiffUnifiedSnapshots
            | Self::PreviewVaultThinning
            | Self::AssessAiModelsVramFit
            | Self::DedupeAiModelWeights
            | Self::EvaluateAgentQuotas
            | Self::ListAgentIngestSessions => None,
            Self::ForecastDiskExhaustion => Some(BusyOp::DiskForecast),
            Self::InspectStoragePools => Some(BusyOp::StoragePools),
            Self::InspectNixGcRoots => Some(BusyOp::NixGcRoots),
            Self::RunFleetStatus => Some(BusyOp::FleetStatus),
            Self::RunFleetProposals => Some(BusyOp::FleetProposals),
            Self::ImportFleetTargets
            | Self::SyncCommunityRulePack
            | Self::ValidatePolicyCode
            | Self::DiffPolicyCode
            | Self::RunCiClean
            | Self::InspectPolicyEnvelopes
            | Self::SignPolicyEnvelope
            | Self::EvaluatePolicyEnvelopeDryRun
            | Self::RevokePolicyEnvelope
            | Self::InspectProcessDetail
            | Self::QuitProcess
            | Self::ExportMonitorSnapshot
            | Self::SampleNetworkContext
            | Self::SamplePublicIp
            | Self::GetNetworkUsage
            | Self::ResetNetworkUsage
            | Self::ExportNetworkUsageReport
            | Self::SampleSleepBlockers
            | Self::SampleSocketInspection
            | Self::SampleBootProfileDeltas
            | Self::ExportBootProfileCsv => None,
            Self::PushOtlpMetricsNow => Some(BusyOp::PushOtlpMetrics),
            Self::TestAlertSinksNow => Some(BusyOp::TestAlertSinks),
        }
    }
}

pub(in crate::app) enum TaggedCoreMsg {
    Event {
        kind: TaskKind,
        generation: u64,
        event: Box<CoreEvent>,
    },
    Done {
        kind: TaskKind,
        generation: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum SpawnOutcome {
    Spawned,
    AlreadyRunning,
}

pub(in crate::app) struct TaskTracker {
    root_cancel: CancellationToken,
    language: Language,
    slots: HashMap<TaskKind, (u64, CancellationToken)>,
    contexts: HashMap<(TaskKind, u64), (&'static str, &'static str)>,
    in_flight: HashSet<(TaskKind, u64)>,
    active_dedup_keys: HashMap<&'static str, (TaskKind, u64)>,
    resource_in_flight: bool,
}

impl TaskTracker {
    pub(in crate::app) fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            language: Language::En,
            slots: HashMap::new(),
            contexts: HashMap::new(),
            in_flight: HashSet::new(),
            active_dedup_keys: HashMap::new(),
            resource_in_flight: false,
        }
    }

    pub(in crate::app) fn set_language(&mut self, language: Language) {
        self.language = language;
    }

    pub(in crate::app) fn is_kind_in_flight(&self, kind: TaskKind) -> bool {
        self.in_flight.iter().any(|(k, _)| *k == kind)
    }

    pub(in crate::app) fn is_dedup_key_in_flight(&self, key: &str) -> bool {
        self.active_dedup_keys.contains_key(key)
    }

    pub(in crate::app) fn cancel_kind(&mut self, kind: TaskKind) -> bool {
        let was_in_flight = self.is_kind_in_flight(kind);
        if let Some((_, tok)) = self.slots.get(&kind) {
            tok.cancel();
        }
        self.in_flight.retain(|(k, _)| *k != kind);
        self.contexts.retain(|(k, _), _| *k != kind);
        self.active_dedup_keys.retain(|_, (k, _)| *k != kind);
        if kind == TaskKind::Resources {
            self.resource_in_flight = false;
        }
        was_in_flight
    }

    pub(in crate::app) fn spawn(
        &mut self,
        backend: Arc<dyn CoreBackend>,
        cmd: CoreCommand,
        tagged_tx: mpsc::Sender<TaggedCoreMsg>,
    ) -> SpawnOutcome {
        let kind = TaskKind::from_command(&cmd);
        if kind == TaskKind::Resources && self.resource_in_flight {
            return SpawnOutcome::AlreadyRunning;
        }
        let dedup_key = broomie_core::scan_dedup_key(&cmd);
        let is_dedup_scan = dedup_key.is_some() || kind.is_cancellable_scan();
        if is_dedup_scan && self.is_kind_in_flight(kind) {
            return SpawnOutcome::AlreadyRunning;
        }
        if let Some(key) = dedup_key
            && self.is_dedup_key_in_flight(key)
        {
            return SpawnOutcome::AlreadyRunning;
        }
        let (cmd_module, cmd_feature) = cmd.feature_context();
        if kind != TaskKind::Resources {
            record_breadcrumb(BreadcrumbKind::Cmd, cmd_feature);
        }
        let next_gen = self.slots.get(&kind).map_or(1, |(g, _)| g + 1);
        let child_cancel = self.root_cancel.child_token();
        self.slots.insert(kind, (next_gen, child_cancel.clone()));
        self.contexts
            .insert((kind, next_gen), (cmd_module, cmd_feature));
        self.in_flight.insert((kind, next_gen));
        if let Some(key) = dedup_key {
            self.active_dedup_keys.insert(key, (kind, next_gen));
        }
        if kind == TaskKind::Resources {
            self.resource_in_flight = true;
        }

        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let fwd_tx = tagged_tx.clone();
        let fwd_cancel = child_cancel.clone();
        let fwd_handle = tokio::spawn(async move {
            while let Some(evt) = local_rx.recv().await {
                if fwd_cancel.is_cancelled() && kind.is_cancellable_scan() {
                    break;
                }
                if fwd_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(evt),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let exec_cancel = child_cancel.clone();
        let exec_tx = tagged_tx.clone();
        let exec_handle = tokio::spawn(async move {
            let (cmd_module, cmd_feature) = cmd.feature_context();
            let res = backend.execute(cmd, local_tx, exec_cancel.clone()).await;
            if let Err(join_err) = fwd_handle.await {
                tracing::debug!(%join_err, "event forwarder task ended unexpectedly");
            }
            if let Err(err) = res
                && !(matches!(
                    err,
                    BroomieError::Cancelled | BroomieError::ElevationAuthFailed(_)
                ) || exec_cancel.is_cancelled())
                && let Err(send_err) = exec_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(CoreEvent::Error(format!(
                            "[{cmd_module} / {cmd_feature}] {err}"
                        ))),
                    })
                    .await
            {
                tracing::debug!(%send_err, "tagged event channel closed");
            }
        });

        let lang = self.language;
        tokio::spawn(async move {
            if let Err(join_err) = exec_handle.await {
                tracing::error!(
                    %join_err,
                    ?kind,
                    module = cmd_module,
                    feature = cmd_feature,
                    "core backend task terminated abnormally"
                );
                if !child_cancel.is_cancelled()
                    && let Err(send_err) = tagged_tx
                        .send(TaggedCoreMsg::Event {
                            kind,
                            generation: next_gen,
                            event: Box::new(CoreEvent::Error(crate::i18n::tr_fmt(
                                lang,
                                "tui_m.task_failed_unexpectedly",
                                &[
                                    ("module", cmd_module),
                                    ("feature", cmd_feature),
                                    ("err", &join_err.to_string()),
                                ],
                            ))),
                        })
                        .await
                {
                    tracing::debug!(%send_err, "tagged event channel closed");
                }
            }
            if let Err(send_err) = tagged_tx
                .send(TaggedCoreMsg::Done {
                    kind,
                    generation: next_gen,
                })
                .await
            {
                tracing::debug!(%send_err, "tagged done channel closed");
            }
        });
        SpawnOutcome::Spawned
    }

    pub(super) fn context(&self, kind: TaskKind, generation: u64) -> (&'static str, &'static str) {
        self.contexts
            .get(&(kind, generation))
            .copied()
            .unwrap_or(("core", "Unknown"))
    }

    pub(super) fn is_current(&self, kind: TaskKind, generation: u64) -> bool {
        if let Some((cur, tok)) = self.slots.get(&kind) {
            if *cur == generation && tok.is_cancelled() {
                return false;
            }
            if !kind.is_cancellable_scan() {
                return true;
            }
            return *cur == generation;
        }
        !kind.is_cancellable_scan()
    }

    pub(in crate::app) fn cancel_all_except_update_apply(&mut self) -> Vec<TaskKind> {
        let mut cancelled = Vec::new();
        for (kind, (_gen, tok)) in &self.slots {
            if *kind != TaskKind::UpdateApply {
                tok.cancel();
                cancelled.push(*kind);
            }
        }
        for (kind, _) in &self.in_flight {
            if *kind != TaskKind::UpdateApply && !cancelled.contains(kind) {
                cancelled.push(*kind);
            }
        }
        self.in_flight.retain(|(k, _)| *k == TaskKind::UpdateApply);
        self.contexts
            .retain(|(k, _), _| *k == TaskKind::UpdateApply);
        self.active_dedup_keys
            .retain(|_, (k, _)| *k == TaskKind::UpdateApply);
        self.resource_in_flight = false;
        cancelled
    }

    pub(super) fn mark_done(&mut self, kind: TaskKind, generation: u64) {
        self.in_flight.remove(&(kind, generation));
        self.contexts.remove(&(kind, generation));
        self.active_dedup_keys
            .retain(|_, &mut (k, g)| !(k == kind && g == generation));
        if kind == TaskKind::Resources
            && self
                .slots
                .get(&kind)
                .is_some_and(|(cur, _)| *cur == generation)
        {
            self.resource_in_flight = false;
        }
    }

    pub(super) fn has_in_flight_busy_op(&self, op: BusyOp) -> bool {
        self.in_flight.iter().any(|(k, _)| k.busy_op() == Some(op))
    }

    pub(super) fn has_other_in_flight_busy_op(
        &self,
        kind: TaskKind,
        generation: u64,
        op: BusyOp,
    ) -> bool {
        self.in_flight
            .iter()
            .any(|&(k, g)| !(k == kind && g == generation) && k.busy_op() == Some(op))
    }

    pub(in crate::app) fn active_busy_count(&self) -> usize {
        self.in_flight
            .iter()
            .filter(|(k, _)| k.busy_op().is_some())
            .count()
    }
}

impl Drop for TaskTracker {
    fn drop(&mut self) {
        self.active_dedup_keys.clear();
        self.in_flight.clear();
        self.contexts.clear();
    }
}
