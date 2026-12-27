//! Centralized domain, access class, background-job, IPC, and retry policy for [`CoreCommand`].

use serde::{Deserialize, Serialize};

use super::CoreCommand;
use crate::optimizer::OptimizationAction;

pub use super::clean::scan_dedup_key;

/// Logical subsystem domain owning a [`CoreCommand`] or [`super::CoreEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandDomain {
    Clean,
    Disk,
    Recovery,
    Monitor,
    Agents,
    System,
    Homelab,
}

/// Security and mutation access classification for [`CoreCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessClass {
    /// Strictly read-only query, scan, or side-effect-free preview/dry-run.
    ReadOnly,
    /// Mutates filesystem, processes, schedules, config, or persistent storage.
    Mutating,
    /// Accesses credentials, OS keychain secrets, volume decryption keys, live secret verification, or privileged helper IPC.
    Credentialed,
}

/// Complete centralized execution policy for a [`CoreCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPolicy {
    pub domain: CommandDomain,
    pub access_class: AccessClass,
    pub background_allowed: bool,
    pub elevated_ipc_rejected: bool,
    pub idempotent_retryable: bool,
}

impl CommandPolicy {
    #[must_use]
    pub const fn read_only(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::ReadOnly,
            background_allowed: true,
            elevated_ipc_rejected: false,
            idempotent_retryable: true,
        }
    }

    #[must_use]
    pub const fn read_only_interactive(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::ReadOnly,
            background_allowed: false,
            elevated_ipc_rejected: false,
            idempotent_retryable: true,
        }
    }

    #[must_use]
    pub const fn read_only_non_retryable_bg(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::ReadOnly,
            background_allowed: true,
            elevated_ipc_rejected: false,
            idempotent_retryable: false,
        }
    }

    #[must_use]
    pub const fn read_only_no_bg_non_retryable(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::ReadOnly,
            background_allowed: false,
            elevated_ipc_rejected: false,
            idempotent_retryable: false,
        }
    }

    #[must_use]
    pub const fn mutating(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::Mutating,
            background_allowed: false,
            elevated_ipc_rejected: false,
            idempotent_retryable: false,
        }
    }

    #[must_use]
    pub const fn mutating_elevated(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::Mutating,
            background_allowed: false,
            elevated_ipc_rejected: true,
            idempotent_retryable: false,
        }
    }

    #[must_use]
    pub const fn credentialed(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::Credentialed,
            background_allowed: false,
            elevated_ipc_rejected: false,
            idempotent_retryable: false,
        }
    }

    #[must_use]
    pub const fn credentialed_bg(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::Credentialed,
            background_allowed: true,
            elevated_ipc_rejected: false,
            idempotent_retryable: true,
        }
    }

    #[must_use]
    pub const fn credentialed_elevated(domain: CommandDomain) -> Self {
        Self {
            domain,
            access_class: AccessClass::Credentialed,
            background_allowed: false,
            elevated_ipc_rejected: true,
            idempotent_retryable: false,
        }
    }
}

impl CoreCommand {
    /// Returns the owning [`CommandDomain`] for this command.
    #[must_use]
    pub fn command_domain(&self) -> CommandDomain {
        self.command_policy().domain
    }

    /// Exhaustive centralized policy for access control, daemon jobs, IPC isolation, and retries.
    #[must_use]
    pub fn command_policy(&self) -> CommandPolicy {
        match self {
            Self::ScanCleaners { .. }
            | Self::ScanExternalVolume { .. }
            | Self::RunSmartCareScan
            | Self::HygieneTimerStatus { .. }
            | Self::InspectActiveCleanBlockers { .. }
            | Self::GenerateCleanupPlan { .. }
            | Self::VerifySignedCleanupProposal { .. }
            | Self::ImportCleanerMlXml { .. }
            | Self::GetSpaceReclaimedAnalytics { .. }
            | Self::EvaluateSmartCareContext { .. } => {
                CommandPolicy::read_only(CommandDomain::Clean)
            }
            Self::ScanDisk { .. }
            | Self::ListHiddenSpaceInsights
            | Self::FindLargeOld { .. }
            | Self::FindDuplicates { .. }
            | Self::FindMediaDuplicates { .. }
            | Self::ScanBrokenFiles { .. }
            | Self::ScanHygiene { .. }
            | Self::ScanCloudStorage
            | Self::ListDiskSnapshots { .. }
            | Self::DiffDiskSnapshots { .. }
            | Self::InspectBrowserDomainStorage
            | Self::ListBrowserExtensions
            | Self::ScanAiModels
            | Self::ScanGitHygiene { .. }
            | Self::ScanDevInfra
            | Self::InspectFileMetadata { .. }
            | Self::ScanOsTraces
            | Self::ProbeVolumeSanitization { .. }
            | Self::InspectVolumeSpaceBreakdown { .. }
            | Self::InspectCollectorBasketRisks { .. }
            | Self::InspectPackageDiskOwnership { .. }
            | Self::LoadMediaThumbnail { .. }
            | Self::InspectBtrfsCompsize { .. }
            | Self::ScanFilenameSanitize { .. }
            | Self::ScanCorruptedVideosAndElf { .. }
            | Self::ScanPupThreats { .. } => CommandPolicy::read_only(CommandDomain::Disk),
            Self::ScanTrashAndAuditUndo
            | Self::ListSnapshots
            | Self::BrowseSnapshotDir { .. }
            | Self::ListRecoveryDrives
            | Self::InspectRecoverySource { .. }
            | Self::ReadRecoverySourceHex { .. }
            | Self::CheckRecoveryDestination { .. }
            | Self::PreviewRecoveryCandidate { .. }
            | Self::ListRecoverySessions { .. }
            | Self::LoadRecoverySession { .. }
            | Self::SearchLostPartitions { .. }
            | Self::ListVaultEntries { .. }
            | Self::AnalyzeDdrescueBadSectorImpact { .. }
            | Self::BuildRecoveryMacbTimeline { .. }
            | Self::SearchUnallocatedKeywords { .. }
            | Self::DiffSnapperSnapshots { .. }
            | Self::SearchSnapshotHistory { .. }
            | Self::DiffUnifiedSnapshots { .. }
            | Self::PreviewVaultThinning { .. }
            | Self::ReloadExternalCarvingRules { .. }
            | Self::PlanEmergencyEvacuation { .. }
            | Self::ListQuarantineEntries { .. } => {
                CommandPolicy::read_only(CommandDomain::Recovery)
            }
            Self::SampleResources
            | Self::SampleResourcesLite
            | Self::ListSentinelEvents { .. }
            | Self::SentinelStatus
            | Self::GenerateJunkReport { .. }
            | Self::RadarTimerStatus
            | Self::SampleHardwareHealth
            | Self::SampleProcessNetwork { .. }
            | Self::SamplePredictiveSmart
            | Self::SampleProcessBandwidth { .. }
            | Self::SampleDeepSensors
            | Self::ProfileBootTime
            | Self::BuildCausalForensicsGraph { .. }
            | Self::ListTriggerRules
            | Self::SampleNetworkTimeline { .. }
            | Self::SampleNetworkAnomalies
            | Self::SampleNetworkContext
            | Self::SamplePublicIp { .. }
            | Self::GetNetworkUsage
            | Self::SampleSleepBlockers
            | Self::SampleSocketInspection
            | Self::SampleBootProfileDeltas
            | Self::InspectNetworkPcap { .. } => CommandPolicy::read_only(CommandDomain::Monitor),
            Self::ScanAgents
            | Self::ScanAgentStorage
            | Self::AuditMcpSecurity { .. }
            | Self::DetectMcpClientTargets
            | Self::SampleMcpFirewall
            | Self::ListAgentFlightSessions { .. }
            | Self::ListAppSleepStates
            | Self::SampleAggregatedApps { .. } => CommandPolicy::read_only(CommandDomain::Agents),
            Self::DetectPlatform
            | Self::ProbeSystemPermissions
            | Self::ListAuditLogs { .. }
            | Self::ListDiagnosticLogs { .. }
            | Self::ListStartup
            | Self::GetAutoStartStatus
            | Self::ListInstalledApps
            | Self::FindAppRemnants { .. }
            | Self::ScanAppLeftovers { .. }
            | Self::ScanOrphanedAppData
            | Self::ScanOutdatedPackages
            | Self::ScanOptimizations
            | Self::CheckUpdate { .. }
            | Self::GetTouchIdStatus
            | Self::ScanUniversalApps { .. }
            | Self::ScanAppFactoryReset { .. }
            | Self::ScanForcedUninstall { .. }
            | Self::BuildSentinelLeftoverItems { .. }
            | Self::AuditPersistence { .. }
            | Self::LookupVirusTotalHash { .. }
            | Self::AuditSecretHygiene { .. }
            | Self::AuditPrivacyPermissions
            | Self::PlanUniversalUpgrade { .. }
            | Self::FetchPackageReleaseNotes { .. }
            | Self::DiffMachineBundles { .. }
            | Self::CaptureInstallBaseline { .. }
            | Self::ListInstallTraces { .. }
            | Self::InspectFileLocks { .. }
            | Self::ExplainEntity {
                use_ai_fallback: false,
                ..
            }
            | Self::VerifyMachineBundle { .. }
            | Self::VerifyAuditChain
            | Self::ListDatasetStatuses => CommandPolicy::read_only(CommandDomain::System),
            Self::ExplainEntity {
                use_ai_fallback: true,
                ..
            }
            | Self::TestLlmProfile { .. }
            | Self::ListLlmModels { .. } => CommandPolicy::credentialed(CommandDomain::System),
            Self::AuditBackups
            | Self::ListBackupDrillRuns { .. }
            | Self::AuditBackupCoverage
            | Self::QuerySmartHistory { .. }
            | Self::RunSmartSurfaceScan { .. }
            | Self::ForecastDiskExhaustion { .. }
            | Self::InspectStoragePools => CommandPolicy::read_only(CommandDomain::Monitor),
            Self::RunBackupDrill(req) => {
                if req.dry_run {
                    CommandPolicy::read_only(CommandDomain::Monitor)
                } else {
                    CommandPolicy::mutating(CommandDomain::Monitor)
                }
            }
            Self::AssessAiModelsVramFit
            | Self::AssessAiModelsVramFitWithOptions { .. }
            | Self::InspectNixGcRoots => CommandPolicy::read_only(CommandDomain::Disk),
            Self::InspectLiveLocalLlms => CommandPolicy::read_only(CommandDomain::Monitor),
            Self::UnloadLocalLlmModel { .. } => CommandPolicy::mutating(CommandDomain::Monitor),
            Self::EvaluateAgentQuotas | Self::ListAgentIngestSessions { .. } => {
                CommandPolicy::read_only(CommandDomain::Agents)
            }
            Self::DedupeAiModelWeights { .. } => CommandPolicy::mutating(CommandDomain::Disk),
            Self::RollbackPreMutationSnapshot { .. } => {
                CommandPolicy::mutating(CommandDomain::Recovery)
            }
            Self::ScanRemoteDiskSsh { .. }
            | Self::ScanRcloneDisk { .. }
            | Self::PlanRemoteUpgrade { .. }
            | Self::RunEcmpTraceroute { .. }
            | Self::RenderPrometheusMetrics
            | Self::RunFleetStatus { .. }
            | Self::RunFleetProposals { .. } => CommandPolicy::read_only(CommandDomain::Homelab),
            Self::ImportFleetTargets { .. } => CommandPolicy::mutating(CommandDomain::Homelab),
            Self::ValidatePolicyCode { .. }
            | Self::DiffPolicyCode { .. }
            | Self::InspectPolicyEnvelopes
            | Self::EvaluatePolicyEnvelopeDryRun { .. } => {
                CommandPolicy::read_only(CommandDomain::System)
            }
            Self::InspectProcessDetail { .. } => CommandPolicy::read_only(CommandDomain::Monitor),
            Self::QuitProcess { .. }
            | Self::ExportMonitorSnapshot { .. }
            | Self::ExportBootProfileCsv { .. } => CommandPolicy::mutating(CommandDomain::Monitor),
            Self::SyncCommunityRulePack { .. }
            | Self::RunCiClean(_)
            | Self::SignPolicyEnvelope(_)
            | Self::RevokePolicyEnvelope { .. } => CommandPolicy::mutating(CommandDomain::System),
            Self::PickWindowTarget => CommandPolicy::read_only_interactive(CommandDomain::System),
            Self::StartRecoveryScan { .. } | Self::ScanLostPartition { .. } => {
                CommandPolicy::read_only_non_retryable_bg(CommandDomain::Recovery)
            }
            Self::ScanVirtualRaid { run_scan, .. } => CommandPolicy {
                domain: CommandDomain::Recovery,
                access_class: AccessClass::ReadOnly,
                background_allowed: true,
                elevated_ipc_rejected: false,
                idempotent_retryable: !*run_scan,
            },
            Self::CreateDiskImage { .. } | Self::CreateDdrescueImage { .. } => CommandPolicy {
                domain: CommandDomain::Recovery,
                access_class: AccessClass::Mutating,
                background_allowed: true,
                elevated_ipc_rejected: false,
                idempotent_retryable: false,
            },
            Self::GetHelperStatus => CommandPolicy::credentialed_bg(CommandDomain::Agents),
            Self::InstallHelperService { dry_run: true }
            | Self::UninstallHelperService { dry_run: true } => {
                CommandPolicy::credentialed_bg(CommandDomain::Agents)
            }
            Self::InstallHelperService { dry_run: false }
            | Self::UninstallHelperService { dry_run: false } => {
                CommandPolicy::mutating_elevated(CommandDomain::Agents)
            }
            Self::UnlockEncryptedVolume { .. } => {
                CommandPolicy::credentialed_elevated(CommandDomain::Recovery)
            }
            Self::CloseUnlockedVolume { .. } => {
                CommandPolicy::credentialed(CommandDomain::Recovery)
            }
            Self::ScanAgentUsage { persist_offsets } => {
                if *persist_offsets {
                    CommandPolicy::mutating(CommandDomain::Agents)
                } else {
                    CommandPolicy::read_only(CommandDomain::Agents)
                }
            }
            Self::AuditSecretHygieneAdvanced { verify_live, .. } => {
                if *verify_live {
                    CommandPolicy::credentialed(CommandDomain::System)
                } else {
                    CommandPolicy::read_only(CommandDomain::System)
                }
            }
            Self::ExportMachineBundle { out_path } => {
                if out_path.is_some() {
                    CommandPolicy::mutating(CommandDomain::System)
                } else {
                    CommandPolicy::read_only(CommandDomain::System)
                }
            }
            Self::ProposeSignedCleanupPlan { persist, .. } => {
                if *persist {
                    CommandPolicy::mutating(CommandDomain::Clean)
                } else {
                    CommandPolicy::read_only(CommandDomain::Clean)
                }
            }
            Self::ApplySignedCleanupProposal { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only(CommandDomain::Clean)
                } else {
                    CommandPolicy::mutating(CommandDomain::Clean)
                }
            }
            Self::ProbeSmartStoryAndBenchmark { run_benchmark, .. } => {
                if *run_benchmark {
                    CommandPolicy::mutating(CommandDomain::Monitor)
                } else {
                    CommandPolicy::read_only(CommandDomain::Monitor)
                }
            }
            Self::MigrateMcpSecretToKeychain { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only(CommandDomain::Agents)
                } else {
                    CommandPolicy::credentialed(CommandDomain::Agents)
                }
            }
            Self::InstallMcpClientConfigs { request } => {
                if request.dry_run {
                    CommandPolicy::read_only(CommandDomain::Agents)
                } else {
                    CommandPolicy::mutating(CommandDomain::Agents)
                }
            }
            Self::ReapAgents { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only_no_bg_non_retryable(CommandDomain::Agents)
                } else {
                    CommandPolicy::mutating(CommandDomain::Agents)
                }
            }
            Self::RewindAgentFlightSession { dry_run, .. }
            | Self::DeduplicateWorktreeReflinks { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only(CommandDomain::Agents)
                } else {
                    CommandPolicy::mutating(CommandDomain::Agents)
                }
            }
            Self::ApplyDdrescueFillMode { dry_run, .. }
            | Self::RollbackSnapperSnapshot { dry_run, .. }
            | Self::ExecuteEmergencyEvacuation { dry_run, .. }
            | Self::RepairMp4Streaming { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only(CommandDomain::Recovery)
                } else {
                    CommandPolicy::mutating(CommandDomain::Recovery)
                }
            }
            Self::ApplyRemoteUpgrade { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only(CommandDomain::Homelab)
                } else {
                    CommandPolicy::mutating(CommandDomain::Homelab)
                }
            }
            Self::StitchCameraVideoAcr { options, .. } => {
                if options.dry_run {
                    CommandPolicy::read_only(CommandDomain::Recovery)
                } else {
                    CommandPolicy::mutating(CommandDomain::Recovery)
                }
            }
            Self::SlimUniversalApps { dry_run, .. } => CommandPolicy {
                domain: CommandDomain::System,
                access_class: if *dry_run {
                    AccessClass::ReadOnly
                } else {
                    AccessClass::Mutating
                },
                background_allowed: false,
                elevated_ipc_rejected: true,
                idempotent_retryable: false,
            },
            Self::DeduplicateGroupZeroLoss { dry_run, .. }
            | Self::OptimizeGitRepos { dry_run, .. }
            | Self::ScrubFileMetadata { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only_no_bg_non_retryable(CommandDomain::Disk)
                } else {
                    CommandPolicy::mutating(CommandDomain::Disk)
                }
            }
            Self::FixSshKeyPermissions { dry_run, .. }
            | Self::ApplyUniversalUpgrade { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only_no_bg_non_retryable(CommandDomain::System)
                } else {
                    CommandPolicy::mutating(CommandDomain::System)
                }
            }
            Self::RestoreTrashItems { dry_run, .. }
            | Self::EmptyTrash { dry_run }
            | Self::RestoreSnapshotItems { dry_run, .. }
            | Self::ExportRecoveryCandidates { dry_run, .. }
            | Self::RestoreVaultEntry { dry_run, .. }
            | Self::RepairMp4WithReference { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only_no_bg_non_retryable(CommandDomain::Recovery)
                } else {
                    CommandPolicy::mutating(CommandDomain::Recovery)
                }
            }
            Self::InstallCommunityRulePack { dry_run, .. } => {
                if *dry_run {
                    CommandPolicy::read_only_no_bg_non_retryable(CommandDomain::Clean)
                } else {
                    CommandPolicy::mutating(CommandDomain::Clean)
                }
            }
            Self::CleanItemsElevated { .. } => {
                CommandPolicy::mutating_elevated(CommandDomain::Clean)
            }
            Self::SetTouchId { .. } => CommandPolicy::mutating_elevated(CommandDomain::System),
            Self::CompactWslVhdx { .. } => CommandPolicy::mutating_elevated(CommandDomain::Disk),
            Self::UninstallApp { remnants_only, .. } => CommandPolicy {
                domain: CommandDomain::System,
                access_class: AccessClass::Mutating,
                background_allowed: false,
                elevated_ipc_rejected: !*remnants_only,
                idempotent_retryable: false,
            },
            Self::ApplyOptimization { recommendation, .. } => CommandPolicy {
                domain: CommandDomain::System,
                access_class: AccessClass::Mutating,
                background_allowed: false,
                elevated_ipc_rejected: matches!(
                    recommendation.action,
                    OptimizationAction::Command { .. }
                ),
                idempotent_retryable: false,
            },
            Self::CleanItems { .. }
            | Self::RecordElevatedAudit { .. }
            | Self::QuitBlockingProcesses { .. }
            | Self::ApplySmartCareSafe { .. }
            | Self::RunHygieneProfile { .. }
            | Self::InstallHygieneTimer { .. }
            | Self::UninstallHygieneTimer { .. }
            | Self::SetHygieneSchedule { .. }
            | Self::SetHygieneProfileCategories { .. }
            | Self::ImportWinapp2Ini { .. } => CommandPolicy::mutating(CommandDomain::Clean),
            Self::RunHiddenSpaceInsightCleanup { .. }
            | Self::SaveDiskSnapshot { .. }
            | Self::DeleteDiskSnapshot { .. }
            | Self::ExportDiskSnapshotNcdu { .. }
            | Self::CleanCollectorBasket { .. }
            | Self::RunCustomDiskHook { .. }
            | Self::ExportDiskSnapshotNcdu2 { .. }
            | Self::ApplyFilenameSanitize { .. }
            | Self::WipeFreeSpace { .. } => CommandPolicy::mutating(CommandDomain::Disk),
            Self::DeleteRecoverySession { .. }
            | Self::ProtectFileInVault { .. }
            | Self::PruneVaultExpired
            | Self::QuarantineFile { .. }
            | Self::RestoreQuarantinedFile { .. }
            | Self::PurgeQuarantinedFile { .. }
            | Self::GenerateDdrescueDomainMapfile { .. } => {
                CommandPolicy::mutating(CommandDomain::Recovery)
            }
            Self::InstallSentinelService
            | Self::UninstallSentinelService
            | Self::TakeJunkSnapshot
            | Self::InstallRadarTimer { .. }
            | Self::UninstallRadarTimer
            | Self::AcknowledgeSentinelEvent { .. }
            | Self::UpsertTriggerRule { .. }
            | Self::DeleteTriggerRule { .. }
            | Self::EvaluateTriggersNow
            | Self::PushOtlpMetricsNow
            | Self::TestAlertSinksNow
            | Self::ExportNetworkPcap { .. }
            | Self::ResetNetworkUsage
            | Self::ExportNetworkUsageReport { .. }
            | Self::ExportRmaDiagnosticBundle { .. } => {
                CommandPolicy::mutating(CommandDomain::Monitor)
            }
            Self::PinMcpBaseline { .. }
            | Self::CaptureAgentFlightCheckpoint { .. }
            | Self::SleepApp { .. }
            | Self::WakeApp { .. }
            | Self::RestoreAllAppSleep { .. }
            | Self::RunProBalancePass { .. } => CommandPolicy::mutating(CommandDomain::Agents),
            Self::ClearDiagnosticLogs { .. }
            | Self::SetStartupEnabled { .. }
            | Self::SetAutoStart { .. }
            | Self::ApplyUpdate { .. }
            | Self::SaveConfig(_)
            | Self::DiffAndSaveInstallTrace { .. }
            | Self::DeleteInstallTrace { .. }
            | Self::RunBatchSilentUninstall { .. }
            | Self::InstallDatasetPack { .. } => CommandPolicy::mutating(CommandDomain::System),
        }
    }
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
            Self::SampleResourcesLite => (
                "broomie_monitor::resources",
                "Monitor -> SampleResourcesLite",
            ),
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
            Self::SetHygieneProfileCategories { .. } => (
                "broomie_core::hygiene",
                "Auto-Hygiene -> SetHygieneProfileCategories",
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
            Self::FetchPackageReleaseNotes { .. } => (
                "broomie_analyzer::upgrade",
                "Apps / Universal Upgrade -> FetchPackageReleaseNotes",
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
            Self::DetectMcpClientTargets => (
                "broomie_core::mcp_install",
                "Agents / MCP Setup -> DetectMcpClientTargets",
            ),
            Self::InstallMcpClientConfigs { .. } => (
                "broomie_core::mcp_install",
                "Agents / MCP Setup -> InstallMcpClientConfigs",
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
            Self::RestoreAllAppSleep { .. } => (
                "broomie_core::sleep_mode",
                "Monitor / Sleep -> RestoreAllAppSleep",
            ),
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
            Self::ScanRcloneDisk { .. } => (
                "broomie_analyzer::rclone_lens",
                "Disk / Remote rclone -> ScanRcloneDisk",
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
            Self::ProbeSystemPermissions => (
                "broomie_platform::permissions",
                "Settings / Permissions -> ProbeSystemPermissions",
            ),
            Self::RenderPrometheusMetrics => (
                "broomie_monitor::prometheus",
                "Monitor / Prometheus -> RenderPrometheusMetrics",
            ),
            Self::RollbackPreMutationSnapshot { .. } => (
                "broomie_core::pre_mutation",
                "Recovery / Snapshots -> RollbackPreMutationSnapshot",
            ),
            Self::TestLlmProfile { .. } => {
                ("broomie_core::llm", "Settings / LLM -> TestLlmProfile")
            }
            Self::ListLlmModels { .. } => ("broomie_core::llm", "Settings / LLM -> ListLlmModels"),
            Self::AuditBackups => (
                "broomie_monitor::backups",
                "Monitor / Backups -> AuditBackups",
            ),
            Self::AssessAiModelsVramFit | Self::AssessAiModelsVramFitWithOptions { .. } => (
                "broomie_cleaners::dev::gguf",
                "Dev / AI Models -> AssessAiModelsVramFit",
            ),
            Self::InspectLiveLocalLlms => (
                "broomie_monitor::local_llm",
                "Dev / AI Models -> InspectLiveLocalLlms",
            ),
            Self::UnloadLocalLlmModel { .. } => (
                "broomie_monitor::local_llm",
                "Dev / AI Models -> UnloadLocalLlmModel",
            ),
            Self::DedupeAiModelWeights { .. } => (
                "broomie_cleaners::dev::ai_models",
                "Dev / AI Models -> DedupeAiModelWeights",
            ),
            Self::VerifyAuditChain => (
                "broomie_storage::audit",
                "System / Audit -> VerifyAuditChain",
            ),
            Self::EvaluateAgentQuotas => (
                "broomie_monitor::agent_quota",
                "Agents / Quotas -> EvaluateAgentQuotas",
            ),
            Self::ListAgentIngestSessions { .. } => (
                "broomie_core::agent_ingest",
                "Agents / Ingest -> ListAgentIngestSessions",
            ),
            Self::ForecastDiskExhaustion { .. } => (
                "broomie_monitor::forecast",
                "Monitor / Forecast -> ForecastDiskExhaustion",
            ),
            Self::InspectStoragePools => (
                "broomie_monitor::pool_care",
                "Monitor / Pool Care -> InspectStoragePools",
            ),
            Self::InspectNixGcRoots => (
                "broomie_cleaners::dev::toolchains",
                "Dev / Nix -> InspectNixGcRoots",
            ),
            Self::RunFleetStatus { .. } => (
                "broomie_analyzer::fleet",
                "Homelab / Fleet -> RunFleetStatus",
            ),
            Self::RunFleetProposals { .. } => (
                "broomie_analyzer::fleet",
                "Homelab / Fleet -> RunFleetProposals",
            ),
            Self::ImportFleetTargets { .. } => (
                "broomie_analyzer::fleet",
                "Homelab / Fleet -> ImportFleetTargets",
            ),
            Self::SyncCommunityRulePack { .. } => (
                "broomie_cleaners::cleanerml",
                "Rules / Community -> SyncCommunityRulePack",
            ),
            Self::ValidatePolicyCode { .. } => (
                "broomie_core::policy_code",
                "System / Policy -> ValidatePolicyCode",
            ),
            Self::DiffPolicyCode { .. } => (
                "broomie_core::policy_code",
                "System / Policy -> DiffPolicyCode",
            ),
            Self::RunCiClean(_) => ("broomie_core::ci_clean", "System / CI Clean -> RunCiClean"),
            Self::InspectPolicyEnvelopes => (
                "broomie_core::policy_envelope",
                "System / Policy Envelope -> InspectPolicyEnvelopes",
            ),
            Self::SignPolicyEnvelope(_) => (
                "broomie_core::policy_envelope",
                "System / Policy Envelope -> SignPolicyEnvelope",
            ),
            Self::EvaluatePolicyEnvelopeDryRun { .. } => (
                "broomie_core::policy_envelope",
                "System / Policy Envelope -> EvaluatePolicyEnvelopeDryRun",
            ),
            Self::RevokePolicyEnvelope { .. } => (
                "broomie_core::policy_envelope",
                "System / Policy Envelope -> RevokePolicyEnvelope",
            ),
            Self::InspectProcessDetail { .. } => (
                "broomie_monitor::resources",
                "Monitor -> InspectProcessDetail",
            ),
            Self::QuitProcess { .. } => ("broomie_core::process_quit", "Monitor -> QuitProcess"),
            Self::ExportMonitorSnapshot { .. } => (
                "broomie_monitor::export",
                "Monitor -> ExportMonitorSnapshot",
            ),
            Self::PushOtlpMetricsNow => ("broomie_monitor::otlp", "Monitor -> PushOtlpMetricsNow"),
            Self::TestAlertSinksNow => (
                "broomie_monitor::alert_sinks",
                "Monitor -> TestAlertSinksNow",
            ),
            Self::SampleNetworkContext => (
                "broomie_monitor::network_anomalies",
                "Monitor -> SampleNetworkContext",
            ),
            Self::SamplePublicIp { .. } => ("broomie_core::v13", "Monitor -> SamplePublicIp"),
            Self::GetNetworkUsage => (
                "broomie_monitor::network_usage",
                "Monitor -> GetNetworkUsage",
            ),
            Self::ResetNetworkUsage => (
                "broomie_monitor::network_usage",
                "Monitor -> ResetNetworkUsage",
            ),
            Self::ExportNetworkUsageReport { .. } => (
                "broomie_monitor::network_usage",
                "Monitor -> ExportNetworkUsageReport",
            ),
            Self::SampleSleepBlockers => (
                "broomie_monitor::hardware",
                "Monitor -> SampleSleepBlockers",
            ),
            Self::SampleSocketInspection => (
                "broomie_monitor::network",
                "Monitor -> SampleSocketInspection",
            ),
            Self::SampleBootProfileDeltas => (
                "broomie_monitor::boot_profile",
                "Monitor -> SampleBootProfileDeltas",
            ),
            Self::ExportBootProfileCsv { .. } => (
                "broomie_monitor::boot_profile",
                "Monitor -> ExportBootProfileCsv",
            ),
            Self::RunBackupDrill(_) => (
                "broomie_core::backup_drill",
                "Monitor / Backups -> RunBackupDrill",
            ),
            Self::ListBackupDrillRuns { .. } => (
                "broomie_storage::backup_drills",
                "Monitor / Backups -> ListBackupDrillRuns",
            ),
            Self::AuditBackupCoverage => (
                "broomie_monitor::backups",
                "Monitor / Backups -> AuditBackupCoverage",
            ),
            Self::QuerySmartHistory { .. } => (
                "broomie_monitor::hardware",
                "Monitor / SMART -> QuerySmartHistory",
            ),
            Self::RunSmartSurfaceScan { .. } => (
                "broomie_recovery::surface_scan",
                "Monitor / SMART -> RunSmartSurfaceScan",
            ),
            Self::SearchSnapshotHistory { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> SearchSnapshotHistory",
            ),
            Self::DiffUnifiedSnapshots { .. } => (
                "broomie_recovery::snapshots",
                "Recovery / Snapshots -> DiffUnifiedSnapshots",
            ),
            Self::PreviewVaultThinning { .. } => (
                "broomie_recovery::vault",
                "Recovery / Vault -> PreviewVaultThinning",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_policy_covers_domains_access_classes_and_wrapper_round_trips() {
        let probe_policy = CoreCommand::ProbeSystemPermissions.command_policy();
        assert_eq!(probe_policy.domain, CommandDomain::System);
        assert_eq!(probe_policy.access_class, AccessClass::ReadOnly);
        assert!(probe_policy.background_allowed);
        assert!(!probe_policy.elevated_ipc_rejected);
        assert!(probe_policy.idempotent_retryable);

        let helper_ro = CoreCommand::GetHelperStatus.command_policy();
        assert_eq!(helper_ro.domain, CommandDomain::Agents);
        assert_eq!(helper_ro.access_class, AccessClass::Credentialed);
        assert!(helper_ro.background_allowed);

        let save_cfg: CoreCommand = crate::events::SystemCommand::SaveConfig(Box::default()).into();
        assert_eq!(save_cfg.command_policy().domain, CommandDomain::System);
        assert_eq!(
            save_cfg.command_policy().access_class,
            AccessClass::Mutating
        );
        assert!(crate::events::SystemCommand::try_from(save_cfg).is_ok());
    }
}
