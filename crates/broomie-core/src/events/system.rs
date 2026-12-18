//! System domain commands, events, and DTOs.

#[allow(unused_imports)]
use broomie_analyzer::*;
#[allow(unused_imports)]
use broomie_cleaners::*;
#[allow(unused_imports)]
use broomie_monitor::*;
#[allow(unused_imports)]
use broomie_platform::*;
#[allow(unused_imports)]
use broomie_recovery::*;
#[allow(unused_imports)]
use broomie_storage::*;
#[allow(unused_imports)]
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use std::path::PathBuf;

use super::{CoreCommand, CoreEvent};
#[allow(unused_imports)]
use crate::autostart::{AutoStartMode, AutoStartStatus};
#[allow(unused_imports)]
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
#[allow(unused_imports)]
use crate::diagnostics::DiagnosticEntry;
#[allow(unused_imports)]
use crate::explainer::{ExplainerKind, PlainEnglishExplanation};
#[allow(unused_imports)]
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
#[allow(unused_imports)]
use crate::llm::{LlmModelDescriptor, LlmProbeResult};
#[allow(unused_imports)]
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
#[allow(unused_imports)]
use crate::plan::CleanupPlan;
#[allow(unused_imports)]
use crate::proposal::{SignedCleanupProposal, VerifiedProposalInspection};
#[allow(unused_imports)]
use crate::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
#[allow(unused_imports)]
use crate::slim::{SlimCandidate, SlimExecutionOutcome};
#[allow(unused_imports)]
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};
#[allow(unused_imports)]
use crate::touchid::TouchIdStatus;
#[allow(unused_imports)]
use crate::update::{UpdateApplyResult, UpdateCheckResult, UpdatePackage};
#[allow(unused_imports)]
use crate::update_install::UpdateProgress;
#[allow(unused_imports)]
use crate::upgrade::UniversalUpgradeApplyResult;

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

/// Optional offline dataset packs installable on-demand via `InstallDatasetPack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetPackKind {
    GeoIpCountryMmdb,
    GeoIpAsnMmdb,
    Winapp2Ini,
    NsrlBloomFilter,
    PupSignatures,
    HomebrewCaskZap,
}

impl DatasetPackKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GeoIpCountryMmdb => "geoip_country_mmdb",
            Self::GeoIpAsnMmdb => "geoip_asn_mmdb",
            Self::Winapp2Ini => "winapp2_ini",
            Self::NsrlBloomFilter => "nsrl_bloom_filter",
            Self::PupSignatures => "pup_signatures",
            Self::HomebrewCaskZap => "homebrew_cask_zap",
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

/// System-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SystemCommand {
    DetectPlatform,
    ProbeSystemPermissions,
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
    ScanOptimizations,
    ApplyOptimization {
        recommendation: Box<OptimizationRecommendation>,
        dry_run: bool,
        #[serde(skip)]
        credential: ElevationCredential,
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
    SaveConfig(BroomieConfig),
    ScanAppFactoryReset {
        app: Box<InstalledApp>,
    },
    ScanForcedUninstall {
        target: PathBuf,
    },
    BuildSentinelLeftoverItems {
        event_id: i64,
    },
    AuditPersistence {
        hide_verified_os: bool,
    },
    LookupVirusTotalHash {
        sha256: String,
    },
    AuditSecretHygiene {
        max_files: usize,
    },
    FixSshKeyPermissions {
        path: PathBuf,
        dry_run: bool,
    },
    AuditPrivacyPermissions,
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
    InspectFileLocks {
        target_paths: Vec<PathBuf>,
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
    AuditSecretHygieneAdvanced {
        max_files: usize,
        #[serde(default)]
        cel_filter: Option<String>,
        #[serde(default)]
        verify_live: bool,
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
    TestLlmProfile {
        profile_id: String,
    },
    ListLlmModels {
        profile_id: String,
    },
    VerifyAuditChain,
}

impl From<SystemCommand> for CoreCommand {
    fn from(cmd: SystemCommand) -> Self {
        match cmd {
            SystemCommand::DetectPlatform => Self::DetectPlatform,
            SystemCommand::ProbeSystemPermissions => Self::ProbeSystemPermissions,
            SystemCommand::ListAuditLogs { limit } => Self::ListAuditLogs { limit },
            SystemCommand::ListDiagnosticLogs { limit } => Self::ListDiagnosticLogs { limit },
            SystemCommand::ClearDiagnosticLogs { cleared_after } => {
                Self::ClearDiagnosticLogs { cleared_after }
            }
            SystemCommand::ListStartup => Self::ListStartup,
            SystemCommand::SetStartupEnabled { entry, enabled } => {
                Self::SetStartupEnabled { entry, enabled }
            }
            SystemCommand::GetAutoStartStatus => Self::GetAutoStartStatus,
            SystemCommand::SetAutoStart { enabled, mode } => Self::SetAutoStart { enabled, mode },
            SystemCommand::ListInstalledApps => Self::ListInstalledApps,
            SystemCommand::FindAppRemnants { app_filter } => Self::FindAppRemnants { app_filter },
            SystemCommand::ScanAppLeftovers { app_identifier } => {
                Self::ScanAppLeftovers { app_identifier }
            }
            SystemCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            } => Self::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            },
            SystemCommand::ScanOrphanedAppData => Self::ScanOrphanedAppData,
            SystemCommand::ScanOutdatedPackages => Self::ScanOutdatedPackages,
            SystemCommand::ScanOptimizations => Self::ScanOptimizations,
            SystemCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => Self::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            },
            SystemCommand::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            } => Self::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            },
            SystemCommand::ApplyUpdate {
                repo,
                target_package,
                force,
            } => Self::ApplyUpdate {
                repo,
                target_package,
                force,
            },
            SystemCommand::GetTouchIdStatus => Self::GetTouchIdStatus,
            SystemCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => Self::SetTouchId {
                enabled,
                dry_run,
                credential,
            },
            SystemCommand::ScanUniversalApps { root } => Self::ScanUniversalApps { root },
            SystemCommand::SlimUniversalApps {
                paths,
                dry_run,
                credential,
            } => Self::SlimUniversalApps {
                paths,
                dry_run,
                credential,
            },
            SystemCommand::SaveConfig(v0) => Self::SaveConfig(v0),
            SystemCommand::ScanAppFactoryReset { app } => Self::ScanAppFactoryReset { app },
            SystemCommand::ScanForcedUninstall { target } => Self::ScanForcedUninstall { target },
            SystemCommand::BuildSentinelLeftoverItems { event_id } => {
                Self::BuildSentinelLeftoverItems { event_id }
            }
            SystemCommand::AuditPersistence { hide_verified_os } => {
                Self::AuditPersistence { hide_verified_os }
            }
            SystemCommand::LookupVirusTotalHash { sha256 } => Self::LookupVirusTotalHash { sha256 },
            SystemCommand::AuditSecretHygiene { max_files } => {
                Self::AuditSecretHygiene { max_files }
            }
            SystemCommand::FixSshKeyPermissions { path, dry_run } => {
                Self::FixSshKeyPermissions { path, dry_run }
            }
            SystemCommand::AuditPrivacyPermissions => Self::AuditPrivacyPermissions,
            SystemCommand::PlanUniversalUpgrade { policy_override } => {
                Self::PlanUniversalUpgrade { policy_override }
            }
            SystemCommand::ApplyUniversalUpgrade { plan, dry_run } => {
                Self::ApplyUniversalUpgrade { plan, dry_run }
            }
            SystemCommand::FetchPackageReleaseNotes { manager, name, url } => {
                Self::FetchPackageReleaseNotes { manager, name, url }
            }
            SystemCommand::ExportMachineBundle { out_path } => {
                Self::ExportMachineBundle { out_path }
            }
            SystemCommand::DiffMachineBundles { baseline_path } => {
                Self::DiffMachineBundles { baseline_path }
            }
            SystemCommand::CaptureInstallBaseline { label, roots } => {
                Self::CaptureInstallBaseline { label, roots }
            }
            SystemCommand::DiffAndSaveInstallTrace { app_name, before } => {
                Self::DiffAndSaveInstallTrace { app_name, before }
            }
            SystemCommand::ListInstallTraces { limit } => Self::ListInstallTraces { limit },
            SystemCommand::DeleteInstallTrace { id } => Self::DeleteInstallTrace { id },
            SystemCommand::InspectFileLocks { target_paths } => {
                Self::InspectFileLocks { target_paths }
            }
            SystemCommand::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            } => Self::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            },
            SystemCommand::PickWindowTarget => Self::PickWindowTarget,
            SystemCommand::RunBatchSilentUninstall { items, dry_run } => {
                Self::RunBatchSilentUninstall { items, dry_run }
            }
            SystemCommand::AuditSecretHygieneAdvanced {
                max_files,
                cel_filter,
                verify_live,
            } => Self::AuditSecretHygieneAdvanced {
                max_files,
                cel_filter,
                verify_live,
            },
            SystemCommand::VerifyMachineBundle { baseline_path } => {
                Self::VerifyMachineBundle { baseline_path }
            }
            SystemCommand::InstallDatasetPack {
                kind,
                local_path,
                url,
                expected_sha256,
            } => Self::InstallDatasetPack {
                kind,
                local_path,
                url,
                expected_sha256,
            },
            SystemCommand::ListDatasetStatuses => Self::ListDatasetStatuses,
            SystemCommand::TestLlmProfile { profile_id } => Self::TestLlmProfile { profile_id },
            SystemCommand::ListLlmModels { profile_id } => Self::ListLlmModels { profile_id },
            SystemCommand::VerifyAuditChain => Self::VerifyAuditChain,
        }
    }
}

impl TryFrom<CoreCommand> for SystemCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::DetectPlatform => Ok(Self::DetectPlatform),
            CoreCommand::ProbeSystemPermissions => Ok(Self::ProbeSystemPermissions),
            CoreCommand::ListAuditLogs { limit } => Ok(Self::ListAuditLogs { limit }),
            CoreCommand::ListDiagnosticLogs { limit } => Ok(Self::ListDiagnosticLogs { limit }),
            CoreCommand::ClearDiagnosticLogs { cleared_after } => {
                Ok(Self::ClearDiagnosticLogs { cleared_after })
            }
            CoreCommand::ListStartup => Ok(Self::ListStartup),
            CoreCommand::SetStartupEnabled { entry, enabled } => {
                Ok(Self::SetStartupEnabled { entry, enabled })
            }
            CoreCommand::GetAutoStartStatus => Ok(Self::GetAutoStartStatus),
            CoreCommand::SetAutoStart { enabled, mode } => Ok(Self::SetAutoStart { enabled, mode }),
            CoreCommand::ListInstalledApps => Ok(Self::ListInstalledApps),
            CoreCommand::FindAppRemnants { app_filter } => Ok(Self::FindAppRemnants { app_filter }),
            CoreCommand::ScanAppLeftovers { app_identifier } => {
                Ok(Self::ScanAppLeftovers { app_identifier })
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            } => Ok(Self::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            }),
            CoreCommand::ScanOrphanedAppData => Ok(Self::ScanOrphanedAppData),
            CoreCommand::ScanOutdatedPackages => Ok(Self::ScanOutdatedPackages),
            CoreCommand::ScanOptimizations => Ok(Self::ScanOptimizations),
            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => Ok(Self::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            }),
            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            } => Ok(Self::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            }),
            CoreCommand::ApplyUpdate {
                repo,
                target_package,
                force,
            } => Ok(Self::ApplyUpdate {
                repo,
                target_package,
                force,
            }),
            CoreCommand::GetTouchIdStatus => Ok(Self::GetTouchIdStatus),
            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => Ok(Self::SetTouchId {
                enabled,
                dry_run,
                credential,
            }),
            CoreCommand::ScanUniversalApps { root } => Ok(Self::ScanUniversalApps { root }),
            CoreCommand::SlimUniversalApps {
                paths,
                dry_run,
                credential,
            } => Ok(Self::SlimUniversalApps {
                paths,
                dry_run,
                credential,
            }),
            CoreCommand::SaveConfig(v0) => Ok(Self::SaveConfig(v0)),
            CoreCommand::ScanAppFactoryReset { app } => Ok(Self::ScanAppFactoryReset { app }),
            CoreCommand::ScanForcedUninstall { target } => Ok(Self::ScanForcedUninstall { target }),
            CoreCommand::BuildSentinelLeftoverItems { event_id } => {
                Ok(Self::BuildSentinelLeftoverItems { event_id })
            }
            CoreCommand::AuditPersistence { hide_verified_os } => {
                Ok(Self::AuditPersistence { hide_verified_os })
            }
            CoreCommand::LookupVirusTotalHash { sha256 } => {
                Ok(Self::LookupVirusTotalHash { sha256 })
            }
            CoreCommand::AuditSecretHygiene { max_files } => {
                Ok(Self::AuditSecretHygiene { max_files })
            }
            CoreCommand::FixSshKeyPermissions { path, dry_run } => {
                Ok(Self::FixSshKeyPermissions { path, dry_run })
            }
            CoreCommand::AuditPrivacyPermissions => Ok(Self::AuditPrivacyPermissions),
            CoreCommand::PlanUniversalUpgrade { policy_override } => {
                Ok(Self::PlanUniversalUpgrade { policy_override })
            }
            CoreCommand::ApplyUniversalUpgrade { plan, dry_run } => {
                Ok(Self::ApplyUniversalUpgrade { plan, dry_run })
            }
            CoreCommand::FetchPackageReleaseNotes { manager, name, url } => {
                Ok(Self::FetchPackageReleaseNotes { manager, name, url })
            }
            CoreCommand::ExportMachineBundle { out_path } => {
                Ok(Self::ExportMachineBundle { out_path })
            }
            CoreCommand::DiffMachineBundles { baseline_path } => {
                Ok(Self::DiffMachineBundles { baseline_path })
            }
            CoreCommand::CaptureInstallBaseline { label, roots } => {
                Ok(Self::CaptureInstallBaseline { label, roots })
            }
            CoreCommand::DiffAndSaveInstallTrace { app_name, before } => {
                Ok(Self::DiffAndSaveInstallTrace { app_name, before })
            }
            CoreCommand::ListInstallTraces { limit } => Ok(Self::ListInstallTraces { limit }),
            CoreCommand::DeleteInstallTrace { id } => Ok(Self::DeleteInstallTrace { id }),
            CoreCommand::InspectFileLocks { target_paths } => {
                Ok(Self::InspectFileLocks { target_paths })
            }
            CoreCommand::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            } => Ok(Self::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            }),
            CoreCommand::PickWindowTarget => Ok(Self::PickWindowTarget),
            CoreCommand::RunBatchSilentUninstall { items, dry_run } => {
                Ok(Self::RunBatchSilentUninstall { items, dry_run })
            }
            CoreCommand::AuditSecretHygieneAdvanced {
                max_files,
                cel_filter,
                verify_live,
            } => Ok(Self::AuditSecretHygieneAdvanced {
                max_files,
                cel_filter,
                verify_live,
            }),
            CoreCommand::VerifyMachineBundle { baseline_path } => {
                Ok(Self::VerifyMachineBundle { baseline_path })
            }
            CoreCommand::InstallDatasetPack {
                kind,
                local_path,
                url,
                expected_sha256,
            } => Ok(Self::InstallDatasetPack {
                kind,
                local_path,
                url,
                expected_sha256,
            }),
            CoreCommand::ListDatasetStatuses => Ok(Self::ListDatasetStatuses),
            CoreCommand::TestLlmProfile { profile_id } => Ok(Self::TestLlmProfile { profile_id }),
            CoreCommand::ListLlmModels { profile_id } => Ok(Self::ListLlmModels { profile_id }),
            CoreCommand::VerifyAuditChain => Ok(Self::VerifyAuditChain),
            other => Err(other),
        }
    }
}

/// System-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SystemEvent {
    PlatformDetected(Box<PlatformProfile>),
    SystemPermissionsProbed(broomie_platform::permissions::SystemPermissionsSnapshot),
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
    OptimizationsReady(OptimizationReport),
    OptimizationApplied(OptimizationApplyResult),
    UpdateCheckReady(Box<UpdateCheckResult>),
    UpdateApplied(UpdateApplyResult),
    UpdateProgress(UpdateProgress),
    TouchIdStatusReady(TouchIdStatus),
    TouchIdUpdated {
        status: TouchIdStatus,
        dry_run: bool,
        detail: String,
    },
    SlimCandidatesReady(Vec<SlimCandidate>),
    SlimApplied(Vec<SlimExecutionOutcome>),
    ConfigUpdated(BroomieConfig),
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
    PersistenceAuditReady(Box<broomie_analyzer::PersistenceAuditReport>),
    VirusTotalHashReady(VirusTotalHashVerdict),
    SecretHygieneReady(Box<broomie_analyzer::SecretHygieneReport>),
    SshKeyPermissionsFixed {
        path: PathBuf,
        previous_mode: Option<u32>,
        new_mode: Option<u32>,
        dry_run: bool,
        detail: String,
    },
    PrivacyPermissionsReady(Box<broomie_analyzer::PrivacyPermissionsReport>),
    UniversalUpgradePlanReady(Box<UpgradePlan>),
    UniversalUpgradeApplied(Box<UniversalUpgradeApplyResult>),
    PackageReleaseNotesReady {
        manager: String,
        name: String,
        url: String,
        notes: Option<String>,
        error: Option<String>,
    },
    MachineBundleReady {
        bundle: Box<MachineBundle>,
        saved_path: Option<PathBuf>,
    },
    MachineBundleDiffReady(Box<MachineBundleDiff>),
    InstallBaselineReady(Box<broomie_analyzer::InstallSnapshot>),
    InstallDiffReady(Box<broomie_analyzer::InstallDiffReport>),
    InstallTracesReady(Vec<broomie_storage::InstallTraceRecord>),
    InstallTraceDeleted {
        id: String,
        deleted: bool,
    },
    FileLocksReady(Box<FileLockReport>),
    FileLocksDetectedForFailure {
        failed_operation: String,
        target_paths: Vec<PathBuf>,
        lock_report: Box<FileLockReport>,
    },
    EntityExplained(Box<PlainEnglishExplanation>),
    WindowTargetPicked(Box<Option<PickedWindowTarget>>),
    BatchUninstallCompleted(Box<BatchUninstallReport>),
    MachineBundleVerified(Box<MachineBundleDiff>),
    DatasetStatusReady(Vec<DatasetStatusEntry>),
    LlmProfileTested(Box<LlmProbeResult>),
    LlmModelsListed {
        profile_id: String,
        models: Vec<LlmModelDescriptor>,
    },
    AuditChainVerified(AuditChainVerificationReport),
    Error(String),
}

impl From<SystemEvent> for CoreEvent {
    fn from(ev: SystemEvent) -> Self {
        match ev {
            SystemEvent::PlatformDetected(v0) => Self::PlatformDetected(v0),
            SystemEvent::SystemPermissionsProbed(v0) => Self::SystemPermissionsProbed(v0),
            SystemEvent::AuditLogsReady(v0) => Self::AuditLogsReady(v0),
            SystemEvent::DiagnosticLogsReady(v0) => Self::DiagnosticLogsReady(v0),
            SystemEvent::StartupListReady(v0) => Self::StartupListReady(v0),
            SystemEvent::StartupUpdated { id, enabled } => Self::StartupUpdated { id, enabled },
            SystemEvent::AutoStartStatusReady(v0) => Self::AutoStartStatusReady(v0),
            SystemEvent::UninstallerReady { apps, remnants } => {
                Self::UninstallerReady { apps, remnants }
            }
            SystemEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            } => Self::AppLeftoversReady {
                app_identifier,
                remnants,
            },
            SystemEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => Self::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            },
            SystemEvent::OrphanedAppDataReady(v0) => Self::OrphanedAppDataReady(v0),
            SystemEvent::OutdatedPackagesReady(v0) => Self::OutdatedPackagesReady(v0),
            SystemEvent::OptimizationsReady(v0) => Self::OptimizationsReady(v0),
            SystemEvent::OptimizationApplied(v0) => Self::OptimizationApplied(v0),
            SystemEvent::UpdateCheckReady(v0) => Self::UpdateCheckReady(v0),
            SystemEvent::UpdateApplied(v0) => Self::UpdateApplied(v0),
            SystemEvent::UpdateProgress(v0) => Self::UpdateProgress(v0),
            SystemEvent::TouchIdStatusReady(v0) => Self::TouchIdStatusReady(v0),
            SystemEvent::TouchIdUpdated {
                status,
                dry_run,
                detail,
            } => Self::TouchIdUpdated {
                status,
                dry_run,
                detail,
            },
            SystemEvent::SlimCandidatesReady(v0) => Self::SlimCandidatesReady(v0),
            SystemEvent::SlimApplied(v0) => Self::SlimApplied(v0),
            SystemEvent::ConfigUpdated(v0) => Self::ConfigUpdated(v0),
            SystemEvent::AppFactoryResetReady { app, remnants } => {
                Self::AppFactoryResetReady { app, remnants }
            }
            SystemEvent::ForcedUninstallReady { target, remnants } => {
                Self::ForcedUninstallReady { target, remnants }
            }
            SystemEvent::SentinelLeftoverItemsReady { event_id, items } => {
                Self::SentinelLeftoverItemsReady { event_id, items }
            }
            SystemEvent::PersistenceAuditReady(v0) => Self::PersistenceAuditReady(v0),
            SystemEvent::VirusTotalHashReady(v0) => Self::VirusTotalHashReady(v0),
            SystemEvent::SecretHygieneReady(v0) => Self::SecretHygieneReady(v0),
            SystemEvent::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            } => Self::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            },
            SystemEvent::PrivacyPermissionsReady(v0) => Self::PrivacyPermissionsReady(v0),
            SystemEvent::UniversalUpgradePlanReady(v0) => Self::UniversalUpgradePlanReady(v0),
            SystemEvent::UniversalUpgradeApplied(v0) => Self::UniversalUpgradeApplied(v0),
            SystemEvent::PackageReleaseNotesReady {
                manager,
                name,
                url,
                notes,
                error,
            } => Self::PackageReleaseNotesReady {
                manager,
                name,
                url,
                notes,
                error,
            },
            SystemEvent::MachineBundleReady { bundle, saved_path } => {
                Self::MachineBundleReady { bundle, saved_path }
            }
            SystemEvent::MachineBundleDiffReady(v0) => Self::MachineBundleDiffReady(v0),
            SystemEvent::InstallBaselineReady(v0) => Self::InstallBaselineReady(v0),
            SystemEvent::InstallDiffReady(v0) => Self::InstallDiffReady(v0),
            SystemEvent::InstallTracesReady(v0) => Self::InstallTracesReady(v0),
            SystemEvent::InstallTraceDeleted { id, deleted } => {
                Self::InstallTraceDeleted { id, deleted }
            }
            SystemEvent::FileLocksReady(v0) => Self::FileLocksReady(v0),
            SystemEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            } => Self::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            },
            SystemEvent::EntityExplained(v0) => Self::EntityExplained(v0),
            SystemEvent::WindowTargetPicked(v0) => Self::WindowTargetPicked(v0),
            SystemEvent::BatchUninstallCompleted(v0) => Self::BatchUninstallCompleted(v0),
            SystemEvent::MachineBundleVerified(v0) => Self::MachineBundleVerified(v0),
            SystemEvent::DatasetStatusReady(v0) => Self::DatasetStatusReady(v0),
            SystemEvent::LlmProfileTested(v0) => Self::LlmProfileTested(v0),
            SystemEvent::LlmModelsListed { profile_id, models } => {
                Self::LlmModelsListed { profile_id, models }
            }
            SystemEvent::AuditChainVerified(v0) => Self::AuditChainVerified(v0),
            SystemEvent::Error(v0) => Self::Error(v0),
        }
    }
}

impl TryFrom<CoreEvent> for SystemEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, CoreEvent> {
        match ev {
            CoreEvent::PlatformDetected(v0) => Ok(Self::PlatformDetected(v0)),
            CoreEvent::SystemPermissionsProbed(v0) => Ok(Self::SystemPermissionsProbed(v0)),
            CoreEvent::AuditLogsReady(v0) => Ok(Self::AuditLogsReady(v0)),
            CoreEvent::DiagnosticLogsReady(v0) => Ok(Self::DiagnosticLogsReady(v0)),
            CoreEvent::StartupListReady(v0) => Ok(Self::StartupListReady(v0)),
            CoreEvent::StartupUpdated { id, enabled } => Ok(Self::StartupUpdated { id, enabled }),
            CoreEvent::AutoStartStatusReady(v0) => Ok(Self::AutoStartStatusReady(v0)),
            CoreEvent::UninstallerReady { apps, remnants } => {
                Ok(Self::UninstallerReady { apps, remnants })
            }
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            } => Ok(Self::AppLeftoversReady {
                app_identifier,
                remnants,
            }),
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => Ok(Self::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            }),
            CoreEvent::OrphanedAppDataReady(v0) => Ok(Self::OrphanedAppDataReady(v0)),
            CoreEvent::OutdatedPackagesReady(v0) => Ok(Self::OutdatedPackagesReady(v0)),
            CoreEvent::OptimizationsReady(v0) => Ok(Self::OptimizationsReady(v0)),
            CoreEvent::OptimizationApplied(v0) => Ok(Self::OptimizationApplied(v0)),
            CoreEvent::UpdateCheckReady(v0) => Ok(Self::UpdateCheckReady(v0)),
            CoreEvent::UpdateApplied(v0) => Ok(Self::UpdateApplied(v0)),
            CoreEvent::UpdateProgress(v0) => Ok(Self::UpdateProgress(v0)),
            CoreEvent::TouchIdStatusReady(v0) => Ok(Self::TouchIdStatusReady(v0)),
            CoreEvent::TouchIdUpdated {
                status,
                dry_run,
                detail,
            } => Ok(Self::TouchIdUpdated {
                status,
                dry_run,
                detail,
            }),
            CoreEvent::SlimCandidatesReady(v0) => Ok(Self::SlimCandidatesReady(v0)),
            CoreEvent::SlimApplied(v0) => Ok(Self::SlimApplied(v0)),
            CoreEvent::ConfigUpdated(v0) => Ok(Self::ConfigUpdated(v0)),
            CoreEvent::AppFactoryResetReady { app, remnants } => {
                Ok(Self::AppFactoryResetReady { app, remnants })
            }
            CoreEvent::ForcedUninstallReady { target, remnants } => {
                Ok(Self::ForcedUninstallReady { target, remnants })
            }
            CoreEvent::SentinelLeftoverItemsReady { event_id, items } => {
                Ok(Self::SentinelLeftoverItemsReady { event_id, items })
            }
            CoreEvent::PersistenceAuditReady(v0) => Ok(Self::PersistenceAuditReady(v0)),
            CoreEvent::VirusTotalHashReady(v0) => Ok(Self::VirusTotalHashReady(v0)),
            CoreEvent::SecretHygieneReady(v0) => Ok(Self::SecretHygieneReady(v0)),
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            } => Ok(Self::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            }),
            CoreEvent::PrivacyPermissionsReady(v0) => Ok(Self::PrivacyPermissionsReady(v0)),
            CoreEvent::UniversalUpgradePlanReady(v0) => Ok(Self::UniversalUpgradePlanReady(v0)),
            CoreEvent::UniversalUpgradeApplied(v0) => Ok(Self::UniversalUpgradeApplied(v0)),
            CoreEvent::PackageReleaseNotesReady {
                manager,
                name,
                url,
                notes,
                error,
            } => Ok(Self::PackageReleaseNotesReady {
                manager,
                name,
                url,
                notes,
                error,
            }),
            CoreEvent::MachineBundleReady { bundle, saved_path } => {
                Ok(Self::MachineBundleReady { bundle, saved_path })
            }
            CoreEvent::MachineBundleDiffReady(v0) => Ok(Self::MachineBundleDiffReady(v0)),
            CoreEvent::InstallBaselineReady(v0) => Ok(Self::InstallBaselineReady(v0)),
            CoreEvent::InstallDiffReady(v0) => Ok(Self::InstallDiffReady(v0)),
            CoreEvent::InstallTracesReady(v0) => Ok(Self::InstallTracesReady(v0)),
            CoreEvent::InstallTraceDeleted { id, deleted } => {
                Ok(Self::InstallTraceDeleted { id, deleted })
            }
            CoreEvent::FileLocksReady(v0) => Ok(Self::FileLocksReady(v0)),
            CoreEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            } => Ok(Self::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            }),
            CoreEvent::EntityExplained(v0) => Ok(Self::EntityExplained(v0)),
            CoreEvent::WindowTargetPicked(v0) => Ok(Self::WindowTargetPicked(v0)),
            CoreEvent::BatchUninstallCompleted(v0) => Ok(Self::BatchUninstallCompleted(v0)),
            CoreEvent::MachineBundleVerified(v0) => Ok(Self::MachineBundleVerified(v0)),
            CoreEvent::DatasetStatusReady(v0) => Ok(Self::DatasetStatusReady(v0)),
            CoreEvent::LlmProfileTested(v0) => Ok(Self::LlmProfileTested(v0)),
            CoreEvent::LlmModelsListed { profile_id, models } => {
                Ok(Self::LlmModelsListed { profile_id, models })
            }
            CoreEvent::AuditChainVerified(v0) => Ok(Self::AuditChainVerified(v0)),
            CoreEvent::Error(v0) => Ok(Self::Error(v0)),
            other => Err(other),
        }
    }
}
