//! Clean domain commands, events, and DTOs.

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

/// Clean-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CleanCommand {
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
    ScanExternalVolume {
        root: PathBuf,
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
    InspectActiveCleanBlockers {
        items: Vec<CleanItem>,
    },
    QuitBlockingProcesses {
        targets: Vec<crate::process_quit::QuitProcessTarget>,
        force: bool,
    },
    GenerateCleanupPlan {
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        filter: Option<ScanFilter>,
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
    ImportCleanerMlXml {
        source_label: String,
        xml: String,
    },
    InstallCommunityRulePack {
        filename: String,
        raw_toml: String,
        dry_run: bool,
    },
    ImportWinapp2Ini {
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
        dry_run: bool,
        #[serde(default)]
        trim_installed: bool,
    },
    GetSpaceReclaimedAnalytics {
        days: i64,
    },
    EvaluateSmartCareContext {
        policy_override: Option<broomie_monitor::SmartCareSchedulePolicy>,
    },
}

impl From<CleanCommand> for CoreCommand {
    fn from(cmd: CleanCommand) -> Self {
        match cmd {
            CleanCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            } => Self::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            },
            CleanCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => Self::CleanItems {
                items,
                mode,
                allow_active,
            },
            CleanCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            } => Self::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            },
            CleanCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => Self::RecordElevatedAudit {
                item,
                outcome,
                error,
            },
            CleanCommand::ScanExternalVolume { root } => Self::ScanExternalVolume { root },
            CleanCommand::RunSmartCareScan => Self::RunSmartCareScan,
            CleanCommand::ApplySmartCareSafe { items, dry_run } => {
                Self::ApplySmartCareSafe { items, dry_run }
            }
            CleanCommand::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled,
            } => Self::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled,
            },
            CleanCommand::HygieneTimerStatus { profile_name } => {
                Self::HygieneTimerStatus { profile_name }
            }
            CleanCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => Self::InstallHygieneTimer {
                profile_name,
                interval_hours,
            },
            CleanCommand::UninstallHygieneTimer { profile_name } => {
                Self::UninstallHygieneTimer { profile_name }
            }
            CleanCommand::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            } => Self::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            },
            CleanCommand::SetHygieneProfileCategories {
                profile_name,
                categories,
            } => Self::SetHygieneProfileCategories {
                profile_name,
                categories,
            },
            CleanCommand::InspectActiveCleanBlockers { items } => {
                Self::InspectActiveCleanBlockers { items }
            }
            CleanCommand::QuitBlockingProcesses { targets, force } => {
                Self::QuitBlockingProcesses { targets, force }
            }
            CleanCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            } => Self::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            },
            CleanCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist,
            } => Self::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist,
            },
            CleanCommand::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            } => Self::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            },
            CleanCommand::ApplySignedCleanupProposal {
                proposal_hash,
                dry_run,
            } => Self::ApplySignedCleanupProposal {
                proposal_hash,
                dry_run,
            },
            CleanCommand::ImportCleanerMlXml { source_label, xml } => {
                Self::ImportCleanerMlXml { source_label, xml }
            }
            CleanCommand::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            } => Self::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            },
            CleanCommand::ImportWinapp2Ini {
                source_label,
                ini_content,
                expected_sha256,
                dry_run,
                trim_installed,
            } => Self::ImportWinapp2Ini {
                source_label,
                ini_content,
                expected_sha256,
                dry_run,
                trim_installed,
            },
            CleanCommand::GetSpaceReclaimedAnalytics { days } => {
                Self::GetSpaceReclaimedAnalytics { days }
            }
            CleanCommand::EvaluateSmartCareContext { policy_override } => {
                Self::EvaluateSmartCareContext { policy_override }
            }
        }
    }
}

impl TryFrom<CoreCommand> for CleanCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            } => Ok(Self::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            }),
            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => Ok(Self::CleanItems {
                items,
                mode,
                allow_active,
            }),
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            } => Ok(Self::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            }),
            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => Ok(Self::RecordElevatedAudit {
                item,
                outcome,
                error,
            }),
            CoreCommand::ScanExternalVolume { root } => Ok(Self::ScanExternalVolume { root }),
            CoreCommand::RunSmartCareScan => Ok(Self::RunSmartCareScan),
            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                Ok(Self::ApplySmartCareSafe { items, dry_run })
            }
            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled,
            } => Ok(Self::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled,
            }),
            CoreCommand::HygieneTimerStatus { profile_name } => {
                Ok(Self::HygieneTimerStatus { profile_name })
            }
            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => Ok(Self::InstallHygieneTimer {
                profile_name,
                interval_hours,
            }),
            CoreCommand::UninstallHygieneTimer { profile_name } => {
                Ok(Self::UninstallHygieneTimer { profile_name })
            }
            CoreCommand::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            } => Ok(Self::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            }),
            CoreCommand::SetHygieneProfileCategories {
                profile_name,
                categories,
            } => Ok(Self::SetHygieneProfileCategories {
                profile_name,
                categories,
            }),
            CoreCommand::InspectActiveCleanBlockers { items } => {
                Ok(Self::InspectActiveCleanBlockers { items })
            }
            CoreCommand::QuitBlockingProcesses { targets, force } => {
                Ok(Self::QuitBlockingProcesses { targets, force })
            }
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            } => Ok(Self::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            }),
            CoreCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist,
            } => Ok(Self::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist,
            }),
            CoreCommand::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            } => Ok(Self::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            }),
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash,
                dry_run,
            } => Ok(Self::ApplySignedCleanupProposal {
                proposal_hash,
                dry_run,
            }),
            CoreCommand::ImportCleanerMlXml { source_label, xml } => {
                Ok(Self::ImportCleanerMlXml { source_label, xml })
            }
            CoreCommand::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            } => Ok(Self::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            }),
            CoreCommand::ImportWinapp2Ini {
                source_label,
                ini_content,
                expected_sha256,
                dry_run,
                trim_installed,
            } => Ok(Self::ImportWinapp2Ini {
                source_label,
                ini_content,
                expected_sha256,
                dry_run,
                trim_installed,
            }),
            CoreCommand::GetSpaceReclaimedAnalytics { days } => {
                Ok(Self::GetSpaceReclaimedAnalytics { days })
            }
            CoreCommand::EvaluateSmartCareContext { policy_override } => {
                Ok(Self::EvaluateSmartCareContext { policy_override })
            }
            other => Err(other),
        }
    }
}

/// Clean-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CleanEvent {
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
    ExternalVolumeScanned {
        root: PathBuf,
        items: Vec<CleanItem>,
        total_bytes: u64,
        duration_ms: u64,
    },
    SmartCareReady(Box<SmartCareReport>),
    SmartCareApplied(Box<SmartCareApplyResult>),
    HygieneProfileCompleted {
        profile_name: String,
        summary: CleanSummary,
    },
    HygieneTimerUpdated {
        profile_name: String,
        status: TimerStatus,
    },
    CleanerMlImported(Box<broomie_cleaners::CleanerMlImportReport>),
    CommunityRuleInstalled {
        path: PathBuf,
        rule_id: String,
        warnings: Vec<String>,
        dry_run: bool,
    },
    ActiveCleanBlockers(crate::process_quit::ActiveCleanBlockersReport),
    QuitBlockingProcessesCompleted(crate::process_quit::QuitBlockingReport),
    CleanupPlanReady(Box<CleanupPlan>),
    SignedCleanupProposalReady(Box<SignedCleanupProposal>),
    SignedCleanupProposalVerified(Box<VerifiedProposalInspection>),
    SignedCleanupProposalApplied(Box<CleanSummary>),
    SpaceReclaimedAnalyticsReady(Box<broomie_storage::SpaceReclaimedAnalytics>),
    SmartCareContextReady(Box<broomie_monitor::SmartCareContextEvaluation>),
    Winapp2ImportReady(Box<Winapp2ImportReport>),
}

impl From<CleanEvent> for CoreEvent {
    fn from(ev: CleanEvent) -> Self {
        match ev {
            CleanEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => Self::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            },
            CleanEvent::ScanCompleted(v0) => Self::ScanCompleted(v0),
            CleanEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => Self::CleanProgress {
                completed,
                total,
                freed_bytes,
            },
            CleanEvent::CleanCompleted(v0) => Self::CleanCompleted(v0),
            CleanEvent::ElevationAuthFailed(v0) => Self::ElevationAuthFailed(v0),
            CleanEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            } => Self::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            },
            CleanEvent::SmartCareReady(v0) => Self::SmartCareReady(v0),
            CleanEvent::SmartCareApplied(v0) => Self::SmartCareApplied(v0),
            CleanEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => Self::HygieneProfileCompleted {
                profile_name,
                summary,
            },
            CleanEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => Self::HygieneTimerUpdated {
                profile_name,
                status,
            },
            CleanEvent::CleanerMlImported(v0) => Self::CleanerMlImported(v0),
            CleanEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => Self::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            },
            CleanEvent::ActiveCleanBlockers(v0) => Self::ActiveCleanBlockers(v0),
            CleanEvent::QuitBlockingProcessesCompleted(v0) => {
                Self::QuitBlockingProcessesCompleted(v0)
            }
            CleanEvent::CleanupPlanReady(v0) => Self::CleanupPlanReady(v0),
            CleanEvent::SignedCleanupProposalReady(v0) => Self::SignedCleanupProposalReady(v0),
            CleanEvent::SignedCleanupProposalVerified(v0) => {
                Self::SignedCleanupProposalVerified(v0)
            }
            CleanEvent::SignedCleanupProposalApplied(v0) => Self::SignedCleanupProposalApplied(v0),
            CleanEvent::SpaceReclaimedAnalyticsReady(v0) => Self::SpaceReclaimedAnalyticsReady(v0),
            CleanEvent::SmartCareContextReady(v0) => Self::SmartCareContextReady(v0),
            CleanEvent::Winapp2ImportReady(v0) => Self::Winapp2ImportReady(v0),
        }
    }
}

impl TryFrom<CoreEvent> for CleanEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => Ok(Self::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            }),
            CoreEvent::ScanCompleted(v0) => Ok(Self::ScanCompleted(v0)),
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => Ok(Self::CleanProgress {
                completed,
                total,
                freed_bytes,
            }),
            CoreEvent::CleanCompleted(v0) => Ok(Self::CleanCompleted(v0)),
            CoreEvent::ElevationAuthFailed(v0) => Ok(Self::ElevationAuthFailed(v0)),
            CoreEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            } => Ok(Self::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            }),
            CoreEvent::SmartCareReady(v0) => Ok(Self::SmartCareReady(v0)),
            CoreEvent::SmartCareApplied(v0) => Ok(Self::SmartCareApplied(v0)),
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => Ok(Self::HygieneProfileCompleted {
                profile_name,
                summary,
            }),
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => Ok(Self::HygieneTimerUpdated {
                profile_name,
                status,
            }),
            CoreEvent::CleanerMlImported(v0) => Ok(Self::CleanerMlImported(v0)),
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => Ok(Self::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            }),
            CoreEvent::ActiveCleanBlockers(v0) => Ok(Self::ActiveCleanBlockers(v0)),
            CoreEvent::QuitBlockingProcessesCompleted(v0) => {
                Ok(Self::QuitBlockingProcessesCompleted(v0))
            }
            CoreEvent::CleanupPlanReady(v0) => Ok(Self::CleanupPlanReady(v0)),
            CoreEvent::SignedCleanupProposalReady(v0) => Ok(Self::SignedCleanupProposalReady(v0)),
            CoreEvent::SignedCleanupProposalVerified(v0) => {
                Ok(Self::SignedCleanupProposalVerified(v0))
            }
            CoreEvent::SignedCleanupProposalApplied(v0) => {
                Ok(Self::SignedCleanupProposalApplied(v0))
            }
            CoreEvent::SpaceReclaimedAnalyticsReady(v0) => {
                Ok(Self::SpaceReclaimedAnalyticsReady(v0))
            }
            CoreEvent::SmartCareContextReady(v0) => Ok(Self::SmartCareContextReady(v0)),
            CoreEvent::Winapp2ImportReady(v0) => Ok(Self::Winapp2ImportReady(v0)),
            other => Err(other),
        }
    }
}

/// Canonical single-flight key for read-only / scanner [`CoreCommand`]s.
///
/// Returns `None` for mutations, write actions, and interactive point-queries so they are
/// never dropped or deduplicated as background scans.
#[must_use]
pub fn scan_dedup_key(cmd: &CoreCommand) -> Option<&'static str> {
    if !matches!(
        cmd.command_policy().access_class,
        super::policy::AccessClass::ReadOnly
    ) {
        return None;
    }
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
        CoreCommand::ScanRcloneDisk { .. } => Some("scan.rclone_disk"),
        // Recovery (scans/audits only — exports/imaging/empty-trash are mutations)
        CoreCommand::ScanTrashAndAuditUndo => Some("scan.recovery_trash"),
        CoreCommand::ListSnapshots => Some("scan.recovery_snapshots"),
        CoreCommand::SearchSnapshotHistory { .. } => Some("scan.snapshot_history"),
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
        CoreCommand::FetchPackageReleaseNotes { .. } => Some("scan.release_notes"),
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
        CoreCommand::SampleResourcesLite => Some("scan.resources_lite"),
        CoreCommand::SampleProcessNetwork { .. } => Some("scan.process_network"),
        CoreCommand::SampleProcessBandwidth { .. } => Some("scan.process_bandwidth"),
        CoreCommand::SampleAggregatedApps { .. } => Some("scan.aggregated_apps"),
        CoreCommand::SampleNetworkTimeline { .. } => Some("scan.network_timeline"),
        CoreCommand::SampleNetworkAnomalies => Some("scan.network_anomalies"),
        CoreCommand::SampleNetworkContext => Some("scan.network_context"),
        CoreCommand::SampleSleepBlockers => Some("scan.sleep_blockers"),
        CoreCommand::SampleSocketInspection => Some("scan.socket_inspection"),
        CoreCommand::SampleBootProfileDeltas => Some("scan.boot_profile_deltas"),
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
        CoreCommand::AuditBackups => Some("audit.backups"),
        CoreCommand::AuditBackupCoverage => Some("audit.backup_coverage"),
        CoreCommand::AssessAiModelsVramFit => Some("scan.ai_models_vram"),
        CoreCommand::InspectLiveLocalLlms => Some("scan.live_local_llms"),
        CoreCommand::VerifyAuditChain => Some("verify.audit_chain"),
        CoreCommand::EvaluateAgentQuotas => Some("scan.agent_quotas"),
        CoreCommand::ListAgentIngestSessions { .. } => Some("scan.agent_ingest_sessions"),
        CoreCommand::InspectStoragePools => Some("scan.storage_pools"),
        CoreCommand::InspectNixGcRoots => Some("scan.nix_gcroots"),
        // Mutations, writes, and interactive point-queries are NEVER deduplicated.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_dedup_key_classifies_scanners_and_never_drops_mutations() {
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
