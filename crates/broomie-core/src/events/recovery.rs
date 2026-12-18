//! Recovery domain commands, events, and DTOs.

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

use super::{CoreCommand, CoreEvent, default_macb_cluster_window_secs, default_true};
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

/// Recovery-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum RecoveryCommand {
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
    RollbackPreMutationSnapshot {
        snapshot_ref: SnapshotRef,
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

impl From<RecoveryCommand> for CoreCommand {
    fn from(cmd: RecoveryCommand) -> Self {
        match cmd {
            RecoveryCommand::ScanTrashAndAuditUndo => Self::ScanTrashAndAuditUndo,
            RecoveryCommand::RestoreTrashItems {
                item_ids,
                dest_dir,
                conflict_policy,
                dry_run,
            } => Self::RestoreTrashItems {
                item_ids,
                dest_dir,
                conflict_policy,
                dry_run,
            },
            RecoveryCommand::EmptyTrash { dry_run } => Self::EmptyTrash { dry_run },
            RecoveryCommand::ListSnapshots => Self::ListSnapshots,
            RecoveryCommand::BrowseSnapshotDir {
                snapshot_id,
                rel_path,
            } => Self::BrowseSnapshotDir {
                snapshot_id,
                rel_path,
            },
            RecoveryCommand::RestoreSnapshotItems {
                snapshot_id,
                rel_paths,
                dest_dir,
                conflict_policy,
                dry_run,
            } => Self::RestoreSnapshotItems {
                snapshot_id,
                rel_paths,
                dest_dir,
                conflict_policy,
                dry_run,
            },
            RecoveryCommand::ListRecoveryDrives => Self::ListRecoveryDrives,
            RecoveryCommand::InspectRecoverySource {
                source_path,
                unlocked_session_id,
            } => Self::InspectRecoverySource {
                source_path,
                unlocked_session_id,
            },
            RecoveryCommand::ReadRecoverySourceHex {
                source_path,
                offset,
                length,
            } => Self::ReadRecoverySourceHex {
                source_path,
                offset,
                length,
            },
            RecoveryCommand::CheckRecoveryDestination {
                source_path,
                dest_dir,
            } => Self::CheckRecoveryDestination {
                source_path,
                dest_dir,
            },
            RecoveryCommand::StartRecoveryScan {
                source_path,
                mode,
                categories,
                resume_session_id,
                allow_failing_drive,
                unlocked_session_id,
                nsrl_skip_known_good,
            } => Self::StartRecoveryScan {
                source_path,
                mode,
                categories,
                resume_session_id,
                allow_failing_drive,
                unlocked_session_id,
                nsrl_skip_known_good,
            },
            RecoveryCommand::CreateDiskImage {
                source_path,
                dest_img_path,
                resume_map_path,
                allow_unknown_destination,
            } => Self::CreateDiskImage {
                source_path,
                dest_img_path,
                resume_map_path,
                allow_unknown_destination,
            },
            RecoveryCommand::PreviewRecoveryCandidate {
                session_id,
                candidate_id,
                unlocked_session_id,
            } => Self::PreviewRecoveryCandidate {
                session_id,
                candidate_id,
                unlocked_session_id,
            },
            RecoveryCommand::ExportRecoveryCandidates {
                session_id,
                candidate_ids,
                dest_dir,
                conflict_policy,
                allow_unknown_destination,
                dry_run,
                unlocked_session_id,
            } => Self::ExportRecoveryCandidates {
                session_id,
                candidate_ids,
                dest_dir,
                conflict_policy,
                allow_unknown_destination,
                dry_run,
                unlocked_session_id,
            },
            RecoveryCommand::ListRecoverySessions { limit } => Self::ListRecoverySessions { limit },
            RecoveryCommand::LoadRecoverySession {
                session_id,
                category,
                recoverability,
                search,
                limit,
                offset,
            } => Self::LoadRecoverySession {
                session_id,
                category,
                recoverability,
                search,
                limit,
                offset,
            },
            RecoveryCommand::DeleteRecoverySession { session_id } => {
                Self::DeleteRecoverySession { session_id }
            }
            RecoveryCommand::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options,
            } => Self::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options,
            },
            RecoveryCommand::SearchLostPartitions { source_path } => {
                Self::SearchLostPartitions { source_path }
            }
            RecoveryCommand::ScanLostPartition {
                source_path,
                partition_offset,
                partition_length,
                config,
                unlocked_session_id,
            } => Self::ScanLostPartition {
                source_path,
                partition_offset,
                partition_length,
                config,
                unlocked_session_id,
            },
            RecoveryCommand::ProtectFileInVault { path, watched_root } => {
                Self::ProtectFileInVault { path, watched_root }
            }
            RecoveryCommand::ListVaultEntries { limit } => Self::ListVaultEntries { limit },
            RecoveryCommand::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => Self::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            },
            RecoveryCommand::PruneVaultExpired => Self::PruneVaultExpired,
            RecoveryCommand::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            } => Self::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            },
            RecoveryCommand::UnlockEncryptedVolume {
                source_path,
                partition_offset,
                partition_length,
                credential,
            } => Self::UnlockEncryptedVolume {
                source_path,
                partition_offset,
                partition_length,
                credential,
            },
            RecoveryCommand::CloseUnlockedVolume { session_id } => {
                Self::CloseUnlockedVolume { session_id }
            }
            RecoveryCommand::GenerateDdrescueDomainMapfile {
                source_path,
                output_mapfile_path,
                rescue_allocated_only,
                unlocked_session_id,
            } => Self::GenerateDdrescueDomainMapfile {
                source_path,
                output_mapfile_path,
                rescue_allocated_only,
                unlocked_session_id,
            },
            RecoveryCommand::ApplyDdrescueFillMode {
                image_path,
                mapfile_path,
                marker,
                dry_run,
            } => Self::ApplyDdrescueFillMode {
                image_path,
                mapfile_path,
                marker,
                dry_run,
            },
            RecoveryCommand::AnalyzeDdrescueBadSectorImpact {
                mapfile_path,
                session_id,
            } => Self::AnalyzeDdrescueBadSectorImpact {
                mapfile_path,
                session_id,
            },
            RecoveryCommand::RepairMp4Streaming {
                broken_path,
                reference_path,
                output_path,
                strategy,
                dry_run,
            } => Self::RepairMp4Streaming {
                broken_path,
                reference_path,
                output_path,
                strategy,
                dry_run,
            },
            RecoveryCommand::BuildRecoveryMacbTimeline {
                session_id,
                cluster_window_secs,
            } => Self::BuildRecoveryMacbTimeline {
                session_id,
                cluster_window_secs,
            },
            RecoveryCommand::SearchUnallocatedKeywords {
                source_path,
                request,
                use_free_map,
                unlocked_session_id,
            } => Self::SearchUnallocatedKeywords {
                source_path,
                request,
                use_free_map,
                unlocked_session_id,
            },
            RecoveryCommand::DiffSnapperSnapshots {
                config_name,
                pre_id,
                post_id,
            } => Self::DiffSnapperSnapshots {
                config_name,
                pre_id,
                post_id,
            },
            RecoveryCommand::RollbackSnapperSnapshot {
                config_name,
                snapshot_id,
                dry_run,
            } => Self::RollbackSnapperSnapshot {
                config_name,
                snapshot_id,
                dry_run,
            },
            RecoveryCommand::ReloadExternalCarvingRules { user_path } => {
                Self::ReloadExternalCarvingRules { user_path }
            }
            RecoveryCommand::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            } => Self::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            },
            RecoveryCommand::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                allow_unknown_destination,
                include_disk_image_fallback,
                dry_run,
            } => Self::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                allow_unknown_destination,
                include_disk_image_fallback,
                dry_run,
            },
            RecoveryCommand::StitchCameraVideoAcr {
                source_path,
                output_dir,
                options,
                unlocked_session_id,
            } => Self::StitchCameraVideoAcr {
                source_path,
                output_dir,
                options,
                unlocked_session_id,
            },
            RecoveryCommand::ScanVirtualRaid {
                config,
                mode,
                categories,
                unlocked_session_id,
                run_scan,
            } => Self::ScanVirtualRaid {
                config,
                mode,
                categories,
                unlocked_session_id,
                run_scan,
            },
            RecoveryCommand::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            } => Self::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            },
            RecoveryCommand::ListQuarantineEntries {
                status_filter,
                limit,
            } => Self::ListQuarantineEntries {
                status_filter,
                limit,
            },
            RecoveryCommand::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => Self::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            },
            RecoveryCommand::PurgeQuarantinedFile { entry_id } => {
                Self::PurgeQuarantinedFile { entry_id }
            }
            RecoveryCommand::RollbackPreMutationSnapshot { snapshot_ref } => {
                Self::RollbackPreMutationSnapshot { snapshot_ref }
            }
            RecoveryCommand::SearchSnapshotHistory { query } => {
                Self::SearchSnapshotHistory { query }
            }
            RecoveryCommand::DiffUnifiedSnapshots {
                base_snapshot_id,
                target_snapshot_id,
                max_entries,
            } => Self::DiffUnifiedSnapshots {
                base_snapshot_id,
                target_snapshot_id,
                max_entries,
            },
            RecoveryCommand::PreviewVaultThinning { incoming_bytes } => {
                Self::PreviewVaultThinning { incoming_bytes }
            }
        }
    }
}

impl TryFrom<CoreCommand> for RecoveryCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::ScanTrashAndAuditUndo => Ok(Self::ScanTrashAndAuditUndo),
            CoreCommand::RestoreTrashItems {
                item_ids,
                dest_dir,
                conflict_policy,
                dry_run,
            } => Ok(Self::RestoreTrashItems {
                item_ids,
                dest_dir,
                conflict_policy,
                dry_run,
            }),
            CoreCommand::EmptyTrash { dry_run } => Ok(Self::EmptyTrash { dry_run }),
            CoreCommand::ListSnapshots => Ok(Self::ListSnapshots),
            CoreCommand::BrowseSnapshotDir {
                snapshot_id,
                rel_path,
            } => Ok(Self::BrowseSnapshotDir {
                snapshot_id,
                rel_path,
            }),
            CoreCommand::RestoreSnapshotItems {
                snapshot_id,
                rel_paths,
                dest_dir,
                conflict_policy,
                dry_run,
            } => Ok(Self::RestoreSnapshotItems {
                snapshot_id,
                rel_paths,
                dest_dir,
                conflict_policy,
                dry_run,
            }),
            CoreCommand::ListRecoveryDrives => Ok(Self::ListRecoveryDrives),
            CoreCommand::InspectRecoverySource {
                source_path,
                unlocked_session_id,
            } => Ok(Self::InspectRecoverySource {
                source_path,
                unlocked_session_id,
            }),
            CoreCommand::ReadRecoverySourceHex {
                source_path,
                offset,
                length,
            } => Ok(Self::ReadRecoverySourceHex {
                source_path,
                offset,
                length,
            }),
            CoreCommand::CheckRecoveryDestination {
                source_path,
                dest_dir,
            } => Ok(Self::CheckRecoveryDestination {
                source_path,
                dest_dir,
            }),
            CoreCommand::StartRecoveryScan {
                source_path,
                mode,
                categories,
                resume_session_id,
                allow_failing_drive,
                unlocked_session_id,
                nsrl_skip_known_good,
            } => Ok(Self::StartRecoveryScan {
                source_path,
                mode,
                categories,
                resume_session_id,
                allow_failing_drive,
                unlocked_session_id,
                nsrl_skip_known_good,
            }),
            CoreCommand::CreateDiskImage {
                source_path,
                dest_img_path,
                resume_map_path,
                allow_unknown_destination,
            } => Ok(Self::CreateDiskImage {
                source_path,
                dest_img_path,
                resume_map_path,
                allow_unknown_destination,
            }),
            CoreCommand::PreviewRecoveryCandidate {
                session_id,
                candidate_id,
                unlocked_session_id,
            } => Ok(Self::PreviewRecoveryCandidate {
                session_id,
                candidate_id,
                unlocked_session_id,
            }),
            CoreCommand::ExportRecoveryCandidates {
                session_id,
                candidate_ids,
                dest_dir,
                conflict_policy,
                allow_unknown_destination,
                dry_run,
                unlocked_session_id,
            } => Ok(Self::ExportRecoveryCandidates {
                session_id,
                candidate_ids,
                dest_dir,
                conflict_policy,
                allow_unknown_destination,
                dry_run,
                unlocked_session_id,
            }),
            CoreCommand::ListRecoverySessions { limit } => Ok(Self::ListRecoverySessions { limit }),
            CoreCommand::LoadRecoverySession {
                session_id,
                category,
                recoverability,
                search,
                limit,
                offset,
            } => Ok(Self::LoadRecoverySession {
                session_id,
                category,
                recoverability,
                search,
                limit,
                offset,
            }),
            CoreCommand::DeleteRecoverySession { session_id } => {
                Ok(Self::DeleteRecoverySession { session_id })
            }
            CoreCommand::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options,
            } => Ok(Self::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options,
            }),
            CoreCommand::SearchLostPartitions { source_path } => {
                Ok(Self::SearchLostPartitions { source_path })
            }
            CoreCommand::ScanLostPartition {
                source_path,
                partition_offset,
                partition_length,
                config,
                unlocked_session_id,
            } => Ok(Self::ScanLostPartition {
                source_path,
                partition_offset,
                partition_length,
                config,
                unlocked_session_id,
            }),
            CoreCommand::ProtectFileInVault { path, watched_root } => {
                Ok(Self::ProtectFileInVault { path, watched_root })
            }
            CoreCommand::ListVaultEntries { limit } => Ok(Self::ListVaultEntries { limit }),
            CoreCommand::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => Ok(Self::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            }),
            CoreCommand::PruneVaultExpired => Ok(Self::PruneVaultExpired),
            CoreCommand::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            } => Ok(Self::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            }),
            CoreCommand::UnlockEncryptedVolume {
                source_path,
                partition_offset,
                partition_length,
                credential,
            } => Ok(Self::UnlockEncryptedVolume {
                source_path,
                partition_offset,
                partition_length,
                credential,
            }),
            CoreCommand::CloseUnlockedVolume { session_id } => {
                Ok(Self::CloseUnlockedVolume { session_id })
            }
            CoreCommand::GenerateDdrescueDomainMapfile {
                source_path,
                output_mapfile_path,
                rescue_allocated_only,
                unlocked_session_id,
            } => Ok(Self::GenerateDdrescueDomainMapfile {
                source_path,
                output_mapfile_path,
                rescue_allocated_only,
                unlocked_session_id,
            }),
            CoreCommand::ApplyDdrescueFillMode {
                image_path,
                mapfile_path,
                marker,
                dry_run,
            } => Ok(Self::ApplyDdrescueFillMode {
                image_path,
                mapfile_path,
                marker,
                dry_run,
            }),
            CoreCommand::AnalyzeDdrescueBadSectorImpact {
                mapfile_path,
                session_id,
            } => Ok(Self::AnalyzeDdrescueBadSectorImpact {
                mapfile_path,
                session_id,
            }),
            CoreCommand::RepairMp4Streaming {
                broken_path,
                reference_path,
                output_path,
                strategy,
                dry_run,
            } => Ok(Self::RepairMp4Streaming {
                broken_path,
                reference_path,
                output_path,
                strategy,
                dry_run,
            }),
            CoreCommand::BuildRecoveryMacbTimeline {
                session_id,
                cluster_window_secs,
            } => Ok(Self::BuildRecoveryMacbTimeline {
                session_id,
                cluster_window_secs,
            }),
            CoreCommand::SearchUnallocatedKeywords {
                source_path,
                request,
                use_free_map,
                unlocked_session_id,
            } => Ok(Self::SearchUnallocatedKeywords {
                source_path,
                request,
                use_free_map,
                unlocked_session_id,
            }),
            CoreCommand::DiffSnapperSnapshots {
                config_name,
                pre_id,
                post_id,
            } => Ok(Self::DiffSnapperSnapshots {
                config_name,
                pre_id,
                post_id,
            }),
            CoreCommand::RollbackSnapperSnapshot {
                config_name,
                snapshot_id,
                dry_run,
            } => Ok(Self::RollbackSnapperSnapshot {
                config_name,
                snapshot_id,
                dry_run,
            }),
            CoreCommand::ReloadExternalCarvingRules { user_path } => {
                Ok(Self::ReloadExternalCarvingRules { user_path })
            }
            CoreCommand::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            } => Ok(Self::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            }),
            CoreCommand::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                allow_unknown_destination,
                include_disk_image_fallback,
                dry_run,
            } => Ok(Self::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                allow_unknown_destination,
                include_disk_image_fallback,
                dry_run,
            }),
            CoreCommand::StitchCameraVideoAcr {
                source_path,
                output_dir,
                options,
                unlocked_session_id,
            } => Ok(Self::StitchCameraVideoAcr {
                source_path,
                output_dir,
                options,
                unlocked_session_id,
            }),
            CoreCommand::ScanVirtualRaid {
                config,
                mode,
                categories,
                unlocked_session_id,
                run_scan,
            } => Ok(Self::ScanVirtualRaid {
                config,
                mode,
                categories,
                unlocked_session_id,
                run_scan,
            }),
            CoreCommand::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            } => Ok(Self::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            }),
            CoreCommand::ListQuarantineEntries {
                status_filter,
                limit,
            } => Ok(Self::ListQuarantineEntries {
                status_filter,
                limit,
            }),
            CoreCommand::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => Ok(Self::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            }),
            CoreCommand::PurgeQuarantinedFile { entry_id } => {
                Ok(Self::PurgeQuarantinedFile { entry_id })
            }
            CoreCommand::RollbackPreMutationSnapshot { snapshot_ref } => {
                Ok(Self::RollbackPreMutationSnapshot { snapshot_ref })
            }
            CoreCommand::SearchSnapshotHistory { query } => {
                Ok(Self::SearchSnapshotHistory { query })
            }
            CoreCommand::DiffUnifiedSnapshots {
                base_snapshot_id,
                target_snapshot_id,
                max_entries,
            } => Ok(Self::DiffUnifiedSnapshots {
                base_snapshot_id,
                target_snapshot_id,
                max_entries,
            }),
            CoreCommand::PreviewVaultThinning { incoming_bytes } => {
                Ok(Self::PreviewVaultThinning { incoming_bytes })
            }
            other => Err(other),
        }
    }
}

/// Recovery-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum RecoveryEvent {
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
    DdrescueProgress(DdrescueProgress),
    DdrescueCompleted(Box<DdrescueSummary>),
    LostPartitionsReady(Box<LostPartitionReport>),
    VaultProtected(Box<broomie_recovery::VaultProtectOutcome>),
    VaultEntriesReady(Vec<broomie_storage::VaultEntryRecord>),
    VaultRestored(Box<broomie_recovery::VaultRestoreOutcome>),
    VaultPruned(broomie_recovery::VaultPruneSummary),
    Mp4RepairCompleted(Box<broomie_recovery::Mp4RepairReport>),
    QuarantineUpdated(Box<QuarantineEntryRecord>),
    QuarantineEntriesReady(Vec<QuarantineEntryRecord>),
    QuarantineRestored(Box<QuarantineRestoreOutcome>),
    QuarantinePurged {
        entry_id: String,
    },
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
    EmergencyEvacuationPlanReady(Box<EmergencyEvacuationPlan>),
    EmergencyEvacuationCompleted(Box<EmergencyEvacuationSummary>),
    AcrVideoStitchCompleted(Box<AcrStitchReport>),
    VirtualRaidReady {
        session_id: String,
        inspection: Box<VirtualRaidInspection>,
    },
    NsrlKnownGoodFiltered(Box<NsrlFilterReport>),
    PreMutationSnapshotRolledBack(Box<PreMutationRollbackResult>),
    SnapshotHistoryReady(Box<SnapshotHistoryReport>),
    UnifiedSnapshotDiffReady(Box<UnifiedSnapshotDiffReport>),
    VaultThinningPreviewReady(Box<VaultThinningPreview>),
}

impl From<RecoveryEvent> for CoreEvent {
    fn from(ev: RecoveryEvent) -> Self {
        match ev {
            RecoveryEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => Self::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            },
            RecoveryEvent::TrashEmptied(v0) => Self::TrashEmptied(v0),
            RecoveryEvent::SnapshotsReady(v0) => Self::SnapshotsReady(v0),
            RecoveryEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => Self::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            },
            RecoveryEvent::RecoveryDrivesReady(v0) => Self::RecoveryDrivesReady(v0),
            RecoveryEvent::DriveInspectionReady(v0) => Self::DriveInspectionReady(v0),
            RecoveryEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => Self::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            },
            RecoveryEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => Self::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            },
            RecoveryEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => Self::RecoveryScanProgress {
                session_id,
                progress,
            },
            RecoveryEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => Self::RecoveryCandidateFound {
                session_id,
                candidate,
            },
            RecoveryEvent::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            } => Self::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            },
            RecoveryEvent::DiskImageProgress(v0) => Self::DiskImageProgress(v0),
            RecoveryEvent::DiskImageCompleted(v0) => Self::DiskImageCompleted(v0),
            RecoveryEvent::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            } => Self::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            },
            RecoveryEvent::RecoveryExportCompleted(v0) => Self::RecoveryExportCompleted(v0),
            RecoveryEvent::RecoverySessionsReady(v0) => Self::RecoverySessionsReady(v0),
            RecoveryEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => Self::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            },
            RecoveryEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => Self::RecoverySessionDeleted {
                session_id,
                deleted,
            },
            RecoveryEvent::DdrescueProgress(v0) => Self::DdrescueProgress(v0),
            RecoveryEvent::DdrescueCompleted(v0) => Self::DdrescueCompleted(v0),
            RecoveryEvent::LostPartitionsReady(v0) => Self::LostPartitionsReady(v0),
            RecoveryEvent::VaultProtected(v0) => Self::VaultProtected(v0),
            RecoveryEvent::VaultEntriesReady(v0) => Self::VaultEntriesReady(v0),
            RecoveryEvent::VaultRestored(v0) => Self::VaultRestored(v0),
            RecoveryEvent::VaultPruned(v0) => Self::VaultPruned(v0),
            RecoveryEvent::Mp4RepairCompleted(v0) => Self::Mp4RepairCompleted(v0),
            RecoveryEvent::QuarantineUpdated(v0) => Self::QuarantineUpdated(v0),
            RecoveryEvent::QuarantineEntriesReady(v0) => Self::QuarantineEntriesReady(v0),
            RecoveryEvent::QuarantineRestored(v0) => Self::QuarantineRestored(v0),
            RecoveryEvent::QuarantinePurged { entry_id } => Self::QuarantinePurged { entry_id },
            RecoveryEvent::EncryptedVolumeUnlocked { session_id, info } => {
                Self::EncryptedVolumeUnlocked { session_id, info }
            }
            RecoveryEvent::UnlockedVolumeClosed { session_id } => {
                Self::UnlockedVolumeClosed { session_id }
            }
            RecoveryEvent::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            } => Self::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            },
            RecoveryEvent::DdrescueFillModeCompleted(v0) => Self::DdrescueFillModeCompleted(v0),
            RecoveryEvent::DdrescueBadSectorImpactReady(v0) => {
                Self::DdrescueBadSectorImpactReady(v0)
            }
            RecoveryEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => Self::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            },
            RecoveryEvent::UnallocatedKeywordSearchReady(v0) => {
                Self::UnallocatedKeywordSearchReady(v0)
            }
            RecoveryEvent::SnapperDiffReady(v0) => Self::SnapperDiffReady(v0),
            RecoveryEvent::SnapperRollbackCompleted(v0) => Self::SnapperRollbackCompleted(v0),
            RecoveryEvent::ExternalCarvingRulesReloaded { count } => {
                Self::ExternalCarvingRulesReloaded { count }
            }
            RecoveryEvent::EmergencyEvacuationPlanReady(v0) => {
                Self::EmergencyEvacuationPlanReady(v0)
            }
            RecoveryEvent::EmergencyEvacuationCompleted(v0) => {
                Self::EmergencyEvacuationCompleted(v0)
            }
            RecoveryEvent::AcrVideoStitchCompleted(v0) => Self::AcrVideoStitchCompleted(v0),
            RecoveryEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => Self::VirtualRaidReady {
                session_id,
                inspection,
            },
            RecoveryEvent::NsrlKnownGoodFiltered(v0) => Self::NsrlKnownGoodFiltered(v0),
            RecoveryEvent::PreMutationSnapshotRolledBack(v0) => {
                Self::PreMutationSnapshotRolledBack(v0)
            }
            RecoveryEvent::SnapshotHistoryReady(v0) => Self::SnapshotHistoryReady(v0),
            RecoveryEvent::UnifiedSnapshotDiffReady(v0) => Self::UnifiedSnapshotDiffReady(v0),
            RecoveryEvent::VaultThinningPreviewReady(v0) => Self::VaultThinningPreviewReady(v0),
        }
    }
}

impl TryFrom<CoreEvent> for RecoveryEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => Ok(Self::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            }),
            CoreEvent::TrashEmptied(v0) => Ok(Self::TrashEmptied(v0)),
            CoreEvent::SnapshotsReady(v0) => Ok(Self::SnapshotsReady(v0)),
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => Ok(Self::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            }),
            CoreEvent::RecoveryDrivesReady(v0) => Ok(Self::RecoveryDrivesReady(v0)),
            CoreEvent::DriveInspectionReady(v0) => Ok(Self::DriveInspectionReady(v0)),
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => Ok(Self::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            }),
            CoreEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => Ok(Self::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            }),
            CoreEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => Ok(Self::RecoveryScanProgress {
                session_id,
                progress,
            }),
            CoreEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => Ok(Self::RecoveryCandidateFound {
                session_id,
                candidate,
            }),
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            } => Ok(Self::RecoveryScanCompleted {
                session_id,
                summary,
                virtual_tree,
            }),
            CoreEvent::DiskImageProgress(v0) => Ok(Self::DiskImageProgress(v0)),
            CoreEvent::DiskImageCompleted(v0) => Ok(Self::DiskImageCompleted(v0)),
            CoreEvent::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            } => Ok(Self::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            }),
            CoreEvent::RecoveryExportCompleted(v0) => Ok(Self::RecoveryExportCompleted(v0)),
            CoreEvent::RecoverySessionsReady(v0) => Ok(Self::RecoverySessionsReady(v0)),
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => Ok(Self::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            }),
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => Ok(Self::RecoverySessionDeleted {
                session_id,
                deleted,
            }),
            CoreEvent::DdrescueProgress(v0) => Ok(Self::DdrescueProgress(v0)),
            CoreEvent::DdrescueCompleted(v0) => Ok(Self::DdrescueCompleted(v0)),
            CoreEvent::LostPartitionsReady(v0) => Ok(Self::LostPartitionsReady(v0)),
            CoreEvent::VaultProtected(v0) => Ok(Self::VaultProtected(v0)),
            CoreEvent::VaultEntriesReady(v0) => Ok(Self::VaultEntriesReady(v0)),
            CoreEvent::VaultRestored(v0) => Ok(Self::VaultRestored(v0)),
            CoreEvent::VaultPruned(v0) => Ok(Self::VaultPruned(v0)),
            CoreEvent::Mp4RepairCompleted(v0) => Ok(Self::Mp4RepairCompleted(v0)),
            CoreEvent::QuarantineUpdated(v0) => Ok(Self::QuarantineUpdated(v0)),
            CoreEvent::QuarantineEntriesReady(v0) => Ok(Self::QuarantineEntriesReady(v0)),
            CoreEvent::QuarantineRestored(v0) => Ok(Self::QuarantineRestored(v0)),
            CoreEvent::QuarantinePurged { entry_id } => Ok(Self::QuarantinePurged { entry_id }),
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => {
                Ok(Self::EncryptedVolumeUnlocked { session_id, info })
            }
            CoreEvent::UnlockedVolumeClosed { session_id } => {
                Ok(Self::UnlockedVolumeClosed { session_id })
            }
            CoreEvent::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            } => Ok(Self::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            }),
            CoreEvent::DdrescueFillModeCompleted(v0) => Ok(Self::DdrescueFillModeCompleted(v0)),
            CoreEvent::DdrescueBadSectorImpactReady(v0) => {
                Ok(Self::DdrescueBadSectorImpactReady(v0))
            }
            CoreEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => Ok(Self::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            }),
            CoreEvent::UnallocatedKeywordSearchReady(v0) => {
                Ok(Self::UnallocatedKeywordSearchReady(v0))
            }
            CoreEvent::SnapperDiffReady(v0) => Ok(Self::SnapperDiffReady(v0)),
            CoreEvent::SnapperRollbackCompleted(v0) => Ok(Self::SnapperRollbackCompleted(v0)),
            CoreEvent::ExternalCarvingRulesReloaded { count } => {
                Ok(Self::ExternalCarvingRulesReloaded { count })
            }
            CoreEvent::EmergencyEvacuationPlanReady(v0) => {
                Ok(Self::EmergencyEvacuationPlanReady(v0))
            }
            CoreEvent::EmergencyEvacuationCompleted(v0) => {
                Ok(Self::EmergencyEvacuationCompleted(v0))
            }
            CoreEvent::AcrVideoStitchCompleted(v0) => Ok(Self::AcrVideoStitchCompleted(v0)),
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => Ok(Self::VirtualRaidReady {
                session_id,
                inspection,
            }),
            CoreEvent::NsrlKnownGoodFiltered(v0) => Ok(Self::NsrlKnownGoodFiltered(v0)),
            CoreEvent::PreMutationSnapshotRolledBack(v0) => {
                Ok(Self::PreMutationSnapshotRolledBack(v0))
            }
            CoreEvent::SnapshotHistoryReady(v0) => Ok(Self::SnapshotHistoryReady(v0)),
            CoreEvent::UnifiedSnapshotDiffReady(v0) => Ok(Self::UnifiedSnapshotDiffReady(v0)),
            CoreEvent::VaultThinningPreviewReady(v0) => Ok(Self::VaultThinningPreviewReady(v0)),
            other => Err(other),
        }
    }
}
