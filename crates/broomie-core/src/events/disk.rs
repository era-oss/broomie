//! Disk domain commands, events, and DTOs.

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

use super::{CoreCommand, CoreEvent, DevInfraInventory, WslVhdxCompactReport};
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

/// Hardware-aware GGUF model VRAM/Unified Memory fit & redundant-quantization assessment report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelsVramReport {
    pub budget: HostMemoryBudget,
    pub assessments: Vec<GgufVramAssessment>,
    pub redundant_groups: Vec<RedundantQuantGroup>,
}

/// Disk-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum DiskCommand {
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
    ExportDiskSnapshotNcdu2 {
        root: PathBuf,
        out_path: PathBuf,
    },
    InspectBrowserDomainStorage,
    ListBrowserExtensions,
    ScanAiModels,
    ScanGitHygiene {
        roots: Vec<PathBuf>,
    },
    OptimizeGitRepos {
        targets: Vec<broomie_cleaners::GitRepoOptimizeRequest>,
        dry_run: bool,
    },
    ScanDevInfra,
    InspectFileMetadata {
        path: PathBuf,
    },
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    ScanOsTraces,
    ProbeVolumeSanitization {
        path: PathBuf,
    },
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
    InspectPackageDiskOwnership {
        root: PathBuf,
        max_files: usize,
    },
    LoadMediaThumbnail {
        path: PathBuf,
        max_dim: u32,
    },
    InspectBtrfsCompsize {
        path: PathBuf,
    },
    RunCustomDiskHook {
        hook_id: String,
        command_template: String,
        target_path: PathBuf,
    },
    CompactWslVhdx {
        prune_docker: bool,
        distros: Vec<String>,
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
    AssessAiModelsVramFit,
    AssessAiModelsVramFitWithOptions {
        options: VramCalculationOptions,
        #[serde(default)]
        model_path: Option<PathBuf>,
    },
    DedupeAiModelWeights {
        #[serde(default)]
        clusters: Option<Vec<AiModelDuplicateCluster>>,
        dry_run: bool,
    },
}

impl From<DiskCommand> for CoreCommand {
    fn from(cmd: DiskCommand) -> Self {
        match cmd {
            DiskCommand::ScanDisk { root, max_depth } => Self::ScanDisk { root, max_depth },
            DiskCommand::ListHiddenSpaceInsights => Self::ListHiddenSpaceInsights,
            DiskCommand::RunHiddenSpaceInsightCleanup { insight_id, action } => {
                Self::RunHiddenSpaceInsightCleanup { insight_id, action }
            }
            DiskCommand::FindLargeOld { root, filter } => Self::FindLargeOld { root, filter },
            DiskCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => Self::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            },
            DiskCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => Self::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            },
            DiskCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => Self::ScanBrokenFiles {
                root,
                check_bad_extensions,
            },
            DiskCommand::ScanHygiene { root } => Self::ScanHygiene { root },
            DiskCommand::ScanCloudStorage => Self::ScanCloudStorage,
            DiskCommand::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            } => Self::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            },
            DiskCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            } => Self::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            },
            DiskCommand::ListDiskSnapshots { root, limit } => {
                Self::ListDiskSnapshots { root, limit }
            }
            DiskCommand::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            } => Self::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            },
            DiskCommand::DeleteDiskSnapshot { id } => Self::DeleteDiskSnapshot { id },
            DiskCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            } => Self::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            },
            DiskCommand::ExportDiskSnapshotNcdu2 { root, out_path } => {
                Self::ExportDiskSnapshotNcdu2 { root, out_path }
            }
            DiskCommand::InspectBrowserDomainStorage => Self::InspectBrowserDomainStorage,
            DiskCommand::ListBrowserExtensions => Self::ListBrowserExtensions,
            DiskCommand::ScanAiModels => Self::ScanAiModels,
            DiskCommand::ScanGitHygiene { roots } => Self::ScanGitHygiene { roots },
            DiskCommand::OptimizeGitRepos { targets, dry_run } => {
                Self::OptimizeGitRepos { targets, dry_run }
            }
            DiskCommand::ScanDevInfra => Self::ScanDevInfra,
            DiskCommand::InspectFileMetadata { path } => Self::InspectFileMetadata { path },
            DiskCommand::ScrubFileMetadata { paths, dry_run } => {
                Self::ScrubFileMetadata { paths, dry_run }
            }
            DiskCommand::ScanOsTraces => Self::ScanOsTraces,
            DiskCommand::ProbeVolumeSanitization { path } => Self::ProbeVolumeSanitization { path },
            DiskCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            } => Self::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            },
            DiskCommand::InspectCollectorBasketRisks { items } => {
                Self::InspectCollectorBasketRisks { items }
            }
            DiskCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            } => Self::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            },
            DiskCommand::InspectPackageDiskOwnership { root, max_files } => {
                Self::InspectPackageDiskOwnership { root, max_files }
            }
            DiskCommand::LoadMediaThumbnail { path, max_dim } => {
                Self::LoadMediaThumbnail { path, max_dim }
            }
            DiskCommand::InspectBtrfsCompsize { path } => Self::InspectBtrfsCompsize { path },
            DiskCommand::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            } => Self::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            },
            DiskCommand::CompactWslVhdx {
                prune_docker,
                distros,
            } => Self::CompactWslVhdx {
                prune_docker,
                distros,
            },
            DiskCommand::ScanFilenameSanitize { root } => Self::ScanFilenameSanitize { root },
            DiskCommand::ApplyFilenameSanitize { report, dry_run } => {
                Self::ApplyFilenameSanitize { report, dry_run }
            }
            DiskCommand::ScanCorruptedVideosAndElf {
                root,
                min_elf_bytes,
            } => Self::ScanCorruptedVideosAndElf {
                root,
                min_elf_bytes,
            },
            DiskCommand::WipeFreeSpace { options } => Self::WipeFreeSpace { options },
            DiskCommand::ScanPupThreats { custom_roots } => Self::ScanPupThreats { custom_roots },
            DiskCommand::AssessAiModelsVramFit => Self::AssessAiModelsVramFit,
            DiskCommand::AssessAiModelsVramFitWithOptions {
                options,
                model_path,
            } => Self::AssessAiModelsVramFitWithOptions {
                options,
                model_path,
            },
            DiskCommand::DedupeAiModelWeights { clusters, dry_run } => {
                Self::DedupeAiModelWeights { clusters, dry_run }
            }
        }
    }
}

impl TryFrom<CoreCommand> for DiskCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::ScanDisk { root, max_depth } => Ok(Self::ScanDisk { root, max_depth }),
            CoreCommand::ListHiddenSpaceInsights => Ok(Self::ListHiddenSpaceInsights),
            CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action } => {
                Ok(Self::RunHiddenSpaceInsightCleanup { insight_id, action })
            }
            CoreCommand::FindLargeOld { root, filter } => Ok(Self::FindLargeOld { root, filter }),
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => Ok(Self::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            }),
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => Ok(Self::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            }),
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => Ok(Self::ScanBrokenFiles {
                root,
                check_bad_extensions,
            }),
            CoreCommand::ScanHygiene { root } => Ok(Self::ScanHygiene { root }),
            CoreCommand::ScanCloudStorage => Ok(Self::ScanCloudStorage),
            CoreCommand::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            } => Ok(Self::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            }),
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            } => Ok(Self::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            }),
            CoreCommand::ListDiskSnapshots { root, limit } => {
                Ok(Self::ListDiskSnapshots { root, limit })
            }
            CoreCommand::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            } => Ok(Self::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            }),
            CoreCommand::DeleteDiskSnapshot { id } => Ok(Self::DeleteDiskSnapshot { id }),
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            } => Ok(Self::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            }),
            CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path } => {
                Ok(Self::ExportDiskSnapshotNcdu2 { root, out_path })
            }
            CoreCommand::InspectBrowserDomainStorage => Ok(Self::InspectBrowserDomainStorage),
            CoreCommand::ListBrowserExtensions => Ok(Self::ListBrowserExtensions),
            CoreCommand::ScanAiModels => Ok(Self::ScanAiModels),
            CoreCommand::ScanGitHygiene { roots } => Ok(Self::ScanGitHygiene { roots }),
            CoreCommand::OptimizeGitRepos { targets, dry_run } => {
                Ok(Self::OptimizeGitRepos { targets, dry_run })
            }
            CoreCommand::ScanDevInfra => Ok(Self::ScanDevInfra),
            CoreCommand::InspectFileMetadata { path } => Ok(Self::InspectFileMetadata { path }),
            CoreCommand::ScrubFileMetadata { paths, dry_run } => {
                Ok(Self::ScrubFileMetadata { paths, dry_run })
            }
            CoreCommand::ScanOsTraces => Ok(Self::ScanOsTraces),
            CoreCommand::ProbeVolumeSanitization { path } => {
                Ok(Self::ProbeVolumeSanitization { path })
            }
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            } => Ok(Self::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            }),
            CoreCommand::InspectCollectorBasketRisks { items } => {
                Ok(Self::InspectCollectorBasketRisks { items })
            }
            CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            } => Ok(Self::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            }),
            CoreCommand::InspectPackageDiskOwnership { root, max_files } => {
                Ok(Self::InspectPackageDiskOwnership { root, max_files })
            }
            CoreCommand::LoadMediaThumbnail { path, max_dim } => {
                Ok(Self::LoadMediaThumbnail { path, max_dim })
            }
            CoreCommand::InspectBtrfsCompsize { path } => Ok(Self::InspectBtrfsCompsize { path }),
            CoreCommand::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            } => Ok(Self::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            }),
            CoreCommand::CompactWslVhdx {
                prune_docker,
                distros,
            } => Ok(Self::CompactWslVhdx {
                prune_docker,
                distros,
            }),
            CoreCommand::ScanFilenameSanitize { root } => Ok(Self::ScanFilenameSanitize { root }),
            CoreCommand::ApplyFilenameSanitize { report, dry_run } => {
                Ok(Self::ApplyFilenameSanitize { report, dry_run })
            }
            CoreCommand::ScanCorruptedVideosAndElf {
                root,
                min_elf_bytes,
            } => Ok(Self::ScanCorruptedVideosAndElf {
                root,
                min_elf_bytes,
            }),
            CoreCommand::WipeFreeSpace { options } => Ok(Self::WipeFreeSpace { options }),
            CoreCommand::ScanPupThreats { custom_roots } => {
                Ok(Self::ScanPupThreats { custom_roots })
            }
            CoreCommand::AssessAiModelsVramFit => Ok(Self::AssessAiModelsVramFit),
            CoreCommand::AssessAiModelsVramFitWithOptions {
                options,
                model_path,
            } => Ok(Self::AssessAiModelsVramFitWithOptions {
                options,
                model_path,
            }),
            CoreCommand::DedupeAiModelWeights { clusters, dry_run } => {
                Ok(Self::DedupeAiModelWeights { clusters, dry_run })
            }
            other => Err(other),
        }
    }
}

/// Disk-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum DiskEvent {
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
    BrowserDomainStorageReady(Vec<DomainStorageEntry>),
    BrowserExtensionsReady(Vec<BrowserExtensionInfo>),
    AiModelsReady(Box<broomie_cleaners::AiModelInventory>),
    GitHygieneReady(Box<broomie_cleaners::GitHygieneReport>),
    GitReposOptimized(broomie_cleaners::GitOptimizeSummary),
    DevInfraReady(Box<DevInfraInventory>),
    FileMetadataReady(Box<broomie_cleaners::privacy::FileMetadataReport>),
    MetadataScrubCompleted(Vec<broomie_cleaners::privacy::MetadataScrubResult>),
    OsTracesReady(Vec<broomie_cleaners::privacy::OsTraceEntry>),
    VolumeSanitizationReady(broomie_platform::VolumeSanitizationProfile),
    VolumeSpaceBreakdownReady(Box<VolumeSpaceBreakdown>),
    CollectorBasketRisksReady(Vec<crate::safety::BasketItemRiskReport>),
    PackageOwnershipReady(Box<broomie_analyzer::PackageOwnershipReport>),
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
    FilenameSanitizeReady(Box<FilenameSanitizeReport>),
    FilenameSanitizeApplied(Box<FilenameSanitizeApplyResult>),
    MediaElfHygieneReady(Box<MediaElfHygieneReport>),
    WipeFreeSpaceCompleted(Box<WipeFreeSpaceReport>),
    PupScanReady(Box<PupScanReport>),
    AiModelsVramAssessed(Box<AiModelsVramReport>),
    AiModelWeightsDeduped(Box<AiModelReflinkDedupeReport>),
}

impl From<DiskEvent> for CoreEvent {
    fn from(ev: DiskEvent) -> Self {
        match ev {
            DiskEvent::DiskTreeReady(v0) => Self::DiskTreeReady(v0),
            DiskEvent::HiddenSpaceInsightsReady(v0) => Self::HiddenSpaceInsightsReady(v0),
            DiskEvent::HiddenSpaceInsightCleaned(v0) => Self::HiddenSpaceInsightCleaned(v0),
            DiskEvent::LargeOldReady(v0) => Self::LargeOldReady(v0),
            DiskEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => Self::DuplicatesReady {
                duplicates,
                hygiene,
            },
            DiskEvent::MediaDuplicatesReady(v0) => Self::MediaDuplicatesReady(v0),
            DiskEvent::BrokenFilesReady(v0) => Self::BrokenFilesReady(v0),
            DiskEvent::HygieneReady(v0) => Self::HygieneReady(v0),
            DiskEvent::CloudStorageReady(v0) => Self::CloudStorageReady(v0),
            DiskEvent::ZeroLossDedupeCompleted(v0) => Self::ZeroLossDedupeCompleted(v0),
            DiskEvent::DiskSnapshotSaved(v0) => Self::DiskSnapshotSaved(v0),
            DiskEvent::DiskSnapshotsReady(v0) => Self::DiskSnapshotsReady(v0),
            DiskEvent::DiskSnapshotDiffReady(v0) => Self::DiskSnapshotDiffReady(v0),
            DiskEvent::DiskSnapshotDeleted { id, deleted } => {
                Self::DiskSnapshotDeleted { id, deleted }
            }
            DiskEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            } => Self::DiskSnapshotExported {
                out_path,
                bytes_written,
            },
            DiskEvent::BrowserDomainStorageReady(v0) => Self::BrowserDomainStorageReady(v0),
            DiskEvent::BrowserExtensionsReady(v0) => Self::BrowserExtensionsReady(v0),
            DiskEvent::AiModelsReady(v0) => Self::AiModelsReady(v0),
            DiskEvent::GitHygieneReady(v0) => Self::GitHygieneReady(v0),
            DiskEvent::GitReposOptimized(v0) => Self::GitReposOptimized(v0),
            DiskEvent::DevInfraReady(v0) => Self::DevInfraReady(v0),
            DiskEvent::FileMetadataReady(v0) => Self::FileMetadataReady(v0),
            DiskEvent::MetadataScrubCompleted(v0) => Self::MetadataScrubCompleted(v0),
            DiskEvent::OsTracesReady(v0) => Self::OsTracesReady(v0),
            DiskEvent::VolumeSanitizationReady(v0) => Self::VolumeSanitizationReady(v0),
            DiskEvent::VolumeSpaceBreakdownReady(v0) => Self::VolumeSpaceBreakdownReady(v0),
            DiskEvent::CollectorBasketRisksReady(v0) => Self::CollectorBasketRisksReady(v0),
            DiskEvent::PackageOwnershipReady(v0) => Self::PackageOwnershipReady(v0),
            DiskEvent::DiskTreeExtrasReady(v0) => Self::DiskTreeExtrasReady(v0),
            DiskEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            } => Self::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            },
            DiskEvent::MediaThumbnailReady { path, png_bytes } => {
                Self::MediaThumbnailReady { path, png_bytes }
            }
            DiskEvent::WslVhdxCompacted(v0) => Self::WslVhdxCompacted(v0),
            DiskEvent::BtrfsCompsizeReady(v0) => Self::BtrfsCompsizeReady(v0),
            DiskEvent::FilenameSanitizeReady(v0) => Self::FilenameSanitizeReady(v0),
            DiskEvent::FilenameSanitizeApplied(v0) => Self::FilenameSanitizeApplied(v0),
            DiskEvent::MediaElfHygieneReady(v0) => Self::MediaElfHygieneReady(v0),
            DiskEvent::WipeFreeSpaceCompleted(v0) => Self::WipeFreeSpaceCompleted(v0),
            DiskEvent::PupScanReady(v0) => Self::PupScanReady(v0),
            DiskEvent::AiModelsVramAssessed(v0) => Self::AiModelsVramAssessed(v0),
            DiskEvent::AiModelWeightsDeduped(v0) => Self::AiModelWeightsDeduped(v0),
        }
    }
}

impl TryFrom<CoreEvent> for DiskEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::DiskTreeReady(v0) => Ok(Self::DiskTreeReady(v0)),
            CoreEvent::HiddenSpaceInsightsReady(v0) => Ok(Self::HiddenSpaceInsightsReady(v0)),
            CoreEvent::HiddenSpaceInsightCleaned(v0) => Ok(Self::HiddenSpaceInsightCleaned(v0)),
            CoreEvent::LargeOldReady(v0) => Ok(Self::LargeOldReady(v0)),
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => Ok(Self::DuplicatesReady {
                duplicates,
                hygiene,
            }),
            CoreEvent::MediaDuplicatesReady(v0) => Ok(Self::MediaDuplicatesReady(v0)),
            CoreEvent::BrokenFilesReady(v0) => Ok(Self::BrokenFilesReady(v0)),
            CoreEvent::HygieneReady(v0) => Ok(Self::HygieneReady(v0)),
            CoreEvent::CloudStorageReady(v0) => Ok(Self::CloudStorageReady(v0)),
            CoreEvent::ZeroLossDedupeCompleted(v0) => Ok(Self::ZeroLossDedupeCompleted(v0)),
            CoreEvent::DiskSnapshotSaved(v0) => Ok(Self::DiskSnapshotSaved(v0)),
            CoreEvent::DiskSnapshotsReady(v0) => Ok(Self::DiskSnapshotsReady(v0)),
            CoreEvent::DiskSnapshotDiffReady(v0) => Ok(Self::DiskSnapshotDiffReady(v0)),
            CoreEvent::DiskSnapshotDeleted { id, deleted } => {
                Ok(Self::DiskSnapshotDeleted { id, deleted })
            }
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            } => Ok(Self::DiskSnapshotExported {
                out_path,
                bytes_written,
            }),
            CoreEvent::BrowserDomainStorageReady(v0) => Ok(Self::BrowserDomainStorageReady(v0)),
            CoreEvent::BrowserExtensionsReady(v0) => Ok(Self::BrowserExtensionsReady(v0)),
            CoreEvent::AiModelsReady(v0) => Ok(Self::AiModelsReady(v0)),
            CoreEvent::GitHygieneReady(v0) => Ok(Self::GitHygieneReady(v0)),
            CoreEvent::GitReposOptimized(v0) => Ok(Self::GitReposOptimized(v0)),
            CoreEvent::DevInfraReady(v0) => Ok(Self::DevInfraReady(v0)),
            CoreEvent::FileMetadataReady(v0) => Ok(Self::FileMetadataReady(v0)),
            CoreEvent::MetadataScrubCompleted(v0) => Ok(Self::MetadataScrubCompleted(v0)),
            CoreEvent::OsTracesReady(v0) => Ok(Self::OsTracesReady(v0)),
            CoreEvent::VolumeSanitizationReady(v0) => Ok(Self::VolumeSanitizationReady(v0)),
            CoreEvent::VolumeSpaceBreakdownReady(v0) => Ok(Self::VolumeSpaceBreakdownReady(v0)),
            CoreEvent::CollectorBasketRisksReady(v0) => Ok(Self::CollectorBasketRisksReady(v0)),
            CoreEvent::PackageOwnershipReady(v0) => Ok(Self::PackageOwnershipReady(v0)),
            CoreEvent::DiskTreeExtrasReady(v0) => Ok(Self::DiskTreeExtrasReady(v0)),
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            } => Ok(Self::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            }),
            CoreEvent::MediaThumbnailReady { path, png_bytes } => {
                Ok(Self::MediaThumbnailReady { path, png_bytes })
            }
            CoreEvent::WslVhdxCompacted(v0) => Ok(Self::WslVhdxCompacted(v0)),
            CoreEvent::BtrfsCompsizeReady(v0) => Ok(Self::BtrfsCompsizeReady(v0)),
            CoreEvent::FilenameSanitizeReady(v0) => Ok(Self::FilenameSanitizeReady(v0)),
            CoreEvent::FilenameSanitizeApplied(v0) => Ok(Self::FilenameSanitizeApplied(v0)),
            CoreEvent::MediaElfHygieneReady(v0) => Ok(Self::MediaElfHygieneReady(v0)),
            CoreEvent::WipeFreeSpaceCompleted(v0) => Ok(Self::WipeFreeSpaceCompleted(v0)),
            CoreEvent::PupScanReady(v0) => Ok(Self::PupScanReady(v0)),
            CoreEvent::AiModelsVramAssessed(v0) => Ok(Self::AiModelsVramAssessed(v0)),
            CoreEvent::AiModelWeightsDeduped(v0) => Ok(Self::AiModelWeightsDeduped(v0)),
            other => Err(other),
        }
    }
}
