use std::path::PathBuf;

use broomie_core::analyzer::{
    BasketItem, BatchUninstallItem, DedupeAction, FilenameSanitizeReport,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::ReapAction;
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, FileLockReport, OsKind,
    PrivilegeLevel,
};
use broomie_core::recovery::{
    AcrStitchOptions, DdrescueOptions, EmergencyEvacuationPlan, MdatStrategy,
};
use broomie_core::{
    ActiveCleanBlockersReport, BackendMode, BackgroundJobInfo, BackgroundJobState, CoreCommand,
    DatasetPackKind, DeletionMode, ElevationPreference, HiddenSpaceInsightAction, Language,
    OptimizationAction, OptimizationRecommendation, QuitProcessTarget, UpdateCheckResult,
    UpdatePackage, build_slim_execution_plan,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tui_input::Input;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::{tr, tr_plural_fmt};

use super::*;

/// Active section in the global `[L]` / `F9` `Logs & Jobs` overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogsJobsOverlayTab {
    #[default]
    Logs,
    Jobs,
}

/// Severity level for the transient status banner in the Mini-HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Transient notification banner displayed in the footer Mini-HUD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBanner {
    pub level: StatusLevel,
    pub message: String,
}

/// Confirmed action pending user approval inside [`ConfirmModal`].
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    CleanSelected,
    CleanExplicitItems {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanLargeFiles {
        items: Vec<BasketItem>,
    },
    ApplyWinapp2Import {
        path: PathBuf,
    },
    OptimizeGitRepos {
        targets: Vec<broomie_core::cleaners::GitRepoOptimizeRequest>,
    },
    CompactWslVhdx {
        distros: Vec<String>,
    },
    ApplyFilenameSanitize {
        report: Box<FilenameSanitizeReport>,
    },
    CleanDuplicatesAndHygiene,
    ReapAgent(ReapAction),
    RewindAgentFlightSession {
        session_id: String,
        terminate_agent: bool,
    },
    IsolateMcpFirewallSubtree {
        server_name: String,
        mcp_pid: u32,
    },
    DeduplicateWorktreeReflinks {
        repo_root: Option<PathBuf>,
    },
    ApplySignedCleanupProposal {
        proposal_hash: String,
        uri: String,
        item_count: usize,
    },
    InstallHelperService,
    UninstallHelperService,
    MigrateMcpSecretToKeychain {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    // v0.13.0 confirmations
    QuitBlockingAndRetry {
        failed_operation: String,
        targets: Vec<QuitProcessTarget>,
        lock_report: Box<FileLockReport>,
    },
    SleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
    },
    QuitMonitorProcess {
        pid: u32,
        name: String,
        force: bool,
    },
    RunBatchSilentUninstall {
        items: Vec<BatchUninstallItem>,
        dry_run: bool,
    },
    WipeFreeSpace {
        target_dir: PathBuf,
        max_bytes: Option<u64>,
        zero_fill: bool,
    },
    RestoreQuarantinedFile {
        entry_id: String,
        original_path: PathBuf,
    },
    PurgeQuarantinedFile {
        entry_id: String,
    },
    QuarantineFile {
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
    },
    UninstallApp {
        identifier: String,
        remnants_only: bool,
    },
    ApplyOptimization(Box<OptimizationRecommendation>),
    ApplySmartCareSafe,
    UpdateAvailablePrompt,
    ApplyUpdate,
    ForceApplyUpdate,
    RecoveryUndoSession {
        session_id: String,
        item_ids: Vec<String>,
    },
    RecoveryEmptyTrash,
    RecoveryRestoreTrash {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
    },
    RecoveryRestoreSnapshot {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
    },
    RecoveryExport {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
    },
    RecoveryDeleteSession {
        session_id: String,
    },
    RecoveryCreateImage {
        source_path: PathBuf,
        dest_img_path: PathBuf,
    },
    RecoveryOverrideFailingDrive {
        source_path: PathBuf,
    },
    DeduplicateZeroLoss {
        keep: PathBuf,
        targets: Vec<PathBuf>,
        action: DedupeAction,
    },
    CleanFactoryResetItems {
        app_name: String,
        items: Vec<CleanItem>,
    },
    CleanForcedUninstallItems {
        target: PathBuf,
        items: Vec<CleanItem>,
    },
    CleanSentinelLeftovers {
        event_id: i64,
        items: Vec<CleanItem>,
    },
    DedupeAiModelsReflink {
        keep: PathBuf,
        targets: Vec<PathBuf>,
    },
    CleanAiOrphans {
        items: Vec<CleanItem>,
    },
    CleanAgentStorage {
        items: Vec<CleanItem>,
    },
    CleanGitWorktrees {
        items: Vec<CleanItem>,
    },
    CleanOsTraces {
        items: Vec<CleanItem>,
    },
    FixSshKeyPermissions {
        path: PathBuf,
    },
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
    },
    CleanCollectorBasket {
        items: Vec<BasketItem>,
    },
    CleanHiddenSpaceInsight {
        insight_id: String,
        action: HiddenSpaceInsightAction,
    },
    ApplyUniversalUpgrade,
    CreateDdrescueImage {
        source_path: PathBuf,
        image_path: PathBuf,
        mapfile_path: PathBuf,
        options: DdrescueOptions,
    },
    DeleteInstallTrace {
        id: String,
        app_name: String,
    },
    CleanInstallTraceItems {
        trace_id: String,
        app_name: String,
        items: Vec<CleanItem>,
    },
    RestoreVaultEntry {
        entry_id: String,
        original_path: PathBuf,
    },
    PruneVaultExpired,
    RepairMp4WithReference {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
    },
    DeleteDiskSnapshot {
        id: String,
    },
    CleanBrokenAndBadExtensions {
        items: Vec<CleanItem>,
    },
    CleanExternalVolume {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanOrphanedAppData {
        items: Vec<CleanItem>,
    },
    RunHygieneProfile {
        profile_name: String,
        dry_run: bool,
    },
    SetTouchId {
        enabled: bool,
        dry_run: bool,
    },
    SlimUniversalApps {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    ShutdownDaemon {
        graceful: bool,
    },
    // v0.14.0 gated actions
    RollbackSnapperSnapshot {
        config_name: String,
        snapshot_id: u64,
        dry_run: bool,
    },
    ExecuteEmergencyEvacuation {
        plan: Box<EmergencyEvacuationPlan>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
        include_disk_image_fallback: bool,
        dry_run: bool,
    },
    ApplyRemoteUpgrade {
        hosts: Vec<String>,
        pre_hook: Option<String>,
        post_hook: Option<String>,
        dry_run: bool,
    },
    ApplyDdrescueFillMode {
        image_path: PathBuf,
        mapfile_path: PathBuf,
        marker: String,
        dry_run: bool,
    },
    RepairMp4Streaming {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
        strategy: MdatStrategy,
        dry_run: bool,
    },
    StitchCameraVideoAcr {
        source_path: PathBuf,
        output_dir: PathBuf,
        options: AcrStitchOptions,
        unlocked_session_id: Option<String>,
    },
}

fn clean_items_eq(a: &[CleanItem], b: &[CleanItem]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.id == y.id && x.path == y.path && x.size_bytes == y.size_bytes)
}

impl PartialEq for ConfirmAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::CleanSelected, Self::CleanSelected)
            | (Self::CleanDuplicatesAndHygiene, Self::CleanDuplicatesAndHygiene)
            | (Self::ApplySmartCareSafe, Self::ApplySmartCareSafe)
            | (Self::UpdateAvailablePrompt, Self::UpdateAvailablePrompt)
            | (Self::ApplyUpdate, Self::ApplyUpdate)
            | (Self::ForceApplyUpdate, Self::ForceApplyUpdate)
            | (Self::RecoveryEmptyTrash, Self::RecoveryEmptyTrash) => true,
            (Self::CleanLargeFiles { items: ia }, Self::CleanLargeFiles { items: ib }) => ia == ib,
            (Self::ApplyWinapp2Import { path: pa }, Self::ApplyWinapp2Import { path: pb }) => {
                pa == pb
            }
            (Self::OptimizeGitRepos { targets: ta }, Self::OptimizeGitRepos { targets: tb }) => {
                ta.len() == tb.len()
                    && ta
                        .iter()
                        .zip(tb.iter())
                        .all(|(a, b)| a.repo_root == b.repo_root)
            }
            (Self::CompactWslVhdx { distros: da }, Self::CompactWslVhdx { distros: db }) => {
                da == db
            }
            (
                Self::ApplyFilenameSanitize { report: ra },
                Self::ApplyFilenameSanitize { report: rb },
            ) => ra.candidates.len() == rb.candidates.len(),
            (Self::ReapAgent(a), Self::ReapAgent(b)) => a == b,
            (
                Self::UninstallApp {
                    identifier: ia,
                    remnants_only: ra,
                },
                Self::UninstallApp {
                    identifier: ib,
                    remnants_only: rb,
                },
            ) => ia == ib && ra == rb,
            (Self::ApplyOptimization(a), Self::ApplyOptimization(b)) => a == b,
            (
                Self::RecoveryUndoSession {
                    session_id: sa,
                    item_ids: ia,
                },
                Self::RecoveryUndoSession {
                    session_id: sb,
                    item_ids: ib,
                },
            ) => sa == sb && ia == ib,
            (
                Self::RecoveryRestoreTrash {
                    item_ids: ia,
                    dest_dir: da,
                },
                Self::RecoveryRestoreTrash {
                    item_ids: ib,
                    dest_dir: db,
                },
            ) => ia == ib && da == db,
            (
                Self::RecoveryRestoreSnapshot {
                    snapshot_id: sa,
                    rel_paths: ra,
                    dest_dir: da,
                },
                Self::RecoveryRestoreSnapshot {
                    snapshot_id: sb,
                    rel_paths: rb,
                    dest_dir: db,
                },
            ) => sa == sb && ra == rb && da == db,
            (
                Self::RecoveryExport {
                    session_id: sa,
                    candidate_ids: ca,
                    dest_dir: da,
                    allow_unknown_destination: ua,
                },
                Self::RecoveryExport {
                    session_id: sb,
                    candidate_ids: cb,
                    dest_dir: db,
                    allow_unknown_destination: ub,
                },
            ) => sa == sb && ca == cb && da == db && ua == ub,
            (
                Self::RecoveryDeleteSession { session_id: a },
                Self::RecoveryDeleteSession { session_id: b },
            ) => a == b,
            (
                Self::RecoveryCreateImage {
                    source_path: sa,
                    dest_img_path: da,
                },
                Self::RecoveryCreateImage {
                    source_path: sb,
                    dest_img_path: db,
                },
            ) => sa == sb && da == db,
            (
                Self::RecoveryOverrideFailingDrive { source_path: a },
                Self::RecoveryOverrideFailingDrive { source_path: b },
            ) => a == b,
            (
                Self::DeduplicateZeroLoss {
                    keep: ka,
                    targets: ta,
                    action: aa,
                },
                Self::DeduplicateZeroLoss {
                    keep: kb,
                    targets: tb,
                    action: ab,
                },
            ) => ka == kb && ta == tb && aa == ab,
            (
                Self::CleanFactoryResetItems {
                    app_name: na,
                    items: ia,
                },
                Self::CleanFactoryResetItems {
                    app_name: nb,
                    items: ib,
                },
            ) => na == nb && clean_items_eq(ia, ib),
            (
                Self::CleanForcedUninstallItems {
                    target: ta,
                    items: ia,
                },
                Self::CleanForcedUninstallItems {
                    target: tb,
                    items: ib,
                },
            ) => ta == tb && clean_items_eq(ia, ib),
            (
                Self::CleanSentinelLeftovers {
                    event_id: ea,
                    items: ia,
                },
                Self::CleanSentinelLeftovers {
                    event_id: eb,
                    items: ib,
                },
            ) => ea == eb && clean_items_eq(ia, ib),
            (
                Self::DedupeAiModelsReflink {
                    keep: ka,
                    targets: ta,
                },
                Self::DedupeAiModelsReflink {
                    keep: kb,
                    targets: tb,
                },
            ) => ka == kb && ta == tb,
            (Self::CleanAiOrphans { items: ia }, Self::CleanAiOrphans { items: ib })
            | (Self::CleanAgentStorage { items: ia }, Self::CleanAgentStorage { items: ib })
            | (Self::CleanGitWorktrees { items: ia }, Self::CleanGitWorktrees { items: ib })
            | (Self::CleanOsTraces { items: ia }, Self::CleanOsTraces { items: ib }) => {
                clean_items_eq(ia, ib)
            }
            (Self::FixSshKeyPermissions { path: pa }, Self::FixSshKeyPermissions { path: pb }) => {
                pa == pb
            }
            (Self::ScrubFileMetadata { paths: pa }, Self::ScrubFileMetadata { paths: pb }) => {
                pa == pb
            }
            (
                Self::CleanCollectorBasket { items: ia },
                Self::CleanCollectorBasket { items: ib },
            ) => ia == ib,
            (Self::ApplyUniversalUpgrade, Self::ApplyUniversalUpgrade) => true,
            (
                Self::CreateDdrescueImage {
                    source_path: sa,
                    image_path: ia,
                    mapfile_path: ma,
                    options: oa,
                },
                Self::CreateDdrescueImage {
                    source_path: sb,
                    image_path: ib,
                    mapfile_path: mb,
                    options: ob,
                },
            ) => sa == sb && ia == ib && ma == mb && oa == ob,
            (
                Self::DeleteInstallTrace {
                    id: ia,
                    app_name: aa,
                },
                Self::DeleteInstallTrace {
                    id: ib,
                    app_name: ab,
                },
            ) => ia == ib && aa == ab,
            (
                Self::CleanInstallTraceItems {
                    trace_id: ta,
                    app_name: aa,
                    items: ia,
                },
                Self::CleanInstallTraceItems {
                    trace_id: tb,
                    app_name: ab,
                    items: ib,
                },
            ) => ta == tb && aa == ab && clean_items_eq(ia, ib),
            (
                Self::RestoreVaultEntry {
                    entry_id: ea,
                    original_path: pa,
                },
                Self::RestoreVaultEntry {
                    entry_id: eb,
                    original_path: pb,
                },
            ) => ea == eb && pa == pb,
            (Self::PruneVaultExpired, Self::PruneVaultExpired) => true,
            (
                Self::RepairMp4WithReference {
                    broken_path: broken_a,
                    reference_path: ref_a,
                    output_path: out_a,
                },
                Self::RepairMp4WithReference {
                    broken_path: broken_b,
                    reference_path: ref_b,
                    output_path: out_b,
                },
            ) => broken_a == broken_b && ref_a == ref_b && out_a == out_b,
            (Self::DeleteDiskSnapshot { id: a }, Self::DeleteDiskSnapshot { id: b }) => a == b,
            (
                Self::CleanBrokenAndBadExtensions { items: a },
                Self::CleanBrokenAndBadExtensions { items: b },
            )
            | (Self::CleanOrphanedAppData { items: a }, Self::CleanOrphanedAppData { items: b }) => {
                clean_items_eq(a, b)
            }
            (
                Self::CleanExternalVolume {
                    items: ia,
                    mode: ma,
                },
                Self::CleanExternalVolume {
                    items: ib,
                    mode: mb,
                },
            ) => ma == mb && clean_items_eq(ia, ib),
            (
                Self::RunHygieneProfile {
                    profile_name: pa,
                    dry_run: da,
                },
                Self::RunHygieneProfile {
                    profile_name: pb,
                    dry_run: db,
                },
            ) => pa == pb && da == db,
            (
                Self::SetTouchId {
                    enabled: ea,
                    dry_run: da,
                },
                Self::SetTouchId {
                    enabled: eb,
                    dry_run: db,
                },
            ) => ea == eb && da == db,
            (
                Self::SlimUniversalApps {
                    paths: pa,
                    dry_run: da,
                },
                Self::SlimUniversalApps {
                    paths: pb,
                    dry_run: db,
                },
            ) => pa == pb && da == db,
            (Self::ShutdownDaemon { graceful: a }, Self::ShutdownDaemon { graceful: b }) => a == b,
            (
                Self::RewindAgentFlightSession {
                    session_id: sa,
                    terminate_agent: ta,
                },
                Self::RewindAgentFlightSession {
                    session_id: sb,
                    terminate_agent: tb,
                },
            ) => sa == sb && ta == tb,
            (
                Self::IsolateMcpFirewallSubtree {
                    server_name: sa,
                    mcp_pid: pa,
                },
                Self::IsolateMcpFirewallSubtree {
                    server_name: sb,
                    mcp_pid: pb,
                },
            ) => sa == sb && pa == pb,
            (
                Self::DeduplicateWorktreeReflinks { repo_root: a },
                Self::DeduplicateWorktreeReflinks { repo_root: b },
            ) => a == b,
            (
                Self::ApplySignedCleanupProposal {
                    proposal_hash: ha,
                    uri: ua,
                    item_count: ca,
                },
                Self::ApplySignedCleanupProposal {
                    proposal_hash: hb,
                    uri: ub,
                    item_count: cb,
                },
            ) => ha == hb && ua == ub && ca == cb,
            (Self::InstallHelperService, Self::InstallHelperService)
            | (Self::UninstallHelperService, Self::UninstallHelperService) => true,
            (
                Self::MigrateMcpSecretToKeychain {
                    config_path: ca,
                    server_name: sa,
                    env_var: ea,
                    dry_run: da,
                },
                Self::MigrateMcpSecretToKeychain {
                    config_path: cb,
                    server_name: sb,
                    env_var: eb,
                    dry_run: db,
                },
            ) => ca == cb && sa == sb && ea == eb && da == db,
            (
                Self::QuitBlockingAndRetry {
                    failed_operation: fa,
                    targets: ta,
                    ..
                },
                Self::QuitBlockingAndRetry {
                    failed_operation: fb,
                    targets: tb,
                    ..
                },
            ) => fa == fb && ta == tb,
            (
                Self::SleepApp {
                    app_id: aa,
                    display_name: da,
                    pids: pa,
                    unit_names: ua,
                },
                Self::SleepApp {
                    app_id: ab,
                    display_name: db,
                    pids: pb,
                    unit_names: ub,
                },
            ) => aa == ab && da == db && pa == pb && ua == ub,
            (
                Self::QuitMonitorProcess {
                    pid: pa,
                    name: na,
                    force: fa,
                },
                Self::QuitMonitorProcess {
                    pid: pb,
                    name: nb,
                    force: fb,
                },
            ) => pa == pb && na == nb && fa == fb,
            (
                Self::RunBatchSilentUninstall {
                    items: ia,
                    dry_run: da,
                },
                Self::RunBatchSilentUninstall {
                    items: ib,
                    dry_run: db,
                },
            ) => ia == ib && da == db,
            (
                Self::WipeFreeSpace {
                    target_dir: ta,
                    max_bytes: ma,
                    zero_fill: za,
                },
                Self::WipeFreeSpace {
                    target_dir: tb,
                    max_bytes: mb,
                    zero_fill: zb,
                },
            ) => ta == tb && ma == mb && za == zb,
            (
                Self::RestoreQuarantinedFile {
                    entry_id: ea,
                    original_path: pa,
                },
                Self::RestoreQuarantinedFile {
                    entry_id: eb,
                    original_path: pb,
                },
            ) => ea == eb && pa == pb,
            (
                Self::PurgeQuarantinedFile { entry_id: ea },
                Self::PurgeQuarantinedFile { entry_id: eb },
            ) => ea == eb,
            (
                Self::QuarantineFile {
                    path: pa,
                    reason: ra,
                    rule_id: ria,
                    severity: sa,
                },
                Self::QuarantineFile {
                    path: pb,
                    reason: rb,
                    rule_id: rib,
                    severity: sb,
                },
            ) => pa == pb && ra == rb && ria == rib && sa == sb,
            (
                Self::RollbackSnapperSnapshot {
                    config_name: ca,
                    snapshot_id: sa,
                    dry_run: da,
                },
                Self::RollbackSnapperSnapshot {
                    config_name: cb,
                    snapshot_id: sb,
                    dry_run: db,
                },
            ) => ca == cb && sa == sb && da == db,
            (
                Self::ExecuteEmergencyEvacuation {
                    plan: pa,
                    dest_dir: da,
                    allow_unknown_destination: ua,
                    include_disk_image_fallback: ia,
                    dry_run: dra,
                },
                Self::ExecuteEmergencyEvacuation {
                    plan: pb,
                    dest_dir: db,
                    allow_unknown_destination: ub,
                    include_disk_image_fallback: ib,
                    dry_run: drb,
                },
            ) => pa == pb && da == db && ua == ub && ia == ib && dra == drb,
            (
                Self::ApplyRemoteUpgrade {
                    hosts: ha,
                    pre_hook: pra,
                    post_hook: poa,
                    dry_run: da,
                },
                Self::ApplyRemoteUpgrade {
                    hosts: hb,
                    pre_hook: prb,
                    post_hook: pob,
                    dry_run: db,
                },
            ) => ha == hb && pra == prb && poa == pob && da == db,
            (
                Self::ApplyDdrescueFillMode {
                    image_path: ia,
                    mapfile_path: ma,
                    marker: mka,
                    dry_run: da,
                },
                Self::ApplyDdrescueFillMode {
                    image_path: ib,
                    mapfile_path: mb,
                    marker: mkb,
                    dry_run: db,
                },
            ) => ia == ib && ma == mb && mka == mkb && da == db,
            (
                Self::RepairMp4Streaming {
                    broken_path: broken_a,
                    reference_path: ra,
                    output_path: oa,
                    strategy: sa,
                    dry_run: da,
                },
                Self::RepairMp4Streaming {
                    broken_path: broken_b,
                    reference_path: rb,
                    output_path: ob,
                    strategy: sb,
                    dry_run: db,
                },
            ) => broken_a == broken_b && ra == rb && oa == ob && sa == sb && da == db,
            (
                Self::StitchCameraVideoAcr {
                    source_path: sa,
                    output_dir: oa,
                    options: opa,
                    unlocked_session_id: ua,
                },
                Self::StitchCameraVideoAcr {
                    source_path: sb,
                    output_dir: ob,
                    options: opb,
                    unlocked_session_id: ub,
                },
            ) => sa == sb && oa == ob && opa == opb && ua == ub,
            (
                Self::CleanExplicitItems {
                    items: ia,
                    mode: ma,
                },
                Self::CleanExplicitItems {
                    items: ib,
                    mode: mb,
                },
            ) => ma == mb && clean_items_eq(ia, ib),
            (
                Self::CleanHiddenSpaceInsight {
                    insight_id: ia,
                    action: aa,
                },
                Self::CleanHiddenSpaceInsight {
                    insight_id: ib,
                    action: ab,
                },
            ) => ia == ib && aa == ab,
            _ => false,
        }
    }
}

impl Eq for ConfirmAction {}

/// Semantic action executed when a [`PromptModal`] submits text input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    ExternalVolumeScanPath,
    CustomDiskRoot,
    SaveDiskSnapshotLabel,
    DiffDiskSnapshotIds,
    ProtectVaultFilePath,
    VaultRestoreDestPath {
        entry_id: String,
        original_path: PathBuf,
    },
    RecoveryCustomSourcePath,
    RecoveryHexOffset {
        source_path: PathBuf,
    },
    RecoveryExportDestPath,
    DdrescueMapfilePath {
        source_path: PathBuf,
        image_path: PathBuf,
    },
    RepairMp4BrokenPath,
    RepairMp4ReferencePath {
        broken_path: PathBuf,
    },
    RepairMp4OutputPath {
        broken_path: PathBuf,
        reference_path: PathBuf,
    },
    ImportCleanerMlPath,
    InstallCommunityRulePackPath {
        dry_run: bool,
    },
    DiffMachineBundleBaselinePath,
    ScrubMetadataPaths {
        dry_run: bool,
    },
    SlimUniversalAppsRoot,
    InstallBaselineLabel,
    InstallDiffAppName,
    AddExcludePath,
    AddWhitelistDomain,
    SetVaultQuotaMb,
    SetVaultRetentionDays,
    SetSmartCareQuietHours,
    SetVirusTotalApiKey,
    ExportCleanReportPath,
    ExportCleanupPlanPath,
    VerifyCleanupPlanPath,
    // v0.13.0 prompts
    EmitCleanupScriptPath,
    ImportWinapp2Path,
    WipeFreeSpaceDirPath,
    InspectFileLocksPath,
    ExportNetworkPcapPath,
    InspectNetworkPcapPath,
    QuarantineFilePath,
    AddTriggerRuleSpec,
    // v0.14.0 prompts
    RecoveryUnlockPassphrase {
        source_path: PathBuf,
        partition_offset: u64,
        partition_length: Option<u64>,
    },
    RecoveryDdrescueFillMarker {
        image_path: PathBuf,
        mapfile_path: PathBuf,
    },
    RecoveryKeywordSearchSpec,
    RecoverySnapperDiffSpec,
    RecoveryAcrStitchDir,
    RecoveryVirtualRaidSpec,
    RecoveryEvacuateMount,
    MonitorEcmpTarget,
    MonitorRmaBundlePath,
    MonitorRemoteUpgradeHosts,
    DiskRemoteSshUri,
    VerifyMachineBundlePath,
    InstallDatasetPackSource {
        kind: DatasetPackKind,
    },
    AddCustomDiskHookSpec,
    AgentStorageCustomAgeDays,
    SetPrometheusBindAddr,
    SetLlmProfileApiKey {
        profile_id: String,
    },
}

/// Single-line text prompt overlay state.
#[derive(Clone)]
pub struct PromptModal {
    pub title: String,
    pub hint: String,
    pub input: Input,
    masked_secret: Zeroizing<String>,
    masked_cursor: usize,
    pub masked: bool,
    pub action: PromptAction,
}

impl std::fmt::Debug for PromptModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptModal")
            .field("title", &self.title)
            .field("hint", &self.hint)
            .field(
                "input",
                if self.masked {
                    &"[REDACTED]" as &dyn std::fmt::Debug
                } else {
                    &self.input as &dyn std::fmt::Debug
                },
            )
            .field("masked", &self.masked)
            .field("action", &self.action)
            .finish()
    }
}

impl PromptModal {
    pub fn new(
        title: impl Into<String>,
        hint: impl Into<String>,
        initial_value: impl AsRef<str>,
        masked: bool,
        action: PromptAction,
    ) -> Self {
        let initial = initial_value.as_ref();
        if masked {
            let mut secret = Zeroizing::new(String::with_capacity(initial.len().max(128)));
            secret.push_str(initial);
            let cursor = secret.chars().count();
            Self {
                title: title.into(),
                hint: hint.into(),
                input: Input::default(),
                masked_secret: secret,
                masked_cursor: cursor,
                masked: true,
                action,
            }
        } else {
            Self {
                title: title.into(),
                hint: hint.into(),
                input: Input::from(initial),
                masked_secret: Zeroizing::new(String::new()),
                masked_cursor: 0,
                masked: false,
                action,
            }
        }
    }

    /// Returns the active text value for display/submission without leaking masked secrets into `tui_input`.
    pub fn value(&self) -> &str {
        if self.masked {
            self.masked_secret.as_str()
        } else {
            self.input.value()
        }
    }

    /// Returns the visual cursor column within the prompt input.
    pub fn visual_cursor(&self) -> usize {
        if self.masked {
            self.masked_cursor
        } else {
            self.input.visual_cursor()
        }
    }

    /// Handles a key event directly against the zeroized buffer when `self.masked` is true.
    pub fn handle_masked_key(&mut self, key: KeyEvent) {
        if !self.masked {
            return;
        }
        let char_len = self.masked_secret.chars().count();
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.zeroize_masked_input();
            }
            KeyCode::Char('a') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.masked_cursor = 0;
            }
            KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.masked_cursor = char_len;
            }
            KeyCode::Home => {
                self.masked_cursor = 0;
            }
            KeyCode::End => {
                self.masked_cursor = char_len;
            }
            KeyCode::Left => {
                self.masked_cursor = self.masked_cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                self.masked_cursor = (self.masked_cursor + 1).min(char_len);
            }
            KeyCode::Backspace => {
                if self.masked_cursor > 0 {
                    let target = self.masked_cursor - 1;
                    if let Some((byte_idx, _)) = self.masked_secret.char_indices().nth(target) {
                        self.masked_secret.remove(byte_idx);
                        self.masked_cursor = target;
                    }
                }
            }
            KeyCode::Delete => {
                if let Some((byte_idx, _)) =
                    self.masked_secret.char_indices().nth(self.masked_cursor)
                {
                    self.masked_secret.remove(byte_idx);
                }
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !c.is_control() =>
            {
                let byte_idx = self
                    .masked_secret
                    .char_indices()
                    .nth(self.masked_cursor)
                    .map_or(self.masked_secret.len(), |(idx, _)| idx);
                self.masked_secret.insert(byte_idx, c);
                self.masked_cursor += 1;
            }
            _ => {}
        }
    }

    /// Moves the masked secret buffer out as `Zeroizing<String>` without making an unzeroized copy.
    pub fn take_masked_secret(&mut self) -> Zeroizing<String> {
        let taken = std::mem::replace(
            &mut self.masked_secret,
            Zeroizing::new(String::with_capacity(128)),
        );
        self.masked_cursor = 0;
        self.input.reset();
        taken
    }

    /// Overwrites and resets masked prompt input bytes (including spare capacity) so secrets are not left in memory.
    pub fn zeroize_masked_input(&mut self) {
        if self.masked {
            let cap = self.masked_secret.capacity();
            if cap > self.masked_secret.len() {
                let pad = cap - self.masked_secret.len();
                for _ in 0..pad {
                    self.masked_secret.push('\0');
                }
            }
            self.masked_secret.zeroize();
            self.masked_cursor = 0;
            self.input.reset();
        }
    }
}

impl Drop for PromptModal {
    fn drop(&mut self) {
        self.zeroize_masked_input();
    }
}

/// Confirmation dialog state.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub action: ConfirmAction,
}

/// Interactive danger-confirmation state for irreversible Docker/Podman volume prunes (`links == 0`),
/// requiring `[Space]` acknowledgment plus a 5-second non-blocking countdown before `[Enter]` executes.
#[derive(Debug, Clone)]
pub struct DockerVolumeConfirmState {
    pub started_at: std::time::Instant,
    pub acknowledged: bool,
    pub unused_volumes: Vec<broomie_core::cleaners::ContainerVolumeInfo>,
    pub details_known: bool,
    pub runtime_badges: Vec<String>,
}

impl DockerVolumeConfirmState {
    pub const COUNTDOWN_SECS: u64 = 5;

    pub fn remaining_secs(&self) -> u64 {
        let elapsed = self.started_at.elapsed().as_secs();
        Self::COUNTDOWN_SECS.saturating_sub(elapsed)
    }

    pub fn is_ready(&self) -> bool {
        self.acknowledged
            && self.started_at.elapsed() >= std::time::Duration::from_secs(Self::COUNTDOWN_SECS)
    }
}

/// Pre-clean running-apps blocker dialog state.
#[derive(Debug, Clone)]
pub struct RunningAppsBlockerModal {
    pub report: ActiveCleanBlockersReport,
    pub pending_items: Vec<CleanItem>,
    pub mode: DeletionMode,
    pub selected_group: usize,
}

/// Target operation guarded by [`ElevationModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationTarget {
    CleanBatch,
    Optimize(Box<OptimizationRecommendation>),
    TouchId { enabled: bool },
    Slim { paths: Vec<PathBuf> },
}

/// Elevation dialog state supporting inline sudo password entry and native OS prompt fallback.
#[derive(Clone)]
pub struct ElevationModal {
    pub target: ElevationTarget,
    pub item: CleanItem,
    pub plan: ElevationPlan,
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub mode: DeletionMode,
    pub password_supported: bool,
    pub entering_password: bool,
    pub password: Zeroizing<String>,
    pub error_message: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
    pub allow_permanent_for_elevated: bool,
}

impl std::fmt::Debug for ElevationModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElevationModal")
            .field("target", &self.target)
            .field("item", &self.item)
            .field("plan", &self.plan)
            .field("items_len", &self.items.len())
            .field("elevated_items_len", &self.elevated_items.len())
            .field("mode", &self.mode)
            .field("password_supported", &self.password_supported)
            .field("entering_password", &self.entering_password)
            .field("password", &"[REDACTED]")
            .field("error_message", &self.error_message)
            .field("attempts", &self.attempts)
            .field("submitting", &self.submitting)
            .finish()
    }
}

impl ElevationModal {
    /// Creates an [`ElevationModal`] targeting a single elevation-locked item.
    pub fn for_single(item: CleanItem, plan: ElevationPlan, password_supported: bool) -> Self {
        Self::for_single_with_mode(item, plan, DeletionMode::Trash, password_supported, false)
    }

    /// Creates an [`ElevationModal`] targeting a single elevation-locked item with an explicit
    /// deletion mode and permanent-elevated consent flag.
    pub fn for_single_with_mode(
        item: CleanItem,
        plan: ElevationPlan,
        mode: DeletionMode,
        password_supported: bool,
        allow_permanent_for_elevated: bool,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        Self {
            target: ElevationTarget::CleanBatch,
            items: vec![item.clone()],
            elevated_items: vec![(item.clone(), plan.clone())],
            item,
            plan,
            mode,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated,
        }
    }

    /// Creates an [`ElevationModal`] for a selected batch (normal + elevated items).
    pub fn for_batch(items: Vec<CleanItem>, mode: DeletionMode, password_supported: bool) -> Self {
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|i| i.requires_elevation.clone().map(|p| (i.clone(), p)))
            .collect();
        let password_supported = password_supported
            && !elevated_items.is_empty()
            && elevated_items
                .iter()
                .all(|(_, p)| p.sudo_stdin_command().is_some());
        let (item, plan) = if let Some(first) = elevated_items.first().cloned() {
            first
        } else {
            let fallback_item = items.first().cloned().unwrap_or_else(|| CleanItem {
                id: String::new(),
                cleaner_id: String::new(),
                label: String::new(),
                path: PathBuf::new(),
                allowed_root: None,
                size_bytes: 0,
                file_count: 0,
                category: CleanerCategory::System,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
            let fallback_plan = ElevationPlan {
                tool: ElevationTool::Sudo,
                command: String::new(),
                args: Vec::new(),
                description: String::new(),
                requires_tty: false,
                target_program: String::new(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            };
            (fallback_item, fallback_plan)
        };
        Self {
            target: ElevationTarget::CleanBatch,
            item,
            plan,
            items,
            elevated_items,
            mode,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Sets explicit user consent allowing non-trashable elevated items in Trash mode.
    #[must_use]
    pub fn with_allow_permanent_for_elevated(mut self, allow: bool) -> Self {
        self.allow_permanent_for_elevated = allow;
        self
    }

    /// Creates an [`ElevationModal`] targeting an elevated [`OptimizationRecommendation`].
    pub fn for_optimization(
        recommendation: OptimizationRecommendation,
        plan: ElevationPlan,
        password_supported: bool,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let placeholder_item = CleanItem {
            id: recommendation.id.clone(),
            cleaner_id: "optimizer".to_string(),
            label: recommendation.title.clone(),
            path: PathBuf::new(),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::Optimize(Box::new(recommendation)),
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Creates an [`ElevationModal`] targeting macOS Touch ID sudo PAM setup.
    pub fn for_touchid(enabled: bool, plan: ElevationPlan, password_supported: bool) -> Self {
        Self::for_touchid_for(enabled, plan, password_supported, Language::En)
    }

    /// Creates a localized [`ElevationModal`] targeting macOS Touch ID sudo PAM setup.
    pub fn for_touchid_for(
        enabled: bool,
        plan: ElevationPlan,
        password_supported: bool,
        lang: Language,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let placeholder_item = CleanItem {
            id: "macos.touchid".to_string(),
            cleaner_id: "touchid".to_string(),
            label: if enabled {
                tr(lang, "tui_m.enable_touchid_sudo").to_string()
            } else {
                tr(lang, "tui_m.disable_touchid_sudo").to_string()
            },
            path: PathBuf::from("/etc/pam.d/sudo_local"),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::TouchId { enabled },
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Creates an [`ElevationModal`] targeting macOS Universal App Slimming.
    pub fn for_slim(paths: Vec<PathBuf>, plan: ElevationPlan, password_supported: bool) -> Self {
        Self::for_slim_for(paths, plan, password_supported, Language::En)
    }

    /// Creates a localized [`ElevationModal`] targeting macOS Universal App Slimming.
    pub fn for_slim_for(
        paths: Vec<PathBuf>,
        plan: ElevationPlan,
        password_supported: bool,
        lang: Language,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let first_path = paths.first().cloned().unwrap_or_default();
        let placeholder_item = CleanItem {
            id: "macos.slim".to_string(),
            cleaner_id: "slim".to_string(),
            label: tr_plural_fmt(lang, "tui_p.slim_universal_app_bundles", paths.len(), &[]),
            path: first_path,
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::Slim { paths },
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }
}

impl AppState {
    /// Returns human-readable summaries of active in-app tasks or running daemon jobs that block
    /// a normal (non-forced) self-update.
    pub fn active_background_work_for_update(&self) -> Vec<String> {
        let mut items = Vec::new();
        let local_count = self
            .busy_ops
            .iter()
            .filter(|op| {
                !matches!(
                    op,
                    BusyOp::UpdateCheck | BusyOp::UpdateApply | BusyOp::DaemonControl
                )
            })
            .count();
        if local_count > 0 {
            items.push(tr_plural_fmt(
                self.language,
                "tui_p.update_bg_local_tasks",
                local_count,
                &[],
            ));
        }

        let running_jobs: Vec<&BackgroundJobInfo> = self
            .daemon_background_jobs
            .iter()
            .filter(|job| job.state == BackgroundJobState::Running)
            .collect();
        if !running_jobs.is_empty() {
            let preview: Vec<&str> = running_jobs
                .iter()
                .take(2)
                .map(|j| j.label.as_str())
                .collect();
            let suffix = if running_jobs.len() > 2 {
                format!(", +{}", running_jobs.len() - 2)
            } else {
                String::new()
            };
            let preview_joined = preview.join(", ");
            items.push(tr_plural_fmt(
                self.language,
                "tui_p.update_bg_daemon_jobs_preview",
                running_jobs.len(),
                &[("preview", &preview_joined), ("suffix", &suffix)],
            ));
        } else {
            let daemon_active_jobs = match (&self.daemon_status_info, &self.runtime_info.mode) {
                (Some(info), _) if info.active_jobs > 0 => info.active_jobs,
                (_, BackendMode::Daemon { active_jobs, .. }) if *active_jobs > 0 => *active_jobs,
                _ => 0,
            };
            if daemon_active_jobs > 0 {
                items.push(tr_plural_fmt(
                    self.language,
                    "tui_p.update_bg_daemon_jobs",
                    daemon_active_jobs,
                    &[],
                ));
            }
        }
        items
    }

    /// Returns `true` when non-update background work or active daemon jobs are currently running.
    pub fn has_active_background_for_update(&self) -> bool {
        !self.active_background_work_for_update().is_empty()
    }

    /// Returns `true` when a modal overlay is currently open in the TUI.
    #[must_use]
    pub fn has_active_modal_for_update_popup(&self) -> bool {
        self.show_help
            || self.command_palette.is_some()
            || self.prompt_modal.is_some()
            || self.elevation_modal.is_some()
            || self.confirm_modal.is_some()
    }

    /// Returns `true` when `res` should open the TUI "New Version Available" modal.
    #[must_use]
    pub fn should_open_update_popup(&self, res: &UpdateCheckResult) -> bool {
        if !res.update_available
            || self.last_update_apply.is_some()
            || self.showing_update_view()
            || self.busy_ops.contains(&BusyOp::UpdateApply)
        {
            return false;
        }
        let latest_norm = broomie_core::strip_v_prefix(&res.latest_version);
        if latest_norm.is_empty() || self.config.is_update_version_skipped(latest_norm) {
            return false;
        }
        if self
            .dismissed_update_version
            .as_deref()
            .is_some_and(|d| broomie_core::strip_v_prefix(d).eq_ignore_ascii_case(latest_norm))
        {
            return false;
        }
        true
    }

    /// Builds the non-destructive "New Version Available" modal for `check`.
    pub fn build_update_available_modal(&self, check: &UpdateCheckResult) -> ConfirmModal {
        let cur = broomie_core::strip_v_prefix(&check.current_version);
        let lat = broomie_core::strip_v_prefix(&check.latest_version);
        let method_lbl = tr(
            self.language,
            self.update_install_target.method().i18n_key(),
        );
        let mut message = format!(
            "{}\n\nv{cur} → v{lat}\n{}: {method_lbl}",
            tr(self.language, "update.popup_subtitle"),
            tr(self.language, "update.method_label"),
        );
        if let Some((mgr, pkg, cmd)) = self.update_install_target.external_manager_info() {
            message.push_str(&format!(
                "\n\n{mgr} ({pkg}): {cmd}\n{}",
                tr(self.language, "update.external_pkg_hint")
            ));
        }
        if let Some(notes) = check
            .notes_excerpt
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            let excerpt: String = notes.lines().take(6).collect::<Vec<_>>().join("\n");
            message.push_str(&format!(
                "\n\n{}:\n{}",
                tr(self.language, "update.release_notes"),
                excerpt
            ));
        }
        ConfirmModal {
            title: format!("{} (v{lat})", tr(self.language, "update.popup_title")),
            message,
            action: ConfirmAction::UpdateAvailablePrompt,
        }
    }

    /// Opens the queued TUI update popup once no blocking overlay remains open.
    pub fn maybe_flush_pending_update_popup(&mut self) {
        if !self.update_modal_pending || self.has_active_modal_for_update_popup() {
            return;
        }
        self.update_modal_pending = false;
        if let Some(upd) = self.update_check.clone()
            && self.should_open_update_popup(&upd)
        {
            self.confirm_modal = Some(self.build_update_available_modal(&upd));
        }
    }

    /// Dismisses the TUI update announcement popup for the current session.
    pub fn remind_later_update_popup(&mut self) {
        if let Some(ver) = self
            .update_check
            .as_ref()
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty())
        {
            self.dismissed_update_version = Some(ver);
        }
        if matches!(
            self.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::UpdateAvailablePrompt)
        ) {
            self.confirm_modal = None;
        }
        self.update_modal_pending = false;
    }

    /// Records the latest released version as permanently skipped in `config`.
    pub fn skip_current_update_version(&mut self) {
        if let Some(ver) = self
            .update_check
            .as_ref()
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty())
        {
            self.config.skipped_update_version = Some(ver);
        }
        if matches!(
            self.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::UpdateAvailablePrompt)
        ) {
            self.confirm_modal = None;
        }
        self.update_modal_pending = false;
    }

    /// Resolves the planned release asset name for `upd` based on [`Self::update_install_target`].
    pub fn planned_update_asset_name(&self, upd: &UpdateCheckResult) -> Option<String> {
        if let Some(triple) = broomie_core::host_dist_target_triple(&self.profile)
            && let Ok(plan) = broomie_core::plan_update_install(
                upd,
                &self.update_install_target,
                triple,
                UpdatePackage::Cli,
            )
            && !plan.asset_name.is_empty()
        {
            return Some(plan.asset_name);
        }
        upd.asset_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }
    /// Localized short label for an [`ElevationPreference`] variant.
    #[must_use]
    pub fn elevation_preference_label(&self, pref: ElevationPreference) -> &'static str {
        match pref {
            ElevationPreference::Auto => tr(self.language, "elevation.pref.auto"),
            ElevationPreference::InAppPassword => tr(self.language, "elevation.pref.in_app"),
            ElevationPreference::NativePrompt => tr(self.language, "elevation.pref.native"),
        }
    }

    /// Localized description for an [`ElevationPreference`] variant.
    #[must_use]
    pub fn elevation_preference_description(&self, pref: ElevationPreference) -> &'static str {
        match pref {
            ElevationPreference::Auto => tr(self.language, "elevation.pref.auto_desc"),
            ElevationPreference::InAppPassword => tr(self.language, "elevation.pref.in_app_desc"),
            ElevationPreference::NativePrompt => tr(self.language, "elevation.pref.native_desc"),
        }
    }

    /// Platform-specific native authentication hint shown in Settings and Permissions.
    #[must_use]
    pub fn elevation_platform_hint(&self) -> &'static str {
        match &self.profile.os {
            OsKind::Windows { .. } => tr(self.language, "elevation.hint.windows"),
            OsKind::MacOs { .. } => {
                if self.touchid_status.as_ref().is_some_and(|t| t.enabled) {
                    tr(self.language, "elevation.hint.macos_touchid")
                } else {
                    tr(self.language, "elevation.hint.macos")
                }
            }
            OsKind::Linux(_) => {
                if self
                    .profile
                    .elevation_tools
                    .contains(&ElevationTool::Pkexec)
                {
                    tr(self.language, "elevation.hint.linux_polkit")
                } else {
                    tr(self.language, "elevation.hint.linux_sudo_only")
                }
            }
        }
    }

    /// Returns `true` when confirming `action` will require privilege elevation.
    #[must_use]
    pub fn confirm_modal_requires_elevation(&self, action: &ConfirmAction) -> bool {
        if self.profile.privilege != PrivilegeLevel::User {
            return false;
        }
        match action {
            ConfirmAction::CleanSelected => {
                self.active_deletion_mode() != DeletionMode::DryRun
                    && self
                        .selected_items_for_active_clean_tab()
                        .iter()
                        .any(|i| i.requires_elevation.is_some())
            }
            ConfirmAction::CleanExplicitItems { items, mode } => {
                *mode != DeletionMode::DryRun
                    && items.iter().any(|i| i.requires_elevation.is_some())
            }
            ConfirmAction::ApplyOptimization(rec) => matches!(
                rec.action,
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            ),
            ConfirmAction::SetTouchId { dry_run: false, .. } => {
                matches!(self.profile.os, OsKind::MacOs { .. })
            }
            ConfirmAction::SlimUniversalApps {
                paths,
                dry_run: false,
            } => paths.iter().any(|p| {
                self.slim_candidates
                    .iter()
                    .find(|c| &c.bundle_path == p)
                    .is_none_or(|cand| {
                        build_slim_execution_plan(cand, &self.profile, false).requires_elevation
                    })
            }),
            _ => false,
        }
    }

    /// Returns the subtle ConfirmModal status badge describing how elevation will authenticate.
    #[must_use]
    pub fn confirm_modal_elevation_badge(&self) -> Option<(StatusLevel, &'static str)> {
        let modal = self.confirm_modal.as_ref()?;
        if !self.confirm_modal_requires_elevation(&modal.action) {
            return None;
        }
        if self.config.elevation_preference == ElevationPreference::NativePrompt
            || !self.profile.supports_password_elevation()
        {
            return Some((
                StatusLevel::Info,
                tr(self.language, "elevation.badge.native_ready"),
            ));
        }
        if self.passwordless_elevation_active {
            return Some((
                StatusLevel::Success,
                tr(self.language, "elevation.badge.sudo_active"),
            ));
        }
        if self.session_elevation_password.is_some() {
            return Some((
                StatusLevel::Success,
                tr(self.language, "elevation.badge.session_cached"),
            ));
        }
        Some((
            StatusLevel::Warning,
            tr(self.language, "elevation.badge.password_prompt"),
        ))
    }

    /// Schedules a non-blocking live `sudo -n` probe when password elevation is possible.
    pub fn start_passwordless_probe_if_needed(&mut self) -> Option<TuiEffect> {
        if !self.profile.supports_password_elevation() {
            self.passwordless_elevation_active = false;
            return None;
        }
        self.passwordless_probe_gen = self.passwordless_probe_gen.saturating_add(1);
        Some(TuiEffect::ProbePasswordlessElevation {
            probe_gen: self.passwordless_probe_gen,
        })
    }

    /// Applies an async `has_passwordless_elevation()` result if its generation is current.
    pub fn apply_passwordless_probe_result(&mut self, probe_gen: u64, active: bool) {
        if probe_gen == self.passwordless_probe_gen {
            self.passwordless_elevation_active = active;
        }
    }

    /// Prepares [`Self::docker_volume_confirm`] when `action` executes any non-DryRun volume prune.
    pub(crate) fn sync_docker_volume_confirm_for_action(&mut self, action: &ConfirmAction) {
        let (items, mode) = match action {
            ConfirmAction::CleanSelected => (
                self.selected_items_for_active_clean_tab(),
                self.active_deletion_mode(),
            ),
            ConfirmAction::CleanExplicitItems { items, mode } => (items.clone(), *mode),
            _ => {
                self.docker_volume_confirm = None;
                return;
            }
        };
        let has_volume = items
            .iter()
            .any(broomie_core::cleaners::clean_item_is_volume_prune);
        if mode != DeletionMode::DryRun && has_volume {
            let mut runtime_badges: Vec<String> = Vec::new();
            for item in &items {
                if item.cleaner_id == "dev.docker" || item.id.starts_with("dev.docker:") {
                    let rt = broomie_core::cleaners::extract_docker_runtime_label(item);
                    if !runtime_badges.contains(&rt) {
                        runtime_badges.push(rt);
                    }
                }
            }
            let (unused_volumes, details_known) =
                broomie_core::cleaners::extract_unused_volumes_from_clean_items(
                    &items,
                    self.dev_infra.as_ref().map(|d| &d.containers),
                );
            self.docker_volume_confirm = Some(DockerVolumeConfirmState {
                started_at: std::time::Instant::now(),
                acknowledged: false,
                unused_volumes,
                details_known,
                runtime_badges,
            });
        } else {
            self.docker_volume_confirm = None;
        }
    }

    /// Returns `true` while a Docker Volume Danger countdown is ticking inside the open modal.
    #[must_use]
    pub fn docker_volume_confirm_active(&self) -> bool {
        self.confirm_modal.is_some()
            && self
                .docker_volume_confirm
                .as_ref()
                .is_some_and(|v| v.remaining_secs() > 0)
    }

    /// Opens a [`ConfirmModal`] and kicks off a non-blocking `sudo -n` probe if elevated.
    pub(crate) fn open_confirm_modal(
        &mut self,
        title: String,
        message: String,
        action: ConfirmAction,
    ) -> Vec<TuiEffect> {
        let needs_elev = self.confirm_modal_requires_elevation(&action);
        let elev_mode = match &action {
            ConfirmAction::CleanSelected => self.active_deletion_mode(),
            ConfirmAction::CleanExplicitItems { mode, .. } => *mode,
            _ => DeletionMode::Permanent,
        };
        self.pending_confirm_elevated_permanent = needs_elev && elev_mode == DeletionMode::Trash;
        let needs_probe = needs_elev && self.config.elevation_preference.allows_passwordless_sudo();
        self.sync_docker_volume_confirm_for_action(&action);
        self.confirm_modal = Some(ConfirmModal {
            title,
            message,
            action,
        });
        if needs_probe {
            self.start_passwordless_probe_if_needed()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Resolves what to do right after confirming an elevated operation according to `elevation_preference`.
    pub(crate) fn resolve_elevated_confirm(&mut self, mut modal: ElevationModal) -> Vec<TuiEffect> {
        if self.config.elevation_preference == ElevationPreference::NativePrompt
            || !self.profile.supports_password_elevation()
        {
            return self.build_native_elevation_effects(&mut modal);
        }
        vec![TuiEffect::ResolveElevationAfterConfirm(Box::new(modal))]
    }

    /// Completes an async post-confirm `has_passwordless_elevation()` check.
    pub fn apply_elevation_confirm_resolution(
        &mut self,
        mut modal: ElevationModal,
        passwordless_active: bool,
    ) -> Vec<TuiEffect> {
        self.passwordless_elevation_active = passwordless_active;
        if passwordless_active && self.config.elevation_preference.allows_passwordless_sudo() {
            modal.password.zeroize();
            modal.submitting = false;
            modal.error_message = None;
            self.clear_pending_elevation_auth();
            let eff = self.dispatch_elevation_modal_with_credential(
                &modal,
                ElevationCredential::Password(ElevationPassword::new(String::new())),
            );
            self.pending_passwordless_fallback = Some(modal);
            return vec![eff];
        }
        if modal.password_supported
            && let Some(cached) = self.session_elevation_password.as_ref().cloned()
        {
            modal.password.zeroize();
            modal.submitting = false;
            modal.error_message = None;
            self.clear_pending_elevation_password_only();
            self.clear_pending_passwordless_fallback();
            let eff = self.dispatch_elevation_modal_with_credential(
                &modal,
                ElevationCredential::Password(cached),
            );
            self.pending_cached_elevation_fallback = Some(modal);
            return vec![eff];
        }
        if !modal.password_supported {
            return self.build_native_elevation_effects(&mut modal);
        }
        self.elevation_modal = Some(modal);
        Vec::new()
    }

    pub(crate) fn dispatch_elevation_modal_with_credential(
        &mut self,
        modal: &ElevationModal,
        credential: ElevationCredential,
    ) -> TuiEffect {
        let (busy_op, label, cmd) = match &modal.target {
            ElevationTarget::CleanBatch => (
                BusyOp::Clean,
                Some(tr(self.language, "status.cleaning").to_string()),
                CoreCommand::CleanItemsElevated {
                    items: modal.items.clone(),
                    mode: modal.mode,
                    allow_active: false,
                    credential,
                    allow_permanent_for_elevated: modal.allow_permanent_for_elevated,
                },
            ),
            ElevationTarget::Optimize(recommendation) => (
                BusyOp::ApplyOptimization,
                Some(tr(self.language, "status.optimizing").to_string()),
                CoreCommand::ApplyOptimization {
                    recommendation: Box::clone(recommendation),
                    dry_run: false,
                    credential,
                },
            ),
            ElevationTarget::TouchId { enabled } => (
                BusyOp::TouchId,
                None,
                CoreCommand::SetTouchId {
                    enabled: *enabled,
                    dry_run: false,
                    credential,
                },
            ),
            ElevationTarget::Slim { paths } => (
                BusyOp::UniversalApps,
                None,
                CoreCommand::SlimUniversalApps {
                    paths: paths.clone(),
                    dry_run: false,
                    credential,
                },
            ),
        };
        self.start_busy(busy_op, label);
        TuiEffect::DispatchCore(cmd)
    }

    pub(crate) fn build_native_elevation_effects(
        &mut self,
        modal: &mut ElevationModal,
    ) -> Vec<TuiEffect> {
        let prefer_macos_tty_touchid = matches!(self.profile.os, OsKind::MacOs { .. })
            && self.config.elevation_preference == ElevationPreference::NativePrompt
            && self.touchid_status.as_ref().is_some_and(|t| t.enabled)
            && self.profile.supports_password_elevation();

        if prefer_macos_tty_touchid {
            if let Some(tty_plan) = modal.plan.to_tty_sudo_plan() {
                modal.plan = tty_plan.clone();
                modal.item.requires_elevation = Some(tty_plan);
            }
            for item in &mut modal.items {
                if let Some(plan) = item
                    .requires_elevation
                    .as_ref()
                    .and_then(|p| p.to_tty_sudo_plan())
                {
                    item.requires_elevation = Some(plan);
                }
            }
            for (item, plan) in &mut modal.elevated_items {
                if let Some(tty_plan) = plan.to_tty_sudo_plan() {
                    *plan = tty_plan.clone();
                    item.requires_elevation = Some(tty_plan);
                }
            }
        }

        modal.password.zeroize();
        modal.error_message = None;
        self.clear_pending_passwordless_fallback();

        if let ElevationTarget::CleanBatch = &modal.target {
            let single_tty = modal.items.len() == 1
                && modal.elevated_items.len() == 1
                && modal.plan.requires_tty;
            if single_tty {
                return vec![TuiEffect::RunElevated {
                    item: Box::new(modal.item.clone()),
                    plan: Box::new(modal.plan.clone()),
                }];
            }
        }

        let requires_tty = modal.plan.requires_tty
            || (matches!(modal.target, ElevationTarget::CleanBatch)
                && modal.elevated_items.iter().any(|(_, p)| p.requires_tty));
        let eff =
            self.dispatch_elevation_modal_with_credential(modal, ElevationCredential::NativePrompt);
        if requires_tty && let TuiEffect::DispatchCore(cmd) = eff {
            return vec![TuiEffect::RunElevatedCore(cmd)];
        }
        vec![eff]
    }

    pub(crate) fn clear_pending_passwordless_fallback(&mut self) {
        if let Some(mut fallback) = self.pending_passwordless_fallback.take() {
            fallback.password.zeroize();
        }
    }

    /// Returns `true` when an administrator password is cached in memory for this session.
    #[must_use]
    pub fn has_cached_session_elevation_password(&self) -> bool {
        self.session_elevation_password.is_some()
    }

    pub(crate) fn clear_pending_elevation_password_only(&mut self) {
        if let Some(mut pending) = self.pending_elevation_password.take() {
            pending.zeroize();
        }
    }

    pub(crate) fn clear_pending_cached_elevation_fallback(&mut self) {
        if let Some(mut fallback) = self.pending_cached_elevation_fallback.take() {
            fallback.password.zeroize();
        }
    }

    pub(crate) fn clear_pending_elevation_auth(&mut self) {
        self.clear_pending_elevation_password_only();
        self.clear_pending_cached_elevation_fallback();
    }

    /// Zeroizes and clears the in-memory cached session elevation password and any pending auth state.
    pub fn clear_session_elevation_password(&mut self) {
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.zeroize();
        }
        self.clear_pending_elevation_auth();
    }

    pub(crate) fn promote_pending_elevation_password(&mut self) {
        if let Some(pwd) = self.pending_elevation_password.take() {
            if let Some(mut prev) = self.session_elevation_password.take() {
                prev.zeroize();
            }
            if !pwd.is_empty() {
                self.session_elevation_password = Some(pwd);
            }
        }
    }

    /// Falls back cleanly to [`ElevationModal`] when an auto-skipped `sudo -n` attempt fails auth.
    pub(crate) fn try_open_passwordless_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_passwordless_fallback.take() else {
            return false;
        };
        self.passwordless_elevation_active = false;
        fallback.submitting = false;
        fallback.password.zeroize();
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error_message = Some(format!(
            "{} ({msg})",
            tr(self.language, "elevation.fallback.sudo_expired")
        ));
        fallback.entering_password = fallback.password_supported;
        self.elevation_modal = Some(fallback);
        true
    }

    /// Falls back cleanly to [`ElevationModal`] when a cached session password fails auth.
    pub(crate) fn try_open_cached_elevation_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_cached_elevation_fallback.take() else {
            return false;
        };
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.zeroize();
        }
        self.clear_pending_elevation_password_only();
        fallback.submitting = false;
        fallback.password.zeroize();
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error_message = Some(format!(
            "{} ({msg})",
            tr(self.language, "elevation.fallback.cached_failed")
        ));
        fallback.entering_password = fallback.password_supported;
        self.elevation_modal = Some(fallback);
        true
    }
}
