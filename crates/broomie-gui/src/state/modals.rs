use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::analyzer::{
    BasketItem, BatchUninstallItem, DedupeAction, FilenameSanitizeReport, UpgradePlan,
};
use broomie_core::cleaners::{
    CleanItem, GitRepoOptimizeRequest, ProjectActivityStatus, WipeFreeSpaceOptions,
};
use broomie_core::monitor::{ForensicsRemediationAction, ReapAction};
use broomie_core::platform::{
    ElevationPlan, FileLockReport, OsKind, PlatformProfile, PrivilegeLevel,
};
use broomie_core::recovery::{
    AcrStitchOptions, ConflictPolicy, EmergencyEvacuationPlan, MdatStrategy,
};
use broomie_core::{
    ActiveCleanBlockersReport, DeletionMode, HiddenSpaceInsightAction, Language,
    OptimizationAction, OptimizationRecommendation, QuitBlockingReport, QuitProcessTarget,
    SlimCandidate, UpdateCheckResult, UpdateMethod, build_slim_execution_plan,
    build_touchid_elevation_plan, render_sudo_local_with_tid,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use serde::{Deserialize, Serialize};

use super::{GuiSection, format_bytes_localized, format_deletion_mode_localized};

/// Severity level for a floating GUI toast notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuiToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

/// Floating toast notification rendered in the GUI overlay stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiToast {
    pub id: u64,
    pub level: GuiToastLevel,
    pub source: String,
    pub message: String,
    pub detail: Option<String>,
    pub repeat_count: u32,
    pub created_at_ms: u64,
    pub ttl_ms: u64,
    /// Optional audit session ID enabling 1-click Undo directly on live Trash clean Success toasts.
    #[serde(default)]
    pub undo_session_id: Option<String>,
}

/// Target action guarded by the unified confirmation modal.
#[derive(Debug, Clone)]
pub enum GuiConfirmAction {
    CleanItems {
        section: GuiSection,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanGitWorktrees {
        items: Vec<CleanItem>,
        dirty_names: Vec<String>,
        unmerged_names: Vec<String>,
        untracked_names: Vec<String>,
        mode: DeletionMode,
    },
    OptimizeGitRepos {
        targets: Vec<GitRepoOptimizeRequest>,
        dry_run: bool,
        estimated_git_bytes: u64,
    },
    CleanMediaDuplicates {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanExactDuplicates {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanHygiene {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanBrokenFiles {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanOrphans {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanExternalVolume {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    SmartCareApply {
        items: Vec<CleanItem>,
        dry_run: bool,
    },
    ReapAgents {
        action: ReapAction,
        dry_run: bool,
    },
    UninstallApp {
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        keep_data: bool,
    },
    ApplyOptimization {
        recommendation: Box<OptimizationRecommendation>,
        dry_run: bool,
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
    RestoreTrashItems {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    EmptyTrash,
    RestoreSnapshotItems {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    ExportRecoveryCandidates {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        allow_unknown_destination: bool,
        dry_run: bool,
    },
    DeleteRecoverySession {
        session_id: String,
    },
    DedupeZeroLoss {
        groups: Vec<(PathBuf, Vec<PathBuf>)>,
        action: DedupeAction,
        dry_run: bool,
    },
    DeleteDiskSnapshot {
        id: String,
    },
    EnableAllowFailingDriveOverride,
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    FixSshKeyPermissions {
        path: PathBuf,
        dry_run: bool,
    },
    CleanCollectorBasket {
        items: Vec<BasketItem>,
        mode: DeletionMode,
    },
    CleanLargeFiles {
        items: Vec<BasketItem>,
        mode: DeletionMode,
    },
    ApplyUniversalUpgrade {
        plan: Box<UpgradePlan>,
        dry_run: bool,
    },
    DeleteInstallTrace {
        id: String,
    },
    RestoreVaultEntry {
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    PruneVaultExpired,
    InstallCommunityRulePack {
        filename: String,
        raw_toml: String,
        dry_run: bool,
    },
    ApplyUpdate {
        force: bool,
    },
    StopDaemon,
    RunHiddenSpaceInsightCleanup {
        insight_id: String,
        label: String,
        path: PathBuf,
        size_bytes: u64,
        action: HiddenSpaceInsightAction,
        command_display: String,
        impact_summary: String,
    },
    MigrateMcpSecretToKeychain {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    RewindAgentFlightSession {
        session_id: String,
        terminate_agent: bool,
        dry_run: bool,
    },
    ApplySignedCleanupProposal {
        proposal_hash: String,
        summary: String,
        dry_run: bool,
    },
    DeduplicateWorktreeReflinks {
        repo_root: Option<PathBuf>,
        dry_run: bool,
    },
    InstallHelperService {
        dry_run: bool,
    },
    UninstallHelperService {
        dry_run: bool,
    },
    ForensicsRemediate {
        action: ForensicsRemediationAction,
    },
    CloseLocksAndRetry {
        failed_operation: String,
        target_paths: Vec<PathBuf>,
        lock_report: Box<FileLockReport>,
    },
    WipeFreeSpace {
        options: Box<WipeFreeSpaceOptions>,
    },
    QuarantineFile {
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
    },
    RestoreQuarantinedFile {
        entry_id: String,
        original_path: PathBuf,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    PurgeQuarantinedFile {
        entry_id: String,
    },
    BatchSilentUninstall {
        items: Vec<BatchUninstallItem>,
        dry_run: bool,
    },
    ApplyFilenameSanitize {
        report: Box<FilenameSanitizeReport>,
        dry_run: bool,
    },
    SleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
        dry_run: bool,
    },
    ImportWinapp2Ini {
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
    },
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
    ApplyDdrescueFillMode {
        image_path: PathBuf,
        mapfile_path: PathBuf,
        marker: String,
        dry_run: bool,
    },
    ApplyRemoteUpgrade {
        hosts: Vec<String>,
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
    CompactWslVhdx {
        prune_docker: bool,
        distros: Vec<String>,
    },
    RunCustomDiskHook {
        hook_id: String,
        hook_label: String,
        command_template: String,
        target_path: PathBuf,
    },
    QuitMonitorProcess {
        pid: u32,
        name: String,
        force: bool,
    },
    ResetNetworkUsage,
}

/// Structured line entry inside [`DryRunDiffPreview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunDiffEntry {
    pub path: String,
    pub operation: String,
    pub bytes: u64,
}

/// Structured Dry-Run diff preview rendered inside [`GuiConfirmModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunDiffPreview {
    pub entries: Vec<DryRunDiffEntry>,
    pub total_count: usize,
    pub total_bytes: u64,
    pub distinct_paths: usize,
}

/// Unified confirmation dialog state for destructive, elevated, or system-mutating actions.
#[derive(Debug, Clone)]
pub struct GuiConfirmModal {
    pub title: String,
    pub message: String,
    pub is_danger: bool,
    pub requires_checkbox: bool,
    pub danger_acknowledged: bool,
    pub item_count: usize,
    pub total_bytes: u64,
    pub mode: Option<DeletionMode>,
    pub action: GuiConfirmAction,
}

impl GuiConfirmModal {
    /// Derives a structured [`DryRunDiffPreview`] whenever this confirmation dialog previews a
    /// non-destructive `DryRun` operation.
    pub fn dry_run_diff_preview(&self) -> Option<DryRunDiffPreview> {
        let is_dry = self.mode == Some(DeletionMode::DryRun)
            || matches!(
                &self.action,
                GuiConfirmAction::SmartCareApply { dry_run: true, .. }
                    | GuiConfirmAction::ApplyFilenameSanitize { dry_run: true, .. }
                    | GuiConfirmAction::RestoreQuarantinedFile { dry_run: true, .. }
                    | GuiConfirmAction::BatchSilentUninstall { dry_run: true, .. }
                    | GuiConfirmAction::DedupeZeroLoss { dry_run: true, .. }
            )
            || matches!(
                &self.action,
                GuiConfirmAction::WipeFreeSpace { options } if options.dry_run
            );
        if !is_dry {
            return None;
        }
        let entries: Vec<DryRunDiffEntry> = match &self.action {
            GuiConfirmAction::CleanItems { items, .. }
            | GuiConfirmAction::CleanGitWorktrees { items, .. }
            | GuiConfirmAction::CleanMediaDuplicates { items, .. }
            | GuiConfirmAction::CleanExactDuplicates { items, .. }
            | GuiConfirmAction::CleanHygiene { items, .. }
            | GuiConfirmAction::CleanBrokenFiles { items, .. }
            | GuiConfirmAction::CleanOrphans { items, .. }
            | GuiConfirmAction::CleanExternalVolume { items, .. }
            | GuiConfirmAction::SmartCareApply { items, .. } => items
                .iter()
                .map(|item| DryRunDiffEntry {
                    path: item.path.display().to_string(),
                    operation: item.cleaner_id.clone(),
                    bytes: item.size_bytes,
                })
                .collect(),
            GuiConfirmAction::CleanCollectorBasket { items, .. }
            | GuiConfirmAction::CleanLargeFiles { items, .. } => items
                .iter()
                .map(|item| DryRunDiffEntry {
                    path: item.path.display().to_string(),
                    operation: if item.is_dir {
                        "dir".to_string()
                    } else {
                        "file".to_string()
                    },
                    bytes: item.size_bytes,
                })
                .collect(),
            GuiConfirmAction::ApplyFilenameSanitize { report, .. } => report
                .candidates
                .iter()
                .map(|c| DryRunDiffEntry {
                    path: format!("{} -> {}", c.original_path.display(), c.sanitized_name),
                    operation: if c.collision {
                        "collision-skip".to_string()
                    } else {
                        "rename".to_string()
                    },
                    bytes: 0,
                })
                .collect(),
            GuiConfirmAction::BatchSilentUninstall { items, .. } => items
                .iter()
                .map(|it| DryRunDiffEntry {
                    path: it.app.identifier.clone(),
                    operation: it.app.name.clone(),
                    bytes: it.app.estimated_size_bytes.unwrap_or(0),
                })
                .collect(),
            GuiConfirmAction::WipeFreeSpace { options } => vec![DryRunDiffEntry {
                path: options.target_dir.display().to_string(),
                operation: "wipe-free-dry-run".to_string(),
                bytes: options.max_bytes.unwrap_or(0),
            }],
            GuiConfirmAction::RestoreQuarantinedFile {
                original_path,
                dest_override,
                ..
            } => vec![DryRunDiffEntry {
                path: dest_override
                    .as_ref()
                    .unwrap_or(original_path)
                    .display()
                    .to_string(),
                operation: "quarantine-restore-dry-run".to_string(),
                bytes: self.total_bytes,
            }],
            GuiConfirmAction::DedupeZeroLoss { groups, action, .. } => {
                let op = match action {
                    DedupeAction::Hardlink => "hardlink",
                    DedupeAction::Trash => "trash",
                    DedupeAction::Reflink => "reflink",
                    DedupeAction::ExtentDedupe => "extent-dedupe",
                };
                groups
                    .iter()
                    .flat_map(|(anchor, dups)| {
                        dups.iter().map(move |d| DryRunDiffEntry {
                            path: format!("{} -> {}", anchor.display(), d.display()),
                            operation: op.to_string(),
                            bytes: 0,
                        })
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let distinct: std::collections::BTreeSet<&str> =
            entries.iter().map(|e| e.path.as_str()).collect();
        let total_bytes = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.bytes));
        Some(DryRunDiffPreview {
            total_count: entries.len().max(self.item_count),
            distinct_paths: distinct.len().max(self.item_count.min(1)),
            total_bytes: if total_bytes > 0 {
                total_bytes
            } else {
                self.total_bytes
            },
            entries,
        })
    }
}

/// Pre-clean popup modal listing running applications/processes locking selected cleanup items.
#[derive(Debug, Clone)]
pub struct GuiRunningAppsModal {
    pub pending_action: GuiConfirmAction,
    pub allow_nested_project_markers: bool,
    pub report: ActiveCleanBlockersReport,
    pub selected_group_keys: BTreeSet<String>,
    pub busy: bool,
    pub last_quit_report: Option<QuitBlockingReport>,
    pub status_error: Option<String>,
}

impl GuiRunningAppsModal {
    /// Constructs a [`GuiRunningAppsModal`] selecting all terminable groups by default.
    pub fn from_report(
        pending_action: GuiConfirmAction,
        allow_nested_project_markers: bool,
        report: ActiveCleanBlockersReport,
    ) -> Self {
        let selected_group_keys = report
            .groups
            .iter()
            .filter(|g| g.terminable)
            .map(|g| g.group_key.clone())
            .collect();
        Self {
            pending_action,
            allow_nested_project_markers,
            report,
            selected_group_keys,
            busy: false,
            last_quit_report: None,
            status_error: None,
        }
    }

    /// Toggles selection of a terminable blocking process group.
    pub fn toggle_group(&mut self, group_key: &str) {
        let terminable = self
            .report
            .groups
            .iter()
            .any(|g| g.group_key == group_key && g.terminable);
        if !terminable {
            return;
        }
        if !self.selected_group_keys.remove(group_key) {
            self.selected_group_keys.insert(group_key.to_string());
        }
    }

    /// Updates the live blocker report while preserving user selections for previously known
    /// groups (including explicit deselections) and auto-selecting only newly appeared groups.
    pub fn refresh_report(&mut self, report: ActiveCleanBlockersReport) {
        let previous_keys: BTreeSet<&str> = self
            .report
            .groups
            .iter()
            .map(|g| g.group_key.as_str())
            .collect();
        let valid_terminable: BTreeSet<String> = report
            .groups
            .iter()
            .filter(|g| g.terminable)
            .map(|g| g.group_key.clone())
            .collect();
        let mut next_selected: BTreeSet<String> = self
            .selected_group_keys
            .intersection(&valid_terminable)
            .cloned()
            .collect();
        for key in &valid_terminable {
            if !previous_keys.contains(key.as_str()) {
                next_selected.insert(key.clone());
            }
        }
        self.selected_group_keys = next_selected;

        let active_pids: BTreeSet<u32> = report
            .groups
            .iter()
            .flat_map(|g| g.processes.iter().map(|p| p.pid))
            .collect();
        let mut next_error = None;
        if let Some(prev_quit) = &mut self.last_quit_report {
            prev_quit
                .still_running
                .retain(|p| active_pids.contains(&p.pid));
            prev_quit
                .failed
                .retain(|(pid, _)| active_pids.contains(pid));
            next_error = format_quit_failures(&prev_quit.failed);
            if prev_quit.still_running.is_empty() && prev_quit.failed.is_empty() {
                self.last_quit_report = None;
            }
        }

        self.report = report;
        self.busy = false;
        self.status_error = next_error;
    }

    /// Applies the outcome of a terminate/force-quit attempt while surfacing per-PID errors.
    pub fn apply_quit_report(&mut self, report: QuitBlockingReport) {
        self.status_error = format_quit_failures(&report.failed);
        self.last_quit_report = Some(report);
        self.busy = false;
    }

    /// Collects verified `(pid, name, start_time_secs)` targets across all checked terminable groups.
    pub fn selected_quit_targets(&self) -> Vec<QuitProcessTarget> {
        let mut out = Vec::new();
        let mut seen_pids = BTreeSet::new();
        for group in &self.report.groups {
            if !group.terminable || !self.selected_group_keys.contains(&group.group_key) {
                continue;
            }
            for proc_info in &group.processes {
                if seen_pids.insert(proc_info.pid) {
                    out.push(QuitProcessTarget {
                        pid: proc_info.pid,
                        name: proc_info.name.clone(),
                        start_time_secs: proc_info.start_time_secs,
                    });
                }
            }
        }
        out
    }

    /// Returns `true` when the last quit attempt reported surviving (`still_running`) or failed processes.
    pub fn has_still_running_after_quit(&self) -> bool {
        self.last_quit_report
            .as_ref()
            .is_some_and(|r| !r.still_running.is_empty() || !r.failed.is_empty())
    }
}

fn format_quit_failures(failed: &[(u32, String)]) -> Option<String> {
    if failed.is_empty() {
        return None;
    }
    let summary: Vec<String> = failed
        .iter()
        .take(3)
        .map(|(pid, reason)| format!("PID {pid}: {reason}"))
        .collect();
    if failed.len() > 3 {
        Some(format!(
            "{} (+{} more)",
            summary.join("; "),
            failed.len() - 3
        ))
    } else {
        Some(summary.join("; "))
    }
}

/// Preflight safety inspection state attached to [`GuiConfirmAction::CleanCollectorBasket`].
pub use broomie_core::ui_model::BasketRiskReviewState;

impl GuiConfirmAction {
    /// Returns mutable/non-dry-run [`CleanItem`] slice when this action runs cleanup on `CleanItem`s.
    pub fn clean_items_for_blocker_check(&self) -> Option<&[CleanItem]> {
        match self {
            Self::CleanItems { items, mode, .. }
            | Self::CleanGitWorktrees { items, mode, .. }
            | Self::CleanMediaDuplicates { items, mode }
            | Self::CleanExactDuplicates { items, mode }
            | Self::CleanHygiene { items, mode }
            | Self::CleanBrokenFiles { items, mode }
            | Self::CleanOrphans { items, mode }
            | Self::CleanExternalVolume { items, mode }
                if *mode != DeletionMode::DryRun =>
            {
                Some(items.as_slice())
            }
            Self::SmartCareApply {
                items,
                dry_run: false,
            } => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns `true` when at least one item in this live clean action carries a process guard
    /// (`guard_process_names`, scan-time `active_pids`, or `ProjectActivityStatus::Active`).
    pub fn items_might_have_blockers(&self) -> bool {
        self.clean_items_for_blocker_check().is_some_and(|items| {
            items.iter().any(|item| {
                !item.guard_process_names.is_empty()
                    || !item.active_pids.is_empty()
                    || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            })
        })
    }

    /// Clones this clean action excluding any item whose ID is in `excluded_ids`, returning
    /// `None` if no items remain.
    pub fn filter_excluding_item_ids(&self, excluded_ids: &[String]) -> Option<Self> {
        let excluded: BTreeSet<&str> = excluded_ids.iter().map(String::as_str).collect();
        let filter_vec = |items: &[CleanItem]| -> Vec<CleanItem> {
            items
                .iter()
                .filter(|item| !excluded.contains(item.id.as_str()))
                .cloned()
                .collect()
        };
        match self {
            Self::CleanItems {
                section,
                items,
                mode,
            } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanItems {
                    section: *section,
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanGitWorktrees {
                items,
                dirty_names,
                unmerged_names,
                untracked_names,
                mode,
            } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanGitWorktrees {
                    items: filtered,
                    dirty_names: dirty_names.clone(),
                    unmerged_names: unmerged_names.clone(),
                    untracked_names: untracked_names.clone(),
                    mode: *mode,
                })
            }
            Self::CleanMediaDuplicates { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanMediaDuplicates {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanExactDuplicates { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanExactDuplicates {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanHygiene { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanHygiene {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanBrokenFiles { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanBrokenFiles {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanOrphans { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanOrphans {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::CleanExternalVolume { items, mode } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::CleanExternalVolume {
                    items: filtered,
                    mode: *mode,
                })
            }
            Self::SmartCareApply { items, dry_run } => {
                let filtered = filter_vec(items);
                (!filtered.is_empty()).then_some(Self::SmartCareApply {
                    items: filtered,
                    dry_run: *dry_run,
                })
            }
            other => Some(other.clone()),
        }
    }

    /// Returns `true` when executing this confirmed action requires administrator elevation.
    pub fn requires_elevation(
        &self,
        profile: &PlatformProfile,
        slim_candidates: &[SlimCandidate],
    ) -> bool {
        if profile.privilege != PrivilegeLevel::User {
            return false;
        }
        match self {
            Self::CleanItems { items, mode, .. }
            | Self::CleanGitWorktrees { items, mode, .. }
            | Self::CleanMediaDuplicates { items, mode }
            | Self::CleanExactDuplicates { items, mode }
            | Self::CleanHygiene { items, mode }
            | Self::CleanBrokenFiles { items, mode }
            | Self::CleanOrphans { items, mode }
            | Self::CleanExternalVolume { items, mode } => {
                *mode != DeletionMode::DryRun
                    && items.iter().any(|item| item.requires_elevation.is_some())
            }
            Self::ApplyOptimization {
                recommendation,
                dry_run: false,
            } => matches!(
                recommendation.action,
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            ),
            Self::SetTouchId { dry_run: false, .. } => {
                matches!(profile.os, OsKind::MacOs { .. })
            }
            Self::SlimUniversalApps {
                paths,
                dry_run: false,
            } => paths.iter().any(|p| {
                slim_candidates
                    .iter()
                    .find(|c| &c.bundle_path == p)
                    .is_none_or(|cand| {
                        build_slim_execution_plan(cand, profile, false).requires_elevation
                    })
            }),
            _ => false,
        }
    }
}

/// Interactive review state for the Uninstall Confirmation modal (system-app warning + leftover review).
pub use broomie_core::ui_model::{UninstallLeftoverChoice, UninstallReviewState};

/// Builds the self-update confirmation dialog showing the `current -> latest` version
/// transition, install method, and release asset. Any release changelog in `upd.notes_excerpt`
/// is rendered separately as formatted Markdown inside `mount_confirm_modal`.
pub fn build_apply_update_confirm_modal(
    lang: Language,
    upd: &UpdateCheckResult,
    method: UpdateMethod,
) -> GuiConfirmModal {
    build_apply_update_confirm_modal_with_background(lang, upd, method, &[], false)
}

/// Builds the self-update confirmation dialog while surfacing any active background tasks/jobs
/// and optional `force` override styling.
pub fn build_apply_update_confirm_modal_with_background(
    lang: Language,
    upd: &UpdateCheckResult,
    method: UpdateMethod,
    bg_items: &[String],
    force: bool,
) -> GuiConfirmModal {
    build_apply_update_confirm_modal_with_asset(lang, upd, method, None, bg_items, force)
}

/// Builds the self-update confirmation dialog using an explicitly resolved release asset label
/// (such as `.dmg` / `.AppImage` / `.msi` from `plan_update_install`).
pub fn build_apply_update_confirm_modal_with_asset(
    lang: Language,
    upd: &UpdateCheckResult,
    method: UpdateMethod,
    planned_asset: Option<&str>,
    _bg_items: &[String],
    force: bool,
) -> GuiConfirmModal {
    let mut message = format!(
        "{} v{} -> v{}\n{}: {}",
        tr(lang, "update.confirm_transition"),
        upd.current_version,
        upd.latest_version,
        tr(lang, "update.method_label"),
        tr(lang, method.i18n_key()),
    );
    let asset_to_show = planned_asset.filter(|a| !a.is_empty()).or_else(|| {
        (method == UpdateMethod::BinarySwap)
            .then_some(upd.asset_name.as_deref())
            .flatten()
            .filter(|a| !a.is_empty())
    });
    if method != UpdateMethod::Homebrew
        && method != UpdateMethod::ExternalPackageManager
        && let Some(asset) = asset_to_show
    {
        message.push_str(&format!("\n{}: {asset}", tr(lang, "update.asset_label")));
    }
    message.push_str("\n\n");
    message.push_str(tr(lang, "update.confirm_steps"));
    GuiConfirmModal {
        title: tr(
            lang,
            if force {
                "update.force_confirm_title"
            } else {
                "update.apply_confirm_title"
            },
        )
        .to_string(),
        message,
        is_danger: force,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ApplyUpdate { force },
    }
}

/// Builds a Force Update confirmation dialog after a non-forced update hits `DaemonBusy`.
pub fn build_daemon_busy_force_update_modal(
    lang: Language,
    upd: Option<&UpdateCheckResult>,
    method: UpdateMethod,
    bg_items: &[String],
    error_msg: &str,
) -> GuiConfirmModal {
    if let Some(upd) = upd {
        let mut modal =
            build_apply_update_confirm_modal_with_background(lang, upd, method, bg_items, true);
        modal.message = format!(
            "{}\n\n{}",
            tr(lang, "update.daemon_busy_redirect"),
            modal.message
        );
        modal
    } else {
        GuiConfirmModal {
            title: tr(lang, "update.force_confirm_title").to_string(),
            message: format!("{}\n\n{error_msg}", tr(lang, "update.daemon_busy_redirect"),),
            is_danger: true,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: None,
            action: GuiConfirmAction::ApplyUpdate { force: true },
        }
    }
}

/// Target operation awaiting administrator elevation.
pub use broomie_core::ui_model::ElevationTarget;

/// State for the per-action administrator elevation prompt modal.
///
/// Plaintext passwords are never stored in this struct.
#[derive(Debug, Clone)]
pub struct GuiElevationPrompt {
    pub target: ElevationTarget,
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub optimization: Option<OptimizationRecommendation>,
    pub mode: Option<DeletionMode>,
    pub password_supported: bool,
    pub error: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
}

impl GuiElevationPrompt {
    /// Returns `true` when executing `NativePrompt` for this target requires an attached TTY
    /// (for example headless Linux with `sudo` only and no `pkexec` GUI helper).
    pub fn native_prompt_requires_tty(&self, profile: &PlatformProfile) -> bool {
        match &self.target {
            ElevationTarget::CleanBatch { .. } | ElevationTarget::UninstallApp { .. } => self
                .elevated_items
                .iter()
                .any(|(_, plan)| plan.requires_tty),
            ElevationTarget::Optimize(rec) => match &rec.action {
                OptimizationAction::Command {
                    requires_elevation: Some(plan),
                    ..
                } => plan.requires_tty,
                _ => false,
            },
            ElevationTarget::TouchId { enabled, .. } => {
                let content = render_sudo_local_with_tid(None, *enabled);
                build_touchid_elevation_plan(profile, *enabled, &content)
                    .is_some_and(|p| p.requires_tty)
            }
            ElevationTarget::Slim { .. } => {
                ElevationPlan::for_command(profile, "lipo", &["-thin", "arm64"], "Slim")
                    .is_some_and(|p| p.requires_tty)
            }
        }
    }
}

/// Decision returned by [`super::GuiState::begin_clean_section`].
#[derive(Debug, Clone)]
pub enum GuiCleanAction {
    NothingSelected,
    Ready(Vec<CleanItem>),
    NeedsElevation,
}

/// Decision returned by [`super::GuiState::request_apply_optimization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiOptimizeAction {
    NotFound,
    AdvisoryOnly,
    NeedsConfirmation,
}

/// Outcome returned by [`super::GuiState::confirm_pending_optimization`].
#[derive(Debug, Clone)]
pub enum GuiOptimizeConfirmOutcome {
    NonePending,
    NeedsElevation,
    Ready(Box<OptimizationRecommendation>),
}

/// Deep-link subview destination exposed in the Command Palette (`⌘K` / `Ctrl+P`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandPaletteDeepLink {
    Orphans,
    AiModels,
    AgentStorage,
    GitHygiene,
    CowVault,
    BootProfile,
    Permissions,
    Persistence,
    Secrets,
    Duplicates,
    LargeOld,
}

/// Deep-link subview destinations introduced in v0.12.0 for the Command Palette (`⌘K` / `Ctrl+P`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandPaletteV12DeepLink {
    AgentUsageCost,
    McpSecurity,
    FlightRecorder,
    SignedProposals,
    CausalForensics,
    SystemHelper,
}

/// Deep-link destinations introduced in v0.13.0 for the Command Palette (`⌘K` / `Ctrl+P`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandPaletteV13DeepLink {
    SettingsDatasets,
    NetworkTimeMachine,
    TriggerRules,
    QuarantineVault,
    HomelabFleet,
}

/// Command executed from the `⌘K` / `Ctrl+P` Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandPaletteAction {
    Navigate(GuiSection),
    NavigateSubView(CommandPaletteDeepLink),
    NavigateV12SubView(CommandPaletteV12DeepLink),
    NavigateV13SubView(CommandPaletteV13DeepLink),
    RunGuidedRecipe(super::GuiGuidedRecipe),
    ToggleUiMode,
    SwitchTheme(broomie_core::ThemeKind),
    CycleTheme,
    ToggleLanguage,
    RefreshCurrentSection,
    SmartCareScan,
    TakeJunkSnapshot,
    OpenJobsDrawer,
    CheckForUpdates,
    ExportCleanReport,
    SampleProcessBandwidth,
    SampleDeepSensors,
    ProfileBootTime,
    OpenShortcuts,
    OpenOnboarding,
    ToggleDryRunMode,
    CleanSafeItems,
    EmptyTrash,
    ToggleDevCacheSweepSchedule,
    RunDevCacheSweepNow,
    DryRunDevCacheSweep,
    ClearSessionElevationPassword,
    DeduplicateWorktreeReflinks,
    RefreshHelperStatus,
    StartScreenClean,
    ToggleNetworkSilentMode,
    EvaluateTriggersNow,
}

/// Display entry in the Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPaletteEntry {
    pub id: String,
    pub label: String,
    pub category: String,
    pub shortcut: Option<String>,
    pub action: CommandPaletteAction,
}

/// State for the `Ctrl+P` Command Palette overlay.
#[derive(Debug, Clone, Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub active_index: usize,
}

/// Builds a confirmation dialog for cleaning a list of selected or safe items.
pub fn build_clean_items_confirm_modal(
    lang: Language,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
    privilege: PrivilegeLevel,
) -> GuiConfirmModal {
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let has_docker_items = items
        .iter()
        .any(|i| i.cleaner_id == "dev.docker" || i.id.starts_with("dev.docker:"));
    let has_volume_prune = items
        .iter()
        .any(broomie_core::cleaners::clean_item_is_volume_prune);
    let is_volume_danger = mode != DeletionMode::DryRun && has_volume_prune;
    let is_dev_caches_permanent = !is_volume_danger
        && matches!(
            &action,
            GuiConfirmAction::CleanItems {
                section: GuiSection::DevCaches,
                ..
            }
        )
        && mode == DeletionMode::Permanent;
    let breakdown = broomie_core::classify_clean_batch_modes(&items, privilege);
    let is_elevated_trash_permanent =
        !has_docker_items && mode == DeletionMode::Trash && breakdown.elevated_permanent_count > 0;
    let is_danger = is_volume_danger
        || (!is_dev_caches_permanent
            && matches!(mode, DeletionMode::Permanent | DeletionMode::Shred));
    let (title, mut message) = if is_volume_danger {
        let size_s = format_bytes_localized(lang, total_bytes);
        let mode_s = tr(lang, "docker.mode_cli_prune");
        (
            tr(lang, "docker.modal_volume_danger_title").to_string(),
            tr_plural_fmt(
                lang,
                "gui_p.exec_selected_items",
                items.len(),
                &[("mode", mode_s), ("bytes", &size_s)],
            ),
        )
    } else if is_dev_caches_permanent {
        let size_s = format_bytes_localized(lang, total_bytes);
        (
            tr(lang, "delete_mode.dev_permanent_title").to_string(),
            tr_plural_fmt(
                lang,
                "gui_p.dev_permanent_clean",
                items.len(),
                &[("bytes", &size_s)],
            ),
        )
    } else if is_elevated_trash_permanent {
        let size_s = format_bytes_localized(lang, total_bytes);
        let elev_phrase = tr_plural_fmt(
            lang,
            "gui_p.admin_items",
            breakdown.elevated_permanent_count,
            &[],
        );
        let prompt = if breakdown.trash_user_count > 0 {
            let selected_phrase = tr_plural_fmt(lang, "gui_p.selected_items", items.len(), &[]);
            let trash_phrase =
                tr_plural_fmt(lang, "gui_p.user_items", breakdown.trash_user_count, &[]);
            tr_fmt(
                lang,
                "gui_m.modal.elevated_trash_mixed_prompt",
                &[
                    ("selected", &selected_phrase),
                    ("size", &size_s),
                    ("trash", &trash_phrase),
                    ("elev", &elev_phrase),
                ],
            )
        } else {
            tr_fmt(
                lang,
                "gui_m.modal.elevated_trash_only_prompt",
                &[("elev", &elev_phrase), ("size", &size_s)],
            )
        };
        (
            tr(lang, "gui.modal.confirm_clean_title").to_string(),
            prompt,
        )
    } else {
        let mode_s = if has_docker_items && mode != DeletionMode::DryRun {
            tr(lang, "docker.mode_cli_prune")
        } else {
            format_deletion_mode_localized(lang, mode)
        };
        let size_s = format_bytes_localized(lang, total_bytes);
        (
            tr(lang, "gui.modal.confirm_clean_title").to_string(),
            tr_plural_fmt(
                lang,
                "gui_p.exec_selected_items",
                items.len(),
                &[("mode", mode_s), ("bytes", &size_s)],
            ),
        )
    };
    if has_docker_items && mode != DeletionMode::DryRun {
        let bypass_note = tr(lang, "docker.modal_cli_bypass_trash");
        if !message.contains(bypass_note) {
            message = format!("{message}\n{bypass_note}");
        }
    }
    GuiConfirmModal {
        title,
        message,
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action,
    }
}

/// Builds a confirmation modal for executing a scheduled Auto-Hygiene profile live.
pub fn build_run_hygiene_confirm_modal(
    lang: Language,
    profile_name: String,
    permanent_delete: bool,
) -> GuiConfirmModal {
    if permanent_delete {
        GuiConfirmModal {
            title: format!(
                "{} • {}",
                tr(lang, "hygiene.profile_dev_cache_sweep"),
                tr(lang, "hygiene.permanent_delete_badge")
            ),
            message: tr(lang, "hygiene.confirm_live_permanent").to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: Some(DeletionMode::Permanent),
            action: GuiConfirmAction::RunHygieneProfile {
                profile_name,
                dry_run: false,
            },
        }
    } else {
        GuiConfirmModal {
            title: tr(lang, "gui.modal.confirm_clean_title").to_string(),
            message: tr(lang, "hygiene.confirm_live_trash").to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: Some(DeletionMode::Trash),
            action: GuiConfirmAction::RunHygieneProfile {
                profile_name,
                dry_run: false,
            },
        }
    }
}

/// Builds the confirmation modal for emptying the OS Trash (or previewing in Dry Run mode).
pub fn build_empty_trash_confirm_modal(
    lang: Language,
    item_count: usize,
    total_bytes: u64,
    broomie_pending_bytes: u64,
    active_mode: DeletionMode,
    scanning: bool,
) -> GuiConfirmModal {
    let is_dry_run = active_mode == DeletionMode::DryRun;
    let display_bytes = if item_count > 0 {
        total_bytes
    } else {
        total_bytes.max(broomie_pending_bytes)
    };
    let mut parts: Vec<String> = Vec::new();
    if scanning {
        parts.push(tr(lang, "recovery.trash.scanning_preflight").to_string());
    } else if item_count > 0 {
        parts.push(tr_plural_fmt(
            lang,
            "gui_p.empty_trash_confirm",
            item_count,
            &[("bytes", &format_bytes_localized(lang, display_bytes))],
        ));
    } else if broomie_pending_bytes > 0 {
        parts.push(tr_fmt(
            lang,
            "cleaner.trash_pending_notice",
            &[("size", &format_bytes_localized(lang, broomie_pending_bytes))],
        ));
    } else {
        parts.push(tr(lang, "gui.modal.permanently_delete_all_items_current").to_string());
    }
    if broomie_pending_bytes > 0 && (scanning || item_count > 0) {
        parts.push(tr_fmt(
            lang,
            "recovery.trash.broomie_pending_line",
            &[("size", &format_bytes_localized(lang, broomie_pending_bytes))],
        ));
    }
    if !scanning && (item_count > 0 || broomie_pending_bytes > 0) {
        parts.push(tr(lang, "recovery.trash.external_notice").to_string());
    }
    GuiConfirmModal {
        title: tr(
            lang,
            if is_dry_run {
                "recovery.trash.empty_dry_run_title"
            } else {
                "recovery.trash.empty_confirm_title"
            },
        )
        .to_string(),
        message: parts.join("\n\n"),
        is_danger: !is_dry_run,
        requires_checkbox: !is_dry_run,
        danger_acknowledged: is_dry_run,
        item_count: if scanning { 0 } else { item_count },
        total_bytes: if scanning { 0 } else { display_bytes },
        mode: Some(if is_dry_run {
            DeletionMode::DryRun
        } else {
            DeletionMode::Permanent
        }),
        action: GuiConfirmAction::EmptyTrash,
    }
}

/// Builds the Smart Care confirmation dialog for applying safe cleanup fixes.
pub fn build_smart_care_confirm_modal(
    lang: Language,
    items: Vec<CleanItem>,
    total_bytes: u64,
    dry_run: bool,
) -> GuiConfirmModal {
    let mode = if dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };
    let size_s = format_bytes_localized(lang, total_bytes);
    let message = tr_plural_fmt(
        lang,
        "gui_p.smart_care_move_trash",
        items.len(),
        &[("bytes", &size_s)],
    );
    GuiConfirmModal {
        title: tr(lang, "modal.confirm_smart_care_title").to_string(),
        message,
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::SmartCareApply { items, dry_run },
    }
}

/// Builds a confirmation modal before toggling Touch ID (`pam_tid.so`) for `sudo`.
pub fn build_touchid_confirm_modal(lang: Language, enabled: bool) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "elevation.confirm.touchid_title").to_string(),
        message: tr(
            lang,
            if enabled {
                "elevation.confirm.touchid_enable"
            } else {
                "elevation.confirm.touchid_disable"
            },
        )
        .to_string(),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::SetTouchId {
            enabled,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal before rewinding an Agent Flight Recorder CoW checkpoint.
pub fn build_rewind_flight_confirm_modal(
    lang: Language,
    session_id: String,
    harness_id: &str,
    cwd: &str,
    checkpoint_file_count: usize,
    terminate_agent: bool,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: format!("{} ({harness_id})", tr(lang, "flight.rewind_btn")),
        message: format!(
            "{}\n{session_id} · {checkpoint_file_count}",
            tr_fmt(lang, "flight.rewind_confirm", &[("cwd", cwd)])
        ),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: checkpoint_file_count.max(1),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::RewindAgentFlightSession {
            session_id,
            terminate_agent,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal before migrating a plaintext MCP env secret to OS Keychain.
pub fn build_migrate_mcp_secret_confirm_modal(
    lang: Language,
    config_path: PathBuf,
    server_name: String,
    env_var: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "mcp_sec.keychain_migrate_btn").to_string(),
        message: format!(
            "{} ({server_name} • {env_var} -> {})",
            tr(lang, "mcp_sec.secret_run_note"),
            config_path.display()
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::MigrateMcpSecretToKeychain {
            config_path,
            server_name,
            env_var,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal before executing a verified `broomie://plan/<hash>` cleanup proposal.
pub fn build_apply_signed_proposal_confirm_modal(
    lang: Language,
    proposal_hash: String,
    uri: &str,
    summary: String,
    item_count: usize,
    total_bytes: u64,
    mode: DeletionMode,
) -> GuiConfirmModal {
    let count_str = item_count.to_string();
    GuiConfirmModal {
        title: tr(lang, "proposal.approve_apply_btn").to_string(),
        message: format!(
            "{}\n\n{summary}",
            tr_fmt(
                lang,
                "proposal.apply_confirm",
                &[("uri", uri), ("count", &count_str)],
            )
        ),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: item_count.max(1),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::ApplySignedCleanupProposal {
            proposal_hash,
            summary,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal before running zero-loss worktree CoW reflink deduplication.
pub fn build_dedupe_worktree_reflinks_confirm_modal(
    lang: Language,
    repo_root: Option<PathBuf>,
    reclaimable_bytes: u64,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "worktree.dedupe_btn").to_string(),
        message: format!(
            "{}\n{}",
            tr(lang, "worktree.dedupe_confirm"),
            tr(lang, "worktree.dedupe_zero_loss")
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: reclaimable_bytes,
        mode: None,
        action: GuiConfirmAction::DeduplicateWorktreeReflinks {
            repo_root,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal before installing the opt-in `broomie-helper` service.
pub fn build_install_helper_confirm_modal(lang: Language) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "helper.install_btn").to_string(),
        message: format!(
            "{}\n\n{}",
            tr(lang, "helper.install_confirm"),
            tr(lang, "helper.zero_destructive_guarantee")
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::InstallHelperService { dry_run: false },
    }
}

/// Builds a confirmation modal before uninstalling the opt-in `broomie-helper` service.
pub fn build_uninstall_helper_confirm_modal(lang: Language) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "helper.uninstall_btn").to_string(),
        message: tr(lang, "helper.uninstall_confirm").to_string(),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::UninstallHelperService { dry_run: false },
    }
}

/// Builds a confirmation modal for executing a causal forensics quick remediation action.
pub fn build_forensics_remediate_confirm_modal(
    lang: Language,
    action: ForensicsRemediationAction,
) -> GuiConfirmModal {
    let detail = match &action {
        ForensicsRemediationAction::CleanCachePath {
            path,
            estimated_bytes,
            label,
        } => format!(
            "{label}: {} ({})",
            path.display(),
            format_bytes_localized(lang, *estimated_bytes)
        ),
        ForensicsRemediationAction::ReapOrphanMcp {
            pid,
            harness_id,
            label,
        } => {
            format!("{label}: PID {pid} ({harness_id})")
        }
        ForensicsRemediationAction::PruneWorktree {
            worktree_path,
            branch,
            label,
        } => format!(
            "{label}: {} [{}]",
            worktree_path.display(),
            branch.as_deref().unwrap_or("detached")
        ),
    };
    GuiConfirmModal {
        title: tr(lang, "forensics.title").to_string(),
        message: tr_fmt(lang, "forensics.remediate_confirm", &[("action", &detail)]),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ForensicsRemediate { action },
    }
}

/// Builds an auto-triggered File Locksmith modal when a clean/trash failure reports lock errors.
pub fn build_auto_locksmith_confirm_modal(
    lang: Language,
    failed_operation: String,
    target_paths: Vec<PathBuf>,
    lock_report: FileLockReport,
) -> GuiConfirmModal {
    let holder_count = lock_report.holders.len();
    let first_pid = lock_report.holders.first().map(|h| h.pid).unwrap_or(0);
    let first_name = lock_report
        .holders
        .first()
        .map(|h| h.process_name.as_str())
        .unwrap_or("process");
    let title = if holder_count <= 1 {
        tr_fmt(
            lang,
            "locks.modal_title",
            &[("pid", &first_pid.to_string())],
        )
    } else {
        tr_plural_fmt(lang, "gui_p.monitor.locks_modal_title", holder_count, &[])
    };
    let message = tr_plural_fmt(
        lang,
        "gui_p.locks_modal_body",
        holder_count,
        &[
            ("op", &failed_operation),
            ("name", first_name),
            ("pid", &first_pid.to_string()),
        ],
    );
    GuiConfirmModal {
        title,
        message,
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: target_paths.len().max(holder_count).max(1),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::CloseLocksAndRetry {
            failed_operation,
            target_paths,
            lock_report: Box::new(lock_report),
        },
    }
}

/// Builds an opt-in confirmation modal for Wipe Free Space with mandatory SSD/NVMe wear advisory.
pub fn build_wipe_free_space_confirm_modal(
    lang: Language,
    options: WipeFreeSpaceOptions,
) -> GuiConfirmModal {
    let bytes = options.max_bytes.unwrap_or(512 * 1024 * 1024);
    let path_str = options.target_dir.display().to_string();
    let confirm_text = tr_fmt(
        lang,
        "cleaner.wipe_free_confirm",
        &[
            ("bytes", &format_bytes_localized(lang, bytes)),
            ("path", &path_str),
        ],
    );
    let ssd_warn = tr(lang, "cleaner.wipe_free_ssd_warning");
    GuiConfirmModal {
        title: tr(lang, "cleaner.wipe_free_title").to_string(),
        message: format!("{confirm_text}\n\n{ssd_warn}"),
        is_danger: !options.dry_run,
        requires_checkbox: !options.dry_run,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: bytes,
        mode: Some(if options.dry_run {
            DeletionMode::DryRun
        } else {
            DeletionMode::Permanent
        }),
        action: GuiConfirmAction::WipeFreeSpace {
            options: Box::new(options),
        },
    }
}

/// Builds a confirmation modal to encrypt & move a suspicious file into the Quarantine Vault.
pub fn build_quarantine_file_confirm_modal(
    lang: Language,
    path: PathBuf,
    reason: String,
    rule_id: String,
    severity: String,
) -> GuiConfirmModal {
    let path_str = path.display().to_string();
    GuiConfirmModal {
        title: tr(lang, "quarantine.quarantine_btn").to_string(),
        message: tr_fmt(
            lang,
            "quarantine.quarantine_confirm",
            &[("path", &path_str)],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::QuarantineFile {
            path,
            reason,
            rule_id,
            severity,
        },
    }
}

/// Builds a confirmation modal to decrypt & restore an entry from the Quarantine Vault.
pub fn build_restore_quarantine_confirm_modal(
    lang: Language,
    entry_id: String,
    original_path: PathBuf,
    dest_override: Option<PathBuf>,
    size_bytes: u64,
    dry_run: bool,
) -> GuiConfirmModal {
    let target_str = dest_override
        .as_ref()
        .unwrap_or(&original_path)
        .display()
        .to_string();
    GuiConfirmModal {
        title: tr(lang, "quarantine.restore_btn").to_string(),
        message: tr_fmt(lang, "quarantine.restore_confirm", &[("path", &target_str)]),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: size_bytes,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::RestoreQuarantinedFile {
            entry_id,
            original_path,
            dest_override,
            conflict_policy: ConflictPolicy::Rename,
            dry_run,
        },
    }
}

/// Builds a danger confirmation modal to permanently purge an encrypted Quarantine blob.
pub fn build_purge_quarantine_confirm_modal(
    lang: Language,
    entry_id: String,
    size_bytes: u64,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "quarantine.purge_btn").to_string(),
        message: tr_fmt(lang, "quarantine.purge_confirm", &[("id", &entry_id)]),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: size_bytes,
        mode: None,
        action: GuiConfirmAction::PurgeQuarantinedFile { entry_id },
    }
}

/// Builds a confirmation modal for reversible App Sleep.
pub fn build_sleep_app_confirm_modal(
    lang: Language,
    app_id: String,
    display_name: String,
    pids: Vec<u32>,
    unit_names: Vec<String>,
) -> GuiConfirmModal {
    let count = pids.len().max(1);
    GuiConfirmModal {
        title: tr(lang, "sleep.sleep_btn").to_string(),
        message: tr_plural_fmt(
            lang,
            "gui_p.opt.sleep_confirm",
            count,
            &[("name", &display_name)],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: pids.len().max(1),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::SleepApp {
            app_id,
            display_name,
            pids,
            unit_names,
            dry_run: false,
        },
    }
}

/// Builds a confirmation modal for sequential Batch Silent Uninstall Queue execution.
pub fn build_batch_uninstall_confirm_modal(
    lang: Language,
    items: Vec<BatchUninstallItem>,
    dry_run: bool,
) -> GuiConfirmModal {
    let total_bytes = items
        .iter()
        .filter_map(|it| it.app.estimated_size_bytes)
        .fold(0u64, |acc, b| acc.saturating_add(b));
    GuiConfirmModal {
        title: tr(lang, "uninstaller.batch_title").to_string(),
        message: format!(
            "{} ({})",
            tr(lang, "uninstaller.batch_sequential_note"),
            items.len()
        ),
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::BatchSilentUninstall { items, dry_run },
    }
}

/// Builds a confirmation modal before installing parsed Winapp2.ini dataset rules.
pub fn build_winapp2_import_confirm_modal(
    lang: Language,
    source_label: String,
    ini_content: String,
    expected_sha256: Option<String>,
) -> GuiConfirmModal {
    let section_count = ini_content
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed.starts_with('[') && trimmed.ends_with(']')
        })
        .count()
        .max(1);
    let mut message = format!("{} ({source_label})", tr(lang, "winapp2.import_btn"));
    if let Some(ref sha) = expected_sha256 {
        let verified = tr_fmt(lang, "winapp2.sha256_verified", &[("sha256", sha)]);
        message.push_str(&format!("\n{verified}"));
    }
    GuiConfirmModal {
        title: tr(lang, "winapp2.title").to_string(),
        message,
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: section_count,
        total_bytes: ini_content.len() as u64,
        mode: None,
        action: GuiConfirmAction::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
        },
    }
}

/// Builds a confirmation modal gating destructive `snapper rollback` execution.
pub fn build_snapper_rollback_confirm_modal(
    lang: Language,
    config_name: String,
    snapshot_id: u64,
    dry_run: bool,
) -> GuiConfirmModal {
    let id_str = snapshot_id.to_string();
    let cmd_preview = format!("snapper -c {config_name} rollback {id_str}");
    let mut message = tr_fmt(
        lang,
        "snapper.rollback_confirm",
        &[("config", &config_name), ("id", &id_str)],
    );
    message.push('\n');
    message.push_str(&tr_fmt(
        lang,
        "snapper.dry_run_preview",
        &[("cmd", &cmd_preview)],
    ));
    GuiConfirmModal {
        title: tr(lang, "snapper.rollback_btn").to_string(),
        message,
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::RollbackSnapperSnapshot {
            config_name,
            snapshot_id,
            dry_run,
        },
    }
}

/// Builds a confirmation modal before executing Emergency Pre-Failure Evacuation copy-out.
pub fn build_emergency_evacuation_confirm_modal(
    lang: Language,
    plan: EmergencyEvacuationPlan,
    dest_dir: PathBuf,
    allow_unknown_destination: bool,
    include_disk_image_fallback: bool,
    dry_run: bool,
) -> GuiConfirmModal {
    let selected_count = plan.items.iter().filter(|i| i.selected).count().max(1);
    let selected_bytes: u64 = plan
        .items
        .iter()
        .filter(|i| i.selected)
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let items_phrase = tr_plural_fmt(lang, "gui_p.prioritized_assets", selected_count, &[]);
    let bytes_s = format_bytes_localized(lang, selected_bytes);
    let dest_s = dest_dir.display().to_string();
    GuiConfirmModal {
        title: tr(lang, "evac.run_btn").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.modal.evac_confirm",
            &[
                ("items", &items_phrase),
                ("bytes", &bytes_s),
                ("dest", &dest_s),
            ],
        ),
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: selected_count,
        total_bytes: selected_bytes,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::ExecuteEmergencyEvacuation {
            plan: Box::new(plan),
            dest_dir,
            allow_unknown_destination,
            include_disk_image_fallback,
            dry_run,
        },
    }
}

/// Builds a confirmation modal before writing `ddrescue --fill-mode` markers into a `.img`.
pub fn build_ddrescue_fill_mode_confirm_modal(
    lang: Language,
    image_path: PathBuf,
    mapfile_path: PathBuf,
    marker: String,
    dry_run: bool,
) -> GuiConfirmModal {
    let message = format!(
        "{}\n{}: {}\n{}: {}\nMarker: {}",
        tr(lang, "ddrescue.fill_mode_label"),
        tr(lang, "recovery.imaging.create"),
        image_path.display(),
        tr(lang, "recovery.imaging.resume_map"),
        mapfile_path.display(),
        marker
    );
    GuiConfirmModal {
        title: tr(lang, "ddrescue.fill_mode_label").to_string(),
        message,
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::ApplyDdrescueFillMode {
            image_path,
            mapfile_path,
            marker,
            dry_run,
        },
    }
}

/// Builds a confirmation modal gating live multi-host cascading upgrades (`ApplyRemoteUpgrade`).
pub fn build_remote_upgrade_confirm_modal(
    lang: Language,
    hosts: Vec<String>,
    dry_run: bool,
) -> GuiConfirmModal {
    let hosts_preview = hosts.join(", ");
    let action_lbl = tr(
        lang,
        if dry_run {
            "homelab.remote_upgrade_dry"
        } else {
            "homelab.remote_upgrade_apply"
        },
    );
    GuiConfirmModal {
        title: tr(lang, "homelab.remote_upgrade_title").to_string(),
        message: format!("{action_lbl}: {hosts_preview}"),
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: hosts.len().max(1),
        total_bytes: 0,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::ApplyRemoteUpgrade { hosts, dry_run },
    }
}

/// Builds a confirmation modal gating live streaming MP4 repair (`RepairMp4Streaming`).
pub fn build_mp4_repair_streaming_confirm_modal(
    lang: Language,
    broken_path: PathBuf,
    reference_path: PathBuf,
    output_path: PathBuf,
    strategy: MdatStrategy,
    dry_run: bool,
) -> GuiConfirmModal {
    let message = format!(
        "{}\n{}: {}\n{}: {}\nOutput: {}",
        tr(lang, "untrunc.repair_btn"),
        tr(lang, "recovery.mp4_repair.broken"),
        broken_path.display(),
        tr(lang, "recovery.mp4_repair.reference"),
        reference_path.display(),
        output_path.display(),
    );
    GuiConfirmModal {
        title: tr(lang, "recovery.mp4_repair.title").to_string(),
        message,
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::RepairMp4Streaming {
            broken_path,
            reference_path,
            output_path,
            strategy,
            dry_run,
        },
    }
}

/// Builds a confirmation modal gating live ACR camera video stitching (`StitchCameraVideoAcr`).
pub fn build_acr_stitch_confirm_modal(
    lang: Language,
    source_path: PathBuf,
    output_dir: PathBuf,
    options: AcrStitchOptions,
    unlocked_session_id: Option<String>,
) -> GuiConfirmModal {
    let dry_run = options.dry_run;
    let message = format!(
        "{}\n{}: {}\n{}: {}",
        tr(lang, "acr.stitch_btn"),
        tr(lang, "recovery.scan.source_label"),
        source_path.display(),
        tr(lang, "evac.dest_label"),
        output_dir.display(),
    );
    GuiConfirmModal {
        title: tr(lang, "acr.title").to_string(),
        message,
        is_danger: !dry_run,
        requires_checkbox: !dry_run,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: dry_run.then_some(DeletionMode::DryRun),
        action: GuiConfirmAction::StitchCameraVideoAcr {
            source_path,
            output_dir,
            options,
            unlocked_session_id,
        },
    }
}

/// Builds a confirmation modal gating live WSL VHDX compaction (`CompactWslVhdx`).
pub fn build_compact_wsl_vhdx_confirm_modal(
    lang: Language,
    prune_docker: bool,
    distros: Vec<String>,
) -> GuiConfirmModal {
    let msg_key = if prune_docker {
        "wsl_compact.confirm_docker_msg"
    } else {
        "wsl_compact.confirm_msg"
    };
    GuiConfirmModal {
        title: tr(lang, "wsl_compact.confirm_title").to_string(),
        message: tr(lang, msg_key).to_string(),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: distros.len().max(1),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::CompactWslVhdx {
            prune_docker,
            distros,
        },
    }
}

/// Builds a confirmation modal gating arbitrary shell execution for a custom disk hook.
pub fn build_run_custom_disk_hook_confirm_modal(
    lang: Language,
    hook_id: String,
    hook_label: String,
    command_template: String,
    target_path: PathBuf,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "custom_hook.confirm_title").to_string(),
        message: tr_fmt(
            lang,
            "custom_hook.confirm_msg",
            &[
                ("label", &hook_label),
                ("target", &target_path.display().to_string()),
                ("template", &command_template),
            ],
        ),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::RunCustomDiskHook {
            hook_id,
            hook_label,
            command_template,
            target_path,
        },
    }
}

/// Builds a confirmation modal gating graceful (`SIGTERM`) or forced (`SIGKILL`) process termination.
pub fn build_quit_monitor_process_confirm_modal(
    lang: Language,
    pid: u32,
    name: String,
    force: bool,
) -> GuiConfirmModal {
    let pid_str = pid.to_string();
    let signal_label = if force { "SIGKILL" } else { "SIGTERM" };
    GuiConfirmModal {
        title: if force {
            tr(lang, "monitor.force_kill_confirm_title").to_string()
        } else {
            tr(lang, "monitor.quit_confirm_title").to_string()
        },
        message: tr_fmt(
            lang,
            "monitor.quit_confirm_msg",
            &[("name", &name), ("pid", &pid_str), ("signal", signal_label)],
        ),
        is_danger: true,
        requires_checkbox: force,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::QuitMonitorProcess { pid, name, force },
    }
}
