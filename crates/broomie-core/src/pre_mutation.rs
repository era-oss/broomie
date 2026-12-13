//! Unified pre-mutation snapshot guard, smart-default trigger policy, and rollback helpers.
//!
//! Coordinates OS-native copy-on-write / volume snapshots (`Btrfs` Snapper/direct, `ZFS`, `APFS`,
//! `Windows VSS`) and `Auto-CoW-Vault` fallback via `broomie_recovery` before high-impact
//! workspace/system mutations (`CleanItems`, `UninstallApp`, `DeduplicateFiles`, `ApplyOptimization`).

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use broomie_analyzer::DedupeAction;
use broomie_cleaners::{CleanItem, RiskLevel};
use broomie_platform::StandardPaths;
use broomie_recovery::vault::windows_vault_security_block;
use broomie_recovery::{
    PreMutationCommandRunner, PreMutationRollbackResult, PreMutationSnapshotProvider,
    PreMutationSnapshotRequest, RecoveryError, SnapshotPruneReport, SnapshotRef,
    SnapshotRetentionPolicy, SystemPreMutationRunner, create_pre_mutation_snapshot_with_runner,
    prune_broomie_snapshots_with_runner, rollback_pre_mutation_snapshot_with_runner,
};

use crate::config::DeletionMode;
use crate::error::BroomieError;
use crate::optimizer::{OptimizationRecommendation, OptimizationRisk};

/// Default byte threshold above which `SmartDefault` automatically creates a pre-mutation snapshot
/// (`1 GiB = 1,073,741,824 bytes`).
pub const DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;

/// Default maximum number of Broomie-owned snapshots retained per provider during auto-rotation.
pub const DEFAULT_PRE_MUTATION_MAX_SNAPSHOTS: Option<usize> = Some(10);

/// Default maximum age in seconds (7 days) for Broomie-owned snapshots during auto-rotation.
pub const DEFAULT_PRE_MUTATION_MAX_AGE_SECS: Option<u64> = Some(7 * 24 * 3600);

/// Default byte quota (`8 GiB`) for the `Auto-CoW-Vault` pre-mutation fallback store.
pub const DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Legacy v1.2.x default vault quota (`2 GiB`) still honored for automatic scaling when
/// persisted in older `config.toml` files without an explicit custom override.
const LEGACY_DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Volume headroom reserved when scaling the default Auto-CoW-Vault budget on non-CoW volumes.
const VAULT_AUTO_HEADROOM_RESERVE_BYTES: u64 = 512 * 1024 * 1024;

/// Minimum metadata headroom required on CoW-capable volumes when scaling past the baseline quota.
const VAULT_COW_MIN_METADATA_BYTES: u64 = 64 * 1024 * 1024;

/// Operator override controlling when pre-mutation snapshots are required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PreMutationMode {
    /// Auto-enable snapshots for `Caution`/`HighRisk` plans, `Uninstall`, `Permanent`/`Shred`
    /// deletions, or operations totaling more than 1 GiB; skip small `Safe` trash cleans.
    #[default]
    SmartDefault,
    /// Always create a pre-mutation snapshot before non-dry-run mutations (`--snapshot`).
    ForceSnapshot,
    /// Skip pre-mutation snapshots even when high-risk triggers match (`--no-snapshot`).
    NoSnapshot,
}

impl PreMutationMode {
    /// Resolves CLI `--snapshot` / `--no-snapshot` flags into a [`PreMutationMode`].
    pub fn from_cli_flags(snapshot: bool, no_snapshot: bool) -> Result<Self, BroomieError> {
        match (snapshot, no_snapshot) {
            (true, true) => Err(BroomieError::Other(
                "--snapshot and --no-snapshot are mutually exclusive".to_string(),
            )),
            (true, false) => Ok(Self::ForceSnapshot),
            (false, true) => Ok(Self::NoSnapshot),
            (false, false) => Ok(Self::SmartDefault),
        }
    }
}

/// Persistent and runtime policy configuring [`PreMutationGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PreMutationSnapshotPolicy {
    /// Snapshot enforcement mode (`SmartDefault`, `ForceSnapshot`, or `NoSnapshot`).
    pub mode: PreMutationMode,
    /// Byte threshold (`total_bytes > size_threshold_bytes`) that auto-enables snapshots under
    /// `SmartDefault`. Defaults to 1 GiB (`1_073_741_824`).
    pub size_threshold_bytes: u64,
    /// Maximum Broomie-owned snapshots to keep per provider when rotating (`None` = unlimited).
    pub max_snapshots: Option<usize>,
    /// Maximum snapshot age in seconds during auto-rotation (`None` = unlimited).
    pub max_age_secs: Option<u64>,
    /// Maximum byte quota for Auto-CoW-Vault fallback protection.
    pub vault_max_bytes: u64,
    /// Whether `Auto-CoW-Vault` fallback is allowed when native volume snapshots are unavailable.
    pub allow_cow_vault_fallback: bool,
    /// Optional explicit Auto-CoW-Vault root directory override.
    pub vault_root_override: Option<PathBuf>,
    /// Optional explicit snapshot backend override.
    pub preferred_provider: Option<PreMutationSnapshotProvider>,
}

impl Default for PreMutationSnapshotPolicy {
    fn default() -> Self {
        Self {
            mode: PreMutationMode::SmartDefault,
            size_threshold_bytes: DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES,
            max_snapshots: DEFAULT_PRE_MUTATION_MAX_SNAPSHOTS,
            max_age_secs: DEFAULT_PRE_MUTATION_MAX_AGE_SECS,
            vault_max_bytes: DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES,
            allow_cow_vault_fallback: true,
            vault_root_override: None,
            preferred_provider: None,
        }
    }
}

/// Logical mutation family guarded by [`PreMutationGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreMutationOperationKind {
    Clean,
    Uninstall,
    Deduplicate,
    Optimize,
}

impl PreMutationOperationKind {
    /// Stable lowercase label embedded in snapshot names and errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Uninstall => "uninstall",
            Self::Deduplicate => "dedupe",
            Self::Optimize => "optimize",
        }
    }
}

/// Normalized summary of a pending filesystem or system mutation evaluated by [`PreMutationGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreMutationPlan {
    pub operation: PreMutationOperationKind,
    pub label: String,
    pub target_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub deletion_mode: Option<DeletionMode>,
    pub has_caution_or_high_risk: bool,
    pub dry_run: bool,
    /// Whether Auto-CoW-Vault file copying is permitted for this plan (disabled for
    /// whole-filesystem/kernel commands that have no bounded user files).
    pub allow_cow_vault_for_plan: bool,
}

impl PreMutationPlan {
    /// Builds a guard plan for `CleanItems` / `CleanItemsElevated`.
    #[must_use]
    pub fn for_clean_items(items: &[CleanItem], mode: DeletionMode) -> Self {
        let mut total_bytes = 0u64;
        let mut has_caution = false;
        let mut has_file_target = false;
        let mut target_paths = Vec::with_capacity(items.len());
        for item in items {
            total_bytes = total_bytes.saturating_add(item.size_bytes);
            if item.risk == RiskLevel::Caution {
                has_caution = true;
            }
            if matches!(
                item.method,
                broomie_cleaners::CleanMethod::FileDelete
                    | broomie_cleaners::CleanMethod::SqliteVacuum
                    | broomie_cleaners::CleanMethod::SqliteDomainPrune { .. }
            ) {
                has_file_target = true;
                target_paths.push(item.path.clone());
            }
        }
        let deletion_mode = if mode == DeletionMode::DryRun {
            Some(DeletionMode::DryRun)
        } else if has_file_target {
            Some(mode)
        } else {
            None
        };
        Self {
            operation: PreMutationOperationKind::Clean,
            label: format!("clean-{}items", items.len()),
            target_paths,
            total_bytes,
            deletion_mode,
            has_caution_or_high_risk: has_caution,
            dry_run: mode == DeletionMode::DryRun,
            allow_cow_vault_for_plan: has_file_target,
        }
    }

    /// Builds a guard plan for `UninstallApp`.
    #[must_use]
    pub fn for_uninstall(
        app_label: impl AsRef<str>,
        items: &[CleanItem],
        mode: DeletionMode,
    ) -> Self {
        let mut total_bytes = 0u64;
        let mut has_caution = false;
        let mut target_paths = Vec::with_capacity(items.len());
        for item in items {
            total_bytes = total_bytes.saturating_add(item.size_bytes);
            if item.risk == RiskLevel::Caution {
                has_caution = true;
            }
            target_paths.push(item.path.clone());
        }
        let clean_slug: String = app_label
            .as_ref()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(40)
            .collect();
        Self {
            operation: PreMutationOperationKind::Uninstall,
            label: format!("uninstall-{}", clean_slug.trim_matches('-')),
            target_paths,
            total_bytes,
            deletion_mode: Some(mode),
            has_caution_or_high_risk: has_caution,
            dry_run: mode == DeletionMode::DryRun,
            allow_cow_vault_for_plan: true,
        }
    }

    /// Builds a guard plan for `DeduplicateGroupZeroLoss` (`DeduplicateFiles`).
    #[must_use]
    pub fn for_deduplicate(targets: &[PathBuf], action: DedupeAction, dry_run: bool) -> Self {
        let total_bytes = targets.iter().fold(0u64, |acc, p| {
            let sz = std::fs::symlink_metadata(p).map(|m| m.len()).unwrap_or(0);
            acc.saturating_add(sz)
        });
        let deletion_mode = match action {
            DedupeAction::Trash => Some(DeletionMode::Trash),
            DedupeAction::Hardlink | DedupeAction::Reflink => Some(DeletionMode::Permanent),
            DedupeAction::ExtentDedupe => None,
        };
        Self {
            operation: PreMutationOperationKind::Deduplicate,
            label: format!("dedupe-{}", targets.len()),
            target_paths: targets.to_vec(),
            total_bytes,
            deletion_mode,
            has_caution_or_high_risk: false,
            dry_run,
            allow_cow_vault_for_plan: true,
        }
    }

    /// Builds a guard plan for `ApplyOptimization`.
    #[must_use]
    pub fn for_optimization(
        recommendation: &OptimizationRecommendation,
        target_paths: Vec<PathBuf>,
        allow_cow_vault_for_plan: bool,
        dry_run: bool,
    ) -> Self {
        let total_bytes = target_paths.iter().fold(0u64, |acc, p| {
            let sz = std::fs::symlink_metadata(p)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .unwrap_or(0);
            acc.saturating_add(sz)
        });
        Self {
            operation: PreMutationOperationKind::Optimize,
            label: format!("opt-{}", sanitize_label_fragment(&recommendation.id)),
            target_paths,
            total_bytes,
            deletion_mode: None,
            has_caution_or_high_risk: recommendation.risk == OptimizationRisk::Caution,
            dry_run,
            allow_cow_vault_for_plan,
        }
    }
}

/// Outcome disposition computed by [`PreMutationGuard::protect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreMutationDecision {
    Created,
    SkippedDryRun,
    SkippedByPolicy,
    SkippedSmallSafeTrash,
    SkippedNoExistingTargets,
}

/// Result returned by [`PreMutationGuard::protect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMutationOutcome {
    pub decision: PreMutationDecision,
    pub snapshot_ref: Option<SnapshotRef>,
    /// Compact JSON serialized [`SnapshotRef`] ready for `audit_logs.snapshot_ref`.
    pub snapshot_ref_json: Option<String>,
    /// Number of older Broomie-owned snapshots pruned during auto-rotation.
    pub pruned_count: usize,
    pub detail: String,
}

impl PreMutationOutcome {
    fn skipped(decision: PreMutationDecision, detail: impl Into<String>) -> Self {
        Self {
            decision,
            snapshot_ref: None,
            snapshot_ref_json: None,
            pruned_count: 0,
            detail: detail.into(),
        }
    }
}

/// Unified pre-mutation snapshot orchestrator invoked before mutating backend operations.
#[derive(Clone)]
pub struct PreMutationGuard {
    policy: PreMutationSnapshotPolicy,
    vault_root: PathBuf,
    registry_dir: PathBuf,
    runner: Arc<dyn PreMutationCommandRunner + Send + Sync>,
}

impl std::fmt::Debug for PreMutationGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreMutationGuard")
            .field("policy", &self.policy)
            .field("vault_root", &self.vault_root)
            .field("registry_dir", &self.registry_dir)
            .finish_non_exhaustive()
    }
}

impl PreMutationGuard {
    /// Creates a [`PreMutationGuard`] configured from `paths` and `policy` using the host OS runner.
    #[must_use]
    pub fn new(paths: &StandardPaths, policy: PreMutationSnapshotPolicy) -> Self {
        Self::with_runner(paths, policy, Arc::new(SystemPreMutationRunner))
    }

    /// Creates a [`PreMutationGuard`] with a custom [`PreMutationCommandRunner`] (primarily for tests).
    #[must_use]
    pub fn with_runner(
        paths: &StandardPaths,
        policy: PreMutationSnapshotPolicy,
        runner: Arc<dyn PreMutationCommandRunner + Send + Sync>,
    ) -> Self {
        let vault_root = policy
            .vault_root_override
            .clone()
            .unwrap_or_else(|| paths.data_dir.join("pre_mutation_vault"));
        Self {
            policy,
            vault_root,
            registry_dir: paths.state_dir.clone(),
            runner,
        }
    }

    /// Returns the active snapshot policy.
    #[must_use]
    pub const fn policy(&self) -> &PreMutationSnapshotPolicy {
        &self.policy
    }

    /// Evaluates whether a snapshot is required under [`PreMutationSnapshotPolicy`] without
    /// inspecting disk targets or executing side effects.
    #[must_use]
    pub fn requires_snapshot(&self, plan: &PreMutationPlan) -> bool {
        if plan.dry_run || plan.deletion_mode == Some(DeletionMode::DryRun) {
            return false;
        }
        match self.policy.mode {
            PreMutationMode::NoSnapshot => false,
            PreMutationMode::ForceSnapshot => true,
            PreMutationMode::SmartDefault => {
                plan.has_caution_or_high_risk
                    || plan.operation == PreMutationOperationKind::Uninstall
                    || matches!(
                        plan.deletion_mode,
                        Some(DeletionMode::Permanent | DeletionMode::Shred)
                    )
                    || plan.total_bytes > self.policy.size_threshold_bytes
            }
        }
    }

    /// Protects the planned mutation according to policy, failing closed if a required snapshot fails.
    pub fn protect(&self, plan: &PreMutationPlan) -> Result<PreMutationOutcome, BroomieError> {
        if plan.dry_run || plan.deletion_mode == Some(DeletionMode::DryRun) {
            return Ok(PreMutationOutcome::skipped(
                PreMutationDecision::SkippedDryRun,
                "dry-run never creates pre-mutation snapshots",
            ));
        }
        match self.policy.mode {
            PreMutationMode::NoSnapshot => {
                return Ok(PreMutationOutcome::skipped(
                    PreMutationDecision::SkippedByPolicy,
                    "pre-mutation snapshot disabled by NoSnapshot (--no-snapshot) policy",
                ));
            }
            PreMutationMode::SmartDefault if !self.requires_snapshot(plan) => {
                return Ok(PreMutationOutcome::skipped(
                    PreMutationDecision::SkippedSmallSafeTrash,
                    "small Safe non-destructive plan skipped pre-mutation snapshot under SmartDefault",
                ));
            }
            PreMutationMode::SmartDefault | PreMutationMode::ForceSnapshot => {}
        }

        let Some((target_root, request_targets)) = resolve_plan_targets(plan)? else {
            return Ok(PreMutationOutcome::skipped(
                PreMutationDecision::SkippedNoExistingTargets,
                "no existing non-symlink filesystem targets to snapshot",
            ));
        };

        let request = self.build_request(plan, target_root.clone(), request_targets)?;
        let vault_hint = request
            .vault_root
            .as_deref()
            .map(|dir| format!(" (Auto-CoW-Vault directory `{}`)", dir.display()))
            .unwrap_or_default();
        let snap_ref = create_pre_mutation_snapshot_with_runner(&request, self.runner.as_ref())
            .map_err(|err| snapshot_refusal(plan, &err, &vault_hint, cfg!(windows)))?;

        let snap_json = snap_ref.to_json()?;
        let mut pruned_count = 0usize;
        match self.prune_after_snapshot(
            &target_root,
            snap_ref.provider,
            &request.vault_root,
            request.vault_max_bytes,
        ) {
            Ok(report) => pruned_count = report.pruned_ids.len(),
            Err(err) => {
                tracing::warn!(%err, provider = %snap_ref.provider.as_str(), "post-snapshot rotation failed");
            }
        }

        Ok(PreMutationOutcome {
            decision: PreMutationDecision::Created,
            detail: format!(
                "created {} pre-mutation snapshot `{}`",
                snap_ref.provider.as_str(),
                snap_ref.id
            ),
            snapshot_ref: Some(snap_ref),
            snapshot_ref_json: Some(snap_json),
            pruned_count,
        })
    }

    fn build_request(
        &self,
        plan: &PreMutationPlan,
        target_root: PathBuf,
        target_paths: Vec<PathBuf>,
    ) -> Result<PreMutationSnapshotRequest, BroomieError> {
        let vault_root = prepare_non_symlink_dir(&self.vault_root, plan)?;
        let effective_vault_max_bytes = self.effective_vault_max_bytes(plan, &vault_root);
        let mut req =
            PreMutationSnapshotRequest::new(target_root, sanitize_label_fragment(&plan.label));
        req.target_paths = target_paths;
        req.preferred_provider = self.policy.preferred_provider;
        req.vault_root = Some(vault_root);
        req.vault_max_bytes = effective_vault_max_bytes;
        req.allow_cow_vault_fallback =
            self.policy.allow_cow_vault_fallback && plan.allow_cow_vault_for_plan;
        req.registry_dir = Some(self.registry_dir.clone());
        req.dry_run = false;
        Ok(req)
    }

    fn effective_vault_max_bytes(&self, plan: &PreMutationPlan, vault_root: &Path) -> u64 {
        let configured = self.policy.vault_max_bytes;
        let using_default_quota = configured == DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
            || configured == LEGACY_DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES;
        if !using_default_quota {
            return configured;
        }
        let baseline = configured.max(DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES);
        let required_with_margin = plan.total_bytes.saturating_add(plan.total_bytes / 10);
        if required_with_margin <= baseline {
            return baseline;
        }
        let is_cow_fs = self
            .runner
            .detect_target_fs(vault_root)
            .is_ok_and(|d| is_cow_capable_fs_type(&d.fs_type));
        let disk_avail = broomie_recovery::safety::available_space_bytes(vault_root).ok();
        resolve_effective_vault_max_bytes(configured, plan.total_bytes, is_cow_fs, disk_avail)
    }

    fn prune_after_snapshot(
        &self,
        target_root: &Path,
        provider: PreMutationSnapshotProvider,
        vault_root: &Option<PathBuf>,
        effective_vault_max_bytes: u64,
    ) -> Result<SnapshotPruneReport, BroomieError> {
        let policy = SnapshotRetentionPolicy {
            max_snapshots: self.policy.max_snapshots,
            max_age_secs: self.policy.max_age_secs,
            vault_max_bytes: effective_vault_max_bytes,
            target_root: Some(target_root.to_path_buf()),
            providers: vec![provider],
            vault_root: vault_root.clone(),
            registry_dir: Some(self.registry_dir.clone()),
            dry_run: false,
            ..SnapshotRetentionPolicy::default()
        };
        Ok(prune_broomie_snapshots_with_runner(
            &policy,
            self.runner.as_ref(),
        )?)
    }

    /// Rolls back or restores files using this guard's configured command runner.
    pub fn rollback(
        &self,
        snapshot_ref: &SnapshotRef,
    ) -> Result<PreMutationRollbackResult, BroomieError> {
        rollback_pre_mutation_snapshot_with(snapshot_ref, false, self.runner.as_ref())
    }
}

/// Rolls back or restores files from a serialized or parsed [`SnapshotRef`].
pub fn rollback_pre_mutation_snapshot(
    snapshot_ref: &SnapshotRef,
) -> Result<PreMutationRollbackResult, BroomieError> {
    Ok(rollback_pre_mutation_snapshot_with_runner(
        snapshot_ref,
        false,
        &SystemPreMutationRunner,
    )?)
}

/// Rolls back a [`SnapshotRef`] using a custom [`PreMutationCommandRunner`].
pub fn rollback_pre_mutation_snapshot_with(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, BroomieError> {
    Ok(rollback_pre_mutation_snapshot_with_runner(
        snapshot_ref,
        dry_run,
        runner,
    )?)
}

/// Rotates Broomie-owned snapshots matching `policy`.
pub fn prune_pre_mutation_snapshots(
    paths: &StandardPaths,
    policy: &PreMutationSnapshotPolicy,
    dry_run: bool,
) -> Result<SnapshotPruneReport, BroomieError> {
    let vault_root = policy
        .vault_root_override
        .clone()
        .unwrap_or_else(|| paths.data_dir.join("pre_mutation_vault"));
    let ret = SnapshotRetentionPolicy {
        max_snapshots: policy.max_snapshots,
        max_age_secs: policy.max_age_secs,
        vault_max_bytes: policy.vault_max_bytes,
        target_root: None,
        providers: policy.preferred_provider.into_iter().collect(),
        vault_root: Some(vault_root),
        registry_dir: Some(paths.state_dir.clone()),
        dry_run,
        ..SnapshotRetentionPolicy::default()
    };
    Ok(prune_broomie_snapshots_with_runner(
        &ret,
        &SystemPreMutationRunner,
    )?)
}

/// Builds a [`PreMutationSnapshotRequest`] from a [`PreMutationPlan`] and paths for diagnostics/inspection.
pub fn build_pre_mutation_request(
    paths: &StandardPaths,
    policy: &PreMutationSnapshotPolicy,
    plan: &PreMutationPlan,
) -> Result<Option<PreMutationSnapshotRequest>, BroomieError> {
    let Some((target_root, target_paths)) = resolve_plan_targets(plan)? else {
        return Ok(None);
    };
    let guard = PreMutationGuard::new(paths, policy.clone());
    Ok(Some(guard.build_request(
        plan,
        target_root,
        target_paths,
    )?))
}

fn is_cow_capable_fs_type(fs_type: &str) -> bool {
    matches!(
        fs_type.to_ascii_lowercase().as_str(),
        "btrfs" | "apfs" | "xfs" | "refs" | "bcachefs"
    )
}

fn resolve_effective_vault_max_bytes(
    configured_quota: u64,
    plan_total_bytes: u64,
    is_cow_fs: bool,
    disk_available_bytes: Option<u64>,
) -> u64 {
    let using_default_quota = configured_quota == DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
        || configured_quota == LEGACY_DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES;
    if !using_default_quota {
        return configured_quota;
    }
    let baseline = configured_quota.max(DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES);
    let required_with_margin = plan_total_bytes.saturating_add(plan_total_bytes / 10);
    if required_with_margin <= baseline {
        return baseline;
    }
    if is_cow_fs {
        return match disk_available_bytes {
            Some(avail) if avail < VAULT_COW_MIN_METADATA_BYTES => baseline,
            _ => baseline.max(required_with_margin),
        };
    }
    match disk_available_bytes {
        Some(avail) => {
            let safe_ceiling = avail.saturating_sub(VAULT_AUTO_HEADROOM_RESERVE_BYTES);
            if safe_ceiling >= required_with_margin {
                baseline.max(required_with_margin)
            } else {
                baseline
            }
        }
        None => baseline,
    }
}

fn prepare_non_symlink_dir(path: &Path, plan: &PreMutationPlan) -> Result<PathBuf, BroomieError> {
    std::fs::create_dir_all(path).map_err(|io| {
        security_io_refusal(plan, &io, None, cfg!(windows)).unwrap_or(BroomieError::Io(io))
    })?;
    std::fs::canonicalize(path).or_else(|io| {
        if let Some(err) = security_io_refusal(plan, &io, None, cfg!(windows)) {
            return Err(err);
        }
        Ok(path.to_path_buf())
    })
}

fn sanitize_label_fragment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "mutation".to_string()
    } else {
        trimmed.to_string()
    }
}

fn snapshot_refusal(
    plan: &PreMutationPlan,
    err: &RecoveryError,
    vault_hint: &str,
    windows: bool,
) -> BroomieError {
    if let RecoveryError::Io(io) = err
        && let Some(refusal) = security_io_refusal(plan, io, None, windows)
    {
        return refusal;
    }
    BroomieError::Other(format!(
        "pre-mutation snapshot for {} ({}) could not be created: {err}{vault_hint}. \
         Nothing was deleted: the operation is refused until a verified snapshot exists. \
         Check that the snapshot backend and vault directory are writable, or set the \
         Pre-Mutation Snapshot Policy to NoSnapshot if you intentionally accept an \
         unprotected cleanup.",
        plan.operation.as_str(),
        plan.label,
    ))
}

fn security_io_refusal(
    plan: &PreMutationPlan,
    io: &std::io::Error,
    selected_path: Option<&Path>,
    windows: bool,
) -> Option<BroomieError> {
    if !windows {
        return None;
    }
    windows_vault_security_block(io)
        .map(|(code, path)| security_snapshot_refusal(plan, code, path.or(selected_path)))
}

fn security_snapshot_refusal(
    plan: &PreMutationPlan,
    code: i32,
    path: Option<&Path>,
) -> BroomieError {
    let affected = path
        .map(|path| format!(" while protecting `{}`", path.display()))
        .unwrap_or_default();
    let exclusion = if plan.operation == PreMutationOperationKind::Clean {
        " If the detection involves a selected item, remove that item (or its containing folder) from the Cleaner selection before retrying the other items."
    } else {
        ""
    };
    BroomieError::Other(format!(
        "pre-mutation snapshot for {} ({}) could not be created: Windows security software blocked access{affected} (Win32 error {code}). \
         Nothing was deleted by Broomie: the entire operation was refused. \
         Keep protection enabled. Review the detection in Windows Security (Protection history) or your antivirus app and follow its remediation guidance.{exclusion}",
        plan.operation.as_str(),
        plan.label,
    ))
}

fn resolve_plan_targets(
    plan: &PreMutationPlan,
) -> Result<Option<(PathBuf, Vec<PathBuf>)>, BroomieError> {
    resolve_targets_and_root(plan, cfg!(windows), |path| std::fs::symlink_metadata(path))
}

fn resolve_targets_and_root(
    plan: &PreMutationPlan,
    windows: bool,
    mut metadata: impl FnMut(&Path) -> std::io::Result<std::fs::Metadata>,
) -> Result<Option<(PathBuf, Vec<PathBuf>)>, BroomieError> {
    let volume_level_optimize =
        plan.operation == PreMutationOperationKind::Optimize && !plan.allow_cow_vault_for_plan;
    let mut seen = HashSet::new();
    let mut resolved = Vec::new();
    let mut parent_dirs = Vec::new();

    for raw in &plan.target_paths {
        let meta = match metadata(raw) {
            Ok(meta) => meta,
            Err(io) => {
                if let Some(err) = security_io_refusal(plan, &io, Some(raw), windows) {
                    return Err(err);
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let canonicalize = |path: &Path| match std::fs::canonicalize(path) {
            Ok(canon) => Ok(canon),
            Err(io) => {
                if let Some(err) = security_io_refusal(plan, &io, Some(raw), windows) {
                    return Err(err);
                }
                Ok(path.to_path_buf())
            }
        };
        let canon = if meta.is_dir() {
            canonicalize(raw)?
        } else {
            let Some(parent) = raw.parent() else {
                return Ok(None);
            };
            let canon_parent = canonicalize(parent)?;
            match raw.file_name() {
                Some(name) => canon_parent.join(name),
                None => canon_parent,
            }
        };
        if !seen.insert(canon.clone()) {
            continue;
        }
        let dir_base = if meta.is_dir() {
            canon.clone()
        } else {
            canon
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| canon.clone())
        };
        parent_dirs.push(dir_base);
        resolved.push(canon);
    }

    if resolved.is_empty() {
        return Ok(None);
    }

    let common = common_dir_ancestor(&parent_dirs).unwrap_or_else(|| parent_dirs[0].clone());
    // Never pass `/` as a snapshot target_root for explicit file lists when individual subdirs exist.
    let target_root = if !volume_level_optimize && is_filesystem_root(&common) {
        parent_dirs[0].clone()
    } else {
        common
    };

    // Keep volume-level optimizations (e.g. mountpoints with allow_cow_vault=false) free of explicit
    // file list overrides so native volume backends snapshot the mountpoint cleanly.
    let request_targets =
        if volume_level_optimize && resolved.len() == 1 && resolved[0] == target_root {
            Vec::new()
        } else {
            resolved
        };

    Ok(Some((target_root, request_targets)))
}

fn is_filesystem_root(path: &Path) -> bool {
    path.parent().is_none()
}

fn common_dir_ancestor(paths: &[PathBuf]) -> Option<PathBuf> {
    let first = paths.first()?;
    let mut prefix: Vec<Component<'_>> = first.components().collect();
    for path in paths.iter().skip(1) {
        let comps: Vec<Component<'_>> = path.components().collect();
        let match_len = prefix
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix.truncate(match_len);
        if prefix.is_empty() {
            return None;
        }
    }
    let out: PathBuf = prefix.into_iter().collect();
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory};
    use broomie_recovery::{DetectedTargetFs, SnapshotCommandOutput};
    use chrono::{DateTime, Utc};
    use tempfile::TempDir;

    struct FailingFsRunner;

    impl PreMutationCommandRunner for FailingFsRunner {
        fn detect_target_fs(&self, target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
            Ok(DetectedTargetFs {
                fs_type: "btrfs".to_string(),
                mount_point: target_root.to_path_buf(),
                source: "/dev/loop0".to_string(),
            })
        }

        fn run_command(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<SnapshotCommandOutput, RecoveryError> {
            Err(RecoveryError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("simulated failure running `{program} {}`", args.join(" ")),
            )))
        }

        fn create_windows_restore_point(&self, _description: &str) -> Result<i64, RecoveryError> {
            Err(RecoveryError::UnsupportedFilesystem(
                "simulated Windows VSS unavailable".to_string(),
            ))
        }

        fn target_os(&self) -> &'static str {
            "linux"
        }

        fn now_utc(&self) -> DateTime<Utc> {
            Utc::now()
        }
    }

    fn make_item(path: PathBuf, size_bytes: u64, risk: RiskLevel) -> CleanItem {
        CleanItem {
            id: "test-item".to_string(),
            cleaner_id: "test.cleaner".to_string(),
            label: "Test Item".to_string(),
            path,
            allowed_root: None,
            size_bytes,
            file_count: 1,
            category: CleanerCategory::System,
            risk,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }
    }

    #[test]
    fn smart_default_decision_matrix_matches_policy() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let file = tmp.path().join("sample.bin");
        std::fs::write(&file, b"hello").expect("write sample");

        let smart_guard = PreMutationGuard::new(&paths, PreMutationSnapshotPolicy::default());

        // Safe small Trash -> skipped under SmartDefault
        let safe_trash = PreMutationPlan::for_clean_items(
            &[make_item(file.clone(), 4096, RiskLevel::Safe)],
            DeletionMode::Trash,
        );
        assert!(!smart_guard.requires_snapshot(&safe_trash));
        assert_eq!(
            smart_guard.protect(&safe_trash).expect("protect").decision,
            PreMutationDecision::SkippedSmallSafeTrash
        );

        // Caution risk -> triggers even for Trash
        let caution_trash = PreMutationPlan::for_clean_items(
            &[make_item(file.clone(), 128, RiskLevel::Caution)],
            DeletionMode::Trash,
        );
        assert!(smart_guard.requires_snapshot(&caution_trash));

        // Permanent/Shred -> triggers even for Safe small file
        for mode in [DeletionMode::Permanent, DeletionMode::Shred] {
            let perm = PreMutationPlan::for_clean_items(
                &[make_item(file.clone(), 128, RiskLevel::Safe)],
                mode,
            );
            assert!(smart_guard.requires_snapshot(&perm));
        }

        // > 1 GiB -> triggers even for Safe Trash
        let over_1gib = PreMutationPlan::for_clean_items(
            &[make_item(
                file.clone(),
                DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES + 1,
                RiskLevel::Safe,
            )],
            DeletionMode::Trash,
        );
        assert!(smart_guard.requires_snapshot(&over_1gib));
        let exactly_1gib = PreMutationPlan::for_clean_items(
            &[make_item(
                file.clone(),
                DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES,
                RiskLevel::Safe,
            )],
            DeletionMode::Trash,
        );
        assert!(!smart_guard.requires_snapshot(&exactly_1gib));

        // Uninstall -> triggers for Trash
        let uninstall = PreMutationPlan::for_uninstall(
            "SampleApp",
            &[make_item(file.clone(), 64, RiskLevel::Safe)],
            DeletionMode::Trash,
        );
        assert!(smart_guard.requires_snapshot(&uninstall));

        // DryRun NEVER triggers even with ForceSnapshot
        let force_guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                ..Default::default()
            },
        );
        let dry_run = PreMutationPlan::for_clean_items(
            &[make_item(file, 4096, RiskLevel::Caution)],
            DeletionMode::DryRun,
        );
        assert!(!force_guard.requires_snapshot(&dry_run));
        assert_eq!(
            force_guard.protect(&dry_run).expect("dry run").decision,
            PreMutationDecision::SkippedDryRun
        );
    }

    #[test]
    fn force_snapshot_and_no_snapshot_and_cow_vault_rollback_roundtrip() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("work");
        let paths = StandardPaths::for_home(home);
        let target = work.join("important.dat");
        std::fs::write(&target, b"critical-payload-v1").expect("write target");

        let no_snap_guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::NoSnapshot,
                ..Default::default()
            },
        );
        let perm_plan = PreMutationPlan::for_clean_items(
            &[make_item(target.clone(), 19, RiskLevel::Caution)],
            DeletionMode::Permanent,
        );
        assert_eq!(
            no_snap_guard.protect(&perm_plan).expect("no snap").decision,
            PreMutationDecision::SkippedByPolicy
        );

        let force_guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                ..Default::default()
            },
        );
        let safe_trash = PreMutationPlan::for_clean_items(
            &[make_item(target.clone(), 19, RiskLevel::Safe)],
            DeletionMode::Trash,
        );
        let outcome = force_guard.protect(&safe_trash).expect("force snapshot");
        assert_eq!(outcome.decision, PreMutationDecision::Created);
        let snap_ref = outcome.snapshot_ref.expect("snapshot ref");
        assert!(outcome.snapshot_ref_json.is_some());

        // Delete target file and restore via rollback_pre_mutation_snapshot
        std::fs::remove_file(&target).expect("delete target");
        assert!(!target.exists());
        let rb = rollback_pre_mutation_snapshot(&snap_ref).expect("rollback");
        assert!(rb.succeeded);
        assert_eq!(
            std::fs::read(&target).expect("read restored"),
            b"critical-payload-v1"
        );
    }

    /// Regression: clean targets are collected at *scan* time and applied minutes later, so some
    /// may vanish before `protect()`. When every state/vault directory is also unprovisioned
    /// (`StandardPaths::for_home` on a bare tempdir), the guard must provision them and still
    /// produce a verified snapshot for the surviving targets instead of surfacing a bare
    /// `No such file or directory (os error 2)`.
    #[test]
    fn protect_provisions_dirs_and_tolerates_targets_vanished_after_scan() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("work");
        let paths = StandardPaths::for_home(home);
        assert!(
            !paths.state_dir.exists(),
            "state dir must start unprovisioned"
        );
        assert!(
            !paths.data_dir.exists(),
            "data dir must start unprovisioned"
        );

        let live = work.join("live-cache.bin");
        let vanished = work.join("vanished-cache.bin");
        std::fs::write(&live, b"live-payload").expect("write live");
        std::fs::write(&vanished, b"gone-payload").expect("write vanished");
        std::fs::remove_file(&vanished).expect("remove vanished");

        let guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::SmartDefault,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                ..Default::default()
            },
        );
        let plan = PreMutationPlan::for_clean_items(
            &[
                make_item(live.clone(), 12, RiskLevel::Caution),
                make_item(vanished, 12, RiskLevel::Caution),
            ],
            DeletionMode::Trash,
        );
        assert!(guard.requires_snapshot(&plan));

        let outcome = guard
            .protect(&plan)
            .expect("vanished target must not abort the pre-mutation snapshot");
        assert_eq!(outcome.decision, PreMutationDecision::Created);
        let snap_ref = outcome.snapshot_ref.expect("snapshot ref");
        assert_eq!(snap_ref.provider, PreMutationSnapshotProvider::CowVault);
        assert_eq!(
            snap_ref.id.split('@').next_back(),
            Some(
                std::fs::canonicalize(paths.data_dir.join("pre_mutation_vault"))
                    .expect("vault root provisioned")
                    .to_string_lossy()
                    .as_ref()
            )
        );

        // The surviving target is genuinely recoverable from the returned snapshot ref.
        std::fs::remove_file(&live).expect("delete live");
        let rb = rollback_pre_mutation_snapshot(&snap_ref).expect("rollback");
        assert!(rb.succeeded);
        assert_eq!(std::fs::read(&live).expect("restored"), b"live-payload");
    }

    fn assert_clean_security_refusal(msg: &str, code: i32) {
        assert!(msg.contains(&format!("Win32 error {code}")), "{msg}");
        assert!(msg.contains("Nothing was deleted by Broomie"), "{msg}");
        assert!(msg.contains("entire operation was refused"), "{msg}");
        assert!(msg.contains("Protection history"), "{msg}");
        assert!(msg.contains("Keep protection enabled"), "{msg}");
        assert!(msg.contains("from the Cleaner selection"), "{msg}");
        assert!(!msg.contains("NoSnapshot"), "{msg}");
        assert!(!msg.contains("--no-snapshot"), "{msg}");
        assert!(!msg.contains("writable"), "{msg}");
        assert!(!msg.contains("disable"), "{msg}");
    }

    #[test]
    fn security_block_during_target_resolution_refuses_the_entire_selection() {
        let tmp = TempDir::new().expect("tempdir");
        let safe = tmp.path().join("safe.bin");
        let blocked = tmp.path().join("blocked.bin");
        std::fs::write(&safe, b"safe").expect("safe fixture");
        let plan = PreMutationPlan::for_clean_items(
            &[
                make_item(safe, 4, RiskLevel::Safe),
                make_item(blocked.clone(), 4, RiskLevel::Safe),
            ],
            DeletionMode::Permanent,
        );
        for code in [225, 226] {
            let error = resolve_targets_and_root(&plan, true, |path| {
                if path == blocked.as_path() {
                    Err(std::io::Error::from_raw_os_error(code))
                } else {
                    std::fs::symlink_metadata(path)
                }
            })
            .expect_err("must not silently drop an AV-blocked item");
            let msg = error.to_string();
            assert_clean_security_refusal(&msg, code);
            assert!(msg.contains(blocked.to_string_lossy().as_ref()), "{msg}");
        }
    }

    #[test]
    fn pathless_windows_security_block_does_not_offer_unprotected_cleanup() {
        let plan = PreMutationPlan::for_clean_items(&[], DeletionMode::Permanent);
        for code in [225, 226] {
            let err = RecoveryError::Io(std::io::Error::from_raw_os_error(code));
            let msg = snapshot_refusal(&plan, &err, "", true).to_string();
            assert_clean_security_refusal(&msg, code);
            let other_os = snapshot_refusal(&plan, &err, "", false).to_string();
            assert!(!other_os.contains("Protection history"), "{other_os}");
        }
        let unrelated_errors = [
            std::io::Error::from_raw_os_error(5),
            std::io::Error::other("synthetic os error 225"),
        ];
        for io in unrelated_errors {
            let msg = snapshot_refusal(&plan, &RecoveryError::Io(io), "", true).to_string();
            assert!(!msg.contains("Protection history"), "{msg}");
        }
    }

    #[test]
    fn fail_closed_reports_layer_neutral_refusal_without_cli_flag_advice() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let target = tmp.path().join("disk.bin");
        std::fs::write(&target, b"1234").expect("write target");

        let plan = PreMutationPlan::for_clean_items(
            &[make_item(target, 4, RiskLevel::Safe)],
            DeletionMode::Permanent,
        );
        let fail_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                allow_cow_vault_fallback: false,
                ..Default::default()
            },
            Arc::new(FailingFsRunner),
        );
        let err = fail_guard
            .protect(&plan)
            .expect_err("required snapshot failure must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("could not be created") && msg.contains("Nothing was deleted"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("Auto-CoW-Vault directory"),
            "refusal must name the missing/unwritable vault path: {msg}"
        );
        assert!(
            !msg.contains("--no-snapshot"),
            "daemon/GUI-routed tasks must not receive CLI flag advice: {msg}"
        );
        assert!(
            msg.contains("Pre-Mutation Snapshot Policy"),
            "refusal must name the layer-neutral setting: {msg}"
        );
    }

    #[test]
    fn default_vault_budget_scales_with_cow_or_free_space_and_respects_custom_caps() {
        let gib = 1024 * 1024 * 1024u64;
        let legacy_2gib = 2 * gib;
        let plan_12gib = 12 * gib;
        let expected_12gib_with_margin = plan_12gib + plan_12gib / 10;

        // Default and legacy-2GiB policies scale up on CoW filesystems (e.g., Linux Btrfs)
        // as long as metadata headroom (>= 64 MiB) is available.
        for default_cap in [DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES, legacy_2gib] {
            assert_eq!(
                resolve_effective_vault_max_bytes(default_cap, plan_12gib, true, Some(500 * gib)),
                expected_12gib_with_margin
            );
            assert_eq!(
                resolve_effective_vault_max_bytes(
                    default_cap,
                    plan_12gib,
                    true,
                    Some(128 * 1024 * 1024)
                ),
                expected_12gib_with_margin
            );
            // Tiny metadata-exhausted CoW volume falls back to baseline instead of scaling.
            assert_eq!(
                resolve_effective_vault_max_bytes(
                    default_cap,
                    plan_12gib,
                    true,
                    Some(16 * 1024 * 1024)
                ),
                DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
            );

            // Non-CoW filesystems scale only when disk free space covers batch + 512 MiB reserve.
            assert_eq!(
                resolve_effective_vault_max_bytes(default_cap, plan_12gib, false, Some(50 * gib)),
                expected_12gib_with_margin
            );
            assert_eq!(
                resolve_effective_vault_max_bytes(
                    default_cap,
                    plan_12gib,
                    false,
                    Some(expected_12gib_with_margin + 100 * 1024 * 1024)
                ),
                DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
            );
        }

        // Explicit non-default custom quota is never overridden.
        let custom_cap = 500 * 1024 * 1024;
        assert_eq!(
            resolve_effective_vault_max_bytes(custom_cap, plan_12gib, true, Some(500 * gib)),
            custom_cap
        );
    }

    #[test]
    fn custom_vault_quota_refusal_reports_vault_quota_not_disk_free_space() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("mkdir work");
        let target = work.join("large-cache.bin");
        std::fs::write(&target, vec![0x5Au8; 128]).expect("write target");

        let guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                vault_max_bytes: 64,
                ..Default::default()
            },
        );
        let plan = PreMutationPlan::for_clean_items(
            &[make_item(target.clone(), 128, RiskLevel::Safe)],
            DeletionMode::Trash,
        );
        let err = guard
            .protect(&plan)
            .expect_err("explicit custom vault_max_bytes=64 must fail closed for 128B item");
        let msg = err.to_string();
        assert!(msg.contains("vault quota"), "{msg}");
        assert!(!msg.contains("insufficient free space"), "{msg}");
        assert!(target.exists(), "target must remain untouched on refusal");
    }
}
