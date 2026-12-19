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
use broomie_cleaners::{CleanItem, CleanerCategory, RiskLevel};
use broomie_platform::StandardPaths;
use broomie_platform::fs_probe::{dir_device_id, path_device_id};
use broomie_recovery::vault::{
    DEFAULT_VAULT_MAX_FILES, VaultProtectProgress, reconcile_cow_vault_tracked_snapshots,
    record_cow_vault_tracked_snapshot, vault_protect_paths_with_quota_and_cancel,
    windows_vault_security_block,
};
use broomie_recovery::{
    PreMutationCommandRunner, PreMutationRollbackResult, PreMutationSnapshotProvider,
    PreMutationSnapshotRequest, RecoveryError, SnapshotPruneReport, SnapshotRef,
    SnapshotRetentionPolicy, SystemPreMutationRunner, create_pre_mutation_snapshot_with_runner,
    prune_broomie_snapshots_with_runner, rollback_pre_mutation_snapshot_with_runner,
};
use tokio_util::sync::CancellationToken;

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

/// Hard default file-count cap for a single `Auto-CoW-Vault` batch (`10,000` files).
pub const DEFAULT_PRE_MUTATION_VAULT_MAX_FILES: usize = DEFAULT_VAULT_MAX_FILES;

/// Default retention period in days for newly created `Auto-CoW-Vault` pre-mutation batches.
const DEFAULT_PRE_MUTATION_VAULT_RETENTION_DAYS: u32 = 14;

/// Legacy v1.2.x default vault quota (`2 GiB`) still normalized to the current 8 GiB ceiling
/// when persisted in older `config.toml` files without an explicit custom override.
const LEGACY_DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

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
    /// Optional subset of `target_paths` eligible for `Auto-CoW-Vault` copying under
    /// `PreMutationMode::SmartDefault` (excluding non-`Caution` regenerable `DevProject`/
    /// `DevGlobal` caches, `Safe` `AiAgent` caches, and `Safe` `Trash` items). `None` means all
    /// `target_paths` are eligible; `ForceSnapshot` always uses the full `target_paths`.
    pub smart_default_vault_paths: Option<Vec<PathBuf>>,
}

impl PreMutationPlan {
    /// Builds a guard plan for `CleanItems` / `CleanItemsElevated`.
    ///
    /// Under `SmartDefault`, regenerable developer build/cache artifacts (`DevProject` /
    /// `DevGlobal` at `Safe`/`Moderate` risk, e.g. `target/`, `node_modules/`, `go-build/`,
    /// `.zig-cache/`) and `Safe` `AiAgent` cache items (agent scratch/caches, CLI caches) plus
    /// `Safe` `Trash` cleanups (already reversible via OS Trash) are exempted from
    /// `Auto-CoW-Vault` per-file cloning so CoW reflinks never stall deletion, hit the vault
    /// file-count cap, or pin 100% of freed extents. `Caution` developer items (e.g. `.venv`,
    /// Xcode Archives), `Moderate` AI agent data (stale transcripts, file-history checkpoints,
    /// snapshots), `Caution` AI data, `Caution` user data, SQLite vacuums/domain prunes, and
    /// explicit `ForceSnapshot` requests remain protected.
    #[must_use]
    pub fn for_clean_items(items: &[CleanItem], mode: DeletionMode) -> Self {
        Self::for_clean_items_with_policy_mode(items, mode, PreMutationMode::SmartDefault)
    }

    /// Builds a guard plan for `CleanItems` / `CleanItemsElevated`, honoring `ForceSnapshot`
    /// when the caller explicitly requested full vault coverage across all file targets.
    #[must_use]
    pub fn for_clean_items_with_policy_mode(
        items: &[CleanItem],
        mode: DeletionMode,
        policy_mode: PreMutationMode,
    ) -> Self {
        let mut total_bytes = 0u64;
        let mut has_caution = false;
        let mut has_file_target = false;
        let mut all_file_paths = Vec::with_capacity(items.len());
        let mut vault_eligible_paths = Vec::with_capacity(items.len());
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
                all_file_paths.push(item.path.clone());
                let is_regenerable_cache =
                    matches!(item.method, broomie_cleaners::CleanMethod::FileDelete)
                        && is_regenerable_dev_or_ai_cache(item.category, item.risk);
                let is_safe_trash = mode == DeletionMode::Trash && item.risk == RiskLevel::Safe;
                if !is_regenerable_cache && !is_safe_trash {
                    vault_eligible_paths.push(item.path.clone());
                }
            }
        }
        let deletion_mode = if mode == DeletionMode::DryRun {
            Some(DeletionMode::DryRun)
        } else if has_file_target {
            Some(mode)
        } else {
            None
        };
        let (allow_cow_vault_for_plan, smart_default_vault_paths) =
            if policy_mode == PreMutationMode::ForceSnapshot {
                (has_file_target, None)
            } else if vault_eligible_paths.is_empty() {
                (false, Some(Vec::new()))
            } else if vault_eligible_paths.len() < all_file_paths.len() {
                (true, Some(vault_eligible_paths))
            } else {
                (true, None)
            };
        Self {
            operation: PreMutationOperationKind::Clean,
            label: format!("clean-{}items", items.len()),
            target_paths: all_file_paths,
            total_bytes,
            deletion_mode,
            has_caution_or_high_risk: has_caution,
            dry_run: mode == DeletionMode::DryRun,
            allow_cow_vault_for_plan,
            smart_default_vault_paths,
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
            smart_default_vault_paths: None,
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
            smart_default_vault_paths: None,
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
            smart_default_vault_paths: None,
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
        let cancel = CancellationToken::new();
        self.protect_with_cancel(plan, &cancel, None)
    }

    /// Cancellable, progress-reporting variant of [`Self::protect`].
    ///
    /// Preserves fail-closed guarantees for required snapshots (`Caution` user data, non-dev
    /// `Permanent`/`Shred`, `Uninstall`, `Deduplicate`, and explicit `ForceSnapshot`), while
    /// exempting regenerable dev/AI caches (`DevProject`/`DevGlobal` and `Safe` `AiAgent`
    /// items), `Safe` `Trash` cleanups, volume-level optimizations with no bounded user files,
    /// and cross-FS/ephemeral temp mounts from `Auto-CoW-Vault` copying under `SmartDefault`.
    pub fn protect_with_cancel(
        &self,
        plan: &PreMutationPlan,
        cancel: &CancellationToken,
        on_progress: Option<&dyn Fn(VaultProtectProgress)>,
    ) -> Result<PreMutationOutcome, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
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

        let Some((target_root, request_targets)) = resolve_plan_targets(plan, &self.vault_root)?
        else {
            return Ok(PreMutationOutcome::skipped(
                PreMutationDecision::SkippedNoExistingTargets,
                "no existing non-symlink filesystem targets to snapshot",
            ));
        };

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let is_smart_clean_vault_exempt = self.policy.mode == PreMutationMode::SmartDefault
            && plan.operation == PreMutationOperationKind::Clean
            && !plan.allow_cow_vault_for_plan;
        // Volume-level optimizations (Btrfs balance/resize, fstrim, remounts) have no bounded
        // user file set to clone into Auto-CoW-Vault. Under SmartDefault, attempt the native
        // volume snapshot and proceed without a vault clone when the OS backend is unavailable
        // (e.g. non-root `snapper`/`/.broomie-snapshots` denied); ForceSnapshot still fails closed.
        let is_smart_volume_optimize_exempt = self.policy.mode == PreMutationMode::SmartDefault
            && plan.operation == PreMutationOperationKind::Optimize
            && !plan.allow_cow_vault_for_plan;
        let is_smart_vault_exempt = is_smart_clean_vault_exempt || is_smart_volume_optimize_exempt;
        let cow_vault_allowed = self.policy.allow_cow_vault_fallback
            && (plan.allow_cow_vault_for_plan
                || (self.policy.mode == PreMutationMode::ForceSnapshot
                    && plan.operation == PreMutationOperationKind::Clean
                    && !request_targets.is_empty()));
        let vault_hint = if plan.allow_cow_vault_for_plan {
            format_vault_hint(Some(&self.vault_root))
        } else {
            " (native volume snapshot)".to_string()
        };

        let snap_ref = match self.policy.preferred_provider {
            Some(PreMutationSnapshotProvider::CowVault) => {
                if is_smart_clean_vault_exempt {
                    return Ok(PreMutationOutcome::skipped(
                        PreMutationDecision::SkippedByPolicy,
                        "regenerable dev/AI build/cache artifacts and Safe Trash cleanups skip Auto-CoW-Vault under SmartDefault",
                    ));
                }
                if is_smart_volume_optimize_exempt {
                    tracing::debug!(
                        plan = %plan.label,
                        "volume-level optimize plan has no bounded user files to clone into Auto-CoW-Vault under SmartDefault; skipping vault snapshot"
                    );
                    return Ok(PreMutationOutcome::skipped(
                        PreMutationDecision::SkippedByPolicy,
                        "volume-level optimize plan has no bounded user files for Auto-CoW-Vault under SmartDefault",
                    ));
                }
                match self.create_cow_vault_with_cancel(
                    plan,
                    &target_root,
                    &request_targets,
                    cancel,
                    on_progress,
                )? {
                    Some(snap) => snap,
                    None => {
                        return Ok(PreMutationOutcome::skipped(
                            PreMutationDecision::SkippedByPolicy,
                            "cross-filesystem or ephemeral temp targets skipped Auto-CoW-Vault under SmartDefault",
                        ));
                    }
                }
            }
            Some(native_provider) => {
                let mut req = self.build_native_only_request(
                    plan,
                    target_root.clone(),
                    request_targets.clone(),
                    !is_smart_vault_exempt,
                )?;
                req.preferred_provider = Some(native_provider);
                let vault_hint = if plan.allow_cow_vault_for_plan {
                    format_vault_hint(req.vault_root.as_deref())
                } else {
                    vault_hint
                };
                match create_pre_mutation_snapshot_with_runner(&req, self.runner.as_ref()) {
                    Ok(snap) => snap,
                    Err(err) if is_smart_vault_exempt => {
                        tracing::debug!(
                            provider = %native_provider.as_str(),
                            %err,
                            "native volume snapshot unavailable for regenerable dev/AI, safe-trash clean, or volume-level optimize under SmartDefault; skipping Auto-CoW-Vault"
                        );
                        return Ok(PreMutationOutcome::skipped(
                            PreMutationDecision::SkippedByPolicy,
                            "native volume snapshot unavailable and Auto-CoW-Vault is exempted under SmartDefault",
                        ));
                    }
                    Err(err) => {
                        return Err(snapshot_refusal(plan, &err, &vault_hint, cfg!(windows)));
                    }
                }
            }
            None => {
                let native_req = self.build_native_only_request(
                    plan,
                    target_root.clone(),
                    request_targets.clone(),
                    !is_smart_vault_exempt,
                )?;
                let native_vault_hint = if plan.allow_cow_vault_for_plan {
                    format_vault_hint(native_req.vault_root.as_deref())
                } else {
                    vault_hint
                };
                match create_pre_mutation_snapshot_with_runner(&native_req, self.runner.as_ref()) {
                    Ok(snap) => snap,
                    Err(native_err) => {
                        if cancel.is_cancelled() {
                            return Err(BroomieError::Cancelled);
                        }
                        if is_smart_vault_exempt {
                            tracing::debug!(
                                error = %native_err,
                                "native volume snapshot unavailable for regenerable dev/AI, safe-trash clean, or volume-level optimize under SmartDefault; proceeding without Auto-CoW-Vault"
                            );
                            return Ok(PreMutationOutcome::skipped(
                                PreMutationDecision::SkippedByPolicy,
                                "native volume snapshot unavailable and Auto-CoW-Vault is exempted under SmartDefault",
                            ));
                        }
                        if cow_vault_allowed {
                            tracing::debug!(
                                error = %native_err,
                                "native volume snapshot unavailable; falling back to Auto-CoW-Vault"
                            );
                            match self.create_cow_vault_with_cancel(
                                plan,
                                &target_root,
                                &request_targets,
                                cancel,
                                on_progress,
                            )? {
                                Some(snap) => snap,
                                None => {
                                    return Ok(PreMutationOutcome::skipped(
                                        PreMutationDecision::SkippedByPolicy,
                                        "cross-filesystem or ephemeral temp targets skipped Auto-CoW-Vault under SmartDefault",
                                    ));
                                }
                            }
                        } else {
                            return Err(snapshot_refusal(
                                plan,
                                &native_err,
                                &native_vault_hint,
                                cfg!(windows),
                            ));
                        }
                    }
                }
            }
        };

        let snap_json = snap_ref.to_json()?;
        let effective_vault_max_bytes = self.effective_vault_max_bytes();
        let vault_root_for_prune = if snap_ref.provider == PreMutationSnapshotProvider::CowVault {
            Some(prepare_non_symlink_dir(&self.vault_root, plan)?)
        } else {
            None
        };
        let mut pruned_count = 0usize;
        match self.prune_after_snapshot(
            &snap_ref.target_root,
            snap_ref.provider,
            &vault_root_for_prune,
            effective_vault_max_bytes,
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

    fn create_cow_vault_with_cancel(
        &self,
        plan: &PreMutationPlan,
        target_root: &Path,
        request_targets: &[PathBuf],
        cancel: &CancellationToken,
        on_progress: Option<&dyn Fn(VaultProtectProgress)>,
    ) -> Result<Option<SnapshotRef>, BroomieError> {
        let vault_root = prepare_non_symlink_dir(&self.vault_root, plan)?;
        let vault_hint = format_vault_hint(Some(&vault_root));
        let effective_vault_max_bytes = self.effective_vault_max_bytes();

        let (vault_target_root, vault_targets) = if self.policy.mode
            == PreMutationMode::SmartDefault
            && plan.operation == PreMutationOperationKind::Clean
        {
            let effective_targets: Vec<PathBuf> =
                if let Some(ref subset) = plan.smart_default_vault_paths {
                    let subset_plan = PreMutationPlan {
                        target_paths: subset.clone(),
                        smart_default_vault_paths: None,
                        ..plan.clone()
                    };
                    match resolve_plan_targets(&subset_plan, &vault_root)? {
                        Some((_, resolved_subset)) => resolved_subset,
                        None => return Ok(None),
                    }
                } else {
                    request_targets.to_vec()
                };
            if effective_targets.is_empty() {
                return Ok(None);
            }
            let vault_dev = dir_device_id(&vault_root);
            let (vaultable, skipped) = partition_vault_targets_for_smart_default(
                &effective_targets,
                &vault_root,
                vault_dev,
                path_device_id,
            );
            if !skipped.is_empty() {
                tracing::debug!(
                    skipped_count = skipped.len(),
                    sample_path = %skipped[0].display(),
                    "exempted cross-filesystem or ephemeral temp target(s) from Auto-CoW-Vault under SmartDefault"
                );
            }
            if vaultable.is_empty() {
                return Ok(None);
            }
            let root = select_target_root_from_paths(&vaultable, &vault_root)
                .unwrap_or_else(|| target_root.to_path_buf());
            (root, vaultable)
        } else {
            (target_root.to_path_buf(), request_targets.to_vec())
        };

        let label = sanitize_label_fragment(&plan.label);
        let (manifest, _evicted) = vault_protect_paths_with_quota_and_cancel(
            &vault_target_root,
            &vault_targets,
            &vault_root,
            &label,
            effective_vault_max_bytes,
            Some(DEFAULT_PRE_MUTATION_VAULT_MAX_FILES),
            DEFAULT_PRE_MUTATION_VAULT_RETENTION_DAYS,
            self.runner.now_utc(),
            false,
            cancel,
            on_progress,
        )
        .map_err(|err| match err {
            RecoveryError::Cancelled => BroomieError::Cancelled,
            other => snapshot_refusal(plan, &other, &vault_hint, cfg!(windows)),
        })?;

        let snap_ref = SnapshotRef {
            provider: PreMutationSnapshotProvider::CowVault,
            id: format!("vault:{}@{}", manifest.batch_id, vault_root.display()),
            created_at_ms: manifest.created_at_ms,
            label,
            target_root: vault_target_root,
            rollback_supported: true,
        };
        record_cow_vault_tracked_snapshot(&self.registry_dir, &snap_ref, &vault_root)
            .map_err(|err| snapshot_refusal(plan, &err, &vault_hint, cfg!(windows)))?;
        Ok(Some(snap_ref))
    }

    fn build_native_only_request(
        &self,
        plan: &PreMutationPlan,
        target_root: PathBuf,
        target_paths: Vec<PathBuf>,
        provision_vault_dir: bool,
    ) -> Result<PreMutationSnapshotRequest, BroomieError> {
        let vault_root = if provision_vault_dir {
            Some(prepare_non_symlink_dir(&self.vault_root, plan)?)
        } else {
            Some(self.vault_root.clone())
        };
        let mut req =
            PreMutationSnapshotRequest::new(target_root, sanitize_label_fragment(&plan.label));
        req.target_paths = target_paths;
        req.preferred_provider = self.policy.preferred_provider;
        req.vault_root = vault_root;
        req.vault_max_bytes = self.effective_vault_max_bytes();
        req.allow_cow_vault_fallback = false;
        req.registry_dir = Some(self.registry_dir.clone());
        req.dry_run = false;
        Ok(req)
    }

    fn build_request(
        &self,
        plan: &PreMutationPlan,
        target_root: PathBuf,
        target_paths: Vec<PathBuf>,
    ) -> Result<PreMutationSnapshotRequest, BroomieError> {
        let vault_root = prepare_non_symlink_dir(&self.vault_root, plan)?;
        let effective_vault_max_bytes = self.effective_vault_max_bytes();
        let mut req =
            PreMutationSnapshotRequest::new(target_root, sanitize_label_fragment(&plan.label));
        req.target_paths = target_paths;
        req.preferred_provider = self.policy.preferred_provider;
        req.vault_root = Some(vault_root);
        req.vault_max_bytes = effective_vault_max_bytes;
        req.allow_cow_vault_fallback = self.policy.allow_cow_vault_fallback
            && (plan.allow_cow_vault_for_plan
                || (self.policy.mode == PreMutationMode::ForceSnapshot
                    && plan.operation == PreMutationOperationKind::Clean));
        req.registry_dir = Some(self.registry_dir.clone());
        req.dry_run = false;
        Ok(req)
    }

    fn effective_vault_max_bytes(&self) -> u64 {
        resolve_effective_vault_max_bytes(self.policy.vault_max_bytes)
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
        let mut report = prune_broomie_snapshots_with_runner(&policy, self.runner.as_ref())?;
        if provider == PreMutationSnapshotProvider::CowVault
            && let Ok(reconciled) = reconcile_cow_vault_tracked_snapshots(&self.registry_dir, false)
        {
            report.pruned_ids.extend(reconciled);
        }
        Ok(report)
    }

    /// Prunes expired, over-quota, and orphaned `Auto-CoW-Vault` payloads and reconciles dead
    /// `CowVault` entries in `broomie_snapshots.json` even when no new snapshot is created.
    ///
    /// Fast-paths with zero disk I/O when neither `pre_mutation_vault` nor
    /// `broomie_snapshots.json` exists.
    pub fn prune_stale_vault(&self) -> Result<SnapshotPruneReport, BroomieError> {
        let registry_file = self.registry_dir.join("broomie_snapshots.json");
        if std::fs::symlink_metadata(&self.vault_root).is_err()
            && std::fs::symlink_metadata(&registry_file).is_err()
        {
            return Ok(SnapshotPruneReport::default());
        }
        let policy = SnapshotRetentionPolicy {
            max_snapshots: self.policy.max_snapshots,
            max_age_secs: self.policy.max_age_secs,
            vault_max_bytes: self.effective_vault_max_bytes(),
            target_root: None,
            providers: vec![PreMutationSnapshotProvider::CowVault],
            vault_root: Some(self.vault_root.clone()),
            registry_dir: Some(self.registry_dir.clone()),
            dry_run: false,
            ..SnapshotRetentionPolicy::default()
        };
        let mut report = prune_broomie_snapshots_with_runner(&policy, self.runner.as_ref())?;
        match reconcile_cow_vault_tracked_snapshots(&self.registry_dir, false) {
            Ok(reconciled) => report.pruned_ids.extend(reconciled),
            Err(err) => report
                .errors
                .push(format!("reconcile snapshot registry failed: {err}")),
        }
        Ok(report)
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
        vault_max_bytes: resolve_effective_vault_max_bytes(policy.vault_max_bytes),
        target_root: None,
        providers: policy.preferred_provider.into_iter().collect(),
        vault_root: Some(vault_root),
        registry_dir: Some(paths.state_dir.clone()),
        dry_run,
        ..SnapshotRetentionPolicy::default()
    };
    let mut report = prune_broomie_snapshots_with_runner(&ret, &SystemPreMutationRunner)?;
    if policy
        .preferred_provider
        .is_none_or(|p| p == PreMutationSnapshotProvider::CowVault)
        && let Ok(reconciled) = reconcile_cow_vault_tracked_snapshots(&paths.state_dir, dry_run)
    {
        report.pruned_ids.extend(reconciled);
    }
    Ok(report)
}

/// Standalone helper that prunes expired/over-quota/orphaned `pre_mutation_vault` payloads and
/// reconciles dead `CowVault` entries in `broomie_snapshots.json` using the configured policy.
pub fn prune_stale_pre_mutation_vault(
    paths: &StandardPaths,
    policy: &PreMutationSnapshotPolicy,
) -> Result<SnapshotPruneReport, BroomieError> {
    PreMutationGuard::new(paths, policy.clone()).prune_stale_vault()
}

/// Builds a [`PreMutationSnapshotRequest`] from a [`PreMutationPlan`] and paths for diagnostics/inspection.
pub fn build_pre_mutation_request(
    paths: &StandardPaths,
    policy: &PreMutationSnapshotPolicy,
    plan: &PreMutationPlan,
) -> Result<Option<PreMutationSnapshotRequest>, BroomieError> {
    let guard = PreMutationGuard::new(paths, policy.clone());
    let Some((target_root, target_paths)) = resolve_plan_targets(plan, &guard.vault_root)? else {
        return Ok(None);
    };
    Ok(Some(guard.build_request(
        plan,
        target_root,
        target_paths,
    )?))
}

const fn is_regenerable_dev_or_ai_cache(category: CleanerCategory, risk: RiskLevel) -> bool {
    match category {
        CleanerCategory::DevProject | CleanerCategory::DevGlobal => {
            !matches!(risk, RiskLevel::Caution)
        }
        // Only `Safe` AI agent items are regenerable caches (scratch dirs, CLI caches).
        // `Moderate` items include stale transcripts, file-history checkpoints, and agent
        // snapshots; `Caution` items include model weights and vector-DB stores. Keep
        // snapshot protection for both.
        CleanerCategory::AiAgent => matches!(risk, RiskLevel::Safe),
        _ => false,
    }
}

fn format_vault_hint(vault_root: Option<&Path>) -> String {
    vault_root
        .map(|dir| format!(" (Auto-CoW-Vault directory `{}`)", dir.display()))
        .unwrap_or_default()
}

/// Strictly bounds the effective `Auto-CoW-Vault` byte quota without unbounded CoW auto-scaling.
///
/// CoW clones (Btrfs/APFS/XFS/ReFS) pin 100% of freed extents once the originals are deleted, so
/// scaling the vault quota up to `1.1 * plan.total_bytes` defeats freeing disk space. The legacy
/// v1.2.x 2 GiB default is normalized to the 8 GiB default; explicit custom caps are honored as-is.
fn resolve_effective_vault_max_bytes(configured_quota: u64) -> u64 {
    if configured_quota == LEGACY_DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES {
        DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
    } else {
        configured_quota
    }
}

fn ephemeral_temp_prefix_for(path: &Path) -> Option<&'static Path> {
    const PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"];
    PREFIXES
        .iter()
        .map(Path::new)
        .find(|prefix| path.starts_with(prefix))
}

/// Returns `true` when `target` resides inside an OS ephemeral temp mount (`/tmp`, `/var/tmp`,
/// `/private/tmp`, `/private/var/tmp`) and `vault_root` itself is outside that temp prefix.
///
/// Checking `vault_root` ensures hermetic test harnesses running inside `/tmp/.tmp*` keep working
/// identically while real host vaults under `$HOME` always exempt ephemeral system temp mounts.
fn is_ephemeral_temp_path_for_vault(target: &Path, vault_root: &Path) -> bool {
    let Some(target_prefix) = ephemeral_temp_prefix_for(target) else {
        return false;
    };
    ephemeral_temp_prefix_for(vault_root) != Some(target_prefix)
}

fn partition_vault_targets_for_smart_default(
    targets: &[PathBuf],
    vault_root: &Path,
    vault_dev: Option<u64>,
    mut device_of: impl FnMut(&Path) -> Option<u64>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut vaultable = Vec::with_capacity(targets.len());
    let mut exempted = Vec::new();
    for target in targets {
        let ephemeral = is_ephemeral_temp_path_for_vault(target, vault_root);
        let cross_fs = match (vault_dev, device_of(target)) {
            (Some(vdev), Some(tdev)) => tdev != vdev,
            _ => false,
        };
        if ephemeral || cross_fs {
            exempted.push(target.clone());
        } else {
            vaultable.push(target.clone());
        }
    }
    (vaultable, exempted)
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
    if let RecoveryError::VaultFileLimitExceeded { max_files } = err {
        return BroomieError::Other(format!(
            "pre-mutation snapshot for {} ({}) could not be created: Auto-CoW-Vault snapshot \
             exceeds the maximum file count limit of {max_files} files{vault_hint}. \
             Nothing was deleted: the operation is refused until a verified snapshot exists. \
             Re-select a smaller subset (or split the cleanup into batches), or set the \
             Pre-Mutation Snapshot Policy to NoSnapshot if you intentionally accept an \
             unprotected cleanup.",
            plan.operation.as_str(),
            plan.label,
        ));
    }
    let writable_hint = if plan.allow_cow_vault_for_plan {
        "Check that the snapshot backend and vault directory are writable"
    } else {
        "Check that the native snapshot backend is available and writable"
    };
    BroomieError::Other(format!(
        "pre-mutation snapshot for {} ({}) could not be created: {err}{vault_hint}. \
         Nothing was deleted: the operation is refused until a verified snapshot exists. \
         {writable_hint}, or set the \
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
    vault_root: &Path,
) -> Result<Option<(PathBuf, Vec<PathBuf>)>, BroomieError> {
    resolve_targets_and_root(plan, vault_root, cfg!(windows), |path| {
        std::fs::symlink_metadata(path)
    })
}

fn resolve_targets_and_root(
    plan: &PreMutationPlan,
    vault_root: &Path,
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

    let target_root = select_target_root_from_dirs(&parent_dirs, vault_root, volume_level_optimize);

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

fn select_target_root_from_paths(paths: &[PathBuf], vault_root: &Path) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = paths
        .iter()
        .map(|p| {
            if p.is_dir() {
                p.clone()
            } else {
                p.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| p.clone())
            }
        })
        .collect();
    if dirs.is_empty() {
        return None;
    }
    Some(select_target_root_from_dirs(&dirs, vault_root, false))
}

fn select_target_root_from_dirs(
    parent_dirs: &[PathBuf],
    vault_root: &Path,
    volume_level_optimize: bool,
) -> PathBuf {
    let common = common_dir_ancestor(parent_dirs).unwrap_or_else(|| parent_dirs[0].clone());
    // Never pass `/` as a snapshot target_root for explicit file lists when individual subdirs exist.
    // Prefer a persistent non-ephemeral directory on the same device as `vault_root` so native
    // snapshot probes target the real persistent volume rather than an incidental `/tmp` entry.
    if !volume_level_optimize && is_filesystem_root(&common) {
        let vault_dev = dir_device_id(vault_root);
        if let Some(preferred) = parent_dirs.iter().find(|dir| {
            !is_ephemeral_temp_path_for_vault(dir, vault_root)
                && match (vault_dev, path_device_id(dir)) {
                    (Some(vdev), Some(ddev)) => vdev == ddev,
                    _ => true,
                }
        }) {
            return preferred.clone();
        }
        if let Some(non_temp) = parent_dirs
            .iter()
            .find(|dir| !is_ephemeral_temp_path_for_vault(dir, vault_root))
        {
            return non_temp.clone();
        }
        return parent_dirs[0].clone();
    }
    common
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
    fn smart_default_volume_optimize_exemption_and_bounded_optimize_fail_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home);
        let volume_dir = tmp.path().join("btrfs-volume");
        std::fs::create_dir_all(&volume_dir).expect("mkdir volume");
        let rec = OptimizationRecommendation {
            id: "opt.storage.btrfs_metadata_balance".to_string(),
            title: "Light Btrfs Metadata Balance".to_string(),
            category: crate::optimizer::OptimizationCategory::Filesystem,
            severity: crate::optimizer::OptimizationSeverity::Warning,
            risk: OptimizationRisk::Caution,
            summary: crate::optimizer::OptimizationSummary {
                root_cause: "sparse metadata".to_string(),
                evidence: Vec::new(),
                why_it_matters: "reclaim metadata".to_string(),
                expected_outcome: "balance".to_string(),
                rollback_note: None,
            },
            action: crate::optimizer::OptimizationAction::Advisory {
                manual_steps: Vec::new(),
                docs_hint: None,
            },
            reversible: false,
        };
        let volume_plan =
            PreMutationPlan::for_optimization(&rec, vec![volume_dir.clone()], false, false);
        // Bounded file-level Caution optimizations still create Auto-CoW-Vault snapshots.
        let pre_volume = tmp.path().join("pre_volume");
        std::fs::create_dir_all(&pre_volume).expect("mkdir pre volume");
        let pre_volume_db = pre_volume.join("History.db");
        std::fs::write(&pre_volume_db, b"sqlite-data").expect("write db");
        let pre_volume_plan =
            PreMutationPlan::for_optimization(&rec, vec![pre_volume_db], true, false);
        let pre_volume_guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                ..Default::default()
            },
        );
        let pre_volume_outcome = pre_volume_guard
            .protect(&pre_volume_plan)
            .expect("CowVault bounded optimize with ForceSnapshot");
        assert_eq!(pre_volume_outcome.decision, PreMutationDecision::Created);
        assert!(pre_volume_outcome.snapshot_ref.is_some());
        let volume_paths = StandardPaths::for_home(tmp.path().join("volume_home"));
        let smart_guard = PreMutationGuard::with_runner(
            &volume_paths,
            PreMutationSnapshotPolicy::default(),
            Arc::new(FailingFsRunner),
        );
        let outcome = smart_guard
            .protect(&volume_plan)
            .expect("SmartDefault volume optimize skips unavailable native snapshot");
        assert_eq!(outcome.decision, PreMutationDecision::SkippedByPolicy);
        assert!(!volume_paths.data_dir.join("pre_mutation_vault").exists());

        let force_guard = PreMutationGuard::with_runner(
            &volume_paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                ..Default::default()
            },
            Arc::new(FailingFsRunner),
        );
        let msg = force_guard
            .protect(&volume_plan)
            .expect_err("ForceSnapshot volume optimize fails closed")
            .to_string();
        assert!(msg.contains("Nothing was deleted"), "{msg}");
        assert!(msg.contains("native volume snapshot"), "{msg}");
        assert!(!msg.contains("Auto-CoW-Vault directory"), "{msg}");

        // Bounded file-level Caution optimizations keep fail-closed Auto-CoW-Vault behavior.
        let db_file = tmp.path().join("History.db");
        std::fs::write(&db_file, b"sqlite-data").expect("write db");
        let bounded_plan = PreMutationPlan::for_optimization(&rec, vec![db_file], true, false);
        let bounded_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                allow_cow_vault_fallback: false,
                ..Default::default()
            },
            Arc::new(FailingFsRunner),
        );
        let bounded_msg = bounded_guard
            .protect(&bounded_plan)
            .expect_err("bounded Caution optimize must fail closed")
            .to_string();
        assert!(bounded_msg.contains("Nothing was deleted"), "{bounded_msg}");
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
            let error = resolve_targets_and_root(&plan, tmp.path(), true, |path| {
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
    fn default_vault_budget_is_strictly_bounded_and_respects_custom_caps() {
        let gib = 1024 * 1024 * 1024u64;
        let legacy_2gib = 2 * gib;

        // Default and legacy-2GiB policies NEVER auto-scale past 8 GiB (CoW clones pin 100% of
        // deleted extents on Btrfs/APFS/XFS/ReFS until vault expiry!).
        assert_eq!(
            resolve_effective_vault_max_bytes(DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES),
            DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
        );
        assert_eq!(
            resolve_effective_vault_max_bytes(legacy_2gib),
            DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES
        );

        // Explicit non-default custom quota is never overridden.
        let custom_cap = 500 * 1024 * 1024;
        assert_eq!(resolve_effective_vault_max_bytes(custom_cap), custom_cap);
    }

    #[test]
    fn smart_default_exempts_dev_caches_and_safe_trash_from_auto_cow_vault_but_keeps_caution_and_force()
     {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let target_dir = tmp.path().join("proj/target");
        let global_cache = tmp.path().join("go-build");
        let user_caution = tmp.path().join("user_caution.db");
        std::fs::create_dir_all(&target_dir).expect("mkdir target");
        std::fs::create_dir_all(&global_cache).expect("mkdir go-build");
        std::fs::write(target_dir.join("artifact.o"), b"obj").expect("write obj");
        std::fs::write(global_cache.join("pkg.a"), b"archive").expect("write pkg");
        std::fs::write(&user_caution, b"precious-db").expect("write caution");

        let paths = StandardPaths::for_home(home);
        let smart_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::SmartDefault,
                ..Default::default()
            },
            Arc::new(FailingFsRunner),
        );

        let mut dev_proj = make_item(target_dir.clone(), 100 * 1024 * 1024, RiskLevel::Moderate);
        dev_proj.category = CleanerCategory::DevProject;
        let mut dev_global = make_item(global_cache.clone(), 50 * 1024 * 1024, RiskLevel::Safe);
        dev_global.category = CleanerCategory::DevGlobal;

        // Pure DevProject/DevGlobal Permanent clean must skip Auto-CoW-Vault under SmartDefault
        // and leave vault directory uncreated/empty.
        let dev_plan = PreMutationPlan::for_clean_items(
            &[dev_proj.clone(), dev_global.clone()],
            DeletionMode::Permanent,
        );
        assert!(!dev_plan.allow_cow_vault_for_plan);
        let dev_outcome = smart_guard
            .protect(&dev_plan)
            .expect("SmartDefault dev clean must not fail closed when native snapshot unavailable");
        assert_eq!(dev_outcome.decision, PreMutationDecision::SkippedByPolicy);
        assert!(dev_outcome.snapshot_ref.is_none());
        assert!(
            !paths.data_dir.join("pre_mutation_vault").exists(),
            "vault must remain uncreated/empty for exempted DevProject/DevGlobal cleans"
        );

        // Large (> 1 GiB) Safe Trash clean must also skip Auto-CoW-Vault under SmartDefault.
        let large_safe_trash = PreMutationPlan::for_clean_items(
            &[make_item(
                user_caution.clone(),
                DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES + 1024,
                RiskLevel::Safe,
            )],
            DeletionMode::Trash,
        );
        assert!(!large_safe_trash.allow_cow_vault_for_plan);
        let trash_outcome = smart_guard
            .protect(&large_safe_trash)
            .expect("Safe Trash > 1 GiB must skip Auto-CoW-Vault under SmartDefault");
        assert_eq!(trash_outcome.decision, PreMutationDecision::SkippedByPolicy);

        // Mixed DevProject + non-dev Caution passed via `for_clean_items`:
        // - Keeps ALL paths in `target_paths` so `ForceSnapshot` snapshots both items.
        // - Narrows `Auto-CoW-Vault` under `SmartDefault` to ONLY the non-dev Caution file!
        let caution_item = make_item(user_caution.clone(), 11, RiskLevel::Caution);
        let mixed_plan = PreMutationPlan::for_clean_items(
            &[dev_proj.clone(), caution_item],
            DeletionMode::Permanent,
        );
        assert!(mixed_plan.allow_cow_vault_for_plan);
        assert_eq!(
            mixed_plan.target_paths,
            vec![target_dir.clone(), user_caution.clone()]
        );
        assert_eq!(
            mixed_plan.smart_default_vault_paths,
            Some(vec![user_caution.clone()])
        );
        let mixed_outcome = smart_guard
            .protect(&mixed_plan)
            .expect("mixed plan must protect Caution non-dev target in Auto-CoW-Vault");
        assert_eq!(mixed_outcome.decision, PreMutationDecision::Created);
        let mixed_snap = mixed_outcome.snapshot_ref.expect("snap");
        assert_eq!(mixed_snap.provider, PreMutationSnapshotProvider::CowVault);
        let smart_batch_id = mixed_snap
            .id
            .strip_prefix("vault:")
            .and_then(|s| s.split('@').next())
            .expect("batch id");
        let smart_manifest_raw = std::fs::read_to_string(
            paths
                .data_dir
                .join("pre_mutation_vault/manifests")
                .join(format!("{smart_batch_id}.json")),
        )
        .expect("read SmartDefault manifest");
        assert!(smart_manifest_raw.contains("user_caution.db"));
        assert!(
            !smart_manifest_raw.contains("artifact.o"),
            "SmartDefault mixed plan must NOT clone exempted DevProject files"
        );

        // Passing the exact same `for_clean_items` mixed plan to `ForceSnapshot` MUST snapshot
        // BOTH the DevProject target and the Caution file!
        let force_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                ..Default::default()
            },
            Arc::new(FailingFsRunner),
        );
        let force_mixed_outcome = force_guard
            .protect(&mixed_plan)
            .expect("ForceSnapshot must snapshot ALL items in a mixed for_clean_items plan");
        assert_eq!(force_mixed_outcome.decision, PreMutationDecision::Created);
        let force_batch_id = force_mixed_outcome
            .snapshot_ref
            .expect("force snap")
            .id
            .strip_prefix("vault:")
            .and_then(|s| s.split('@').next())
            .expect("force batch id")
            .to_string();
        let force_manifest_raw = std::fs::read_to_string(
            paths
                .data_dir
                .join("pre_mutation_vault/manifests")
                .join(format!("{force_batch_id}.json")),
        )
        .expect("read ForceSnapshot manifest");
        assert!(force_manifest_raw.contains("user_caution.db"));
        assert!(
            force_manifest_raw.contains("artifact.o"),
            "ForceSnapshot must protect DevProject files from mixed for_clean_items plan"
        );

        // Explicit ForceSnapshot also protects pure DevProject plans within hard bounds.
        let force_outcome = force_guard
            .protect(&dev_plan)
            .expect("ForceSnapshot must honor explicit snapshot request");
        assert_eq!(force_outcome.decision, PreMutationDecision::Created);
    }

    #[test]
    fn smart_default_exempts_regenerable_ai_agent_caches_but_protects_moderate_and_caution_ai_data()
    {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let ai_safe_dir = home.join(".gemini/antigravity-cli/brain/demo/scratch");
        let ai_moderate_dir = home.join(".local/share/opencode/snapshot/abc");
        let ai_caution_dir = home.join(".cache/huggingface/hub");
        std::fs::create_dir_all(&ai_safe_dir).expect("mkdir ai safe");
        std::fs::create_dir_all(&ai_moderate_dir).expect("mkdir ai moderate");
        std::fs::create_dir_all(&ai_caution_dir).expect("mkdir ai caution");
        std::fs::write(ai_safe_dir.join("blob.bin"), b"scratch").expect("write ai safe");
        std::fs::write(ai_moderate_dir.join("blob.bin"), b"snapshot").expect("write ai moderate");
        std::fs::write(ai_caution_dir.join("model.safetensors"), b"weights")
            .expect("write ai caution");

        let mut ai_safe = make_item(ai_safe_dir.clone(), 64, RiskLevel::Safe);
        ai_safe.category = CleanerCategory::AiAgent;
        let mut ai_moderate = make_item(ai_moderate_dir.clone(), 64, RiskLevel::Moderate);
        ai_moderate.category = CleanerCategory::AiAgent;
        let mut ai_caution = make_item(ai_caution_dir.clone(), 64, RiskLevel::Caution);
        ai_caution.category = CleanerCategory::AiAgent;

        // Safe AI agent caches (e.g. Antigravity CLI scratch, CLI caches) are regenerable and
        // skip Auto-CoW-Vault under SmartDefault so large cache cleans never hit the file cap.
        let exempt_plan =
            PreMutationPlan::for_clean_items(&[ai_safe.clone()], DeletionMode::Permanent);
        assert!(!exempt_plan.allow_cow_vault_for_plan);
        assert_eq!(exempt_plan.smart_default_vault_paths, Some(Vec::new()));

        // Moderate AI agent data (stale transcripts, file-history checkpoints, snapshots) and
        // Caution AI data (model weights, vector-DB stores) stay vault-protected.
        let moderate_plan =
            PreMutationPlan::for_clean_items(&[ai_moderate.clone()], DeletionMode::Permanent);
        assert!(moderate_plan.allow_cow_vault_for_plan);
        assert_eq!(moderate_plan.smart_default_vault_paths, None);

        let caution_plan =
            PreMutationPlan::for_clean_items(&[ai_caution.clone()], DeletionMode::Permanent);
        assert!(caution_plan.allow_cow_vault_for_plan);
        assert_eq!(caution_plan.smart_default_vault_paths, None);

        // Mixed selection narrows Auto-CoW-Vault to only the non-exempt paths.
        let mixed_plan = PreMutationPlan::for_clean_items(
            &[ai_safe.clone(), ai_moderate, ai_caution],
            DeletionMode::Permanent,
        );
        assert!(mixed_plan.allow_cow_vault_for_plan);
        assert_eq!(
            mixed_plan.smart_default_vault_paths,
            Some(vec![ai_moderate_dir, home.join(".cache/huggingface/hub"),])
        );

        // Caution developer items (e.g. project `.venv`, Xcode Archives) stay vault-protected.
        let caution_dev_dir = home.join("work/demo/.venv");
        std::fs::create_dir_all(&caution_dev_dir).expect("mkdir caution dev");
        std::fs::write(caution_dev_dir.join("python"), b"venv").expect("write caution dev");
        let mut dev_caution = make_item(caution_dev_dir.clone(), 64, RiskLevel::Caution);
        dev_caution.category = CleanerCategory::DevProject;
        let dev_caution_plan =
            PreMutationPlan::for_clean_items(&[dev_caution], DeletionMode::Permanent);
        assert!(dev_caution_plan.allow_cow_vault_for_plan);
        assert_eq!(dev_caution_plan.smart_default_vault_paths, None);

        // Safe SQLite vacuum still gets a snapshot: in-place DB rewrite is not a cache
        // FileDelete and should stay rollback-capable.
        let mut ai_vacuum = make_item(ai_safe_dir, 64, RiskLevel::Safe);
        ai_vacuum.category = CleanerCategory::AiAgent;
        ai_vacuum.method = CleanMethod::SqliteVacuum;
        let vacuum_plan = PreMutationPlan::for_clean_items(&[ai_vacuum], DeletionMode::Permanent);
        assert!(vacuum_plan.allow_cow_vault_for_plan);
        assert_eq!(vacuum_plan.smart_default_vault_paths, None);
    }

    #[test]
    fn file_count_limit_refusal_is_actionable_and_not_reported_as_io() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let plan = PreMutationPlan::for_clean_items(&[], DeletionMode::Permanent);
        let vault_hint = format_vault_hint(Some(&paths.data_dir.join("pre_mutation_vault")));
        let err = RecoveryError::VaultFileLimitExceeded { max_files: 10_000 };
        let msg = snapshot_refusal(&plan, &err, &vault_hint, false).to_string();
        assert!(
            msg.contains("maximum file count limit of 10000 files"),
            "{msg}"
        );
        assert!(msg.contains("Nothing was deleted"), "{msg}");
        assert!(msg.contains("smaller subset"), "{msg}");
        assert!(msg.contains("Pre-Mutation Snapshot Policy"), "{msg}");
        assert!(!msg.contains("I/O error"), "{msg}");
        assert!(!msg.contains("vault directory are writable"), "{msg}");
    }

    #[test]
    fn smart_default_cross_fs_and_ephemeral_temp_partition_and_root_selection() {
        // Real host vault under $HOME exempts /tmp, /var/tmp, and cross-device paths while
        // keeping same-device home paths and Windows C:\ paths intact.
        let home_vault = PathBuf::from("/home/alice/.local/share/broomie/pre_mutation_vault");
        let tmp_item = PathBuf::from("/tmp/stale.tmp");
        let var_tmp_item = PathBuf::from("/var/tmp/old.cache");
        let var_cache_item = PathBuf::from("/var/cache/pkg/foo.bin");
        let home_cache_item = PathBuf::from("/home/alice/.cache/app/data.db");

        assert!(is_ephemeral_temp_path_for_vault(&tmp_item, &home_vault));
        assert!(is_ephemeral_temp_path_for_vault(&var_tmp_item, &home_vault));
        assert!(!is_ephemeral_temp_path_for_vault(
            &home_cache_item,
            &home_vault
        ));

        // Hermetic tempdir vault inside /tmp does NOT falsely mark sibling /tmp test files ephemeral.
        let test_vault = PathBuf::from("/tmp/.tmpABC/home/.local/share/broomie/pre_mutation_vault");
        let test_target = PathBuf::from("/tmp/.tmpABC/work/important.dat");
        assert!(!is_ephemeral_temp_path_for_vault(&test_target, &test_vault));

        // Windows paths stay unaffected by Unix ephemeral temp prefixes.
        let win_vault = PathBuf::from(r"C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault");
        let win_target = PathBuf::from(r"C:\Users\Alice\AppData\Local\Temp\cache.bin");
        assert!(!is_ephemeral_temp_path_for_vault(&win_target, &win_vault));

        let all = vec![
            tmp_item.clone(),
            var_tmp_item.clone(),
            var_cache_item.clone(),
            home_cache_item.clone(),
        ];
        let (vaultable, exempted) =
            partition_vault_targets_for_smart_default(&all, &home_vault, Some(58), |p| {
                if p.starts_with("/tmp") {
                    Some(54)
                } else if p.starts_with("/var") {
                    Some(33)
                } else {
                    Some(58)
                }
            });
        assert_eq!(vaultable, vec![home_cache_item.clone()]);
        assert_eq!(exempted, vec![tmp_item, var_tmp_item, var_cache_item]);

        // Root selection for multi-root paths whose common ancestor is `/` prefers non-temp root.
        let selected = select_target_root_from_dirs(
            &[
                PathBuf::from("/tmp"),
                PathBuf::from("/home/alice/.cache/app"),
            ],
            &home_vault,
            false,
        );
        assert_eq!(selected, PathBuf::from("/home/alice/.cache/app"));
    }

    #[test]
    fn protect_with_cancel_returns_cancelled_error_promptly() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("work");
        let target = work.join("caution.dat");
        std::fs::write(&target, b"cancel-me").expect("write target");

        let paths = StandardPaths::for_home(home);
        let guard = PreMutationGuard::new(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                ..Default::default()
            },
        );
        let plan = PreMutationPlan::for_clean_items(
            &[make_item(target, 9, RiskLevel::Caution)],
            DeletionMode::Permanent,
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = guard
            .protect_with_cancel(&plan, &cancel, None)
            .expect_err("cancelled guard must return Cancelled");
        assert!(matches!(err, BroomieError::Cancelled));
    }

    #[test]
    fn prune_stale_vault_fast_paths_when_absent_and_reconciles_orphans_and_registry() {
        struct FixedTimeRunner(DateTime<Utc>);
        impl PreMutationCommandRunner for FixedTimeRunner {
            fn detect_target_fs(
                &self,
                target_root: &Path,
            ) -> Result<DetectedTargetFs, RecoveryError> {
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
                    format!("simulated failure `{program} {}`", args.join(" ")),
                )))
            }
            fn create_windows_restore_point(&self, _desc: &str) -> Result<i64, RecoveryError> {
                Err(RecoveryError::UnsupportedFilesystem("mock".into()))
            }
            fn now_utc(&self) -> DateTime<Utc> {
                self.0
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home);
        let guard = PreMutationGuard::new(&paths, PreMutationSnapshotPolicy::default());

        // Fast-path: neither vault nor registry exists -> zero work, nothing created.
        let noop = guard.prune_stale_vault().expect("fast-path prune");
        assert!(noop.pruned_ids.is_empty());
        assert_eq!(noop.freed_bytes, 0);
        assert!(!paths.data_dir.join("pre_mutation_vault").exists());
        assert!(!paths.state_dir.join("broomie_snapshots.json").exists());

        // Create a real CowVault snapshot, then seed a legacy flat orphan, stale staging file,
        // a dead CowVault registry entry, and an unrelated APFS registry entry.
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("mkdir work");
        let live_file = work.join("live.dat");
        std::fs::write(&live_file, b"live-payload").expect("write live");

        let now = Utc::now();
        let create_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                mode: PreMutationMode::ForceSnapshot,
                preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
                max_age_secs: Some(7 * 24 * 3600),
                ..Default::default()
            },
            Arc::new(FixedTimeRunner(now)),
        );
        let plan = PreMutationPlan::for_clean_items(
            &[make_item(live_file, 12, RiskLevel::Caution)],
            DeletionMode::Permanent,
        );
        let created = create_guard.protect(&plan).expect("create snapshot");
        let live_ref = created.snapshot_ref.expect("snapshot ref");

        let vault_root = paths.data_dir.join("pre_mutation_vault");
        let orphan_flat = vault_root.join("vault-dec9-orphan_old.bin");
        let orphan_staging = vault_root.join(".staging-aborted-1_tmp.bin");
        std::fs::write(&orphan_flat, vec![0xAAu8; 100]).expect("write flat orphan");
        std::fs::write(&orphan_staging, vec![0xBBu8; 64]).expect("write staging orphan");

        // Append a dead CowVault snapshot and a live non-CowVault (APFS) entry to broomie_snapshots.json.
        let dead_ref = SnapshotRef {
            provider: PreMutationSnapshotProvider::CowVault,
            id: format!("vault:pmv-dead-999@{}", vault_root.display()),
            created_at_ms: now.timestamp_millis() - 10_000,
            label: "dead".into(),
            target_root: work.clone(),
            rollback_supported: true,
        };
        let apfs_ref = SnapshotRef {
            provider: PreMutationSnapshotProvider::ApfsTimeMachine,
            id: "apfs:/:com.apple.TimeMachine.2026-12-16-000000.local".into(),
            created_at_ms: now.timestamp_millis(),
            label: "apfs".into(),
            target_root: work,
            rollback_supported: true,
        };
        record_cow_vault_tracked_snapshot(&paths.state_dir, &dead_ref, &vault_root)
            .expect("record dead ref");
        record_cow_vault_tracked_snapshot(&paths.state_dir, &apfs_ref, Path::new("/"))
            .expect("record apfs ref");

        // Run standalone prune_stale_vault 2 hours later (orphans stale > 1h, live snapshot still within 7d).
        let later_guard = PreMutationGuard::with_runner(
            &paths,
            PreMutationSnapshotPolicy {
                max_age_secs: Some(7 * 24 * 3600),
                ..Default::default()
            },
            Arc::new(FixedTimeRunner(now + chrono::Duration::hours(2))),
        );
        let report = later_guard.prune_stale_vault().expect("prune_stale_vault");
        assert!(!orphan_flat.exists(), "legacy flat orphan must be swept");
        assert!(!orphan_staging.exists(), "stale staging file must be swept");
        assert_eq!(report.freed_bytes, 164);
        assert!(
            report.pruned_ids.iter().any(|id| id == &dead_ref.id),
            "dead CowVault registry entry must be reconciled: {:?}",
            report.pruned_ids
        );

        let read_registry_ids = || -> Vec<String> {
            let raw = std::fs::read_to_string(paths.state_dir.join("broomie_snapshots.json"))
                .expect("read reconciled registry");
            let parsed: serde_json::Value =
                serde_json::from_str(&raw).expect("parse reconciled registry json");
            parsed["snapshots"]
                .as_array()
                .expect("snapshots array")
                .iter()
                .filter_map(|entry| entry["snapshot_ref"]["id"].as_str().map(str::to_string))
                .collect()
        };

        let reg_ids = read_registry_ids();
        assert!(
            reg_ids.contains(&live_ref.id),
            "live CowVault ref kept: expected {} in {reg_ids:?}",
            live_ref.id
        );
        assert!(
            reg_ids.contains(&apfs_ref.id),
            "non-CowVault ref kept: expected {} in {reg_ids:?}",
            apfs_ref.id
        );
        assert!(
            !reg_ids.contains(&dead_ref.id),
            "dead CowVault ref removed: unexpected {} in {reg_ids:?}",
            dead_ref.id
        );

        // Corrupt pre_mutation_index.json: prune_stale_vault must still sweep stale orphans,
        // preserve live manifest payloads, and keep non-CowVault registry entries intact.
        std::fs::write(vault_root.join("pre_mutation_index.json"), b"{corrupt")
            .expect("corrupt index");
        let corrupt_orphan = vault_root.join("vault-corrupt-orphan_2.bin");
        std::fs::write(&corrupt_orphan, vec![0xCCu8; 48]).expect("write corrupt orphan");
        let corrupt_report = later_guard
            .prune_stale_vault()
            .expect("prune_stale_vault must handle corrupt index gracefully");
        assert!(!corrupt_orphan.exists(), "stale orphan must still be swept");
        assert_eq!(corrupt_report.freed_bytes, 48);
        let reg_ids_after_corrupt = read_registry_ids();
        assert!(reg_ids_after_corrupt.contains(&live_ref.id));
        assert!(reg_ids_after_corrupt.contains(&apfs_ref.id));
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
