//! Opt-In Zero-Copy CoW Recovery Vault (Milestone v0.6.0, Feature F18).
//!
//! Provides zero-kernel-driver, strictly opt-in protection for watched directories:
//! - Attempts OS-native copy-on-write cloning (`ioctl FICLONE` on Linux Btrfs/XFS,
//!   `clonefile` on macOS APFS) with graceful fallback to regular file copy.
//! - Rejects symlinks, non-regular files, and cloud-only placeholders
//!   (`broomie_platform::is_cloud_placeholder`).
//! - Enforces `0o700` vault directory permissions on Unix, strict byte-quota eviction
//!   (oldest-first), and retention expiry pruning.
//! - Restores entries atomically with `validate_safe_restore_target` and no-clobber
//!   guarantees.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::{ConflictPolicy, RecoveryError};
use crate::safety::{
    available_space_bytes, canonicalize_safe_restore_prefix, create_dir_all_nofollow,
    lexical_normalize, numbered_filename, open_readonly_nofollow, path_starts_with, portable_name,
    sanitize_restore_target_leaf, sync_dir_best_effort, validate_safe_restore_target,
    write_atomic_noclobber, write_state_file_atomic,
};
use crate::snapshots::{PreMutationSnapshotProvider, SnapshotRef};

const IO_BUF_BYTES: usize = 64 * 1024;
const DEFAULT_VAULT_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const DEFAULT_RETENTION_DAYS: u32 = 14;
const VAULT_BATCHES_SUBDIR: &str = "batches";
const ORPHAN_STALE_SECS: i64 = 3600;
const BROOMIE_SNAPSHOT_REGISTRY_FILE: &str = "broomie_snapshots.json";

/// Hard default ceiling on files protected in a single Auto-CoW-Vault batch.
///
/// Prevents Auto-CoW-Vault from cloning millions of regenerable files or growing
/// `pre_mutation_index.json` and batch manifests into hundreds of megabytes.
pub const DEFAULT_VAULT_MAX_FILES: usize = 10_000;

/// Progress snapshot reported during an Auto-CoW-Vault batch protection run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultProtectProgress {
    /// Number of files protected so far in the current batch.
    pub completed_files: usize,
    /// Total deduplicated files planned for the current batch.
    pub total_files: usize,
    /// Total payload bytes protected so far in the current batch.
    pub protected_bytes: u64,
    /// Total planned payload bytes in the current batch.
    pub total_bytes: u64,
}

static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct VaultSecurityBlock {
    path: PathBuf,
    error: std::io::Error,
}

impl std::fmt::Display for VaultSecurityBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Windows security software blocked a vault operation for `{}`: {}",
            self.path.display(),
            self.error,
        )
    }
}

impl std::error::Error for VaultSecurityBlock {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Identifies `ERROR_VIRUS_INFECTED` (225) and `ERROR_VIRUS_DELETED` (226) in a
/// Win32 I/O error. An Auto-CoW-Vault error may also carry the affected path.
/// Only call with errors from Windows (or synthetic Windows errors in tests).
#[must_use]
pub fn windows_vault_security_block(error: &std::io::Error) -> Option<(i32, Option<&Path>)> {
    let (error, path) = if let Some(block) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<VaultSecurityBlock>())
    {
        (&block.error, Some(block.path.as_path()))
    } else {
        (error, None)
    };
    match error.raw_os_error()? {
        code @ (225 | 226) => Some((code, path)),
        _ => None,
    }
}

fn native_vault_security_block(error: &std::io::Error) -> Option<(i32, Option<&Path>)> {
    // Win32 code numbers are not portable errno values. Unit tests inject them explicitly.
    if cfg!(any(windows, test)) {
        windows_vault_security_block(error)
    } else {
        None
    }
}

fn vault_security_error(error: &RecoveryError) -> Option<(i32, Option<&Path>)> {
    match error {
        RecoveryError::Io(error) => native_vault_security_block(error),
        _ => None,
    }
}

fn vault_path_missing(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::NotFound && native_vault_security_block(error).is_none()
}

fn with_vault_security_path(error: RecoveryError, path: &Path) -> RecoveryError {
    match error {
        RecoveryError::Io(error)
            if matches!(native_vault_security_block(&error), Some((_, None))) =>
        {
            RecoveryError::Io(std::io::Error::other(VaultSecurityBlock {
                path: path.to_path_buf(),
                error,
            }))
        }
        error => error,
    }
}

// Probes that previously ignored ordinary I/O errors must not swallow a security block.
fn vault_probe<T>(result: std::io::Result<T>, path: &Path) -> Result<Option<T>, RecoveryError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if native_vault_security_block(&error).is_some() => {
            Err(with_vault_security_path(error.into(), path))
        }
        Err(_) => Ok(None),
    }
}

/// Configuration for the opt-in Zero-Copy CoW Recovery Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Master opt-in switch (`false` by default).
    pub enabled: bool,
    /// Explicitly opted-in directory roots protected by the vault.
    pub watched_dirs: Vec<PathBuf>,
    /// Maximum total byte capacity across all stored vault snapshots (default 5 GiB).
    pub max_total_bytes: u64,
    /// Snapshot retention period in days (default 14 days).
    pub retention_days: u32,
    /// Directory where protected vault snapshot payloads are stored.
    pub vault_root: PathBuf,
    /// Opt-in same-volume hardlink retention mode on non-CoW filesystems (ext4/NTFS).
    /// Strictly refuses cross-volume fallback (`false` by default).
    #[serde(default)]
    pub allow_hardlink_mode: bool,
}

impl Default for VaultConfig {
    fn default() -> Self {
        let vault_root = directories::BaseDirs::new()
            .map(|base| base.data_local_dir().join("broomie").join("vault"))
            .unwrap_or_else(|| PathBuf::from(".broomie-vault"));
        Self {
            enabled: false,
            watched_dirs: Vec::new(),
            max_total_bytes: DEFAULT_VAULT_QUOTA_BYTES,
            retention_days: DEFAULT_RETENTION_DAYS,
            vault_root,
            allow_hardlink_mode: false,
        }
    }
}

/// Metadata record for a single file snapshot stored in the recovery vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSnapshotItem {
    /// Unique snapshot entry identifier.
    pub id: String,
    /// Original file path inside `watched_root`.
    pub original_path: PathBuf,
    /// Backing payload path inside `vault_root`.
    pub vault_path: PathBuf,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// 64-character BLAKE3 hex digest of the protected payload (computed post-clone).
    pub content_hash: String,
    /// UTC timestamp when this snapshot was created.
    pub created_at: DateTime<Utc>,
    /// UTC timestamp when this snapshot becomes eligible for retention expiry.
    pub expires_at: DateTime<Utc>,
    /// Opted-in watched root directory associated with `original_path`.
    pub watched_root: PathBuf,
    /// `true` if OS-native zero-copy CoW clone succeeded; `false` if copy/hardlink fallback ran.
    pub used_cow_clone: bool,
    /// `true` if opt-in same-volume hardlink retention was used on a non-CoW filesystem.
    #[serde(default)]
    pub used_hardlink: bool,
}

/// Outcome returned by [`vault_protect_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultProtectOutcome {
    /// Newly created vault snapshot record.
    pub entry: VaultSnapshotItem,
    /// Number of oldest entries evicted to satisfy `max_total_bytes`.
    pub evicted_count: usize,
    /// Total bytes freed by quota eviction.
    pub evicted_bytes: u64,
}

/// Outcome returned by [`vault_protect_file_with_total`], including evicted entry IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultProtectWithEvictions {
    /// Newly created vault snapshot record and eviction byte/count summary.
    pub outcome: VaultProtectOutcome,
    /// Entry IDs of oldest snapshots evicted after clone + `sync_all` succeeded.
    pub evicted_ids: Vec<String>,
}

/// Outcome returned by [`vault_restore_entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRestoreOutcome {
    /// Snapshot entry ID restored.
    pub entry_id: String,
    /// Final destination path (or planned path in `dry_run` mode).
    pub destination: PathBuf,
    /// Bytes written (or `0` when skipped by `ConflictPolicy::Skip`).
    pub bytes_written: u64,
    /// Whether `dry_run` mode was active (no filesystem mutations performed).
    pub dry_run: bool,
}

/// Aggregate summary of a vault prune pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPruneSummary {
    /// Count of expired or over-quota snapshots removed.
    pub removed_count: usize,
    /// Total bytes freed by removing those snapshots.
    pub freed_bytes: u64,
}

/// Dry-run quota & thinning preview for CoW / hardlink vault retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultThinningPreview {
    /// Total existing entries evaluated.
    pub total_entries: usize,
    /// Sum of logical `size_bytes` across existing entries.
    pub total_logical_bytes: u64,
    /// Count of entries backed by same-volume hardlinks.
    pub hardlink_entries: usize,
    /// Logical bytes currently deduplicated via same-volume hardlinks.
    pub hardlink_saved_bytes: u64,
    /// Count of entries backed by zero-copy CoW clones.
    pub cow_entries: usize,
    /// IDs of entries eligible for removal due to retention expiry (`expires_at <= now`).
    pub expired_ids: Vec<String>,
    /// IDs of entries that would be evicted oldest-first to meet `max_total_bytes` after `incoming_bytes`.
    pub quota_evicted_ids: Vec<String>,
    /// IDs of entries that remain after thinning.
    pub kept_ids: Vec<String>,
    /// Total logical bytes that would be thinned (`expired + quota_evicted`).
    pub bytes_to_free: u64,
    /// Projected logical bytes remaining after thinning (excluding `incoming_bytes`).
    pub projected_bytes_after: u64,
    /// Projected entry count remaining after thinning.
    pub projected_entries_after: usize,
}

/// Persisted metadata for a pre-mutation Auto-CoW-Vault backup batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMutationVaultManifest {
    /// Unique batch identifier (`pmv-<ts_ms>-<seq>`).
    pub batch_id: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Human-readable operation label.
    pub label: String,
    /// Root path protected by this batch.
    pub target_root: PathBuf,
    /// Vault directory storing the payloads and manifests.
    pub vault_root: PathBuf,
    /// Protected file snapshot items in this batch.
    pub items: Vec<VaultSnapshotItem>,
}

/// Persisted quota-tracking index of active pre-mutation vault items inside `vault_root`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMutationVaultIndex {
    /// Currently retained vault items subject to quota and age rotation.
    pub items: Vec<VaultSnapshotItem>,
}

/// Validates a pre-mutation vault batch ID against `[A-Za-z0-9_-]+` (1..=128 bytes).
pub(crate) fn validate_vault_batch_id(batch_id: &str) -> Result<&str, RecoveryError> {
    if batch_id.is_empty()
        || batch_id.len() > 128
        || !batch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid pre-mutation vault batch id '{batch_id}'"
        )));
    }
    Ok(batch_id)
}

fn read_json_state_nofollow<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, RecoveryError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: path.to_path_buf(),
                    reason: "vault metadata file must be a regular non-symlink file".to_string(),
                });
            }
        }
        Err(err) if vault_path_missing(&err) => return Ok(None),
        Err(err) => return Err(RecoveryError::Io(err)),
    }
    let mut file = open_readonly_nofollow(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let parsed = serde_json::from_slice(&bytes)?;
    Ok(Some(parsed))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackedVaultSnapshotRecord {
    snapshot_ref: SnapshotRef,
    volume_or_dataset: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TrackedVaultSnapshotRegistry {
    snapshots: Vec<TrackedVaultSnapshotRecord>,
}

/// Persists a `CowVault` [`SnapshotRef`] into `<registry_dir>/broomie_snapshots.json` using the
/// same schema as `snapshots.rs` so `prune_broomie_snapshots` discovers and rotates it cleanly.
pub fn record_cow_vault_tracked_snapshot(
    registry_dir: &Path,
    snapshot_ref: &SnapshotRef,
    vault_root: &Path,
) -> Result<(), RecoveryError> {
    let safe_dir = canonicalize_safe_restore_prefix(registry_dir)?;
    create_dir_all_nofollow(&safe_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700))?;
    }
    let reg_path = safe_dir.join(BROOMIE_SNAPSHOT_REGISTRY_FILE);
    let mut reg: TrackedVaultSnapshotRegistry =
        read_json_state_nofollow(&reg_path)?.unwrap_or_default();
    if !reg
        .snapshots
        .iter()
        .any(|entry| entry.snapshot_ref.id == snapshot_ref.id)
    {
        reg.snapshots.push(TrackedVaultSnapshotRecord {
            snapshot_ref: snapshot_ref.clone(),
            volume_or_dataset: vault_root.to_string_lossy().into_owned(),
        });
        let data = serde_json::to_vec(&reg)?;
        write_state_file_atomic(&reg_path, &data)?;
    }
    Ok(())
}

/// Reconciles `<registry_dir>/broomie_snapshots.json`, removing `CowVault` entries whose
/// backing vault manifest is missing, empty, or has zero surviving payload files on disk.
///
/// Non-`CowVault` entries (APFS, VSS, etc.) are left untouched. Returns the removed snapshot IDs.
pub fn reconcile_cow_vault_tracked_snapshots(
    registry_dir: &Path,
    dry_run: bool,
) -> Result<Vec<String>, RecoveryError> {
    let reg_path = registry_dir.join(BROOMIE_SNAPSHOT_REGISTRY_FILE);
    let Some(mut reg) = read_json_state_nofollow::<TrackedVaultSnapshotRegistry>(&reg_path)? else {
        return Ok(Vec::new());
    };
    let mut removed_ids = Vec::new();
    reg.snapshots.retain(|entry| {
        if entry.snapshot_ref.provider != PreMutationSnapshotProvider::CowVault {
            return true;
        }
        let alive = is_cow_vault_ref_alive(&entry.snapshot_ref.id);
        if !alive {
            removed_ids.push(entry.snapshot_ref.id.clone());
        }
        alive
    });
    if !removed_ids.is_empty() && !dry_run {
        let data = serde_json::to_vec(&reg)?;
        write_state_file_atomic(&reg_path, &data)?;
    }
    Ok(removed_ids)
}

fn parse_cow_vault_snapshot_id(snapshot_id: &str) -> Option<(&str, PathBuf)> {
    let rest = snapshot_id.strip_prefix("vault:")?;
    let (batch_id, vault_root_raw) = rest.split_once('@')?;
    if validate_vault_batch_id(batch_id).is_err() {
        return None;
    }
    let vault_root = lexical_normalize(Path::new(vault_root_raw)).ok()?;
    Some((batch_id, vault_root))
}

fn is_cow_vault_ref_alive(snapshot_id: &str) -> bool {
    let Some((batch_id, vault_root)) = parse_cow_vault_snapshot_id(snapshot_id) else {
        return false;
    };
    let manifest_path = vault_root
        .join("manifests")
        .join(format!("{batch_id}.json"));
    let Ok(Some(manifest)) = read_json_state_nofollow::<PreMutationVaultManifest>(&manifest_path)
    else {
        return false;
    };
    !manifest.items.is_empty()
        && manifest.items.iter().any(|item| {
            fs::symlink_metadata(&item.vault_path)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false)
        })
}

fn vault_file_limit_error(max_files: usize) -> RecoveryError {
    RecoveryError::Io(std::io::Error::other(format!(
        "Auto-CoW-Vault snapshot exceeds the maximum file count limit of {max_files} files"
    )))
}

#[cfg(test)]
fn collect_regular_files_for_vault(
    path: &Path,
    vault_root: &Path,
    out: &mut Vec<PathBuf>,
    metadata: &mut impl FnMut(&Path) -> std::io::Result<fs::Metadata>,
) -> Result<(), RecoveryError> {
    let mut pairs = Vec::new();
    collect_regular_files_for_vault_with_limits(
        path,
        vault_root,
        path,
        &mut pairs,
        None,
        &CancellationToken::new(),
        metadata,
    )?;
    out.extend(pairs.into_iter().map(|(file_path, _)| file_path));
    Ok(())
}

fn collect_regular_files_for_vault_with_limits(
    path: &Path,
    vault_root: &Path,
    watched_root: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
    max_files: Option<usize>,
    cancel: &CancellationToken,
    metadata: &mut impl FnMut(&Path) -> std::io::Result<fs::Metadata>,
) -> Result<(), RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let meta = match metadata(path) {
        Ok(meta) => meta,
        // The path vanished mid-walk (concurrent build/cache writer); nothing left to protect.
        Err(err) if vault_path_missing(&err) => return Ok(()),
        Err(err) => return Err(with_vault_security_path(err.into(), path)),
    };
    if meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "refusing to protect symlink in recovery vault".to_string(),
        });
    }
    if meta.is_file() {
        if let Some(limit) = max_files
            && out.len() >= limit
        {
            return Err(vault_file_limit_error(limit));
        }
        out.push((path.to_path_buf(), watched_root.to_path_buf()));
        return Ok(());
    }
    if meta.is_dir() {
        if paths_equivalent(path, vault_root)? {
            return Ok(());
        }
        let entries = match fs::read_dir(path) {
            Ok(entries) => entries,
            // Directory removed between the metadata probe and `read_dir`.
            Err(err) if vault_path_missing(&err) => return Ok(()),
            Err(err) => return Err(with_vault_security_path(err.into(), path)),
        };
        let mut children = Vec::new();
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            if let Some(entry) = vault_probe(entry, path)? {
                children.push(entry.path());
            }
        }
        children.sort();
        for child in children {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            if paths_equivalent(&child, vault_root)? {
                continue;
            }
            let Some(child_meta) = vault_probe(metadata(&child), &child)? else {
                continue;
            };
            if child_meta.file_type().is_symlink() {
                continue;
            }
            if child_meta.is_dir() {
                collect_regular_files_for_vault_with_limits(
                    &child,
                    vault_root,
                    watched_root,
                    out,
                    max_files,
                    cancel,
                    metadata,
                )?;
            } else if child_meta.is_file() {
                if let Some(limit) = max_files
                    && out.len() >= limit
                {
                    return Err(vault_file_limit_error(limit));
                }
                out.push((child, watched_root.to_path_buf()));
            }
        }
        return Ok(());
    }
    Err(RecoveryError::UnsafeTargetPath {
        path: path.to_path_buf(),
        reason: "refusing to protect non-regular file in recovery vault".to_string(),
    })
}

/// Protects targeted files (or non-symlink regular files beneath `target_root`) as one batch.
/// All items must fit within the quota; older entries are rotated only after the batch is verified.
#[allow(clippy::too_many_arguments)]
pub fn vault_protect_paths_with_quota(
    target_root: &Path,
    target_paths: &[PathBuf],
    vault_root: &Path,
    label: &str,
    max_total_bytes: u64,
    retention_days: u32,
    now: DateTime<Utc>,
    dry_run: bool,
) -> Result<(PreMutationVaultManifest, Vec<String>), RecoveryError> {
    let cancel = CancellationToken::new();
    vault_protect_paths_with_quota_and_cancel(
        target_root,
        target_paths,
        vault_root,
        label,
        max_total_bytes,
        Some(DEFAULT_VAULT_MAX_FILES),
        retention_days,
        now,
        dry_run,
        &cancel,
        None,
    )
}

/// Cancellable, progress-reporting, file-count-bounded variant of [`vault_protect_paths_with_quota`].
///
/// - Stores new batch payloads sharded under `<vault_root>/batches/<batch_id>/...` so flat
///   directory metadata never bloats while keeping legacy flat `vault-*` payloads readable.
/// - Validates each explicit target path against its own safe root so multi-root selections
///   never fail spuriously against an unrelated collapsed `parent_dirs[0]`.
/// - Hoists per-batch invariants (`ensure_vault_root_dir`, `chmod 0700`, same-filesystem checks,
///   watched-root canonicalization) out of the per-file loop and syncs atomically at batch commit.
/// - Checks `cancel.is_cancelled()` during tree collection, hashing, and per-file cloning,
///   removing staged/partial batch files on cancellation.
#[allow(clippy::too_many_arguments)]
pub fn vault_protect_paths_with_quota_and_cancel(
    target_root: &Path,
    target_paths: &[PathBuf],
    vault_root: &Path,
    label: &str,
    max_total_bytes: u64,
    max_files: Option<usize>,
    retention_days: u32,
    now: DateTime<Utc>,
    dry_run: bool,
    cancel: &CancellationToken,
    on_progress: Option<&dyn Fn(VaultProtectProgress)>,
) -> Result<(PreMutationVaultManifest, Vec<String>), RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }

    let norm_target_root = lexical_normalize(target_root)?;
    let target_meta = match fs::symlink_metadata(&norm_target_root) {
        Ok(meta) => meta,
        // The whole root vanished after the plan was built; refuse with the path, never a bare errno.
        Err(err) if vault_path_missing(&err) => {
            return Err(RecoveryError::NotFound(format!(
                "pre-mutation snapshot target root no longer exists: {}",
                norm_target_root.display()
            )));
        }
        Err(err) => return Err(with_vault_security_path(err.into(), &norm_target_root)),
    };
    if target_meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: norm_target_root,
            reason: "target_root must not be a symlink".to_string(),
        });
    }

    let default_watched_root = if target_meta.is_file() {
        norm_target_root
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| RecoveryError::UnsafeTargetPath {
                path: norm_target_root.clone(),
                reason: "target file has no parent directory".to_string(),
            })?
    } else if target_meta.is_dir() {
        norm_target_root.clone()
    } else {
        return Err(RecoveryError::UnsafeTargetPath {
            path: norm_target_root,
            reason: "target_root must be a regular file or directory".to_string(),
        });
    };

    let mut files_to_protect: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut metadata = |path: &Path| fs::symlink_metadata(path);
    let mut collection_vanished_count = 0usize;
    let mut first_collection_vanished: Option<PathBuf> = None;

    if target_paths.is_empty() {
        collect_regular_files_for_vault_with_limits(
            &norm_target_root,
            vault_root,
            &default_watched_root,
            &mut files_to_protect,
            max_files,
            cancel,
            &mut metadata,
        )?;
    } else {
        for raw_path in target_paths {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            let norm = lexical_normalize(raw_path)?;
            let meta = match fs::symlink_metadata(&norm) {
                Ok(meta) => meta,
                Err(err) if vault_path_missing(&err) => {
                    // Benign scan/apply race: the target vanished after being collected.
                    collection_vanished_count += 1;
                    if first_collection_vanished.is_none() {
                        first_collection_vanished = Some(norm);
                    }
                    continue;
                }
                Err(err) => return Err(with_vault_security_path(err.into(), &norm)),
            };
            if meta.file_type().is_symlink() {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: norm,
                    reason: "refusing to protect symlink in recovery vault".to_string(),
                });
            }
            if meta.is_dir() {
                let item_watched_root = if path_starts_with(&norm, &default_watched_root) {
                    default_watched_root.clone()
                } else {
                    norm.clone()
                };
                collect_regular_files_for_vault_with_limits(
                    &norm,
                    vault_root,
                    &item_watched_root,
                    &mut files_to_protect,
                    max_files,
                    cancel,
                    &mut metadata,
                )?;
            } else if meta.is_file() {
                let item_watched_root = if path_starts_with(&norm, &default_watched_root) {
                    default_watched_root.clone()
                } else {
                    let parent = norm.parent().map(Path::to_path_buf).ok_or_else(|| {
                        RecoveryError::UnsafeTargetPath {
                            path: norm.clone(),
                            reason: "target file has no parent directory".to_string(),
                        }
                    })?;
                    let parent_meta = fs::symlink_metadata(&parent)
                        .map_err(|err| with_vault_security_path(err.into(), &parent))?;
                    if parent_meta.file_type().is_symlink() {
                        return Err(RecoveryError::UnsafeTargetPath {
                            path: norm,
                            reason: format!(
                                "refusing to protect file under symlinked parent directory {}",
                                parent.display()
                            ),
                        });
                    }
                    parent
                };
                if let Some(limit) = max_files
                    && files_to_protect.len() >= limit
                {
                    return Err(vault_file_limit_error(limit));
                }
                files_to_protect.push((norm, item_watched_root));
            } else {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: norm,
                    reason: "refusing to protect non-regular file in recovery vault".to_string(),
                });
            }
        }
    }

    if collection_vanished_count > 0 {
        tracing::debug!(
            vanished_count = collection_vanished_count,
            sample_path = ?first_collection_vanished,
            "skipped vanished pre-mutation vault target(s) during target collection"
        );
    }

    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }

    let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
    let created_at_ms = now.timestamp_millis();
    let batch_id = format!("pmv-{created_at_ms}-{seq}");
    validate_vault_batch_id(&batch_id)?;

    if dry_run {
        return Ok((
            PreMutationVaultManifest {
                batch_id,
                created_at_ms,
                label: label.to_string(),
                target_root: norm_target_root,
                vault_root: vault_root.to_path_buf(),
                items: Vec::new(),
            },
            Vec::new(),
        ));
    }

    let safe_vault_root = ensure_vault_root_dir(vault_root)?;
    let manifests_dir = safe_vault_root.join("manifests");
    create_dir_all_nofollow(&manifests_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&manifests_dir, fs::Permissions::from_mode(0o700))?;
    }

    let index_path = safe_vault_root.join("pre_mutation_index.json");
    let index: PreMutationVaultIndex = read_json_state_nofollow(&index_path)?.unwrap_or_default();

    let batch_dir = safe_vault_root.join(VAULT_BATCHES_SUBDIR).join(&batch_id);

    // Pre-canonicalize each unique watched root and verify filesystem alignment once per root.
    #[cfg(unix)]
    let vault_dev = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&safe_vault_root)?.dev()
    };
    let mut canon_roots: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    for (_, root) in &files_to_protect {
        if !canon_roots.contains_key(root) {
            let canon = vault_probe(fs::canonicalize(root), root)?;
            #[cfg(windows)]
            {
                if let Some(root_meta) = vault_probe(fs::symlink_metadata(root), root)? {
                    verify_same_filesystem(root, &root_meta, &safe_vault_root)?;
                }
            }
            canon_roots.insert(root.clone(), canon);
        }
    }

    let batch_ctx = BatchCopyContext {
        safe_vault_root: safe_vault_root.clone(),
        payload_dir: batch_dir.clone(),
        max_total_bytes,
        retention_days,
        sync_per_file: false,
        allow_hardlink_mode: false,
        #[cfg(unix)]
        vault_dev,
    };

    let manifest = PreMutationVaultManifest {
        batch_id,
        created_at_ms,
        label: label.to_string(),
        target_root: norm_target_root,
        vault_root: safe_vault_root,
        items: Vec::with_capacity(files_to_protect.len()),
    };

    commit_vault_batch_with_cancel(
        manifest,
        &files_to_protect,
        max_total_bytes,
        max_files,
        &index,
        &manifests_dir,
        &index_path,
        Some(&batch_dir),
        cancel,
        on_progress,
        |file_path, watched_root| {
            let canon_root = canon_roots.get(watched_root).and_then(|c| c.as_deref());
            copy_vault_item_in_batch(file_path, watched_root, canon_root, &batch_ctx, cancel)
        },
    )
}

fn is_disk_full_io_err(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(code) if code == libc::ENOSPC || code == libc::EDQUOT
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(112 | 39)) {
        return true;
    }
    false
}

fn insufficient_disk_space_error(vault_root: &Path, required: u64) -> RecoveryError {
    let available = available_space_bytes(vault_root).unwrap_or(0);
    RecoveryError::InsufficientSpace {
        required,
        available,
    }
}

#[cfg(test)]
fn commit_vault_batch(
    manifest: PreMutationVaultManifest,
    files: &[PathBuf],
    max_total_bytes: u64,
    index: &PreMutationVaultIndex,
    manifests_dir: &Path,
    index_path: &Path,
    mut copy_item: impl FnMut(&Path) -> Result<VaultSnapshotItem, RecoveryError>,
) -> Result<(PreMutationVaultManifest, Vec<String>), RecoveryError> {
    let target_root = manifest.target_root.clone();
    let pairs: Vec<(PathBuf, PathBuf)> = files
        .iter()
        .map(|p| (p.clone(), target_root.clone()))
        .collect();
    let cancel = CancellationToken::new();
    commit_vault_batch_with_cancel(
        manifest,
        &pairs,
        max_total_bytes,
        None,
        index,
        manifests_dir,
        index_path,
        None,
        &cancel,
        None,
        |path, _root| copy_item(path),
    )
}

#[allow(clippy::too_many_arguments)]
fn commit_vault_batch_with_cancel(
    mut manifest: PreMutationVaultManifest,
    files: &[(PathBuf, PathBuf)],
    max_total_bytes: u64,
    max_files: Option<usize>,
    index: &PreMutationVaultIndex,
    manifests_dir: &Path,
    index_path: &Path,
    batch_dir_opt: Option<&Path>,
    cancel: &CancellationToken,
    on_progress: Option<&dyn Fn(VaultProtectProgress)>,
    mut copy_item: impl FnMut(&Path, &Path) -> Result<VaultSnapshotItem, RecoveryError>,
) -> Result<(PreMutationVaultManifest, Vec<String>), RecoveryError> {
    let manifest_path = manifests_dir.join(format!("{}.json", manifest.batch_id));
    let mut manifest_written = false;
    let mut batch_dir_created = false;
    let result = (|| -> Result<Vec<String>, RecoveryError> {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }

        // Deduplicate once up front and pre-flight the total batch size and file count before
        // copying or hashing any payload so oversized batches fail immediately without wasted I/O.
        let mut seen = HashSet::with_capacity(files.len());
        let mut unique_files: Vec<(&Path, &Path)> = Vec::with_capacity(files.len());
        let mut planned_bytes = 0u64;
        for (file_path, watched_root) in files {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            // A directory and one of its children may both be explicitly selected.
            if !seen.insert(file_path.as_path()) {
                continue;
            }
            if let Some(limit) = max_files
                && unique_files.len() >= limit
            {
                return Err(vault_file_limit_error(limit));
            }
            match fs::symlink_metadata(file_path) {
                Ok(meta) => planned_bytes = planned_bytes.saturating_add(meta.len()),
                Err(io) if native_vault_security_block(&io).is_some() => {
                    return Err(with_vault_security_path(io.into(), file_path));
                }
                Err(io) if vault_path_missing(&io) => {}
                Err(_) => {}
            }
            unique_files.push((file_path.as_path(), watched_root.as_path()));
        }
        if planned_bytes > max_total_bytes {
            return Err(RecoveryError::VaultQuotaExceeded {
                required: planned_bytes,
                quota: max_total_bytes,
            });
        }

        if let Some(batch_dir) = batch_dir_opt
            && !unique_files.is_empty()
        {
            if let Some(batches_parent) = batch_dir.parent() {
                create_dir_all_nofollow(batches_parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(batches_parent, fs::Permissions::from_mode(0o700))?;
                }
            }
            create_dir_all_nofollow(batch_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(batch_dir, fs::Permissions::from_mode(0o700))?;
            }
            batch_dir_created = true;
        }

        let total_files = unique_files.len();
        if let Some(cb) = on_progress {
            cb(VaultProtectProgress {
                completed_files: 0,
                total_files,
                protected_bytes: 0,
                total_bytes: planned_bytes,
            });
        }

        let mut batch_bytes = 0u64;
        let mut completed_files = 0usize;
        let mut verified_non_cow_disk_headroom = false;
        let mut vanished_count = 0usize;
        let mut first_vanished: Option<PathBuf> = None;

        for (file_path, watched_root) in unique_files {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            let item = match copy_item(file_path, watched_root) {
                Ok(item) => item,
                Err(RecoveryError::Cancelled) => return Err(RecoveryError::Cancelled),
                Err(err) => {
                    // Quarantine may remove the source. Never let the disappearance probe
                    // override the original Win32 security error.
                    if vault_security_error(&err).is_some() {
                        return Err(with_vault_security_path(err, file_path));
                    }
                    if let RecoveryError::Io(ref io) = err
                        && is_disk_full_io_err(io)
                    {
                        let remaining_needed = planned_bytes.saturating_sub(batch_bytes).max(1);
                        return Err(insufficient_disk_space_error(
                            &manifest.vault_root,
                            remaining_needed,
                        ));
                    }
                    match fs::symlink_metadata(file_path) {
                        Err(io) if vault_path_missing(&io) => {
                            vanished_count += 1;
                            if first_vanished.is_none() {
                                first_vanished = Some(file_path.to_path_buf());
                            }
                            completed_files += 1;
                            continue;
                        }
                        Err(io) if native_vault_security_block(&io).is_some() => {
                            return Err(with_vault_security_path(io.into(), file_path));
                        }
                        _ => {}
                    }
                    return Err(err);
                }
            };
            let remaining = max_total_bytes.saturating_sub(batch_bytes);
            let size_bytes = item.size_bytes;
            let used_cow_clone = item.used_cow_clone;
            manifest.items.push(item);
            if size_bytes > remaining {
                return Err(RecoveryError::VaultQuotaExceeded {
                    required: batch_bytes.saturating_add(size_bytes),
                    quota: max_total_bytes,
                });
            }
            batch_bytes = batch_bytes.saturating_add(size_bytes);
            completed_files += 1;
            if let Some(cb) = on_progress {
                cb(VaultProtectProgress {
                    completed_files,
                    total_files,
                    protected_bytes: batch_bytes,
                    total_bytes: planned_bytes,
                });
            }
            // Zero-copy CoW reflinks (`FICLONE`/`fclonefileat`/`FSCTL_DUPLICATE_EXTENTS_TO_FILE`)
            // share extents without allocating full extra data blocks. Once a file falls back to
            // a byte-for-byte copy, verify real filesystem free space against the remaining batch.
            if !used_cow_clone && !verified_non_cow_disk_headroom {
                verified_non_cow_disk_headroom = true;
                let remaining_to_copy = planned_bytes.saturating_sub(batch_bytes);
                if remaining_to_copy > 0
                    && let Ok(avail) = available_space_bytes(&manifest.vault_root)
                    && remaining_to_copy > avail
                {
                    return Err(RecoveryError::InsufficientSpace {
                        required: remaining_to_copy,
                        available: avail,
                    });
                }
            }
        }

        if vanished_count > 0 {
            tracing::debug!(
                batch_id = %manifest.batch_id,
                vanished_count,
                sample_path = ?first_vanished,
                "skipped vanished pre-mutation vault target(s) during batch copy"
            );
        }

        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }

        // Sync the sharded batch directory once before publishing manifest + index atomically.
        if batch_dir_created && let Some(batch_dir) = batch_dir_opt {
            sync_dir_best_effort(batch_dir);
            if let Some(batches_parent) = batch_dir.parent() {
                sync_dir_best_effort(batches_parent);
            }
        }

        // Do not evict older snapshots or publish a partial batch while any file
        // in the current selection still needs to be protected.
        let existing_total = index
            .items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let evictions =
            plan_vault_evictions(&index.items, existing_total, max_total_bytes - batch_bytes);
        let evicted_ids: Vec<_> = evictions.iter().map(|item| item.id.clone()).collect();
        let evicted_id_set: HashSet<&str> = evicted_ids.iter().map(String::as_str).collect();
        let next_index = PreMutationVaultIndex {
            items: index
                .items
                .iter()
                .filter(|item| !evicted_id_set.contains(item.id.as_str()))
                .chain(&manifest.items)
                .cloned()
                .collect(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let index_bytes = serde_json::to_vec(&next_index)?;
        write_state_file_atomic(&manifest_path, &manifest_bytes)?;
        manifest_written = true;
        write_state_file_atomic(index_path, &index_bytes)?;

        for old in evictions {
            remove_vault_payload(old, &manifest.vault_root);
        }
        if !evicted_ids.is_empty() {
            prune_evicted_ids_from_manifests(manifests_dir, &evicted_ids);
        }
        Ok(evicted_ids)
    })();
    match result {
        Ok(evicted_ids) => Ok((manifest, evicted_ids)),
        Err(err) => {
            // If index publication failed and the manifest cannot be rolled back,
            // preserve the payloads it references rather than leave a broken manifest.
            let manifest_absent = !manifest_written
                || match fs::remove_file(&manifest_path) {
                    Ok(()) => true,
                    Err(err) => vault_path_missing(&err),
                };
            if manifest_absent {
                for item in &manifest.items {
                    remove_vault_payload(item, &manifest.vault_root);
                }
                if batch_dir_created
                    && let Some(batch_dir) = batch_dir_opt
                    && path_starts_with(batch_dir, &manifest.vault_root)
                {
                    drop(fs::remove_dir_all(batch_dir));
                    if let Some(batches_parent) = batch_dir.parent()
                        && path_starts_with(batches_parent, &manifest.vault_root)
                        && !path_starts_with(&manifest.vault_root, batches_parent)
                    {
                        drop(fs::remove_dir(batches_parent));
                    }
                }
            }
            Err(err)
        }
    }
}

/// Restores all protected files belonging to `batch_id` inside `vault_root` using
/// [`vault_restore_entry`] (strictly `O_RDONLY | O_NOFOLLOW` + atomic no-clobber writes).
pub fn vault_restore_batch(
    vault_root: &Path,
    batch_id: &str,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<Vec<PathBuf>, RecoveryError> {
    let valid_batch = validate_vault_batch_id(batch_id)?;
    let safe_vault_root = canonicalize_safe_restore_prefix(vault_root)?;
    let manifest_path = safe_vault_root
        .join("manifests")
        .join(format!("{valid_batch}.json"));
    let manifest: PreMutationVaultManifest =
        read_json_state_nofollow(&manifest_path)?.ok_or_else(|| {
            RecoveryError::NotFound(format!(
                "pre-mutation vault manifest not found: {}",
                manifest_path.display()
            ))
        })?;

    let mut restored = Vec::with_capacity(manifest.items.len());
    for item in &manifest.items {
        if !path_starts_with(&item.vault_path, vault_root)
            && !path_starts_with(&item.vault_path, &safe_vault_root)
        {
            return Err(RecoveryError::UnsafeTargetPath {
                path: item.vault_path.clone(),
                reason: "vault manifest item escapes vault_root".to_string(),
            });
        }
        let outcome =
            vault_restore_entry(item, None, conflict_policy, dry_run, forbidden_prefixes)?;
        restored.push(outcome.destination);
    }
    Ok(restored)
}

/// Prunes expired, over-count, and over-quota pre-mutation vault items in `vault_root`.
///
/// Returns `(pruned_ids, kept_ids, freed_bytes)`.
pub fn vault_prune_root(
    vault_root: &Path,
    now: DateTime<Utc>,
    max_total_bytes: u64,
    max_age_secs: Option<u64>,
    max_snapshots: Option<usize>,
    dry_run: bool,
) -> Result<(Vec<String>, Vec<String>, u64), RecoveryError> {
    if fs::symlink_metadata(vault_root).is_err() {
        return Ok((Vec::new(), Vec::new(), 0));
    }
    let safe_vault_root = canonicalize_safe_restore_prefix(vault_root)?;
    let index_path = safe_vault_root.join("pre_mutation_index.json");
    let manifests_dir = safe_vault_root.join("manifests");
    let index_opt = match read_json_state_nofollow::<PreMutationVaultIndex>(&index_path) {
        Ok(opt) => opt,
        Err(RecoveryError::Json(err)) => {
            tracing::warn!(
                path = %index_path.display(),
                error = %err,
                "corrupt pre_mutation_index.json during vault prune; falling back to manifest-referenced orphan sweep"
            );
            None
        }
        Err(err) => return Err(err),
    };
    let Some(index) = index_opt else {
        let referenced =
            collect_manifest_referenced_paths(&manifests_dir, vault_root, &safe_vault_root);
        let (orphan_ids, orphan_freed) =
            sweep_orphaned_vault_payloads(&safe_vault_root, &referenced, now, dry_run);
        return Ok((orphan_ids, Vec::new(), orphan_freed));
    };

    let age_cutoff = max_age_secs.map(|secs| {
        let clamped = i64::try_from(secs).unwrap_or(i64::MAX / 1000);
        now - Duration::seconds(clamped)
    });

    // Determine any manifest batches exceeding `max_snapshots` (newest batches kept).
    // Only parse manifest JSON files when the manifest count actually exceeds `max_keep` so
    // giant legacy manifests are not loaded into RAM unnecessarily.
    let mut expired_batch_item_ids = HashSet::new();
    let mut expired_manifests = Vec::new();
    if let Some(max_keep) = max_snapshots
        && manifests_dir.is_dir()
    {
        let mut manifest_paths = Vec::new();
        for entry in fs::read_dir(&manifests_dir)?.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            manifest_paths.push(path);
        }
        if manifest_paths.len() > max_keep {
            let mut manifests = Vec::with_capacity(manifest_paths.len());
            for path in manifest_paths {
                if let Ok(Some(m)) = read_json_state_nofollow::<PreMutationVaultManifest>(&path) {
                    manifests.push((path, m));
                }
            }
            manifests.sort_by(|a, b| {
                b.1.created_at_ms
                    .cmp(&a.1.created_at_ms)
                    .then_with(|| b.1.batch_id.cmp(&a.1.batch_id))
            });
            for (path, manifest) in manifests.into_iter().skip(max_keep) {
                for item in &manifest.items {
                    expired_batch_item_ids.insert(item.id.clone());
                }
                expired_manifests.push(path);
            }
        }
    }

    // Pre-mark items older than `max_age_secs` or belonging to over-count batches as expired
    // so `vault_prune_entries` enforces expiry + oldest-first byte quota uniformly.
    let mut normalized_items = Vec::with_capacity(index.items.len());
    for mut item in index.items {
        let expired_by_age = age_cutoff.is_some_and(|cutoff| item.created_at <= cutoff);
        let expired_by_count = expired_batch_item_ids.contains(&item.id);
        if (expired_by_age || expired_by_count) && item.expires_at > now {
            item.expires_at = now;
        }
        normalized_items.push(item);
    }

    let (kept_items, evicted_items) = vault_prune_entries(&normalized_items, now, max_total_bytes);
    let mut freed_bytes = 0u64;
    let mut pruned_ids = Vec::with_capacity(evicted_items.len());
    for item in &evicted_items {
        freed_bytes = freed_bytes.saturating_add(item.size_bytes);
        pruned_ids.push(item.id.clone());
        if !dry_run
            && (path_starts_with(&item.vault_path, vault_root)
                || path_starts_with(&item.vault_path, &safe_vault_root))
            && let Ok(meta) = fs::symlink_metadata(&item.vault_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            match fs::remove_file(&item.vault_path) {
                Ok(()) => cleanup_empty_batch_parent(&item.vault_path, &safe_vault_root),
                Err(err) if err.kind() != ErrorKind::NotFound => {
                    tracing::debug!(path = %item.vault_path.display(), error = %err, "failed removing pruned vault payload");
                }
                Err(_) => {}
            }
        }
    }

    let kept_ids: Vec<String> = kept_items.iter().map(|i| i.id.clone()).collect();
    let mut referenced_paths = HashSet::with_capacity(
        (kept_items.len() + if dry_run { evicted_items.len() } else { 0 }) * 2,
    );
    for item in &kept_items {
        insert_referenced_path(
            &mut referenced_paths,
            &item.vault_path,
            vault_root,
            &safe_vault_root,
        );
    }
    if dry_run {
        // Evicted payloads remain on disk during dry-run; mark them referenced so the orphan
        // sweep does not double-count them in `pruned_ids` and `freed_bytes`.
        for item in &evicted_items {
            insert_referenced_path(
                &mut referenced_paths,
                &item.vault_path,
                vault_root,
                &safe_vault_root,
            );
        }
    } else {
        for manifest_path in expired_manifests {
            drop(fs::remove_file(manifest_path));
        }
        if !pruned_ids.is_empty() && manifests_dir.is_dir() {
            prune_evicted_ids_from_manifests(&manifests_dir, &pruned_ids);
        }
        let updated_index = PreMutationVaultIndex { items: kept_items };
        write_state_file_atomic(&index_path, &serde_json::to_vec(&updated_index)?)?;
    }
    let (orphan_ids, orphan_freed) =
        sweep_orphaned_vault_payloads(&safe_vault_root, &referenced_paths, now, dry_run);
    pruned_ids.extend(orphan_ids);
    freed_bytes = freed_bytes.saturating_add(orphan_freed);

    Ok((pruned_ids, kept_ids, freed_bytes))
}

fn insert_referenced_path(
    set: &mut HashSet<PathBuf>,
    path: &Path,
    raw_vault_root: &Path,
    safe_vault_root: &Path,
) {
    set.insert(path.to_path_buf());
    if let Ok(rel) = path.strip_prefix(raw_vault_root) {
        set.insert(safe_vault_root.join(rel));
    } else if let Ok(rel) = path.strip_prefix(safe_vault_root) {
        set.insert(raw_vault_root.join(rel));
    }
    if let Ok(norm) = lexical_normalize(path) {
        if let Ok(rel) = norm.strip_prefix(raw_vault_root) {
            set.insert(safe_vault_root.join(rel));
        }
        set.insert(norm);
    }
    if let Ok(canon) = fs::canonicalize(path) {
        set.insert(canon);
    }
}

fn collect_manifest_referenced_paths(
    manifests_dir: &Path,
    raw_vault_root: &Path,
    safe_vault_root: &Path,
) -> HashSet<PathBuf> {
    let mut referenced = HashSet::new();
    let Ok(entries) = fs::read_dir(manifests_dir) else {
        return referenced;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if let Ok(Some(manifest)) = read_json_state_nofollow::<PreMutationVaultManifest>(&path) {
            for item in &manifest.items {
                insert_referenced_path(
                    &mut referenced,
                    &item.vault_path,
                    raw_vault_root,
                    safe_vault_root,
                );
            }
        }
    }
    referenced
}

fn is_stale_orphan(meta: &fs::Metadata, now: DateTime<Utc>) -> bool {
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let cutoff = now - Duration::seconds(ORPHAN_STALE_SECS);
    DateTime::<Utc>::from(modified) <= cutoff
}

fn is_referenced_payload(path: &Path, referenced: &HashSet<PathBuf>) -> bool {
    if referenced.contains(path) {
        return true;
    }
    if let Ok(norm) = lexical_normalize(path)
        && referenced.contains(&norm)
    {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path)
        && referenced.contains(&canon)
    {
        return true;
    }
    false
}

fn sweep_orphaned_vault_payloads(
    safe_vault_root: &Path,
    referenced: &HashSet<PathBuf>,
    now: DateTime<Utc>,
    dry_run: bool,
) -> (Vec<String>, u64) {
    let mut swept_ids = Vec::new();
    let mut freed = 0u64;
    let Ok(entries) = fs::read_dir(safe_vault_root) else {
        return (swept_ids, 0);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.is_file() {
            let is_orphan_staging =
                name_str.starts_with(".staging-") && is_stale_orphan(&meta, now);
            let is_orphan_vault = name_str.starts_with("vault-")
                && !is_referenced_payload(&path, referenced)
                && is_stale_orphan(&meta, now);
            if (is_orphan_staging || is_orphan_vault) && (dry_run || fs::remove_file(&path).is_ok())
            {
                swept_ids.push(format!("orphan:{name_str}"));
                freed = freed.saturating_add(meta.len());
            }
        } else if meta.is_dir() && name_str == VAULT_BATCHES_SUBDIR {
            let (batch_swept, batch_freed) =
                sweep_orphaned_batch_dirs(&path, referenced, now, dry_run);
            swept_ids.extend(batch_swept);
            freed = freed.saturating_add(batch_freed);
        }
    }
    (swept_ids, freed)
}

fn sweep_orphaned_batch_dirs(
    batches_dir: &Path,
    referenced: &HashSet<PathBuf>,
    now: DateTime<Utc>,
    dry_run: bool,
) -> (Vec<String>, u64) {
    let mut swept_ids = Vec::new();
    let mut freed = 0u64;
    let Ok(batch_entries) = fs::read_dir(batches_dir) else {
        return (swept_ids, 0);
    };
    for batch_entry in batch_entries.flatten() {
        let batch_path = batch_entry.path();
        let Ok(batch_meta) = fs::symlink_metadata(&batch_path) else {
            continue;
        };
        if batch_meta.file_type().is_symlink() || !batch_meta.is_dir() {
            continue;
        }
        let batch_name = batch_entry.file_name();
        let batch_name_str = batch_name.to_string_lossy();
        let Ok(files) = fs::read_dir(&batch_path) else {
            continue;
        };
        let mut remaining_entries = 0usize;
        for file_entry in files.flatten() {
            let file_path = file_entry.path();
            let Ok(file_meta) = fs::symlink_metadata(&file_path) else {
                remaining_entries += 1;
                continue;
            };
            if file_meta.file_type().is_symlink() || !file_meta.is_file() {
                remaining_entries += 1;
                continue;
            }
            let fname = file_entry.file_name();
            let fname_str = fname.to_string_lossy();
            let is_orphan_staging =
                fname_str.starts_with(".staging-") && is_stale_orphan(&file_meta, now);
            let is_orphan_payload = !fname_str.starts_with(".staging-")
                && !is_referenced_payload(&file_path, referenced)
                && is_stale_orphan(&file_meta, now);
            if is_orphan_staging || is_orphan_payload {
                if dry_run || fs::remove_file(&file_path).is_ok() {
                    swept_ids.push(format!("orphan:{batch_name_str}/{fname_str}"));
                    freed = freed.saturating_add(file_meta.len());
                } else {
                    remaining_entries += 1;
                }
            } else {
                remaining_entries += 1;
            }
        }
        if !dry_run && remaining_entries == 0 && is_stale_orphan(&batch_meta, now) {
            drop(fs::remove_dir(&batch_path));
        }
    }
    (swept_ids, freed)
}

fn cleanup_empty_batch_parent(payload_path: &Path, vault_root: &Path) {
    let batches_dir = vault_root.join(VAULT_BATCHES_SUBDIR);
    if let Some(parent) = payload_path.parent()
        && path_starts_with(parent, &batches_dir)
        && !path_starts_with(&batches_dir, parent)
    {
        drop(fs::remove_dir(parent));
    }
}

fn prune_evicted_ids_from_manifests(manifests_dir: &Path, evicted_ids: &[String]) {
    let evicted_set: HashSet<&str> = evicted_ids.iter().map(String::as_str).collect();
    if evicted_set.is_empty() {
        return;
    }
    let Ok(entries) = fs::read_dir(manifests_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(Some(mut manifest)) = read_json_state_nofollow::<PreMutationVaultManifest>(&path)
        else {
            continue;
        };
        let before = manifest.items.len();
        manifest
            .items
            .retain(|item| !evicted_set.contains(item.id.as_str()));
        if manifest.items.is_empty() {
            drop(fs::remove_file(&path));
        } else if manifest.items.len() != before
            && let Ok(bytes) = serde_json::to_vec(&manifest)
        {
            drop(write_state_file_atomic(&path, &bytes));
        }
    }
}

pub use broomie_platform::try_cow_clone_file;

/// Protects `src` into the opt-in recovery vault for `watched_root`.
///
/// Enforces:
/// - `config.enabled == true` and `watched_root` explicitly listed in `config.watched_dirs`
/// - `src` strictly inside `watched_root`
/// - Rejects symlinks, non-regular files, and cloud placeholders (`broomie_platform::is_cloud_placeholder`)
/// - Ensures `config.vault_root` exists with `0o700` permissions on Unix and resides on the same
///   filesystem (`st_dev` / Windows volume) as `src`
/// - Clones `src` using [`try_cow_clone_file`] + `sync_all()` first
/// - Streams post-clone **BLAKE3** content hash
/// - Evicts oldest entries only after clone + `sync_all` succeed
pub fn vault_protect_file(
    src: &Path,
    watched_root: &Path,
    config: &VaultConfig,
    existing_entries: &[VaultSnapshotItem],
) -> Result<VaultProtectOutcome, RecoveryError> {
    let existing_total = existing_entries
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let res =
        vault_protect_file_with_total(src, watched_root, config, existing_total, existing_entries)?;
    Ok(res.outcome)
}

/// Quota-aware variant of [`vault_protect_file`] accepting a pre-computed `existing_total_bytes`
/// and a bounded slice of oldest eviction candidates (e.g. from SQLite `sum_vault_bytes` +
/// `list_vault_eviction_candidates`), returning the IDs of evicted entries alongside
/// [`VaultProtectOutcome`].
pub fn vault_protect_file_with_total(
    src: &Path,
    watched_root: &Path,
    config: &VaultConfig,
    existing_total_bytes: u64,
    oldest_eviction_candidates: &[VaultSnapshotItem],
) -> Result<VaultProtectWithEvictions, RecoveryError> {
    let entry = copy_vault_item(src, watched_root, config)?;
    let evictions = plan_vault_evictions(
        oldest_eviction_candidates,
        existing_total_bytes,
        config.max_total_bytes - entry.size_bytes,
    );
    let mut evicted_bytes = 0u64;
    let mut evicted_ids = Vec::with_capacity(evictions.len());
    for old in evictions {
        evicted_bytes = evicted_bytes.saturating_add(old.size_bytes);
        evicted_ids.push(old.id.clone());
        remove_vault_payload(old, &config.vault_root);
    }

    Ok(VaultProtectWithEvictions {
        outcome: VaultProtectOutcome {
            entry,
            evicted_count: evicted_ids.len(),
            evicted_bytes,
        },
        evicted_ids,
    })
}

fn plan_vault_evictions(
    candidates: &[VaultSnapshotItem],
    mut total: u64,
    budget: u64,
) -> Vec<&VaultSnapshotItem> {
    if total <= budget {
        return Vec::new();
    }
    let mut ordered: Vec<_> = candidates.iter().collect();
    ordered.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    ordered.retain(|item| {
        if total <= budget {
            return false;
        }
        total = total.saturating_sub(item.size_bytes);
        true
    });
    ordered
}

fn remove_vault_payload(item: &VaultSnapshotItem, vault_root: &Path) {
    if path_starts_with(&item.vault_path, vault_root) {
        match fs::remove_file(&item.vault_path) {
            Ok(()) => cleanup_empty_batch_parent(&item.vault_path, vault_root),
            Err(err) if err.kind() != ErrorKind::NotFound => {
                tracing::debug!(path = %item.vault_path.display(), error = %err, "failed removing vault snapshot file");
            }
            Err(_) => {}
        }
    }
}

struct BatchCopyContext {
    safe_vault_root: PathBuf,
    payload_dir: PathBuf,
    max_total_bytes: u64,
    retention_days: u32,
    sync_per_file: bool,
    allow_hardlink_mode: bool,
    #[cfg(unix)]
    vault_dev: u64,
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EXDEV) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(17) {
        // ERROR_NOT_SAME_DEVICE
        return true;
    }
    false
}

fn clone_or_hardlink_payload(
    src: &Path,
    staging_path: &Path,
    sync_per_file: bool,
    allow_hardlink_mode: bool,
    vault_root: &Path,
    size_bytes: u64,
) -> Result<(bool, bool), RecoveryError> {
    if allow_hardlink_mode {
        let cow_ok = broomie_platform::cow::try_cow_reflink_only(src, staging_path, sync_per_file)
            .map_err(|err| {
                if is_disk_full_io_err(&err) {
                    insufficient_disk_space_error(vault_root, size_bytes)
                } else {
                    with_vault_security_path(err.into(), src)
                }
            })?;
        if cow_ok {
            return Ok((true, false));
        }
        // Strictly refuse any cross-volume hardlink fallback; never silently copy across devices.
        if let Err(err) = fs::hard_link(src, staging_path) {
            if is_cross_device_error(&err) {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: vault_root.to_path_buf(),
                    reason: format!(
                        "hardlink mode refused cross-volume link from {} to {}",
                        src.display(),
                        vault_root.display()
                    ),
                });
            }
            return Err(with_vault_security_path(err.into(), src));
        }
        return Ok((false, true));
    }

    let clone_res = if sync_per_file {
        try_cow_clone_file(src, staging_path)
    } else {
        broomie_platform::cow::try_cow_clone_file_nosync(src, staging_path)
    };
    let used_cow_clone = clone_res.map_err(|err| {
        if is_disk_full_io_err(&err) {
            insufficient_disk_space_error(vault_root, size_bytes)
        } else {
            with_vault_security_path(err.into(), src)
        }
    })?;
    Ok((used_cow_clone, false))
}

fn copy_vault_item_in_batch(
    src: &Path,
    watched_root: &Path,
    canon_watched_root: Option<&Path>,
    ctx: &BatchCopyContext,
    cancel: &CancellationToken,
) -> Result<VaultSnapshotItem, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    if !is_path_within_canon_root(src, watched_root, canon_watched_root)? {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: format!(
                "source file is not inside opted-in watched root {}",
                watched_root.display()
            ),
        });
    }

    let meta =
        fs::symlink_metadata(src).map_err(|err| with_vault_security_path(err.into(), src))?;
    if meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect symlink in recovery vault".to_string(),
        });
    }
    if broomie_platform::is_cloud_placeholder_metadata_at(src, &meta) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect cloud-only placeholder in recovery vault".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect non-regular file in recovery vault".to_string(),
        });
    }

    let size_bytes = meta.len();
    if size_bytes > ctx.max_total_bytes {
        return Err(RecoveryError::VaultQuotaExceeded {
            required: size_bytes,
            quota: ctx.max_total_bytes,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != ctx.vault_dev {
            return Err(RecoveryError::UnsafeTargetPath {
                path: ctx.safe_vault_root.clone(),
                reason: format!(
                    "vault_root resides on a different filesystem (dev {}) than source (dev {})",
                    ctx.vault_dev,
                    meta.dev()
                ),
            });
        }
    }

    let now = Utc::now();
    let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = src
        .file_name()
        .and_then(|n| n.to_str())
        .map(portable_name)
        .unwrap_or_else(|| "snapshot.bin".to_string());
    let staging_name = portable_name(&format!(".staging-{}-{seq}_{leaf}", now.timestamp_millis()));
    let staging_path = ctx.payload_dir.join(staging_name);

    let (used_cow_clone, used_hardlink) = clone_or_hardlink_payload(
        src,
        &staging_path,
        ctx.sync_per_file,
        ctx.allow_hardlink_mode,
        &ctx.safe_vault_root,
        size_bytes,
    )?;

    let content_hash = match blake3_file_hex_with_cancel(&staging_path, size_bytes, cancel) {
        Ok(h) => h,
        Err(err) => {
            drop(fs::remove_file(&staging_path));
            return Err(with_vault_security_path(err, src));
        }
    };

    let hash_short = &content_hash[..12.min(content_hash.len())];
    let id = format!("vault-{}-{seq}-{hash_short}", now.timestamp_millis());
    let vault_filename = portable_name(&format!("{id}_{leaf}"));
    let vault_path = ctx.payload_dir.join(vault_filename);

    if let Err(err) = fs::rename(&staging_path, &vault_path) {
        drop(fs::remove_file(&staging_path));
        return Err(with_vault_security_path(err.into(), src));
    }
    if ctx.sync_per_file {
        sync_dir_best_effort(&ctx.payload_dir);
    }

    Ok(VaultSnapshotItem {
        id,
        original_path: src.to_path_buf(),
        vault_path,
        size_bytes,
        content_hash,
        created_at: now,
        expires_at: now + Duration::days(i64::from(ctx.retention_days)),
        watched_root: watched_root.to_path_buf(),
        used_cow_clone,
        used_hardlink,
    })
}

fn copy_vault_item(
    src: &Path,
    watched_root: &Path,
    config: &VaultConfig,
) -> Result<VaultSnapshotItem, RecoveryError> {
    if !config.enabled {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "recovery vault is disabled (opt-in required)".to_string(),
        });
    }

    let mut watched_match = false;
    for dir in &config.watched_dirs {
        if paths_equivalent(dir, watched_root)? {
            watched_match = true;
            break;
        }
    }
    if !watched_match {
        return Err(RecoveryError::UnsafeTargetPath {
            path: watched_root.to_path_buf(),
            reason: "directory is not opted into VaultConfig::watched_dirs".to_string(),
        });
    }

    if !is_path_within_root(src, watched_root)? {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: format!(
                "source file is not inside opted-in watched root {}",
                watched_root.display()
            ),
        });
    }

    let meta =
        fs::symlink_metadata(src).map_err(|err| with_vault_security_path(err.into(), src))?;
    if meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect symlink in recovery vault".to_string(),
        });
    }
    if broomie_platform::is_cloud_placeholder_metadata_at(src, &meta) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect cloud-only placeholder in recovery vault".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect non-regular file in recovery vault".to_string(),
        });
    }

    let size_bytes = meta.len();
    if size_bytes > config.max_total_bytes {
        return Err(RecoveryError::VaultQuotaExceeded {
            required: size_bytes,
            quota: config.max_total_bytes,
        });
    }

    ensure_vault_root_dir(&config.vault_root)?;
    verify_same_filesystem(src, &meta, &config.vault_root)?;

    let now = Utc::now();
    let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = src
        .file_name()
        .and_then(|n| n.to_str())
        .map(portable_name)
        .unwrap_or_else(|| "snapshot.bin".to_string());
    let staging_name = portable_name(&format!(".staging-{}-{seq}_{leaf}", now.timestamp_millis()));
    let staging_path = config.vault_root.join(staging_name);

    // Clone/hardlink and sync BEFORE hashing or evicting any existing vault snapshots.
    let (used_cow_clone, used_hardlink) = clone_or_hardlink_payload(
        src,
        &staging_path,
        true,
        config.allow_hardlink_mode,
        &config.vault_root,
        size_bytes,
    )?;

    let content_hash = match blake3_file_hex(&staging_path, size_bytes) {
        Ok(h) => h,
        Err(err) => {
            drop(fs::remove_file(&staging_path));
            return Err(with_vault_security_path(err, src));
        }
    };

    let hash_short = &content_hash[..12.min(content_hash.len())];
    let id = format!("vault-{}-{seq}-{hash_short}", now.timestamp_millis());
    let vault_filename = portable_name(&format!("{id}_{leaf}"));
    let vault_path = config.vault_root.join(vault_filename);

    if let Err(err) = fs::rename(&staging_path, &vault_path) {
        drop(fs::remove_file(&staging_path));
        return Err(with_vault_security_path(err.into(), src));
    }
    sync_dir_best_effort(&config.vault_root);

    Ok(VaultSnapshotItem {
        id,
        original_path: src.to_path_buf(),
        vault_path,
        size_bytes,
        content_hash,
        created_at: now,
        expires_at: now + Duration::days(i64::from(config.retention_days)),
        watched_root: watched_root.to_path_buf(),
        used_cow_clone,
        used_hardlink,
    })
}

/// Restores a vault snapshot entry safely to `dest_override` (or `entry.original_path` when
/// `None`), enforcing `validate_safe_restore_target` and atomic no-clobber writes.
pub fn vault_restore_entry(
    entry: &VaultSnapshotItem,
    dest_override: Option<&Path>,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<VaultRestoreOutcome, RecoveryError> {
    let raw_target = dest_override.unwrap_or(&entry.original_path);
    let sanitized_target = sanitize_restore_target_leaf(raw_target);
    let safe_target = validate_safe_restore_target(&sanitized_target, forbidden_prefixes)?;
    let dest_dir = safe_target
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_target.clone(),
            reason: "restore target has no parent directory".to_string(),
        })?;
    let safe_filename = safe_target
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_target.clone(),
            reason: "restore target has no filename".to_string(),
        })?;
    let planned_path = dest_dir.join(&safe_filename);

    let vault_meta = fs::symlink_metadata(&entry.vault_path)?;
    if vault_meta.file_type().is_symlink() || !vault_meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: entry.vault_path.clone(),
            reason: "vault snapshot payload is not a regular file".to_string(),
        });
    }
    if broomie_platform::is_cloud_placeholder_metadata(&vault_meta) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: entry.vault_path.clone(),
            reason: "vault snapshot payload is a cloud placeholder".to_string(),
        });
    }

    if matches!(conflict_policy, ConflictPolicy::Skip)
        && fs::symlink_metadata(&planned_path).is_ok()
    {
        return Ok(VaultRestoreOutcome {
            entry_id: entry.id.clone(),
            destination: planned_path,
            bytes_written: 0,
            dry_run,
        });
    }

    if dry_run {
        let dry_dest = if fs::symlink_metadata(&planned_path).is_ok() {
            let mut chosen = planned_path;
            for attempt in 1..=10_000u32 {
                let candidate = dest_dir.join(numbered_filename(&safe_filename, attempt));
                if fs::symlink_metadata(&candidate).is_err() {
                    chosen = candidate;
                    break;
                }
            }
            chosen
        } else {
            planned_path
        };
        return Ok(VaultRestoreOutcome {
            entry_id: entry.id.clone(),
            destination: dry_dest,
            bytes_written: vault_meta.len(),
            dry_run: true,
        });
    }

    let mut bytes_written = 0u64;
    let written_path = write_atomic_noclobber(dest_dir, &safe_filename, |out| {
        let mut src_file = open_readonly_nofollow(&entry.vault_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; IO_BUF_BYTES];
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            bytes_written = bytes_written.saturating_add(n as u64);
        }
        let actual_hash = hasher.finalize().to_hex();
        if actual_hash.as_str() != entry.content_hash {
            return Err(RecoveryError::InvalidFormat(format!(
                "vault snapshot BLAKE3 checksum mismatch for {} (expected {}, got {})",
                entry.id, entry.content_hash, actual_hash
            )));
        }
        Ok(())
    })?;

    Ok(VaultRestoreOutcome {
        entry_id: entry.id.clone(),
        destination: written_path,
        bytes_written,
        dry_run: false,
    })
}

/// Partitions `entries` into `(kept, evicted)` by retention expiry (`expires_at <= now`)
/// followed by oldest-first quota eviction so `kept` fits within `max_total_bytes`.
#[must_use]
pub fn vault_prune_entries(
    entries: &[VaultSnapshotItem],
    now: DateTime<Utc>,
    max_total_bytes: u64,
) -> (Vec<VaultSnapshotItem>, Vec<VaultSnapshotItem>) {
    let mut unexpired = Vec::with_capacity(entries.len());
    let mut evicted = Vec::new();

    for item in entries {
        if item.expires_at <= now {
            evicted.push(item.clone());
        } else {
            unexpired.push(item.clone());
        }
    }

    unexpired.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    let mut total_bytes: u64 = unexpired
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut kept = Vec::with_capacity(unexpired.len());
    for item in unexpired {
        if total_bytes > max_total_bytes {
            total_bytes = total_bytes.saturating_sub(item.size_bytes);
            evicted.push(item);
        } else {
            kept.push(item);
        }
    }

    (kept, evicted)
}

/// Computes a non-mutating quota and thinning preview across `entries` before adding
/// `incoming_bytes` or applying retention pruning.
#[must_use]
pub fn vault_preview_thinning(
    entries: &[VaultSnapshotItem],
    now: DateTime<Utc>,
    max_total_bytes: u64,
    incoming_bytes: u64,
) -> VaultThinningPreview {
    let total_entries = entries.len();
    let total_logical_bytes = entries
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let hardlink_entries = entries.iter().filter(|item| item.used_hardlink).count();
    let hardlink_saved_bytes = entries
        .iter()
        .filter(|item| item.used_hardlink)
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let cow_entries = entries.iter().filter(|item| item.used_cow_clone).count();

    let budget = max_total_bytes.saturating_sub(incoming_bytes);
    let mut unexpired = Vec::with_capacity(entries.len());
    let mut expired_ids = Vec::new();
    let mut bytes_to_free = 0u64;

    for item in entries {
        if item.expires_at <= now {
            expired_ids.push(item.id.clone());
            bytes_to_free = bytes_to_free.saturating_add(item.size_bytes);
        } else {
            unexpired.push(item);
        }
    }

    unexpired.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    let mut remaining_bytes = unexpired
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut quota_evicted_ids = Vec::new();
    let mut kept_ids = Vec::with_capacity(unexpired.len());
    for item in unexpired {
        if remaining_bytes > budget {
            remaining_bytes = remaining_bytes.saturating_sub(item.size_bytes);
            bytes_to_free = bytes_to_free.saturating_add(item.size_bytes);
            quota_evicted_ids.push(item.id.clone());
        } else {
            kept_ids.push(item.id.clone());
        }
    }

    VaultThinningPreview {
        total_entries,
        total_logical_bytes,
        hardlink_entries,
        hardlink_saved_bytes,
        cow_entries,
        expired_ids,
        quota_evicted_ids,
        projected_entries_after: kept_ids.len(),
        kept_ids,
        bytes_to_free,
        projected_bytes_after: remaining_bytes,
    }
}

fn ensure_vault_root_dir(vault_root: &Path) -> Result<PathBuf, RecoveryError> {
    if let Some(meta) = vault_probe(fs::symlink_metadata(vault_root), vault_root)?
        && meta.file_type().is_symlink()
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: vault_root.to_path_buf(),
            reason: "vault_root must not be a symlink".to_string(),
        });
    }
    let safe_vault_root = canonicalize_safe_restore_prefix(vault_root)?;
    create_dir_all_nofollow(&safe_vault_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&safe_vault_root, fs::Permissions::from_mode(0o700))?;
    }
    Ok(safe_vault_root)
}

fn paths_equivalent(a: &Path, b: &Path) -> Result<bool, RecoveryError> {
    if let Some(ca) = vault_probe(fs::canonicalize(a), a)?
        && let Some(cb) = vault_probe(fs::canonicalize(b), b)?
        && ca == cb
    {
        return Ok(true);
    }
    Ok(match (lexical_normalize(a), lexical_normalize(b)) {
        (Ok(na), Ok(nb)) => na == nb,
        _ => a == b,
    })
}

fn is_path_within_root(path: &Path, root: &Path) -> Result<bool, RecoveryError> {
    let canon_root = vault_probe(fs::canonicalize(root), root)?;
    is_path_within_canon_root(path, root, canon_root.as_deref())
}

fn is_path_within_canon_root(
    path: &Path,
    root: &Path,
    canon_root: Option<&Path>,
) -> Result<bool, RecoveryError> {
    let norm_path = lexical_normalize(path)?;
    let norm_root = lexical_normalize(root)?;

    // Resolve the deepest existing ancestor (checking symlink_metadata to catch dangling symlinks too)
    // before checking containment so symlinked parent components inside `root` can never escape.
    if let Some(canon_root) = canon_root {
        let mut cur: Option<&Path> = Some(&norm_path);
        while let Some(ancestor) = cur {
            if vault_probe(fs::symlink_metadata(ancestor), ancestor)?.is_some() {
                let Some(canon_ancestor) = vault_probe(fs::canonicalize(ancestor), ancestor)?
                else {
                    return Ok(false);
                };
                let tail = norm_path.strip_prefix(ancestor).unwrap_or(Path::new(""));
                let resolved = lexical_normalize(&canon_ancestor.join(tail))?;
                return Ok(path_starts_with(&resolved, canon_root));
            }
            cur = ancestor.parent();
        }
        return Ok(false);
    }

    // Fallback when `root` itself does not yet exist on disk: still reject any existing symlink prefix.
    if !path_starts_with(&norm_path, &norm_root) {
        return Ok(false);
    }
    let mut probe: Option<&Path> = Some(&norm_path);
    while let Some(p) = probe {
        if let Some(meta) = vault_probe(fs::symlink_metadata(p), p)?
            && meta.file_type().is_symlink()
        {
            return Ok(false);
        }
        if p == norm_root || path_starts_with(&norm_root, p) {
            break;
        }
        probe = p.parent();
    }
    Ok(true)
}

fn verify_same_filesystem(
    src: &Path,
    src_meta: &fs::Metadata,
    vault_root: &Path,
) -> Result<(), RecoveryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = src;
        let vault_meta = fs::metadata(vault_root)?;
        if src_meta.dev() != vault_meta.dev() {
            return Err(RecoveryError::UnsafeTargetPath {
                path: vault_root.to_path_buf(),
                reason: format!(
                    "vault_root resides on a different filesystem (dev {}) than source (dev {})",
                    vault_meta.dev(),
                    src_meta.dev()
                ),
            });
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        if let (Some(src_vol), Some(vault_vol)) = (
            windows_volume_serial(src, src_meta.is_dir())?,
            windows_volume_serial(vault_root, true)?,
        ) {
            if src_vol != vault_vol {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: vault_root.to_path_buf(),
                    reason: format!(
                        "vault_root resides on a different volume (0x{vault_vol:08X}) than source (0x{src_vol:08X})"
                    ),
                });
            }
            return Ok(());
        }
        if let (Some(src_root), Some(vault_vol_root)) =
            (windows_volume_root(src)?, windows_volume_root(vault_root)?)
            && !src_root.eq_ignore_ascii_case(&vault_vol_root)
        {
            return Err(RecoveryError::UnsafeTargetPath {
                path: vault_root.to_path_buf(),
                reason: format!(
                    "vault_root volume root ({vault_vol_root}) differs from source ({src_root})"
                ),
            });
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (src, src_meta, vault_root);
        Ok(())
    }
}

#[cfg(windows)]
fn windows_volume_serial(path: &Path, is_dir: bool) -> Result<Option<u32>, RecoveryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        0
    };
    // SAFETY: `wide` is null-terminated UTF-16, opened with zero desired access (metadata query).
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return vault_probe(Err(std::io::Error::last_os_error()), path);
    }
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain-old-data Win32 struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is valid and `info` is properly aligned and sized.
    let result = if unsafe { GetFileInformationByHandle(handle, &mut info) } != 0 {
        Ok(info.dwVolumeSerialNumber)
    } else {
        Err(std::io::Error::last_os_error())
    };
    // SAFETY: `handle` was created by `CreateFileW` and must be closed once.
    unsafe {
        CloseHandle(handle);
    }
    vault_probe(result, path)
}

#[cfg(windows)]
fn windows_volume_root(path: &Path) -> Result<Option<String>, RecoveryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `wide` is null-terminated and `vol_buf` has 260 `u16` capacity.
    let ok = unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(260),
        )
    };
    if ok == 0 {
        return vault_probe(Err(std::io::Error::last_os_error()), path);
    }
    let nul = vol_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(vol_buf.len());
    Ok(Some(String::from_utf16_lossy(&vol_buf[..nul])))
}

fn blake3_file_hex(path: &Path, expected_len: u64) -> Result<String, RecoveryError> {
    blake3_file_hex_with_cancel(path, expected_len, &CancellationToken::new())
}

fn blake3_file_hex_with_cancel(
    path: &Path,
    expected_len: u64,
    cancel: &CancellationToken,
) -> Result<String, RecoveryError> {
    let mut file = open_readonly_nofollow(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; IO_BUF_BYTES];
    let mut read_total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        read_total = read_total.saturating_add(n as u64);
    }
    if read_total != expected_len {
        return Err(RecoveryError::Io(std::io::Error::other(format!(
            "file {} size changed while hashing (expected {expected_len}, read {read_total})",
            path.display()
        ))));
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_security_block_on_nested_file_aborts_vault_walk()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let cache = target.join("cache");
        fs::create_dir_all(&cache)?;
        let child = cache.join("blocked-child.bin");
        fs::write(&child, b"fixture")?;
        let vault = tmp.path().join("vault");
        for code in [225, 226] {
            let err =
                collect_regular_files_for_vault(&target, &vault, &mut Vec::new(), &mut |path| {
                    if path == child.as_path() {
                        Err(std::io::Error::from_raw_os_error(code))
                    } else {
                        fs::symlink_metadata(path)
                    }
                })
                .expect_err("a Win32 security block must not drop a nested target from the batch");
            assert_eq!(
                vault_security_error(&err),
                Some((code, Some(child.as_path())))
            );
            assert!(err.to_string().contains("blocked-child.bin"));
        }
        Ok(())
    }

    #[test]
    fn win32_security_block_mid_batch_never_commits_or_evicts()
    -> Result<(), Box<dyn std::error::Error>> {
        for code in [225, 226] {
            let tmp = tempfile::tempdir()?;
            let target = tmp.path().join("target");
            let vault = tmp.path().join("vault");
            fs::create_dir(&target)?;
            let safe = target.join("safe.bin");
            let blocked = target.join("blocked.bin");
            let last = target.join("last.bin");
            let prior = target.join("prior.bin");
            fs::write(&prior, b"prior")?;
            fs::write(&safe, b"safe")?;
            let now = Utc::now();
            let (previous, _) = vault_protect_paths_with_quota(
                &target,
                &[prior],
                &vault,
                "prior",
                8,
                1,
                now,
                false,
            )?;
            let manifests_dir = vault.join("manifests");
            let index_path = vault.join("pre_mutation_index.json");
            let index = read_json_state_nofollow::<PreMutationVaultIndex>(&index_path)?
                .expect("prior index");
            let index_before = fs::read(&index_path)?;
            let old_manifest_path = manifests_dir.join(format!("{}.json", previous.batch_id));
            let old_manifest_before = fs::read(&old_manifest_path)?;
            let manifest = PreMutationVaultManifest {
                batch_id: "blocked-batch".into(),
                created_at_ms: now.timestamp_millis(),
                label: "cleanup".into(),
                target_root: target.clone(),
                vault_root: vault.clone(),
                items: Vec::new(),
            };
            let config = VaultConfig {
                enabled: true,
                watched_dirs: vec![target.clone()],
                max_total_bytes: 8,
                retention_days: 1,
                vault_root: vault.clone(),
                allow_hardlink_mode: false,
            };
            let mut staged = None;
            let result = commit_vault_batch(
                manifest,
                &[safe.clone(), blocked.clone(), last],
                8,
                &index,
                &manifests_dir,
                &index_path,
                |path| {
                    if path == blocked.as_path() {
                        // The source is already gone, as it could be after quarantine.
                        return Err(std::io::Error::from_raw_os_error(code).into());
                    }
                    assert_eq!(path, safe.as_path(), "must stop at the blocked item");
                    let item = copy_vault_item(path, &target, &config)?;
                    staged = Some(item.vault_path.clone());
                    Ok(item)
                },
            );
            let err = result.expect_err("never publish a partial pre-mutation snapshot");
            assert_eq!(
                vault_security_error(&err),
                Some((code, Some(blocked.as_path())))
            );
            assert!(!staged.expect("first copy happened").exists());
            assert!(!manifests_dir.join("blocked-batch.json").exists());
            assert_eq!(fs::read(&index_path)?, index_before);
            assert_eq!(fs::read(&old_manifest_path)?, old_manifest_before);
            assert_eq!(fs::read(&previous.items[0].vault_path)?, b"prior");
            assert_eq!(fs::read(&safe)?, b"safe");
        }
        Ok(())
    }

    #[test]
    fn pre_mutation_batch_cannot_evict_its_own_items_to_meet_quota()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        fs::create_dir(&target)?;
        let first = target.join("first.bin");
        let second = target.join("second.bin");
        fs::write(&first, b"first")?;
        fs::write(&second, b"second")?;
        let err = vault_protect_paths_with_quota(
            &target,
            &[first, second],
            &vault,
            "too-large",
            10,
            1,
            Utc::now(),
            false,
        )
        .expect_err("every file in a protected batch must fit at the same time");
        assert!(matches!(
            err,
            RecoveryError::VaultQuotaExceeded {
                required: 11,
                quota: 10
            }
        ));
        assert!(fs::read_dir(vault.join("manifests"))?.next().is_none());
        assert!(!vault.join("pre_mutation_index.json").exists());
        assert_eq!(
            fs::read_dir(&vault)?.count(),
            1,
            "only manifests dir remains"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rec08_vault_blocks_symlink_parent_escape_and_verifies_blake3()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("watched");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&outside)?;
        std::os::unix::fs::symlink(&outside, root.join("link"))?;

        assert!(!is_path_within_root(&root.join("link/secret.txt"), &root)?);
        assert!(is_path_within_root(&root.join("real_sub/ok.txt"), &root)?);

        let vault_root = tmp.path().join("vault");
        fs::create_dir_all(&vault_root)?;
        let payload = b"authentic-vault-bytes";
        let vault_file = vault_root.join("snap.bin");
        fs::write(&vault_file, b"tampered-vault-bytes")?;

        let entry = VaultSnapshotItem {
            id: "v1".into(),
            original_path: root.join("doc.txt"),
            vault_path: vault_file,
            size_bytes: payload.len() as u64,
            content_hash: blake3::hash(payload).to_hex().to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::days(1),
            watched_root: root.clone(),
            used_cow_clone: false,
            used_hardlink: false,
        };
        let restore_dest = tmp.path().join("restore/doc.txt");
        fs::create_dir_all(tmp.path().join("restore"))?;
        let res = vault_restore_entry(
            &entry,
            Some(&restore_dest),
            ConflictPolicy::Rename,
            false,
            &[],
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
        assert!(!restore_dest.exists());
        Ok(())
    }

    #[test]
    fn commit_vault_batch_preflight_rejects_oversized_batch_before_copying()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        let manifests_dir = vault.join("manifests");
        fs::create_dir_all(&target)?;
        fs::create_dir_all(&manifests_dir)?;
        let f1 = target.join("a.bin");
        let f2 = target.join("b.bin");
        fs::write(&f1, vec![0x11u8; 50])?;
        fs::write(&f2, vec![0x22u8; 50])?;

        let manifest = PreMutationVaultManifest {
            batch_id: "oversized-preflight".into(),
            created_at_ms: Utc::now().timestamp_millis(),
            label: "clean-test".into(),
            target_root: target.clone(),
            vault_root: vault.clone(),
            items: Vec::new(),
        };
        let index_path = vault.join("pre_mutation_index.json");
        let index = PreMutationVaultIndex::default();
        let mut copy_calls = 0usize;
        let err = commit_vault_batch(
            manifest,
            &[f1.clone(), f2, f1],
            60,
            &index,
            &manifests_dir,
            &index_path,
            |_| {
                copy_calls += 1;
                unreachable!("oversized batch must fail pre-flight before copying any file")
            },
        )
        .expect_err("batch exceeding quota must fail pre-flight");

        assert_eq!(copy_calls, 0);
        assert!(matches!(
            err,
            RecoveryError::VaultQuotaExceeded {
                required: 100,
                quota: 60
            }
        ));
        assert!(!err.to_string().contains("insufficient free space"));
        Ok(())
    }

    #[test]
    fn commit_vault_batch_translates_disk_full_error_to_real_insufficient_space()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        let manifests_dir = vault.join("manifests");
        fs::create_dir_all(&target)?;
        fs::create_dir_all(&manifests_dir)?;
        let f1 = target.join("first.bin");
        let f2 = target.join("second.bin");
        fs::write(&f1, vec![0xAAu8; 16])?;
        fs::write(&f2, vec![0xBBu8; 32])?;

        let manifest = PreMutationVaultManifest {
            batch_id: "disk-full".into(),
            created_at_ms: Utc::now().timestamp_millis(),
            label: "clean-disk-full".into(),
            target_root: target.clone(),
            vault_root: vault.clone(),
            items: Vec::new(),
        };
        let config = VaultConfig {
            enabled: true,
            watched_dirs: vec![target.clone()],
            max_total_bytes: 1024,
            retention_days: 1,
            vault_root: vault.clone(),
            allow_hardlink_mode: false,
        };
        let index_path = vault.join("pre_mutation_index.json");
        let index = PreMutationVaultIndex::default();
        let mut first_vault_path = None;
        let err = commit_vault_batch(
            manifest,
            &[f1.clone(), f2.clone()],
            1024,
            &index,
            &manifests_dir,
            &index_path,
            |path| {
                if path == f2.as_path() {
                    return Err(RecoveryError::Io(std::io::Error::from(
                        ErrorKind::StorageFull,
                    )));
                }
                let item = copy_vault_item(path, &target, &config)?;
                first_vault_path = Some(item.vault_path.clone());
                Ok(item)
            },
        )
        .expect_err("StorageFull must fail closed");

        let real_avail = available_space_bytes(&vault)?;
        assert!(
            matches!(
                err,
                RecoveryError::InsufficientSpace {
                    required: 32,
                    available
                } if available.abs_diff(real_avail) <= 64 * 1024 * 1024 && available > 1024
            ),
            "expected real statvfs available space near {real_avail}, got {err:?}"
        );
        assert!(
            !first_vault_path
                .expect("first item staged before second failed")
                .exists(),
            "prior staged item must be rolled back on disk-full failure"
        );
        Ok(())
    }

    #[test]
    fn vault_batch_shards_payloads_restores_legacy_flat_and_prunes_empty_batch_dirs()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&target)?;
        let f1 = target.join("alpha.bin");
        let f2 = target.join("beta.bin");
        fs::write(&f1, b"alpha-payload")?;
        fs::write(&f2, b"beta-payload")?;

        let now = Utc::now();
        let (manifest, evicted) = vault_protect_paths_with_quota(
            &target,
            &[f1.clone(), f2.clone()],
            &vault,
            "sharded-test",
            1024,
            7,
            now,
            false,
        )?;
        assert!(evicted.is_empty());
        assert_eq!(manifest.items.len(), 2);
        let expected_batch_dir = fs::canonicalize(&vault)?
            .join(VAULT_BATCHES_SUBDIR)
            .join(&manifest.batch_id);
        for item in &manifest.items {
            assert!(
                path_starts_with(&item.vault_path, &expected_batch_dir),
                "new payload {} must be sharded inside {}",
                item.vault_path.display(),
                expected_batch_dir.display()
            );
            assert!(item.vault_path.is_file());
        }

        // Delete originals and restore from sharded batch.
        fs::remove_file(&f1)?;
        fs::remove_file(&f2)?;
        let restored = vault_restore_batch(
            &vault,
            &manifest.batch_id,
            ConflictPolicy::Rename,
            false,
            &[],
        )?;
        assert_eq!(restored.len(), 2);
        assert_eq!(fs::read(&f1)?, b"alpha-payload");
        assert_eq!(fs::read(&f2)?, b"beta-payload");

        // Also verify a legacy flat `vault-*` payload in root restores cleanly.
        let legacy_src = target.join("legacy.txt");
        let legacy_bytes = b"legacy-flat-bytes";
        let legacy_payload = fs::canonicalize(&vault)?.join("vault-legacy-1_legacy.txt");
        fs::write(&legacy_payload, legacy_bytes)?;
        let legacy_manifest = PreMutationVaultManifest {
            batch_id: "pmv-legacy-1".into(),
            created_at_ms: now.timestamp_millis(),
            label: "legacy".into(),
            target_root: target.clone(),
            vault_root: fs::canonicalize(&vault)?,
            items: vec![VaultSnapshotItem {
                id: "vault-legacy-1".into(),
                original_path: legacy_src.clone(),
                vault_path: legacy_payload.clone(),
                size_bytes: legacy_bytes.len() as u64,
                content_hash: blake3::hash(legacy_bytes).to_hex().to_string(),
                created_at: now,
                expires_at: now + Duration::days(7),
                watched_root: target.clone(),
                used_cow_clone: false,
                used_hardlink: false,
            }],
        };
        write_state_file_atomic(
            &vault.join("manifests").join("pmv-legacy-1.json"),
            &serde_json::to_vec(&legacy_manifest)?,
        )?;
        let restored_legacy =
            vault_restore_batch(&vault, "pmv-legacy-1", ConflictPolicy::Rename, false, &[])?;
        assert_eq!(restored_legacy, vec![legacy_src.clone()]);
        assert_eq!(fs::read(&legacy_src)?, legacy_bytes);

        // Dry-run past expiry must match live prune counts without double-counting evicted items.
        let future = now + Duration::days(30);
        let (dry_pruned_ids, dry_kept_ids, dry_freed) =
            vault_prune_root(&vault, future, 1024, Some(7 * 86_400), None, true)?;
        assert_eq!(dry_pruned_ids.len(), 3);
        assert!(dry_kept_ids.is_empty());
        assert_eq!(
            dry_freed,
            (b"alpha-payload".len() + b"beta-payload".len() + legacy_bytes.len()) as u64
        );
        assert!(legacy_payload.exists(), "dry-run must not delete payloads");
        assert!(
            expected_batch_dir.exists(),
            "dry-run must not remove batch directory"
        );

        // Pruning past expiry removes both indexed sharded payloads, sweeps the unindexed
        // stale legacy flat payload, and removes the now-empty batch directory.
        let (pruned_ids, kept_ids, freed) =
            vault_prune_root(&vault, future, 1024, Some(7 * 86_400), None, false)?;
        assert_eq!(pruned_ids.len(), 3);
        assert!(kept_ids.is_empty());
        assert!(!legacy_payload.exists());
        assert_eq!(freed, dry_freed);
        assert!(
            !expected_batch_dir.exists(),
            "empty sharded batch directory must be removed after pruning"
        );
        Ok(())
    }

    #[test]
    fn vault_cancel_stops_promptly_and_cleans_staging_and_partial_batch()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&target)?;
        let mut paths = Vec::new();
        for idx in 0..8 {
            let p = target.join(format!("file_{idx}.bin"));
            fs::write(&p, vec![idx as u8; 1024])?;
            paths.push(p);
        }

        // 1. Pre-cancelled token aborts before touching the filesystem.
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let err = vault_protect_paths_with_quota_and_cancel(
            &target,
            &paths,
            &vault,
            "pre-cancelled",
            1024 * 1024,
            Some(DEFAULT_VAULT_MAX_FILES),
            7,
            Utc::now(),
            false,
            &pre_cancel,
            None,
        )
        .expect_err("pre-cancelled token must abort immediately");
        assert!(matches!(err, RecoveryError::Cancelled));
        assert!(!vault.exists());

        // 2. Mid-batch cancellation via progress callback cleans up staged/partial batch dir.
        let mid_cancel = CancellationToken::new();
        let mid_cancel_cb = mid_cancel.clone();
        let progress_calls = std::sync::atomic::AtomicUsize::new(0);
        let err = vault_protect_paths_with_quota_and_cancel(
            &target,
            &paths,
            &vault,
            "mid-cancelled",
            1024 * 1024,
            Some(DEFAULT_VAULT_MAX_FILES),
            7,
            Utc::now(),
            false,
            &mid_cancel,
            Some(&|prog| {
                progress_calls.fetch_add(1, Ordering::Relaxed);
                if prog.completed_files >= 2 {
                    mid_cancel_cb.cancel();
                }
            }),
        )
        .expect_err("mid-batch cancellation must return Cancelled");
        assert!(matches!(err, RecoveryError::Cancelled));
        assert!(progress_calls.load(Ordering::Relaxed) >= 2);
        assert!(
            fs::read_dir(vault.join("manifests"))?.next().is_none(),
            "cancelled batch must not leave a manifest"
        );
        assert!(
            !vault.join("pre_mutation_index.json").exists(),
            "cancelled batch must not create or mutate index"
        );
        let batches_dir = vault.join(VAULT_BATCHES_SUBDIR);
        assert!(
            !batches_dir.exists() || fs::read_dir(&batches_dir)?.next().is_none(),
            "cancelled batch must clean up its sharded batch dir and any .staging-* files"
        );
        Ok(())
    }

    #[test]
    fn vault_enforces_hard_file_count_cap_and_supports_multi_root_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root_a = tmp.path().join("root_a");
        let root_b = tmp.path().join("root_b");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&root_a)?;
        fs::create_dir_all(&root_b)?;

        let a1 = root_a.join("a1.txt");
        let a2 = root_a.join("a2.txt");
        let b1 = root_b.join("b1.txt");
        fs::write(&a1, b"aaa")?;
        fs::write(&a2, b"aaa2")?;
        fs::write(&b1, b"bbb")?;

        // File-count cap rejects 3 files when max_files = 2 without copying any files.
        let err = vault_protect_paths_with_quota_and_cancel(
            &root_a,
            &[a1.clone(), a2.clone(), b1.clone()],
            &vault,
            "over-file-cap",
            1024 * 1024,
            Some(2),
            7,
            Utc::now(),
            false,
            &CancellationToken::new(),
            None,
        )
        .expect_err("must reject batch exceeding max_files");
        assert!(
            err.to_string().contains("maximum file count"),
            "unexpected error: {err}"
        );
        assert!(!vault.exists());

        // Multi-root targets (root_a + root_b passed with target_root = root_a) both succeed
        // because each explicit target is validated against its own safe root!
        let (manifest, _) = vault_protect_paths_with_quota_and_cancel(
            &root_a,
            &[a1.clone(), b1.clone()],
            &vault,
            "multi-root",
            1024 * 1024,
            Some(10),
            7,
            Utc::now(),
            false,
            &CancellationToken::new(),
            None,
        )?;
        assert_eq!(manifest.items.len(), 2);

        fs::remove_file(&a1)?;
        fs::remove_file(&b1)?;
        let restored = vault_restore_batch(
            &vault,
            &manifest.batch_id,
            ConflictPolicy::Rename,
            false,
            &[],
        )?;
        assert_eq!(restored.len(), 2);
        assert_eq!(fs::read(&a1)?, b"aaa");
        assert_eq!(fs::read(&b1)?, b"bbb");
        Ok(())
    }

    #[test]
    fn vault_prune_root_sweeps_stale_orphans_and_preserves_fresh_staging()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&target)?;
        let live_file = target.join("live.bin");
        fs::write(&live_file, b"live-data")?;

        let now = Utc::now();
        let (manifest, _) = vault_protect_paths_with_quota(
            &target,
            &[live_file],
            &vault,
            "live",
            1024 * 1024,
            14,
            now,
            false,
        )?;

        // Seed orphaned flat staging, orphaned flat vault payload, and orphaned sharded batch.
        let orphan_staging = vault.join(".staging-old-1_tmp.bin");
        let orphan_flat = vault.join("vault-orphan-1_old.bin");
        let orphan_batch_dir = vault.join(VAULT_BATCHES_SUBDIR).join("pmv-aborted-99");
        fs::create_dir_all(&orphan_batch_dir)?;
        let orphan_batch_file = orphan_batch_dir.join(".staging-aborted_x.bin");
        let orphan_batch_payload = orphan_batch_dir.join("vault-aborted_y.bin");
        fs::write(&orphan_staging, vec![1u8; 40])?;
        fs::write(&orphan_flat, vec![2u8; 50])?;
        fs::write(&orphan_batch_file, vec![3u8; 60])?;
        fs::write(&orphan_batch_payload, vec![4u8; 70])?;

        // At `now` (fresh, < 1h old), orphans are NOT touched so concurrent runs stay safe.
        let (_, kept_now, freed_now) =
            vault_prune_root(&vault, now, 1024 * 1024, None, None, false)?;
        assert_eq!(kept_now.len(), 1);
        assert_eq!(freed_now, 0);
        assert!(orphan_staging.exists());
        assert!(orphan_flat.exists());
        assert!(orphan_batch_file.exists());
        assert!(orphan_batch_payload.exists());

        // Two hours later (stale > 1h, still within 14d retention), ALL orphans are swept
        // while the referenced live payload stays intact!
        let two_hours_later = now + Duration::hours(2);
        let (pruned_later, kept_later, freed_later) =
            vault_prune_root(&vault, two_hours_later, 1024 * 1024, None, None, false)?;
        assert_eq!(pruned_later.len(), 4);
        assert_eq!(kept_later.len(), 1);
        assert_eq!(freed_later, 40 + 50 + 60 + 70);
        assert!(!orphan_staging.exists());
        assert!(!orphan_flat.exists());
        assert!(!orphan_batch_dir.exists());
        assert!(
            manifest.items[0].vault_path.exists(),
            "referenced live payload must remain intact"
        );
        Ok(())
    }

    #[test]
    fn prune_evicted_ids_from_manifests_handles_large_batches_in_linear_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let manifests_dir = tmp.path().join("manifests");
        fs::create_dir_all(&manifests_dir)?;
        let now = Utc::now();
        let items: Vec<VaultSnapshotItem> = (0..2500)
            .map(|i| VaultSnapshotItem {
                id: format!("vault-id-{i}"),
                original_path: tmp.path().join(format!("f{i}.bin")),
                vault_path: tmp.path().join(format!("v{i}.bin")),
                size_bytes: 16,
                content_hash: "00".repeat(32),
                created_at: now,
                expires_at: now + Duration::days(7),
                watched_root: tmp.path().to_path_buf(),
                used_cow_clone: false,
                used_hardlink: false,
            })
            .collect();
        let manifest = PreMutationVaultManifest {
            batch_id: "pmv-linear-1".into(),
            created_at_ms: now.timestamp_millis(),
            label: "linear".into(),
            target_root: tmp.path().to_path_buf(),
            vault_root: tmp.path().to_path_buf(),
            items,
        };
        let manifest_path = manifests_dir.join("pmv-linear-1.json");
        write_state_file_atomic(&manifest_path, &serde_json::to_vec(&manifest)?)?;

        let evicted: Vec<String> = (0..2000).map(|i| format!("vault-id-{i}")).collect();
        prune_evicted_ids_from_manifests(&manifests_dir, &evicted);

        let updated: PreMutationVaultManifest =
            read_json_state_nofollow(&manifest_path)?.expect("manifest should remain");
        assert_eq!(updated.items.len(), 500);
        assert_eq!(updated.items[0].id, "vault-id-2000");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn vault_batch_rejects_symlink_parent_escape_inside_target_root_and_multi_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let watched = tmp.path().join("watched");
        let outside = tmp.path().join("outside");
        let outside_nested = outside.join("nested");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&watched)?;
        fs::create_dir_all(&outside_nested)?;
        let secret = outside.join("secret.txt");
        let nested_secret = outside_nested.join("deep.txt");
        fs::write(&secret, b"top-secret")?;
        fs::write(&nested_secret, b"deep-secret")?;

        let link = watched.join("link_to_outside");
        std::os::unix::fs::symlink(&outside, &link)?;

        // 1. Direct child through symlink parent inside target_root must be rejected.
        let err1 = vault_protect_paths_with_quota(
            &watched,
            &[link.join("secret.txt")],
            &vault,
            "symlink-escape-1",
            1024 * 1024,
            7,
            Utc::now(),
            false,
        )
        .expect_err("target_paths traversing a symlink parent inside target_root must fail");
        assert!(matches!(err1, RecoveryError::UnsafeTargetPath { .. }));

        // 2. Nested child through symlink parent inside target_root must also be rejected.
        let err2 = vault_protect_paths_with_quota(
            &watched,
            &[link.join("nested/deep.txt")],
            &vault,
            "symlink-escape-2",
            1024 * 1024,
            7,
            Utc::now(),
            false,
        )
        .expect_err("nested target_paths traversing a symlink parent must fail");
        assert!(matches!(err2, RecoveryError::UnsafeTargetPath { .. }));

        // 3. Multi-root target outside target_root whose immediate parent is a symlink must fail.
        let other_root = tmp.path().join("other_root");
        fs::create_dir_all(&other_root)?;
        let err3 = vault_protect_paths_with_quota(
            &other_root,
            &[link.join("secret.txt")],
            &vault,
            "symlink-escape-multi",
            1024 * 1024,
            7,
            Utc::now(),
            false,
        )
        .expect_err("multi-root target under symlinked parent directory must fail");
        assert!(matches!(err3, RecoveryError::UnsafeTargetPath { .. }));

        Ok(())
    }

    #[test]
    fn vault_prune_root_recovers_from_corrupt_index_preserving_manifest_items_and_sweeping_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&target)?;
        let live_file = target.join("live.bin");
        fs::write(&live_file, b"live-data")?;

        let now = Utc::now();
        let (manifest, _) = vault_protect_paths_with_quota(
            &target,
            &[live_file],
            &vault,
            "live",
            1024 * 1024,
            14,
            now,
            false,
        )?;

        // Corrupt pre_mutation_index.json and seed stale orphans.
        fs::write(vault.join("pre_mutation_index.json"), b"{ truncated json")?;
        let orphan_flat = vault.join("vault-corrupt-orphan_1.bin");
        let orphan_staging = vault.join(".staging-corrupt-1_tmp.bin");
        fs::write(&orphan_flat, vec![0x11u8; 80])?;
        fs::write(&orphan_staging, vec![0x22u8; 40])?;

        let (pruned, kept, freed) = vault_prune_root(
            &vault,
            now + Duration::hours(2),
            1024 * 1024,
            None,
            None,
            false,
        )?;
        assert_eq!(pruned.len(), 2);
        assert!(kept.is_empty());
        assert_eq!(freed, 120);
        assert!(!orphan_flat.exists());
        assert!(!orphan_staging.exists());
        assert!(
            manifest.items[0].vault_path.exists(),
            "live payload referenced by manifest must be preserved when index is corrupt"
        );
        Ok(())
    }

    #[test]
    fn windows_style_cow_vault_ids_and_verbatim_prefixes_parse_and_match_cleanly() {
        let verbatim_id = r"vault:pmv-1734384000000-7@\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault";
        let (batch_id, root) = parse_cow_vault_snapshot_id(verbatim_id)
            .expect("Windows verbatim CowVault snapshot ID must parse");
        assert_eq!(batch_id, "pmv-1734384000000-7");
        assert_eq!(
            root,
            PathBuf::from(r"\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault")
        );

        let standard_id =
            r"vault:pmv-1734384000000-8@C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault";
        let (batch_id_std, root_std) = parse_cow_vault_snapshot_id(standard_id)
            .expect("Windows standard CowVault snapshot ID must parse");
        assert_eq!(batch_id_std, "pmv-1734384000000-8");
        assert_eq!(
            root_std,
            PathBuf::from(r"C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault")
        );

        // Windows verbatim/non-verbatim and case/separator containment must match.
        assert!(crate::safety::windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault\batches\pmv-1\item.bin",
            r"c:\users\alice\appdata\local\broomie\pre_mutation_vault"
        ));
        assert!(crate::safety::windows_path_starts_with_ci(
            r"C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault\batches\pmv-1\item.bin",
            r"\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault"
        ));
        assert!(crate::safety::windows_path_starts_with_ci(
            r"\\?\UNC\Server\Share\vault\batches\pmv-1\item.bin",
            r"\\server\share\vault"
        ));
        assert!(!crate::safety::windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault_extra\batches\pmv-1\item.bin",
            r"c:\users\alice\appdata\local\broomie\pre_mutation_vault"
        ));
        assert!(!crate::safety::windows_path_starts_with_ci(
            r"c:\users\alice\appdata\local\broomie\pre_mutation_vault",
            r"\\?\C:\Users\Alice\AppData\Local\broomie\pre_mutation_vault\batches\pmv-1"
        ));
        assert!(
            parse_cow_vault_snapshot_id(r"vault:bad/id@C:\Users\Alice\vault").is_none(),
            "batch IDs with path separators must be rejected"
        );
    }

    #[test]
    fn cleanup_empty_batch_parent_removes_batch_dir_but_never_batches_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let vault_root = tmp.path().join("vault");
        let batch_dir = vault_root.join(VAULT_BATCHES_SUBDIR).join("pmv-cleanup-1");
        let payload = batch_dir.join("item.bin");
        fs::create_dir_all(&batch_dir)?;
        fs::write(&payload, b"data")?;
        fs::remove_file(&payload)?;

        cleanup_empty_batch_parent(&payload, &vault_root);
        assert!(!batch_dir.exists(), "empty batch subdir must be removed");
        assert!(
            vault_root.join(VAULT_BATCHES_SUBDIR).is_dir(),
            "batches parent dir itself must not be removed"
        );

        // Passing a file directly under `batches/` must not remove `batches/` itself.
        let direct = vault_root.join(VAULT_BATCHES_SUBDIR).join("direct.bin");
        cleanup_empty_batch_parent(&direct, &vault_root);
        assert!(
            vault_root.join(VAULT_BATCHES_SUBDIR).is_dir(),
            "batches root must remain intact"
        );
        Ok(())
    }

    #[test]
    fn hardlink_mode_protects_same_volume_and_previews_thinning()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let watched = tmp.path().join("watched");
        let vault_root = tmp.path().join("vault");
        fs::create_dir_all(&watched)?;
        let src = watched.join("important.db");
        fs::write(&src, b"sqlite-header-important-payload")?;

        let cfg = VaultConfig {
            enabled: true,
            watched_dirs: vec![watched.clone()],
            max_total_bytes: 128,
            retention_days: 7,
            vault_root: vault_root.clone(),
            allow_hardlink_mode: true,
        };
        let protected = vault_protect_file(&src, &watched, &cfg, &[])?;
        assert!(
            protected.entry.used_cow_clone || protected.entry.used_hardlink,
            "hardlink mode must use either native CoW clone or same-volume hardlink"
        );
        assert!(protected.entry.vault_path.is_file());

        // Even after deleting original path, the vault hardlink/clone restores cleanly!
        fs::remove_file(&src)?;
        let restore_out =
            vault_restore_entry(&protected.entry, None, ConflictPolicy::Rename, false, &[])?;
        assert_eq!(
            restore_out.bytes_written,
            b"sqlite-header-important-payload".len() as u64
        );
        assert_eq!(fs::read(&src)?, b"sqlite-header-important-payload");

        // Thinning preview: 1 expired, 1 quota-evicted, 1 kept.
        let now = Utc::now();
        let entries = vec![
            VaultSnapshotItem {
                id: "exp-1".into(),
                original_path: watched.join("a.bin"),
                vault_path: vault_root.join("a.bin"),
                size_bytes: 30,
                content_hash: "00".repeat(32),
                created_at: now - Duration::days(10),
                expires_at: now - Duration::days(1),
                watched_root: watched.clone(),
                used_cow_clone: false,
                used_hardlink: true,
            },
            VaultSnapshotItem {
                id: "old-1".into(),
                original_path: watched.join("b.bin"),
                vault_path: vault_root.join("b.bin"),
                size_bytes: 60,
                content_hash: "11".repeat(32),
                created_at: now - Duration::days(2),
                expires_at: now + Duration::days(5),
                watched_root: watched.clone(),
                used_cow_clone: false,
                used_hardlink: true,
            },
            VaultSnapshotItem {
                id: "new-1".into(),
                original_path: watched.join("c.bin"),
                vault_path: vault_root.join("c.bin"),
                size_bytes: 50,
                content_hash: "22".repeat(32),
                created_at: now - Duration::hours(1),
                expires_at: now + Duration::days(7),
                watched_root: watched.clone(),
                used_cow_clone: true,
                used_hardlink: false,
            },
        ];
        let preview = vault_preview_thinning(&entries, now, 100, 40);
        assert_eq!(preview.total_entries, 3);
        assert_eq!(preview.hardlink_entries, 2);
        assert_eq!(preview.hardlink_saved_bytes, 90);
        assert_eq!(preview.cow_entries, 1);
        assert_eq!(preview.expired_ids, vec!["exp-1"]);
        assert_eq!(preview.quota_evicted_ids, vec!["old-1"]);
        assert_eq!(preview.kept_ids, vec!["new-1"]);
        assert_eq!(preview.bytes_to_free, 90);
        assert_eq!(preview.projected_bytes_after, 50);
        assert_eq!(preview.projected_entries_after, 1);

        // Cross-device error helper triggers UnsafeTargetPath rejection rather than silent copy.
        let xdev = std::io::Error::from(ErrorKind::CrossesDevices);
        assert!(is_cross_device_error(&xdev));
        Ok(())
    }
}
