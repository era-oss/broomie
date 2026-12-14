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

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{ConflictPolicy, RecoveryError};
use crate::safety::{
    available_space_bytes, canonicalize_safe_restore_prefix, create_dir_all_nofollow,
    lexical_normalize, numbered_filename, open_readonly_nofollow, portable_name,
    sanitize_restore_target_leaf, sync_dir_best_effort, validate_safe_restore_target,
    write_atomic_noclobber, write_state_file_atomic,
};

const IO_BUF_BYTES: usize = 64 * 1024;
const DEFAULT_VAULT_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const DEFAULT_RETENTION_DAYS: u32 = 14;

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
    /// `true` if OS-native zero-copy CoW clone succeeded; `false` if regular copy fallback ran.
    pub used_cow_clone: bool,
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

fn collect_regular_files_for_vault(
    path: &Path,
    vault_root: &Path,
    out: &mut Vec<PathBuf>,
    metadata: &mut impl FnMut(&Path) -> std::io::Result<fs::Metadata>,
) -> Result<(), RecoveryError> {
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
        out.push(path.to_path_buf());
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
            if let Some(entry) = vault_probe(entry, path)? {
                children.push(entry.path());
            }
        }
        children.sort();
        for child in children {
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
                collect_regular_files_for_vault(&child, vault_root, out, metadata)?;
            } else if child_meta.is_file() {
                out.push(child);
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

    let watched_root = if target_meta.is_file() {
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

    let mut files_to_protect = Vec::new();
    let mut metadata = |path: &Path| fs::symlink_metadata(path);
    if target_paths.is_empty() {
        collect_regular_files_for_vault(
            &norm_target_root,
            vault_root,
            &mut files_to_protect,
            &mut metadata,
        )?;
    } else {
        for raw_path in target_paths {
            let norm = lexical_normalize(raw_path)?;
            let meta = match fs::symlink_metadata(&norm) {
                Ok(meta) => meta,
                Err(err) if vault_path_missing(&err) => {
                    // Benign scan/apply race: the target vanished after being collected.
                    tracing::debug!(
                        path = %norm.display(),
                        "skipping vanished pre-mutation vault target"
                    );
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
                collect_regular_files_for_vault(
                    &norm,
                    vault_root,
                    &mut files_to_protect,
                    &mut metadata,
                )?;
            } else {
                files_to_protect.push(norm);
            }
        }
    }

    let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
    let created_at_ms = now.timestamp_millis();
    let batch_id = format!("pmv-{created_at_ms}-{seq}");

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

    let cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched_root.clone()],
        max_total_bytes,
        retention_days,
        vault_root: vault_root.to_path_buf(),
    };

    let manifest = PreMutationVaultManifest {
        batch_id,
        created_at_ms,
        label: label.to_string(),
        target_root: norm_target_root,
        vault_root: vault_root.to_path_buf(),
        items: Vec::with_capacity(files_to_protect.len()),
    };
    commit_vault_batch(
        manifest,
        &files_to_protect,
        max_total_bytes,
        &index,
        &manifests_dir,
        &index_path,
        |file_path| copy_vault_item(file_path, &watched_root, &cfg),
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

fn commit_vault_batch(
    mut manifest: PreMutationVaultManifest,
    files: &[PathBuf],
    max_total_bytes: u64,
    index: &PreMutationVaultIndex,
    manifests_dir: &Path,
    index_path: &Path,
    mut copy_item: impl FnMut(&Path) -> Result<VaultSnapshotItem, RecoveryError>,
) -> Result<(PreMutationVaultManifest, Vec<String>), RecoveryError> {
    let manifest_path = manifests_dir.join(format!("{}.json", manifest.batch_id));
    let mut manifest_written = false;
    let result = (|| -> Result<Vec<String>, RecoveryError> {
        // Deduplicate once up front and pre-flight the total batch size before copying or hashing
        // any payload so oversized batches fail immediately without gigabytes of wasted I/O.
        let mut seen = HashSet::with_capacity(files.len());
        let mut unique_files = Vec::with_capacity(files.len());
        let mut planned_bytes = 0u64;
        for file_path in files {
            // A directory and one of its children may both be explicitly selected.
            if !seen.insert(file_path.as_path()) {
                continue;
            }
            match fs::symlink_metadata(file_path) {
                Ok(meta) => planned_bytes = planned_bytes.saturating_add(meta.len()),
                Err(io) if native_vault_security_block(&io).is_some() => {
                    return Err(with_vault_security_path(io.into(), file_path));
                }
                Err(io) if vault_path_missing(&io) => {}
                Err(_) => {}
            }
            unique_files.push(file_path);
        }
        if planned_bytes > max_total_bytes {
            return Err(RecoveryError::VaultQuotaExceeded {
                required: planned_bytes,
                quota: max_total_bytes,
            });
        }

        let mut batch_bytes = 0u64;
        let mut verified_non_cow_disk_headroom = false;
        for file_path in unique_files {
            let item = match copy_item(file_path) {
                Ok(item) => item,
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
                            tracing::debug!(
                                path = %file_path.display(),
                                "skipping vanished pre-mutation vault target"
                            );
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
        if !item.vault_path.starts_with(vault_root)
            && !item.vault_path.starts_with(&safe_vault_root)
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
    let Some(index) = read_json_state_nofollow::<PreMutationVaultIndex>(&index_path)? else {
        return Ok((Vec::new(), Vec::new(), 0));
    };

    let age_cutoff = max_age_secs.map(|secs| {
        let clamped = i64::try_from(secs).unwrap_or(i64::MAX / 1000);
        now - Duration::seconds(clamped)
    });

    // Determine any manifest batches exceeding `max_snapshots` (newest batches kept).
    let mut expired_batch_item_ids = HashSet::new();
    let mut expired_manifests = Vec::new();
    if let Some(max_keep) = max_snapshots
        && manifests_dir.is_dir()
    {
        let mut manifests = Vec::new();
        for entry in fs::read_dir(&manifests_dir)?.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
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
            && (item.vault_path.starts_with(vault_root)
                || item.vault_path.starts_with(&safe_vault_root))
            && let Ok(meta) = fs::symlink_metadata(&item.vault_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && let Err(err) = fs::remove_file(&item.vault_path)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(path = %item.vault_path.display(), error = %err, "failed removing pruned vault payload");
        }
    }

    let kept_ids: Vec<String> = kept_items.iter().map(|i| i.id.clone()).collect();
    if !dry_run {
        for manifest_path in expired_manifests {
            drop(fs::remove_file(manifest_path));
        }
        if !pruned_ids.is_empty() && manifests_dir.is_dir() {
            prune_evicted_ids_from_manifests(&manifests_dir, &pruned_ids);
        }
        let updated_index = PreMutationVaultIndex { items: kept_items };
        write_state_file_atomic(&index_path, &serde_json::to_vec(&updated_index)?)?;
    }

    Ok((pruned_ids, kept_ids, freed_bytes))
}

fn prune_evicted_ids_from_manifests(manifests_dir: &Path, evicted_ids: &[String]) {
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
            .retain(|item| !evicted_ids.iter().any(|eid| eid == &item.id));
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
    if item.vault_path.starts_with(vault_root)
        && let Err(err) = fs::remove_file(&item.vault_path)
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(path = %item.vault_path.display(), error = %err, "failed removing vault snapshot file");
    }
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

    // Clone and sync BEFORE hashing or evicting any existing vault snapshots.
    let used_cow_clone = try_cow_clone_file(src, &staging_path).map_err(|err| {
        if is_disk_full_io_err(&err) {
            insufficient_disk_space_error(&config.vault_root, size_bytes)
        } else {
            with_vault_security_path(err.into(), src)
        }
    })?;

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
    let norm_path = lexical_normalize(path)?;
    let norm_root = lexical_normalize(root)?;

    // Resolve the deepest existing ancestor (checking symlink_metadata to catch dangling symlinks too)
    // before checking containment so symlinked parent components inside `root` can never escape.
    if let Some(canon_root) = vault_probe(fs::canonicalize(root), root)? {
        let mut cur: Option<&Path> = Some(&norm_path);
        while let Some(ancestor) = cur {
            if vault_probe(fs::symlink_metadata(ancestor), ancestor)?.is_some() {
                let Some(canon_ancestor) = vault_probe(fs::canonicalize(ancestor), ancestor)?
                else {
                    return Ok(false);
                };
                let tail = norm_path.strip_prefix(ancestor).unwrap_or(Path::new(""));
                let resolved = lexical_normalize(&canon_ancestor.join(tail))?;
                return Ok(resolved.starts_with(&canon_root));
            }
            cur = ancestor.parent();
        }
        return Ok(false);
    }

    // Fallback when `root` itself does not yet exist on disk: still reject any existing symlink prefix.
    if !norm_path.starts_with(&norm_root) {
        return Ok(false);
    }
    let mut probe: Option<&Path> = Some(&norm_path);
    while let Some(p) = probe {
        if let Some(meta) = vault_probe(fs::symlink_metadata(p), p)?
            && meta.file_type().is_symlink()
        {
            return Ok(false);
        }
        if p == norm_root {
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
        let _ = src_meta;
        if let (Some(src_vol), Some(vault_vol)) = (
            windows_volume_serial(src, false)?,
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
    let mut file = open_readonly_nofollow(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; IO_BUF_BYTES];
    let mut read_total = 0u64;
    loop {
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
}
