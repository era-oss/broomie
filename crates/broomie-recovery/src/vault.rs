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

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{ConflictPolicy, RecoveryError};
use crate::safety::{
    lexical_normalize, numbered_filename, open_readonly_nofollow, portable_name,
    sanitize_restore_target_leaf, validate_safe_restore_target, write_atomic_noclobber,
};

const IO_BUF_BYTES: usize = 64 * 1024;
const DEFAULT_VAULT_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const DEFAULT_RETENTION_DAYS: u32 = 14;

static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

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
    if !config.enabled {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "recovery vault is disabled (opt-in required)".to_string(),
        });
    }

    let watched_match = config
        .watched_dirs
        .iter()
        .any(|dir| paths_equivalent(dir, watched_root));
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

    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: src.to_path_buf(),
            reason: "refusing to protect symlink in recovery vault".to_string(),
        });
    }
    if broomie_platform::is_cloud_placeholder(src)
        || broomie_platform::is_cloud_placeholder_metadata(&meta)
    {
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
        return Err(RecoveryError::InsufficientSpace {
            required: size_bytes,
            available: config.max_total_bytes,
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
    let used_cow_clone = try_cow_clone_file(src, &staging_path)?;

    let content_hash = match blake3_file_hex(&staging_path, size_bytes) {
        Ok(h) => h,
        Err(err) => {
            drop(fs::remove_file(&staging_path));
            return Err(err);
        }
    };

    let hash_short = &content_hash[..12.min(content_hash.len())];
    let id = format!("vault-{}-{seq}-{hash_short}", now.timestamp_millis());
    let vault_filename = portable_name(&format!("{id}_{leaf}"));
    let vault_path = config.vault_root.join(vault_filename);

    if let Err(err) = fs::rename(&staging_path, &vault_path) {
        drop(fs::remove_file(&staging_path));
        return Err(RecoveryError::Io(err));
    }
    sync_dir_best_effort(&config.vault_root);

    // Enforce max_total_bytes by evicting oldest entries ONLY after clone + sync_all succeeded.
    let mut ordered: Vec<&VaultSnapshotItem> = oldest_eviction_candidates.iter().collect();
    ordered.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));

    let mut current_total = existing_total_bytes;
    let mut evicted_count = 0usize;
    let mut evicted_bytes = 0u64;
    let mut evicted_ids = Vec::new();

    for old in ordered {
        if current_total.saturating_add(size_bytes) <= config.max_total_bytes {
            break;
        }
        current_total = current_total.saturating_sub(old.size_bytes);
        evicted_count += 1;
        evicted_bytes = evicted_bytes.saturating_add(old.size_bytes);
        evicted_ids.push(old.id.clone());

        if old.vault_path.starts_with(&config.vault_root)
            && let Err(err) = fs::remove_file(&old.vault_path)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(
                path = %old.vault_path.display(),
                error = %err,
                "failed removing evicted vault snapshot file"
            );
        }
    }

    let expires_at = now + Duration::days(i64::from(config.retention_days));

    Ok(VaultProtectWithEvictions {
        outcome: VaultProtectOutcome {
            entry: VaultSnapshotItem {
                id,
                original_path: src.to_path_buf(),
                vault_path,
                size_bytes,
                content_hash,
                created_at: now,
                expires_at,
                watched_root: watched_root.to_path_buf(),
                used_cow_clone,
            },
            evicted_count,
            evicted_bytes,
        },
        evicted_ids,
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

fn ensure_vault_root_dir(vault_root: &Path) -> Result<(), RecoveryError> {
    if let Ok(meta) = fs::symlink_metadata(vault_root)
        && meta.file_type().is_symlink()
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: vault_root.to_path_buf(),
            reason: "vault_root must not be a symlink".to_string(),
        });
    }
    fs::create_dir_all(vault_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(vault_root, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    match (lexical_normalize(a), lexical_normalize(b)) {
        (Ok(na), Ok(nb)) => na == nb,
        _ => a == b,
    }
}

fn is_path_within_root(path: &Path, root: &Path) -> Result<bool, RecoveryError> {
    let norm_path = lexical_normalize(path)?;
    let norm_root = lexical_normalize(root)?;

    // Resolve the deepest existing ancestor (checking symlink_metadata to catch dangling symlinks too)
    // before checking containment so symlinked parent components inside `root` can never escape.
    if let Ok(canon_root) = fs::canonicalize(root) {
        let mut cur: Option<&Path> = Some(&norm_path);
        while let Some(ancestor) = cur {
            if fs::symlink_metadata(ancestor).is_ok() {
                let Ok(canon_ancestor) = fs::canonicalize(ancestor) else {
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
        if let Ok(meta) = fs::symlink_metadata(p)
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
            windows_volume_serial(src, false),
            windows_volume_serial(vault_root, true),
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
            (windows_volume_root(src), windows_volume_root(vault_root))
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
fn windows_volume_serial(path: &Path, is_dir: bool) -> Option<u32> {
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
        return None;
    }
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain-old-data Win32 struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is valid and `info` is properly aligned and sized.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    // SAFETY: `handle` was created by `CreateFileW` and must be closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok != 0 {
        Some(info.dwVolumeSerialNumber)
    } else {
        None
    }
}

#[cfg(windows)]
fn windows_volume_root(path: &Path) -> Option<String> {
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
        return None;
    }
    let nul = vol_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(vol_buf.len());
    Some(String::from_utf16_lossy(&vol_buf[..nul]))
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(f) = File::open(dir) {
            drop(f.sync_all());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn blake3_file_hex(path: &Path, expected_len: u64) -> Result<String, RecoveryError> {
    let mut file = File::open(path)?;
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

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
}
