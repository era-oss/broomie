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

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{ConflictPolicy, RecoveryError};
use crate::safety::{
    lexical_normalize, numbered_filename, portable_name, validate_safe_restore_target,
    write_atomic_noclobber,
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
    /// Pure-Rust SHA-256 hex digest of the protected payload.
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

/// Attempts an OS-native zero-copy copy-on-write clone from `src` to `dst`, falling back
/// gracefully to a regular byte-for-byte copy on unsupported filesystems or Windows.
///
/// Returns `Ok(true)` when a zero-copy CoW clone succeeded, or `Ok(false)` when regular
/// copy fallback was used. Rejects symlinks and non-regular source files.
pub fn try_cow_clone_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to clone symlink {}", src.display()),
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular file", src.display()),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        linux_cow_clone_or_copy(src, dst)
    }

    #[cfg(target_os = "macos")]
    {
        macos_cow_clone_or_copy(src, dst)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        regular_copy_create_new(src, dst)?;
        Ok(false)
    }
}

fn open_dst_create_new(dst: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(dst)
}

fn regular_copy_into_open_file(src: &Path, dst_file: &mut File) -> std::io::Result<()> {
    let mut src_file = File::open(src)?;
    let _copied = std::io::copy(&mut src_file, dst_file)?;
    dst_file.flush()?;
    dst_file.sync_all()?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn regular_copy_create_new(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut dst_file = open_dst_create_new(dst)?;
    if let Err(err) = regular_copy_into_open_file(src, &mut dst_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial vault copy");
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_cow_clone_or_copy(src: &Path, dst: &Path) -> std::io::Result<bool> {
    use std::ffi::{c_int, c_ulong};
    use std::os::fd::AsRawFd;

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = c_ulong;

    // `_IOW(0x94, 9, int)` from `<linux/fs.h>`.
    #[cfg(target_env = "musl")]
    const FICLONE: IoctlRequest = 0x4004_9409u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    const FICLONE: IoctlRequest = 0x4004_9409 as c_ulong;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    let src_file = File::open(src)?;
    let mut dst_file = open_dst_create_new(dst)?;

    // SAFETY: `dst_file` and `src_file` are valid open file descriptors; `FICLONE` takes the
    // source file descriptor (`c_int`) as its third variadic argument and clones extents into
    // `dst_file` without mutating `src_file`.
    let rc = unsafe { ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd() as c_int) };
    if rc == 0 {
        dst_file.sync_all()?;
        return Ok(true);
    }

    let err = std::io::Error::last_os_error();
    let unsupported = matches!(err.raw_os_error(), Some(95 | 18 | 22 | 38 | 25));
    if !unsupported {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing failed FICLONE target");
        }
        return Err(err);
    }

    drop(src_file);
    if let Err(copy_err) = regular_copy_into_open_file(src, &mut dst_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial fallback copy");
        }
        return Err(copy_err);
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
fn macos_cow_clone_or_copy(src: &Path, dst: &Path) -> std::io::Result<bool> {
    use std::ffi::{CString, c_char, c_int};
    use std::os::unix::ffi::OsStrExt;

    const CLONE_NOFOLLOW: u32 = 0x0001;

    unsafe extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    }

    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "src contains NUL byte"))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "dst contains NUL byte"))?;

    // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings; `CLONE_NOFOLLOW` prevents
    // following symlinks at `src_c`.
    let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
    if rc == 0 {
        return Ok(true);
    }

    let err = std::io::Error::last_os_error();
    let unsupported = matches!(err.raw_os_error(), Some(45 | 102 | 18 | 22 | 78));
    if !unsupported {
        return Err(err);
    }

    regular_copy_create_new(src, dst)?;
    Ok(false)
}

/// Protects `src` into the opt-in recovery vault for `watched_root`.
///
/// Enforces:
/// - `config.enabled == true` and `watched_root` explicitly listed in `config.watched_dirs`
/// - `src` strictly inside `watched_root`
/// - Rejects symlinks, non-regular files, and cloud placeholders (`broomie_platform::is_cloud_placeholder`)
/// - Ensures `config.vault_root` exists with `0o700` permissions on Unix
/// - Streams pure-Rust SHA-256 content hash
/// - Evicts oldest entries first to keep total vault usage within `config.max_total_bytes`
/// - Clones `src` using [`try_cow_clone_file`]
pub fn vault_protect_file(
    src: &Path,
    watched_root: &Path,
    config: &VaultConfig,
    existing_entries: &[VaultSnapshotItem],
) -> Result<VaultProtectOutcome, RecoveryError> {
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
    let content_hash = sha256_file_hex(src, size_bytes)?;

    // Enforce max_total_bytes by evicting oldest entries first before adding the new snapshot.
    let mut ordered: Vec<&VaultSnapshotItem> = existing_entries.iter().collect();
    ordered.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));

    let mut current_total: u64 = ordered
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let mut evicted_count = 0usize;
    let mut evicted_bytes = 0u64;

    for old in ordered {
        if current_total.saturating_add(size_bytes) <= config.max_total_bytes {
            break;
        }
        current_total = current_total.saturating_sub(old.size_bytes);
        evicted_count += 1;
        evicted_bytes = evicted_bytes.saturating_add(old.size_bytes);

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

    let now = Utc::now();
    let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
    let hash_short = &content_hash[..12.min(content_hash.len())];
    let id = format!("vault-{}-{seq}-{hash_short}", now.timestamp_millis());
    let leaf = src
        .file_name()
        .and_then(|n| n.to_str())
        .map(portable_name)
        .unwrap_or_else(|| "snapshot.bin".to_string());
    let vault_filename = portable_name(&format!("{id}_{leaf}"));
    let vault_path = config.vault_root.join(vault_filename);

    let used_cow_clone = try_cow_clone_file(src, &vault_path)?;
    let expires_at = now + Duration::days(i64::from(config.retention_days));

    Ok(VaultProtectOutcome {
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
    let safe_target = validate_safe_restore_target(raw_target, forbidden_prefixes)?;
    let dest_dir = safe_target
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_target.clone(),
            reason: "restore target has no parent directory".to_string(),
        })?;
    let raw_filename = safe_target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_target.clone(),
            reason: "restore target has no filename".to_string(),
        })?;
    let safe_filename = portable_name(raw_filename);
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
        let mut src_file = File::open(&entry.vault_path)?;
        let mut buf = [0u8; IO_BUF_BYTES];
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            bytes_written = bytes_written.saturating_add(n as u64);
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
    if norm_path.starts_with(&norm_root) {
        return Ok(true);
    }
    if let (Some(parent), Ok(canon_root)) = (path.parent(), fs::canonicalize(root))
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return Ok(canon_parent.starts_with(&canon_root));
    }
    Ok(false)
}

fn sha256_file_hex(path: &Path, expected_len: u64) -> Result<String, RecoveryError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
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
    Ok(hasher.finalize_hex())
}

/// Compact pure-Rust FIPS 180-4 SHA-256 streaming hasher (no external crate required).
struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.bit_len = self.bit_len.saturating_add((input.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.bit_len;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            if write!(&mut out, "{word:08x}").is_err() {
                break;
            }
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let o = i * 4;
            *slot = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (k_val, &w_val) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k_val)
                .wrapping_add(w_val);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
