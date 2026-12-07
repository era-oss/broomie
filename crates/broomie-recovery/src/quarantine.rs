//! Encrypted Quarantine Vault backed by pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD.
//!
//! Stores quarantined files in `paths.data_dir/quarantine/blobs/<entry_id>.bqv` using a
//! per-installation 256-bit master key (`paths.data_dir/quarantine/master.key`, `0o600` on Unix)
//! loaded into [`zeroize::Zeroizing`].
//!
//! ## `.bqv` Streaming Wire Format (`BQV1`)
//!
//! - 4 bytes: `"BQV1"` magic
//! - 12 bytes: per-file random base nonce
//! - 1 or more authenticated chunks (`64 KiB` plaintext chunk size; 0-byte files emit 1 empty
//!   final chunk):
//!   - 4 bytes: `chunk_len_u32_le` (`plaintext_len + 16`)
//!   - `chunk_len` bytes: `chacha20_poly1305(master_key, base_nonce ^ chunk_idx_le, aad, chunk)`
//!
//! Every chunk's AAD authenticates `"BQV1"`, length-prefixed `entry_id`, `original_path`,
//! `blake3_hex`, `total_plaintext_len`, `chunk_idx`, and `is_final` (`0`/`1`), preventing
//! reordering, splicing, or tail-chunk truncation.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_platform::StandardPaths;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tempfile::Builder;
use zeroize::Zeroizing;

use crate::aead::{
    CHACHA20_KEY_LEN, CHACHA20_NONCE_LEN, POLY1305_TAG_LEN, decrypt_chacha20_poly1305,
    encrypt_chacha20_poly1305, fill_os_csprng,
};
use crate::model::{ConflictPolicy, RecoveryError};
use crate::safety::{
    default_forbidden_prefixes, lexical_normalize, numbered_filename, open_readonly_nofollow,
    sanitize_restore_target_leaf, validate_safe_restore_target, write_atomic_noclobber,
};

/// Magic bytes identifying a Broomie Quarantine Vault v1 (`.bqv`) stream.
pub const BQV_MAGIC: [u8; 4] = *b"BQV1";

/// Plaintext chunk size used when streaming files into `.bqv` format (64 KiB).
pub const BQV_CHUNK_SIZE: usize = 64 * 1024;

/// Cipher suite label persisted alongside quarantine metadata.
pub const QUARANTINE_CIPHER_SUITE: &str = "chacha20-poly1305";

static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Caller-supplied classification metadata when moving a file into quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineMetadata {
    /// Stable entry identifier (auto-generated when empty).
    pub entry_id: String,
    /// Human-readable reason the file was quarantined.
    pub reason: String,
    /// Heuristic or signature rule identifier that flagged the file.
    pub rule_id: String,
    /// Severity label (e.g. `"high"`, `"medium"`, `"low"`).
    pub severity: String,
}

/// Metadata outcome emitted after a file is encrypted, synced, and unlinked from its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineProtectOutcome {
    /// Entry identifier (`<entry_id>.bqv`).
    pub entry_id: String,
    /// Normalized original source path before quarantine.
    pub original_path: PathBuf,
    /// Path to the encrypted `.bqv` blob inside `quarantine/blobs/`.
    pub quarantine_path: PathBuf,
    /// 64-character BLAKE3 hex digest of the plaintext payload.
    pub blake3_hex: String,
    /// Plaintext byte length.
    pub size_bytes: u64,
    /// Original POSIX mode bits (`mode & 0o7777` on Unix, `0` on non-Unix).
    pub unix_mode: u32,
    /// Quarantine reason.
    pub reason: String,
    /// Rule identifier.
    pub rule_id: String,
    /// Severity label.
    pub severity: String,
    /// Cipher suite (`"chacha20-poly1305"`).
    pub cipher_suite: String,
    /// 24-char lowercase hex encoding of the 12-byte base nonce.
    pub nonce_hex: String,
    /// UTC epoch milliseconds when quarantine completed.
    pub quarantined_at_ms: i64,
}

/// Request payload for verifying and restoring a quarantined `.bqv` blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRestoreRequest {
    /// Entry identifier originally used in `.bqv` chunk AAD.
    pub entry_id: String,
    /// Original path before quarantine (used in AAD and as default destination).
    pub original_path: PathBuf,
    /// Path to the `.bqv` blob inside `quarantine/blobs/`.
    pub quarantine_path: PathBuf,
    /// Expected 64-character BLAKE3 hex digest of the plaintext payload.
    pub blake3_hex: String,
    /// Expected plaintext byte size.
    pub size_bytes: u64,
    /// Original POSIX mode bits to restore on Unix (`0` skips chmod).
    pub unix_mode: u32,
    /// Optional explicit destination path overriding `original_path`.
    pub dest_override: Option<PathBuf>,
}

/// Outcome returned by [`restore_quarantined_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRestoreOutcome {
    /// Restored quarantine entry ID.
    pub entry_id: String,
    /// Final destination path (or planned path when `dry_run == true`).
    pub destination: PathBuf,
    /// Plaintext bytes written (or verified in `dry_run`; `0` when skipped).
    pub bytes_written: u64,
    /// Verified 64-character BLAKE3 hex digest.
    pub blake3_hex: String,
    /// Restored POSIX mode bits (`0` on non-Unix).
    pub unix_mode: u32,
    /// `true` if skipped due to [`ConflictPolicy::Skip`].
    pub skipped: bool,
    /// `true` if executed as a verification-only dry run without writing destination files.
    pub dry_run: bool,
}

/// Encrypts `src` into the Encrypted Quarantine Vault (`paths.data_dir/quarantine/blobs/<id>.bqv`),
/// `sync_all()`s the `.bqv` blob to disk, and unlinks `src` **only after** the encrypted blob is
/// durably persisted.
///
/// Rejects symlinks, non-regular files, OS protected roots, cloud placeholders, and files inside
/// the quarantine directory itself.
pub fn quarantine_file(
    src: &Path,
    paths: &StandardPaths,
    metadata: QuarantineMetadata,
) -> Result<QuarantineProtectOutcome, RecoveryError> {
    let abs_src = absolutize_and_normalize(src)?;
    let (quarantine_dir, blobs_dir) = ensure_quarantine_dirs(paths)?;
    reject_protected_or_vault_source(&abs_src, &quarantine_dir)?;

    let meta = fs::symlink_metadata(&abs_src)?;
    if meta.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: abs_src,
            reason: "refusing to quarantine symlink".to_string(),
        });
    }
    if broomie_platform::is_cloud_placeholder(&abs_src)
        || broomie_platform::is_cloud_placeholder_metadata(&meta)
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: abs_src,
            reason: "refusing to quarantine cloud-only placeholder".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: abs_src,
            reason: "refusing to quarantine non-regular file".to_string(),
        });
    }

    // Re-check canonicalized path (catches symlinked parent directories pointing into protected roots).
    if let Ok(canon_src) = fs::canonicalize(&abs_src) {
        reject_protected_or_vault_source(&canon_src, &quarantine_dir)?;
    }

    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let unix_mode = 0u32;

    let now_ms = Utc::now().timestamp_millis();
    let entry_id = resolve_entry_id(&metadata.entry_id, now_ms)?;
    let blob_path = blobs_dir.join(format!("{entry_id}.bqv"));
    if fs::symlink_metadata(&blob_path).is_ok() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: blob_path,
            reason: format!("quarantine entry '{entry_id}' already exists"),
        });
    }

    let master_key = load_or_create_master_key(&quarantine_dir)?;

    // Open source once (`O_NOFOLLOW` on Unix) and keep the same fd across hashing & encryption.
    let mut src_file = open_readonly_nofollow(&abs_src)?;
    let opened_meta = src_file.metadata()?;
    if !opened_meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: abs_src,
            reason: "source changed to non-regular file before encryption".to_string(),
        });
    }

    let (blake3_hex, size_bytes) = hash_file_blake3(&mut src_file)?;
    src_file.seek(SeekFrom::Start(0))?;

    let mut base_nonce = [0u8; CHACHA20_NONCE_LEN];
    fill_os_csprng(&mut base_nonce)?;
    let nonce_hex = encode_hex_lower(&base_nonce);

    let mut tmp_builder = Builder::new();
    tmp_builder.prefix(".bqv-staging-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp_builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let tmp_blob = tmp_builder.tempfile_in(&blobs_dir)?;

    let write_res = stream_encrypt_to_bqv(
        &mut src_file,
        tmp_blob.as_file(),
        &master_key,
        &base_nonce,
        &entry_id,
        &abs_src,
        &blake3_hex,
        size_bytes,
    );
    if let Err(err) = write_res {
        drop(tmp_blob);
        return Err(err);
    }

    tmp_blob.as_file().sync_all()?;
    let persisted = tmp_blob
        .persist_noclobber(&blob_path)
        .map_err(|e| RecoveryError::Io(e.error))?;
    drop(persisted);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o600))?;
    }
    sync_dir_best_effort(&blobs_dir);

    // Unlink source ONLY after `.bqv` has been flushed, synced, and persisted atomically.
    if let Err(err) = fs::remove_file(&abs_src) {
        drop(fs::remove_file(&blob_path));
        return Err(RecoveryError::Io(err));
    }

    Ok(QuarantineProtectOutcome {
        entry_id,
        original_path: abs_src,
        quarantine_path: blob_path,
        blake3_hex,
        size_bytes,
        unix_mode,
        reason: metadata.reason,
        rule_id: metadata.rule_id,
        severity: metadata.severity,
        cipher_suite: QUARANTINE_CIPHER_SUITE.to_string(),
        nonce_hex,
        quarantined_at_ms: now_ms,
    })
}

/// Authenticates, decrypts, and verifies a quarantined `.bqv` blob before atomically restoring it
/// to `entry.dest_override` (or `entry.original_path`) with no-clobber guarantees.
///
/// On any 1-bit tamper in ciphertext, tag, nonce, AAD, header, or truncation, fails closed with
/// zero partial files written to the destination.
pub fn restore_quarantined_file(
    entry: &QuarantineRestoreRequest,
    paths: &StandardPaths,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
) -> Result<QuarantineRestoreOutcome, RecoveryError> {
    validate_entry_id(&entry.entry_id)?;
    let (quarantine_dir, blobs_dir) = ensure_quarantine_dirs(paths)?;
    let validated_blob = validate_blob_inside_dir(&entry.quarantine_path, &blobs_dir)?;

    let raw_target = entry
        .dest_override
        .as_deref()
        .unwrap_or(&entry.original_path);
    let sanitized_target = sanitize_restore_target_leaf(raw_target);
    let safe_target =
        validate_safe_restore_target(&sanitized_target, std::slice::from_ref(&quarantine_dir))?;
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

    if matches!(conflict_policy, ConflictPolicy::Skip)
        && fs::symlink_metadata(&planned_path).is_ok()
    {
        return Ok(QuarantineRestoreOutcome {
            entry_id: entry.entry_id.clone(),
            destination: planned_path,
            bytes_written: 0,
            blake3_hex: entry.blake3_hex.clone(),
            unix_mode: entry.unix_mode,
            skipped: true,
            dry_run,
        });
    }

    let master_key = load_existing_master_key(&quarantine_dir)?;

    if dry_run {
        let verified_bytes = stream_decrypt_and_verify_bqv(
            &validated_blob,
            &master_key,
            entry,
            Option::<&mut std::io::Sink>::None,
        )?;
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
        return Ok(QuarantineRestoreOutcome {
            entry_id: entry.entry_id.clone(),
            destination: dry_dest,
            bytes_written: verified_bytes,
            blake3_hex: entry.blake3_hex.clone(),
            unix_mode: entry.unix_mode,
            skipped: false,
            dry_run: true,
        });
    }

    let mut bytes_written = 0u64;
    let written_path = write_atomic_noclobber(dest_dir, &safe_filename, |out| {
        bytes_written =
            stream_decrypt_and_verify_bqv(&validated_blob, &master_key, entry, Some(out))?;
        Ok(())
    })?;

    #[cfg(unix)]
    let restored_mode = {
        // Never re-enable SUID (0o4000), SGID (0o2000), or sticky (0o1000) bits on restore.
        let mode = entry.unix_mode & 0o0777;
        if mode != 0 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&written_path, fs::Permissions::from_mode(mode))?;
        }
        mode
    };
    #[cfg(not(unix))]
    let restored_mode = 0u32;

    Ok(QuarantineRestoreOutcome {
        entry_id: entry.entry_id.clone(),
        destination: written_path,
        bytes_written,
        blake3_hex: entry.blake3_hex.clone(),
        unix_mode: restored_mode,
        skipped: false,
        dry_run: false,
    })
}

/// Validates that `blob_path` resides directly inside `paths.data_dir/quarantine/blobs` (no
/// symlinks or traversal) and permanently deletes it.
pub fn purge_quarantined_file(
    blob_path: &Path,
    paths: &StandardPaths,
) -> Result<(), RecoveryError> {
    let (_quarantine_dir, blobs_dir) = ensure_quarantine_dirs(paths)?;
    let validated = validate_blob_inside_dir(blob_path, &blobs_dir)?;
    fs::remove_file(&validated)?;
    sync_dir_best_effort(&blobs_dir);
    Ok(())
}

fn absolutize_and_normalize(path: &Path) -> Result<PathBuf, RecoveryError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    lexical_normalize(&abs)
}

fn ensure_quarantine_dirs(paths: &StandardPaths) -> Result<(PathBuf, PathBuf), RecoveryError> {
    let quarantine_dir = lexical_normalize(&paths.data_dir.join("quarantine"))?;
    let blobs_dir = lexical_normalize(&quarantine_dir.join("blobs"))?;

    if let Ok(meta) = fs::symlink_metadata(&quarantine_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(RecoveryError::UnsafeTargetPath {
                path: quarantine_dir,
                reason: "quarantine directory must be a real directory, not a symlink".to_string(),
            });
        }
    } else {
        fs::create_dir_all(&quarantine_dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&quarantine_dir, fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = fs::symlink_metadata(&blobs_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(RecoveryError::UnsafeTargetPath {
                path: blobs_dir,
                reason: "quarantine blobs directory must be a real directory, not a symlink"
                    .to_string(),
            });
        }
    } else {
        fs::create_dir_all(&blobs_dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
    }

    Ok((quarantine_dir, blobs_dir))
}

fn reject_protected_or_vault_source(
    path: &Path,
    quarantine_dir: &Path,
) -> Result<(), RecoveryError> {
    if path.starts_with(quarantine_dir) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "refusing to quarantine file inside quarantine vault directory".to_string(),
        });
    }
    if let Ok(canon_q) = fs::canonicalize(quarantine_dir)
        && path.starts_with(&canon_q)
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "refusing to quarantine file inside quarantine vault directory".to_string(),
        });
    }

    for prefix in default_forbidden_prefixes() {
        let Ok(norm_prefix) = lexical_normalize(&prefix) else {
            continue;
        };
        if path_starts_with_os(path, &norm_prefix) {
            return Err(RecoveryError::UnsafeTargetPath {
                path: path.to_path_buf(),
                reason: format!(
                    "refusing to quarantine file under OS protected root {}",
                    norm_prefix.display()
                ),
            });
        }
        if let Ok(canon_prefix) = fs::canonicalize(&norm_prefix)
            && path_starts_with_os(path, &canon_prefix)
        {
            return Err(RecoveryError::UnsafeTargetPath {
                path: path.to_path_buf(),
                reason: format!(
                    "refusing to quarantine file under OS protected root {}",
                    canon_prefix.display()
                ),
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn path_starts_with_os(path: &Path, prefix: &Path) -> bool {
    crate::safety::windows_path_starts_with_ci(&path.to_string_lossy(), &prefix.to_string_lossy())
}

#[cfg(not(windows))]
fn path_starts_with_os(path: &Path, prefix: &Path) -> bool {
    path.starts_with(prefix)
}

fn resolve_entry_id(raw_id: &str, now_ms: i64) -> Result<String, RecoveryError> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() {
        let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
        return Ok(format!("quar-{now_ms}-{seq}"));
    }
    validate_entry_id(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_entry_id(id: &str) -> Result<(), RecoveryError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        return Err(RecoveryError::PathTraversal(format!(
            "invalid quarantine entry_id '{id}'"
        )));
    }
    Ok(())
}

fn validate_blob_inside_dir(blob_path: &Path, blobs_dir: &Path) -> Result<PathBuf, RecoveryError> {
    let norm_blob = lexical_normalize(blob_path)?;
    if norm_blob.extension().and_then(|e| e.to_str()) != Some("bqv") {
        return Err(RecoveryError::UnsafeTargetPath {
            path: norm_blob,
            reason: "quarantine blob must have .bqv extension".to_string(),
        });
    }

    let meta = match fs::symlink_metadata(&norm_blob) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(RecoveryError::NotFound(format!(
                "quarantine blob not found: {}",
                norm_blob.display()
            )));
        }
        Err(err) => return Err(RecoveryError::Io(err)),
    };

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: norm_blob,
            reason: "quarantine blob must be a regular non-symlink file".to_string(),
        });
    }

    let parent = norm_blob
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: norm_blob.clone(),
            reason: "quarantine blob has no parent directory".to_string(),
        })?;
    let canon_parent = fs::canonicalize(parent)?;
    let canon_blobs_dir = fs::canonicalize(blobs_dir)?;
    if canon_parent != canon_blobs_dir {
        return Err(RecoveryError::UnsafeTargetPath {
            path: norm_blob,
            reason: format!(
                "quarantine blob resides outside {}",
                canon_blobs_dir.display()
            ),
        });
    }

    Ok(norm_blob)
}

fn load_or_create_master_key(
    quarantine_dir: &Path,
) -> Result<Zeroizing<[u8; CHACHA20_KEY_LEN]>, RecoveryError> {
    let key_path = quarantine_dir.join("master.key");
    if fs::symlink_metadata(&key_path).is_ok() {
        return read_master_key_file(&key_path);
    }

    let mut key = Zeroizing::new([0u8; CHACHA20_KEY_LEN]);
    fill_os_csprng(&mut *key)?;

    let mut builder = Builder::new();
    builder.prefix(".master-key-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let mut tmp = builder.tempfile_in(quarantine_dir)?;
    tmp.as_file_mut().write_all(&*key)?;
    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;

    match tmp.persist_noclobber(&key_path) {
        Ok(_file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
            }
            sync_dir_best_effort(quarantine_dir);
            Ok(key)
        }
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            drop(err.file);
            drop(key);
            read_master_key_file(&key_path)
        }
        Err(err) => Err(RecoveryError::Io(err.error)),
    }
}

fn load_existing_master_key(
    quarantine_dir: &Path,
) -> Result<Zeroizing<[u8; CHACHA20_KEY_LEN]>, RecoveryError> {
    let key_path = quarantine_dir.join("master.key");
    if fs::symlink_metadata(&key_path).is_err() {
        return Err(RecoveryError::NotFound(format!(
            "quarantine master key missing: {}",
            key_path.display()
        )));
    }
    read_master_key_file(&key_path)
}

fn read_master_key_file(
    key_path: &Path,
) -> Result<Zeroizing<[u8; CHACHA20_KEY_LEN]>, RecoveryError> {
    let meta = fs::symlink_metadata(key_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: key_path.to_path_buf(),
            reason: "quarantine master.key must be a regular non-symlink file".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o777) != 0o600 {
            fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
        }
    }
    if meta.len() != CHACHA20_KEY_LEN as u64 {
        return Err(RecoveryError::InvalidFormat(format!(
            "quarantine master.key must be {CHACHA20_KEY_LEN} bytes, found {}",
            meta.len()
        )));
    }

    let mut file = open_readonly_nofollow(key_path)?;
    let mut key = Zeroizing::new([0u8; CHACHA20_KEY_LEN]);
    file.read_exact(&mut *key)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(RecoveryError::InvalidFormat(
            "quarantine master.key contains unexpected trailing bytes".to_string(),
        ));
    }
    Ok(key)
}

fn hash_file_blake3(file: &mut File) -> Result<(String, u64), RecoveryError> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; BQV_CHUNK_SIZE]);
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

#[allow(clippy::too_many_arguments)]
fn stream_encrypt_to_bqv(
    src_file: &mut File,
    dest_file: &File,
    master_key: &[u8; CHACHA20_KEY_LEN],
    base_nonce: &[u8; CHACHA20_NONCE_LEN],
    entry_id: &str,
    original_path: &Path,
    expected_blake3_hex: &str,
    expected_size_bytes: u64,
) -> Result<(), RecoveryError> {
    let mut writer = BufWriter::new(dest_file);
    writer.write_all(&BQV_MAGIC)?;
    writer.write_all(base_nonce)?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; BQV_CHUNK_SIZE]);
    let mut chunk_idx = 0u64;
    let mut encrypted_total = 0u64;

    if expected_size_bytes == 0 {
        // Confirm source is still empty before writing final empty chunk.
        if src_file.read(&mut buf)? != 0 {
            return Err(RecoveryError::Io(std::io::Error::other(
                "source file grew concurrently during quarantine encryption",
            )));
        }
        let chunk_nonce = derive_chunk_nonce(base_nonce, 0);
        let aad = build_chunk_aad(entry_id, original_path, expected_blake3_hex, 0, 0, true);
        let ct_and_tag = encrypt_chacha20_poly1305(master_key, &chunk_nonce, &aad, &[])?;
        let chunk_len = u32::try_from(ct_and_tag.len())
            .map_err(|_| RecoveryError::InvalidFormat("encrypted chunk size overflow".into()))?;
        writer.write_all(&chunk_len.to_le_bytes())?;
        writer.write_all(&ct_and_tag)?;
        writer.flush()?;
        return Ok(());
    }

    loop {
        let n = read_full_or_eof(src_file, &mut buf)?;
        if n == 0 {
            break;
        }
        let new_total = encrypted_total
            .checked_add(n as u64)
            .ok_or_else(|| RecoveryError::InvalidFormat("file size overflow".to_string()))?;
        if new_total > expected_size_bytes {
            return Err(RecoveryError::Io(std::io::Error::other(
                "source file grew concurrently during quarantine encryption",
            )));
        }

        hasher.update(&buf[..n]);
        let is_final = new_total == expected_size_bytes;
        let chunk_nonce = derive_chunk_nonce(base_nonce, chunk_idx);
        let aad = build_chunk_aad(
            entry_id,
            original_path,
            expected_blake3_hex,
            expected_size_bytes,
            chunk_idx,
            is_final,
        );
        let ct_and_tag = encrypt_chacha20_poly1305(master_key, &chunk_nonce, &aad, &buf[..n])?;
        let chunk_len = u32::try_from(ct_and_tag.len())
            .map_err(|_| RecoveryError::InvalidFormat("encrypted chunk size overflow".into()))?;
        writer.write_all(&chunk_len.to_le_bytes())?;
        writer.write_all(&ct_and_tag)?;

        encrypted_total = new_total;
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| RecoveryError::InvalidFormat("chunk counter overflow".to_string()))?;
    }

    if encrypted_total != expected_size_bytes {
        return Err(RecoveryError::Io(std::io::Error::other(format!(
            "source file shrunk concurrently during quarantine encryption (expected {expected_size_bytes}, read {encrypted_total})"
        ))));
    }
    let pass2_hash = hasher.finalize().to_hex().to_string();
    if pass2_hash != expected_blake3_hex {
        return Err(RecoveryError::Io(std::io::Error::other(
            "source file contents changed concurrently during quarantine encryption",
        )));
    }

    writer.flush()?;
    Ok(())
}

fn stream_decrypt_and_verify_bqv<W: Write>(
    blob_path: &Path,
    master_key: &[u8; CHACHA20_KEY_LEN],
    entry: &QuarantineRestoreRequest,
    mut out: Option<&mut W>,
) -> Result<u64, RecoveryError> {
    let file = File::open(blob_path)?;
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    read_exact_fmt(&mut reader, &mut magic, "missing BQV1 magic header")?;
    if magic != BQV_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "invalid quarantine blob magic (expected BQV1)".to_string(),
        ));
    }

    let mut base_nonce = [0u8; CHACHA20_NONCE_LEN];
    read_exact_fmt(&mut reader, &mut base_nonce, "missing BQV1 base nonce")?;

    let mut hasher = blake3::Hasher::new();
    let mut chunk_idx = 0u64;
    let mut total_decrypted = 0u64;
    let mut saw_final = false;

    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        if saw_final {
            return Err(RecoveryError::InvalidFormat(
                "unexpected trailing data after final quarantine chunk".to_string(),
            ));
        }

        let mut len_bytes = [0u8; 4];
        read_exact_fmt(&mut reader, &mut len_bytes, "truncated BQV1 chunk length")?;
        let chunk_len = u32::from_le_bytes(len_bytes) as usize;
        if !(POLY1305_TAG_LEN..=BQV_CHUNK_SIZE + POLY1305_TAG_LEN).contains(&chunk_len) {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid BQV1 chunk length {chunk_len}"
            )));
        }

        let mut ct_and_tag = vec![0u8; chunk_len];
        read_exact_fmt(
            &mut reader,
            &mut ct_and_tag,
            "truncated BQV1 encrypted chunk",
        )?;

        let is_final = reader.fill_buf()?.is_empty();
        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_idx);
        let aad = build_chunk_aad(
            &entry.entry_id,
            &entry.original_path,
            &entry.blake3_hex,
            entry.size_bytes,
            chunk_idx,
            is_final,
        );

        let plaintext = Zeroizing::new(decrypt_chacha20_poly1305(
            master_key,
            &chunk_nonce,
            &aad,
            &ct_and_tag,
        )?);
        hasher.update(&plaintext);
        total_decrypted = total_decrypted
            .checked_add(plaintext.len() as u64)
            .ok_or_else(|| RecoveryError::InvalidFormat("decrypted byte count overflow".into()))?;

        if let Some(writer) = out.as_deref_mut() {
            writer.write_all(&plaintext)?;
        }

        if is_final {
            saw_final = true;
        }
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| RecoveryError::InvalidFormat("chunk counter overflow".into()))?;
    }

    if !saw_final {
        return Err(RecoveryError::InvalidFormat(
            "truncated quarantine stream: missing final authenticated chunk".to_string(),
        ));
    }
    if total_decrypted != entry.size_bytes {
        return Err(RecoveryError::InvalidFormat(format!(
            "quarantine plaintext length mismatch (expected {}, decrypted {total_decrypted})",
            entry.size_bytes
        )));
    }
    let actual_blake3 = hasher.finalize().to_hex().to_string();
    if actual_blake3 != entry.blake3_hex {
        return Err(RecoveryError::InvalidFormat(format!(
            "quarantine BLAKE3 integrity mismatch (expected {}, got {actual_blake3})",
            entry.blake3_hex
        )));
    }

    Ok(total_decrypted)
}

fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> Result<usize, RecoveryError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match file.read(&mut buf[offset..]) {
            Ok(0) => break,
            Ok(n) => offset += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(RecoveryError::Io(err)),
        }
    }
    Ok(offset)
}

fn read_exact_fmt<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    eof_msg: &str,
) -> Result<(), RecoveryError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(RecoveryError::InvalidFormat(eof_msg.to_string()))
        }
        Err(err) => Err(RecoveryError::Io(err)),
    }
}

fn derive_chunk_nonce(
    base_nonce: &[u8; CHACHA20_NONCE_LEN],
    chunk_idx: u64,
) -> [u8; CHACHA20_NONCE_LEN] {
    let mut nonce = *base_nonce;
    let idx_le = chunk_idx.to_le_bytes();
    for i in 0..8 {
        nonce[i] ^= idx_le[i];
    }
    nonce
}

fn build_chunk_aad(
    entry_id: &str,
    original_path: &Path,
    blake3_hex: &str,
    total_plaintext_len: u64,
    chunk_idx: u64,
    is_final: bool,
) -> Vec<u8> {
    let id_bytes = entry_id.as_bytes();
    let path_str = original_path.to_string_lossy();
    let path_bytes = path_str.as_bytes();
    let hash_bytes = blake3_hex.as_bytes();

    let mut aad = Vec::with_capacity(
        BQV_MAGIC.len()
            + 8
            + id_bytes.len()
            + 8
            + path_bytes.len()
            + 8
            + hash_bytes.len()
            + 8
            + 8
            + 1,
    );
    aad.extend_from_slice(&BQV_MAGIC);
    aad.extend_from_slice(&(id_bytes.len() as u64).to_le_bytes());
    aad.extend_from_slice(id_bytes);
    aad.extend_from_slice(&(path_bytes.len() as u64).to_le_bytes());
    aad.extend_from_slice(path_bytes);
    aad.extend_from_slice(&(hash_bytes.len() as u64).to_le_bytes());
    aad.extend_from_slice(hash_bytes);
    aad.extend_from_slice(&total_plaintext_len.to_le_bytes());
    aad.extend_from_slice(&chunk_idx.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rec07_quarantine_restore_strips_suid_sgid_sticky_bits()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let src = tmp.path().join("payload.sh");
        fs::write(&src, b"#!/bin/sh\necho safe\n")?;
        fs::set_permissions(&src, fs::Permissions::from_mode(0o4755))?;

        let meta = QuarantineMetadata {
            entry_id: "rec07-suid-test".into(),
            reason: "test".into(),
            rule_id: "r1".into(),
            severity: "high".into(),
        };
        let ingested = quarantine_file(&src, &paths, meta)?;
        assert_eq!(ingested.unix_mode, 0o4755);

        let restore_dest = tmp.path().join("out/restored.sh");
        let req = QuarantineRestoreRequest {
            entry_id: ingested.entry_id,
            original_path: ingested.original_path,
            quarantine_path: ingested.quarantine_path,
            blake3_hex: ingested.blake3_hex,
            size_bytes: ingested.size_bytes,
            unix_mode: ingested.unix_mode,
            dest_override: Some(restore_dest.clone()),
        };
        let out = restore_quarantined_file(&req, &paths, ConflictPolicy::Rename, false)?;
        let actual_mode = fs::metadata(&out.destination)?.permissions().mode() & 0o7777;
        assert_eq!(actual_mode & 0o7000, 0, "special bits must be stripped");
        assert_eq!(actual_mode, 0o755);
        assert_eq!(out.unix_mode, 0o755);
        Ok(())
    }
}
