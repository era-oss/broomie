use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

const HASH_BUF_BYTES: usize = 65536;
const UNSUPPORTED_REFLINK_MSG: &str = "filesystem does not support CoW reflinks; pass --action hardlink explicitly if shared-inode linking is intended";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deduplication strategy for zero-loss or trash-based duplicate cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DedupeAction {
    /// Move duplicate target(s) to OS Trash (handled by `broomie-core` SafetyGuard; dry-run
    /// validates preconditions in `broomie-analyzer`).
    #[default]
    Trash,
    /// Replace duplicate target(s) with native copy-on-write reflinks to `keep` (never
    /// downgrades silently to hardlinks).
    Reflink,
    /// Replace duplicate target(s) with hardlinks sharing `keep`'s inode (same filesystem only).
    Hardlink,
}

/// Outcome of deduplicating a single duplicate target file against `keep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroLossDedupeItemResult {
    /// Target duplicate file path.
    pub target: PathBuf,
    /// Requested deduplication action.
    pub action: DedupeAction,
    /// Whether the operation succeeded (or passed all preconditions in `dry_run`).
    pub succeeded: bool,
    /// Whether this target was skipped because the filesystem or action is unsupported here.
    pub skipped_unsupported: bool,
    /// Whether `dry_run` mode was active (no filesystem mutations performed).
    pub dry_run: bool,
    /// Logical bytes reclaimed (or reclaimable in `dry_run` mode).
    pub reclaimed_bytes: u64,
    /// Human-readable error or skip reason if not cleanly succeeded.
    pub error: Option<String>,
}

/// Aggregated report for [`deduplicate_group_zero_loss`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroLossDedupeReport {
    /// Canonical surviving file path kept intact.
    pub keep: PathBuf,
    /// Requested deduplication action.
    pub action: DedupeAction,
    /// Whether `dry_run` mode was active.
    pub dry_run: bool,
    /// Per-target outcomes in input order.
    pub results: Vec<ZeroLossDedupeItemResult>,
    /// Total bytes reclaimed (or reclaimable in `dry_run` mode).
    pub total_reclaimed_bytes: u64,
    /// Number of targets that succeeded (or passed dry-run preconditions).
    pub succeeded_count: usize,
    /// Number of targets skipped due to unsupported CoW/filesystem capability.
    pub skipped_unsupported_count: usize,
    /// Number of targets that failed precondition checks or I/O.
    pub failed_count: usize,
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(err) = fs::remove_file(&self.path)
        {
            tracing::debug!(path = %self.path.display(), error = %err, "failed removing staging temp file");
        }
    }
}

fn make_staging_path(target: &Path) -> Result<PathBuf, String> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("target '{}' has no parent directory", target.display()))?;
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    // Keep staging filename short so it stays well within 255-byte NAME_MAX limits.
    let prefix: String = base.chars().take(48).collect();
    Ok(parent.join(format!(".{prefix}.broomie-{pid}-{seq}.tmp")))
}

fn validate_regular_non_symlink(path: &Path, role: &str) -> Result<Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("{role} '{}' metadata error: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{role} '{}' is a symlink", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{role} '{}' is not a regular file", path.display()));
    }
    if broomie_platform::is_cloud_placeholder_metadata(&meta) {
        return Err(format!(
            "{role} '{}' is a cloud-only placeholder",
            path.display()
        ));
    }
    Ok(meta)
}

fn blake3_hash_regular_file(path: &Path, expected_len: u64) -> Result<blake3::Hash, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("failed to open '{}' for hashing: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat '{}' while hashing: {e}", path.display()))?;
    if !opened_meta.is_file() {
        return Err(format!("'{}' is no longer a regular file", path.display()));
    }
    if opened_meta.len() != expected_len {
        return Err(format!(
            "file '{}' size changed during verification (expected {expected_len}, got {})",
            path.display(),
            opened_meta.len()
        ));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    let mut total_read: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            format!(
                "failed reading '{}' for BLAKE3 verification: {e}",
                path.display()
            )
        })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if total_read != expected_len {
        return Err(format!(
            "file '{}' length changed while reading (expected {expected_len}, read {total_read})",
            path.display()
        ));
    }
    Ok(hasher.finalize())
}

#[cfg(unix)]
fn same_inode(_a_path: &Path, a: &Metadata, _b_path: &Path, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(windows)]
fn windows_file_identity(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let file = File::open(path).ok()?;
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain POD Win32 struct; zeroing is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is a valid open handle and `info` is a valid output buffer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

#[cfg(windows)]
fn same_inode(a_path: &Path, _a: &Metadata, b_path: &Path, _b: &Metadata) -> bool {
    matches!(
        (windows_file_identity(a_path), windows_file_identity(b_path)),
        (Some(id_a), Some(id_b)) if id_a == id_b
    )
}

#[cfg(not(any(unix, windows)))]
fn same_inode(_a_path: &Path, _a: &Metadata, _b_path: &Path, _b: &Metadata) -> bool {
    false
}

#[cfg(unix)]
fn same_filesystem(_a_path: &Path, a: &Metadata, _b_path: &Path, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev()
}

#[cfg(windows)]
fn same_filesystem(a_path: &Path, _a: &Metadata, b_path: &Path, _b: &Metadata) -> bool {
    match (windows_file_identity(a_path), windows_file_identity(b_path)) {
        (Some((vol_a, _, _)), Some((vol_b, _, _))) => vol_a == vol_b,
        _ => true,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_filesystem(_a_path: &Path, _a: &Metadata, _b_path: &Path, _b: &Metadata) -> bool {
    true
}

fn preserve_target_metadata(staging: &Path, target_meta: &Metadata) {
    if let Err(err) = fs::set_permissions(staging, target_meta.permissions()) {
        tracing::debug!(path = %staging.display(), error = %err, "failed preserving target permissions");
    }
    if let Ok(mtime) = target_meta.modified()
        && let Ok(file) = OpenOptions::new().write(true).open(staging)
        && let Err(err) = file.set_modified(mtime)
    {
        tracing::debug!(path = %staging.display(), error = %err, "failed preserving target mtime");
    }
}

#[cfg(target_os = "linux")]
mod linux_cow {
    use std::ffi::{c_int, c_ulong};
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::path::Path;

    use super::{
        TempFileGuard, UNSUPPORTED_REFLINK_MSG, make_staging_path, preserve_target_metadata,
    };

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = c_ulong;

    // `_IOW(0x94, 9, int)` from `<linux/fs.h>`.
    #[cfg(target_env = "musl")]
    const FICLONE: IoctlRequest = 0x4004_9409u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    const FICLONE: IoctlRequest = 0x4004_9409 as c_ulong;

    // `_IOWR('f', 11, struct fiemap)` from `<linux/fiemap.h>`.
    #[cfg(target_env = "musl")]
    const FS_IOC_FIEMAP: IoctlRequest = 0xC020_660Bu32 as c_int;
    #[cfg(not(target_env = "musl"))]
    const FS_IOC_FIEMAP: IoctlRequest = 0xC020_660B as c_ulong;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    #[repr(C)]
    #[derive(Default)]
    struct FiemapExtent {
        fe_logical: u64,
        fe_physical: u64,
        fe_length: u64,
        fe_reserved64: [u64; 2],
        fe_flags: u32,
        fe_reserved: [u32; 3],
    }

    #[repr(C)]
    struct FiemapWithOneExtent {
        fm_start: u64,
        fm_length: u64,
        fm_flags: u32,
        fm_mapped_extents: u32,
        fm_extent_count: u32,
        fm_reserved: u32,
        extents: [FiemapExtent; 1],
    }

    pub(super) fn query_first_physical_offset(path: &Path) -> Option<u64> {
        let file = File::open(path).ok()?;
        let mut fiemap = FiemapWithOneExtent {
            fm_start: 0,
            fm_length: u64::MAX,
            fm_flags: 0,
            fm_mapped_extents: 0,
            fm_extent_count: 1,
            fm_reserved: 0,
            extents: [FiemapExtent::default()],
        };
        // SAFETY: `file` is an open valid file descriptor, `FS_IOC_FIEMAP` expects a pointer to
        // `struct fiemap` sized with `fm_extent_count = 1` matching `FiemapWithOneExtent`.
        let rc = unsafe { ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut fiemap) };
        if rc == 0 && fiemap.fm_mapped_extents > 0 {
            Some(fiemap.extents[0].fe_physical)
        } else {
            None
        }
    }

    fn is_unsupported_ficlone_errno(errno: Option<i32>) -> bool {
        // EOPNOTSUPP (95), EXDEV (18), EINVAL (22), ENOSYS (38), EBADFD? (not unsupported)
        matches!(errno, Some(95 | 18 | 22 | 38))
    }

    pub(super) enum ReflinkOutcome {
        Cloned,
        Unsupported(String),
        Failed(String),
    }

    pub(super) fn reflink_atomic(
        keep: &Path,
        target: &Path,
        target_meta: &Metadata,
    ) -> ReflinkOutcome {
        let staging_path = match make_staging_path(target) {
            Ok(p) => p,
            Err(e) => return ReflinkOutcome::Failed(e),
        };
        let keep_file = match File::open(keep) {
            Ok(f) => f,
            Err(e) => {
                return ReflinkOutcome::Failed(format!(
                    "failed to open keep file '{}': {e}",
                    keep.display()
                ));
            }
        };

        let mut guard = TempFileGuard::new(staging_path.clone());
        let staging_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)
        {
            Ok(f) => f,
            Err(e) => {
                return ReflinkOutcome::Failed(format!(
                    "failed to create staging file '{}': {e}",
                    staging_path.display()
                ));
            }
        };

        // SAFETY: Both `staging_file` and `keep_file` are valid open file descriptors; `FICLONE`
        // takes the source fd (`c_int`) as its third variadic argument and atomically clones file
        // extents onto `staging_file` without modifying `keep_file`.
        let rc = unsafe {
            ioctl(
                staging_file.as_raw_fd(),
                FICLONE,
                keep_file.as_raw_fd() as c_int,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error();
            drop(staging_file);
            if is_unsupported_ficlone_errno(raw) {
                return ReflinkOutcome::Unsupported(format!("{UNSUPPORTED_REFLINK_MSG} ({err})"));
            }
            return ReflinkOutcome::Failed(format!(
                "FICLONE failed for '{}' -> '{}': {err}",
                keep.display(),
                target.display()
            ));
        }

        if let Err(err) = staging_file.sync_all() {
            tracing::debug!(path = %staging_path.display(), error = %err, "staging sync_all warning");
        }
        drop(staging_file);
        drop(keep_file);

        preserve_target_metadata(&staging_path, target_meta);

        if let Err(e) = fs::rename(&staging_path, target) {
            return ReflinkOutcome::Failed(format!(
                "failed to atomically replace '{}' with reflinked staging file: {e}",
                target.display()
            ));
        }
        guard.disarm();
        ReflinkOutcome::Cloned
    }
}

#[cfg(target_os = "macos")]
mod macos_cow {
    use std::ffi::{CString, c_char, c_int};
    use std::fs::{self, Metadata};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{
        TempFileGuard, UNSUPPORTED_REFLINK_MSG, make_staging_path, preserve_target_metadata,
    };

    const CLONE_NOFOLLOW: u32 = 0x0001;

    unsafe extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    }

    pub(super) enum ReflinkOutcome {
        Cloned,
        Unsupported(String),
        Failed(String),
    }

    fn is_unsupported_clonefile_errno(errno: Option<i32>) -> bool {
        // macOS: ENOTSUP (45), EOPNOTSUPP (102), EXDEV (18), EINVAL (22), ENOSYS (78)
        matches!(errno, Some(45 | 102 | 18 | 22 | 78))
    }

    pub(super) fn reflink_atomic(
        keep: &Path,
        target: &Path,
        target_meta: &Metadata,
    ) -> ReflinkOutcome {
        let staging_path = match make_staging_path(target) {
            Ok(p) => p,
            Err(e) => return ReflinkOutcome::Failed(e),
        };
        let Ok(src_c) = CString::new(keep.as_os_str().as_bytes()) else {
            return ReflinkOutcome::Failed("keep path contains interior NUL byte".to_string());
        };
        let Ok(dst_c) = CString::new(staging_path.as_os_str().as_bytes()) else {
            return ReflinkOutcome::Failed("staging path contains interior NUL byte".to_string());
        };

        let mut guard = TempFileGuard::new(staging_path.clone());
        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings, and `CLONE_NOFOLLOW`
        // prevents following symlinks at `src_c`. `staging_path` does not exist yet.
        let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if is_unsupported_clonefile_errno(err.raw_os_error()) {
                return ReflinkOutcome::Unsupported(format!("{UNSUPPORTED_REFLINK_MSG} ({err})"));
            }
            return ReflinkOutcome::Failed(format!(
                "clonefile failed for '{}' -> '{}': {err}",
                keep.display(),
                target.display()
            ));
        }

        preserve_target_metadata(&staging_path, target_meta);

        if let Err(e) = fs::rename(&staging_path, target) {
            return ReflinkOutcome::Failed(format!(
                "failed to atomically replace '{}' with cloned staging file: {e}",
                target.display()
            ));
        }
        guard.disarm();
        ReflinkOutcome::Cloned
    }
}

#[cfg(target_os = "windows")]
mod windows_cow {
    use std::ffi::c_void;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    };

    use super::{
        TempFileGuard, UNSUPPORTED_REFLINK_MSG, make_staging_path, preserve_target_metadata,
    };

    pub(super) enum ReflinkOutcome {
        Cloned,
        Unsupported(String),
        Failed(String),
    }

    pub(super) fn reflink_atomic(
        keep: &Path,
        target: &Path,
        target_meta: &Metadata,
    ) -> ReflinkOutcome {
        let staging_path = match make_staging_path(target) {
            Ok(p) => p,
            Err(e) => return ReflinkOutcome::Failed(e),
        };
        let keep_file = match File::open(keep) {
            Ok(f) => f,
            Err(e) => {
                return ReflinkOutcome::Failed(format!(
                    "failed to open keep file '{}': {e}",
                    keep.display()
                ));
            }
        };
        let keep_len = target_meta.len();
        let mut guard = TempFileGuard::new(staging_path.clone());
        let staging_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&staging_path)
        {
            Ok(f) => f,
            Err(e) => {
                return ReflinkOutcome::Failed(format!(
                    "failed to create staging file '{}': {e}",
                    staging_path.display()
                ));
            }
        };

        if let Err(e) = staging_file.set_len(keep_len) {
            return ReflinkOutcome::Failed(format!(
                "failed to size staging file '{}': {e}",
                staging_path.display()
            ));
        }

        if keep_len > 0 {
            let mut dup_data = DUPLICATE_EXTENTS_DATA {
                FileHandle: keep_file.as_raw_handle() as HANDLE,
                SourceFileOffset: 0,
                TargetFileOffset: 0,
                ByteCount: keep_len as i64,
            };
            let mut bytes_returned: u32 = 0;
            // SAFETY: Both `staging_file` and `keep_file` are open valid Windows file handles,
            // `dup_data` matches `DUPLICATE_EXTENTS_DATA`, and `bytes_returned` is valid stack
            // storage.
            let ok = unsafe {
                DeviceIoControl(
                    staging_file.as_raw_handle() as HANDLE,
                    FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                    (&mut dup_data as *mut DUPLICATE_EXTENTS_DATA).cast::<c_void>(),
                    std::mem::size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().map(|c| c as u32);
                drop(staging_file);
                if matches!(
                    raw,
                    Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_NOT_SAME_DEVICE)
                ) {
                    return ReflinkOutcome::Unsupported(format!(
                        "{UNSUPPORTED_REFLINK_MSG} ({err})"
                    ));
                }
                return ReflinkOutcome::Failed(format!(
                    "FSCTL_DUPLICATE_EXTENTS_TO_FILE failed for '{}' -> '{}': {err}",
                    keep.display(),
                    target.display()
                ));
            }
        }

        if let Err(err) = staging_file.sync_all() {
            tracing::debug!(path = %staging_path.display(), error = %err, "staging sync_all warning");
        }
        drop(staging_file);
        drop(keep_file);

        preserve_target_metadata(&staging_path, target_meta);

        if let Err(e) = fs::rename(&staging_path, target) {
            return ReflinkOutcome::Failed(format!(
                "failed to atomically replace '{}' with cloned staging file: {e}",
                target.display()
            ));
        }
        guard.disarm();
        ReflinkOutcome::Cloned
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod fallback_cow {
    use std::fs::Metadata;
    use std::path::Path;

    use super::UNSUPPORTED_REFLINK_MSG;

    pub(super) enum ReflinkOutcome {
        #[allow(dead_code)]
        Cloned,
        Unsupported(String),
        #[allow(dead_code)]
        Failed(String),
    }

    pub(super) fn reflink_atomic(
        _keep: &Path,
        _target: &Path,
        _target_meta: &Metadata,
    ) -> ReflinkOutcome {
        ReflinkOutcome::Unsupported(UNSUPPORTED_REFLINK_MSG.to_string())
    }
}

fn try_reflink_atomic(
    keep: &Path,
    target: &Path,
    target_meta: &Metadata,
) -> Result<(), (bool, String)> {
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    use fallback_cow::{ReflinkOutcome, reflink_atomic};
    #[cfg(target_os = "linux")]
    use linux_cow::{ReflinkOutcome, reflink_atomic};
    #[cfg(target_os = "macos")]
    use macos_cow::{ReflinkOutcome, reflink_atomic};
    #[cfg(target_os = "windows")]
    use windows_cow::{ReflinkOutcome, reflink_atomic};

    match reflink_atomic(keep, target, target_meta) {
        ReflinkOutcome::Cloned => Ok(()),
        ReflinkOutcome::Unsupported(msg) => Err((true, msg)),
        ReflinkOutcome::Failed(msg) => Err((false, msg)),
    }
}

fn hardlink_atomic(keep: &Path, target: &Path) -> Result<(), String> {
    let staging_path = make_staging_path(target)?;
    let mut guard = TempFileGuard::new(staging_path.clone());
    fs::hard_link(keep, &staging_path).map_err(|e| {
        format!(
            "failed to create staging hardlink '{}' -> '{}': {e}",
            staging_path.display(),
            keep.display()
        )
    })?;
    fs::rename(&staging_path, target).map_err(|e| {
        format!(
            "failed to atomically replace '{}' with hardlink: {e}",
            target.display()
        )
    })?;
    guard.disarm();
    Ok(())
}

/// Queries the starting physical disk offset (in bytes) of `path`'s first extent on Linux via
/// `FS_IOC_FIEMAP`, returning `None` on unsupported filesystems or non-Linux platforms.
#[must_use]
pub fn query_file_physical_offset(path: &Path) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux_cow::query_first_physical_offset(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// Sorts `(size, path)` duplicate hashing candidates by physical disk offset on Linux (when
/// `FS_IOC_FIEMAP` is available) to minimize rotational/extent seek thrashing, preserving
/// deterministic path order as tie-breaker.
pub(crate) fn sort_candidates_by_physical_extent(candidates: &mut [(u64, PathBuf)]) {
    #[cfg(target_os = "linux")]
    {
        if candidates.len() < 4 {
            return;
        }
        let mut keyed: Vec<(u64, PathBuf, u64)> = candidates
            .iter()
            .map(|(sz, p)| {
                let off = query_file_physical_offset(p).unwrap_or(u64::MAX);
                (*sz, p.clone(), off)
            })
            .collect();
        keyed.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.1.cmp(&b.1)));
        for (dst, (sz, p, _)) in candidates.iter_mut().zip(keyed) {
            *dst = (sz, p);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = candidates;
    }
}

/// Deduplicates `targets` against `keep` using a strict zero-surprise policy:
///
/// 1. Validates via `symlink_metadata` that neither `keep` nor any `target` is a symlink, both
///    are regular non-placeholder files, and they do not already share the same inode.
/// 2. Verifies identical byte size and identical full BLAKE3 hash immediately before mutating any
///    target to guard against TOCTOU corruption.
/// 3. For [`DedupeAction::Reflink`], uses OS-native copy-on-write cloning onto a staging file in
///    `target`'s parent directory followed by an atomic rename; **never** silently downgrades to
///    hardlinks when CoW reflinks are unsupported.
/// 4. For [`DedupeAction::Hardlink`], verifies same-filesystem placement and atomically replaces
///    `target` via a staging hardlink in `target`'s parent directory.
/// 5. For `dry_run == true`, validates all preconditions and reports reclaimable bytes without
///    mutating disk.
pub fn deduplicate_group_zero_loss(
    keep: &Path,
    targets: &[PathBuf],
    action: DedupeAction,
    dry_run: bool,
) -> ZeroLossDedupeReport {
    let keep_validation = (|| -> Result<(Metadata, blake3::Hash), String> {
        let meta = validate_regular_non_symlink(keep, "keep")?;
        let hash = blake3_hash_regular_file(keep, meta.len())?;
        Ok((meta, hash))
    })();

    let mut results = Vec::with_capacity(targets.len());
    let mut total_reclaimed_bytes: u64 = 0;
    let mut succeeded_count = 0usize;
    let mut skipped_unsupported_count = 0usize;
    let mut failed_count = 0usize;

    let (keep_meta, keep_hash) = match keep_validation {
        Ok(v) => v,
        Err(reason) => {
            for target in targets {
                failed_count += 1;
                results.push(ZeroLossDedupeItemResult {
                    target: target.clone(),
                    action,
                    succeeded: false,
                    skipped_unsupported: false,
                    dry_run,
                    reclaimed_bytes: 0,
                    error: Some(reason.clone()),
                });
            }
            return ZeroLossDedupeReport {
                keep: keep.to_path_buf(),
                action,
                dry_run,
                results,
                total_reclaimed_bytes: 0,
                succeeded_count: 0,
                skipped_unsupported_count: 0,
                failed_count,
            };
        }
    };

    let keep_len = keep_meta.len();
    let keep_canon = fs::canonicalize(keep).ok();

    for target in targets {
        let target_canon = fs::canonicalize(target).ok();
        if target == keep || (keep_canon.is_some() && keep_canon == target_canon) {
            failed_count += 1;
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: false,
                skipped_unsupported: false,
                dry_run,
                reclaimed_bytes: 0,
                error: Some("target refers to the keep file itself".to_string()),
            });
            continue;
        }

        let target_meta = match validate_regular_non_symlink(target, "target") {
            Ok(m) => m,
            Err(err) => {
                failed_count += 1;
                results.push(ZeroLossDedupeItemResult {
                    target: target.clone(),
                    action,
                    succeeded: false,
                    skipped_unsupported: false,
                    dry_run,
                    reclaimed_bytes: 0,
                    error: Some(err),
                });
                continue;
            }
        };

        if same_inode(keep, &keep_meta, target, &target_meta) {
            failed_count += 1;
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: false,
                skipped_unsupported: false,
                dry_run,
                reclaimed_bytes: 0,
                error: Some("target already shares the same inode as keep".to_string()),
            });
            continue;
        }

        if target_meta.len() != keep_len {
            failed_count += 1;
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: false,
                skipped_unsupported: false,
                dry_run,
                reclaimed_bytes: 0,
                error: Some(format!(
                    "target size ({}) differs from keep size ({keep_len})",
                    target_meta.len()
                )),
            });
            continue;
        }

        let target_hash = match blake3_hash_regular_file(target, keep_len) {
            Ok(h) => h,
            Err(err) => {
                failed_count += 1;
                results.push(ZeroLossDedupeItemResult {
                    target: target.clone(),
                    action,
                    succeeded: false,
                    skipped_unsupported: false,
                    dry_run,
                    reclaimed_bytes: 0,
                    error: Some(err),
                });
                continue;
            }
        };

        if target_hash != keep_hash {
            failed_count += 1;
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: false,
                skipped_unsupported: false,
                dry_run,
                reclaimed_bytes: 0,
                error: Some("BLAKE3 content hash mismatch against keep file".to_string()),
            });
            continue;
        }

        if action == DedupeAction::Hardlink
            && !same_filesystem(keep, &keep_meta, target, &target_meta)
        {
            skipped_unsupported_count += 1;
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: false,
                skipped_unsupported: true,
                dry_run,
                reclaimed_bytes: 0,
                error: Some(
                    "hardlink requires keep and target to reside on the same filesystem"
                        .to_string(),
                ),
            });
            continue;
        }

        if dry_run {
            succeeded_count += 1;
            total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(keep_len);
            results.push(ZeroLossDedupeItemResult {
                target: target.clone(),
                action,
                succeeded: true,
                skipped_unsupported: false,
                dry_run: true,
                reclaimed_bytes: keep_len,
                error: None,
            });
            continue;
        }

        match action {
            DedupeAction::Trash => {
                skipped_unsupported_count += 1;
                results.push(ZeroLossDedupeItemResult {
                    target: target.clone(),
                    action,
                    succeeded: false,
                    skipped_unsupported: true,
                    dry_run: false,
                    reclaimed_bytes: 0,
                    error: Some(
                        "DedupeAction::Trash execution is routed through broomie-core SafetyGuard; use Reflink or Hardlink here"
                            .to_string(),
                    ),
                });
            }
            DedupeAction::Reflink => match try_reflink_atomic(keep, target, &target_meta) {
                Ok(()) => {
                    succeeded_count += 1;
                    total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(keep_len);
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: true,
                        skipped_unsupported: false,
                        dry_run: false,
                        reclaimed_bytes: keep_len,
                        error: None,
                    });
                }
                Err((true, msg)) => {
                    skipped_unsupported_count += 1;
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: false,
                        skipped_unsupported: true,
                        dry_run: false,
                        reclaimed_bytes: 0,
                        error: Some(msg),
                    });
                }
                Err((false, msg)) => {
                    failed_count += 1;
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: false,
                        skipped_unsupported: false,
                        dry_run: false,
                        reclaimed_bytes: 0,
                        error: Some(msg),
                    });
                }
            },
            DedupeAction::Hardlink => match hardlink_atomic(keep, target) {
                Ok(()) => {
                    succeeded_count += 1;
                    total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(keep_len);
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: true,
                        skipped_unsupported: false,
                        dry_run: false,
                        reclaimed_bytes: keep_len,
                        error: None,
                    });
                }
                Err(msg) => {
                    failed_count += 1;
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: false,
                        skipped_unsupported: false,
                        dry_run: false,
                        reclaimed_bytes: 0,
                        error: Some(msg),
                    });
                }
            },
        }
    }

    ZeroLossDedupeReport {
        keep: keep.to_path_buf(),
        action,
        dry_run,
        results,
        total_reclaimed_bytes,
        succeeded_count,
        skipped_unsupported_count,
        failed_count,
    }
}
