use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_platform::{ProcessInspector, SysProcessBackend};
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
    /// Deduplicate matching byte ranges in-place on Linux via `ioctl(FIDEDUPERANGE)` without
    /// replacing target inodes or mutating file contents.
    ExtentDedupe,
}

const EXTENT_DEDUPE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const EXTENT_DEDUPE_PAGE_BYTES: u64 = 4096;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const REFS_MAX_DUP_CHUNK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Plans `block_size`-aligned `16 MiB` extent chunks `(offset, len)` for `FIDEDUPERANGE`.
#[must_use]
pub fn plan_extent_dedupe_chunks(file_len: u64, block_size: u64) -> Vec<(u64, u64)> {
    if file_len == 0 {
        return Vec::new();
    }
    let bs = if block_size == 0 {
        EXTENT_DEDUPE_PAGE_BYTES
    } else {
        block_size
    };
    let max_chunk = (EXTENT_DEDUPE_CHUNK_BYTES / bs).max(1).saturating_mul(bs);
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < file_len {
        let len = (file_len - offset).min(max_chunk);
        chunks.push((offset, len));
        offset = offset.saturating_add(len);
    }
    chunks
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn plan_refs_duplicate_extents_chunks(file_len: u64, cluster_size: u64) -> Vec<(u64, u64)> {
    if file_len == 0 {
        return Vec::new();
    }
    let cs = if cluster_size == 0 {
        65_536
    } else {
        cluster_size
    };
    let max_chunk = (REFS_MAX_DUP_CHUNK_BYTES / cs).max(1).saturating_mul(cs);
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < file_len {
        let raw_len = (file_len - offset).min(max_chunk);
        let aligned_len = raw_len.div_ceil(cs).saturating_mul(cs);
        chunks.push((offset, aligned_len));
        offset = offset.saturating_add(raw_len);
    }
    chunks
}

/// Returns `true` when sysfs `queue/rotational` content indicates a non-rotational SSD/NVMe (`0`).
#[must_use]
pub fn is_sysfs_rotational_zero(raw: &str) -> bool {
    raw.trim() == "0"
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
pub(crate) fn windows_file_identity(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle,
    };

    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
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
    if let Ok(mtime) = target_meta.modified()
        && let Ok(file) = OpenOptions::new().write(true).open(staging)
        && let Err(err) = file.set_modified(mtime)
    {
        tracing::debug!(path = %staging.display(), error = %err, "failed preserving target mtime");
    }
    #[cfg(not(windows))]
    if let Err(err) = fs::set_permissions(staging, target_meta.permissions()) {
        tracing::debug!(path = %staging.display(), error = %err, "failed preserving target permissions");
    }
}

#[cfg_attr(not(windows), allow(unused_variables))]
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn replace_target_atomically(
    staging: &Path,
    target: &Path,
    target_meta: &Metadata,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut target_perms = target_meta.permissions();
        let was_readonly = target_perms.readonly();
        if was_readonly {
            // Windows has no Unix mode bits (`PermissionsExt`); clearing `FILE_ATTRIBUTE_READONLY`
            // requires `set_readonly(false)` before replacing the target file.
            #[allow(clippy::permissions_set_readonly_false)]
            target_perms.set_readonly(false);
            if let Err(err) = fs::set_permissions(target, target_perms.clone()) {
                tracing::debug!(path = %target.display(), error = %err, "failed clearing readonly permission on target");
            }
        }
        let res = fs::rename(staging, target);
        if res.is_ok() {
            if let Err(err) = fs::set_permissions(target, target_meta.permissions()) {
                tracing::debug!(path = %target.display(), error = %err, "failed restoring target permissions");
            }
        } else if was_readonly {
            target_perms.set_readonly(true);
            if let Err(err) = fs::set_permissions(target, target_perms) {
                tracing::debug!(path = %target.display(), error = %err, "failed restoring readonly permission on target");
            }
        }
        res
    }
    #[cfg(not(windows))]
    {
        fs::rename(staging, target)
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

    // `_IOWR(0x94, 54, struct file_dedupe_range)` from `<linux/fs.h>`.
    #[cfg(target_env = "musl")]
    pub(super) const FIDEDUPERANGE: IoctlRequest = 0xC018_9436u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    pub(super) const FIDEDUPERANGE: IoctlRequest = 0xC018_9436 as c_ulong;

    const FILE_DEDUPE_RANGE_SAME: i32 = 0;
    const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub(super) struct FileDedupeRangeInfo {
        pub(super) dest_fd: i64,
        pub(super) dest_offset: u64,
        pub(super) bytes_deduped: u64,
        pub(super) status: i32,
        pub(super) reserved: u32,
    }

    #[repr(C)]
    pub(super) struct FileDedupeRangeWithOneInfo {
        pub(super) src_offset: u64,
        pub(super) src_length: u64,
        pub(super) dest_count: u16,
        pub(super) reserved1: u16,
        pub(super) reserved2: u32,
        pub(super) info: [FileDedupeRangeInfo; 1],
    }

    const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;
    const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
    const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
    const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x0000_0200;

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

    pub(super) fn query_first_physical_extent(path: &Path) -> Option<(u64, u64)> {
        let file = File::open(path).ok()?;
        let mut fiemap = FiemapWithOneExtent {
            fm_start: 0,
            fm_length: u64::MAX,
            fm_flags: FIEMAP_FLAG_SYNC,
            fm_mapped_extents: 0,
            fm_extent_count: 1,
            fm_reserved: 0,
            extents: [FiemapExtent::default()],
        };
        // SAFETY: `file` is an open valid file descriptor, `FS_IOC_FIEMAP` expects a pointer to
        // `struct fiemap` sized with `fm_extent_count = 1` matching `FiemapWithOneExtent`.
        let rc = unsafe { ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut fiemap) };
        if rc != 0 || fiemap.fm_mapped_extents == 0 {
            return None;
        }
        let ext = &fiemap.extents[0];
        let unreliable_flags =
            FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_DATA_INLINE;
        if (ext.fe_flags & unreliable_flags) != 0 || ext.fe_physical == 0 {
            return None;
        }
        Some((ext.fe_physical, ext.fe_length))
    }

    pub(super) fn query_first_physical_offset(path: &Path) -> Option<u64> {
        query_first_physical_extent(path).map(|(phys, _)| phys)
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

        if let Err(e) = super::replace_target_atomically(&staging_path, target, target_meta) {
            return ReflinkOutcome::Failed(format!(
                "failed to atomically replace '{}' with reflinked staging file: {e}",
                target.display()
            ));
        }
        guard.disarm();
        ReflinkOutcome::Cloned
    }

    pub(super) enum ExtentDedupeOutcome {
        Deduped(u64),
        Unsupported(String),
        Failed(String),
    }

    fn is_unsupported_dedupe_errno(errno: Option<i32>) -> bool {
        // EOPNOTSUPP (95), EXDEV (18), EINVAL (22), ENOSYS (38), ENOTTY (25)
        matches!(errno, Some(95 | 18 | 22 | 38 | 25))
    }

    pub(super) fn extent_dedupe_fideduperange(
        keep: &Path,
        target: &Path,
        file_len: u64,
    ) -> ExtentDedupeOutcome {
        if file_len == 0 {
            return ExtentDedupeOutcome::Deduped(0);
        }
        let keep_file = match File::open(keep) {
            Ok(f) => f,
            Err(e) => {
                return ExtentDedupeOutcome::Failed(format!(
                    "failed to open keep file '{}': {e}",
                    keep.display()
                ));
            }
        };
        let target_file = match OpenOptions::new().read(true).write(true).open(target) {
            Ok(f) => f,
            Err(e) => {
                return ExtentDedupeOutcome::Failed(format!(
                    "failed to open target file '{}' for FIDEDUPERANGE: {e}",
                    target.display()
                ));
            }
        };

        let block_size = nix::sys::statvfs::statvfs(target)
            .ok()
            .map(|st| {
                #[allow(clippy::unnecessary_cast)]
                let fr = st.fragment_size() as u64;
                #[allow(clippy::unnecessary_cast)]
                let bs = st.block_size() as u64;
                if fr > 0 { fr } else { bs }
            })
            .filter(|&bs| bs > 0)
            .unwrap_or(super::EXTENT_DEDUPE_PAGE_BYTES);
        let max_chunk = (super::EXTENT_DEDUPE_CHUNK_BYTES / block_size)
            .max(1)
            .saturating_mul(block_size);

        let mut offset = 0u64;
        let mut total_deduped = 0u64;
        let max_iters = usize::try_from((file_len / block_size).saturating_add(64).min(1_000_000))
            .unwrap_or(usize::MAX);
        let mut iters = 0usize;

        while offset < file_len {
            if iters >= max_iters {
                break;
            }
            iters += 1;
            let len = (file_len - offset).min(max_chunk);
            let mut range = FileDedupeRangeWithOneInfo {
                src_offset: offset,
                src_length: len,
                dest_count: 1,
                reserved1: 0,
                reserved2: 0,
                info: [FileDedupeRangeInfo {
                    dest_fd: i64::from(target_file.as_raw_fd()),
                    dest_offset: offset,
                    bytes_deduped: 0,
                    status: 0,
                    reserved: 0,
                }],
            };

            // SAFETY: `keep_file` and `target_file` are valid open file descriptors (`target_file`
            // opened read-write), and `range` matches Linux `struct file_dedupe_range` with
            // `dest_count = 1` followed inline by one `struct file_dedupe_range_info`.
            let rc = unsafe { ioctl(keep_file.as_raw_fd(), FIDEDUPERANGE, &mut range) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if is_unsupported_dedupe_errno(err.raw_os_error()) {
                    return ExtentDedupeOutcome::Unsupported(format!(
                        "filesystem does not support FIDEDUPERANGE extent deduplication ({err})"
                    ));
                }
                return ExtentDedupeOutcome::Failed(format!(
                    "FIDEDUPERANGE failed for '{}' -> '{}': {err}",
                    keep.display(),
                    target.display()
                ));
            }

            let info = range.info[0];
            if info.status == FILE_DEDUPE_RANGE_SAME {
                total_deduped = total_deduped.saturating_add(info.bytes_deduped);
                if info.bytes_deduped == 0 {
                    offset = offset.saturating_add(len);
                } else {
                    offset = offset.saturating_add(info.bytes_deduped);
                }
            } else if info.status == FILE_DEDUPE_RANGE_DIFFERS {
                return ExtentDedupeOutcome::Failed(format!(
                    "FIDEDUPERANGE reported differing data at offset {offset} between '{}' and '{}'",
                    keep.display(),
                    target.display()
                ));
            } else if info.status < 0 {
                let errno = -info.status;
                if is_unsupported_dedupe_errno(Some(errno)) {
                    return ExtentDedupeOutcome::Unsupported(format!(
                        "filesystem does not support FIDEDUPERANGE extent deduplication (errno {errno})"
                    ));
                }
                return ExtentDedupeOutcome::Failed(format!(
                    "FIDEDUPERANGE returned status {errno} for '{}' -> '{}'",
                    keep.display(),
                    target.display()
                ));
            } else {
                offset = offset.saturating_add(len);
            }
        }

        ExtentDedupeOutcome::Deduped(total_deduped)
    }

    pub(super) fn is_non_rotational_device(path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            let dev = meta.dev();
            let maj = libc::major(dev);
            let min = libc::minor(dev);
            let direct = format!("/sys/dev/block/{maj}:{min}/queue/rotational");
            if let Ok(raw) = fs::read_to_string(&direct)
                && super::is_sysfs_rotational_zero(&raw)
            {
                return true;
            }
            let parent = format!("/sys/dev/block/{maj}:{min}/../queue/rotational");
            if let Ok(raw) = fs::read_to_string(&parent)
                && super::is_sysfs_rotational_zero(&raw)
            {
                return true;
            }
        }
        broomie_platform::probe_volume_sanitization_profile(path).is_ssd == Some(true)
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
    use std::fs::{File, Metadata, OpenOptions};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_GET_REFS_VOLUME_DATA,
        REFS_VOLUME_DATA_BUFFER,
    };

    use super::{
        TempFileGuard, UNSUPPORTED_REFLINK_MSG, make_staging_path,
        plan_refs_duplicate_extents_chunks, preserve_target_metadata, replace_target_atomically,
    };

    pub(super) enum ReflinkOutcome {
        Cloned,
        Unsupported(String),
        Failed(String),
    }

    fn query_windows_cluster_size(staging_handle: HANDLE, target: &Path) -> u64 {
        let mut refs_vol = REFS_VOLUME_DATA_BUFFER::default();
        let mut returned: u32 = 0;
        // SAFETY: `staging_handle` is a valid open file handle and `refs_vol` is sized for
        // `REFS_VOLUME_DATA_BUFFER`.
        let refs_ok = unsafe {
            DeviceIoControl(
                staging_handle,
                FSCTL_GET_REFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                (&mut refs_vol as *mut REFS_VOLUME_DATA_BUFFER).cast::<c_void>(),
                std::mem::size_of::<REFS_VOLUME_DATA_BUFFER>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if refs_ok != 0 && refs_vol.BytesPerCluster > 0 {
            return u64::from(refs_vol.BytesPerCluster);
        }

        let mut target_wide: Vec<u16> = target
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .collect();
        target_wide.push(0);
        let mut vol_root = [0u16; 264];
        // SAFETY: `target_wide` is NUL-terminated UTF-16 and `vol_root` has 264 `u16` elements.
        let has_vol = unsafe {
            GetVolumePathNameW(
                target_wide.as_ptr(),
                vol_root.as_mut_ptr(),
                vol_root.len() as u32,
            )
        };
        let root_ptr = if has_vol != 0 {
            vol_root.as_ptr()
        } else {
            target_wide.as_ptr()
        };
        let mut sectors_per_cluster: u32 = 0;
        let mut bytes_per_sector: u32 = 0;
        let mut free_clusters: u32 = 0;
        let mut total_clusters: u32 = 0;
        // SAFETY: `root_ptr` is NUL-terminated UTF-16 and all four out pointers are valid.
        let ok = unsafe {
            GetDiskFreeSpaceW(
                root_ptr,
                &mut sectors_per_cluster,
                &mut bytes_per_sector,
                &mut free_clusters,
                &mut total_clusters,
            )
        };
        if ok != 0 {
            let cs = u64::from(sectors_per_cluster).saturating_mul(u64::from(bytes_per_sector));
            if cs > 0 {
                return cs;
            }
        }
        65_536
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

        if keep_len == 0 {
            if let Err(e) = staging_file.set_len(0) {
                return ReflinkOutcome::Failed(format!(
                    "failed to size staging file '{}': {e}",
                    staging_path.display()
                ));
            }
        } else {
            let cluster_size =
                query_windows_cluster_size(staging_file.as_raw_handle() as HANDLE, target);
            let aligned_total = keep_len.div_ceil(cluster_size).saturating_mul(cluster_size);
            if let Err(e) = staging_file.set_len(aligned_total) {
                return ReflinkOutcome::Failed(format!(
                    "failed to size staging file '{}': {e}",
                    staging_path.display()
                ));
            }

            let chunks = plan_refs_duplicate_extents_chunks(keep_len, cluster_size);
            for (offset, byte_count) in chunks {
                let Ok(off_i64) = i64::try_from(offset) else {
                    return ReflinkOutcome::Failed("extent offset overflow".to_string());
                };
                let Ok(cnt_i64) = i64::try_from(byte_count) else {
                    return ReflinkOutcome::Failed("extent byte count overflow".to_string());
                };
                let mut dup_data = DUPLICATE_EXTENTS_DATA {
                    FileHandle: keep_file.as_raw_handle() as HANDLE,
                    SourceFileOffset: off_i64,
                    TargetFileOffset: off_i64,
                    ByteCount: cnt_i64,
                };
                let mut bytes_returned: u32 = 0;
                // SAFETY: Both `staging_file` and `keep_file` are open valid Windows file handles,
                // `dup_data` matches `DUPLICATE_EXTENTS_DATA` with cluster-aligned offsets/counts,
                // and `bytes_returned` is valid stack storage.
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

            if aligned_total != keep_len
                && let Err(e) = staging_file.set_len(keep_len)
            {
                return ReflinkOutcome::Failed(format!(
                    "failed to trim staging file '{}' to {keep_len} bytes: {e}",
                    staging_path.display()
                ));
            }
        }

        if let Err(err) = staging_file.sync_all() {
            tracing::debug!(path = %staging_path.display(), error = %err, "staging sync_all warning");
        }
        drop(staging_file);
        drop(keep_file);

        preserve_target_metadata(&staging_path, target_meta);

        if let Err(e) = replace_target_atomically(&staging_path, target, target_meta) {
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
/// `FS_IOC_FIEMAP` is available on rotational HDDs) to minimize seek thrashing, skipping `FIEMAP`
/// on non-rotational SSD/NVMe (`rotational == 0`) and preserving deterministic path tie-breakers.
pub(crate) fn sort_candidates_by_physical_extent(candidates: &mut [(u64, PathBuf)]) {
    #[cfg(target_os = "linux")]
    {
        if candidates.len() < 4 || linux_cow::is_non_rotational_device(&candidates[0].1) {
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
            DedupeAction::ExtentDedupe => {
                #[cfg(target_os = "linux")]
                {
                    match linux_cow::extent_dedupe_fideduperange(keep, target, keep_len) {
                        linux_cow::ExtentDedupeOutcome::Deduped(bytes) => {
                            succeeded_count += 1;
                            total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(bytes);
                            results.push(ZeroLossDedupeItemResult {
                                target: target.clone(),
                                action,
                                succeeded: true,
                                skipped_unsupported: false,
                                dry_run: false,
                                reclaimed_bytes: bytes,
                                error: None,
                            });
                        }
                        linux_cow::ExtentDedupeOutcome::Unsupported(msg) => {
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
                        linux_cow::ExtentDedupeOutcome::Failed(msg) => {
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
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    skipped_unsupported_count += 1;
                    results.push(ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: false,
                        skipped_unsupported: true,
                        dry_run: false,
                        reclaimed_bytes: 0,
                        error: Some(
                            "FIDEDUPERANGE extent deduplication is only supported on Linux"
                                .to_string(),
                        ),
                    });
                }
            }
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

// ---------------------------------------------------------------------------
// Multi-Agent Git Worktree CoW Reflink Deduplicator (v0.12.0)
// ---------------------------------------------------------------------------

/// Dependency cache directory names eligible for cross-worktree Copy-on-Write reflinking.
pub const WORKTREE_DEPENDENCY_DIR_NAMES: &[&str] = &["node_modules", ".venv", "target"];

/// Per-repository summary for [`WorktreeReflinkReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeReflinkClusterSummary {
    pub repo_root: PathBuf,
    pub worktrees_inspected: usize,
    pub eligible_worktrees: Vec<PathBuf>,
    pub skipped_worktrees: Vec<(PathBuf, String)>,
    pub files_deduplicated: usize,
    pub reclaimed_bytes: u64,
}

/// Aggregated report returned by [`deduplicate_worktree_dependency_dirs`] and
/// [`deduplicate_worktree_dependency_dirs_live`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeReflinkReport {
    pub repo_root: Option<PathBuf>,
    pub dry_run: bool,
    pub clusters: Vec<WorktreeReflinkClusterSummary>,
    pub scanned_worktrees: usize,
    pub active_skipped_worktrees: Vec<PathBuf>,
    pub skipped_reasons: Vec<(PathBuf, String)>,
    pub files_deduplicated: usize,
    pub files_already_shared: usize,
    pub files_skipped_unsupported: usize,
    pub files_failed: usize,
    pub total_reclaimed_bytes: u64,
    pub warnings: Vec<String>,
}

/// Pure-filesystem helper resolving `(git_common_dir, worktree_gitdir)` from a repository or
/// linked worktree directory without spawning `git`.
#[must_use]
pub fn resolve_git_common_dir(worktree_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = worktree_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        let common = fs::canonicalize(&dot_git).unwrap_or(dot_git);
        return Some((common.clone(), common));
    }
    if !meta.is_file() || meta.len() > 8192 {
        return None;
    }
    let raw = fs::read_to_string(&dot_git).ok()?;
    let gitdir_line = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("gitdir:"))
        .map(str::trim)?;
    if gitdir_line.is_empty() {
        return None;
    }
    let gitdir_raw = Path::new(gitdir_line);
    let gitdir_abs = if gitdir_raw.is_absolute() {
        gitdir_raw.to_path_buf()
    } else {
        worktree_root.join(gitdir_raw)
    };
    let gitdir = fs::canonicalize(&gitdir_abs).unwrap_or(gitdir_abs);
    let commondir_file = gitdir.join("commondir");
    let common = if let Ok(cd_raw) = fs::read_to_string(&commondir_file) {
        let rel = cd_raw.trim();
        let joined = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            gitdir.join(rel)
        };
        fs::canonicalize(&joined).unwrap_or(joined)
    } else if gitdir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("worktrees")
    {
        gitdir
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| gitdir.clone())
    } else {
        gitdir.clone()
    };
    Some((common, gitdir))
}

fn discover_worktree_roots_for_common_dir(common_git_dir: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut out: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    if let Some(main_root) = common_git_dir.parent()
        && main_root.is_dir()
    {
        let canon = fs::canonicalize(main_root).unwrap_or_else(|_| main_root.to_path_buf());
        out.insert(canon, common_git_dir.to_path_buf());
    }

    let wt_admin = common_git_dir.join("worktrees");
    if let Ok(rd) = fs::read_dir(&wt_admin) {
        for entry in rd.flatten() {
            let admin_dir = entry.path();
            if !admin_dir.is_dir() {
                continue;
            }
            let gitdir_file = admin_dir.join("gitdir");
            let Ok(raw) = fs::read_to_string(&gitdir_file) else {
                continue;
            };
            let wt_dot_git = PathBuf::from(raw.trim());
            let wt_root = if wt_dot_git.file_name().and_then(|n| n.to_str()) == Some(".git") {
                wt_dot_git.parent().map(Path::to_path_buf)
            } else {
                Some(wt_dot_git)
            };
            if let Some(wt) = wt_root
                && wt.is_dir()
            {
                let canon = fs::canonicalize(&wt).unwrap_or(wt);
                out.insert(canon, admin_dir);
            }
        }
    }

    out.into_iter().collect()
}

fn is_cargo_lock_actively_locked(lock_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }

    match OpenOptions::new().read(true).write(true).open(lock_path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => {
                drop(file.unlock());
                false
            }
            Err(std::fs::TryLockError::WouldBlock) => true,
            Err(_) => {
                // On Windows or restricted mounts, try shared lock check before failing closed.
                match file.try_lock_shared() {
                    Ok(()) => {
                        drop(file.unlock());
                        false
                    }
                    Err(std::fs::TryLockError::WouldBlock | std::fs::TryLockError::Error(_)) => {
                        true
                    }
                }
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) if cfg!(windows) && matches!(err.raw_os_error(), Some(32 | 33)) => true,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            match File::open(lock_path) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => {
                        drop(file.unlock());
                        false
                    }
                    Err(std::fs::TryLockError::WouldBlock) => true,
                    Err(_) => match file.try_lock_shared() {
                        Ok(()) => {
                            drop(file.unlock());
                            false
                        }
                        Err(_) => true,
                    },
                },
                Err(_) => true,
            }
        }
        Err(_) => true,
    }
}

fn worktree_skip_reason(
    wt_root: &Path,
    wt_gitdir: &Path,
    active_paths: &[PathBuf],
) -> Option<String> {
    if wt_gitdir.join("index.lock").exists() || wt_root.join(".git").join("index.lock").exists() {
        return Some("active git index.lock present".to_string());
    }
    let target_dir = wt_root.join("target");
    if target_dir.is_dir() {
        let root_lock = target_dir.join(".cargo-lock");
        if is_cargo_lock_actively_locked(&root_lock) {
            return Some("active target/.cargo-lock present".to_string());
        }
        if let Ok(rd) = fs::read_dir(&target_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                let nested_lock = p.join(".cargo-lock");
                if p.is_dir() && is_cargo_lock_actively_locked(&nested_lock) {
                    return Some(format!(
                        "active Cargo lockfile present at {}",
                        nested_lock.display()
                    ));
                }
            }
        }
    }

    let wt_canon = fs::canonicalize(wt_root).unwrap_or_else(|_| wt_root.to_path_buf());
    for active in active_paths {
        let act_canon = fs::canonicalize(active).unwrap_or_else(|_| active.clone());
        if act_canon.starts_with(&wt_canon) {
            return Some(format!(
                "active build or coding-agent process running in {}",
                act_canon.display()
            ));
        }
    }

    None
}

fn collect_dep_dir_files(
    dep_root: &Path,
    dep_kind: &'static str,
    wt_idx: usize,
    by_len: &mut HashMap<(&'static str, u64), Vec<(usize, PathBuf)>>,
) {
    let mut stack = vec![dep_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            if !meta.is_file() || broomie_platform::is_cloud_placeholder_metadata(&meta) {
                continue;
            }
            if p.file_name().and_then(|n| n.to_str()) == Some(".cargo-lock") {
                continue;
            }
            let len = meta.len();
            if len == 0 {
                continue;
            }
            by_len.entry((dep_kind, len)).or_default().push((wt_idx, p));
        }
    }
}

fn collect_active_build_or_agent_paths() -> Vec<PathBuf> {
    let inspector = SysProcessBackend::new();
    let Ok(procs) = inspector.list_processes() else {
        return Vec::new();
    };
    let mut cwds = BTreeSet::new();
    for p in procs {
        let name = p.name.to_ascii_lowercase();
        let is_build_or_agent = matches!(
            name.as_str(),
            "cargo"
                | "rustc"
                | "cc"
                | "clang"
                | "gcc"
                | "ld"
                | "lld"
                | "npm"
                | "pnpm"
                | "yarn"
                | "bun"
                | "node"
                | "uv"
                | "pip"
                | "python"
                | "python3"
                | "git"
                | "claude"
                | "codex"
                | "opencode"
                | "gemini"
                | "cursor"
        );
        if is_build_or_agent && let Some(cwd) = p.cwd {
            cwds.insert(cwd);
        }
    }
    cwds.into_iter().collect()
}

/// Live convenience wrapper around [`deduplicate_worktree_dependency_dirs`] that inspects live
/// running build/coding-agent processes via [`SysProcessBackend`] before deduplicating.
#[must_use]
pub fn deduplicate_worktree_dependency_dirs_live(
    repo_root: Option<&Path>,
    extra_search_roots: &[PathBuf],
    dry_run: bool,
) -> WorktreeReflinkReport {
    let active_paths = collect_active_build_or_agent_paths();
    deduplicate_worktree_dependency_dirs(repo_root, extra_search_roots, &active_paths, dry_run)
}

/// Deduplicates identical files inside `node_modules`, `.venv`, and `target` across sibling Git
/// worktrees sharing `repo_root` using Copy-on-Write reflinks (`FICLONE` / `clonefile` /
/// `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / `FIDEDUPERANGE`).
///
/// **Safety Invariants:**
/// - Skips any worktree with an active `.cargo-lock`, `index.lock`, or running process in
///   `active_worktree_paths`.
/// - **NEVER** falls back to hardlinks across worktrees (preserving independent CoW mutability).
#[must_use]
pub fn deduplicate_worktree_dependency_dirs(
    repo_root: Option<&Path>,
    extra_search_roots: &[PathBuf],
    active_worktree_paths: &[PathBuf],
    dry_run: bool,
) -> WorktreeReflinkReport {
    let mut report = WorktreeReflinkReport {
        repo_root: repo_root.map(Path::to_path_buf),
        dry_run,
        ..Default::default()
    };

    // Discover `(common_git_dir -> BTreeMap<worktree_root, worktree_gitdir>)`.
    let mut clusters_map: BTreeMap<PathBuf, BTreeMap<PathBuf, PathBuf>> = BTreeMap::new();

    if let Some(root) = repo_root
        && let Some((common, gitdir)) = resolve_git_common_dir(root)
    {
        let entry = clusters_map.entry(common.clone()).or_default();
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        entry.insert(canon_root, gitdir);
        for (wt_root, wt_gitdir) in discover_worktree_roots_for_common_dir(&common) {
            entry.entry(wt_root).or_insert(wt_gitdir);
        }
    }

    for search_root in extra_search_roots {
        if !search_root.is_dir() {
            continue;
        }
        let mut stack = vec![(search_root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if let Some((common, gitdir)) = resolve_git_common_dir(&dir) {
                let entry = clusters_map.entry(common.clone()).or_default();
                let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
                entry.insert(canon, gitdir);
                for (wt_root, wt_gitdir) in discover_worktree_roots_for_common_dir(&common) {
                    entry.entry(wt_root).or_insert(wt_gitdir);
                }
                continue;
            }
            if depth >= 3 {
                continue;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for item in rd.flatten() {
                let p = item.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && matches!(name, ".git" | "node_modules" | "target" | ".venv")
                {
                    continue;
                }
                if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    stack.push((p, depth + 1));
                }
            }
        }
    }

    for (common_git_dir, worktrees) in clusters_map {
        let main_root = common_git_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| common_git_dir.clone());
        let mut eligible: Vec<PathBuf> = Vec::new();
        let mut skipped: Vec<(PathBuf, String)> = Vec::new();

        for (wt_root, wt_gitdir) in &worktrees {
            report.scanned_worktrees += 1;
            if let Some(reason) = worktree_skip_reason(wt_root, wt_gitdir, active_worktree_paths) {
                report.active_skipped_worktrees.push(wt_root.clone());
                report
                    .skipped_reasons
                    .push((wt_root.clone(), reason.clone()));
                skipped.push((wt_root.clone(), reason));
            } else {
                eligible.push(wt_root.clone());
            }
        }

        let mut cluster_summary = WorktreeReflinkClusterSummary {
            repo_root: main_root,
            worktrees_inspected: worktrees.len(),
            eligible_worktrees: eligible.clone(),
            skipped_worktrees: skipped,
            files_deduplicated: 0,
            reclaimed_bytes: 0,
        };

        if eligible.len() < 2 {
            report.clusters.push(cluster_summary);
            continue;
        }

        let mut by_len: HashMap<(&'static str, u64), Vec<(usize, PathBuf)>> = HashMap::new();
        for (wt_idx, wt_root) in eligible.iter().enumerate() {
            for &dep_name in WORKTREE_DEPENDENCY_DIR_NAMES {
                let dep_dir = wt_root.join(dep_name);
                if fs::symlink_metadata(&dep_dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    collect_dep_dir_files(&dep_dir, dep_name, wt_idx, &mut by_len);
                }
            }
        }

        for ((_dep_name, len), candidates) in by_len {
            let unique_wts: HashSet<usize> = candidates.iter().map(|(w, _)| *w).collect();
            if unique_wts.len() < 2 {
                continue;
            }

            let mut by_hash: BTreeMap<[u8; 32], Vec<(usize, PathBuf)>> = BTreeMap::new();
            for (wt_idx, path) in candidates {
                if let Ok(hash) = blake3_hash_regular_file(&path, len) {
                    by_hash
                        .entry(*hash.as_bytes())
                        .or_default()
                        .push((wt_idx, path));
                }
            }

            for (_hash, mut group) in by_hash {
                let group_wts: HashSet<usize> = group.iter().map(|(w, _)| *w).collect();
                if group_wts.len() < 2 {
                    continue;
                }
                group.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let keep_path = group[0].1.clone();
                let Ok(keep_meta) = validate_regular_non_symlink(&keep_path, "keep") else {
                    continue;
                };
                #[cfg(target_os = "linux")]
                let keep_phys_ext = linux_cow::query_first_physical_extent(&keep_path);
                #[cfg(not(target_os = "linux"))]
                let keep_phys_ext: Option<(u64, u64)> = None;

                for (wt_idx, target_path) in group.into_iter().skip(1) {
                    if wt_idx == 0 && target_path == keep_path {
                        continue;
                    }
                    let Ok(target_meta) = validate_regular_non_symlink(&target_path, "target")
                    else {
                        report.files_failed += 1;
                        continue;
                    };
                    if same_inode(&keep_path, &keep_meta, &target_path, &target_meta) {
                        report.files_already_shared += 1;
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    if let (Some((kp, kp_len)), Some((tp, tp_len))) = (
                        keep_phys_ext,
                        linux_cow::query_first_physical_extent(&target_path),
                    ) && kp == tp
                        && kp_len >= len
                        && tp_len >= len
                    {
                        report.files_already_shared += 1;
                        continue;
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = keep_phys_ext;

                    if dry_run {
                        report.files_deduplicated += 1;
                        report.total_reclaimed_bytes =
                            report.total_reclaimed_bytes.saturating_add(len);
                        cluster_summary.files_deduplicated += 1;
                        cluster_summary.reclaimed_bytes =
                            cluster_summary.reclaimed_bytes.saturating_add(len);
                        continue;
                    }

                    match try_reflink_atomic(&keep_path, &target_path, &target_meta) {
                        Ok(()) => {
                            report.files_deduplicated += 1;
                            report.total_reclaimed_bytes =
                                report.total_reclaimed_bytes.saturating_add(len);
                            cluster_summary.files_deduplicated += 1;
                            cluster_summary.reclaimed_bytes =
                                cluster_summary.reclaimed_bytes.saturating_add(len);
                        }
                        Err((true, _msg)) => {
                            #[cfg(target_os = "linux")]
                            {
                                match linux_cow::extent_dedupe_fideduperange(
                                    &keep_path,
                                    &target_path,
                                    len,
                                ) {
                                    linux_cow::ExtentDedupeOutcome::Deduped(bytes) => {
                                        if bytes > 0 {
                                            report.files_deduplicated += 1;
                                            report.total_reclaimed_bytes =
                                                report.total_reclaimed_bytes.saturating_add(bytes);
                                            cluster_summary.files_deduplicated += 1;
                                            cluster_summary.reclaimed_bytes = cluster_summary
                                                .reclaimed_bytes
                                                .saturating_add(bytes);
                                        } else {
                                            report.files_already_shared += 1;
                                        }
                                    }
                                    linux_cow::ExtentDedupeOutcome::Unsupported(_) => {
                                        report.files_skipped_unsupported += 1;
                                    }
                                    linux_cow::ExtentDedupeOutcome::Failed(err) => {
                                        report.files_failed += 1;
                                        report.warnings.push(err);
                                    }
                                }
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                report.files_skipped_unsupported += 1;
                            }
                        }
                        Err((false, err)) => {
                            report.files_failed += 1;
                            report.warnings.push(err);
                        }
                    }
                }
            }
        }

        report.clusters.push(cluster_summary);
    }

    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn plan_extent_dedupe_chunks_16mib_and_page_aligned() {
        assert!(plan_extent_dedupe_chunks(0, 4096).is_empty());

        assert_eq!(plan_extent_dedupe_chunks(512, 4096), vec![(0, 512)]);

        let chunk = 16 * 1024 * 1024;
        assert_eq!(plan_extent_dedupe_chunks(chunk, 4096), vec![(0, chunk)]);

        let chunks = plan_extent_dedupe_chunks(chunk * 2 + 12_345, 4096);
        assert_eq!(
            chunks,
            vec![(0, chunk), (chunk, chunk), (chunk * 2, 12_345)]
        );
        for (idx, &(off, len)) in chunks.iter().enumerate() {
            assert_eq!(off % 4096, 0, "chunk offset {off} must be 4096-aligned");
            assert!(len <= chunk);
            if idx + 1 < chunks.len() {
                assert_eq!(len % 4096, 0);
            }
        }
        let total: u64 = chunks.iter().map(|&(_, len)| len).sum();
        assert_eq!(total, chunk * 2 + 12_345);
    }

    #[test]
    fn rotational_sysfs_check_detects_ssd_zero() {
        assert!(is_sysfs_rotational_zero("0\n"));
        assert!(is_sysfs_rotational_zero("0"));
        assert!(!is_sysfs_rotational_zero("1\n"));
        assert!(!is_sysfs_rotational_zero(""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fideduperange_abi_constants_and_safe_probe() {
        assert_eq!(linux_cow::FIDEDUPERANGE, 0xC018_9436);
        assert_eq!(std::mem::size_of::<linux_cow::FileDedupeRangeInfo>(), 32);
        assert_eq!(
            std::mem::size_of::<linux_cow::FileDedupeRangeWithOneInfo>(),
            56
        );

        let tmp = tempfile::tempdir().unwrap();
        let keep = tmp.path().join("keep.bin");
        let dup = tmp.path().join("dup.bin");
        let payload = vec![0xABu8; 16 * 1024];
        fs::write(&keep, &payload).unwrap();
        fs::write(&dup, &payload).unwrap();

        let dry = deduplicate_group_zero_loss(
            &keep,
            std::slice::from_ref(&dup),
            DedupeAction::ExtentDedupe,
            true,
        );
        assert_eq!(dry.succeeded_count, 1);
        assert_eq!(dry.total_reclaimed_bytes, payload.len() as u64);

        let live = deduplicate_group_zero_loss(
            &keep,
            std::slice::from_ref(&dup),
            DedupeAction::ExtentDedupe,
            false,
        );
        assert_eq!(live.failed_count, 0, "unexpected error: {live:?}");
        assert_eq!(live.succeeded_count + live.skipped_unsupported_count, 1);
        assert_eq!(fs::read(&keep).unwrap(), payload);
        assert_eq!(fs::read(&dup).unwrap(), payload);
    }

    #[test]
    fn refs_duplicate_extents_chunks_align_tail_to_cluster_and_bound_under_4gib() {
        let cluster = 65_536u64;
        let len = 5u64 * 1024 * 1024 * 1024 + 123; // > 4 GiB with unaligned tail (3 chunks of <= 2 GiB)
        let chunks = plan_refs_duplicate_extents_chunks(len, cluster);
        assert_eq!(chunks.len(), 3);
        let max_chunk = (REFS_MAX_DUP_CHUNK_BYTES / cluster).max(1) * cluster;
        assert_eq!(chunks[0], (0, max_chunk));
        assert_eq!(chunks[1], (max_chunk, max_chunk));
        assert_eq!(chunks[2].0, max_chunk * 2);
        assert_eq!(chunks[2].1 % cluster, 0);
        let total: u64 = chunks.iter().map(|&(_, chunk_len)| chunk_len).sum();
        assert!(total >= len && total - len < cluster);
    }
}
