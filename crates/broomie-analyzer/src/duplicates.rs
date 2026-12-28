use std::cell::RefCell;
use std::collections::HashMap;
#[cfg(any(unix, windows))]
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
pub use crate::reflink::{
    DedupeAction, ZeroLossDedupeItemResult, ZeroLossDedupeReport, deduplicate_group_zero_loss,
};

const PREFIX_HASH_BYTES: usize = 4096;
const SAMPLE_CHUNK_BYTES: usize = PREFIX_HASH_BYTES;
const THREE_POINT_MIN_BYTES: u64 = (SAMPLE_CHUNK_BYTES as u64) * 3;
const FULL_HASH_BUF_BYTES: usize = 65536;

thread_local! {
    static HASH_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; FULL_HASH_BUF_BYTES]);
}

fn open_file_for_hashing(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW);
        match opts.open(path) {
            Ok(file) => Ok(file),
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
                let mut fallback = std::fs::OpenOptions::new();
                fallback.read(true).custom_flags(libc::O_NOFOLLOW);
                fallback.open(path)
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        opts.open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        opts.open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        File::open(path)
    }
}

#[cfg(target_os = "linux")]
struct FadviseGuard {
    file: File,
}

#[cfg(target_os = "linux")]
impl FadviseGuard {
    fn new(file: File, sequential: bool) -> Self {
        if sequential {
            // SAFETY: `file.as_raw_fd()` is an open file descriptor owned by `self.file`.
            let _ =
                unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
        }
        Self { file }
    }
}

#[cfg(target_os = "linux")]
impl Drop for FadviseGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file.as_raw_fd()` is an open file descriptor owned by `self.file`;
        // `POSIX_FADV_DONTNEED` hints the kernel to drop clean page-cache pages after hashing.
        let _ =
            unsafe { libc::posix_fadvise(self.file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
}

fn read_up_to(file: &mut File, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < dst.len() {
        match file.read(&mut dst[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// A group of files sharing identical size and full BLAKE3 content hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Lowercase hexadecimal BLAKE3 digest.
    pub hash_hex: String,
    /// Size of each file in the group, in bytes.
    pub file_size: u64,
    /// Paths of all identical files in this group.
    pub paths: Vec<PathBuf>,
    /// Reclaimable bytes if one copy is kept: `file_size * (paths.len() - 1)`.
    pub wasted_bytes: u64,
}

/// Summary report from 2-phase BLAKE3 duplicate file detection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicateReport {
    /// Total regular non-symlink files inspected.
    pub scanned_files: u64,
    /// Detected duplicate file groups sorted by `wasted_bytes` descending.
    pub groups: Vec<DuplicateGroup>,
    /// Total wasted bytes across all duplicate groups.
    pub total_wasted_bytes: u64,
}

/// Summary report of empty directories and broken symlinks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HygieneScanReport {
    /// Empty directories discovered under the scanned root.
    pub empty_dirs: Vec<PathBuf>,
    /// Symlinks whose targets do not exist.
    pub broken_symlinks: Vec<PathBuf>,
}

fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev" | "/run"))
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            path.to_str(),
            Some(
                "/dev"
                    | "/net"
                    | "/home"
                    | "/System/Volumes/Data"
                    | "/System/Volumes/Preboot"
                    | "/System/Volumes/VM"
                    | "/System/Volumes/Recovery"
                    | "/System/Volumes/Update"
                    | "/System/Volumes/iSCPreboot"
                    | "/System/Volumes/Hardware"
                    | "/System/Volumes/xarts"
            )
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        false
    }
}

fn allocated_wasted_unit_bytes(path: &Path, meta: &std::fs::Metadata, logical_len: u64) -> u64 {
    // Cap at `logical_len` so normal dense files report exact logical size (never rounded up to
    // filesystem block size) while sparse files report their true allocated on-disk bytes.
    crate::disk_tree::physical_allocated_bytes(path, meta).min(logical_len)
}

#[derive(Default)]
struct DupPhase1Acc {
    scanned_files: u64,
    by_size: HashMap<u64, Vec<(PathBuf, u64)>>,
    #[cfg(unix)]
    hardlinks: Vec<(PathBuf, u64, u64, u64, u64)>,
}

impl DupPhase1Acc {
    fn is_empty(&self) -> bool {
        #[cfg(unix)]
        {
            self.scanned_files == 0 && self.by_size.is_empty() && self.hardlinks.is_empty()
        }
        #[cfg(not(unix))]
        {
            self.scanned_files == 0 && self.by_size.is_empty()
        }
    }

    fn merge(&mut self, other: Self) {
        self.scanned_files = self.scanned_files.saturating_add(other.scanned_files);
        for (sz, paths) in other.by_size {
            self.by_size.entry(sz).or_default().extend(paths);
        }
        #[cfg(unix)]
        self.hardlinks.extend(other.hardlinks);
    }
}

fn collect_dup_candidates_parallel(
    start_dir: PathBuf,
    root_dev: u64,
    min_size_bytes: u64,
    cancel: &CancellationToken,
) -> Result<DupPhase1Acc, AnalyzerError> {
    let parts: std::sync::Mutex<Vec<DupPhase1Acc>> = std::sync::Mutex::new(Vec::new());

    fn walk_dup_scope<'s>(
        scope: &rayon::Scope<'s>,
        start_dir: PathBuf,
        root_dev: u64,
        min_size_bytes: u64,
        cancel: &'s CancellationToken,
        parts: &'s std::sync::Mutex<Vec<DupPhase1Acc>>,
    ) {
        let mut acc = DupPhase1Acc::default();
        let mut stack = vec![start_dir];
        #[cfg(not(unix))]
        let _ = root_dev;

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                return;
            }
            let Ok(rd) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            let mut subdirs = Vec::new();
            for entry_res in rd {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.file_type().is_symlink()
                    || crate::disk_tree::is_windows_reparse_point_metadata(&meta)
                {
                    continue;
                }
                let path = entry.path();
                if meta.is_dir() {
                    if is_virtual_pseudo_fs_root(&path)
                        || broomie_platform::is_cloud_placeholder_metadata(&meta)
                    {
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if meta.dev() != root_dev {
                            continue;
                        }
                    }
                    subdirs.push(path);
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                if broomie_platform::is_cloud_placeholder_metadata(&meta) {
                    tracing::debug!(path = %path.display(), "skipping cloud-only placeholder during duplicate scan");
                    continue;
                }
                let size = meta.len();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 {
                        let alloc_bytes = allocated_wasted_unit_bytes(&path, &meta, size);
                        acc.hardlinks
                            .push((path, size, alloc_bytes, meta.dev(), meta.ino()));
                        continue;
                    }
                }
                acc.scanned_files = acc.scanned_files.saturating_add(1);
                if size >= min_size_bytes {
                    let alloc_bytes = allocated_wasted_unit_bytes(&path, &meta, size);
                    acc.by_size
                        .entry(size)
                        .or_default()
                        .push((path, alloc_bytes));
                }
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                let mut iter = subdirs.into_iter();
                if let Some(first) = iter.next() {
                    stack.push(first);
                }
                for s in iter {
                    scope.spawn(move |inner_scope| {
                        walk_dup_scope(inner_scope, s, root_dev, min_size_bytes, cancel, parts);
                    });
                }
            } else {
                stack.extend(subdirs);
            }
        }

        if !acc.is_empty()
            && let Ok(mut guard) = parts.lock()
        {
            guard.push(acc);
        }
    }

    rayon::scope(|scope| {
        walk_dup_scope(scope, start_dir, root_dev, min_size_bytes, cancel, &parts);
    });

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut merged = DupPhase1Acc::default();
    if let Ok(mut guard) = parts.lock() {
        for part in guard.drain(..) {
            merged.merge(part);
        }
    }
    Ok(merged)
}

fn hash_prefix(
    path: &Path,
    expected_size: u64,
    cancel: &CancellationToken,
) -> Result<blake3::Hash, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    let mut file = open_file_for_hashing(path)?;
    if let Ok(meta) = file.metadata()
        && (!meta.is_file() || meta.len() != expected_size)
    {
        return Err(AnalyzerError::Io(std::io::Error::other(
            "file size changed during duplicate scan",
        )));
    }
    HASH_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < PREFIX_HASH_BYTES {
            buf.resize(PREFIX_HASH_BYTES, 0);
        }
        let n = read_up_to(&mut file, &mut buf[..PREFIX_HASH_BYTES])?;
        Ok(blake3::hash(&buf[..n]))
    })
}

fn hash_sample_3pt(
    path: &Path,
    expected_size: u64,
    prefix_hash: blake3::Hash,
    cancel: &CancellationToken,
) -> Result<blake3::Hash, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    let mut file = open_file_for_hashing(path)?;
    if let Ok(meta) = file.metadata()
        && (!meta.is_file() || meta.len() != expected_size)
    {
        return Err(AnalyzerError::Io(std::io::Error::other(
            "file size changed during duplicate scan",
        )));
    }

    let mid_offset = (expected_size / 2).saturating_sub((SAMPLE_CHUNK_BYTES / 2) as u64);
    let suffix_offset = expected_size.saturating_sub(SAMPLE_CHUNK_BYTES as u64);
    // `[0..PREFIX_HASH_BYTES]` was already hashed in Phase 2a; seed with `prefix_hash` and
    // only sample the middle and suffix windows (no `POSIX_FADV_DONTNEED` churn on small reads).
    let offsets = [mid_offset, suffix_offset];

    HASH_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < SAMPLE_CHUNK_BYTES {
            buf.resize(SAMPLE_CHUNK_BYTES, 0);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(prefix_hash.as_bytes());
        for offset in offsets {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            file.seek(SeekFrom::Start(offset))?;
            let n = read_up_to(&mut file, &mut buf[..SAMPLE_CHUNK_BYTES])?;
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize())
    })
}

fn hash_full(
    path: &Path,
    expected_size: u64,
    cancel: &CancellationToken,
) -> Result<blake3::Hash, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    let file = open_file_for_hashing(path)?;
    if let Ok(meta) = file.metadata()
        && (!meta.is_file() || meta.len() != expected_size)
    {
        return Err(AnalyzerError::Io(std::io::Error::other(
            "file size changed during duplicate scan",
        )));
    }
    #[cfg(target_os = "linux")]
    let mut guard = FadviseGuard::new(file, true);
    #[cfg(target_os = "linux")]
    let file_ref = &mut guard.file;
    #[cfg(not(target_os = "linux"))]
    let mut file = file;
    #[cfg(not(target_os = "linux"))]
    let file_ref = &mut file;

    HASH_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < FULL_HASH_BUF_BYTES {
            buf.resize(FULL_HASH_BUF_BYTES, 0);
        }
        let mut hasher = blake3::Hasher::new();
        let mut total_read = 0u64;
        loop {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let n = match file_ref.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnalyzerError::Io(err)),
            };
            total_read = total_read.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        if total_read != expected_size {
            return Err(AnalyzerError::Io(std::io::Error::other(
                "file size changed during full hash",
            )));
        }
        Ok(hasher.finalize())
    })
}

/// Performs 2-phase BLAKE3 duplicate file detection under `root`:
/// 1. Groups regular non-symlink files `>= min_size_bytes` by file size.
/// 2. Computes a 4 KiB prefix BLAKE3 hash, then parallel full BLAKE3 hashes only on
///    size+prefix collisions.
pub fn find_duplicates(
    root: &Path,
    min_size_bytes: u64,
    cancel: &CancellationToken,
) -> Result<DuplicateReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg_attr(not(unix), allow(unused_variables))]
    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let phase1 = collect_dup_candidates_parallel(walk_root, root_dev, min_size_bytes, cancel)?;
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg(unix)]
    let phase1 = {
        let mut phase1 = phase1;
        if !phase1.hardlinks.is_empty() {
            phase1.hardlinks.sort_by(|a, b| a.0.cmp(&b.0));
            let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
            for (path, size, alloc_bytes, dev, ino) in std::mem::take(&mut phase1.hardlinks) {
                if !seen_hardlinks.insert((dev, ino)) {
                    continue;
                }
                phase1.scanned_files = phase1.scanned_files.saturating_add(1);
                if size >= min_size_bytes {
                    phase1
                        .by_size
                        .entry(size)
                        .or_default()
                        .push((path, alloc_bytes));
                }
            }
        }
        phase1
    };

    #[cfg(windows)]
    let phase1 = {
        let mut phase1 = phase1;
        let mut seen_win_ids: HashSet<(u32, u32, u32)> = HashSet::new();
        for entries in phase1.by_size.values_mut() {
            if entries.len() < 2 {
                continue;
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut deduped = Vec::with_capacity(entries.len());
            for (path, alloc_bytes) in std::mem::take(entries) {
                if let Some(id) = crate::reflink::windows_file_identity(&path) {
                    if seen_win_ids.insert(id) {
                        deduped.push((path, alloc_bytes));
                    } else {
                        phase1.scanned_files = phase1.scanned_files.saturating_sub(1);
                    }
                } else {
                    deduped.push((path, alloc_bytes));
                }
            }
            *entries = deduped;
        }
        phase1
    };

    let scanned_files = phase1.scanned_files;
    let by_size = phase1.by_size;

    // Phase 2a: 4 KiB prefix hash in parallel for size buckets with >= 2 files.
    let mut alloc_by_path: HashMap<PathBuf, u64> = HashMap::new();
    let mut size_candidates: Vec<(u64, PathBuf)> = Vec::new();
    for (size, entries) in by_size {
        if entries.len() < 2 {
            continue;
        }
        for (p, alloc_bytes) in entries {
            alloc_by_path.insert(p.clone(), alloc_bytes);
            size_candidates.push((size, p));
        }
    }

    let prefix_results: Vec<Option<(u64, blake3::Hash, PathBuf)>> = size_candidates
        .into_par_iter()
        .map(|(size, path)| {
            if cancel.is_cancelled() {
                return None;
            }
            match hash_prefix(&path, size, cancel) {
                Ok(h) => Some((size, h, path)),
                Err(AnalyzerError::Cancelled) => None,
                Err(err) => {
                    tracing::debug!(path = %path.display(), error = %err, "prefix hash skipped");
                    None
                }
            }
        })
        .collect();

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut by_prefix: HashMap<(u64, blake3::Hash), Vec<PathBuf>> = HashMap::new();
    for item in prefix_results.into_iter().flatten() {
        by_prefix.entry((item.0, item.1)).or_default().push(item.2);
    }

    // Phase 2b: 3-point sample hash (seeded with prefix hash + middle + suffix) for large
    // prefix collisions, followed by full parallel BLAKE3 hash only on surviving collisions.
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut sample_candidates: Vec<(u64, blake3::Hash, PathBuf)> = Vec::new();
    let mut full_candidates: Vec<(u64, PathBuf)> = Vec::new();

    for ((size, prefix_hash), mut paths) in by_prefix {
        if paths.len() < 2 {
            continue;
        }
        if size <= PREFIX_HASH_BYTES as u64 {
            // Entire file fit within the prefix window.
            paths.sort();
            let wasted_bytes = paths[1..].iter().fold(0u64, |acc, p| {
                acc.saturating_add(alloc_by_path.get(p).copied().unwrap_or(size))
            });
            groups.push(DuplicateGroup {
                hash_hex: prefix_hash.to_hex().to_string(),
                file_size: size,
                paths,
                wasted_bytes,
            });
        } else if size <= THREE_POINT_MIN_BYTES {
            for p in paths {
                full_candidates.push((size, p));
            }
        } else {
            for p in paths {
                sample_candidates.push((size, prefix_hash, p));
            }
        }
    }

    if !sample_candidates.is_empty() {
        let sample_results: Vec<Option<(u64, blake3::Hash, PathBuf)>> = sample_candidates
            .into_par_iter()
            .map(|(size, prefix_hash, path)| {
                if cancel.is_cancelled() {
                    return None;
                }
                match hash_sample_3pt(&path, size, prefix_hash, cancel) {
                    Ok(h) => Some((size, h, path)),
                    Err(AnalyzerError::Cancelled) => None,
                    Err(err) => {
                        tracing::debug!(path = %path.display(), error = %err, "3-point sample hash skipped");
                        None
                    }
                }
            })
            .collect();

        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let mut by_sample: HashMap<(u64, blake3::Hash), Vec<PathBuf>> = HashMap::new();
        for item in sample_results.into_iter().flatten() {
            by_sample.entry((item.0, item.1)).or_default().push(item.2);
        }
        for ((size, _sample_hash), paths) in by_sample {
            if paths.len() >= 2 {
                for p in paths {
                    full_candidates.push((size, p));
                }
            }
        }
    }

    crate::reflink::sort_candidates_by_physical_extent(&mut full_candidates);

    let full_results: Vec<Option<(u64, blake3::Hash, PathBuf)>> = full_candidates
        .into_par_iter()
        .map(|(size, path)| {
            if cancel.is_cancelled() {
                return None;
            }
            match hash_full(&path, size, cancel) {
                Ok(h) => Some((size, h, path)),
                Err(AnalyzerError::Cancelled) => None,
                Err(err) => {
                    tracing::debug!(path = %path.display(), error = %err, "full hash skipped");
                    None
                }
            }
        })
        .collect();

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut by_full: HashMap<(u64, blake3::Hash), Vec<PathBuf>> = HashMap::new();
    for item in full_results.into_iter().flatten() {
        by_full.entry((item.0, item.1)).or_default().push(item.2);
    }

    for ((size, full_hash), mut paths) in by_full {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let wasted_bytes = paths[1..].iter().fold(0u64, |acc, p| {
            acc.saturating_add(alloc_by_path.get(p).copied().unwrap_or(size))
        });
        groups.push(DuplicateGroup {
            hash_hex: full_hash.to_hex().to_string(),
            file_size: size,
            paths,
            wasted_bytes,
        });
    }

    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| b.file_size.cmp(&a.file_size))
            .then_with(|| a.hash_hex.cmp(&b.hash_hex))
    });

    let total_wasted_bytes = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));

    Ok(DuplicateReport {
        scanned_files,
        groups,
        total_wasted_bytes,
    })
}

/// Finds empty directories and broken symlinks (`symlink_metadata` succeeds, target `exists()` is
/// `false`) under `root`.
pub fn find_empty_and_broken(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<HygieneScanReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg_attr(not(unix), allow(unused_variables))]
    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    #[derive(Default)]
    struct HygieneAcc {
        empty_dirs: Vec<PathBuf>,
        broken_symlinks: Vec<PathBuf>,
    }

    impl HygieneAcc {
        fn is_empty(&self) -> bool {
            self.empty_dirs.is_empty() && self.broken_symlinks.is_empty()
        }

        fn merge(&mut self, other: Self) {
            self.empty_dirs.extend(other.empty_dirs);
            self.broken_symlinks.extend(other.broken_symlinks);
        }
    }

    fn walk_hygiene_parallel(
        start_dir: PathBuf,
        check_self_empty: bool,
        root_dev: u64,
        cancel: &CancellationToken,
    ) -> Result<HygieneAcc, AnalyzerError> {
        let parts: std::sync::Mutex<Vec<HygieneAcc>> = std::sync::Mutex::new(Vec::new());

        fn walk_hygiene_scope<'s>(
            scope: &rayon::Scope<'s>,
            start_dir: PathBuf,
            check_self_empty: bool,
            root_dev: u64,
            cancel: &'s CancellationToken,
            parts: &'s std::sync::Mutex<Vec<HygieneAcc>>,
        ) {
            let mut acc = HygieneAcc::default();
            let mut stack = vec![(start_dir, check_self_empty)];
            #[cfg(not(unix))]
            let _ = root_dev;

            while let Some((dir_path, is_non_root)) = stack.pop() {
                if cancel.is_cancelled() {
                    return;
                }
                let Ok(rd) = std::fs::read_dir(&dir_path) else {
                    continue;
                };
                let mut had_any = false;
                let mut subdirs = Vec::new();
                for entry_res in rd {
                    had_any = true;
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    let path = entry.path();
                    let meta_ft = meta.file_type();
                    if meta_ft.is_symlink()
                        || crate::disk_tree::is_windows_reparse_point_metadata(&meta)
                    {
                        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
                            continue;
                        }
                        if let Err(err) = std::fs::metadata(&path)
                            && err.kind() == std::io::ErrorKind::NotFound
                        {
                            acc.broken_symlinks.push(path);
                        }
                    } else if meta_ft.is_dir() {
                        if is_virtual_pseudo_fs_root(&path)
                            || broomie_platform::is_cloud_placeholder_metadata(&meta)
                        {
                            continue;
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            if meta.dev() != root_dev {
                                continue;
                            }
                        }
                        subdirs.push(path);
                    }
                }
                if !had_any && is_non_root {
                    acc.empty_dirs.push(dir_path);
                } else if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    let mut iter = subdirs.into_iter();
                    if let Some(first) = iter.next() {
                        stack.push((first, true));
                    }
                    for s in iter {
                        scope.spawn(move |inner_scope| {
                            walk_hygiene_scope(inner_scope, s, true, root_dev, cancel, parts);
                        });
                    }
                } else {
                    for s in subdirs {
                        stack.push((s, true));
                    }
                }
            }

            if !acc.is_empty()
                && let Ok(mut guard) = parts.lock()
            {
                guard.push(acc);
            }
        }

        rayon::scope(|scope| {
            walk_hygiene_scope(scope, start_dir, check_self_empty, root_dev, cancel, &parts);
        });

        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let mut merged = HygieneAcc::default();
        if let Ok(mut guard) = parts.lock() {
            for part in guard.drain(..) {
                merged.merge(part);
            }
        }
        Ok(merged)
    }

    let mut acc = walk_hygiene_parallel(walk_root, false, root_dev, cancel)?;
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    acc.empty_dirs.sort();
    acc.broken_symlinks.sort();

    Ok(HygieneScanReport {
        empty_dirs: acc.empty_dirs,
        broken_symlinks: acc.broken_symlinks,
    })
}

/// Returns `true` if `path` resides inside a transient/ephemeral folder such as `Downloads`,
/// `tmp`/`temp`, `Trash`/`.Trash`/`$Recycle.Bin`, or `.cache`/`Caches`.
///
/// Purely lexical across both POSIX `/` and Windows `\` separators.
#[must_use]
pub fn is_ephemeral_duplicate_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let mut parts: Vec<&str> = raw.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    // Inspect parent directory segments only, not the basename itself.
    if !parts.is_empty() {
        parts.pop();
    }
    parts.into_iter().any(|seg| {
        seg.eq_ignore_ascii_case("downloads")
            || seg.eq_ignore_ascii_case("tmp")
            || seg.eq_ignore_ascii_case("temp")
            || seg.eq_ignore_ascii_case("trash")
            || seg.eq_ignore_ascii_case(".trash")
            || seg.eq_ignore_ascii_case("$recycle.bin")
            || seg.eq_ignore_ascii_case(".cache")
            || seg.eq_ignore_ascii_case("caches")
    })
}

/// Smart keeper comparator for choosing which copy in a duplicate group to retain.
///
/// Returns [`std::cmp::Ordering::Less`] when `a` is preferred over `b`:
/// 1. Paths outside ephemeral folders (`Downloads`, `tmp`, `Trash`, `.cache`, etc.) win.
/// 2. Shorter paths (fewer segments, then fewer bytes) win.
/// 3. Older modification timestamps (`Some(older)` before `Some(newer)`, `Some` before `None`) win.
/// 4. Deterministic normalized lexicographical tie-breaker.
#[must_use]
pub fn compare_duplicate_keepers(
    a: &Path,
    a_mtime: Option<std::time::SystemTime>,
    b: &Path,
    b_mtime: Option<std::time::SystemTime>,
) -> std::cmp::Ordering {
    let a_ephem = is_ephemeral_duplicate_path(a);
    let b_ephem = is_ephemeral_duplicate_path(b);
    let ord = a_ephem.cmp(&b_ephem);
    if ord != std::cmp::Ordering::Equal {
        return ord;
    }

    let a_raw = a.to_string_lossy().replace('\\', "/");
    let b_raw = b.to_string_lossy().replace('\\', "/");
    let a_depth = a_raw.split('/').filter(|s| !s.is_empty()).count();
    let b_depth = b_raw.split('/').filter(|s| !s.is_empty()).count();
    let ord = a_depth
        .cmp(&b_depth)
        .then_with(|| a_raw.len().cmp(&b_raw.len()));
    if ord != std::cmp::Ordering::Equal {
        return ord;
    }

    let ord = match (a_mtime, b_mtime) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    };
    if ord != std::cmp::Ordering::Equal {
        return ord;
    }

    a_raw.cmp(&b_raw)
}

/// Selects the preferred keeper path from `paths` using [`compare_duplicate_keepers`] and
/// read-only `symlink_metadata` modification timestamps.
#[must_use]
pub fn select_best_duplicate_keeper(paths: &[PathBuf]) -> Option<&Path> {
    let mut best: Option<(&Path, Option<std::time::SystemTime>)> = None;
    for path in paths {
        let mtime = std::fs::symlink_metadata(path)
            .ok()
            .and_then(|m| m.modified().ok());
        match best {
            None => best = Some((path.as_path(), mtime)),
            Some((cur_path, cur_mtime)) => {
                if compare_duplicate_keepers(path.as_path(), mtime, cur_path, cur_mtime)
                    == std::cmp::Ordering::Less
                {
                    best = Some((path.as_path(), mtime));
                }
            }
        }
    }
    best.map(|(p, _)| p)
}

#[cfg(test)]
mod keeper_tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn smart_keeper_prefers_stable_then_shortest_then_oldest_cross_platform() {
        let old = Some(UNIX_EPOCH + Duration::from_secs(1_600_000_000));
        let new = Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000));

        assert!(is_ephemeral_duplicate_path(Path::new(
            "/home/alice/Downloads/archive.zip"
        )));
        assert!(is_ephemeral_duplicate_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Temp\file.bin"
        )));
        assert!(is_ephemeral_duplicate_path(Path::new(
            "/home/alice/.local/share/Trash/files/photo.jpg"
        )));
        assert!(is_ephemeral_duplicate_path(Path::new(
            "/home/alice/.cache/foo/bar.bin"
        )));
        assert!(!is_ephemeral_duplicate_path(Path::new(
            "/home/alice/Documents/downloads_notes.txt"
        )));

        // Stable older or newer beats ephemeral even when ephemeral is shorter.
        assert_eq!(
            compare_duplicate_keepers(
                Path::new("/home/alice/Documents/Archive/report.pdf"),
                new,
                Path::new("/tmp/report.pdf"),
                old,
            ),
            std::cmp::Ordering::Less
        );

        // Windows-style ephemeral Downloads loses to stable archive path.
        assert_eq!(
            compare_duplicate_keepers(
                Path::new(r"D:\Archive\report.pdf"),
                new,
                Path::new(r"C:\Users\Alice\Downloads\report.pdf"),
                old,
            ),
            std::cmp::Ordering::Less
        );

        // Among stable paths, shorter path wins over deeply nested backup copy.
        assert_eq!(
            compare_duplicate_keepers(
                Path::new("/home/alice/docs/a.pdf"),
                new,
                Path::new("/home/alice/docs/backup/copy/a.pdf"),
                old,
            ),
            std::cmp::Ordering::Less
        );

        // Equal depth & length: oldest modification timestamp wins.
        assert_eq!(
            compare_duplicate_keepers(
                Path::new("/home/alice/docs/b.pdf"),
                old,
                Path::new("/home/alice/docs/a.pdf"),
                new,
            ),
            std::cmp::Ordering::Less
        );
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn hygiene_and_duplicate_scans_handle_broken_and_cyclic_symlinks() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        let sub = root.join("sub");
        let empty = sub.join("empty_dir");
        std::fs::create_dir_all(&empty).unwrap();

        let payload = vec![0x5Au8; 4096];
        let real_a = sub.join("a.bin");
        let real_b = sub.join("b.bin");
        std::fs::write(&real_a, &payload).unwrap();
        std::fs::write(&real_b, &payload).unwrap();

        // Broken symlink, self-referential symlink cycle, and valid directory symlink cycle.
        let broken = sub.join("broken.link");
        let cycle_dir = sub.join("cycle_to_root");
        let file_link = sub.join("link_to_a.bin");
        symlink(root.join("missing_target"), &broken).unwrap();
        symlink(root, &cycle_dir).unwrap();
        symlink(&real_a, &file_link).unwrap();

        let cancel = CancellationToken::new();
        let hygiene = find_empty_and_broken(root, &cancel).unwrap();
        assert_eq!(hygiene.empty_dirs, vec![empty]);
        assert_eq!(hygiene.broken_symlinks, vec![broken]);

        let dupes = find_duplicates(root, 1024, &cancel).unwrap();
        assert_eq!(dupes.groups.len(), 1);
        assert_eq!(dupes.groups[0].paths.len(), 2);
        assert!(
            !dupes.groups[0].paths.iter().any(|p| p == &file_link),
            "symlink to duplicate file must not be counted as a third copy"
        );
    }

    #[test]
    fn find_empty_and_broken_ignores_permission_denied_symlink_targets() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses POSIX permission bits.
        // SAFETY: `geteuid` takes no pointers and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let restricted = root.join("restricted");
        std::fs::create_dir_all(&restricted).unwrap();
        let target = restricted.join("secret.txt");
        std::fs::write(&target, b"secret").unwrap();

        let eacces_link = root.join("eacces.link");
        let missing_link = root.join("missing.link");
        symlink(&target, &eacces_link).unwrap();
        symlink(root.join("does_not_exist"), &missing_link).unwrap();

        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o000)).unwrap();
        let cancel = CancellationToken::new();
        let report = find_empty_and_broken(root, &cancel).unwrap();
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            !report.broken_symlinks.contains(&eacces_link),
            "PermissionDenied symlink target must not be classified as broken"
        );
        assert!(report.broken_symlinks.contains(&missing_link));
    }
}
