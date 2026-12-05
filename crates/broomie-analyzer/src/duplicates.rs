use std::collections::HashMap;
#[cfg(unix)]
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
pub use crate::reflink::{
    DedupeAction, ZeroLossDedupeItemResult, ZeroLossDedupeReport, deduplicate_group_zero_loss,
};

const PREFIX_HASH_BYTES: usize = 4096;
const FULL_HASH_BUF_BYTES: usize = 65536;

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
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

#[derive(Default)]
struct DupPhase1Acc {
    scanned_files: u64,
    by_size: HashMap<u64, Vec<PathBuf>>,
    #[cfg(unix)]
    hardlinks: Vec<(PathBuf, u64, u64, u64)>,
}

impl DupPhase1Acc {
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
    let mut acc = DupPhase1Acc::default();
    let mut stack = vec![start_dir];
    #[cfg(not(unix))]
    let _ = root_dev;

    while let Some(dir_path) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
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
                    acc.hardlinks.push((path, size, meta.dev(), meta.ino()));
                    continue;
                }
            }
            acc.scanned_files = acc.scanned_files.saturating_add(1);
            if size >= min_size_bytes {
                acc.by_size.entry(size).or_default().push(path);
            }
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub = subdirs
                .into_par_iter()
                .try_fold(DupPhase1Acc::default, |mut fold, s| {
                    let part =
                        collect_dup_candidates_parallel(s, root_dev, min_size_bytes, cancel)?;
                    fold.merge(part);
                    Ok::<DupPhase1Acc, AnalyzerError>(fold)
                })
                .try_reduce(DupPhase1Acc::default, |mut a, b| {
                    a.merge(b);
                    Ok(a)
                })?;
            acc.merge(sub);
        } else {
            stack.extend(subdirs);
        }
    }

    Ok(acc)
}

fn hash_prefix(
    path: &Path,
    expected_size: u64,
    cancel: &CancellationToken,
) -> Result<blake3::Hash, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    if broomie_platform::is_cloud_placeholder(path) {
        return Err(AnalyzerError::Unsupported(format!(
            "skipping cloud-only placeholder '{}'",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    if let Ok(meta) = file.metadata()
        && meta.len() != expected_size
    {
        return Err(AnalyzerError::Io(std::io::Error::other(
            "file size changed during duplicate scan",
        )));
    }
    let mut buf = [0u8; PREFIX_HASH_BYTES];
    let mut total_read = 0usize;
    while total_read < PREFIX_HASH_BYTES {
        let n = file.read(&mut buf[total_read..])?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    Ok(blake3::hash(&buf[..total_read]))
}

fn hash_full(path: &Path, cancel: &CancellationToken) -> Result<blake3::Hash, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    if broomie_platform::is_cloud_placeholder(path) {
        return Err(AnalyzerError::Unsupported(format!(
            "skipping cloud-only placeholder '{}'",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF_BYTES];
    loop {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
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
            for (path, size, dev, ino) in std::mem::take(&mut phase1.hardlinks) {
                if !seen_hardlinks.insert((dev, ino)) {
                    continue;
                }
                phase1.scanned_files = phase1.scanned_files.saturating_add(1);
                if size >= min_size_bytes {
                    phase1.by_size.entry(size).or_default().push(path);
                }
            }
        }
        phase1
    };

    let scanned_files = phase1.scanned_files;
    let by_size = phase1.by_size;

    // Phase 2a: 4 KiB prefix hash in parallel for size buckets with >= 2 files.
    let size_candidates: Vec<(u64, PathBuf)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .flat_map(|(size, paths)| paths.into_iter().map(move |p| (size, p)))
        .collect();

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

    // Phase 2b: full parallel BLAKE3 hash only for size+prefix collisions.
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut full_candidates: Vec<(u64, PathBuf)> = Vec::new();

    for ((size, prefix_hash), mut paths) in by_prefix {
        if paths.len() < 2 {
            continue;
        }
        if size <= PREFIX_HASH_BYTES as u64 {
            // Entire file fit within the prefix window.
            paths.sort();
            let wasted_bytes = size.saturating_mul((paths.len() - 1) as u64);
            groups.push(DuplicateGroup {
                hash_hex: prefix_hash.to_hex().to_string(),
                file_size: size,
                paths,
                wasted_bytes,
            });
        } else {
            for p in paths {
                full_candidates.push((size, p));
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
            match hash_full(&path, cancel) {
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
        let wasted_bytes = size.saturating_mul((paths.len() - 1) as u64);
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
        let mut acc = HygieneAcc::default();
        let mut stack = vec![(start_dir, check_self_empty)];
        #[cfg(not(unix))]
        let _ = root_dev;

        while let Some((dir_path, is_non_root)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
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
                let path = entry.path();
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink() {
                    if !path.exists() {
                        acc.broken_symlinks.push(path);
                    }
                } else if ft.is_dir() {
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
                let sub = subdirs
                    .into_par_iter()
                    .try_fold(HygieneAcc::default, |mut fold, s| {
                        let part = walk_hygiene_parallel(s, true, root_dev, cancel)?;
                        fold.merge(part);
                        Ok::<HygieneAcc, AnalyzerError>(fold)
                    })
                    .try_reduce(HygieneAcc::default, |mut a, b| {
                        a.merge(b);
                        Ok(a)
                    })?;
                acc.merge(sub);
            } else {
                for s in subdirs {
                    stack.push((s, true));
                }
            }
        }
        Ok(acc)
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
