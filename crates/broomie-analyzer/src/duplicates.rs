use std::collections::HashMap;
#[cfg(unix)]
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use jwalk::WalkDir;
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

fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    cancel: &CancellationToken,
) -> WalkDir {
    let cancel_walk = cancel.clone();
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
    WalkDir::new(root)
        .parallelism(jwalk::Parallelism::RayonNewPool(threads))
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            if cancel_walk.is_cancelled() {
                children.clear();
                return;
            }
            children.retain_mut(|res| {
                let Ok(entry) = res else {
                    return true;
                };
                if !entry.file_type.is_dir() {
                    return true;
                }
                let entry_path = entry.path();
                #[cfg(unix)]
                {
                    if is_virtual_pseudo_fs_root(&entry_path) {
                        return false;
                    }
                    if let Some(expected_dev) = root_dev {
                        use std::os::unix::fs::MetadataExt;
                        if let Ok(meta) = entry.metadata()
                            && meta.dev() != expected_dev
                        {
                            entry.read_children = None;
                            return false;
                        }
                    }
                    true
                }
                #[cfg(not(unix))]
                {
                    !is_virtual_pseudo_fs_root(&entry_path)
                }
            });
        })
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
        Some(root_meta.dev())
    };
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let mut scanned_files: u64 = 0;
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during duplicate scan");
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %entry.path().display(), error = %err, "skipping metadata error");
                continue;
            }
        };

        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            tracing::debug!(path = %entry.path().display(), "skipping cloud-only placeholder during duplicate scan");
            continue;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                continue;
            }
        }

        scanned_files = scanned_files.saturating_add(1);
        let size = meta.len();
        if size < min_size_bytes {
            continue;
        }
        by_size.entry(size).or_default().push(entry.path());
    }

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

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
        Some(root_meta.dev())
    };
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let mut empty_dirs = Vec::new();
    let mut broken_symlinks = Vec::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during hygiene scan");
                continue;
            }
        };

        let path = entry.path();
        let ft = entry.file_type();

        if ft.is_symlink() {
            if std::fs::symlink_metadata(&path).is_ok() && !path.exists() {
                broken_symlinks.push(path);
            }
        } else if ft.is_dir()
            && entry.depth > 0
            && let Ok(mut rd) = std::fs::read_dir(&path)
            && rd.next().is_none()
        {
            empty_dirs.push(path);
        }
    }

    empty_dirs.sort();
    broken_symlinks.sort();

    Ok(HygieneScanReport {
        empty_dirs,
        broken_symlinks,
    })
}
