use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rayon::prelude::*;
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

use super::aggregation::{modified_utc, probe_entry_identity_and_phys};
use super::policy::{
    FirmlinkWalkPolicy, collect_live_firmlink_policy, is_virtual_pseudo_fs_root,
    is_windows_reparse_point_metadata,
};
#[cfg(target_os = "macos")]
use super::walkers_macos::macos_bulk;
use super::{LargeFileEntry, LargeOldFilter};

#[derive(Debug, Clone)]
pub(super) struct BoundedLargeFile(pub(super) LargeFileEntry);

impl PartialEq for BoundedLargeFile {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for BoundedLargeFile {}

impl PartialOrd for BoundedLargeFile {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BoundedLargeFile {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_large_file_best_first(&self.0, &other.0)
    }
}

#[must_use]
pub(super) const fn effective_large_file_rank_bytes(entry: &LargeFileEntry) -> u64 {
    if entry.is_cloud_placeholder {
        0
    } else {
        entry.allocated_bytes
    }
}

pub(super) fn compare_large_file_best_first(a: &LargeFileEntry, b: &LargeFileEntry) -> Ordering {
    effective_large_file_rank_bytes(b)
        .cmp(&effective_large_file_rank_bytes(a))
        .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        .then_with(|| b.age_days.cmp(&a.age_days))
        .then_with(|| a.path.cmp(&b.path))
}

pub(super) fn push_large_bounded(
    heap: &mut BinaryHeap<BoundedLargeFile>,
    top: usize,
    cand: BoundedLargeFile,
) {
    if top == 0 {
        return;
    }
    if heap.len() < top {
        heap.push(cand);
    } else if let Some(mut worst) = heap.peek_mut()
        && cand < *worst
    {
        *worst = cand;
    }
}

#[derive(Debug, Clone)]
pub(super) struct LargeOldHardlinkCandidate {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) entry: LargeFileEntry,
}

#[derive(Default)]
pub(super) struct LargeOldAcc {
    pub(super) heap: BinaryHeap<BoundedLargeFile>,
    pub(super) hardlinks: Vec<LargeOldHardlinkCandidate>,
}

impl LargeOldAcc {
    pub(super) fn with_capacity(top: usize) -> Self {
        Self {
            heap: BinaryHeap::with_capacity(top),
            hardlinks: Vec::new(),
        }
    }

    pub(super) fn merge(&mut self, other: Self, top: usize) {
        for item in other.heap {
            push_large_bounded(&mut self.heap, top, item);
        }
        self.hardlinks.extend(other.hardlinks);
    }
}

pub(super) fn finalize_large_old_acc(mut acc: LargeOldAcc, top: usize) -> Vec<LargeFileEntry> {
    if !acc.hardlinks.is_empty() {
        acc.hardlinks
            .sort_by(|a, b| a.entry.path.cmp(&b.entry.path));
        let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
        for cand in acc.hardlinks {
            if seen_hardlinks.insert((cand.dev, cand.ino)) {
                push_large_bounded(&mut acc.heap, top, BoundedLargeFile(cand.entry));
            }
        }
    }

    let mut matches: Vec<LargeFileEntry> = acc.heap.into_iter().map(|e| e.0).collect();
    matches.sort_by(compare_large_file_best_first);
    matches
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn large_file_allocated_bytes(path: &Path, meta: &Metadata, cluster_size: u64) -> u64 {
    probe_entry_identity_and_phys(path, meta, cluster_size, false).3
}

fn find_large_old_dir_parallel(
    start_dir: PathBuf,
    expected_dev: u64,
    cluster_size: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    filter: &LargeOldFilter,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<LargeOldAcc, AnalyzerError> {
    let mut acc = LargeOldAcc::with_capacity(filter.top);
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let child_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_windows_reparse_point_metadata(&meta) {
                continue;
            }
            if meta.is_dir() {
                if firmlink_policy.is_twin(&child_path)
                    || is_virtual_pseudo_fs_root(&child_path)
                    || is_windows_reparse_point_metadata(&meta)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(meta.dev()),
                        false,
                    ) else {
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                subdirs.push((child_path, next_dev));
                continue;
            }
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || is_windows_reparse_point_metadata(&meta)
            {
                continue;
            }
            let is_cloud_placeholder =
                broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
            if is_cloud_placeholder && !filter.include_cloud_placeholders {
                continue;
            }
            let size_bytes = meta.len();
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            let Some(modified_at) = modified_utc(&meta) else {
                continue;
            };
            let age_days = now
                .signed_duration_since(modified_at)
                .num_days()
                .max(0)
                .cast_unsigned();
            if let Some(min_age) = filter.min_age_days
                && age_days < min_age
            {
                continue;
            }
            let (dev, ino, is_hardlink, allocated_bytes) = probe_entry_identity_and_phys(
                &child_path,
                &meta,
                cluster_size,
                is_cloud_placeholder,
            );
            if !is_cloud_placeholder && allocated_bytes < filter.min_size_bytes {
                continue;
            }
            let effective_alloc = if is_cloud_placeholder {
                0
            } else {
                allocated_bytes
            };
            if acc.heap.len() == filter.top
                && let Some(worst) = acc.heap.peek()
                && (effective_alloc, size_bytes)
                    < (
                        effective_large_file_rank_bytes(&worst.0),
                        worst.0.size_bytes,
                    )
            {
                continue;
            }
            let cloud_provider = if is_cloud_placeholder {
                broomie_platform::detect_cloud_provider_for_path(&child_path)
                    .map(|p| p.display_name().to_string())
            } else {
                None
            };
            let entry_rec = LargeFileEntry {
                path: child_path,
                size_bytes,
                allocated_bytes,
                is_cloud_placeholder,
                cloud_provider,
                age_days,
                modified_at,
            };
            if is_hardlink {
                acc.hardlinks.push(LargeOldHardlinkCandidate {
                    dev,
                    ino,
                    entry: entry_rec,
                });
            } else {
                push_large_bounded(&mut acc.heap, filter.top, BoundedLargeFile(entry_rec));
            }
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub_acc = subdirs
                .into_par_iter()
                .try_fold(
                    || LargeOldAcc::with_capacity(filter.top),
                    |mut local, (sub, sub_dev)| {
                        let part = find_large_old_dir_parallel(
                            sub,
                            sub_dev,
                            cluster_size,
                            firmlink_policy,
                            filter,
                            now,
                            cancel,
                        )?;
                        local.merge(part, filter.top);
                        Ok::<LargeOldAcc, AnalyzerError>(local)
                    },
                )
                .try_reduce(
                    || LargeOldAcc::with_capacity(filter.top),
                    |mut a, b| {
                        a.merge(b, filter.top);
                        Ok(a)
                    },
                )?;
            acc.merge(sub_acc, filter.top);
        } else {
            stack.extend(subdirs);
        }
    }

    Ok(acc)
}

/// Finds files under `root` matching size and age criteria in `filter`, sorted largest-first
/// by allocated/hardlink-deduped bytes (with apparent bytes preserved in metadata) and truncated
/// to `filter.top`.
pub fn find_large_old_files(
    root: &Path,
    filter: &LargeOldFilter,
    cancel: &CancellationToken,
) -> Result<Vec<LargeFileEntry>, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if filter.top == 0 || !root_meta.is_dir() {
        return Ok(Vec::new());
    }

    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some(matches) = macos_bulk::try_find_large_old_files_bulk(
            &walk_root,
            &root_meta,
            &firmlink_policy,
            filter,
            now,
            cancel,
        ) {
            return Ok(matches);
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;
    #[cfg(windows)]
    let cluster_size = super::walkers_windows::query_windows_volume_cluster_size(&walk_root);
    #[cfg(not(windows))]
    let cluster_size = 4096u64;

    let acc = find_large_old_dir_parallel(
        walk_root,
        root_dev,
        cluster_size,
        &firmlink_policy,
        filter,
        now,
        cancel,
    )?;
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    Ok(finalize_large_old_acc(acc, filter.top))
}
