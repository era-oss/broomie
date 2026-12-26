mod aggregation;
mod insights;
mod large_old;
mod mft;
mod policy;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
mod walkers_linux;
#[cfg(target_os = "macos")]
mod walkers_macos;
#[cfg(target_os = "windows")]
mod walkers_windows;

use std::collections::{BTreeMap, HashSet};
use std::ops::{BitOr, BitOrAssign};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU8;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
use crate::space_lens::{
    AgeMatrixCell, ExtensionBreakdownEntry, FlatFileEntry, MimeHistogramEntry,
};

/// Throttled progress update emitted during long disk tree scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskScanProgress {
    /// Total non-directory entries inspected so far.
    pub scanned_files: u64,
    /// Total allocated bytes accumulated so far.
    pub found_bytes: u64,
}

/// Recursive `ncdu`-style disk usage tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTreeNode {
    /// File or directory basename.
    pub name: String,
    /// Full path to this entry.
    pub path: PathBuf,
    /// Allocated physical size in bytes (`blocks() * 512` on Unix, `len()` elsewhere).
    pub size_bytes: u64,
    /// Apparent file size in bytes (`metadata.len()`), summed recursively for directories.
    pub apparent_bytes: u64,
    /// Total regular/non-directory files contained recursively.
    pub file_count: u64,
    /// Total subdirectories contained recursively.
    pub dir_count: u64,
    /// Whether this node is a directory.
    pub is_dir: bool,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
    /// Child nodes sorted by `size_bytes` descending.
    pub children: Vec<DiskTreeNode>,
}

/// Filter parameters for finding large and/or old files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LargeOldFilter {
    /// Minimum apparent file size in bytes.
    pub min_size_bytes: u64,
    /// Optional minimum age in days since last modification.
    pub min_age_days: Option<u64>,
    /// Maximum number of entries to return.
    pub top: usize,
    /// Whether to include `0 B local` cloud-only dataless placeholders (OneDrive/iCloud).
    #[serde(default)]
    pub include_cloud_placeholders: bool,
}

/// A file matching [`LargeOldFilter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    /// Full path to the file.
    pub path: PathBuf,
    /// Apparent file size in bytes.
    pub size_bytes: u64,
    /// Actual allocated local SSD bytes (`0` for cloud-only placeholders).
    #[serde(default)]
    pub allocated_bytes: u64,
    /// Whether this entry is a cloud-only dataless placeholder (`0` local bytes).
    #[serde(default)]
    pub is_cloud_placeholder: bool,
    /// Detected cloud provider name when `is_cloud_placeholder` is `true` (e.g. `"OneDrive"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
    /// Age in whole days since `modified_at`.
    pub age_days: u64,
    /// Last modification timestamp.
    pub modified_at: DateTime<Utc>,
}

impl LargeFileEntry {
    /// Returns actual local SSD bytes occupied by this file (`0` for cloud-only placeholders).
    #[must_use]
    pub const fn local_bytes(&self) -> u64 {
        if self.is_cloud_placeholder {
            0
        } else if self.allocated_bytes > 0 {
            self.allocated_bytes
        } else {
            self.size_bytes
        }
    }
}

/// Summary of cloud-only placeholder files (`SF_DATALESS` / Cloud Filter) encountered during
/// a disk scan without triggering cloud downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskTreeCloudStats {
    /// Number of cloud-only placeholder files encountered (counted as `0` allocated bytes).
    pub placeholder_files: u64,
    /// Total logical/apparent size of those cloud-only placeholder files in bytes.
    pub placeholder_apparent_bytes: u64,
}

/// Maximum number of unreadable (`EACCES`/`EPERM`) directory paths captured per scan.
pub const MAX_UNREADABLE_PATHS: usize = 200;
const PRECOMPACT_FLAT_TOP_N: usize = 1000;

/// Bitflags describing special filesystem provenance on a [`DiskTreeNode`] path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeProvenanceFlags(pub u16);

impl NodeProvenanceFlags {
    /// Normal filesystem node with no special accounting caveats.
    pub const NONE: Self = Self(0);
    /// Directory is a different mount point skipped to stay on the root filesystem.
    pub const SKIPPED_MOUNT: Self = Self(1 << 0);
    /// Directory is a macOS APFS firmlink twin under `/System/Volumes/Data` skipped to avoid double counting.
    pub const FIRMLINK_TWIN: Self = Self(1 << 1);
    /// File is an additional hardlink to an already-counted inode.
    pub const HARDLINK_DUPLICATE: Self = Self(1 << 2);
    /// File is an APFS copy-on-write clone sharing all blocks with an already-counted file.
    pub const APFS_CLONE: Self = Self(1 << 3);
    /// File is sparse (`apparent_bytes > size_bytes * 1.5`).
    pub const SPARSE_FILE: Self = Self(1 << 4);
    /// Directory could not be traversed due to `EACCES` / `EPERM` permissions.
    pub const PERMISSION_DENIED: Self = Self(1 << 5);
    /// Directory or file resides in a sibling Git worktree dependency cache eligible for CoW reflink dedup.
    pub const REFLINK_RECLAIMABLE: Self = Self(1 << 6);
    /// File is a cloud-only dataless placeholder (`SF_DATALESS` / Cloud Filter) occupying `0 B` locally.
    pub const CLOUD_PLACEHOLDER: Self = Self(1 << 7);

    const HIGH_PRIORITY_MASK: u16 = Self::PERMISSION_DENIED.0
        | Self::SKIPPED_MOUNT.0
        | Self::FIRMLINK_TWIN.0
        | Self::CLOUD_PLACEHOLDER.0
        | Self::REFLINK_RECLAIMABLE.0;

    /// Returns `true` if any set flag is a high-priority structural or safety caveat that must
    /// not be dropped by eager leaf-provenance capping during traversal.
    #[must_use]
    pub(crate) const fn is_high_priority(self) -> bool {
        (self.0 & Self::HIGH_PRIORITY_MASK) != 0
    }

    /// Returns the raw bitmask value.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when no flags are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets all bits from `other` into `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Returns the union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for NodeProvenanceFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NodeProvenanceFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Companion metadata and pre-compacted Space Lens 3.0 indices returned by [`scan_disk_tree_full`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskTreeScanExtras {
    /// Cloud-only placeholder counts and apparent bytes.
    pub cloud_stats: DiskTreeCloudStats,
    /// Total count of directories skipped due to `EACCES` / `EPERM`.
    pub permission_denied_count: u64,
    /// Sample of unreadable directory paths (capped at [`MAX_UNREADABLE_PATHS`]).
    pub unreadable_paths: Vec<PathBuf>,
    /// Special provenance flags keyed by path (`SKIPPED_MOUNT`, `FIRMLINK_TWIN`, `SPARSE_FILE`, `CLOUD_PLACEHOLDER`, etc.).
    pub provenance_by_path: BTreeMap<PathBuf, NodeProvenanceFlags>,
    /// Pre-compacted top files ordered by allocated bytes (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_allocated_flat: Vec<FlatFileEntry>,
    /// Pre-compacted top files ordered by apparent bytes (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_flat: Vec<FlatFileEntry>,
    /// Pre-compacted full-tree extension breakdown under `Allocated` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_extensions: Vec<ExtensionBreakdownEntry>,
    /// Pre-compacted full-tree extension breakdown under `Apparent` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_extensions: Vec<ExtensionBreakdownEntry>,
    /// Pre-compacted full-tree year × month age matrix (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_age_matrix: Vec<AgeMatrixCell>,
    /// Pre-compacted full-tree year × month age matrix under `Apparent` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_age_matrix: Vec<AgeMatrixCell>,
    /// Pre-compacted full-tree MIME/category histogram (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_mime_histogram: Vec<MimeHistogramEntry>,
    /// Pre-compacted full-tree MIME/category histogram under `Apparent` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_mime_histogram: Vec<MimeHistogramEntry>,
    /// Estimated bytes reclaimable via Copy-on-Write worktree dependency reflinking (`node_modules`, `.venv`, `target`).
    #[serde(default)]
    pub reflink_reclaimable_bytes: u64,
}

impl DiskTreeScanExtras {
    /// Populates all `precompacted_*` Space Lens 3.0 indices from the full uncompacted `tree`.
    pub fn populate_precompacted_indices(&mut self, tree: &DiskTreeNode, top_n: usize) {
        let indices = crate::space_lens::build_precompacted_indices(tree, top_n);
        self.precompacted_allocated_flat = indices.allocated_flat;
        self.precompacted_apparent_flat = indices.apparent_flat;
        self.precompacted_extensions = indices.allocated_extensions;
        self.precompacted_apparent_extensions = indices.apparent_extensions;
        self.precompacted_age_matrix = indices.age_matrix;
        self.precompacted_apparent_age_matrix = indices.apparent_age_matrix;
        self.precompacted_mime_histogram = indices.mime_histogram;
        self.precompacted_apparent_mime_histogram = indices.apparent_mime_histogram;
        let _ = crate::space_lens::estimate_worktree_reflink_overlay(tree, self);
    }

    pub(crate) fn record_provenance(&mut self, path: PathBuf, flag: NodeProvenanceFlags) {
        if flag.is_empty() {
            return;
        }
        if let Some(existing) = self.provenance_by_path.get_mut(&path) {
            *existing |= flag;
        } else if flag.is_high_priority()
            || self.provenance_by_path.len() < aggregation::MAX_IPC_PROVENANCE_ENTRIES
        {
            self.provenance_by_path.insert(path, flag);
        }
    }

    pub(crate) fn record_permission_denied(&mut self, path: PathBuf) {
        self.permission_denied_count = self.permission_denied_count.saturating_add(1);
        if self.unreadable_paths.len() < MAX_UNREADABLE_PATHS
            && !self.unreadable_paths.contains(&path)
        {
            self.unreadable_paths.push(path.clone());
        }
        self.record_provenance(path, NodeProvenanceFlags::PERMISSION_DENIED);
    }
}

pub(crate) fn physical_allocated_bytes(path: &Path, meta: &std::fs::Metadata) -> u64 {
    aggregation::physical_size(meta, || path.to_path_buf(), 4096)
}

/// Returns `true` if `name` ends with a sparse VM/container disk image extension.
#[must_use]
pub fn is_sparse_container_ext(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        ".vhdx",
        ".vhd",
        ".qcow2",
        ".vmdk",
        ".vdi",
        ".raw",
        ".img",
        ".sparseimage",
        ".sparsebundle",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Returns `true` when a regular non-placeholder file is sparse (`apparent > physical * 1.5`)
/// and either has positive allocated blocks or uses a sparse container extension (e.g. `.vhdx`, `data.img`).
#[must_use]
pub fn is_sparse_file_entry(
    name: &str,
    is_dir: bool,
    is_placeholder: bool,
    size_bytes: u64,
    apparent_bytes: u64,
) -> bool {
    !is_dir
        && !is_placeholder
        && apparent_bytes > size_bytes.saturating_mul(3) / 2
        && (size_bytes > 0 || is_sparse_container_ext(name))
}

/// Computes the set of APFS firmlink twin paths to skip under `root` from raw `/usr/share/firmlinks` content.
#[must_use]
pub fn compute_firmlink_twin_set(root: &Path, firmlinks_raw: &str) -> HashSet<PathBuf> {
    let parsed = broomie_platform::parse_apfs_firmlinks(firmlinks_raw);
    broomie_platform::firmlink_twin_exclusions(root, &parsed)
        .into_iter()
        .collect()
}

/// High-value heavy directory or storage bucket surfaced for user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenSpaceInsight {
    /// Stable identifier for this insight category.
    pub id: String,
    /// Human-readable display label.
    pub label: String,
    /// Directory path on disk.
    pub path: PathBuf,
    /// Physical disk usage in bytes.
    pub size_bytes: u64,
    /// Actionable guidance for reviewing or reclaiming space safely.
    pub hint: String,
}

/// APFS clone metadata returned for copy-on-write files on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsCloneInfo {
    /// APFS clone/data-stream identifier (`ATTR_CMNEXT_CLONEID`).
    pub clone_id: u64,
    /// Whether `EF_SHARES_ALL_BLOCKS` is set (file shares all data blocks with a clone).
    pub shares_all_blocks: bool,
}

/// Tracks seen APFS full-block clones `(dev, clone_id)` so subsequent unmutated clones
/// do not inflate physical or apparent disk usage.
#[derive(Debug, Default)]
pub struct ApfsCloneTracker {
    seen_clones: HashSet<(u64, u64)>,
}

impl ApfsCloneTracker {
    /// Creates an empty clone tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `info` represents a clone sharing all blocks with a previously seen
    /// file on the same device (`dev`).
    pub fn is_duplicate_full_clone(&mut self, dev: u64, info: ApfsCloneInfo) -> bool {
        info.shares_all_blocks
            && info.clone_id != 0
            && !self.seen_clones.insert((dev, info.clone_id))
    }
}

/// Queries APFS clone metadata (`ATTR_CMNEXT_CLONEID` / `EF_SHARES_ALL_BLOCKS`) for `path` on macOS.
#[cfg(target_os = "macos")]
pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
    macos_apfs::query_apfs_clone_info(path)
}

/// Scans `root` in parallel (`jwalk`/`rayon`) and builds a recursive [`DiskTreeNode`] tree
/// sorted by `size_bytes` descending, respecting `max_depth` and `cancel`.
pub fn scan_disk_tree(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<DiskTreeNode, AnalyzerError> {
    scan_disk_tree_with_cloud_stats(root, max_depth, cancel).map(|(tree, _stats)| tree)
}

/// Scans `root` like [`scan_disk_tree`], also returning [`DiskTreeCloudStats`] tracking
/// cloud-only placeholders (`SF_DATALESS` / Windows Cloud Filter) whose allocated bytes are
/// counted as `0`.
pub fn scan_disk_tree_with_cloud_stats(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<(DiskTreeNode, DiskTreeCloudStats), AnalyzerError> {
    scan_disk_tree_with_progress(root, max_depth, cancel, None)
}

/// Scans `root` recursively using parallel workers while invoking an optional throttled
/// `on_progress` callback for long-running scans (`>= 250ms` and `>= 4096` files).
pub fn scan_disk_tree_with_progress(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
) -> Result<(DiskTreeNode, DiskTreeCloudStats), AnalyzerError> {
    scan_disk_tree_full_inner(root, max_depth, cancel, on_progress, false)
        .map(|(tree, extras)| (tree, extras.cloud_stats))
}

/// Full Space Lens 3.0 scan returning `(DiskTreeNode, DiskTreeScanExtras)` with cloud stats,
/// `EACCES`/`EPERM` unreadable paths (capped at 200), per-path provenance flags, and pre-compacted
/// full-tree flat/extension/age/MIME indices computed before IPC compaction.
pub fn scan_disk_tree_full(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
) -> Result<(DiskTreeNode, DiskTreeScanExtras), AnalyzerError> {
    scan_disk_tree_full_inner(root, max_depth, cancel, on_progress, true)
}

fn scan_disk_tree_full_inner(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
    populate_precompacted: bool,
) -> Result<(DiskTreeNode, DiskTreeScanExtras), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some((tree, mut extras)) = windows_mft::try_scan_ntfs_volume(root, max_depth, cancel)
        {
            if populate_precompacted {
                extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
            }
            return Ok((tree, extras));
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "NTFS MFT fast path skipped or failed; falling back to parallel read_dir scanner"
        );
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if !root_meta.is_dir() {
        let is_file = root_meta.is_file();
        let mut extras = DiskTreeScanExtras::default();
        let is_placeholder =
            is_file && broomie_platform::is_cloud_placeholder_metadata_at(root, &root_meta);
        if is_placeholder {
            extras.record_provenance(root.to_path_buf(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
            extras.cloud_stats.placeholder_files = 1;
            extras.cloud_stats.placeholder_apparent_bytes = root_meta.len();
        }
        let phys = if is_placeholder {
            0
        } else {
            #[cfg(windows)]
            let cluster_size = walkers_windows::query_windows_volume_cluster_size(root);
            #[cfg(not(windows))]
            let cluster_size = 4096u64;
            physical_size(&root_meta, || root.to_path_buf(), cluster_size)
        };
        let apparent = root_meta.len();
        let name = node_name(root);
        if is_sparse_file_entry(&name, false, is_placeholder, phys, apparent) {
            extras.record_provenance(root.to_path_buf(), NodeProvenanceFlags::SPARSE_FILE);
        }
        let tree = DiskTreeNode {
            name,
            path: root.to_path_buf(),
            size_bytes: phys,
            apparent_bytes: apparent,
            file_count: u64::from(is_file),
            dir_count: 0,
            is_dir: false,
            modified_at: modified_utc(&root_meta),
            children: Vec::new(),
        };
        if populate_precompacted {
            extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
        }
        return Ok((tree, extras));
    }

    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let progress = ScanProgressTracker::new(on_progress);
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some((tree, mut extras)) = macos_bulk::try_scan_disk_tree_getattrlistbulk(
            root,
            &walk_root,
            &root_meta,
            max_depth,
            &firmlink_policy,
            &progress,
            cancel,
        ) {
            if populate_precompacted {
                extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
            }
            return Ok((tree, extras));
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "macOS getattrlistbulk fast path skipped or failed; falling back to parallel read_dir scanner"
        );
    }

    #[cfg(target_os = "linux")]
    {
        match linux_statx::try_scan_disk_tree_linux_statx(
            root,
            &walk_root,
            &root_meta,
            max_depth,
            &firmlink_policy,
            &progress,
            cancel,
        ) {
            Ok(Some((tree, mut extras))) => {
                if populate_precompacted {
                    extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
                }
                return Ok((tree, extras));
            }
            Ok(None) => {}
            Err(linux_statx::StatxScanError::Cancelled) => return Err(AnalyzerError::Cancelled),
            Err(linux_statx::StatxScanError::Unsupported) => {}
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "Linux statx/dirfd fast path skipped or unsupported; falling back to parallel read_dir scanner"
        );
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    let keep_limit = max_depth.unwrap_or(usize::MAX);
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    let apfs_state = AtomicU8::new(0);
    #[cfg(windows)]
    let cluster_size = walkers_windows::query_windows_volume_cluster_size(&walk_root);
    #[cfg(not(windows))]
    let cluster_size = 4096u64;

    let (mut tree, mut extras, shared_candidates) = scan_dir_kept_parallel(
        walk_root,
        root.to_path_buf(),
        node_name(root),
        modified_utc(&root_meta),
        0,
        keep_limit,
        root_dev,
        cluster_size,
        &firmlink_policy,
        &apfs_state,
        &progress,
        cancel,
    )?;

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
    if populate_precompacted {
        extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
    }
    Ok((tree, extras))
}

pub use aggregation::{
    MAX_IPC_DISK_EXTRAS_BYTES, MAX_IPC_DISK_TREE_BYTES, MAX_IPC_DISK_TREE_NODES,
    MAX_IPC_EXTENSION_ENTRIES, MAX_IPC_PROVENANCE_ENTRIES, compact_disk_extras_for_ipc,
    compact_disk_tree_for_ipc, compact_disk_tree_for_ipc_within_bytes, count_disk_tree_nodes,
};
pub use insights::collect_hidden_space_insights;
pub use large_old::find_large_old_files;
pub use mft::{
    MftExtendedRecord, MftRecordEntry, NtfsBootSector, NtfsDataRun,
    build_disk_tree_from_extended_mft_records, build_disk_tree_from_extended_mft_slice,
    build_disk_tree_from_mft_records, build_disk_tree_from_mft_records_with_max_depth,
    merge_extended_mft_records, parse_extended_mft_records_from_slice, parse_mft_data_runs,
    parse_mft_records_from_slice, parse_ntfs_boot_sector, resolve_mft_root_frn,
};

pub(crate) use aggregation::node_name;
pub(crate) use policy::{is_windows_reparse_point_metadata, prepare_safe_walk};

// `scan_disk_tree_full_inner` builds `ScanProgressTracker` and finalizes shared candidates on every
// platform (the Windows MFT path falls through to the same parallel walker), so these stay
// unconditional; the three names below are only reached from the Unix/post-getattrlist paths.
use aggregation::{ScanProgressTracker, finalize_shared_candidates_into_tree};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use aggregation::{SharedFileCandidate, SubtreeAccumulator, merge_scan_extras, sort_disk_children};
use aggregation::{modified_utc, physical_size, scan_dir_kept_parallel};
#[cfg(target_os = "macos")]
use insights::{MeasureSharedCandidate, finalize_measured_shared};
#[cfg(target_os = "macos")]
use large_old::{
    BoundedLargeFile, LargeOldAcc, LargeOldHardlinkCandidate, effective_large_file_rank_bytes,
    finalize_large_old_acc, push_large_bounded,
};
#[cfg(target_os = "windows")]
use mft::{
    WIN_CLOUD_PLACEHOLDER_MASK, extract_mft_record_data_runs, parse_extended_mft_records_into,
    windows_filetime_to_utc,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use policy::FirmlinkWalkPolicy;
use policy::collect_live_firmlink_policy;
#[cfg(target_os = "macos")]
use policy::{is_virtual_pseudo_fs_root, macos_apfs};
#[cfg(target_os = "linux")]
use walkers_linux::linux_statx;
#[cfg(target_os = "macos")]
use walkers_macos::macos_bulk;
#[cfg(target_os = "windows")]
use walkers_windows::windows_mft;
