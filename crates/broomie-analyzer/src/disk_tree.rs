use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering as AtomicOrdering};
use std::time::Instant;

use broomie_platform::StandardPaths;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeOldFilter {
    /// Minimum apparent file size in bytes.
    pub min_size_bytes: u64,
    /// Optional minimum age in days since last modification.
    pub min_age_days: Option<u64>,
    /// Maximum number of entries to return.
    pub top: usize,
}

/// A file matching [`LargeOldFilter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    /// Full path to the file.
    pub path: PathBuf,
    /// Apparent file size in bytes.
    pub size_bytes: u64,
    /// Age in whole days since `modified_at`.
    pub age_days: u64,
    /// Last modification timestamp.
    pub modified_at: DateTime<Utc>,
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

#[cfg(target_os = "macos")]
mod macos_apfs {
    use std::ffi::{c_char, c_int, c_ulong, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::ApfsCloneInfo;

    pub(super) const ATTR_BIT_MAP_COUNT: u16 = 5;
    pub(super) const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    pub(super) const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
    pub(super) const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
    pub(super) const FSOPT_NOFOLLOW: c_ulong = 0x0000_0001;
    pub(super) const FSOPT_ATTR_CMN_EXTENDED: c_ulong = 0x0000_0020;
    pub(super) const EF_SHARES_ALL_BLOCKS: u64 = 0x0000_0040;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct CloneAttrBuf {
        length: u32,
        returned: AttributeSet,
        clone_id: u64,
        ext_flags: u64,
    }

    unsafe extern "C" {
        fn getattrlist(
            path: *const c_char,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: c_ulong,
        ) -> c_int;
        fn getattrlistat(
            dirfd: c_int,
            path: *const c_char,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: c_ulong,
        ) -> c_int;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum CloneProbeOutcome {
        Clone(ApfsCloneInfo),
        NotClone,
        UnsupportedFs,
    }

    fn parse_clone_attr_buf(buf: &CloneAttrBuf) -> CloneProbeOutcome {
        if (buf.length as usize) < std::mem::size_of::<CloneAttrBuf>() {
            return CloneProbeOutcome::UnsupportedFs;
        }
        let required_bits = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
        if (buf.returned.forkattr & required_bits) != required_bits {
            return CloneProbeOutcome::UnsupportedFs;
        }
        if buf.clone_id == 0 {
            return CloneProbeOutcome::NotClone;
        }
        CloneProbeOutcome::Clone(ApfsCloneInfo {
            clone_id: buf.clone_id,
            shares_all_blocks: (buf.ext_flags & EF_SHARES_ALL_BLOCKS) != 0,
        })
    }

    /// Queries APFS clone metadata relative to an open directory descriptor (`getattrlistat`),
    /// avoiding heap `PathBuf::join` allocations and full path lookups.
    pub(super) fn query_apfs_clone_info_at(
        dirfd: c_int,
        entry_name: &std::ffi::OsStr,
    ) -> CloneProbeOutcome {
        let bytes = entry_name.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return CloneProbeOutcome::NotClone;
        }
        let mut stack_buf = [0u8; 256];
        let mut heap_buf: Vec<u8> = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
        };
        let mut buf = CloneAttrBuf::default();

        // SAFETY: `dirfd` is an open directory descriptor, `c_ptr` points to a NUL-terminated
        // filename buffer valid for this call, `attr_list` uses `ATTR_BIT_MAP_COUNT`, and `buf`
        // is writable for `size_of::<CloneAttrBuf>()` bytes.
        let rc = unsafe {
            getattrlistat(
                dirfd,
                c_ptr,
                (&raw mut attr_list).cast::<c_void>(),
                (&raw mut buf).cast::<c_void>(),
                std::mem::size_of::<CloneAttrBuf>(),
                FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
            )
        };
        if rc != 0 {
            return CloneProbeOutcome::NotClone;
        }
        parse_clone_attr_buf(&buf)
    }

    /// Queries APFS `ATTR_CMNEXT_CLONEID` and `ATTR_CMNEXT_EXT_FLAGS` via `getattrlist`.
    /// Returns `None` on non-APFS volumes or when the filesystem does not support clone IDs.
    pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return None;
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf: Vec<u8> = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
        };
        let mut buf = CloneAttrBuf::default();

        // SAFETY: `c_ptr` points to a NUL-terminated buffer (`stack_buf` or `heap_buf`) valid
        // for the duration of this call; `attr_list` is initialized with `ATTR_BIT_MAP_COUNT`;
        // `buf` is zero-initialized `CloneAttrBuf` whose exact byte size is passed as `attr_buf_size`.
        let rc = unsafe {
            getattrlist(
                c_ptr,
                (&raw mut attr_list).cast::<c_void>(),
                (&raw mut buf).cast::<c_void>(),
                std::mem::size_of::<CloneAttrBuf>(),
                FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
            )
        };

        if rc != 0 || (buf.length as usize) < std::mem::size_of::<CloneAttrBuf>() {
            return None;
        }
        let required_bits = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
        if (buf.returned.forkattr & required_bits) != required_bits || buf.clone_id == 0 {
            return None;
        }

        Some(ApfsCloneInfo {
            clone_id: buf.clone_id,
            shares_all_blocks: (buf.ext_flags & EF_SHARES_ALL_BLOCKS) != 0,
        })
    }
}

/// Queries APFS clone metadata (`ATTR_CMNEXT_CLONEID` / `EF_SHARES_ALL_BLOCKS`) for `path` on macOS.
#[cfg(target_os = "macos")]
pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
    macos_apfs::query_apfs_clone_info(path)
}

#[cfg(unix)]
fn physical_size(meta: &Metadata) -> u64 {
    if broomie_platform::is_cloud_placeholder_metadata(meta) {
        return 0;
    }
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn physical_size(meta: &Metadata) -> u64 {
    if broomie_platform::is_cloud_placeholder_metadata(meta) {
        return 0;
    }
    meta.len()
}

fn modified_utc(meta: &Metadata) -> Option<DateTime<Utc>> {
    meta.modified().ok().map(DateTime::<Utc>::from)
}

pub(crate) fn node_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            path.to_str(),
            Some(
                "/dev"
                    | "/net"
                    | "/System/Volumes/Preboot"
                    | "/System/Volumes/VM"
                    | "/System/Volumes/Recovery"
                    | "/System/Volumes/Update"
                    | "/System/Volumes/iSCPreboot"
                    | "/System/Volumes/Hardware"
            )
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        false
    }
}

struct ScanProgressTracker<'a> {
    started: Instant,
    last_emit_ms: AtomicU64,
    scanned_files: AtomicU64,
    found_bytes: AtomicU64,
    callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>,
}

impl<'a> ScanProgressTracker<'a> {
    fn new(callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>) -> Self {
        Self {
            started: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
            scanned_files: AtomicU64::new(0),
            found_bytes: AtomicU64::new(0),
            callback,
        }
    }

    fn record_batch(&self, files: u64, bytes: u64) {
        let Some(cb) = self.callback else {
            return;
        };
        if files == 0 && bytes == 0 {
            return;
        }
        let total_files = self
            .scanned_files
            .fetch_add(files, AtomicOrdering::Relaxed)
            .saturating_add(files);
        let total_bytes = self
            .found_bytes
            .fetch_add(bytes, AtomicOrdering::Relaxed)
            .saturating_add(bytes);
        if total_files < 4096 {
            return;
        }
        let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms < 250 {
            return;
        }
        let prev = self.last_emit_ms.load(AtomicOrdering::Relaxed);
        if elapsed_ms >= prev.saturating_add(120)
            && self
                .last_emit_ms
                .compare_exchange(
                    prev,
                    elapsed_ms,
                    AtomicOrdering::Relaxed,
                    AtomicOrdering::Relaxed,
                )
                .is_ok()
        {
            cb(DiskScanProgress {
                scanned_files: total_files,
                found_bytes: total_bytes,
            });
        }
    }
}

#[derive(Debug)]
struct SharedFileCandidate {
    full_path: PathBuf,
    parent_kept_path: PathBuf,
    name: String,
    modified_at: Option<DateTime<Utc>>,
    dev: u64,
    ino: u64,
    clone_id: Option<u64>,
    is_placeholder: bool,
    raw_phys: u64,
    raw_apparent: u64,
    within_keep_limit: bool,
    is_hardlink: bool,
}

#[derive(Debug, Default)]
struct SubtreeAccumulator {
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    cloud_stats: DiskTreeCloudStats,
    shared_candidates: Vec<SharedFileCandidate>,
}

impl SubtreeAccumulator {
    fn merge(&mut self, other: Self) {
        self.size_bytes = self.size_bytes.saturating_add(other.size_bytes);
        self.apparent_bytes = self.apparent_bytes.saturating_add(other.apparent_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        self.cloud_stats.placeholder_files = self
            .cloud_stats
            .placeholder_files
            .saturating_add(other.cloud_stats.placeholder_files);
        self.cloud_stats.placeholder_apparent_bytes = self
            .cloud_stats
            .placeholder_apparent_bytes
            .saturating_add(other.cloud_stats.placeholder_apparent_bytes);
        self.shared_candidates.extend(other.shared_candidates);
    }
}

#[derive(Default)]
struct ParentSharedDelta {
    extra_size: u64,
    extra_apparent: u64,
    extra_files: u64,
    extra_nodes: Vec<DiskTreeNode>,
}

fn sort_disk_children(children: &mut [DiskTreeNode]) {
    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn sort_tree_recursive(node: &mut DiskTreeNode) {
    if node.children.is_empty() {
        return;
    }
    for child in &mut node.children {
        if child.is_dir {
            sort_tree_recursive(child);
        }
    }
    sort_disk_children(&mut node.children);
}

fn merge_shared_deltas_recursive(
    node: &mut DiskTreeNode,
    per_parent: &mut HashMap<PathBuf, ParentSharedDelta>,
) -> (u64, u64, u64) {
    let mut added_size = 0u64;
    let mut added_apparent = 0u64;
    let mut added_files = 0u64;

    if let Some(delta) = per_parent.remove(&node.path) {
        added_size = added_size.saturating_add(delta.extra_size);
        added_apparent = added_apparent.saturating_add(delta.extra_apparent);
        added_files = added_files.saturating_add(delta.extra_files);
        for leaf in delta.extra_nodes {
            added_size = added_size.saturating_add(leaf.size_bytes);
            added_apparent = added_apparent.saturating_add(leaf.apparent_bytes);
            added_files = added_files.saturating_add(leaf.file_count);
            node.children.push(leaf);
        }
    }

    for child in &mut node.children {
        if child.is_dir {
            let (cs, ca, cf) = merge_shared_deltas_recursive(child, per_parent);
            added_size = added_size.saturating_add(cs);
            added_apparent = added_apparent.saturating_add(ca);
            added_files = added_files.saturating_add(cf);
        }
    }

    node.size_bytes = node.size_bytes.saturating_add(added_size);
    node.apparent_bytes = node.apparent_bytes.saturating_add(added_apparent);
    node.file_count = node.file_count.saturating_add(added_files);
    if !node.children.is_empty() {
        sort_disk_children(&mut node.children);
    }
    (added_size, added_apparent, added_files)
}

fn finalize_shared_candidates_into_tree(
    tree: &mut DiskTreeNode,
    cloud_stats: &mut DiskTreeCloudStats,
    mut shared_candidates: Vec<SharedFileCandidate>,
) {
    if shared_candidates.is_empty() {
        sort_tree_recursive(tree);
        return;
    }

    shared_candidates.sort_by(|a, b| a.full_path.cmp(&b.full_path));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, unused_mut))]
    let mut clone_tracker = ApfsCloneTracker::new();
    let mut per_parent: HashMap<PathBuf, ParentSharedDelta> = HashMap::new();

    for cand in shared_candidates {
        if cand.is_hardlink && !seen_hardlinks.insert((cand.dev, cand.ino)) {
            continue;
        }
        if cand.is_placeholder {
            cloud_stats.placeholder_files = cloud_stats.placeholder_files.saturating_add(1);
            cloud_stats.placeholder_apparent_bytes = cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(cand.raw_apparent);
        }
        let (phys, apparent) = if cand.is_placeholder {
            (0, cand.raw_apparent)
        } else if let Some(clone_id) = cand.clone_id
            && clone_tracker.is_duplicate_full_clone(
                cand.dev,
                ApfsCloneInfo {
                    clone_id,
                    shares_all_blocks: true,
                },
            )
        {
            (0, cand.raw_apparent)
        } else {
            (cand.raw_phys, cand.raw_apparent)
        };

        let delta = per_parent.entry(cand.parent_kept_path).or_default();
        if cand.within_keep_limit {
            delta.extra_nodes.push(DiskTreeNode {
                name: cand.name,
                path: cand.full_path,
                size_bytes: phys,
                apparent_bytes: apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: cand.modified_at,
                children: Vec::new(),
            });
        } else {
            delta.extra_size = delta.extra_size.saturating_add(phys);
            delta.extra_apparent = delta.extra_apparent.saturating_add(apparent);
            delta.extra_files = delta.extra_files.saturating_add(1);
        }
    }

    let _ = merge_shared_deltas_recursive(tree, &mut per_parent);
}

pub(crate) fn prepare_safe_walk(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(PathBuf, Metadata, jwalk::WalkDir), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };
    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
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
    Ok((walk_root, root_meta, walker))
}

pub(crate) fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    cancel: &CancellationToken,
) -> jwalk::WalkDir {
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
                    if let Ok(meta) = entry.metadata() {
                        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
                            entry.read_children = None;
                            return false;
                        }
                        if let Some(expected_dev) = root_dev {
                            use std::os::unix::fs::MetadataExt;
                            if meta.dev() != expected_dev {
                                entry.read_children = None;
                                return false;
                            }
                        }
                    }
                    true
                }
                #[cfg(not(unix))]
                {
                    if is_virtual_pseudo_fs_root(&entry_path) {
                        return false;
                    }
                    if let Ok(meta) = entry.metadata()
                        && broomie_platform::is_cloud_placeholder_metadata(&meta)
                    {
                        entry.read_children = None;
                        return false;
                    }
                    true
                }
            });
        })
}

/// Flat NTFS Master File Table / USN journal entry used to build a [`DiskTreeNode`] tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftRecordEntry {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Logical size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`.
///
/// Uses a `HashSet<u64>` guard to prevent infinite loops on cyclic parent links or duplicate
/// hardlink FRNs, aggregates `size_bytes`, `apparent_bytes`, `file_count`, and `dir_count`,
/// and sorts every directory's `children` descending by `size_bytes`. Returns `None` if
/// `root_frn` is missing from `records`.
pub fn build_disk_tree_from_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
) -> Option<DiskTreeNode> {
    build_disk_tree_from_mft_records_with_max_depth(root_path, root_frn, records, None)
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`,
/// enforcing an optional `max_depth` iteratively during tree construction while still rolling up
/// deeper subtree totals into kept ancestor nodes.
pub fn build_disk_tree_from_mft_records_with_max_depth(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
    max_depth: Option<usize>,
) -> Option<DiskTreeNode> {
    let mut by_frn: HashMap<u64, &MftRecordEntry> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }

    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
            depth: usize,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_size: u64,
            child_count: usize,
            extra_size: u64,
            extra_apparent: u64,
            extra_files: u64,
            extra_dirs: u64,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();
    let keep_limit = max_depth.unwrap_or(usize::MAX);

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter {
                frn,
                path,
                is_root,
                depth,
            } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && rec.name.is_empty() {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                if rec.is_dir && depth >= keep_limit {
                    let mut extra_size = 0u64;
                    let mut extra_apparent = 0u64;
                    let mut extra_files = 0u64;
                    let mut extra_dirs = 0u64;
                    let mut rollup_stack = Vec::new();
                    if let Some(raw_children) = children_by_parent.get(&frn) {
                        for &child_frn in raw_children {
                            if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                                rollup_stack.push(child_frn);
                            }
                        }
                    }
                    while let Some(desc_frn) = rollup_stack.pop() {
                        let Some(desc_rec) = by_frn.get(&desc_frn) else {
                            continue;
                        };
                        if desc_rec.is_dir {
                            extra_dirs = extra_dirs.saturating_add(1);
                            if let Some(raw_children) = children_by_parent.get(&desc_frn) {
                                for &child_frn in raw_children {
                                    if by_frn.contains_key(&child_frn) && visited.insert(child_frn)
                                    {
                                        rollup_stack.push(child_frn);
                                    }
                                }
                            }
                        } else {
                            extra_size = extra_size.saturating_add(desc_rec.size_bytes);
                            extra_apparent = extra_apparent.saturating_add(desc_rec.size_bytes);
                            extra_files = extra_files.saturating_add(1);
                        }
                    }
                    stack.push(Frame::Exit {
                        path,
                        name,
                        is_dir: true,
                        own_size: rec.size_bytes,
                        child_count: 0,
                        extra_size,
                        extra_apparent,
                        extra_files,
                        extra_dirs,
                    });
                    continue;
                }

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_size: rec.size_bytes,
                    child_count,
                    extra_size: 0,
                    extra_apparent: 0,
                    extra_files: 0,
                    extra_dirs: 0,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_size,
                child_count,
                extra_size,
                extra_apparent,
                extra_files,
                extra_dirs,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = extra_size;
                    let mut app = extra_apparent;
                    let mut fc = extra_files;
                    let mut dc = extra_dirs;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    children.sort_by(|a, b| {
                        b.size_bytes
                            .cmp(&a.size_bytes)
                            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                    (sz, app, fc, dc)
                } else {
                    (own_size, own_size, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at: None,
                    children,
                });
            }
        }
    }

    built.pop()
}

/// Parsed NTFS Volume Boot Record (BPB) geometry needed for direct `$MFT` reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBootSector {
    /// Bytes per hardware sector (typically 512 or 4096).
    pub bytes_per_sector: u16,
    /// Sectors per NTFS cluster.
    pub sectors_per_cluster: u8,
    /// Bytes per NTFS cluster (`bytes_per_sector * sectors_per_cluster`).
    pub cluster_size: u64,
    /// Total number of sectors on the volume.
    pub total_sectors: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFT`.
    pub mft_lcn: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFTMirr`.
    pub mft_mirr_lcn: u64,
    /// Size of a single MFT file record in bytes (typically 1024).
    pub mft_record_size: usize,
    /// Size of an NTFS index allocation block in bytes (typically 4096).
    pub index_block_size: usize,
}

/// Decoded non-resident NTFS attribute data run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsDataRun {
    /// Starting Logical Cluster Number on disk (`-1` when the run is sparse).
    pub lcn: i64,
    /// Number of clusters spanned by this run.
    pub cluster_count: u64,
    /// Starting byte offset on the volume (`-1` when the run is sparse).
    pub byte_offset: i64,
    /// Byte length of this run (`cluster_count * cluster_size`).
    pub byte_len: u64,
}

impl NtfsDataRun {
    /// Returns `true` when this run represents a sparse (unallocated zero-filled) extent.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.lcn < 0
    }
}

fn decode_ntfs_record_size(raw: i8, cluster_size: u64) -> Option<usize> {
    if raw > 0 {
        usize::try_from(u64::from(raw as u8).checked_mul(cluster_size)?).ok()
    } else if raw < 0 {
        let shift = u32::try_from(-i16::from(raw)).ok()?;
        if shift > 20 {
            return None;
        }
        1usize.checked_shl(shift)
    } else {
        None
    }
}

/// Parses a 512-byte (or larger) NTFS Volume Boot Sector into [`NtfsBootSector`].
///
/// Validates the `"NTFS    "` OEM identifier, `0x55AA` boot signature, power-of-two sector
/// and cluster sizes, non-negative `$MFT` LCN, and MFT record size.
pub fn parse_ntfs_boot_sector(boot_sector: &[u8]) -> Option<NtfsBootSector> {
    if boot_sector.len() < 512 {
        return None;
    }
    if &boot_sector[0x03..0x0B] != b"NTFS    " {
        return None;
    }
    if boot_sector[0x1FE] != 0x55 || boot_sector[0x1FF] != 0xAA {
        return None;
    }

    let bytes_per_sector = u16::from_le_bytes(boot_sector[0x0B..0x0D].try_into().ok()?);
    if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
        return None;
    }

    let sectors_per_cluster = boot_sector[0x0D];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return None;
    }

    let cluster_size = u64::from(bytes_per_sector).checked_mul(u64::from(sectors_per_cluster))?;
    let total_sectors = u64::from_le_bytes(boot_sector[0x28..0x30].try_into().ok()?);
    let mft_lcn_raw = i64::from_le_bytes(boot_sector[0x30..0x38].try_into().ok()?);
    let mft_mirr_lcn_raw = i64::from_le_bytes(boot_sector[0x38..0x40].try_into().ok()?);
    if mft_lcn_raw < 0 {
        return None;
    }

    let mft_record_size = decode_ntfs_record_size(boot_sector[0x40] as i8, cluster_size)?;
    if !(256..=65536).contains(&mft_record_size) {
        return None;
    }
    let index_block_size =
        decode_ntfs_record_size(boot_sector[0x44] as i8, cluster_size).unwrap_or(4096);

    Some(NtfsBootSector {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        mft_lcn: mft_lcn_raw as u64,
        mft_mirr_lcn: u64::try_from(mft_mirr_lcn_raw).unwrap_or(0),
        mft_record_size,
        index_block_size,
    })
}

/// Decodes an NTFS non-resident attribute runlist (`Mapping Pairs`) into [`NtfsDataRun`] entries.
pub fn parse_mft_data_runs(runlist: &[u8], cluster_size: u64) -> Vec<NtfsDataRun> {
    if cluster_size == 0 {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let mut idx = 0usize;
    let mut prev_lcn = 0i64;

    while idx < runlist.len() {
        let header = runlist[idx];
        idx += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            break;
        }
        let Some(next_idx) = idx
            .checked_add(len_size)
            .and_then(|v| v.checked_add(off_size))
        else {
            break;
        };
        if next_idx > runlist.len() {
            break;
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&runlist[idx..idx + len_size]);
        let cluster_count = u64::from_le_bytes(len_buf);
        idx += len_size;

        let (lcn, byte_offset) = if off_size == 0 {
            (-1i64, -1i64)
        } else {
            let sign_byte = if (runlist[idx + off_size - 1] & 0x80) != 0 {
                0xFF
            } else {
                0x00
            };
            let mut off_buf = [sign_byte; 8];
            off_buf[..off_size].copy_from_slice(&runlist[idx..idx + off_size]);
            idx += off_size;
            let delta = i64::from_le_bytes(off_buf);
            let Some(next_lcn) = prev_lcn.checked_add(delta) else {
                break;
            };
            if next_lcn < 0 {
                break;
            }
            prev_lcn = next_lcn;
            let Some(offset_bytes) = i64::try_from(cluster_size)
                .ok()
                .and_then(|cs| next_lcn.checked_mul(cs))
            else {
                break;
            };
            (next_lcn, offset_bytes)
        };

        let Some(byte_len) = cluster_count.checked_mul(cluster_size) else {
            break;
        };
        runs.push(NtfsDataRun {
            lcn,
            cluster_count,
            byte_offset,
            byte_len,
        });
    }

    runs
}

const NTFS_FILE_RECORD_IN_USE: u16 = 0x0001;
const NTFS_FILE_RECORD_IS_DIR: u16 = 0x0002;
const NTFS_ATTR_FILE_NAME: u32 = 0x30;
const NTFS_ATTR_DATA: u32 = 0x80;
const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;
const NTFS_FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

fn apply_ntfs_usa_fixup(rec: &mut [u8]) -> bool {
    if rec.len() < 48 || !rec.len().is_multiple_of(512) {
        return false;
    }
    if &rec[0..4] != b"FILE" {
        return false;
    }
    let usa_offset = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    let expected_sectors = rec.len() / 512;
    if usa_offset < 0x2A
        || usa_count != expected_sectors + 1
        || usa_offset
            .checked_add(usa_count.saturating_mul(2))
            .is_none_or(|end| end > rec.len())
    {
        return false;
    }

    let usn0 = rec[usa_offset];
    let usn1 = rec[usa_offset + 1];
    for sector in 0..expected_sectors {
        let sector_end = (sector + 1) * 512 - 2;
        if rec[sector_end] != usn0 || rec[sector_end + 1] != usn1 {
            return false;
        }
        let fix_idx = usa_offset + 2 + sector * 2;
        rec[sector_end] = rec[fix_idx];
        rec[sector_end + 1] = rec[fix_idx + 1];
    }
    true
}

fn ntfs_namespace_rank(namespace: u8) -> u8 {
    match namespace {
        3 => 4, // Win32 & DOS combined
        1 => 3, // Win32
        0 => 2, // POSIX
        2 => 1, // DOS 8.3
        _ => 0,
    }
}

fn parse_single_mft_record(rec: &mut [u8], fallback_frn: u64) -> Option<MftRecordEntry> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    if (flags & NTFS_FILE_RECORD_IN_USE) == 0 {
        return None;
    }
    let base_frn = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?) & NTFS_FRN_MASK;
    if base_frn != 0 {
        return None;
    }
    if !apply_ntfs_usa_fixup(rec) {
        return None;
    }

    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let frn = if first_attr_offset >= 0x30 {
        let raw_num = u32::from_le_bytes(rec[0x2C..0x30].try_into().ok()?);
        if raw_num != 0 {
            u64::from(raw_num)
        } else {
            fallback_frn
        }
    } else {
        fallback_frn
    };
    let is_dir = (flags & NTFS_FILE_RECORD_IS_DIR) != 0;

    let mut best_rank = 0u8;
    let mut best_parent = 0u64;
    let mut best_name: Option<String> = None;
    let mut file_size = 0u64;
    let mut saw_primary_data = false;

    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }

        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9] as usize;

        if attr_type == NTFS_ATTR_FILE_NAME && non_resident == 0 && offset + 24 <= attr_end {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(fn_start) = offset.checked_add(content_off)
                && let Some(fn_end) = fn_start.checked_add(content_len)
                && content_len >= 66
                && fn_end <= attr_end
            {
                let parent_frn = u64::from_le_bytes(rec[fn_start..fn_start + 8].try_into().ok()?)
                    & NTFS_FRN_MASK;
                let chars = rec[fn_start + 64] as usize;
                let namespace = rec[fn_start + 65];
                let name_bytes_len = chars.saturating_mul(2);
                if 66usize
                    .checked_add(name_bytes_len)
                    .is_some_and(|n| n <= content_len)
                {
                    let name_slice = &rec[fn_start + 66..fn_start + 66 + name_bytes_len];
                    let rank = ntfs_namespace_rank(namespace);
                    if best_name.is_none() || rank > best_rank {
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&pair| u16::from_le_bytes(pair))
                            .collect();
                        best_rank = rank;
                        best_parent = parent_frn;
                        best_name = Some(String::from_utf16_lossy(&utf16));
                    }
                }
            }
        } else if attr_type == NTFS_ATTR_DATA && name_len == 0 && !is_dir && !saw_primary_data {
            if non_resident == 0 && offset + 24 <= attr_end {
                let real_size = u64::from(u32::from_le_bytes(
                    rec[offset + 16..offset + 20].try_into().ok()?,
                ));
                file_size = real_size;
                saw_primary_data = true;
            } else if non_resident == 1 && offset + 0x38 <= attr_end {
                let starting_vcn =
                    u64::from_le_bytes(rec[offset + 0x10..offset + 0x18].try_into().ok()?);
                if starting_vcn == 0 {
                    let real_size =
                        u64::from_le_bytes(rec[offset + 0x30..offset + 0x38].try_into().ok()?);
                    let alloc_size =
                        u64::from_le_bytes(rec[offset + 0x28..offset + 0x30].try_into().ok()?);
                    file_size = if real_size > 0 { real_size } else { alloc_size };
                    saw_primary_data = true;
                }
            }
        }

        offset = attr_end;
    }

    let name = best_name?;
    Some(MftRecordEntry {
        file_ref_number: frn,
        parent_file_ref_number: best_parent,
        name,
        size_bytes: if is_dir { 0 } else { file_size },
        is_dir,
    })
}

fn parse_mft_records_into(
    raw_mft: &[u8],
    record_size: usize,
    base_frn_index: u64,
    out: &mut Vec<MftRecordEntry>,
) {
    if record_size < 48 || raw_mft.len() < record_size {
        return;
    }
    let mut scratch = vec![0u8; record_size];
    for (idx, chunk) in raw_mft.chunks_exact(record_size).enumerate() {
        scratch.copy_from_slice(chunk);
        if let Some(entry) =
            parse_single_mft_record(&mut scratch, base_frn_index.saturating_add(idx as u64))
        {
            out.push(entry);
        }
    }
}

/// Parses raw `$MFT` record bytes into [`MftRecordEntry`] values.
///
/// Handles `"FILE"` magic validation, Update Sequence Array (USA) fixup verification and
/// restoration, `$FILE_NAME` namespace preference (Win32/POSIX over DOS 8.3), unnamed `$DATA`
/// resident and non-resident sizes, directory flags, and skips unused/deleted records.
pub fn parse_mft_records_from_slice(raw_mft: &[u8], record_size: usize) -> Vec<MftRecordEntry> {
    if record_size < 48 || raw_mft.len() < record_size {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw_mft.len() / record_size);
    parse_mft_records_into(raw_mft, record_size, 0, &mut out);
    out
}

#[cfg(target_os = "windows")]
fn extract_mft_record_data_runs(raw_record: &[u8], cluster_size: u64) -> Option<Vec<NtfsDataRun>> {
    let mut rec = raw_record.to_vec();
    if !apply_ntfs_usa_fixup(&mut rec) {
        return None;
    }
    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let mut runs = Vec::new();
    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }
        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9];
        if attr_type == NTFS_ATTR_DATA
            && non_resident == 1
            && name_len == 0
            && offset + 0x22 <= attr_end
        {
            let run_off =
                u16::from_le_bytes(rec[offset + 0x20..offset + 0x22].try_into().ok()?) as usize;
            if let Some(run_start) = offset.checked_add(run_off)
                && run_start < attr_end
            {
                runs.extend(parse_mft_data_runs(&rec[run_start..attr_end], cluster_size));
            }
        }
        offset = attr_end;
    }
    if runs.is_empty() { None } else { Some(runs) }
}

#[cfg(target_os = "macos")]
mod macos_bulk {
    use std::cell::RefCell;
    use std::collections::{BinaryHeap, HashMap};
    use std::ffi::{CStr, OsString, c_char, c_int, c_void};
    use std::fs::Metadata;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

    use chrono::{DateTime, Utc};
    use rayon::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::{
        BoundedLargeFile, DiskTreeCloudStats, DiskTreeNode, LargeFileEntry, LargeOldFilter,
        ScanProgressTracker, SharedFileCandidate, SubtreeAccumulator,
        finalize_shared_candidates_into_tree, is_virtual_pseudo_fs_root, macos_apfs, modified_utc,
        node_name, sort_disk_children,
    };

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

    const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
    const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;

    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
    const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;

    const O_RDONLY: c_int = 0;
    const O_NOFOLLOW: c_int = 0x0100;
    const O_DIRECTORY: c_int = 0x0010_0000;

    const DOT_CSTR: &CStr = c".";
    const BULK_CLONE_THRESHOLD: usize = 8;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrReference {
        data_offset: i32,
        length: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec64 {
        tv_sec: i64,
        tv_nsec: i64,
    }

    unsafe extern "C" {
        fn getattrlistbulk(
            dirfd: c_int,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: u64,
        ) -> c_int;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    struct FdGuard(c_int);

    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open file descriptor owned by this guard.
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    thread_local! {
        static BULK_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 128 * 1024]);
    }

    fn open_dir_nofollow(path: &Path) -> Option<FdGuard> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return None;
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        // SAFETY: `c_ptr` points to a NUL-terminated path buffer valid for the duration of this
        // `open` call, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { open(c_ptr, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) };
        if fd < 0 { None } else { Some(FdGuard(fd)) }
    }

    fn reopen_dir_same(dirfd: c_int) -> Option<FdGuard> {
        // SAFETY: `dirfd` is an open directory fd, `DOT_CSTR` is a static NUL-terminated `"."`
        // string, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { openat(dirfd, DOT_CSTR.as_ptr(), O_RDONLY | O_DIRECTORY) };
        if fd < 0 { None } else { Some(FdGuard(fd)) }
    }

    unsafe fn read_unaligned_at<T: Copy>(buf: &[u8], pos: &mut usize, end: usize) -> Option<T> {
        let size = std::mem::size_of::<T>();
        let next = pos.checked_add(size)?;
        if next > end {
            return None;
        }
        // SAFETY: `pos + size <= end <= buf.len()` has been verified immediately above, and
        // `read_unaligned` handles arbitrary alignment inside packed attribute buffers.
        let val = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(*pos).cast::<T>()) };
        *pos = next;
        Some(val)
    }

    struct BulkEntry {
        name: OsString,
        is_dir: bool,
        is_reg: bool,
        is_mount_point: bool,
        dev: Option<u64>,
        file_id: u64,
        flags: u32,
        link_count: u32,
        alloc_size: u64,
        data_length: u64,
        modified_at: Option<DateTime<Utc>>,
    }

    fn parse_bulk_entry(buf: &[u8], entry_off: usize, entry_end: usize) -> Option<BulkEntry> {
        let mut pos = entry_off.checked_add(4)?;
        // SAFETY: `pos` advances strictly within `[entry_off, entry_end]` bounds inside `buf`.
        let returned: AttributeSet = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };

        let mut name = OsString::new();
        let mut dev: Option<u64> = None;
        let mut obj_type: u32 = 0;
        let mut modified_at: Option<DateTime<Utc>> = None;
        let mut flags: u32 = 0;
        let mut file_id: u64 = 0;
        let mut mount_status: u32 = 0;
        let mut link_count: u32 = 1;
        let mut alloc_size: u64 = 0;
        let mut data_length: u64 = 0;

        if (returned.commonattr & ATTR_CMN_NAME) != 0 {
            let ref_pos = pos;
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let attr_ref: AttrReference = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let name_start_signed =
                (ref_pos as isize).checked_add(attr_ref.data_offset as isize)?;
            let name_start = usize::try_from(name_start_signed).ok()?;
            let name_end = name_start.checked_add(attr_ref.length as usize)?;
            if name_start < entry_off || name_end > entry_end {
                return None;
            }
            let raw_name = &buf[name_start..name_end];
            let trimmed = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
            name = OsString::from_vec(trimmed.to_vec());
        }
        if (returned.commonattr & ATTR_CMN_DEVID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_dev: i32 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            dev = Some(u64::from(raw_dev as u32));
        }
        if (returned.commonattr & ATTR_CMN_OBJTYPE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            obj_type = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_MODTIME) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let ts: Timespec64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let nanos = u32::try_from(ts.tv_nsec.clamp(0, 999_999_999)).unwrap_or(0);
            modified_at = DateTime::from_timestamp(ts.tv_sec, nanos);
        }
        if (returned.commonattr & ATTR_CMN_FLAGS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            flags = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_FILEID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            file_id = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.dirattr & ATTR_DIR_MOUNTSTATUS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            mount_status = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.fileattr & ATTR_FILE_LINKCOUNT) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            link_count = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.fileattr & ATTR_FILE_ALLOCSIZE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_alloc: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            alloc_size = u64::try_from(raw_alloc).unwrap_or(0);
        }
        if (returned.fileattr & ATTR_FILE_DATALENGTH) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_len: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            data_length = u64::try_from(raw_len).unwrap_or(0);
        }

        Some(BulkEntry {
            name,
            is_dir: obj_type == VDIR,
            is_reg: obj_type == VREG,
            is_mount_point: (mount_status & DIR_MNTSTATUS_MNTPOINT) != 0,
            dev,
            file_id,
            flags,
            link_count,
            alloc_size,
            data_length,
            modified_at,
        })
    }

    fn read_bulk_entries(
        dirfd: c_int,
        attr_list: &mut AttrList,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        let mut entries = Vec::new();
        BULK_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            loop {
                if cancel.is_cancelled() {
                    return Err(());
                }
                // SAFETY: `dirfd` is an open directory fd, `attr_list` uses `ATTR_BIT_MAP_COUNT`,
                // and `buf` is writable for `buf.len()` bytes.
                let count = unsafe {
                    getattrlistbulk(
                        dirfd,
                        (attr_list as *mut AttrList).cast::<c_void>(),
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len(),
                        FSOPT_NOFOLLOW,
                    )
                };
                if count < 0 {
                    return Err(());
                }
                if count == 0 {
                    return Ok(());
                }

                let mut entry_off = 0usize;
                for _ in 0..count {
                    if entry_off.checked_add(24).is_none_or(|e| e > buf.len()) {
                        break;
                    }
                    // SAFETY: `entry_off + 4 <= buf.len()` is verified immediately above.
                    let entry_len = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(entry_off).cast::<u32>())
                    } as usize;
                    let Some(entry_end) = entry_off.checked_add(entry_len) else {
                        break;
                    };
                    if entry_len < 24 || entry_end > buf.len() {
                        break;
                    }
                    if let Some(item) = parse_bulk_entry(&buf, entry_off, entry_end) {
                        let name_bytes = item.name.as_bytes();
                        if !name_bytes.is_empty() && name_bytes != b"." && name_bytes != b".." {
                            entries.push(item);
                        }
                    }
                    entry_off = entry_end;
                }
            }
        })?;
        Ok(entries)
    }

    /// Pass-2 bulk query on the same open directory requesting `ATTR_CMN_OBJTYPE`,
    /// `ATTR_CMN_FILEID`, and `ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS` (with zero
    /// `vol`/`dir`/`file` attrs so the field order is unambiguously `obj_type`, `file_id`,
    /// `clone_id`, `ext_flags`). Returns `Some(map)` of `file_id -> clone_id` for entries where
    /// `EF_SHARES_ALL_BLOCKS` is set, or `None` if bulk extended attributes are unsupported or
    /// malformed so caller falls back to `getattrlistat`.
    fn collect_dir_full_clones_bulk(
        dirfd: c_int,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> Option<HashMap<u64, u64>> {
        if apfs_state.load(AtomicOrdering::Relaxed) == 2 {
            return Some(HashMap::new());
        }
        let clone_fd = reopen_dir_same(dirfd)?;
        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS,
        };
        let allowed_common = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
        let required_fork = macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS;
        let mut clones: HashMap<u64, u64> = HashMap::new();
        let mut saw_supported = false;
        let mut saw_reg_without_fork = false;

        let ok = BULK_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            loop {
                if cancel.is_cancelled() {
                    return false;
                }
                // SAFETY: `clone_fd.0` is an open directory fd, `attr_list` uses
                // `ATTR_BIT_MAP_COUNT`, and `buf` is writable for `buf.len()` bytes.
                let count = unsafe {
                    getattrlistbulk(
                        clone_fd.0,
                        (&raw mut attr_list).cast::<c_void>(),
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len(),
                        FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
                    )
                };
                if count < 0 {
                    return false;
                }
                if count == 0 {
                    return true;
                }

                let mut entry_off = 0usize;
                for _ in 0..count {
                    if entry_off.checked_add(24).is_none_or(|e| e > buf.len()) {
                        return false;
                    }
                    // SAFETY: `entry_off + 4 <= buf.len()` is verified immediately above.
                    let entry_len = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(entry_off).cast::<u32>())
                    } as usize;
                    let Some(entry_end) = entry_off.checked_add(entry_len) else {
                        return false;
                    };
                    if entry_len < 24 || entry_end > buf.len() {
                        return false;
                    }

                    let mut pos = entry_off + 4;
                    // SAFETY: `pos` advances within `[entry_off, entry_end]`.
                    let Some(returned): Option<AttributeSet> =
                        (unsafe { read_unaligned_at(&buf, &mut pos, entry_end) })
                    else {
                        return false;
                    };
                    if returned.volattr != 0
                        || returned.dirattr != 0
                        || returned.fileattr != 0
                        || (returned.commonattr & !allowed_common) != 0
                    {
                        return false;
                    }

                    let obj_type = if (returned.commonattr & ATTR_CMN_OBJTYPE) != 0 {
                        // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
                        let Some(v): Option<u32> =
                            (unsafe { read_unaligned_at(&buf, &mut pos, entry_end) })
                        else {
                            return false;
                        };
                        Some(v)
                    } else {
                        None
                    };
                    let file_id = if (returned.commonattr & ATTR_CMN_FILEID) != 0 {
                        // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
                        let Some(v): Option<u64> =
                            (unsafe { read_unaligned_at(&buf, &mut pos, entry_end) })
                        else {
                            return false;
                        };
                        Some(v)
                    } else {
                        None
                    };

                    if (returned.forkattr & required_fork) == required_fork {
                        saw_supported = true;
                        // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
                        let Some(clone_id): Option<u64> =
                            (unsafe { read_unaligned_at(&buf, &mut pos, entry_end) })
                        else {
                            return false;
                        };
                        // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
                        let Some(ext_flags): Option<u64> =
                            (unsafe { read_unaligned_at(&buf, &mut pos, entry_end) })
                        else {
                            return false;
                        };
                        if let Some(fid) = file_id
                            && (ext_flags & macos_apfs::EF_SHARES_ALL_BLOCKS) != 0
                            && clone_id != 0
                        {
                            clones.insert(fid, clone_id);
                        }
                    } else if returned.forkattr == 0 && obj_type == Some(VREG) {
                        saw_reg_without_fork = true;
                    }

                    entry_off = entry_end;
                }
            }
        });

        if ok {
            if saw_supported {
                apfs_state
                    .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            } else if saw_reg_without_fork {
                apfs_state
                    .compare_exchange(0, 2, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            }
            Some(clones)
        } else {
            None
        }
    }

    fn resolve_clone_info_for_dir(
        dirfd: c_int,
        entries: &[BulkEntry],
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> HashMap<u64, u64> {
        if apfs_state.load(AtomicOrdering::Relaxed) == 2 {
            return HashMap::new();
        }
        let non_empty_reg_count = entries
            .iter()
            .filter(|e| {
                !e.is_dir
                    && e.is_reg
                    && e.alloc_size > 0
                    && !broomie_platform::cloud::is_macos_dataless_flags(e.flags)
            })
            .take(BULK_CLONE_THRESHOLD)
            .count();
        if non_empty_reg_count == 0 {
            return HashMap::new();
        }
        if non_empty_reg_count >= BULK_CLONE_THRESHOLD
            && let Some(clones) = collect_dir_full_clones_bulk(dirfd, apfs_state, cancel)
        {
            return clones;
        }

        let mut clones = HashMap::new();
        for item in entries {
            if apfs_state.load(AtomicOrdering::Relaxed) == 2 {
                break;
            }
            if item.is_dir
                || !item.is_reg
                || item.alloc_size == 0
                || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
            {
                continue;
            }
            match macos_apfs::query_apfs_clone_info_at(dirfd, &item.name) {
                macos_apfs::CloneProbeOutcome::Clone(info) => {
                    apfs_state
                        .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                        .ok();
                    if info.shares_all_blocks && info.clone_id != 0 {
                        clones.insert(item.file_id, info.clone_id);
                    }
                }
                macos_apfs::CloneProbeOutcome::NotClone => {
                    apfs_state
                        .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                        .ok();
                }
                macos_apfs::CloneProbeOutcome::UnsupportedFs => {
                    apfs_state.store(2, AtomicOrdering::Relaxed);
                    break;
                }
            }
        }
        clones
    }

    fn scan_attr_list() -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS
                | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_rollup_bulk(
        start_dir: PathBuf,
        kept_ancestor_path: &Path,
        root_dev: u64,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> SubtreeAccumulator {
        let mut acc = SubtreeAccumulator::default();
        let mut stack = vec![start_dir];

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let mut attr_list = scan_attr_list();
            let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
                continue;
            };
            let full_clones = resolve_clone_info_for_dir(fd_guard.0, &entries, apfs_state, cancel);
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<PathBuf> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(root_dev);
                if item.is_dir {
                    if item.is_mount_point
                        || entry_dev != root_dev
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let child_path = dir_path.join(&item.name);
                    if is_virtual_pseudo_fs_root(&child_path) {
                        continue;
                    }
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push(child_path);
                    continue;
                }

                let is_placeholder = broomie_platform::cloud::is_macos_dataless_flags(item.flags);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = full_clones.get(&item.file_id).copied();
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: dir_path.join(&item.name),
                        parent_kept_path: kept_ancestor_path.to_path_buf(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                if is_placeholder {
                    acc.cloud_stats.placeholder_files =
                        acc.cloud_stats.placeholder_files.saturating_add(1);
                    acc.cloud_stats.placeholder_apparent_bytes = acc
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if pending_subdirs.len() >= 2
                && rayon::current_num_threads() > 1
                && !cancel.is_cancelled()
            {
                let sub_acc = pending_subdirs
                    .into_par_iter()
                    .map(|sub| {
                        scan_dir_rollup_bulk(
                            sub,
                            kept_ancestor_path,
                            root_dev,
                            apfs_state,
                            progress,
                            cancel,
                        )
                    })
                    .reduce(SubtreeAccumulator::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub_acc);
            } else {
                stack.extend(pending_subdirs);
            }
        }

        acc
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_kept_bulk(
        fs_dir: PathBuf,
        node_path: PathBuf,
        node_name_str: String,
        modified_at: Option<DateTime<Utc>>,
        pre_fd: Option<FdGuard>,
        depth: usize,
        keep_limit: usize,
        root_dev: u64,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DiskTreeNode, DiskTreeCloudStats, Vec<SharedFileCandidate>), ()> {
        if cancel.is_cancelled() {
            return Err(());
        }

        let empty_child_dir = || {
            Ok((
                DiskTreeNode {
                    name: node_name_str.clone(),
                    path: node_path.clone(),
                    size_bytes: 0,
                    apparent_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                DiskTreeCloudStats::default(),
                Vec::new(),
            ))
        };

        let is_root = pre_fd.is_some();
        let Some(fd_guard) = pre_fd.or_else(|| open_dir_nofollow(&fs_dir)) else {
            return if !is_root && !cancel.is_cancelled() {
                empty_child_dir()
            } else {
                Err(())
            };
        };
        let mut attr_list = scan_attr_list();
        let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
            return if !is_root && !cancel.is_cancelled() {
                empty_child_dir()
            } else {
                Err(())
            };
        };

        if depth >= keep_limit {
            let mut acc = SubtreeAccumulator::default();
            let full_clones = resolve_clone_info_for_dir(fd_guard.0, &entries, apfs_state, cancel);
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<PathBuf> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(root_dev);
                if item.is_dir {
                    if item.is_mount_point
                        || entry_dev != root_dev
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let child_path = fs_dir.join(&item.name);
                    if is_virtual_pseudo_fs_root(&child_path) {
                        continue;
                    }
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push(child_path);
                    continue;
                }

                let is_placeholder = broomie_platform::cloud::is_macos_dataless_flags(item.flags);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = full_clones.get(&item.file_id).copied();
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: fs_dir.join(&item.name),
                        parent_kept_path: node_path.clone(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                if is_placeholder {
                    acc.cloud_stats.placeholder_files =
                        acc.cloud_stats.placeholder_files.saturating_add(1);
                    acc.cloud_stats.placeholder_apparent_bytes = acc
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if !pending_subdirs.is_empty() && !cancel.is_cancelled() {
                let sub_acc = if pending_subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .map(|sub| {
                            scan_dir_rollup_bulk(
                                sub, &node_path, root_dev, apfs_state, progress, cancel,
                            )
                        })
                        .reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            a
                        })
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for sub in pending_subdirs {
                        merged.merge(scan_dir_rollup_bulk(
                            sub, &node_path, root_dev, apfs_state, progress, cancel,
                        ));
                    }
                    merged
                };
                acc.merge(sub_acc);
            }

            return Ok((
                DiskTreeNode {
                    name: node_name_str,
                    path: node_path,
                    size_bytes: acc.size_bytes,
                    apparent_bytes: acc.apparent_bytes,
                    file_count: acc.file_count,
                    dir_count: acc.dir_count,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                acc.cloud_stats,
                acc.shared_candidates,
            ));
        }

        let full_clones = resolve_clone_info_for_dir(fd_guard.0, &entries, apfs_state, cancel);
        drop(fd_guard);

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut cloud_stats = DiskTreeCloudStats::default();
        let mut shared_candidates = Vec::new();
        let mut children: Vec<DiskTreeNode> = Vec::with_capacity(entries.len());
        let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>)> = Vec::new();
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;

        for item in entries {
            let entry_dev = item.dev.unwrap_or(root_dev);
            let child_path = fs_dir.join(&item.name);
            let child_name = item.name.to_string_lossy().into_owned();
            if item.is_dir {
                if item.is_mount_point
                    || entry_dev != root_dev
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    || is_virtual_pseudo_fs_root(&child_path)
                {
                    continue;
                }
                subdirs.push((child_path, child_name, item.modified_at));
                continue;
            }

            let is_placeholder = broomie_platform::cloud::is_macos_dataless_flags(item.flags);
            let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
            let raw_apparent = item.data_length;
            let clone_id = full_clones.get(&item.file_id).copied();
            let is_hardlink = item.link_count > 1;

            if is_hardlink || clone_id.is_some() {
                dir_files = dir_files.saturating_add(1);
                shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: node_path.clone(),
                    name: child_name,
                    modified_at: item.modified_at,
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    is_placeholder,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: true,
                    is_hardlink,
                });
                continue;
            }

            if is_placeholder {
                cloud_stats.placeholder_files = cloud_stats.placeholder_files.saturating_add(1);
                cloud_stats.placeholder_apparent_bytes = cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(raw_apparent);
            }
            size_bytes = size_bytes.saturating_add(raw_phys);
            apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
            file_count = file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);

            children.push(DiskTreeNode {
                name: child_name,
                path: child_path,
                size_bytes: raw_phys,
                apparent_bytes: raw_apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: item.modified_at,
                children: Vec::new(),
            });
        }

        progress.record_batch(dir_files, dir_bytes);

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_results: Vec<_> = if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                subdirs
                    .into_par_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            root_dev,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
            } else {
                subdirs
                    .into_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            root_dev,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
            };

            for (child_node, sub_cloud, sub_shared) in sub_results {
                size_bytes = size_bytes.saturating_add(child_node.size_bytes);
                apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
                file_count = file_count.saturating_add(child_node.file_count);
                dir_count = dir_count
                    .saturating_add(child_node.dir_count)
                    .saturating_add(1);
                cloud_stats.placeholder_files = cloud_stats
                    .placeholder_files
                    .saturating_add(sub_cloud.placeholder_files);
                cloud_stats.placeholder_apparent_bytes = cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(sub_cloud.placeholder_apparent_bytes);
                shared_candidates.extend(sub_shared);
                children.push(child_node);
            }
        }

        sort_disk_children(&mut children);

        Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                is_dir: true,
                modified_at,
                children,
            },
            cloud_stats,
            shared_candidates,
        ))
    }

    pub(super) fn try_scan_disk_tree_getattrlistbulk(
        root: &Path,
        walk_root: &Path,
        root_meta: &Metadata,
        max_depth: Option<usize>,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeCloudStats)> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_dev = root_meta.dev();
        let root_fd = open_dir_nofollow(walk_root)?;
        let keep_limit = max_depth.unwrap_or(usize::MAX);
        let apfs_state = AtomicU8::new(0);

        let (mut tree, mut cloud_stats, shared_candidates) = scan_dir_kept_bulk(
            walk_root.to_path_buf(),
            root.to_path_buf(),
            node_name(root),
            modified_utc(root_meta),
            Some(root_fd),
            0,
            keep_limit,
            root_dev,
            &apfs_state,
            progress,
            cancel,
        )
        .ok()?;

        if cancel.is_cancelled() {
            return None;
        }

        finalize_shared_candidates_into_tree(&mut tree, &mut cloud_stats, shared_candidates);
        Some((tree, cloud_stats))
    }

    fn large_old_attr_list() -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_DATALENGTH,
            forkattr: 0,
        }
    }

    fn push_large_candidate(
        heap: &mut BinaryHeap<BoundedLargeFile>,
        top: usize,
        cand: BoundedLargeFile,
    ) {
        if heap.len() < top {
            heap.push(cand);
        } else if let Some(mut worst) = heap.peek_mut()
            && cand < *worst
        {
            *worst = cand;
        }
    }

    fn scan_large_old_dir_bulk(
        start_dir: PathBuf,
        root_dev: u64,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> BinaryHeap<BoundedLargeFile> {
        let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
        let mut stack = vec![start_dir];

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let mut attr_list = large_old_attr_list();
            let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut subdirs: Vec<PathBuf> = Vec::new();
            for item in entries {
                let entry_dev = item.dev.unwrap_or(root_dev);
                if item.is_dir {
                    if item.is_mount_point
                        || entry_dev != root_dev
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let sub = dir_path.join(&item.name);
                    if !is_virtual_pseudo_fs_root(&sub) {
                        subdirs.push(sub);
                    }
                    continue;
                }
                if !item.is_reg || broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                    continue;
                }
                let size_bytes = item.data_length;
                if size_bytes < filter.min_size_bytes {
                    continue;
                }
                if heap.len() == filter.top
                    && let Some(worst) = heap.peek()
                    && size_bytes < worst.0.size_bytes
                {
                    continue;
                }
                let Some(modified_at) = item.modified_at else {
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
                let cand = BoundedLargeFile(LargeFileEntry {
                    path: dir_path.join(&item.name),
                    size_bytes,
                    age_days,
                    modified_at,
                });
                push_large_candidate(&mut heap, filter.top, cand);
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let merged = subdirs
                    .into_par_iter()
                    .map(|sub| scan_large_old_dir_bulk(sub, root_dev, filter, now, cancel))
                    .reduce(
                        || BinaryHeap::with_capacity(filter.top),
                        |mut a, b| {
                            for item in b {
                                push_large_candidate(&mut a, filter.top, item);
                            }
                            a
                        },
                    );
                for item in merged {
                    push_large_candidate(&mut heap, filter.top, item);
                }
            } else {
                stack.extend(subdirs);
            }
        }

        heap
    }

    pub(super) fn try_find_large_old_files_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<Vec<LargeFileEntry>> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_fd = open_dir_nofollow(walk_root)?;
        let mut attr_list = large_old_attr_list();
        let root_entries = read_bulk_entries(root_fd.0, &mut attr_list, cancel).ok()?;
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
        let mut subdirs = Vec::new();
        for item in root_entries {
            let entry_dev = item.dev.unwrap_or(root_dev);
            if item.is_dir {
                if item.is_mount_point
                    || entry_dev != root_dev
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                let sub = walk_root.join(&item.name);
                if !is_virtual_pseudo_fs_root(&sub) {
                    subdirs.push(sub);
                }
                continue;
            }
            if !item.is_reg || broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                continue;
            }
            let size_bytes = item.data_length;
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            let Some(modified_at) = item.modified_at else {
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
            push_large_candidate(
                &mut heap,
                filter.top,
                BoundedLargeFile(LargeFileEntry {
                    path: walk_root.join(&item.name),
                    size_bytes,
                    age_days,
                    modified_at,
                }),
            );
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_heap = subdirs
                .into_par_iter()
                .map(|sub| scan_large_old_dir_bulk(sub, root_dev, filter, now, cancel))
                .reduce(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut a, b| {
                        for item in b {
                            push_large_candidate(&mut a, filter.top, item);
                        }
                        a
                    },
                );
            for item in sub_heap {
                push_large_candidate(&mut heap, filter.top, item);
            }
        }

        if cancel.is_cancelled() {
            return None;
        }
        let mut matches: Vec<LargeFileEntry> = heap.into_iter().map(|e| e.0).collect();
        matches.sort_by(super::compare_large_file_best_first);
        Some(matches)
    }

    #[derive(Default)]
    struct MeasureAcc {
        total: u64,
        shared: Vec<super::MeasureSharedCandidate>,
    }

    impl MeasureAcc {
        fn merge(&mut self, other: Self) {
            self.total = self.total.saturating_add(other.total);
            self.shared.extend(other.shared);
        }
    }

    fn measure_dir_bulk_inner(
        start_dir: PathBuf,
        root_dev: u64,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> MeasureAcc {
        let mut acc = MeasureAcc::default();
        let mut stack = vec![start_dir];

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let mut attr_list = scan_attr_list();
            let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
                continue;
            };
            let full_clones = resolve_clone_info_for_dir(fd_guard.0, &entries, apfs_state, cancel);
            drop(fd_guard);

            let mut subdirs = Vec::new();
            for item in entries {
                let entry_dev = item.dev.unwrap_or(root_dev);
                if item.is_dir {
                    if item.is_mount_point
                        || entry_dev != root_dev
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let sub = dir_path.join(&item.name);
                    if !is_virtual_pseudo_fs_root(&sub) {
                        subdirs.push(sub);
                    }
                    continue;
                }
                if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                    continue;
                }
                if let Some(min_days) = min_age_days {
                    let Some(mod_at) = item.modified_at else {
                        continue;
                    };
                    let age_days = now
                        .signed_duration_since(mod_at)
                        .num_days()
                        .max(0)
                        .cast_unsigned();
                    if age_days < min_days {
                        continue;
                    }
                }
                let phys = item.alloc_size;
                if phys == 0 {
                    continue;
                }
                let clone_id = full_clones.get(&item.file_id).copied();
                let is_hardlink = item.link_count > 1;
                if is_hardlink || clone_id.is_some() {
                    acc.shared.push(super::MeasureSharedCandidate {
                        path: dir_path.join(&item.name),
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        phys,
                        is_hardlink,
                    });
                } else {
                    acc.total = acc.total.saturating_add(phys);
                }
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let sub = subdirs
                    .into_par_iter()
                    .map(|s| {
                        measure_dir_bulk_inner(s, root_dev, min_age_days, now, apfs_state, cancel)
                    })
                    .reduce(MeasureAcc::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub);
            } else {
                stack.extend(subdirs);
            }
        }

        acc
    }

    pub(super) fn try_measure_dir_physical_bytes_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let root_fd = open_dir_nofollow(walk_root)?;
        let mut attr_list = scan_attr_list();
        let root_entries = read_bulk_entries(root_fd.0, &mut attr_list, cancel).ok()?;
        let apfs_state = AtomicU8::new(0);
        let full_clones = resolve_clone_info_for_dir(root_fd.0, &root_entries, &apfs_state, cancel);
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut acc = MeasureAcc::default();
        let mut subdirs = Vec::new();
        for item in root_entries {
            let entry_dev = item.dev.unwrap_or(root_dev);
            if item.is_dir {
                if item.is_mount_point
                    || entry_dev != root_dev
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                let sub = walk_root.join(&item.name);
                if !is_virtual_pseudo_fs_root(&sub) {
                    subdirs.push(sub);
                }
                continue;
            }
            if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = item.modified_at else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let phys = item.alloc_size;
            if phys == 0 {
                continue;
            }
            let clone_id = full_clones.get(&item.file_id).copied();
            let is_hardlink = item.link_count > 1;
            if is_hardlink || clone_id.is_some() {
                acc.shared.push(super::MeasureSharedCandidate {
                    path: walk_root.join(&item.name),
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|s| {
                    measure_dir_bulk_inner(s, root_dev, min_age_days, now, &apfs_state, cancel)
                })
                .reduce(MeasureAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        }

        if cancel.is_cancelled() {
            return Some(0);
        }

        Some(super::finalize_measured_shared(acc.total, acc.shared))
    }
}

#[cfg(target_os = "windows")]
mod windows_mft {
    use std::ffi::c_void;
    use std::path::Path;

    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType,
        GetFileSizeEx, OPEN_EXISTING, OpenFileById, ReadFile, SetFilePointerEx,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ENUM_USN_DATA, FSCTL_GET_NTFS_VOLUME_DATA, MFT_ENUM_DATA_V0, NTFS_VOLUME_DATA_BUFFER,
        USN_RECORD_V2,
    };

    use super::{
        DiskTreeNode, MftRecordEntry, build_disk_tree_from_mft_records_with_max_depth,
        extract_mft_record_data_runs, node_name, parse_mft_records_into, parse_ntfs_boot_sector,
    };

    const NTFS_ROOT_FRN: u64 = 5;
    const FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 volume handle obtained from `CreateFileW`
                // and has not yet been closed.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn parse_volume_drive_letter(root: &Path) -> Option<char> {
        let raw = root.to_str()?;
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let rest = &trimmed[2..];
            if rest.is_empty() || rest == r"\" || rest == "/" {
                return Some((bytes[0] as char).to_ascii_uppercase());
            }
        }
        None
    }

    fn query_file_size_by_id(volume_handle: HANDLE, raw_frn: u64) -> Option<u64> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: raw_frn as i64,
            },
        };
        // SAFETY: `volume_handle` is a valid open NTFS volume handle, `desc` is a fully
        // initialized `FILE_ID_DESCRIPTOR` with `dwSize` matching its byte size and
        // `Type == FileIdType`, and `lpSecurityAttributes` is null as allowed by `OpenFileById`.
        let file_handle = unsafe {
            OpenFileById(
                volume_handle,
                &desc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if file_handle == INVALID_HANDLE_VALUE || file_handle.is_null() {
            return None;
        }
        let _file_guard = HandleGuard(file_handle);
        let mut file_size: i64 = 0;
        // SAFETY: `file_handle` is an open Win32 file handle guarded by `_file_guard` and
        // `file_size` points to valid writable stack storage for `GetFileSizeEx`.
        let ok = unsafe { GetFileSizeEx(file_handle, &mut file_size) };
        if ok != 0 && file_size >= 0 {
            Some(file_size as u64)
        } else {
            None
        }
    }

    fn read_volume_at(handle: HANDLE, offset: i64, buf: &mut [u8]) -> bool {
        let mut new_pos: i64 = 0;
        // SAFETY: `handle` is an open Win32 volume handle and `new_pos` is valid writable
        // stack storage for `SetFilePointerEx`.
        let seek_ok = unsafe { SetFilePointerEx(handle, offset, &mut new_pos, FILE_BEGIN) };
        if seek_ok == 0 || new_pos != offset {
            return false;
        }
        let mut total_read = 0usize;
        while total_read < buf.len() {
            let remaining = (buf.len() - total_read).min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            // SAFETY: `handle` is open for `GENERIC_READ`, the slice starting at
            // `buf[total_read..]` has at least `remaining` writable bytes, and `bytes_read`
            // is valid stack storage.
            let ok = unsafe {
                ReadFile(
                    handle,
                    buf.as_mut_ptr().add(total_read),
                    remaining,
                    &raw mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                return false;
            }
            total_read += bytes_read as usize;
        }
        true
    }

    fn try_scan_ntfs_mft_direct_with_handle(
        handle: HANDLE,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<DiskTreeNode> {
        if cancel.is_cancelled() {
            return None;
        }
        let mut boot_buf = [0u8; 512];
        if !read_volume_at(handle, 0, &mut boot_buf) {
            return None;
        }
        let boot = parse_ntfs_boot_sector(&boot_buf)?;
        let sector_size = usize::from(boot.bytes_per_sector);
        let rec0_offset = i64::try_from(boot.mft_lcn.checked_mul(boot.cluster_size)?).ok()?;
        let rec0_read_len = boot.mft_record_size.max(sector_size);
        let mut rec0_buf = vec![0u8; rec0_read_len];
        if !read_volume_at(handle, rec0_offset, &mut rec0_buf) {
            return None;
        }
        let runs =
            extract_mft_record_data_runs(&rec0_buf[..boot.mft_record_size], boot.cluster_size)?;

        const MAX_MFT_READ_BYTES: u64 = 2 * 1024 * 1024 * 1024;
        let chunk_target = (1024 * 1024usize)
            .max(boot.mft_record_size)
            .max(sector_size);
        let align_unit = boot.mft_record_size.max(sector_size);
        let chunk_cap = (chunk_target / align_unit).max(1) * align_unit;
        let mut chunk_buf = vec![0u8; chunk_cap];

        let mut records: Vec<MftRecordEntry> = Vec::new();
        let mut total_mft_bytes = 0u64;
        let mut frn_cursor = 0u64;

        for run in runs {
            if cancel.is_cancelled() {
                return None;
            }
            if run.is_sparse() || run.byte_len == 0 {
                frn_cursor = frn_cursor.saturating_add(run.byte_len / boot.mft_record_size as u64);
                continue;
            }
            let mut run_pos = 0u64;
            while run_pos < run.byte_len {
                if cancel.is_cancelled() {
                    return None;
                }
                if total_mft_bytes >= MAX_MFT_READ_BYTES {
                    return None;
                }
                let remaining = (run.byte_len - run_pos).min(chunk_cap as u64) as usize;
                let read_len = (remaining / align_unit) * align_unit;
                if read_len == 0 {
                    break;
                }
                let disk_offset = run.byte_offset.checked_add(i64::try_from(run_pos).ok()?)?;
                if !read_volume_at(handle, disk_offset, &mut chunk_buf[..read_len]) {
                    return None;
                }
                parse_mft_records_into(
                    &chunk_buf[..read_len],
                    boot.mft_record_size,
                    frn_cursor,
                    &mut records,
                );
                let recs_in_chunk = (read_len / boot.mft_record_size) as u64;
                frn_cursor = frn_cursor.saturating_add(recs_in_chunk);
                run_pos = run_pos.saturating_add(read_len as u64);
                total_mft_bytes = total_mft_bytes.saturating_add(read_len as u64);
            }
        }

        if records.is_empty() {
            return None;
        }
        if !records.iter().any(|r| r.file_ref_number == NTFS_ROOT_FRN) {
            records.push(MftRecordEntry {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                size_bytes: 0,
                is_dir: true,
            });
        }
        build_disk_tree_from_mft_records_with_max_depth(root, NTFS_ROOT_FRN, &records, max_depth)
    }

    #[allow(dead_code)]
    pub(super) fn try_scan_ntfs_mft_direct(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<DiskTreeNode> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and security attributes and template handle
        // pointers are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            return None;
        }
        let handle = HandleGuard(raw_handle);
        try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
    }

    pub(super) fn try_scan_ntfs_volume(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<DiskTreeNode> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and all pointer arguments for security
        // attributes and template handle are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            tracing::debug!(
                path = %root.display(),
                "CreateFileW failed for NTFS volume (likely insufficient privileges); falling back"
            );
            return None;
        }
        let handle = HandleGuard(raw_handle);

        let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
        let mut bytes_returned: u32 = 0;
        // SAFETY: `handle.0` is a valid volume handle; `vol_data` is sized for
        // `NTFS_VOLUME_DATA_BUFFER` and `bytes_returned` is valid stack storage.
        let is_ntfs = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                (&raw mut vol_data).cast::<c_void>(),
                std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &raw mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if is_ntfs == 0 {
            tracing::debug!(path = %root.display(), "FSCTL_GET_NTFS_VOLUME_DATA failed; not NTFS");
            return None;
        }

        if let Some(tree) = try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
        {
            return Some(tree);
        }
        if cancel.is_cancelled() {
            return None;
        }

        let mut enum_data = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: 0,
            LowUsn: 0,
            HighUsn: i64::MAX,
        };
        // 64 KiB buffer aligned to 8 bytes (`u64`) for `USN_RECORD_V2` reads.
        let mut aligned_buf = vec![0u64; 8192];
        let buf_bytes_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut records: Vec<MftRecordEntry> = Vec::new();
        let mut file_targets: Vec<(usize, u64)> = Vec::new();
        let mut saw_root = false;

        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let mut returned: u32 = 0;
            // SAFETY: `enum_data` is initialized `MFT_ENUM_DATA_V0`, `aligned_buf` is
            // writable for `buf_bytes_len` bytes, and `returned` is valid stack storage.
            let ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    FSCTL_ENUM_USN_DATA,
                    (&raw const enum_data).cast::<c_void>(),
                    std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                    aligned_buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes_len,
                    &raw mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after `DeviceIoControl` returns 0
                // reads the calling thread's last-error slot and has no pointer preconditions.
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                tracing::debug!(
                    path = %root.display(),
                    win32_error = err,
                    "FSCTL_ENUM_USN_DATA failed; falling back to jwalk"
                );
                return None;
            }
            if returned <= 8 {
                break;
            }

            let byte_len = (returned as usize).min(buf_bytes_len as usize);
            // SAFETY: `aligned_buf` has `byte_len <= aligned_buf.len() * 8` initialized bytes
            // written by `DeviceIoControl`.
            let buf: &[u8] =
                unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), byte_len) };

            let next_frn = u64::from_le_bytes(buf[..8].try_into().ok()?);
            let mut offset = 8usize;

            while offset
                .checked_add(std::mem::size_of::<USN_RECORD_V2>())
                .is_some_and(|end| end <= byte_len)
            {
                // SAFETY: `offset + size_of::<USN_RECORD_V2>() <= byte_len`, so reading an
                // unaligned `USN_RECORD_V2` header is within `buf` bounds.
                let usn_rec = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<USN_RECORD_V2>())
                };
                let rec_len = usn_rec.RecordLength as usize;
                let Some(next_offset) = offset.checked_add(rec_len) else {
                    break;
                };
                if rec_len < std::mem::size_of::<USN_RECORD_V2>() || next_offset > byte_len {
                    break;
                }

                if usn_rec.MajorVersion == 2 {
                    let name_offset = usn_rec.FileNameOffset as usize;
                    let name_bytes = usn_rec.FileNameLength as usize;
                    if let Some(name_end) = name_offset.checked_add(name_bytes)
                        && name_end <= rec_len
                        && name_bytes.is_multiple_of(2)
                    {
                        let name_slice = &buf[offset + name_offset..offset + name_end];
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_le_bytes(c))
                            .collect();
                        let name = String::from_utf16_lossy(&utf16);
                        let frn = usn_rec.FileReferenceNumber & FRN_MASK;
                        let parent_frn = usn_rec.ParentFileReferenceNumber & FRN_MASK;
                        if frn == NTFS_ROOT_FRN {
                            saw_root = true;
                        }
                        let is_dir = (usn_rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let rec_idx = records.len();
                        records.push(MftRecordEntry {
                            file_ref_number: frn,
                            parent_file_ref_number: parent_frn,
                            name,
                            size_bytes: 0,
                            is_dir,
                        });
                        if !is_dir {
                            file_targets.push((rec_idx, usn_rec.FileReferenceNumber));
                        }
                    }
                }

                offset = next_offset;
            }

            if next_frn == enum_data.StartFileReferenceNumber {
                break;
            }
            enum_data.StartFileReferenceNumber = next_frn;
        }

        if records.is_empty() {
            tracing::debug!(path = %root.display(), "FSCTL_ENUM_USN_DATA returned empty records; falling back");
            return None;
        }

        let worker_count = std::thread::available_parallelism()
            .map_or(4, |n| n.get().clamp(2, 8))
            .min(file_targets.len().max(1));
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let file_count = std::sync::atomic::AtomicU64::new(0);
        let total_resolved_bytes = std::sync::atomic::AtomicU64::new(0);
        let vol_handle_addr = handle.0 as usize;

        let chunk_results: Vec<Vec<(usize, u64)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(s.spawn(|| {
                    let mut local_updates = Vec::new();
                    let mut local_count = 0u64;
                    let mut local_bytes = 0u64;
                    let vol_handle = vol_handle_addr as HANDLE;
                    const CHUNK: usize = 256;
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let start = next_idx.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                        if start >= file_targets.len() {
                            break;
                        }
                        let end = (start + CHUNK).min(file_targets.len());
                        for &(rec_idx, raw_frn) in &file_targets[start..end] {
                            local_count = local_count.saturating_add(1);
                            if let Some(sz) = query_file_size_by_id(vol_handle, raw_frn) {
                                local_updates.push((rec_idx, sz));
                                local_bytes = local_bytes.saturating_add(sz);
                            }
                        }
                    }
                    file_count.fetch_add(local_count, std::sync::atomic::Ordering::Relaxed);
                    total_resolved_bytes
                        .fetch_add(local_bytes, std::sync::atomic::Ordering::Relaxed);
                    local_updates
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        if cancel.is_cancelled() {
            return None;
        }
        for updates in chunk_results {
            for (rec_idx, sz) in updates {
                records[rec_idx].size_bytes = sz;
            }
        }
        let file_count = file_count.load(std::sync::atomic::Ordering::Relaxed);
        let total_resolved_bytes = total_resolved_bytes.load(std::sync::atomic::Ordering::Relaxed);
        if file_count > 0 && total_resolved_bytes == 0 {
            tracing::debug!(
                path = %root.display(),
                file_count,
                "MFT file size resolution returned zero total bytes; falling back to jwalk"
            );
            return None;
        }

        if !saw_root {
            records.push(MftRecordEntry {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                size_bytes: 0,
                is_dir: true,
            });
        }

        build_disk_tree_from_mft_records_with_max_depth(root, NTFS_ROOT_FRN, &records, max_depth)
    }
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
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(tree) = windows_mft::try_scan_ntfs_volume(root, max_depth, cancel) {
            return Ok((tree, DiskTreeCloudStats::default()));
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
        let mut cloud_stats = DiskTreeCloudStats::default();
        if is_file && broomie_platform::is_cloud_placeholder_metadata(&root_meta) {
            cloud_stats.placeholder_files = 1;
            cloud_stats.placeholder_apparent_bytes = root_meta.len();
        }
        return Ok((
            DiskTreeNode {
                name: node_name(root),
                path: root.to_path_buf(),
                size_bytes: physical_size(&root_meta),
                apparent_bytes: root_meta.len(),
                file_count: u64::from(is_file),
                dir_count: 0,
                is_dir: false,
                modified_at: modified_utc(&root_meta),
                children: Vec::new(),
            },
            cloud_stats,
        ));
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

    #[cfg(target_os = "macos")]
    {
        if let Some((tree, cloud_stats)) = macos_bulk::try_scan_disk_tree_getattrlistbulk(
            root, &walk_root, &root_meta, max_depth, &progress, cancel,
        ) {
            return Ok((tree, cloud_stats));
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "macOS getattrlistbulk fast path skipped or failed; falling back to parallel read_dir scanner"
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

    let (mut tree, mut cloud_stats, shared_candidates) = scan_dir_kept_parallel(
        walk_root,
        root.to_path_buf(),
        node_name(root),
        modified_utc(&root_meta),
        0,
        keep_limit,
        root_dev,
        &apfs_state,
        &progress,
        cancel,
    )?;

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    finalize_shared_candidates_into_tree(&mut tree, &mut cloud_stats, shared_candidates);
    Ok((tree, cloud_stats))
}

/// Default node budget for `DiskTreeNode` payloads sent over daemon IPC.
///
/// Compacts pathological trees (>32,000 nodes) below [`MAX_DAEMON_FRAME_BYTES`] while leaving
/// typical scans untouched.
pub const MAX_IPC_DISK_TREE_NODES: usize = 32_000;

/// Counts the total number of nodes in `tree` iteratively.
#[must_use]
pub fn count_disk_tree_nodes(tree: &DiskTreeNode) -> usize {
    let mut count = 0usize;
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        count += 1;
        for child in &node.children {
            stack.push(child);
        }
    }
    count
}

/// Progressively compacts `tree` so its total node count is at most `max_nodes`, collapsing the
/// deepest and smallest subtrees first while preserving exact rolled-up `size_bytes`,
/// `apparent_bytes`, `file_count`, and `dir_count` on `tree` and all retained directory nodes.
///
/// Returns `true` if the tree was modified; trees already within `max_nodes` are untouched.
pub fn compact_disk_tree_for_ipc(tree: &mut DiskTreeNode, max_nodes: usize) -> bool {
    let mut total_nodes = count_disk_tree_nodes(tree);
    if total_nodes <= max_nodes {
        return false;
    }

    if max_nodes <= 1 {
        tree.children.clear();
        return true;
    }

    let mut max_depth = 0usize;
    {
        let mut stack = vec![(tree as &DiskTreeNode, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            if !node.children.is_empty() && depth > max_depth {
                max_depth = depth;
            }
            for child in &node.children {
                stack.push((child, depth + 1));
            }
        }
    }

    for target_depth in (1..=max_depth).rev() {
        if total_nodes <= max_nodes {
            break;
        }
        let mut candidates: Vec<(u64, Vec<usize>)> = Vec::new();
        let mut stack: Vec<(&DiskTreeNode, Vec<usize>)> = vec![(tree, Vec::new())];
        while let Some((node, path)) = stack.pop() {
            if path.len() == target_depth {
                if !node.children.is_empty() {
                    candidates.push((node.size_bytes, path));
                }
                continue;
            }
            for (idx, child) in node.children.iter().enumerate() {
                if child.is_dir && !child.children.is_empty() {
                    let mut next = path.clone();
                    next.push(idx);
                    stack.push((child, next));
                }
            }
        }
        candidates.sort_by_key(|a| a.0);

        for (_sz, idx_path) in candidates {
            if total_nodes <= max_nodes {
                break;
            }
            let mut cur = &mut *tree;
            for idx in idx_path {
                cur = &mut cur.children[idx];
            }
            let removed = count_disk_tree_nodes(cur).saturating_sub(1);
            cur.children.clear();
            total_nodes = total_nodes.saturating_sub(removed);
        }
    }

    // Extreme flat directory fallback: keep only the largest top-level children within budget.
    if total_nodes > max_nodes {
        let keep_children = max_nodes.saturating_sub(1);
        for child in &mut tree.children {
            if !child.children.is_empty() {
                let removed = count_disk_tree_nodes(child).saturating_sub(1);
                child.children.clear();
                total_nodes = total_nodes.saturating_sub(removed);
            }
        }
        if total_nodes > max_nodes && tree.children.len() > keep_children {
            tree.children.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                    .then_with(|| a.name.cmp(&b.name))
            });
            tree.children.truncate(keep_children);
        }
    }

    true
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_rollup_parallel(
    start_dir: PathBuf,
    kept_ancestor_path: &Path,
    root_dev: u64,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<SubtreeAccumulator, AnalyzerError> {
    let mut acc = SubtreeAccumulator::default();
    let mut stack = vec![start_dir];
    #[cfg(not(unix))]
    let _ = root_dev;
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    while let Some(dir_path) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;
        let mut pending_subdirs: Vec<PathBuf> = Vec::new();

        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let is_dir = meta.is_dir();

            if is_dir {
                if is_virtual_pseudo_fs_root(&child_path)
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
                acc.dir_count = acc.dir_count.saturating_add(1);
                pending_subdirs.push(child_path);
                continue;
            }

            let is_placeholder = broomie_platform::is_cloud_placeholder_metadata(&meta);
            let raw_phys = if is_placeholder {
                0
            } else {
                physical_size(&meta)
            };
            let raw_apparent = meta.len();

            #[cfg(unix)]
            let (dev, ino, is_hardlink) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino(), meta.nlink() > 1)
            };
            #[cfg(not(unix))]
            let (dev, ino, is_hardlink) = (0u64, 0u64, false);

            #[cfg(target_os = "macos")]
            let clone_id = if !is_placeholder
                && raw_phys > 0
                && meta.is_file()
                && apfs_state.load(AtomicOrdering::Relaxed) != 2
            {
                if let Some(info) = query_apfs_clone_info(&child_path) {
                    apfs_state
                        .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                        .ok();
                    if info.shares_all_blocks && info.clone_id != 0 {
                        Some(info.clone_id)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            #[cfg(not(target_os = "macos"))]
            let clone_id: Option<u64> = None;

            if is_hardlink || clone_id.is_some() {
                dir_files = dir_files.saturating_add(1);
                acc.shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: kept_ancestor_path.to_path_buf(),
                    name: entry.file_name().to_string_lossy().into_owned(),
                    modified_at: modified_utc(&meta),
                    dev,
                    ino,
                    clone_id,
                    is_placeholder,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: false,
                    is_hardlink,
                });
                continue;
            }

            if is_placeholder {
                acc.cloud_stats.placeholder_files =
                    acc.cloud_stats.placeholder_files.saturating_add(1);
                acc.cloud_stats.placeholder_apparent_bytes = acc
                    .cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(raw_apparent);
            }
            acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
            acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
            acc.file_count = acc.file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);
        }

        progress.record_batch(dir_files, dir_bytes);

        if pending_subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub_acc = pending_subdirs
                .into_par_iter()
                .try_fold(SubtreeAccumulator::default, |mut fold, sub| {
                    let part = scan_dir_rollup_parallel(
                        sub,
                        kept_ancestor_path,
                        root_dev,
                        apfs_state,
                        progress,
                        cancel,
                    )?;
                    fold.merge(part);
                    Ok::<SubtreeAccumulator, AnalyzerError>(fold)
                })
                .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                    a.merge(b);
                    Ok(a)
                })?;
            acc.merge(sub_acc);
        } else {
            stack.extend(pending_subdirs);
        }
    }

    Ok(acc)
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_kept_parallel(
    fs_dir: PathBuf,
    node_path: PathBuf,
    node_name_str: String,
    modified_at: Option<DateTime<Utc>>,
    depth: usize,
    keep_limit: usize,
    root_dev: u64,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<(DiskTreeNode, DiskTreeCloudStats, Vec<SharedFileCandidate>), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    if depth >= keep_limit {
        let acc =
            scan_dir_rollup_parallel(fs_dir, &node_path, root_dev, apfs_state, progress, cancel)?;
        return Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes: acc.size_bytes,
                apparent_bytes: acc.apparent_bytes,
                file_count: acc.file_count,
                dir_count: acc.dir_count,
                is_dir: true,
                modified_at,
                children: Vec::new(),
            },
            acc.cloud_stats,
            acc.shared_candidates,
        ));
    }

    let Ok(rd) = std::fs::read_dir(&fs_dir) else {
        return Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes: 0,
                apparent_bytes: 0,
                file_count: 0,
                dir_count: 0,
                is_dir: true,
                modified_at,
                children: Vec::new(),
            },
            DiskTreeCloudStats::default(),
            Vec::new(),
        ));
    };

    #[cfg(not(unix))]
    let _ = root_dev;
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    let mut size_bytes = 0u64;
    let mut apparent_bytes = 0u64;
    let mut file_count = 0u64;
    let mut dir_count = 0u64;
    let mut cloud_stats = DiskTreeCloudStats::default();
    let mut shared_candidates = Vec::new();
    let mut children: Vec<DiskTreeNode> = Vec::new();
    let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>)> = Vec::new();
    let mut dir_files = 0u64;
    let mut dir_bytes = 0u64;

    for entry_res in rd {
        let Ok(entry) = entry_res else {
            continue;
        };
        let child_path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();

        if is_dir {
            if is_virtual_pseudo_fs_root(&child_path)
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
            subdirs.push((
                child_path,
                entry.file_name().to_string_lossy().into_owned(),
                modified_utc(&meta),
            ));
            continue;
        }

        let is_placeholder = broomie_platform::is_cloud_placeholder_metadata(&meta);
        let raw_phys = if is_placeholder {
            0
        } else {
            physical_size(&meta)
        };
        let raw_apparent = meta.len();
        let mod_at = modified_utc(&meta);
        let child_name = entry.file_name().to_string_lossy().into_owned();

        #[cfg(unix)]
        let (dev, ino, is_hardlink) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino(), meta.nlink() > 1)
        };
        #[cfg(not(unix))]
        let (dev, ino, is_hardlink) = (0u64, 0u64, false);

        #[cfg(target_os = "macos")]
        let clone_id = if !is_placeholder
            && raw_phys > 0
            && meta.is_file()
            && apfs_state.load(AtomicOrdering::Relaxed) != 2
        {
            if let Some(info) = query_apfs_clone_info(&child_path) {
                apfs_state
                    .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
                if info.shares_all_blocks && info.clone_id != 0 {
                    Some(info.clone_id)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let clone_id: Option<u64> = None;

        if is_hardlink || clone_id.is_some() {
            dir_files = dir_files.saturating_add(1);
            shared_candidates.push(SharedFileCandidate {
                full_path: child_path,
                parent_kept_path: node_path.clone(),
                name: child_name,
                modified_at: mod_at,
                dev,
                ino,
                clone_id,
                is_placeholder,
                raw_phys,
                raw_apparent,
                within_keep_limit: true,
                is_hardlink,
            });
            continue;
        }

        if is_placeholder {
            cloud_stats.placeholder_files = cloud_stats.placeholder_files.saturating_add(1);
            cloud_stats.placeholder_apparent_bytes = cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(raw_apparent);
        }
        size_bytes = size_bytes.saturating_add(raw_phys);
        apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
        file_count = file_count.saturating_add(1);
        dir_files = dir_files.saturating_add(1);
        dir_bytes = dir_bytes.saturating_add(raw_phys);

        children.push(DiskTreeNode {
            name: child_name,
            path: child_path,
            size_bytes: raw_phys,
            apparent_bytes: raw_apparent,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: mod_at,
            children: Vec::new(),
        });
    }

    progress.record_batch(dir_files, dir_bytes);

    if !subdirs.is_empty() {
        let sub_results: Vec<_> = if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            subdirs
                .into_par_iter()
                .map(|(sub_fs, sub_name, sub_mod)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        root_dev,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        } else {
            subdirs
                .into_iter()
                .map(|(sub_fs, sub_name, sub_mod)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        root_dev,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        };

        for (child_node, sub_cloud, sub_shared) in sub_results {
            size_bytes = size_bytes.saturating_add(child_node.size_bytes);
            apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
            file_count = file_count.saturating_add(child_node.file_count);
            dir_count = dir_count
                .saturating_add(child_node.dir_count)
                .saturating_add(1);
            cloud_stats.placeholder_files = cloud_stats
                .placeholder_files
                .saturating_add(sub_cloud.placeholder_files);
            cloud_stats.placeholder_apparent_bytes = cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(sub_cloud.placeholder_apparent_bytes);
            shared_candidates.extend(sub_shared);
            children.push(child_node);
        }
    }

    sort_disk_children(&mut children);

    Ok((
        DiskTreeNode {
            name: node_name_str,
            path: node_path,
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at,
            children,
        },
        cloud_stats,
        shared_candidates,
    ))
}

#[derive(Debug, Clone)]
struct BoundedLargeFile(LargeFileEntry);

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

fn compare_large_file_best_first(a: &LargeFileEntry, b: &LargeFileEntry) -> Ordering {
    b.size_bytes
        .cmp(&a.size_bytes)
        .then_with(|| b.age_days.cmp(&a.age_days))
        .then_with(|| a.path.cmp(&b.path))
}

fn push_large_bounded(heap: &mut BinaryHeap<BoundedLargeFile>, top: usize, cand: BoundedLargeFile) {
    if heap.len() < top {
        heap.push(cand);
    } else if let Some(mut worst) = heap.peek_mut()
        && cand < *worst
    {
        *worst = cand;
    }
}

fn find_large_old_dir_parallel(
    start_dir: PathBuf,
    root_dev: u64,
    filter: &LargeOldFilter,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<BinaryHeap<BoundedLargeFile>, AnalyzerError> {
    let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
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
            let child_path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if is_virtual_pseudo_fs_root(&child_path)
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
                subdirs.push(child_path);
                continue;
            }
            if !meta.is_file() || broomie_platform::is_cloud_placeholder_metadata(&meta) {
                continue;
            }
            let size_bytes = meta.len();
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            if heap.len() == filter.top
                && let Some(worst) = heap.peek()
                && size_bytes < worst.0.size_bytes
            {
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
            push_large_bounded(
                &mut heap,
                filter.top,
                BoundedLargeFile(LargeFileEntry {
                    path: child_path,
                    size_bytes,
                    age_days,
                    modified_at,
                }),
            );
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub_heap = subdirs
                .into_par_iter()
                .try_fold(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut local, sub| {
                        let part = find_large_old_dir_parallel(sub, root_dev, filter, now, cancel)?;
                        for item in part {
                            push_large_bounded(&mut local, filter.top, item);
                        }
                        Ok::<BinaryHeap<BoundedLargeFile>, AnalyzerError>(local)
                    },
                )
                .try_reduce(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut a, b| {
                        for item in b {
                            push_large_bounded(&mut a, filter.top, item);
                        }
                        Ok(a)
                    },
                )?;
            for item in sub_heap {
                push_large_bounded(&mut heap, filter.top, item);
            }
        } else {
            stack.extend(subdirs);
        }
    }

    Ok(heap)
}

/// Finds files under `root` matching size and age criteria in `filter`, sorted largest-first
/// and truncated to `filter.top`.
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

    #[cfg(target_os = "macos")]
    {
        if let Some(matches) =
            macos_bulk::try_find_large_old_files_bulk(&walk_root, &root_meta, filter, now, cancel)
        {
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

    let heap = find_large_old_dir_parallel(walk_root, root_dev, filter, now, cancel)?;
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut matches: Vec<LargeFileEntry> = heap.into_iter().map(|e| e.0).collect();
    matches.sort_by(compare_large_file_best_first);
    Ok(matches)
}

fn is_real_home_dir(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct MeasureSharedCandidate {
    path: PathBuf,
    dev: u64,
    ino: u64,
    clone_id: Option<u64>,
    phys: u64,
    is_hardlink: bool,
}

fn finalize_measured_shared(mut total: u64, mut shared: Vec<MeasureSharedCandidate>) -> u64 {
    if shared.is_empty() {
        return total;
    }
    shared.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, unused_mut))]
    let mut clone_tracker = ApfsCloneTracker::new();

    for cand in shared {
        if cand.is_hardlink && !seen_hardlinks.insert((cand.dev, cand.ino)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if let Some(cid) = cand.clone_id
            && clone_tracker.is_duplicate_full_clone(
                cand.dev,
                ApfsCloneInfo {
                    clone_id: cid,
                    shares_all_blocks: true,
                },
            )
        {
            continue;
        }
        total = total.saturating_add(cand.phys);
    }
    total
}

#[derive(Default)]
struct MeasureParallelAcc {
    total: u64,
    shared: Vec<MeasureSharedCandidate>,
}

impl MeasureParallelAcc {
    fn merge(&mut self, other: Self) {
        self.total = self.total.saturating_add(other.total);
        self.shared.extend(other.shared);
    }
}

fn measure_dir_parallel_inner(
    start_dir: PathBuf,
    root_dev: u64,
    min_age_days: Option<u64>,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> MeasureParallelAcc {
    let mut acc = MeasureParallelAcc::default();
    let mut stack = vec![start_dir];
    #[cfg(not(unix))]
    let _ = root_dev;

    while let Some(dir_path) = stack.pop() {
        if cancel.is_cancelled() {
            return MeasureParallelAcc::default();
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if is_virtual_pseudo_fs_root(&child_path)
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
                subdirs.push(child_path);
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = modified_utc(&meta) else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let phys = physical_size(&meta);
            if phys == 0 {
                continue;
            }
            #[cfg(unix)]
            let (dev, ino, is_hardlink) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino(), meta.nlink() > 1)
            };
            #[cfg(not(unix))]
            let (dev, ino, is_hardlink) = (0u64, 0u64, false);

            #[cfg(target_os = "macos")]
            let clone_id = if meta.is_file()
                && let Some(info) = query_apfs_clone_info(&child_path)
                && info.shares_all_blocks
                && info.clone_id != 0
            {
                Some(info.clone_id)
            } else {
                None
            };
            #[cfg(not(target_os = "macos"))]
            let clone_id: Option<u64> = None;

            if is_hardlink || clone_id.is_some() {
                acc.shared.push(MeasureSharedCandidate {
                    path: child_path,
                    dev,
                    ino,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|s| measure_dir_parallel_inner(s, root_dev, min_age_days, now, cancel))
                .reduce(MeasureParallelAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        } else {
            stack.extend(subdirs);
        }
    }

    acc
}

fn measure_dir_physical_bytes(root: &Path, min_age_days: Option<u64>) -> u64 {
    measure_dir_physical_bytes_with_cancel(root, min_age_days, &CancellationToken::new())
}

pub(crate) fn measure_dir_physical_bytes_with_cancel(
    root: &Path,
    min_age_days: Option<u64>,
    cancel: &CancellationToken,
) -> u64 {
    if cancel.is_cancelled() || !root.is_dir() {
        return 0;
    }

    let Ok(root_meta) = std::fs::metadata(root) else {
        return 0;
    };
    if !root_meta.is_dir() {
        return 0;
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

    #[cfg(target_os = "macos")]
    {
        if let Some(total) = macos_bulk::try_measure_dir_physical_bytes_bulk(
            &walk_root,
            &root_meta,
            min_age_days,
            now,
            cancel,
        ) {
            return total;
        }
        if cancel.is_cancelled() {
            return 0;
        }
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    let acc = measure_dir_parallel_inner(walk_root, root_dev, min_age_days, now, cancel);
    if cancel.is_cancelled() {
        return 0;
    }
    finalize_measured_shared(acc.total, acc.shared)
}

/// Pure read-only helper surfacing high-value heavy directories that exist under `paths`:
/// `Old Downloads 90d+`, `Xcode DerivedData/Simulators`, `iOS Backups`, `Docker/OrbStack Data`,
/// `Steam Library`, and `mise installs`.
pub fn collect_hidden_space_insights(paths: &StandardPaths) -> Vec<HiddenSpaceInsight> {
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Old Downloads (90+ days untouched) + 2. High-value heavy directories
    let mut candidates: Vec<(&str, &str, PathBuf, &str, Option<u64>)> = Vec::with_capacity(16);

    let downloads = paths.home.join("Downloads");
    if downloads.is_dir() {
        candidates.push((
            "old_downloads_90d",
            "Old Downloads (90d+)",
            downloads,
            "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.",
            Some(90),
        ));
    }

    let mut dir_candidates: Vec<(&str, &str, PathBuf, &str)> = vec![
        (
            "xcode_derived_data",
            "Xcode DerivedData",
            paths.home.join("Library/Developer/Xcode/DerivedData"),
            "Xcode build intermediates; safe to clean stale project build caches when Xcode is closed.",
        ),
        (
            "xcode_simulators",
            "Xcode Simulators",
            paths.home.join("Library/Developer/CoreSimulator/Devices"),
            "iOS/tvOS/watchOS simulator device volumes; prune unavailable runtimes with 'xcrun simctl delete unavailable'.",
        ),
        (
            "xcode_simulator_caches",
            "Xcode Simulator Caches",
            paths.home.join("Library/Developer/CoreSimulator/Caches"),
            "Xcode CoreSimulator dyld and runtime caches; clean safely when simulators are stopped.",
        ),
        (
            "ios_backups",
            "iOS Backups",
            paths
                .home
                .join("Library/Application Support/MobileSync/Backup"),
            "Local iPhone/iPad device backups; remove obsolete device backups via Finder or Apple Devices.",
        ),
        (
            "orbstack_data",
            "OrbStack Data",
            paths.home.join("OrbStack"),
            "OrbStack Linux VM and container storage; reclaim space via 'orb' or 'docker system prune'.",
        ),
        (
            "orbstack_state",
            "OrbStack State",
            paths.home.join(".orbstack"),
            "OrbStack VM disk images and state; inspect unused volumes and images before pruning.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("Library/Containers/com.docker.docker/Data"),
            "Docker Desktop VM disk images and container layers; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join(".local/share/docker"),
            "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("AppData/Local/Docker"),
            "Docker Desktop WSL/VM disk images; prune unused data with 'docker system prune'.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("Library/Application Support/Steam"),
            "Installed Steam games and shader caches; uninstall unused titles from the Steam client.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".local/share/Steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".steam/steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("AppData/Local/Steam"),
            "Steam local library and caches; uninstall unused titles from the Steam client.",
        ),
        (
            "mise_installs",
            "mise installs",
            paths.home.join(".local/share/mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ),
    ];

    if is_real_home_dir(&paths.home)
        && let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        dir_candidates.push((
            "mise_installs",
            "mise installs",
            xdg_data.join("mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ));
    }

    for (id, label, path, hint) in dir_candidates {
        if !path.is_dir() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !visited_dirs.insert(canonical) {
            continue;
        }
        candidates.push((id, label, path, hint, None));
    }

    let mut insights: Vec<HiddenSpaceInsight> = candidates
        .into_par_iter()
        .filter_map(|(id, label, path, hint, min_age)| {
            let size_bytes = measure_dir_physical_bytes(&path, min_age);
            if size_bytes == 0 {
                return None;
            }
            Some(HiddenSpaceInsight {
                id: id.to_string(),
                label: label.to_string(),
                path,
                size_bytes,
                hint: hint.to_string(),
            })
        })
        .collect();

    if cfg!(target_os = "linux") && is_real_home_dir(&paths.home) {
        insights.extend(crate::btrfs::collect_live_btrfs_hidden_space_insights());
    }

    insights.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.path.cmp(&b.path))
    });

    insights
}
