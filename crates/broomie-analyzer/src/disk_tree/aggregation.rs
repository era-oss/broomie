use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::Metadata;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering as AtomicOrdering};
use std::time::Instant;

use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
use crate::space_lens::{ExtensionBreakdownEntry, FileVisualCategory};

use super::policy::{
    FirmlinkWalkPolicy, is_virtual_pseudo_fs_root, is_windows_reparse_point_metadata,
};
#[cfg(target_os = "macos")]
use super::query_apfs_clone_info;
#[cfg(windows)]
use super::walkers_windows::{
    probe_windows_file_identity_and_alloc, query_windows_compressed_file_size,
};
use super::{
    ApfsCloneInfo, ApfsCloneTracker, DiskScanProgress, DiskTreeNode, DiskTreeScanExtras,
    MAX_UNREADABLE_PATHS, NodeProvenanceFlags, is_sparse_file_entry,
};

/// Rounds a positive byte length up to the nearest `cluster_size` boundary.
/// Returns `0` for `0`-byte lengths and leaves values intact when `cluster_size <= 1`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[must_use]
pub(super) const fn round_up_to_cluster_size(bytes: u64, cluster_size: u64) -> u64 {
    if bytes == 0 || cluster_size <= 1 {
        return bytes;
    }
    let rem = bytes % cluster_size;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(cluster_size - rem)
    }
}

/// Converts raw `BY_HANDLE_FILE_INFORMATION` identity fields into `(dev, ino, is_hardlink)`.
#[cfg(any(windows, test))]
#[must_use]
pub(super) const fn windows_file_identity_from_raw(
    volume_serial: u32,
    index_high: u32,
    index_low: u32,
    link_count: u32,
) -> (u64, u64, bool) {
    let dev = volume_serial as u64;
    let ino = ((index_high as u64) << 32) | (index_low as u64);
    let is_hardlink = link_count > 1 && (volume_serial != 0 || ino != 0);
    (dev, ino, is_hardlink)
}

/// Computes cluster-rounded / compressed allocated bytes for a Windows file entry.
#[cfg(any(windows, test))]
#[must_use]
pub(super) const fn resolve_windows_allocated_size(
    apparent_bytes: u64,
    cluster_size: u64,
    is_placeholder: bool,
    is_sparse_or_compressed: bool,
    compressed_size: Option<u64>,
    std_alloc_size: Option<u64>,
) -> u64 {
    if is_placeholder {
        return 0;
    }
    if is_sparse_or_compressed {
        if let Some(actual) = compressed_size {
            return actual;
        }
        if let Some(alloc) = std_alloc_size {
            return alloc;
        }
        return round_up_to_cluster_size(apparent_bytes, cluster_size);
    }
    if let Some(alloc) = std_alloc_size {
        if alloc > 0 {
            let base = if alloc > apparent_bytes {
                alloc
            } else {
                apparent_bytes
            };
            return round_up_to_cluster_size(base, cluster_size);
        }
        if apparent_bytes == 0 {
            return 0;
        }
    }
    round_up_to_cluster_size(apparent_bytes, cluster_size)
}

/// Probes `(dev, ino, is_hardlink, physical_allocated_bytes)` uniformly across Unix and Windows.
pub(super) fn probe_entry_identity_and_phys(
    path: &Path,
    meta: &Metadata,
    cluster_size: u64,
    is_placeholder: bool,
) -> (u64, u64, bool, u64) {
    #[cfg(unix)]
    {
        let _ = (path, cluster_size);
        use std::os::unix::fs::MetadataExt;
        let phys = if is_placeholder {
            0
        } else {
            meta.blocks().saturating_mul(512)
        };
        (meta.dev(), meta.ino(), meta.nlink() > 1, phys)
    }
    #[cfg(windows)]
    {
        probe_windows_file_identity_and_alloc(path, meta, cluster_size, is_placeholder)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, cluster_size);
        let phys = if is_placeholder { 0 } else { meta.len() };
        (0u64, 0u64, false, phys)
    }
}

pub(super) fn physical_size<F>(meta: &Metadata, get_path: F, cluster_size: u64) -> u64
where
    F: FnOnce() -> PathBuf,
{
    if broomie_platform::is_cloud_placeholder_metadata(meta) {
        return 0;
    }
    #[cfg(unix)]
    {
        let _ = (get_path, cluster_size);
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
        };
        let is_sparse_or_compressed = (meta.file_attributes()
            & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED))
            != 0;
        let compressed_size = if is_sparse_or_compressed {
            query_windows_compressed_file_size(&get_path())
        } else {
            None
        };
        resolve_windows_allocated_size(
            meta.len(),
            cluster_size,
            false,
            is_sparse_or_compressed,
            compressed_size,
            None,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (get_path, cluster_size);
        meta.len()
    }
}

pub(super) fn modified_utc(meta: &Metadata) -> Option<DateTime<Utc>> {
    meta.modified().ok().map(DateTime::<Utc>::from)
}

pub(crate) fn node_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

pub(super) struct ScanProgressTracker<'a> {
    started: Instant,
    last_emit_ms: AtomicU64,
    scanned_files: AtomicU64,
    found_bytes: AtomicU64,
    callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>,
}

impl<'a> ScanProgressTracker<'a> {
    pub(super) fn new(callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>) -> Self {
        Self {
            started: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
            scanned_files: AtomicU64::new(0),
            found_bytes: AtomicU64::new(0),
            callback,
        }
    }

    pub(super) fn record_batch(&self, files: u64, bytes: u64) {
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
pub(super) struct SharedFileCandidate {
    pub(super) full_path: PathBuf,
    pub(super) parent_kept_path: PathBuf,
    pub(super) name: String,
    pub(super) modified_at: Option<DateTime<Utc>>,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) clone_id: Option<u64>,
    pub(super) is_placeholder: bool,
    pub(super) raw_phys: u64,
    pub(super) raw_apparent: u64,
    pub(super) within_keep_limit: bool,
    pub(super) is_hardlink: bool,
}

#[derive(Debug, Default)]
pub(super) struct SubtreeAccumulator {
    pub(super) size_bytes: u64,
    pub(super) apparent_bytes: u64,
    pub(super) file_count: u64,
    pub(super) dir_count: u64,
    pub(super) extras: DiskTreeScanExtras,
    pub(super) shared_candidates: Vec<SharedFileCandidate>,
}

pub(super) fn merge_scan_extras(dst: &mut DiskTreeScanExtras, src: DiskTreeScanExtras) {
    dst.cloud_stats.placeholder_files = dst
        .cloud_stats
        .placeholder_files
        .saturating_add(src.cloud_stats.placeholder_files);
    dst.cloud_stats.placeholder_apparent_bytes = dst
        .cloud_stats
        .placeholder_apparent_bytes
        .saturating_add(src.cloud_stats.placeholder_apparent_bytes);
    dst.permission_denied_count = dst
        .permission_denied_count
        .saturating_add(src.permission_denied_count);
    if dst.unreadable_paths.len() < MAX_UNREADABLE_PATHS && !src.unreadable_paths.is_empty() {
        let mut seen: HashSet<PathBuf> = dst.unreadable_paths.iter().cloned().collect();
        for p in src.unreadable_paths {
            if dst.unreadable_paths.len() >= MAX_UNREADABLE_PATHS {
                break;
            }
            if seen.insert(p.clone()) {
                dst.unreadable_paths.push(p);
            }
        }
    }
    for (p, flags) in src.provenance_by_path {
        dst.record_provenance(p, flags);
    }
}

impl SubtreeAccumulator {
    pub(super) fn merge(&mut self, other: Self) {
        self.size_bytes = self.size_bytes.saturating_add(other.size_bytes);
        self.apparent_bytes = self.apparent_bytes.saturating_add(other.apparent_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        merge_scan_extras(&mut self.extras, other.extras);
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

pub(super) fn sort_disk_children(children: &mut [DiskTreeNode]) {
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

pub(super) fn finalize_shared_candidates_into_tree(
    tree: &mut DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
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
            extras.record_provenance(cand.full_path, NodeProvenanceFlags::HARDLINK_DUPLICATE);
            continue;
        }
        if cand.is_placeholder {
            extras.record_provenance(
                cand.full_path.clone(),
                NodeProvenanceFlags::CLOUD_PLACEHOLDER,
            );
            extras.cloud_stats.placeholder_files =
                extras.cloud_stats.placeholder_files.saturating_add(1);
            extras.cloud_stats.placeholder_apparent_bytes = extras
                .cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(cand.raw_apparent);
        }
        let mut is_dup_clone = false;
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
            is_dup_clone = true;
            (0, cand.raw_apparent)
        } else {
            (cand.raw_phys, cand.raw_apparent)
        };

        if is_dup_clone {
            extras.record_provenance(cand.full_path.clone(), NodeProvenanceFlags::APFS_CLONE);
        } else if is_sparse_file_entry(&cand.name, false, cand.is_placeholder, phys, apparent) {
            extras.record_provenance(cand.full_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
        }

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

/// Default node budget for `DiskTreeNode` payloads sent over daemon IPC.
///
/// Compacts pathological trees (>32,000 nodes) below [`MAX_DAEMON_FRAME_BYTES`] while leaving
/// typical scans untouched.
pub const MAX_IPC_DISK_TREE_NODES: usize = 32_000;

/// Maximum serialized JSON byte budget for a `DiskTreeNode` payload sent over daemon IPC (32 MiB,
/// leaving ample headroom below the 64 MiB `MAX_DAEMON_FRAME_BYTES` frame limit).
pub const MAX_IPC_DISK_TREE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of `provenance_by_path` entries retained in `DiskTreeScanExtras` for daemon IPC.
pub const MAX_IPC_PROVENANCE_ENTRIES: usize = 32_000;

/// Maximum number of extension histogram entries retained per basis in `DiskTreeScanExtras` for
/// daemon IPC; any long tail is folded into `"(other)"`.
pub const MAX_IPC_EXTENSION_ENTRIES: usize = 1_024;

/// Maximum serialized JSON byte budget for a `DiskTreeScanExtras` payload sent over daemon IPC
/// (16 MiB, well below the 64 MiB `MAX_DAEMON_FRAME_BYTES` frame limit).
pub const MAX_IPC_DISK_EXTRAS_BYTES: usize = 16 * 1024 * 1024;

struct JsonByteCounter(usize);

impl Write for JsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_bytes<T: Serialize>(value: &T) -> Option<usize> {
    let mut counter = JsonByteCounter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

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
    let initial_nodes = count_disk_tree_nodes(tree);
    if initial_nodes <= max_nodes {
        return false;
    }

    if max_nodes <= 1 {
        tree.children.clear();
        return true;
    }

    struct CompactNodeInfo {
        depth: usize,
        subtree_nodes: usize,
        child_count: usize,
        size_bytes: u64,
    }

    enum Pass1Frame<'a> {
        Enter(&'a DiskTreeNode, usize, Option<usize>),
        Exit(usize, Option<usize>),
    }

    let mut nodes: Vec<CompactNodeInfo> = Vec::with_capacity(initial_nodes);
    let mut stack = Vec::with_capacity(64);
    stack.push(Pass1Frame::Enter(tree, 0, None));

    while let Some(frame) = stack.pop() {
        match frame {
            Pass1Frame::Enter(node, depth, parent_id) => {
                let id = nodes.len();
                nodes.push(CompactNodeInfo {
                    depth,
                    subtree_nodes: 1,
                    child_count: node.children.len(),
                    size_bytes: node.size_bytes,
                });
                stack.push(Pass1Frame::Exit(id, parent_id));
                for child in node.children.iter().rev() {
                    stack.push(Pass1Frame::Enter(child, depth + 1, Some(id)));
                }
            }
            Pass1Frame::Exit(id, parent_id) => {
                if let Some(pid) = parent_id {
                    nodes[pid].subtree_nodes = nodes[pid]
                        .subtree_nodes
                        .saturating_add(nodes[id].subtree_nodes);
                }
            }
        }
    }

    let mut prunable: Vec<usize> = (0..nodes.len())
        .filter(|&id| nodes[id].depth >= 1 && nodes[id].child_count > 0)
        .collect();
    prunable.sort_unstable_by(|&a, &b| {
        nodes[b]
            .depth
            .cmp(&nodes[a].depth)
            .then_with(|| nodes[a].size_bytes.cmp(&nodes[b].size_bytes))
            .then_with(|| a.cmp(&b))
    });

    let mut collapse = vec![false; nodes.len()];
    let mut remaining = nodes.len();
    for id in prunable {
        if remaining <= max_nodes {
            break;
        }
        collapse[id] = true;
        remaining = remaining.saturating_sub(nodes[id].child_count);
    }

    let mut cursor = 0usize;
    let mut mut_stack: Vec<&mut DiskTreeNode> = Vec::with_capacity(64);
    mut_stack.push(tree);
    while let Some(node) = mut_stack.pop() {
        let id = cursor;
        cursor += 1;
        if collapse[id] {
            node.children.clear();
            cursor += nodes[id].subtree_nodes.saturating_sub(1);
        } else {
            for child in node.children.iter_mut().rev() {
                mut_stack.push(child);
            }
        }
    }

    // Extreme flat directory fallback: keep only the largest top-level children within budget.
    if remaining > max_nodes {
        let keep_children = max_nodes.saturating_sub(1);
        for child in &mut tree.children {
            if !child.children.is_empty() {
                let removed = count_disk_tree_nodes(child).saturating_sub(1);
                child.children.clear();
                remaining = remaining.saturating_sub(removed);
            }
        }
        if remaining > max_nodes && tree.children.len() > keep_children {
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

/// Compacts `tree` to satisfy both the `max_nodes` node budget and the `max_json_bytes` serialized
/// JSON byte budget, guaranteeing `DiskTreeReady` stays well below daemon IPC frame limits even on
/// trees with extremely deep or long paths.
///
/// Returns `true` if `tree` was modified.
pub fn compact_disk_tree_for_ipc_within_bytes(
    tree: &mut DiskTreeNode,
    max_nodes: usize,
    max_json_bytes: usize,
) -> bool {
    let mut changed = compact_disk_tree_for_ipc(tree, max_nodes);
    let Some(mut json_bytes) = serialized_json_bytes(tree) else {
        return changed;
    };
    while json_bytes > max_json_bytes {
        let current_nodes = count_disk_tree_nodes(tree);
        if current_nodes <= 1 {
            break;
        }
        let scaled = ((current_nodes as u128 * max_json_bytes as u128)
            / (json_bytes.max(1) as u128)) as usize;
        let next_budget = (scaled * 9 / 10)
            .min(current_nodes.saturating_sub(1))
            .max(1);
        if compact_disk_tree_for_ipc(tree, next_budget) {
            changed = true;
        } else {
            break;
        }
        let Some(next_bytes) = serialized_json_bytes(tree) else {
            break;
        };
        json_bytes = next_bytes;
    }
    changed
}

fn compact_extension_breakdown(
    entries: &mut Vec<ExtensionBreakdownEntry>,
    max_entries: usize,
) -> bool {
    if max_entries == 0 {
        if entries.is_empty() {
            return false;
        }
        entries.clear();
        return true;
    }
    if entries.len() <= max_entries {
        return false;
    }
    let keep = max_entries.saturating_sub(1);
    let tail = entries.split_off(keep);
    let mut other_files = 0u64;
    let mut other_bytes = 0u64;
    let mut other_ratio = 0.0f32;
    for item in tail {
        other_files = other_files.saturating_add(item.file_count);
        other_bytes = other_bytes.saturating_add(item.total_bytes);
        other_ratio += item.ratio;
    }
    if other_files > 0 || other_bytes > 0 {
        if let Some(existing) = entries.iter_mut().find(|e| e.extension == "(other)") {
            existing.file_count = existing.file_count.saturating_add(other_files);
            existing.total_bytes = existing.total_bytes.saturating_add(other_bytes);
            existing.ratio += other_ratio;
        } else {
            entries.push(ExtensionBreakdownEntry {
                extension: "(other)".to_string(),
                category: FileVisualCategory::Other,
                file_count: other_files,
                total_bytes: other_bytes,
                ratio: other_ratio,
            });
        }
        entries.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.file_count.cmp(&a.file_count))
                .then_with(|| a.extension.cmp(&b.extension))
        });
    }
    true
}

fn trim_provenance_map_to_limit(
    tree: &DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
    limit: usize,
) -> bool {
    if extras.provenance_by_path.len() <= limit {
        return false;
    }
    if limit == 0 {
        extras.provenance_by_path.clear();
        return true;
    }

    let mut old = std::mem::take(&mut extras.provenance_by_path);
    let mut kept = BTreeMap::new();

    // 1. Always prioritize unreadable directory entries (PERMISSION_DENIED).
    for path in &extras.unreadable_paths {
        if kept.len() >= limit {
            break;
        }
        if let Some((k, v)) = old.remove_entry(path) {
            kept.insert(k, v);
        }
    }

    // 2. Prioritize remaining high-priority provenance flags in tree BFS order so leaf
    //    HARDLINK_DUPLICATE / SPARSE_FILE / APFS_CLONE entries never evict structural
    //    caveats (PERMISSION_DENIED, SKIPPED_MOUNT, FIRMLINK_TWIN, CLOUD_PLACEHOLDER,
    //    REFLINK_RECLAIMABLE).
    if kept.len() < limit {
        let mut queue = VecDeque::new();
        queue.push_back(tree);
        while let Some(node) = queue.pop_front() {
            if kept.len() >= limit {
                break;
            }
            if old.get(&node.path).is_some_and(|f| f.is_high_priority())
                && let Some((k, v)) = old.remove_entry(&node.path)
            {
                kept.insert(k, v);
            }
            for child in &node.children {
                queue.push_back(child);
            }
        }
    }

    // 2b. Retain any remaining high-priority entries (e.g. from precompacted_*_flat).
    if kept.len() < limit {
        let mut remaining_low = BTreeMap::new();
        for (k, v) in old {
            if kept.len() < limit && v.is_high_priority() {
                kept.insert(k, v);
            } else {
                remaining_low.insert(k, v);
            }
        }
        old = remaining_low;
    }

    // 3. Retain entries referenced by pre-compacted top-files lists.
    for entry in extras
        .precompacted_allocated_flat
        .iter()
        .chain(extras.precompacted_apparent_flat.iter())
    {
        if kept.len() >= limit {
            break;
        }
        if let Some((k, v)) = old.remove_entry(&entry.path) {
            kept.insert(k, v);
        }
    }

    // 4. Fill remaining budget with leaf provenance entries in tree BFS order.
    if kept.len() < limit {
        let mut queue = VecDeque::new();
        queue.push_back(tree);
        while let Some(node) = queue.pop_front() {
            if kept.len() >= limit {
                break;
            }
            if let Some((k, v)) = old.remove_entry(&node.path) {
                kept.insert(k, v);
            }
            for child in &node.children {
                queue.push_back(child);
            }
        }
    }

    extras.provenance_by_path = kept;
    true
}

/// Prunes and bounds `extras` for daemon IPC so `DiskTreeExtrasReady` cannot exceed the daemon
/// frame limit even on filesystems with hundreds of thousands of hardlinks, sparse files,
/// unreadable directories, or unique file extensions.
///
/// Retains all provenance entries whose paths are still reachable in the compacted `tree`,
/// `precompacted_*_flat`, or `unreadable_paths`, folds tail extensions beyond `max_extensions`
/// into `"(other)"` while preserving exact totals, and enforces `max_json_bytes`.
///
/// Returns `true` if `extras` was modified.
pub fn compact_disk_extras_for_ipc(
    tree: &DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
    max_provenance_entries: usize,
    max_extensions: usize,
    max_json_bytes: usize,
) -> bool {
    let mut changed = false;

    if !extras.provenance_by_path.is_empty() {
        let raw_map = std::mem::take(&mut extras.provenance_by_path);
        let before_len = raw_map.len();
        let mut retained_paths: HashSet<&Path> = HashSet::new();
        let mut stack = vec![tree];
        while let Some(node) = stack.pop() {
            retained_paths.insert(node.path.as_path());
            for child in &node.children {
                stack.push(child);
            }
        }
        for entry in &extras.precompacted_allocated_flat {
            retained_paths.insert(entry.path.as_path());
        }
        for entry in &extras.precompacted_apparent_flat {
            retained_paths.insert(entry.path.as_path());
        }
        for path in &extras.unreadable_paths {
            retained_paths.insert(path.as_path());
        }

        let mut filtered = BTreeMap::new();
        for (path, flags) in raw_map {
            if retained_paths.contains(path.as_path()) {
                filtered.insert(path, flags);
            }
        }
        if filtered.len() != before_len {
            changed = true;
        }
        extras.provenance_by_path = filtered;

        if trim_provenance_map_to_limit(tree, extras, max_provenance_entries) {
            changed = true;
        }
    }

    if compact_extension_breakdown(&mut extras.precompacted_extensions, max_extensions) {
        changed = true;
    }
    if compact_extension_breakdown(&mut extras.precompacted_apparent_extensions, max_extensions) {
        changed = true;
    }

    let Some(mut json_bytes) = serialized_json_bytes(extras) else {
        return changed;
    };
    while json_bytes > max_json_bytes {
        let mut shrunk = false;
        if !extras.provenance_by_path.is_empty() {
            let next_cap = if extras.provenance_by_path.len() <= 1 {
                0
            } else {
                extras.provenance_by_path.len() / 2
            };
            if trim_provenance_map_to_limit(tree, extras, next_cap) {
                changed = true;
                shrunk = true;
            }
        } else {
            if extras.precompacted_allocated_flat.len() > 1 {
                let half = extras.precompacted_allocated_flat.len() / 2;
                extras.precompacted_allocated_flat.truncate(half);
                changed = true;
                shrunk = true;
            } else if !extras.precompacted_allocated_flat.is_empty() {
                extras.precompacted_allocated_flat.clear();
                changed = true;
                shrunk = true;
            }
            if extras.precompacted_apparent_flat.len() > 1 {
                let half = extras.precompacted_apparent_flat.len() / 2;
                extras.precompacted_apparent_flat.truncate(half);
                changed = true;
                shrunk = true;
            } else if !extras.precompacted_apparent_flat.is_empty() {
                extras.precompacted_apparent_flat.clear();
                changed = true;
                shrunk = true;
            }
            if extras.unreadable_paths.len() > 1 {
                let half = extras.unreadable_paths.len() / 2;
                extras.unreadable_paths.truncate(half);
                changed = true;
                shrunk = true;
            } else if !extras.unreadable_paths.is_empty() {
                extras.unreadable_paths.clear();
                changed = true;
                shrunk = true;
            }
            if extras.precompacted_extensions.len() > 16 {
                let half = extras.precompacted_extensions.len() / 2;
                if compact_extension_breakdown(&mut extras.precompacted_extensions, half) {
                    changed = true;
                    shrunk = true;
                }
            }
            if extras.precompacted_apparent_extensions.len() > 16 {
                let half = extras.precompacted_apparent_extensions.len() / 2;
                if compact_extension_breakdown(&mut extras.precompacted_apparent_extensions, half) {
                    changed = true;
                    shrunk = true;
                }
            }
        }
        if !shrunk {
            break;
        }
        let Some(next_bytes) = serialized_json_bytes(extras) else {
            break;
        };
        json_bytes = next_bytes;
    }

    changed
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_rollup_parallel(
    start_dir: PathBuf,
    kept_ancestor_path: &Path,
    expected_dev: u64,
    cluster_size: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<SubtreeAccumulator, AnalyzerError> {
    let mut acc = SubtreeAccumulator::default();
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let rd = match std::fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    acc.extras.record_permission_denied(dir_path);
                }
                continue;
            }
        };
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;
        let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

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
            let is_dir = meta.is_dir();

            if is_dir {
                if firmlink_policy.is_twin(&child_path) {
                    acc.extras
                        .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                    continue;
                }
                if is_virtual_pseudo_fs_root(&child_path)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let entry_dev = meta.dev();
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(entry_dev),
                        false,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                acc.dir_count = acc.dir_count.saturating_add(1);
                pending_subdirs.push((child_path, next_dev));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let is_placeholder =
                broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
            let raw_apparent = meta.len();
            let (dev, ino, is_hardlink, raw_phys) =
                probe_entry_identity_and_phys(&child_path, &meta, cluster_size, is_placeholder);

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

            let child_name = entry.file_name().to_string_lossy().into_owned();
            if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
                acc.extras
                    .record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            if is_placeholder {
                acc.extras
                    .record_provenance(child_path, NodeProvenanceFlags::CLOUD_PLACEHOLDER);
                acc.extras.cloud_stats.placeholder_files =
                    acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                    .extras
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
                .try_fold(SubtreeAccumulator::default, |mut fold, (sub, sub_dev)| {
                    let part = scan_dir_rollup_parallel(
                        sub,
                        kept_ancestor_path,
                        sub_dev,
                        cluster_size,
                        firmlink_policy,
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
pub(super) fn scan_dir_kept_parallel(
    fs_dir: PathBuf,
    node_path: PathBuf,
    node_name_str: String,
    modified_at: Option<DateTime<Utc>>,
    depth: usize,
    keep_limit: usize,
    expected_dev: u64,
    cluster_size: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    if depth >= keep_limit {
        let acc = scan_dir_rollup_parallel(
            fs_dir,
            &node_path,
            expected_dev,
            cluster_size,
            firmlink_policy,
            apfs_state,
            progress,
            cancel,
        )?;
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
            acc.extras,
            acc.shared_candidates,
        ));
    }

    let rd = match std::fs::read_dir(&fs_dir) {
        Ok(rd) => rd,
        Err(err) => {
            let mut extras = DiskTreeScanExtras::default();
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                extras.record_permission_denied(node_path.clone());
            }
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
                extras,
                Vec::new(),
            ));
        }
    };

    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    let mut size_bytes = 0u64;
    let mut apparent_bytes = 0u64;
    let mut file_count = 0u64;
    let mut dir_count = 0u64;
    let mut extras = DiskTreeScanExtras::default();
    let mut shared_candidates = Vec::new();
    let mut children: Vec<DiskTreeNode> = Vec::new();
    let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>, u64)> = Vec::new();
    let mut dir_files = 0u64;
    let mut dir_bytes = 0u64;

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
        let is_dir = meta.is_dir();

        if is_dir {
            let child_name = entry.file_name().to_string_lossy().into_owned();
            if firmlink_policy.is_twin(&child_path) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::FIRMLINK_TWIN);
                children.push(DiskTreeNode {
                    name: child_name,
                    path: child_path,
                    size_bytes: 0,
                    apparent_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                    is_dir: true,
                    modified_at: modified_utc(&meta),
                    children: Vec::new(),
                });
                continue;
            }
            if is_virtual_pseudo_fs_root(&child_path)
                || is_windows_reparse_point_metadata(&meta)
                || broomie_platform::is_cloud_placeholder_metadata(&meta)
            {
                continue;
            }
            #[cfg(unix)]
            let next_dev = {
                use std::os::unix::fs::MetadataExt;
                let entry_dev = meta.dev();
                let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &child_path,
                    expected_dev,
                    Some(entry_dev),
                    false,
                ) else {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: modified_utc(&meta),
                        children: Vec::new(),
                    });
                    continue;
                };
                next_dev
            };
            #[cfg(not(unix))]
            let next_dev = expected_dev;
            subdirs.push((child_path, child_name, modified_utc(&meta), next_dev));
            continue;
        }
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || is_windows_reparse_point_metadata(&meta)
        {
            continue;
        }

        let is_placeholder = broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
        let raw_apparent = meta.len();
        let mod_at = modified_utc(&meta);
        let child_name = entry.file_name().to_string_lossy().into_owned();
        let (dev, ino, is_hardlink, raw_phys) =
            probe_entry_identity_and_phys(&child_path, &meta, cluster_size, is_placeholder);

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

        if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
            extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
        }

        if is_placeholder {
            extras.record_provenance(child_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
            extras.cloud_stats.placeholder_files =
                extras.cloud_stats.placeholder_files.saturating_add(1);
            extras.cloud_stats.placeholder_apparent_bytes = extras
                .cloud_stats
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
                .map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        sub_dev,
                        cluster_size,
                        firmlink_policy,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        } else {
            subdirs
                .into_iter()
                .map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        sub_dev,
                        cluster_size,
                        firmlink_policy,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        };

        for (child_node, sub_extras, sub_shared) in sub_results {
            size_bytes = size_bytes.saturating_add(child_node.size_bytes);
            apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
            file_count = file_count.saturating_add(child_node.file_count);
            dir_count = dir_count
                .saturating_add(child_node.dir_count)
                .saturating_add(1);
            merge_scan_extras(&mut extras, sub_extras);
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
        extras,
        shared_candidates,
    ))
}
