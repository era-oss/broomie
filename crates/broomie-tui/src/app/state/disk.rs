use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::{
    AgeMatrixCell, BadExtensionEntry, BasketItem, BrokenFileEntry, DiskSizeBasis, DiskTreeNode,
    DuplicateGroup, ExtensionBreakdownEntry, FlatFileEntry, LargeFileEntry, MediaDuplicateGroup,
    MediaItem, MediaKind, MimeHistogramEntry, NestedBarRow, NodeProvenanceFlags,
    build_age_matrix_and_mime_histogram, build_flat_file_index, build_nested_bar_rows,
    is_sparse_file_entry,
};
use broomie_core::cleaners::CleanItem;
use broomie_core::cleaners::dev::docker::{conflicting_prune_ids_for, is_docker_system_prune_item};
use broomie_core::platform::{MountedVolumeInfo, StandardPaths};
use broomie_core::ui_model::BasketPathStatus;
use broomie_core::{DeletionMode, Language, UiMode, clean_item_from_hygiene_path};

use crate::i18n::{tr, tr_fmt};

use super::*;

/// Structural fingerprint for Space Lens tree + scan extras invalidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskTreeFingerprint {
    version: u64,
    has_tree: bool,
    tree_root_bytes: u64,
    tree_root_apparent: u64,
    tree_file_count: u64,
    tree_dir_count: u64,
    tree_children_len: usize,
    tree_children_ptr: usize,
    extras_present: bool,
    extras_alloc_flat_len: usize,
    extras_alloc_flat_ptr: usize,
    extras_app_flat_len: usize,
    extras_app_flat_ptr: usize,
    extras_ext_len: usize,
    extras_age_len: usize,
    extras_mime_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlatAnalyticsCacheKey {
    fingerprint: DiskTreeFingerprint,
    basis: DiskSizeBasis,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FilteredFlatCacheKey {
    fingerprint: DiskTreeFingerprint,
    basis: DiskSizeBasis,
    search_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApparentNodeCacheKey {
    fingerprint: DiskTreeFingerprint,
    path: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SpaceLensAnalyticsCache {
    flat_key: Option<FlatAnalyticsCacheKey>,
    flat_files: Arc<Vec<FlatFileEntry>>,
    extensions: Arc<Vec<ExtensionBreakdownEntry>>,
    filtered_flat_key: Option<FilteredFlatCacheKey>,
    filtered_flat_indices: Arc<Vec<usize>>,
    age_mime_key: Option<FlatAnalyticsCacheKey>,
    age_mime: Arc<(Vec<AgeMatrixCell>, Vec<MimeHistogramEntry>)>,
    apparent_rebased: Option<(ApparentNodeCacheKey, DiskTreeNode)>,
    #[cfg(test)]
    pub(crate) flat_rebuilds: u64,
    #[cfg(test)]
    pub(crate) filtered_rebuilds: u64,
    #[cfg(test)]
    pub(crate) age_mime_rebuilds: u64,
}

/// File category filter for `[4] Disk -> Large & Old Files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeFileCategory {
    Archives,
    Videos,
    DiskImages,
    VirtualMachines,
    ModelsData,
    Other,
}

impl LargeFileCategory {
    pub const ALL: [Self; 6] = [
        Self::Archives,
        Self::Videos,
        Self::DiskImages,
        Self::VirtualMachines,
        Self::ModelsData,
        Self::Other,
    ];

    pub fn classify(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        match ext.as_str() {
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" => Self::Archives,
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv" => Self::Videos,
            "iso" | "dmg" | "img" | "pkg" | "msi" | "appimage" | "deb" | "rpm" => Self::DiskImages,
            "vhd" | "vhdx" | "qcow2" | "vmdk" | "vdi" | "ova" | "ovf" => Self::VirtualMachines,
            "gguf" | "onnx" | "safetensors" | "pt" | "pth" | "bin" | "parquet" | "sqlite"
            | "db" | "npy" | "npz" => Self::ModelsData,
            _ => Self::Other,
        }
    }

    pub fn next_opt(current: Option<Self>) -> Option<Self> {
        match current {
            None => Some(Self::Archives),
            Some(Self::Archives) => Some(Self::Videos),
            Some(Self::Videos) => Some(Self::DiskImages),
            Some(Self::DiskImages) => Some(Self::VirtualMachines),
            Some(Self::VirtualMachines) => Some(Self::ModelsData),
            Some(Self::ModelsData) => Some(Self::Other),
            Some(Self::Other) => None,
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Archives => "gui.disk.cat_archives",
            Self::Videos => "gui.disk.cat_videos",
            Self::DiskImages => "gui.disk.cat_disk_images",
            Self::VirtualMachines => "gui.disk.cat_vms",
            Self::ModelsData => "gui.disk.cat_models_data",
            Self::Other => "gui.disk.cat_other",
        }
    }
}

/// Sort field for `[4] Disk -> Large & Old Files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargeSortBy {
    #[default]
    Size,
    Age,
    Name,
    Category,
}

impl LargeSortBy {
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Age,
            Self::Age => Self::Name,
            Self::Name => Self::Category,
            Self::Category => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Age)
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "cleaner.size",
            Self::Age => "disk.age_days",
            Self::Name => "gui.disk.col_name_path",
            Self::Category => "logs.field_category",
        }
    }
}

/// Age filter on `[4] Disk -> Large/Old`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargeAgeFilter {
    #[default]
    All,
    Days30,
    Days90,
    Days180,
    Days365,
}

impl LargeAgeFilter {
    pub const fn min_days(self) -> Option<u64> {
        match self {
            Self::All => None,
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Days180 => Some(180),
            Self::Days365 => Some(365),
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Days30,
            Self::Days30 => Self::Days90,
            Self::Days90 => Self::Days180,
            Self::Days180 => Self::Days365,
            Self::Days365 => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "tui.state.any_age"),
            Self::Days30 => ">30d",
            Self::Days90 => ">90d",
            Self::Days180 => ">180d",
            Self::Days365 => ">365d",
        }
    }
}

/// Flattened visual row in `4: Disk -> Duplicates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DupeListRow {
    GroupHeader {
        hash_hex: String,
        file_size: u64,
        copy_count: usize,
        wasted_bytes: u64,
        first_path: PathBuf,
        expanded: bool,
    },
    FileCopy {
        hash_hex: String,
        path: PathBuf,
        file_size: u64,
        copy_index: usize,
        total_copies: usize,
    },
}

/// Flattened row for the Perceptual Media Duplicates list in Tab `[4] Disk`.
#[derive(Debug, Clone)]
pub enum MediaDupeListRow {
    GroupHeader {
        group_key: String,
        kind: MediaKind,
        max_hamming_distance: u32,
        item_count: usize,
        wasted_bytes: u64,
        expanded: bool,
    },
    MediaFile {
        group_key: String,
        item: MediaItem,
    },
}

/// Active subview within Tab `[4] Disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSubView {
    Tree,
    LargeOld,
    Duplicates,
    Basket,
    Insights,
}

/// Active presentation mode within `[4] Disk -> Tree` (Space Lens 3.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpaceLensViewMode {
    #[default]
    Tree,
    MillerColumns,
    FlatFiles,
}

impl SpaceLensViewMode {
    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Tree),
        }
    }
}

pub(in crate::app) fn find_relative_breadcrumb(
    node: &DiskTreeNode,
    target_path: &std::path::Path,
    trail: &mut Vec<String>,
) -> bool {
    if node.path == target_path {
        return true;
    }
    for child in &node.children {
        if child.is_dir {
            trail.push(child.name.clone());
            if find_relative_breadcrumb(child, target_path, trail) {
                return true;
            }
            trail.pop();
        }
    }
    false
}

pub(in crate::app) fn compute_dedup_scan_totals(
    items: &[CleanItem],
    selected_ids: &HashSet<String>,
) -> (u64, u64) {
    let mut covered_ids: HashSet<String> = HashSet::new();
    for item in items {
        if is_docker_system_prune_item(&item.id) {
            for id in conflicting_prune_ids_for(&item.id) {
                covered_ids.insert(id);
            }
        }
    }
    let total_bytes = items
        .iter()
        .filter(|i| !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_bytes = items
        .iter()
        .filter(|i| selected_ids.contains(&i.id) && !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    (total_bytes, selected_bytes)
}

/// Returns the default initial [`PathBuf`] used when scanning disk spaces.
pub fn default_disk_root(paths: &StandardPaths) -> PathBuf {
    paths.home.clone()
}

fn merge_disk_subtree_recursive(node: &mut DiskTreeNode, subtree: &DiskTreeNode) -> bool {
    if node.path == subtree.path {
        node.size_bytes = subtree.size_bytes;
        node.apparent_bytes = subtree.apparent_bytes;
        node.file_count = subtree.file_count;
        node.dir_count = subtree.dir_count;
        node.modified_at = subtree.modified_at;
        node.children = subtree.children.clone();
        return true;
    }
    let mut merged = false;
    for child in &mut node.children {
        if child.is_dir
            && (child.path == subtree.path || subtree.path.starts_with(&child.path))
            && merge_disk_subtree_recursive(child, subtree)
        {
            merged = true;
            break;
        }
    }
    if !merged {
        for child in &mut node.children {
            if child.is_dir && merge_disk_subtree_recursive(child, subtree) {
                merged = true;
                break;
            }
        }
    }
    if merged {
        recompute_disk_dir_totals(node);
    }
    merged
}

fn recompute_disk_dir_totals(node: &mut DiskTreeNode) {
    if !node.is_dir || node.children.is_empty() {
        return;
    }
    let mut sz = 0u64;
    let mut app = 0u64;
    let mut fc = 0u64;
    let mut dc = 0u64;
    for child in &node.children {
        sz = sz.saturating_add(child.size_bytes);
        app = app.saturating_add(child.apparent_bytes);
        fc = fc.saturating_add(child.file_count);
        dc = dc
            .saturating_add(child.dir_count)
            .saturating_add(u64::from(child.is_dir));
    }
    node.size_bytes = sz;
    node.apparent_bytes = app;
    node.file_count = fc;
    node.dir_count = dc;
    node.children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn node_needs_apparent_rebase(node: &DiskTreeNode, remaining_depth: usize) -> bool {
    if node.size_bytes != node.apparent_bytes {
        return true;
    }
    if remaining_depth == 0 {
        return false;
    }
    node.children
        .iter()
        .any(|c| node_needs_apparent_rebase(c, remaining_depth - 1))
}

fn clone_disk_node_apparent_basis(node: &DiskTreeNode, remaining_depth: usize) -> DiskTreeNode {
    let mut children = if remaining_depth == 0 {
        Vec::new()
    } else {
        node.children
            .iter()
            .map(|c| clone_disk_node_apparent_basis(c, remaining_depth - 1))
            .collect::<Vec<_>>()
    };
    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    DiskTreeNode {
        name: node.name.clone(),
        path: node.path.clone(),
        size_bytes: node.apparent_bytes,
        apparent_bytes: node.apparent_bytes,
        is_dir: node.is_dir,
        file_count: node.file_count,
        dir_count: node.dir_count,
        modified_at: node.modified_at,
        children,
    }
}

impl AppState {
    /// Mounted volumes filtered by `disk_include_readonly_mounts` (Power mode).
    pub fn filtered_mounted_volumes(&self) -> Vec<&MountedVolumeInfo> {
        self.mounted_volumes
            .iter()
            .filter(|v| {
                if self.is_power_mode() && self.disk_include_readonly_mounts {
                    true
                } else {
                    !v.is_read_only && !v.is_disk_image
                }
            })
            .collect()
    }

    /// Returns [`BasketPathStatus`] indicating whether `path` is staged directly, covered
    /// by a staged ancestor directory, or contains staged descendants in [`Self::collector_basket`].
    pub fn basket_path_status(&self, path: &Path) -> BasketPathStatus {
        let items = self.collector_basket.items();
        if items.iter().any(|item| item.path == path) {
            return BasketPathStatus::StagedDirect;
        }
        if items
            .iter()
            .any(|item| item.is_dir && path != item.path && path.starts_with(&item.path))
        {
            return BasketPathStatus::CoveredByAncestor;
        }
        let nested = items
            .iter()
            .filter(|item| item.path != path && item.path.starts_with(path))
            .count();
        if nested > 0 {
            BasketPathStatus::ContainsStagedDescendants(nested)
        } else {
            BasketPathStatus::Unstaged
        }
    }

    pub(in crate::app) fn trim_disk_breadcrumb_to_tree(&mut self, tree: &DiskTreeNode) {
        let mut valid_depth = 0usize;
        let mut cur = tree;
        for seg in &self.disk_breadcrumb {
            if let Some(child) = cur.children.iter().find(|c| &c.name == seg) {
                cur = child;
                valid_depth += 1;
            } else {
                break;
            }
        }
        self.disk_breadcrumb.truncate(valid_depth);
    }

    pub fn current_disk_node(&self) -> Option<&DiskTreeNode> {
        let mut cur = self.disk_tree.as_ref()?;
        for seg in &self.disk_breadcrumb {
            if let Some(child) = cur.children.iter().find(|c| &c.name == seg) {
                cur = child;
            } else {
                break;
            }
        }
        Some(cur)
    }

    /// Returns `Some(path)` when the currently drilled-in directory was pruned by `max_depth` or
    /// IPC compaction (empty `children` despite having files or subdirectories) and has not yet
    /// been lazily scanned.
    pub fn active_disk_node_needs_drill_scan(&self) -> Option<PathBuf> {
        let active = self.current_disk_node()?;
        if active.is_dir
            && active.children.is_empty()
            && (active.file_count > 0 || active.dir_count > 0)
            && !self.disk_drill_scanned_paths.contains(&active.path)
        {
            Some(active.path.clone())
        } else {
            None
        }
    }

    /// Bumps [`Self::disk_tree_version`] and clears derived Space Lens analytics caches.
    pub(in crate::app) fn bump_disk_tree_version(&mut self) {
        self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
        *self.space_lens_cache.borrow_mut() = SpaceLensAnalyticsCache::default();
    }

    fn disk_tree_fingerprint(&self) -> DiskTreeFingerprint {
        let (
            has_tree,
            tree_root_bytes,
            tree_root_apparent,
            tree_file_count,
            tree_dir_count,
            tree_children_len,
            tree_children_ptr,
        ) = match &self.disk_tree {
            Some(tree) => (
                true,
                tree.size_bytes,
                tree.apparent_bytes,
                tree.file_count,
                tree.dir_count,
                tree.children.len(),
                tree.children.as_ptr() as usize,
            ),
            None => (false, 0, 0, 0, 0, 0, 0),
        };
        let (
            extras_present,
            extras_alloc_flat_len,
            extras_alloc_flat_ptr,
            extras_app_flat_len,
            extras_app_flat_ptr,
            extras_ext_len,
            extras_age_len,
            extras_mime_len,
        ) = match &self.disk_scan_extras {
            Some(e) => (
                true,
                e.precompacted_allocated_flat.len(),
                e.precompacted_allocated_flat.as_ptr() as usize,
                e.precompacted_apparent_flat.len(),
                e.precompacted_apparent_flat.as_ptr() as usize,
                e.precompacted_extensions.len(),
                e.precompacted_age_matrix.len(),
                e.precompacted_mime_histogram.len(),
            ),
            None => (false, 0, 0, 0, 0, 0, 0, 0),
        };
        DiskTreeFingerprint {
            version: self.disk_tree_version,
            has_tree,
            tree_root_bytes,
            tree_root_apparent,
            tree_file_count,
            tree_dir_count,
            tree_children_len,
            tree_children_ptr,
            extras_present,
            extras_alloc_flat_len,
            extras_alloc_flat_ptr,
            extras_app_flat_len,
            extras_app_flat_ptr,
            extras_ext_len,
            extras_age_len,
            extras_mime_len,
        }
    }

    fn ensure_flat_and_ext_cached(
        &self,
        cache: &mut SpaceLensAnalyticsCache,
    ) -> DiskTreeFingerprint {
        let fingerprint = self.disk_tree_fingerprint();
        let key = FlatAnalyticsCacheKey {
            fingerprint,
            basis: self.disk_size_basis,
        };
        if cache.flat_key == Some(key) {
            return fingerprint;
        }
        #[cfg(test)]
        {
            cache.flat_rebuilds = cache.flat_rebuilds.saturating_add(1);
        }

        let pre_flat = self.disk_scan_extras.as_ref().and_then(|extras| {
            let pre = match self.disk_size_basis {
                DiskSizeBasis::Allocated => &extras.precompacted_allocated_flat,
                DiskSizeBasis::Apparent => &extras.precompacted_apparent_flat,
            };
            (!pre.is_empty()).then_some(pre)
        });
        let pre_ext = (self.disk_size_basis == DiskSizeBasis::Allocated)
            .then_some(self.disk_scan_extras.as_ref())
            .flatten()
            .and_then(|extras| {
                (!extras.precompacted_extensions.is_empty())
                    .then_some(&extras.precompacted_extensions)
            });

        let (flat, ext) = if let (Some(pf), Some(pe)) = (pre_flat, pre_ext) {
            (pf.clone(), pe.clone())
        } else if let Some(tree) = &self.disk_tree {
            let top_n = if pre_flat.is_some() { 0 } else { 500 };
            let (computed_flat, computed_ext) =
                build_flat_file_index(tree, self.disk_size_basis, top_n);
            (
                pre_flat.cloned().unwrap_or(computed_flat),
                pre_ext.cloned().unwrap_or(computed_ext),
            )
        } else {
            (
                pre_flat.cloned().unwrap_or_default(),
                pre_ext.cloned().unwrap_or_default(),
            )
        };

        cache.flat_key = Some(key);
        cache.flat_files = Arc::new(flat);
        cache.extensions = Arc::new(ext);
        // Flat files changed, so any prior filtered index slice is stale.
        cache.filtered_flat_key = None;
        fingerprint
    }

    /// Splices a lazily scanned subdirectory [`DiskTreeNode`] into [`Self::disk_tree`] while
    /// preserving [`Self::disk_breadcrumb`].
    pub fn merge_disk_subtree(&mut self, subtree: &DiskTreeNode) -> bool {
        let Some(root) = self.disk_tree.as_mut() else {
            return false;
        };
        let merged = merge_disk_subtree_recursive(root, subtree);
        if merged {
            self.bump_disk_tree_version();
        }
        merged
    }

    pub fn filtered_disk_children(&self) -> Vec<&DiskTreeNode> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut children: Vec<_> = node
            .children
            .iter()
            .filter(|c| needle.is_empty() || c.name.to_ascii_lowercase().contains(&needle))
            .collect();
        let basis = self.disk_size_basis;
        if !children.is_sorted_by_key(|a| std::cmp::Reverse(basis.node_bytes(a))) {
            children.sort_by_key(|a| std::cmp::Reverse(basis.node_bytes(a)));
        }
        children
    }

    /// Returns the parent [`DiskTreeNode`] of [`Self::current_disk_node`] when drilled down.
    pub fn parent_disk_node(&self) -> Option<&DiskTreeNode> {
        if self.disk_breadcrumb.is_empty() {
            return None;
        }
        let mut cur = self.disk_tree.as_ref()?;
        for seg in &self.disk_breadcrumb[..self.disk_breadcrumb.len() - 1] {
            cur = cur.children.iter().find(|c| &c.name == seg)?;
        }
        Some(cur)
    }

    /// Returns `true` when a staged Collector Basket item is a cloud-only dataless placeholder.
    pub fn is_basket_item_cloud_placeholder(&self, item: &BasketItem) -> bool {
        self.disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&item.path))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER))
            || (!item.is_dir
                && item.size_bytes == 0
                && broomie_core::platform::detect_cloud_provider_for_path(&item.path).is_some())
    }

    /// Returns combined [`NodeProvenanceFlags`] for `node` from scan extras plus sparse heuristics.
    pub fn provenance_flags_for_node(&self, node: &DiskTreeNode) -> NodeProvenanceFlags {
        let mut flags = self
            .disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&node.path).copied())
            .unwrap_or(NodeProvenanceFlags::NONE);
        if is_sparse_file_entry(
            &node.name,
            node.is_dir,
            flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER),
            node.size_bytes,
            node.apparent_bytes,
        ) {
            flags.insert(NodeProvenanceFlags::SPARSE_FILE);
        }
        flags
    }

    /// Returns cached global top flat files for the active [`DiskSizeBasis`], preferring
    /// pre-compacted scan extras when available.
    pub fn cached_disk_flat_files(&self) -> Arc<Vec<FlatFileEntry>> {
        let mut cache = self.space_lens_cache.borrow_mut();
        self.ensure_flat_and_ext_cached(&mut cache);
        Arc::clone(&cache.flat_files)
    }

    /// Returns cached `(flat_files, filtered_indices)` for the active [`DiskSizeBasis`] and
    /// inline search query.
    pub fn cached_filtered_flat_file_indices(&self) -> (Arc<Vec<FlatFileEntry>>, Arc<Vec<usize>>) {
        let mut cache = self.space_lens_cache.borrow_mut();
        let fingerprint = self.ensure_flat_and_ext_cached(&mut cache);
        let key = FilteredFlatCacheKey {
            fingerprint,
            basis: self.disk_size_basis,
            search_query: self.search_input.value().trim().to_ascii_lowercase(),
        };
        if cache.filtered_flat_key.as_ref() != Some(&key) {
            #[cfg(test)]
            {
                cache.filtered_rebuilds = cache.filtered_rebuilds.saturating_add(1);
            }
            let indices: Vec<usize> = if key.search_query.is_empty() {
                (0..cache.flat_files.len()).collect()
            } else {
                let needle = key.search_query.as_str();
                cache
                    .flat_files
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| {
                        f.name.to_ascii_lowercase().contains(needle)
                            || f.path
                                .to_string_lossy()
                                .to_ascii_lowercase()
                                .contains(needle)
                            || f.extension.to_ascii_lowercase().contains(needle)
                    })
                    .map(|(idx, _)| idx)
                    .collect()
            };
            cache.filtered_flat_indices = Arc::new(indices);
            cache.filtered_flat_key = Some(key);
        }
        (
            Arc::clone(&cache.flat_files),
            Arc::clone(&cache.filtered_flat_indices),
        )
    }

    /// Returns cached aggregated file extension breakdown for the active [`DiskSizeBasis`].
    pub fn cached_disk_extension_breakdown(&self) -> Arc<Vec<ExtensionBreakdownEntry>> {
        let mut cache = self.space_lens_cache.borrow_mut();
        self.ensure_flat_and_ext_cached(&mut cache);
        Arc::clone(&cache.extensions)
    }

    /// Returns cached `(age_matrix, mime_histogram)` for the active [`DiskSizeBasis`].
    pub fn cached_disk_age_and_mime(&self) -> Arc<(Vec<AgeMatrixCell>, Vec<MimeHistogramEntry>)> {
        let mut cache = self.space_lens_cache.borrow_mut();
        let key = FlatAnalyticsCacheKey {
            fingerprint: self.disk_tree_fingerprint(),
            basis: self.disk_size_basis,
        };
        if cache.age_mime_key != Some(key) {
            #[cfg(test)]
            {
                cache.age_mime_rebuilds = cache.age_mime_rebuilds.saturating_add(1);
            }
            let val = if self.disk_size_basis == DiskSizeBasis::Allocated
                && let Some(extras) = &self.disk_scan_extras
                && (!extras.precompacted_age_matrix.is_empty()
                    || !extras.precompacted_mime_histogram.is_empty())
            {
                (
                    extras.precompacted_age_matrix.clone(),
                    extras.precompacted_mime_histogram.clone(),
                )
            } else if let Some(tree) = &self.disk_tree {
                build_age_matrix_and_mime_histogram(tree, self.disk_size_basis)
            } else {
                (Vec::new(), Vec::new())
            };
            cache.age_mime = Arc::new(val);
            cache.age_mime_key = Some(key);
        }
        Arc::clone(&cache.age_mime)
    }

    /// Returns global top flat files for the active [`DiskSizeBasis`], preferring pre-compacted
    /// scan extras when available.
    pub fn disk_flat_files(&self) -> Vec<FlatFileEntry> {
        self.cached_disk_flat_files().as_ref().clone()
    }

    /// Returns [`Self::disk_flat_files`] filtered by the active inline search query.
    pub fn filtered_flat_files(&self) -> Vec<FlatFileEntry> {
        let (files, indices) = self.cached_filtered_flat_file_indices();
        indices.iter().map(|&idx| files[idx].clone()).collect()
    }

    /// Returns aggregated file extension breakdown for the active [`DiskSizeBasis`].
    pub fn disk_extension_breakdown(&self) -> Vec<ExtensionBreakdownEntry> {
        self.cached_disk_extension_breakdown().as_ref().clone()
    }

    /// Returns full-tree `(age_matrix, mime_histogram)` for the active [`DiskSizeBasis`].
    pub fn disk_age_and_mime(&self) -> (Vec<AgeMatrixCell>, Vec<MimeHistogramEntry>) {
        self.cached_disk_age_and_mime().as_ref().clone()
    }

    pub fn disk_tree_total_count(&self) -> usize {
        if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
            return self.cached_disk_flat_files().len();
        }
        self.current_disk_node()
            .map_or(0, |node| node.children.len())
    }

    pub fn disk_tree_selectable_len(&self) -> usize {
        if self.current_disk_node().is_none() {
            return 0;
        }
        if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
            return self.cached_filtered_flat_file_indices().1.len();
        }
        if self.disk_view_mode == SpaceLensViewMode::Tree && self.disk_bar_mode {
            let parent_row = usize::from(!self.disk_breadcrumb.is_empty());
            return self.disk_nested_bar_rows(12).len() + parent_row;
        }
        let children_len = self.filtered_disk_children().len();
        if self.disk_breadcrumb.is_empty() {
            children_len
        } else {
            children_len + 1
        }
    }

    /// Computes `dust`-style nested proportional bar rows for the active disk tree node.
    pub fn disk_nested_bar_rows(&self, bar_width: usize) -> Vec<NestedBarRow> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let rows = match self.disk_size_basis {
            DiskSizeBasis::Allocated => build_nested_bar_rows(node, 4, 48, bar_width),
            DiskSizeBasis::Apparent if !node_needs_apparent_rebase(node, 4) => {
                build_nested_bar_rows(node, 4, 48, bar_width)
            }
            DiskSizeBasis::Apparent => {
                let mut cache = self.space_lens_cache.borrow_mut();
                let key = ApparentNodeCacheKey {
                    fingerprint: self.disk_tree_fingerprint(),
                    path: node.path.clone(),
                };
                if cache
                    .apparent_rebased
                    .as_ref()
                    .is_none_or(|(cached_key, _)| cached_key != &key)
                {
                    let rebased = clone_disk_node_apparent_basis(node, 4);
                    cache.apparent_rebased = Some((key, rebased));
                }
                cache.apparent_rebased.as_ref().map_or_else(
                    || build_nested_bar_rows(node, 4, 48, bar_width),
                    |(_, rebased)| build_nested_bar_rows(rebased, 4, 48, bar_width),
                )
            }
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        if needle.is_empty() {
            rows
        } else {
            rows.into_iter()
                .filter(|r| {
                    r.depth == 0
                        || r.name.to_ascii_lowercase().contains(&needle)
                        || r.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .collect()
        }
    }

    pub fn filtered_large_files(&self) -> Vec<&LargeFileEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let min_days = self.large_age_filter.min_days();
        let cat_filter = self.large_category_filter;
        let include_cloud = self.large_include_cloud_placeholders;
        let mut out: Vec<&LargeFileEntry> = self
            .large_files
            .iter()
            .filter(|e| include_cloud || !e.is_cloud_placeholder)
            .filter(|e| min_days.is_none_or(|d| e.age_days >= d))
            .filter(|e| cat_filter.is_none_or(|c| LargeFileCategory::classify(&e.path) == c))
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.large_sort_desc;
        out.sort_by(|a, b| {
            let ord = match self.large_sort_by {
                LargeSortBy::Size => cmp_dir(
                    a.local_bytes()
                        .cmp(&b.local_bytes())
                        .then_with(|| a.size_bytes.cmp(&b.size_bytes)),
                    desc,
                ),
                LargeSortBy::Age => cmp_dir(a.age_days.cmp(&b.age_days), desc),
                LargeSortBy::Name => {
                    let an = a
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let bn = b
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    cmp_dir(an.cmp(&bn), desc)
                }
                LargeSortBy::Category => {
                    let ac = LargeFileCategory::classify(&a.path) as u8;
                    let bc = LargeFileCategory::classify(&b.path) as u8;
                    cmp_dir(ac.cmp(&bc), desc)
                }
            };
            ord.then_with(|| b.local_bytes().cmp(&a.local_bytes()))
                .then_with(|| a.path.cmp(&b.path))
        });
        out
    }

    pub fn filtered_duplicate_groups(&self) -> Vec<&DuplicateGroup> {
        let Some(report) = &self.duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.hash_hex.to_ascii_lowercase().contains(&needle)
                    || g.paths
                        .iter()
                        .any(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn duplicates_total_count(&self) -> usize {
        self.duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Returns the flattened list of duplicate group headers and expanded file copy rows.
    pub fn flattened_dupe_rows(&self) -> Vec<DupeListRow> {
        let mut rows = Vec::new();
        for g in self.filtered_duplicate_groups() {
            let expanded = self.expanded_dupe_groups.contains(&g.hash_hex);
            let first_path = g.paths.first().cloned().unwrap_or_default();
            rows.push(DupeListRow::GroupHeader {
                hash_hex: g.hash_hex.clone(),
                file_size: g.file_size,
                copy_count: g.paths.len(),
                wasted_bytes: g.wasted_bytes,
                first_path,
                expanded,
            });
            if expanded {
                for (idx, path) in g.paths.iter().enumerate() {
                    rows.push(DupeListRow::FileCopy {
                        hash_hex: g.hash_hex.clone(),
                        path: path.clone(),
                        file_size: g.file_size,
                        copy_index: idx,
                        total_copies: g.paths.len(),
                    });
                }
            }
        }
        rows
    }

    /// Returns perceptual media duplicate groups matching the active search query.
    pub fn filtered_media_duplicate_groups(&self) -> Vec<&MediaDuplicateGroup> {
        let Some(report) = &self.media_duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.group_key.to_ascii_lowercase().contains(&needle)
                    || g.items.iter().any(|i| {
                        i.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                    })
            })
            .collect()
    }

    pub fn media_duplicates_total_count(&self) -> usize {
        self.media_duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Total number of pagination pages across [`Self::filtered_media_duplicate_groups`].
    pub fn media_total_pages(&self) -> usize {
        let total = self.filtered_media_duplicate_groups().len();
        if total == 0 {
            1
        } else {
            total.div_ceil(MEDIA_DUPE_GROUPS_PER_PAGE)
        }
    }

    /// Returns the active page slice of [`Self::filtered_media_duplicate_groups`].
    pub fn paged_media_duplicate_groups(&self) -> Vec<&MediaDuplicateGroup> {
        let groups = self.filtered_media_duplicate_groups();
        let pages = if groups.is_empty() {
            1
        } else {
            groups.len().div_ceil(MEDIA_DUPE_GROUPS_PER_PAGE)
        };
        let page = self.media_page.min(pages.saturating_sub(1));
        let start = page * MEDIA_DUPE_GROUPS_PER_PAGE;
        groups
            .into_iter()
            .skip(start)
            .take(MEDIA_DUPE_GROUPS_PER_PAGE)
            .collect()
    }

    /// Returns the flattened list of perceptual media duplicate group headers and item rows
    /// for the active pagination page.
    pub fn flattened_media_dupe_rows(&self) -> Vec<MediaDupeListRow> {
        let mut rows = Vec::new();
        for g in self.paged_media_duplicate_groups() {
            let expanded = !self.collapsed_media_groups.contains(&g.group_key);
            rows.push(MediaDupeListRow::GroupHeader {
                group_key: g.group_key.clone(),
                kind: g.kind,
                max_hamming_distance: g.max_hamming_distance,
                item_count: g.items.len(),
                wasted_bytes: g.wasted_bytes,
                expanded,
            });
            if expanded {
                for item in &g.items {
                    rows.push(MediaDupeListRow::MediaFile {
                        group_key: g.group_key.clone(),
                        item: item.clone(),
                    });
                }
            }
        }
        rows
    }

    /// Returns all hygiene entries `(is_broken_symlink, &PathBuf)` matching the active search query.
    pub fn hygiene_entries(&self) -> Vec<(bool, &PathBuf)> {
        let Some(hyg) = &self.hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for p in &hyg.empty_dirs {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((false, p));
            }
        }
        for p in &hyg.broken_symlinks {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((true, p));
            }
        }
        out
    }

    /// Returns structurally broken files matching the active search query.
    pub fn filtered_broken_files(&self) -> Vec<&BrokenFileEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .broken_files
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.format.to_ascii_lowercase().contains(&needle)
                    || e.reason.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns mismatched-extension files matching the active search query.
    pub fn filtered_bad_extensions(&self) -> Vec<&BadExtensionEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .bad_extensions
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.current_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_mime.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Total number of rows rendered in the Disk Hygiene pane (empty dirs, broken symlinks,
    /// structurally broken files, and mismatched extensions).
    pub fn hygiene_display_len(&self) -> usize {
        self.hygiene_entries().len()
            + self.filtered_broken_files().len()
            + self.filtered_bad_extensions().len()
    }

    /// Returns filtered External Volume items in `[2] Cleaner -> External`, sorted by `external_sort_by`.
    pub fn filtered_external_volume_items(&self) -> Vec<&CleanItem> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = self
            .external_volume_items
            .iter()
            .filter(|i| {
                needle.is_empty()
                    || i.label.to_ascii_lowercase().contains(&needle)
                    || i.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        sort_clean_items_by_cleanup(&mut items, self.external_sort_by, self.external_sort_desc);
        items
    }

    /// Returns combined list of broken & bad-extension paths in `4: Disk -> Duplicates` inspector.
    pub fn broken_and_bad_ext_paths(&self) -> Vec<(PathBuf, u64, String)> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for b in &report.broken_files {
            out.push((
                b.path.clone(),
                b.size_bytes,
                tr_fmt(
                    self.language,
                    "tui_m.broken_file_tag",
                    &[("fmt", &b.format), ("reason", &b.reason)],
                ),
            ));
        }
        for e in &report.bad_extensions {
            out.push((
                e.path.clone(),
                e.size_bytes,
                tr_fmt(
                    self.language,
                    "tui_m.bad_ext_tag",
                    &[
                        ("cur", &e.current_extension),
                        ("det", &e.detected_extension),
                    ],
                ),
            ));
        }
        out
    }

    /// Builds [`CleanItem`] entries for all selected broken/bad-extension paths (or the focused row).
    pub fn selected_broken_clean_items(&self) -> Vec<CleanItem> {
        let entries = self.broken_and_bad_ext_paths();
        let selected: Vec<(PathBuf, u64, String)> = if !self.selected_broken_paths.is_empty() {
            entries
                .into_iter()
                .filter(|(p, _, _)| self.selected_broken_paths.contains(p))
                .collect()
        } else {
            entries
                .get(clamp_index(self.broken_selected, entries.len()))
                .cloned()
                .into_iter()
                .collect()
        };
        selected
            .into_iter()
            .map(|(path, size_bytes, desc)| {
                let mut item = clean_item_from_hygiene_path(&path, false);
                item.size_bytes = size_bytes;
                item.notes = Some(desc);
                item
            })
            .collect()
    }

    /// Returns the deletion mode enforced for regenerable dev/AI caches (`Trash` is coerced to `Permanent`).
    pub fn effective_dev_cache_deletion_mode(&self) -> DeletionMode {
        if self.dev_deletion_mode == DeletionMode::Trash {
            DeletionMode::Permanent
        } else {
            self.dev_deletion_mode
        }
    }

    /// Returns the deletion mode enforced for Docker CLI prunes (`Dry-Run` or `Permanent` CLI Prune).
    pub fn effective_docker_deletion_mode(&self) -> DeletionMode {
        match self.dev_deletion_mode {
            DeletionMode::DryRun => DeletionMode::DryRun,
            DeletionMode::Trash | DeletionMode::Permanent | DeletionMode::Shred => {
                DeletionMode::Permanent
            }
        }
    }

    /// Active deletion mode for the current tab/subview (`DevCaches` defaults to `Permanent`,
    /// `GitHygiene` worktrees default to `Trash`, and `Cleaner`/`Disk`/`Tools` default to `Trash`).
    pub fn active_deletion_mode(&self) -> DeletionMode {
        match (self.active_tab, self.dev_subview) {
            (TabId::DevCaches, DevSubView::GitHygiene) => self.git_worktree_deletion_mode,
            (TabId::DevCaches, DevSubView::Docker) => self.effective_docker_deletion_mode(),
            (TabId::DevCaches, _) => self.effective_dev_cache_deletion_mode(),
            _ => self.cleaner_deletion_mode,
        }
    }

    pub(in crate::app) fn active_deletion_mode_mut(&mut self) -> &mut DeletionMode {
        match (self.active_tab, self.dev_subview) {
            (TabId::DevCaches, DevSubView::GitHygiene) => &mut self.git_worktree_deletion_mode,
            (TabId::DevCaches, _) => &mut self.dev_deletion_mode,
            _ => &mut self.cleaner_deletion_mode,
        }
    }

    /// Returns a human-friendly localized badge label for a [`DeletionMode`].
    pub fn deletion_mode_label(&self, mode: DeletionMode) -> &'static str {
        match mode {
            DeletionMode::DryRun => tr(self.language, "tui.state.dry_run_simulate"),
            DeletionMode::Trash => tr(self.language, "tui.state.trash_safe"),
            DeletionMode::Permanent => tr(self.language, "hygiene.permanent_delete_badge"),
            DeletionMode::Shred => tr(self.language, "tui.state.shred_overwrite"),
        }
    }

    /// Short compact pill tag for a [`DeletionMode`] in subview header strips.
    pub fn deletion_mode_short_label(&self, mode: DeletionMode) -> &'static str {
        match mode {
            DeletionMode::DryRun => tr(self.language, "tui.state.dryrun"),
            DeletionMode::Trash => tr(self.language, "key.trash"),
            DeletionMode::Permanent => tr(self.language, "tui.state.perm"),
            DeletionMode::Shred => tr(self.language, "tui_m.mode_shred_short_plain"),
        }
    }
}
