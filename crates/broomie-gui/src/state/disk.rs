use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_core::analyzer::{
    DiskTreeNode, LargeFileEntry, MediaKind, TreemapRect, compute_squarified_treemap,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    DeletionMode, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    clean_item_from_large_file,
};

use super::GuiState;
use super::modals::GuiCleanAction;

type TreemapCacheKey = (PathBuf, usize, u64, u32, u32, usize);

#[derive(Debug, Clone)]
struct CachedTreemap {
    key: TreemapCacheKey,
    rects: Vec<TreemapRect>,
}

/// Thread-safe memoization cache for squarified treemap layout rectangles.
#[derive(Debug, Default)]
pub struct TreemapCache {
    inner: Mutex<Option<CachedTreemap>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Clone for TreemapCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl TreemapCache {
    /// Clears any memoized treemap layout rectangles.
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }

    /// Returns `(hits, misses)` counters for treemap memoization diagnostics/tests.
    pub fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }
}

/// Preset minimum file size thresholds (in MiB) offered in the Disk & Large Files view.
pub const GUI_LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

/// Sub-tabs within the Disk & Space Lens view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskSubView {
    #[default]
    SpaceLens,
    LargeOld,
    Duplicates,
}

impl DiskSubView {
    pub const ALL: [Self; 3] = [Self::SpaceLens, Self::LargeOld, Self::Duplicates];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::SpaceLens => "gui.disk.tab_lens",
            Self::LargeOld => "gui.disk.tab_large",
            Self::Duplicates => "gui.disk.tab_dupes",
        }
    }
}

/// Toggle between exact BLAKE3 file duplicates and perceptual media duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DupesMode {
    #[default]
    Exact,
    Media,
}

impl DupesMode {
    pub const ALL: [Self; 2] = [Self::Exact, Self::Media];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Exact => "gui.disk.dupes_exact",
            Self::Media => "gui.disk.dupes_media",
        }
    }
}

/// Minimum file age filter for Large & Old Files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgeThresholdFilter {
    #[default]
    Any,
    Days30,
    Days90,
    Days365,
}

impl AgeThresholdFilter {
    pub const ALL: [Self; 4] = [Self::Any, Self::Days30, Self::Days90, Self::Days365];

    pub const fn min_age_days(self) -> Option<u64> {
        match self {
            Self::Any => None,
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Days365 => Some(365),
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Any => "gui.disk.age_any",
            Self::Days30 => "gui.disk.age_30d",
            Self::Days90 => "gui.disk.age_90d",
            Self::Days365 => "gui.disk.age_365d",
        }
    }
}

impl GuiState {
    /// Updates the minimum file size threshold (in MiB) used by the Disk & Large Files view.
    pub fn set_large_min_size_mb(&mut self, mb: u64) {
        self.large_min_size_mb = mb;
    }

    /// Toggles selection of a large file path for cleaning.
    pub fn toggle_large_file_selection(&mut self, path: &Path) {
        if !self.selected_large_paths.remove(path) {
            self.selected_large_paths.insert(path.to_path_buf());
        }
    }

    /// Returns `true` if `path` is currently selected in the Disk & Large Files list.
    pub fn is_large_file_selected(&self, path: &Path) -> bool {
        self.selected_large_paths.contains(path)
    }

    /// Returns large files matching active search & minimum age filters.
    pub fn filtered_large_files(&self) -> Vec<&LargeFileEntry> {
        let query = self.search_query.trim().to_ascii_lowercase();
        let min_age = self.large_age_filter.min_age_days();
        self.large_files
            .iter()
            .filter(|entry| {
                if let Some(days) = min_age
                    && entry.age_days < days
                {
                    return false;
                }
                !(!query.is_empty()
                    && !entry
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&query))
            })
            .collect()
    }

    /// Converts selected large files into [`CleanItem`]s routed through [`broomie_core::SafetyGuard`].
    pub fn selected_large_file_clean_items(&self) -> Vec<CleanItem> {
        self.large_files
            .iter()
            .filter(|entry| self.selected_large_paths.contains(&entry.path))
            .map(clean_item_from_large_file)
            .collect()
    }

    /// Returns the currently drilled-in [`DiskTreeNode`] based on [`Self::disk_breadcrumb`].
    pub fn active_disk_node(&self) -> Option<&DiskTreeNode> {
        let mut node = self.disk_tree.as_ref()?;
        for segment in &self.disk_breadcrumb {
            if let Some(child) = node.children.iter().find(|c| &c.name == segment) {
                node = child;
            } else {
                break;
            }
        }
        Some(node)
    }

    /// Rebuilds [`Self::disk_breadcrumb`] to point at `target_path` inside [`Self::disk_tree`].
    pub fn drill_into_disk_path(&mut self, target_path: &Path) {
        let Some(root) = &self.disk_tree else {
            return;
        };
        let mut trail = Vec::new();
        if find_node_trail(root, target_path, &mut trail) {
            self.disk_breadcrumb = trail;
        }
    }

    /// Pops [`Self::disk_breadcrumb`] back to `depth` (`0` = root).
    pub fn navigate_disk_breadcrumb(&mut self, depth: usize) {
        self.disk_breadcrumb.truncate(depth);
    }

    /// Computes squarified treemap layout rectangles for the active drilled [`DiskTreeNode`],
    /// memoized on `(active_node_path, child_count, total_bytes, width_px, height_px, max_items)`.
    ///
    /// Returns an empty `Vec` when no disk tree has been scanned yet.
    pub fn disk_treemap_rects(
        &self,
        width: f32,
        height: f32,
        max_items: usize,
    ) -> Vec<TreemapRect> {
        let Some(tree) = self.active_disk_node() else {
            return Vec::new();
        };
        let key: TreemapCacheKey = (
            tree.path.clone(),
            tree.children.len(),
            tree.size_bytes,
            width.to_bits(),
            height.to_bits(),
            max_items,
        );
        if let Ok(guard) = self.treemap_cache.inner.lock()
            && let Some(cached) = guard.as_ref()
            && cached.key == key
        {
            self.treemap_cache.hits.fetch_add(1, Ordering::Relaxed);
            return cached.rects.clone();
        }
        self.treemap_cache.misses.fetch_add(1, Ordering::Relaxed);
        let rects = compute_squarified_treemap(tree, width, height, max_items);
        if let Ok(mut guard) = self.treemap_cache.inner.lock() {
            *guard = Some(CachedTreemap {
                key,
                rects: rects.clone(),
            });
        }
        rects
    }

    /// Returns `(hits, misses)` for squarified treemap layout memoization.
    pub fn treemap_cache_stats(&self) -> (u64, u64) {
        self.treemap_cache.stats()
    }

    /// Toggles selection of an exact BLAKE3 duplicate path while enforcing >=1 unselected copy per group.
    pub fn toggle_exact_duplicate_selection(&mut self, path: &Path) -> bool {
        if self.selected_dupe_paths.remove(path) {
            return true;
        }
        let Some(report) = &self.duplicates else {
            return false;
        };
        let mut found = false;
        for group in &report.groups {
            if group.paths.iter().any(|p| p == path) {
                found = true;
                let remaining = group
                    .paths
                    .iter()
                    .filter(|p| *p != path && !self.selected_dupe_paths.contains(*p))
                    .count();
                if remaining == 0 {
                    return false;
                }
            }
        }
        if !found {
            return false;
        }
        self.selected_dupe_paths.insert(path.to_path_buf());
        true
    }

    /// Converts selected exact duplicates into [`CleanItem`]s, preserving >=1 copy per group.
    pub fn selected_exact_duplicate_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.duplicates else {
            return Vec::new();
        };
        let mut protected = BTreeSet::new();
        for group in &report.groups {
            let unselected = group
                .paths
                .iter()
                .filter(|p| !self.selected_dupe_paths.contains(*p))
                .count();
            if unselected == 0
                && let Some(first) = group.paths.first()
            {
                protected.insert(first.clone());
            }
        }
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for group in &report.groups {
            for path in &group.paths {
                if !self.selected_dupe_paths.contains(path)
                    || protected.contains(path)
                    || !seen.insert(path.clone())
                {
                    continue;
                }
                items.push(clean_item_from_duplicate_path(
                    path,
                    group.file_size,
                    &group.hash_hex,
                ));
            }
        }
        items
    }

    /// Prunes exact duplicate selections no longer present and enforces >=1 copy kept.
    pub fn prune_dupe_selection(&mut self) {
        let Some(report) = &self.duplicates else {
            self.selected_dupe_paths.clear();
            return;
        };
        let present: BTreeSet<PathBuf> = report
            .groups
            .iter()
            .flat_map(|g| g.paths.iter().cloned())
            .collect();
        self.selected_dupe_paths.retain(|p| present.contains(p));
        for group in &report.groups {
            let unselected = group
                .paths
                .iter()
                .filter(|p| !self.selected_dupe_paths.contains(*p))
                .count();
            if unselected == 0
                && let Some(first) = group.paths.first()
            {
                self.selected_dupe_paths.remove(first);
            }
        }
    }

    /// Toggles selection of an empty dir or broken symlink hygiene entry.
    pub fn toggle_hygiene_selection(&mut self, path: &Path) {
        if !self.selected_hygiene_paths.remove(path) {
            self.selected_hygiene_paths.insert(path.to_path_buf());
        }
    }

    /// Converts selected hygiene entries into [`CleanItem`]s.
    pub fn selected_hygiene_clean_items(&self) -> Vec<CleanItem> {
        let Some(hygiene) = &self.hygiene else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for path in &hygiene.empty_dirs {
            if self.selected_hygiene_paths.contains(path) {
                items.push(clean_item_from_hygiene_path(path, false));
            }
        }
        for path in &hygiene.broken_symlinks {
            if self.selected_hygiene_paths.contains(path) {
                items.push(clean_item_from_hygiene_path(path, true));
            }
        }
        items
    }

    /// Toggles selection of a broken or mismatched-extension file.
    pub fn toggle_broken_file_selection(&mut self, path: &Path) {
        if !self.selected_broken_paths.remove(path) {
            self.selected_broken_paths.insert(path.to_path_buf());
        }
    }

    /// Converts selected broken/mismatched files into [`CleanItem`]s.
    pub fn selected_broken_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in &report.broken_files {
            if self.selected_broken_paths.contains(&entry.path) {
                items.push(CleanItem {
                    id: format!("broken_file:{}", entry.path.to_string_lossy()),
                    cleaner_id: "analyzer.broken_files".to_string(),
                    label: format!("Broken {}: {}", entry.format, entry.path.display()),
                    path: entry.path.clone(),
                    allowed_root: entry.path.parent().map(Path::to_path_buf),
                    size_bytes: entry.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::Disk,
                    risk: RiskLevel::Caution,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(entry.reason.clone()),
                });
            }
        }
        for entry in &report.bad_extensions {
            if self.selected_broken_paths.contains(&entry.path) {
                items.push(CleanItem {
                    id: format!("bad_ext:{}", entry.path.to_string_lossy()),
                    cleaner_id: "analyzer.bad_extensions".to_string(),
                    label: format!(
                        "Mismatched .{} (detected .{}): {}",
                        entry.current_extension,
                        entry.detected_extension,
                        entry.path.display()
                    ),
                    path: entry.path.clone(),
                    allowed_root: entry.path.parent().map(Path::to_path_buf),
                    size_bytes: entry.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::Disk,
                    risk: RiskLevel::Caution,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(entry.detected_mime.clone()),
                });
            }
        }
        items
    }

    /// Toggles selection of a perceptual media duplicate `path`, strictly protecting
    /// recommended `[Keep]` items and enforcing the keep-≥1-copy invariant per
    /// [`broomie_core::analyzer::MediaDuplicateGroup`].
    pub fn toggle_media_duplicate_selection(&mut self, path: &Path) -> bool {
        if self.selected_media_paths.remove(path) {
            return true;
        }
        let Some(report) = &self.media_duplicates else {
            return false;
        };
        let mut found_in_group = false;
        for group in &report.groups {
            if let Some(target_item) = group.items.iter().find(|item| item.path == path) {
                if target_item.is_recommended_keep {
                    return false;
                }
                found_in_group = true;
                let remaining_unselected = group
                    .items
                    .iter()
                    .filter(|item| {
                        item.path != path && !self.selected_media_paths.contains(&item.path)
                    })
                    .count();
                if remaining_unselected == 0 {
                    return false;
                }
            }
        }
        if !found_in_group {
            return false;
        }
        self.selected_media_paths.insert(path.to_path_buf());
        true
    }

    /// Returns `true` if `path` is currently selected in [`Self::selected_media_paths`].
    pub fn is_media_duplicate_selected(&self, path: &Path) -> bool {
        self.selected_media_paths.contains(path)
    }

    /// Converts [`Self::selected_media_paths`] into [`RiskLevel::Moderate`] [`CleanItem`]s for
    /// Trash-by-default deletion, re-verifying the keep-≥1-copy invariant per group.
    pub fn selected_media_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.media_duplicates else {
            return Vec::new();
        };

        let mut protected_keep_paths = BTreeSet::new();
        for group in &report.groups {
            let unselected_count = group
                .items
                .iter()
                .filter(|item| !self.selected_media_paths.contains(&item.path))
                .count();
            if unselected_count == 0
                && let Some(keep_item) = group
                    .items
                    .iter()
                    .find(|item| item.is_recommended_keep)
                    .or_else(|| group.items.first())
            {
                protected_keep_paths.insert(keep_item.path.clone());
            }
        }

        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for group in &report.groups {
            let kind_label = match group.kind {
                MediaKind::Image => "Image",
                MediaKind::Audio => "Audio",
                MediaKind::Video => "Video",
            };
            for item in &group.items {
                if !self.selected_media_paths.contains(&item.path)
                    || protected_keep_paths.contains(&item.path)
                    || !seen.insert(item.path.clone())
                {
                    continue;
                }
                let file_name = item
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| item.path.to_string_lossy().into_owned());
                items.push(CleanItem {
                    id: format!("media_duplicate:{}", item.path.to_string_lossy()),
                    cleaner_id: "analyzer.media_duplicates".to_string(),
                    label: format!("Media Duplicate ({kind_label}): {file_name}"),
                    path: item.path.clone(),
                    allowed_root: item.path.parent().map(Path::to_path_buf),
                    size_bytes: item.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::Duplicate,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(format!("Group {}", group.group_key)),
                });
            }
        }
        items
    }

    /// Initiates Trash-by-default cleaning for selected perceptual media duplicates.
    pub fn begin_clean_media_duplicates(&mut self, mode: DeletionMode) -> GuiCleanAction {
        let items = self.selected_media_clean_items();
        self.resolve_clean_action(items, mode)
    }

    /// Prunes paths no longer present in [`Self::media_duplicates`] and enforces the
    /// keep-≥1-copy invariant across every group.
    pub fn prune_media_selection(&mut self) {
        let Some(report) = &self.media_duplicates else {
            self.selected_media_paths.clear();
            return;
        };
        let present: BTreeSet<PathBuf> = report
            .groups
            .iter()
            .flat_map(|g| g.items.iter().map(|i| i.path.clone()))
            .collect();
        self.selected_media_paths
            .retain(|path| present.contains(path));

        for group in &report.groups {
            let unselected_count = group
                .items
                .iter()
                .filter(|item| !self.selected_media_paths.contains(&item.path))
                .count();
            if unselected_count == 0
                && let Some(keep_item) = group
                    .items
                    .iter()
                    .find(|item| item.is_recommended_keep)
                    .or_else(|| group.items.first())
            {
                self.selected_media_paths.remove(&keep_item.path);
            }
        }
    }

    /// Collects `(keep, targets, file_size)` groups from selected exact duplicates for zero-loss deduplication.
    pub fn selected_zero_loss_dedupe_groups(&self) -> Vec<(PathBuf, Vec<PathBuf>, u64)> {
        let Some(report) = &self.duplicates else {
            return Vec::new();
        };
        let mut groups = Vec::new();
        for group in &report.groups {
            let Some(keep) = group
                .paths
                .iter()
                .find(|p| !self.selected_dupe_paths.contains(*p))
                .or_else(|| group.paths.first())
            else {
                continue;
            };
            let targets: Vec<PathBuf> = group
                .paths
                .iter()
                .filter(|p| *p != keep && self.selected_dupe_paths.contains(*p))
                .cloned()
                .collect();
            if !targets.is_empty() {
                groups.push((keep.clone(), targets, group.file_size));
            }
        }
        groups
    }

    /// Returns the currently selected persisted [`DiskSnapshotSummary`], falling back to the latest snapshot.
    pub fn selected_disk_snapshot(&self) -> Option<&DiskSnapshotSummary> {
        if let Some(id) = &self.selected_disk_snapshot_id
            && let Some(found) = self.disk_snapshots.iter().find(|s| &s.id == id)
        {
            return Some(found);
        }
        self.disk_snapshots.first()
    }
}

fn find_node_trail(node: &DiskTreeNode, target: &Path, trail: &mut Vec<String>) -> bool {
    if node.path == target {
        return true;
    }
    for child in &node.children {
        trail.push(child.name.clone());
        if find_node_trail(child, target, trail) {
            return true;
        }
        trail.pop();
    }
    false
}
