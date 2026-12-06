use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_core::analyzer::{
    BasketAddOutcome, DiskTreeNode, LargeFileEntry, MediaKind, TreemapRect,
    compute_squarified_treemap,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    CleanSummary, DeletionMode, HiddenSpaceInsightGuidance, Language,
    classify_hidden_space_insight, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    clean_item_from_large_file,
};
use broomie_i18n::tr;

use super::GuiState;
use super::modals::{GuiCleanAction, GuiConfirmAction, GuiConfirmModal};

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
    Basket,
    Insights,
}

impl DiskSubView {
    pub const ALL: [Self; 5] = [
        Self::SpaceLens,
        Self::LargeOld,
        Self::Duplicates,
        Self::Basket,
        Self::Insights,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::SpaceLens => "gui.disk.tab_lens",
            Self::LargeOld => "gui.disk.tab_large",
            Self::Duplicates => "gui.disk.tab_dupes",
            Self::Basket => "gui.disk.tab_basket",
            Self::Insights => "gui.disk.tab_insights",
        }
    }
}

/// Staging status of a path inside Space Lens relative to [`GuiState::collector_basket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasketPathStatus {
    /// Neither the path nor any ancestor/descendant is staged.
    Unstaged,
    /// The exact path is staged directly in the basket.
    StagedDirect,
    /// An ancestor directory is already staged in the basket.
    CoveredByAncestor,
    /// One or more descendant paths inside this directory are staged in the basket.
    ContainsStagedDescendants(usize),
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
        resolve_active_disk_node(self.disk_tree.as_ref(), &self.disk_breadcrumb)
    }

    /// Rebuilds [`Self::disk_breadcrumb`] to point at `target_path` inside [`Self::disk_tree`].
    ///
    /// Non-directory leaf nodes are ignored so Space Lens never drills into a file and loses its
    /// directory card view.
    pub fn drill_into_disk_path(&mut self, target_path: &Path) {
        let Some(root) = &self.disk_tree else {
            return;
        };
        let mut trail = Vec::new();
        if find_dir_node_trail(root, target_path, &mut trail) {
            self.disk_breadcrumb = trail;
            self.treemap_hovered_path = None;
            self.treemap_cache.invalidate();
            #[cfg(feature = "rune-ui")]
            self.sync_active_disk_tree_widget();
        }
    }

    /// Pops [`Self::disk_breadcrumb`] back to `depth` (`0` = root).
    pub fn navigate_disk_breadcrumb(&mut self, depth: usize) {
        self.disk_breadcrumb.truncate(depth);
        self.treemap_hovered_path = None;
        self.treemap_cache.invalidate();
        #[cfg(feature = "rune-ui")]
        self.sync_active_disk_tree_widget();
    }

    /// Returns `Some(path)` when the currently active Space Lens directory was pruned by the
    /// initial `max_depth` scan (has rolled-up files/subdirs/bytes but empty `children`) and has
    /// not yet been lazily scanned.
    pub fn active_disk_node_needs_drill_scan(&self) -> Option<PathBuf> {
        let active = self.active_disk_node()?;
        if active.is_dir
            && active.children.is_empty()
            && (active.file_count > 0
                || active.dir_count > 0
                || active.size_bytes > 0
                || active.apparent_bytes > 0)
            && !self.disk_drill_scanned_paths.contains(&active.path)
        {
            Some(active.path.clone())
        } else {
            None
        }
    }

    /// Splices a lazily scanned subdirectory [`DiskTreeNode`] into [`Self::disk_tree`] while
    /// preserving [`Self::disk_root`] and [`Self::disk_breadcrumb`].
    pub fn merge_disk_subtree(&mut self, subtree: &DiskTreeNode) -> bool {
        let Some(root) = self.disk_tree.as_mut() else {
            return false;
        };
        merge_subtree_recursive(root, subtree)
    }

    /// Re-synchronizes [`GuiWidgets::disk_tree_model`] to match [`Self::active_disk_node`].
    #[cfg(feature = "rune-ui")]
    pub(crate) fn sync_active_disk_tree_widget(&mut self) {
        if let Some(active) =
            resolve_active_disk_node(self.disk_tree.as_ref(), &self.disk_breadcrumb)
        {
            self.widgets.sync_disk_tree(active);
        } else {
            self.widgets.disk_tree_model.clear();
        }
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
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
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
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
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
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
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

    /// Classifies the hidden space insight at `index` into actionable, guided review, or manual-only.
    pub fn hidden_space_insight_guidance(
        &self,
        index: usize,
    ) -> Option<HiddenSpaceInsightGuidance> {
        self.hidden_space_insights
            .get(index)
            .map(classify_hidden_space_insight)
    }

    /// Opens the confirmation modal for an actionable hidden space insight at `index`.
    ///
    /// Returns `Err` if another hidden space insight cleanup is already running, preventing
    /// double-execution. Returns `Ok(None)` when `index` is out of bounds or non-actionable.
    pub fn request_clean_hidden_space_insight(
        &mut self,
        index: usize,
    ) -> Result<Option<GuiConfirmModal>, String> {
        let lang = self.active_lang();
        if self.hidden_insight_running.is_some() {
            let msg = tr(lang, "disk.hidden_insight_busy").to_string();
            self.status_message = msg.clone();
            return Err(msg);
        }
        let Some(insight) = self.hidden_space_insights.get(index) else {
            return Ok(None);
        };
        let HiddenSpaceInsightGuidance::Actionable(plan) = classify_hidden_space_insight(insight)
        else {
            return Ok(None);
        };

        let impact_summary = plan.impact_summary(lang).to_string();
        let message = match lang {
            broomie_core::Language::En => {
                format!("Run cleanup for \"{}\"?\n{impact_summary}", plan.label)
            }
            broomie_core::Language::Vi => {
                format!(
                    "Thực hiện dọn dẹp cho \"{}\"?\n{impact_summary}",
                    plan.label
                )
            }
        };
        let modal = GuiConfirmModal {
            title: tr(lang, "gui.modal.confirm_insight_title").to_string(),
            message,
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: plan.size_bytes,
            mode: plan.uses_trash.then_some(DeletionMode::Trash),
            action: GuiConfirmAction::RunHiddenSpaceInsightCleanup {
                insight_id: plan.insight_id.clone(),
                label: plan.label.clone(),
                path: plan.path.clone(),
                size_bytes: plan.size_bytes,
                action: plan.action,
                command_display: plan.command_display.clone(),
                impact_summary,
            },
        };
        self.confirm_modal = Some(modal.clone());
        self.status_message = format!(
            "Confirm cleanup for {}: {}",
            plan.label, plan.command_display
        );
        Ok(Some(modal))
    }

    /// Switches Disk & Space Lens to `Large & Old Files` rooted at `path` with the requested age filter.
    pub fn review_old_downloads_insight(&mut self, path: PathBuf, min_age_days: u64) {
        self.disk_root = path;
        self.disk_breadcrumb.clear();
        self.disk_subview = DiskSubView::LargeOld;
        self.large_age_filter = if min_age_days >= 365 {
            AgeThresholdFilter::Days365
        } else if min_age_days >= 90 {
            AgeThresholdFilter::Days90
        } else if min_age_days >= 30 {
            AgeThresholdFilter::Days30
        } else {
            AgeThresholdFilter::Any
        };
        self.status_message =
            tr(self.active_lang(), "disk.hidden_insight_review_status").to_string();
    }

    /// Clears the latest hidden space insight execution result banner.
    pub fn dismiss_hidden_insight_result(&mut self) {
        self.last_hidden_insight_result = None;
    }

    /// Classifies `path` relative to the items currently staged in [`Self::collector_basket`].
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

    /// Adds `path` to [`Self::collector_basket`] with ancestor/descendant deduplication and
    /// localized status feedback.
    pub fn add_to_collector_basket(
        &mut self,
        path: PathBuf,
        size_bytes: u64,
        is_dir: bool,
    ) -> BasketAddOutcome {
        let outcome = self.collector_basket.add(&path, size_bytes, is_dir);
        self.basket_item_outcomes
            .retain(|p, _| self.collector_basket.items().iter().any(|i| &i.path == p));
        if matches!(
            outcome,
            BasketAddOutcome::Added | BasketAddOutcome::ReplacedChildren(_)
        ) {
            self.basket_panel_expanded = true;
        }
        let lang = self.active_lang();
        self.status_message = match outcome {
            BasketAddOutcome::Added => match lang {
                Language::En => format!("Staged {} in Collector Basket", path.display()),
                Language::Vi => format!("Đã thêm {} vào Giỏ thu gom", path.display()),
            },
            BasketAddOutcome::AlreadyPresent => match lang {
                Language::En => format!("{} is already in Collector Basket", path.display()),
                Language::Vi => format!("{} đã có trong Giỏ thu gom", path.display()),
            },
            BasketAddOutcome::AlreadyCoveredByAncestor => match lang {
                Language::En => format!(
                    "{} is already covered by a staged parent folder",
                    path.display()
                ),
                Language::Vi => format!("{} đã nằm trong thư mục cha được chọn", path.display()),
            },
            BasketAddOutcome::ReplacedChildren(n) => match lang {
                Language::En => format!(
                    "Staged {} in Collector Basket (replaced {n} nested item(s))",
                    path.display()
                ),
                Language::Vi => format!(
                    "Đã thêm {} vào Giỏ thu gom (gộp {n} mục con)",
                    path.display()
                ),
            },
        };
        outcome
    }

    /// Toggles `path` in [`Self::collector_basket`]: removes if directly staged, otherwise adds.
    ///
    /// Returns `None` when removed, or `Some(outcome)` when added/covered/deduplicated.
    pub fn toggle_collector_basket_item(
        &mut self,
        path: PathBuf,
        size_bytes: u64,
        is_dir: bool,
    ) -> Option<BasketAddOutcome> {
        if self.collector_basket.remove(&path) {
            self.basket_item_outcomes.remove(&path);
            let lang = self.active_lang();
            self.status_message = match lang {
                Language::En => format!("Removed {} from Collector Basket", path.display()),
                Language::Vi => format!("Đã bỏ {} khỏi Giỏ thu gom", path.display()),
            };
            None
        } else {
            Some(self.add_to_collector_basket(path, size_bytes, is_dir))
        }
    }

    /// Removes a single staged path from [`Self::collector_basket`] and clears any outcome note.
    pub fn remove_from_collector_basket(&mut self, path: &Path) -> bool {
        self.basket_item_outcomes.remove(path);
        let removed = self.collector_basket.remove(path);
        if removed {
            let lang = self.active_lang();
            self.status_message = match lang {
                Language::En => format!("Removed {} from Collector Basket", path.display()),
                Language::Vi => format!("Đã bỏ {} khỏi Giỏ thu gom", path.display()),
            };
        }
        removed
    }

    /// Empties [`Self::collector_basket`] and clears any retained per-item error/skip outcomes.
    pub fn clear_collector_basket(&mut self) {
        self.collector_basket.clear();
        self.basket_item_outcomes.clear();
        let lang = self.active_lang();
        self.status_message = match lang {
            Language::En => "Cleared Collector Basket".to_string(),
            Language::Vi => "Đã xóa sạch Giỏ thu gom".to_string(),
        };
    }

    /// Records per-item outcomes and prunes cleaned paths from [`Self::disk_tree`] when a
    /// Collector Basket `CleanCompleted` summary arrives.
    pub(crate) fn apply_basket_clean_completed(&mut self, summary: &CleanSummary) {
        let is_basket_clean = summary.outcomes.iter().any(|outcome| {
            outcome.item_id.starts_with("basket:")
                || self
                    .collector_basket
                    .items()
                    .iter()
                    .any(|item| item.path == outcome.path)
        });
        if !is_basket_clean {
            return;
        }

        self.basket_clean_summary = Some(summary.clone());

        let mut pruned_paths = BTreeSet::new();
        for outcome in &summary.outcomes {
            let is_cleaned = outcome.error.is_none()
                && matches!(
                    outcome.outcome.as_str(),
                    "Deleted" | "Trashed" | "Dehydrated"
                );
            if summary.mode != DeletionMode::DryRun && is_cleaned {
                self.basket_item_outcomes.remove(&outcome.path);
                pruned_paths.insert(outcome.path.clone());
            } else {
                self.basket_item_outcomes
                    .insert(outcome.path.clone(), outcome.clone());
            }
        }

        if summary.mode != DeletionMode::DryRun && !pruned_paths.is_empty() {
            self.prune_cleaned_disk_tree_paths(&pruned_paths);
        }
    }

    /// Immediately removes cleaned paths from [`Self::disk_tree`] and recomputes parent totals
    /// so Space Lens cards reflect deletions before the background rescan returns.
    pub(crate) fn prune_cleaned_disk_tree_paths(&mut self, pruned_paths: &BTreeSet<PathBuf>) {
        if pruned_paths.is_empty() {
            return;
        }
        if let Some(root) = self.disk_tree.as_mut() {
            if pruned_paths.contains(&root.path) {
                self.disk_tree = None;
                self.disk_breadcrumb.clear();
            } else {
                prune_disk_tree_node_recursive(root, pruned_paths);
                self.disk_breadcrumb = valid_breadcrumb_prefix(root, &self.disk_breadcrumb);
            }
        }
        self.treemap_hovered_path = None;
        self.treemap_cache.invalidate();
        #[cfg(feature = "rune-ui")]
        self.sync_active_disk_tree_widget();
    }
}

/// Returns the longest prefix of `breadcrumb` that still resolves to a directory inside `tree`.
pub(crate) fn valid_breadcrumb_prefix(tree: &DiskTreeNode, breadcrumb: &[String]) -> Vec<String> {
    let mut valid = Vec::with_capacity(breadcrumb.len());
    let mut node = tree;
    for segment in breadcrumb {
        if let Some(child) = node
            .children
            .iter()
            .find(|c| c.is_dir && &c.name == segment)
        {
            valid.push(segment.clone());
            node = child;
        } else {
            break;
        }
    }
    valid
}

fn prune_disk_tree_node_recursive(
    node: &mut DiskTreeNode,
    pruned_paths: &BTreeSet<PathBuf>,
) -> bool {
    if node.children.is_empty() {
        return false;
    }
    let before = node.children.len();
    node.children.retain(|c| !pruned_paths.contains(&c.path));
    let removed_direct = node.children.len() < before;
    let mut child_changed = false;
    for child in &mut node.children {
        if prune_disk_tree_node_recursive(child, pruned_paths) {
            child_changed = true;
        }
    }
    if removed_direct || child_changed {
        if node.children.is_empty() {
            node.size_bytes = 0;
            node.apparent_bytes = 0;
            node.file_count = 0;
            node.dir_count = 0;
        } else {
            recompute_dir_totals_from_children(node);
        }
        true
    } else {
        false
    }
}

fn resolve_active_disk_node<'a>(
    tree: Option<&'a DiskTreeNode>,
    breadcrumb: &[String],
) -> Option<&'a DiskTreeNode> {
    let mut node = tree?;
    for segment in breadcrumb {
        if let Some(child) = node.children.iter().find(|c| &c.name == segment) {
            node = child;
        } else {
            break;
        }
    }
    Some(node)
}

fn find_dir_node_trail(node: &DiskTreeNode, target: &Path, trail: &mut Vec<String>) -> bool {
    if !node.is_dir {
        return false;
    }
    if node.path == target {
        return true;
    }
    for child in &node.children {
        if !child.is_dir {
            continue;
        }
        trail.push(child.name.clone());
        if find_dir_node_trail(child, target, trail) {
            return true;
        }
        trail.pop();
    }
    false
}

fn merge_subtree_recursive(node: &mut DiskTreeNode, subtree: &DiskTreeNode) -> bool {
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
    // Prefer children whose path is a prefix of `subtree.path`, then fall back to any dir child
    // in case a symlinked/non-canonical prefix was used in synthetic trees.
    for child in &mut node.children {
        if child.is_dir
            && (child.path == subtree.path || subtree.path.starts_with(&child.path))
            && merge_subtree_recursive(child, subtree)
        {
            merged = true;
            break;
        }
    }
    if !merged {
        for child in &mut node.children {
            if child.is_dir && merge_subtree_recursive(child, subtree) {
                merged = true;
                break;
            }
        }
    }
    if merged {
        recompute_dir_totals_from_children(node);
    }
    merged
}

fn recompute_dir_totals_from_children(node: &mut DiskTreeNode) {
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod hidden_insight_tests {
    use broomie_core::analyzer::HiddenSpaceInsight;
    use broomie_core::{
        CoreBackend, CoreEvent, DeletionMode, DiagnosticLevel, HiddenSpaceInsightAction,
        HiddenSpaceInsightCleanResult, HiddenSpaceInsightGuidance, Language, MockCoreBackend,
    };

    use super::*;
    use crate::state::modals::GuiToastLevel;
    use crate::state::{AgeThresholdFilter, DiskSubView, GuiConfirmAction};

    fn test_state(lang: Language) -> GuiState {
        let backend = MockCoreBackend::new();
        let mut cfg = backend.config();
        cfg.lang = lang;
        GuiState::new(backend.profile(), cfg)
    }

    fn mk_insight(id: &str, label: &str, path: &str, size_bytes: u64) -> HiddenSpaceInsight {
        HiddenSpaceInsight {
            id: id.to_string(),
            label: label.to_string(),
            path: PathBuf::from(path),
            size_bytes,
            hint: format!("Hint for {id}"),
        }
    }

    #[test]
    fn guidance_and_confirm_modal_cover_all_insight_kinds_en_and_vi() {
        let mut state = test_state(Language::En);
        state.hidden_space_insights = vec![
            mk_insight("xcode_simulators", "Xcode Simulators", "/tmp/Sim", 4_000),
            mk_insight("xcode_derived_data", "Xcode DerivedData", "/tmp/DD", 8_000),
            mk_insight(
                "xcode_simulator_caches",
                "CoreSimulator Caches",
                "/tmp/CC",
                2_000,
            ),
            mk_insight("docker_data", "Docker Desktop", "/tmp/Docker", 10_000),
            mk_insight("orbstack_data", "OrbStack Data", "/tmp/OrbData", 9_000),
            mk_insight("mise_installs", "mise Installs", "/tmp/Mise", 3_000),
            mk_insight(
                "old_downloads_90d",
                "Old Downloads",
                "/tmp/Downloads",
                6_000,
            ),
            mk_insight("ios_backups", "iOS Backups", "/tmp/Backups", 7_000),
            mk_insight("steam_library", "Steam Library", "/tmp/Steam", 12_000),
            mk_insight("orbstack_state", "OrbStack State", "/tmp/OrbState", 5_000),
            mk_insight("future_unknown", "Future Category", "/tmp/Future", 1_000),
        ];

        let expected_cli = [
            (
                0usize,
                HiddenSpaceInsightAction::PruneUnavailableSimulators,
                "xcrun simctl delete unavailable",
                false,
            ),
            (
                1,
                HiddenSpaceInsightAction::TrashXcodeDerivedData,
                "Move to Trash: /tmp/DD",
                true,
            ),
            (
                2,
                HiddenSpaceInsightAction::TrashXcodeSimulatorCaches,
                "Move to Trash: /tmp/CC",
                true,
            ),
            (
                3,
                HiddenSpaceInsightAction::DockerSystemPrune,
                "docker system prune -f",
                false,
            ),
            (
                4,
                HiddenSpaceInsightAction::OrbStackDockerPrune,
                "docker system prune -f",
                false,
            ),
            (
                5,
                HiddenSpaceInsightAction::MisePrune,
                "mise prune --yes",
                false,
            ),
        ];

        for lang in [Language::En, Language::Vi] {
            state.config.lang = lang;
            for (idx, exp_action, exp_cmd, exp_uses_trash) in expected_cli {
                let guidance = state
                    .hidden_space_insight_guidance(idx)
                    .expect("guidance exists");
                match guidance {
                    HiddenSpaceInsightGuidance::Actionable(plan) => {
                        assert_eq!(plan.action, exp_action);
                        assert_eq!(plan.command_display, exp_cmd);
                        assert_eq!(plan.uses_trash, exp_uses_trash);
                    }
                    other => panic!("expected Actionable at index {idx}, got {other:?}"),
                }

                let modal = state
                    .request_clean_hidden_space_insight(idx)
                    .expect("not busy")
                    .expect("actionable opens modal");
                assert!(!modal.is_danger);
                assert_eq!(modal.item_count, 1);
                assert_eq!(
                    modal.total_bytes,
                    state.hidden_space_insights[idx].size_bytes
                );
                assert_eq!(modal.mode, exp_uses_trash.then_some(DeletionMode::Trash));
                assert!(!modal.title.is_empty());
                assert!(!modal.message.is_empty());
                match modal.action {
                    GuiConfirmAction::RunHiddenSpaceInsightCleanup {
                        insight_id,
                        action,
                        command_display,
                        impact_summary,
                        size_bytes,
                        ..
                    } => {
                        assert_eq!(insight_id, state.hidden_space_insights[idx].id);
                        assert_eq!(action, exp_action);
                        assert_eq!(command_display, exp_cmd);
                        assert_eq!(size_bytes, state.hidden_space_insights[idx].size_bytes);
                        assert_eq!(impact_summary, exp_action.impact_summary(lang));
                    }
                    other => panic!("unexpected confirm action: {other:?}"),
                }
            }

            assert!(matches!(
                state.hidden_space_insight_guidance(6),
                Some(HiddenSpaceInsightGuidance::ReviewInLargeOld {
                    min_age_days: 90,
                    ..
                })
            ));
            for non_exec_idx in [6usize, 7, 8, 9, 10, 99] {
                if (7..=10).contains(&non_exec_idx) {
                    assert!(matches!(
                        state.hidden_space_insight_guidance(non_exec_idx),
                        Some(HiddenSpaceInsightGuidance::ManualOnly {
                            note_en,
                            note_vi,
                        }) if !note_en.is_empty() && !note_vi.is_empty()
                    ));
                }
                assert!(
                    state
                        .request_clean_hidden_space_insight(non_exec_idx)
                        .expect("non-actionable must not error")
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn request_clean_blocks_double_execution_while_running() {
        let mut state = test_state(Language::En);
        state.hidden_space_insights = vec![mk_insight(
            "docker_data",
            "Docker Desktop",
            "/tmp/Docker",
            5_000,
        )];
        state.hidden_insight_running = Some("docker_data".to_string());

        let err_en = state
            .request_clean_hidden_space_insight(0)
            .expect_err("running insight must block second execution");
        assert!(err_en.contains("already running"));
        assert_eq!(state.status_message, err_en);

        state.config.lang = Language::Vi;
        let err_vi = state
            .request_clean_hidden_space_insight(0)
            .expect_err("running insight must stay localized in VI");
        assert!(err_vi.contains("Đang"));
        assert_eq!(state.status_message, err_vi);
    }

    #[test]
    fn review_old_downloads_insight_switches_subview_and_age_filter() {
        let mut state = test_state(Language::En);
        state.disk_breadcrumb.push("Users".to_string());
        let downloads = PathBuf::from("/tmp/Downloads");

        state.review_old_downloads_insight(downloads.clone(), 90);
        assert_eq!(state.disk_root, downloads);
        assert!(state.disk_breadcrumb.is_empty());
        assert_eq!(state.disk_subview, DiskSubView::LargeOld);
        assert_eq!(state.large_age_filter, AgeThresholdFilter::Days90);
        assert!(!state.status_message.is_empty());

        state.review_old_downloads_insight(PathBuf::from("/tmp/D2"), 365);
        assert_eq!(state.large_age_filter, AgeThresholdFilter::Days365);

        state.review_old_downloads_insight(PathBuf::from("/tmp/D3"), 30);
        assert_eq!(state.large_age_filter, AgeThresholdFilter::Days30);

        state.review_old_downloads_insight(PathBuf::from("/tmp/D4"), 7);
        assert_eq!(state.large_age_filter, AgeThresholdFilter::Any);
    }

    #[test]
    fn apply_event_handles_hidden_insight_success_failure_and_dismiss() {
        let mut state = test_state(Language::En);
        state.hidden_space_insights = vec![mk_insight(
            "xcode_derived_data",
            "Xcode DerivedData",
            "/tmp/DD",
            2_048,
        )];
        state.hidden_insight_running = Some("xcode_derived_data".to_string());
        state.busy = true;

        // 1. Success result clears running state, pushes Success toast, and stores result.
        state.apply_event(CoreEvent::HiddenSpaceInsightCleaned(
            HiddenSpaceInsightCleanResult {
                insight_id: "xcode_derived_data".to_string(),
                action: HiddenSpaceInsightAction::TrashXcodeDerivedData,
                command_display: "Move to Trash: /tmp/DD".to_string(),
                succeeded: true,
                exit_code: None,
                stdout: "Moved /tmp/DD to Trash (2048 bytes reclaimed).".to_string(),
                stderr: String::new(),
                reclaimed_bytes: 2_048,
                error: None,
            },
        ));
        assert!(state.hidden_insight_running.is_none());
        assert!(!state.busy);
        assert!(state.status_message.contains("Xcode DerivedData"));
        assert!(state.status_message.contains("freed"));
        assert!(
            state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Success)
        );
        assert!(
            state
                .last_hidden_insight_result
                .as_ref()
                .is_some_and(|r| r.succeeded && r.reclaimed_bytes == 2_048)
        );

        // 2. Failure result logs diagnostic + Error toast, then dismiss clears banner.
        state.hidden_insight_running = Some("docker_data".to_string());
        state.busy = true;
        state.apply_event(CoreEvent::HiddenSpaceInsightCleaned(
            HiddenSpaceInsightCleanResult {
                insight_id: "docker_data".to_string(),
                action: HiddenSpaceInsightAction::DockerSystemPrune,
                command_display: "docker system prune -f".to_string(),
                succeeded: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "Cannot connect to the Docker daemon".to_string(),
                reclaimed_bytes: 0,
                error: Some("Cannot connect to the Docker daemon".to_string()),
            },
        ));
        assert!(state.hidden_insight_running.is_none());
        assert!(!state.busy);
        assert!(state.toasts.iter().any(|t| t.level == GuiToastLevel::Error));
        assert!(state.diagnostic_logs.iter().any(|d| {
            d.level == DiagnosticLevel::Error
                && d.source == "broomie_core::hidden_insights"
                && d.detail
                    .as_deref()
                    .is_some_and(|det| det.contains("docker system prune -f"))
        }));
        assert!(
            state
                .last_hidden_insight_result
                .as_ref()
                .is_some_and(|r| !r.succeeded && r.exit_code == Some(1))
        );

        state.dismiss_hidden_insight_result();
        assert!(state.last_hidden_insight_result.is_none());
    }

    #[test]
    fn space_lens_lazy_drill_down_merges_deep_levels_and_preserves_breadcrumbs() {
        use broomie_core::analyzer::scan_disk_tree;
        use tokio_util::sync::CancellationToken;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let deep = root
            .join("lvl1")
            .join("lvl2")
            .join("lvl3")
            .join("lvl4")
            .join("lvl5")
            .join("lvl6");
        std::fs::create_dir_all(&deep).expect("create 6-level tree");
        let payload = deep.join("deep_payload.bin");
        std::fs::write(&payload, vec![b'x'; 8192]).expect("write deep payload");
        let top_file = root.join("top_file.bin");
        std::fs::write(&top_file, vec![b'y'; 512]).expect("write top file");

        let cancel = CancellationToken::new();
        let initial_tree =
            scan_disk_tree(root, Some(3), &cancel).expect("initial max_depth=3 scan");

        let mut state = test_state(Language::En);
        state.apply_event(CoreEvent::DiskTreeReady(initial_tree));
        assert_eq!(state.disk_root, root);
        assert!(state.disk_breadcrumb.is_empty());

        // Clicking a regular file must NOT drill into it and lose directory cards.
        state.drill_into_disk_path(&top_file);
        assert!(state.disk_breadcrumb.is_empty());

        // Drill down 3 levels to lvl3 (pruned at max_depth=3).
        let lvl3_path = root.join("lvl1").join("lvl2").join("lvl3");
        state.drill_into_disk_path(&lvl3_path);
        assert_eq!(
            state.disk_breadcrumb,
            vec!["lvl1".to_string(), "lvl2".to_string(), "lvl3".to_string()]
        );
        let active_lvl3 = state.active_disk_node().expect("active lvl3");
        assert!(active_lvl3.is_dir);
        assert!(active_lvl3.children.is_empty());
        assert_eq!(
            state.active_disk_node_needs_drill_scan(),
            Some(lvl3_path.clone())
        );

        // Simulate in-flight lazy scan completing with DiskTreeReady for lvl3.
        state.disk_drill_scanning_path = Some(lvl3_path.clone());
        let subtree = scan_disk_tree(&lvl3_path, Some(3), &cancel).expect("lazy lvl3 scan");
        state.apply_event(CoreEvent::DiskTreeReady(subtree));

        // Breadcrumbs & root are preserved while lvl4/lvl5/lvl6 are now navigable!
        assert_eq!(state.disk_root, root);
        assert_eq!(
            state.disk_breadcrumb,
            vec!["lvl1".to_string(), "lvl2".to_string(), "lvl3".to_string()]
        );
        assert!(state.disk_drill_scanning_path.is_none());
        assert!(state.active_disk_node_needs_drill_scan().is_none());
        assert!(
            !state
                .active_disk_node()
                .expect("merged lvl3")
                .children
                .is_empty()
        );

        // Drill down further to level 4, 5, and 6 (depth 6 is at depth 3 of the second scan,
        // triggering a second chained lazy scan)!
        let lvl6_path = deep.clone();
        state.drill_into_disk_path(&lvl6_path);
        assert_eq!(
            state.disk_breadcrumb,
            vec![
                "lvl1".to_string(),
                "lvl2".to_string(),
                "lvl3".to_string(),
                "lvl4".to_string(),
                "lvl5".to_string(),
                "lvl6".to_string(),
            ]
        );
        assert_eq!(
            state.active_disk_node_needs_drill_scan(),
            Some(lvl6_path.clone())
        );

        state.disk_drill_scanning_path = Some(lvl6_path.clone());
        let subtree6 = scan_disk_tree(&lvl6_path, Some(3), &cancel).expect("lazy lvl6 scan");
        state.apply_event(CoreEvent::DiskTreeReady(subtree6));

        let active_lvl6 = state.active_disk_node().expect("active lvl6");
        assert_eq!(active_lvl6.path, lvl6_path);
        assert_eq!(active_lvl6.children.len(), 1);
        assert_eq!(active_lvl6.children[0].name, "deep_payload.bin");

        // Navigate back via breadcrumbs.
        state.navigate_disk_breadcrumb(2);
        assert_eq!(
            state.disk_breadcrumb,
            vec!["lvl1".to_string(), "lvl2".to_string()]
        );
        state.navigate_disk_breadcrumb(0);
        assert!(state.disk_breadcrumb.is_empty());
    }

    fn mk_disk_node(
        name: &str,
        path: &str,
        size_bytes: u64,
        children: Vec<DiskTreeNode>,
    ) -> DiskTreeNode {
        let is_dir = !children.is_empty() || !name.contains('.');
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(path),
            size_bytes,
            apparent_bytes: size_bytes,
            file_count: u64::from(!is_dir),
            dir_count: u64::from(is_dir),
            is_dir,
            modified_at: None,
            children,
        }
    }

    #[test]
    fn space_lens_staging_basket_deduplicates_nested_paths_and_persists_across_breadcrumbs() {
        use broomie_core::analyzer::BasketAddOutcome;

        let mut state = test_state(Language::En);
        let child_node = mk_disk_node("sub", "/data/projects/sub", 2_000, Vec::new());
        let parent_node = mk_disk_node(
            "projects",
            "/data/projects",
            5_000,
            vec![
                child_node,
                mk_disk_node("other.tar", "/data/projects/other.tar", 3_000, Vec::new()),
            ],
        );
        let logs_node = mk_disk_node("logs", "/data/logs", 1_500, Vec::new());
        let root_node = mk_disk_node("data", "/data", 6_500, vec![parent_node, logs_node]);
        state.apply_event(CoreEvent::DiskTreeReady(root_node));

        // Drill into /data/projects and stage nested child /data/projects/sub.
        state.drill_into_disk_path(Path::new("/data/projects"));
        assert_eq!(state.disk_breadcrumb, vec!["projects".to_string()]);
        assert_eq!(
            state.toggle_collector_basket_item(PathBuf::from("/data/projects/sub"), 2_000, true),
            Some(BasketAddOutcome::Added)
        );
        assert_eq!(state.collector_basket.len(), 1);
        assert_eq!(state.collector_basket.total_bytes(), 2_000);

        // Navigate back to root: basket persists and /data/projects reports nested staged child.
        state.navigate_disk_breadcrumb(0);
        assert!(state.disk_breadcrumb.is_empty());
        assert_eq!(
            state.basket_path_status(Path::new("/data/projects")),
            BasketPathStatus::ContainsStagedDescendants(1)
        );
        assert_eq!(state.collector_basket.len(), 1);

        // Stage sibling /data/logs and then stage parent /data/projects -> replaces nested child.
        assert_eq!(
            state.toggle_collector_basket_item(PathBuf::from("/data/logs"), 1_500, true),
            Some(BasketAddOutcome::Added)
        );
        assert_eq!(
            state.toggle_collector_basket_item(PathBuf::from("/data/projects"), 5_000, true),
            Some(BasketAddOutcome::ReplacedChildren(1))
        );
        assert_eq!(state.collector_basket.len(), 2);
        assert_eq!(state.collector_basket.total_bytes(), 6_500);
        assert_eq!(
            state.basket_path_status(Path::new("/data/projects")),
            BasketPathStatus::StagedDirect
        );

        // Drill back into /data/projects: /data/projects/sub is CoveredByAncestor, cannot double-add.
        state.drill_into_disk_path(Path::new("/data/projects"));
        assert_eq!(
            state.basket_path_status(Path::new("/data/projects/sub")),
            BasketPathStatus::CoveredByAncestor
        );
        assert_eq!(
            state.add_to_collector_basket(PathBuf::from("/data/projects/sub"), 2_000, true),
            BasketAddOutcome::AlreadyCoveredByAncestor
        );
        assert_eq!(state.collector_basket.len(), 2);
        assert_eq!(state.collector_basket.total_bytes(), 6_500);

        // Toggle /data/projects off removes it, then clear empties the rest.
        assert_eq!(
            state.toggle_collector_basket_item(PathBuf::from("/data/projects"), 5_000, true),
            None
        );
        assert_eq!(state.collector_basket.len(), 1);
        assert_eq!(state.collector_basket.total_bytes(), 1_500);
        state.clear_collector_basket();
        assert!(state.collector_basket.is_empty());
    }

    #[test]
    fn basket_clean_completed_prunes_cleaned_keeps_failures_and_updates_disk_tree() {
        use broomie_core::{CleanItemOutcome, CleanSummary};

        let mut state = test_state(Language::En);
        let root_node = mk_disk_node(
            "data",
            "/data",
            9_000,
            vec![
                mk_disk_node("cache", "/data/cache", 4_000, Vec::new()),
                mk_disk_node("locked", "/data/locked", 3_000, Vec::new()),
                mk_disk_node("protected", "/data/protected", 2_000, Vec::new()),
            ],
        );
        state.apply_event(CoreEvent::DiskTreeReady(root_node));

        state.add_to_collector_basket(PathBuf::from("/data/cache"), 4_000, true);
        state.add_to_collector_basket(PathBuf::from("/data/locked"), 3_000, true);
        state.add_to_collector_basket(PathBuf::from("/data/protected"), 2_000, true);
        assert_eq!(state.collector_basket.len(), 3);

        // Dry-run leaves basket and disk_tree untouched while populating summary.
        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-dry".to_string(),
            mode: DeletionMode::DryRun,
            freed_bytes: 9_000,
            succeeded_count: 3,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![CleanItemOutcome {
                item_id: "basket:/data/cache".to_string(),
                path: PathBuf::from("/data/cache"),
                size_bytes: 4_000,
                outcome: "Dry-run".to_string(),
                error: None,
            }],
        }));
        assert_eq!(state.collector_basket.len(), 3);
        assert_eq!(state.disk_tree.as_ref().expect("tree").children.len(), 3);

        // Live Trash CleanCompleted: cache trashed, locked failed, protected skipped.
        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-live".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 4_000,
            succeeded_count: 1,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "basket:/data/cache".to_string(),
                    path: PathBuf::from("/data/cache"),
                    size_bytes: 4_000,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "basket:/data/locked".to_string(),
                    path: PathBuf::from("/data/locked"),
                    size_bytes: 3_000,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
                CleanItemOutcome {
                    item_id: "basket:/data/protected".to_string(),
                    path: PathBuf::from("/data/protected"),
                    size_bytes: 2_000,
                    outcome: "Skipped".to_string(),
                    error: Some("Protected system path".to_string()),
                },
            ],
        }));

        // Cleaned path is removed from basket & disk_tree; Failed & Skipped stay with reasons!
        assert_eq!(state.collector_basket.len(), 2);
        assert_eq!(state.collector_basket.total_bytes(), 5_000);
        assert!(
            state
                .basket_item_outcomes
                .get(Path::new("/data/locked"))
                .is_some_and(|o| o.error.as_deref() == Some("Permission denied"))
        );
        assert!(
            state
                .basket_item_outcomes
                .get(Path::new("/data/protected"))
                .is_some_and(|o| o.error.as_deref() == Some("Protected system path"))
        );
        assert!(
            !state
                .basket_item_outcomes
                .contains_key(Path::new("/data/cache"))
        );
        let tree = state.disk_tree.as_ref().expect("tree");
        assert_eq!(tree.children.len(), 2);
        assert_eq!(tree.size_bytes, 5_000);
        assert!(
            state
                .basket_clean_summary
                .as_ref()
                .is_some_and(|s| s.succeeded_count == 1
                    && s.failed_count == 1
                    && s.skipped_count == 1)
        );

        // Removing a remaining item clears its outcome note too.
        assert!(state.remove_from_collector_basket(Path::new("/data/locked")));
        assert!(
            !state
                .basket_item_outcomes
                .contains_key(Path::new("/data/locked"))
        );
        assert_eq!(state.collector_basket.len(), 1);
    }

    #[test]
    fn post_clean_disk_tree_refresh_preserves_valid_breadcrumb_prefix() {
        let mut state = test_state(Language::En);
        let initial = mk_disk_node(
            "root",
            "/root",
            5_000,
            vec![mk_disk_node(
                "projects",
                "/root/projects",
                5_000,
                vec![mk_disk_node("old", "/root/projects/old", 5_000, Vec::new())],
            )],
        );
        state.apply_event(CoreEvent::DiskTreeReady(initial));
        state.drill_into_disk_path(Path::new("/root/projects/old"));
        assert_eq!(
            state.disk_breadcrumb,
            vec!["projects".to_string(), "old".to_string()]
        );

        // Rescan after deleting `/root/projects/old` keeps `/root/projects` active!
        state.preserve_disk_breadcrumb_on_next_scan = true;
        let rescanned = mk_disk_node(
            "root",
            "/root",
            1_000,
            vec![mk_disk_node(
                "projects",
                "/root/projects",
                1_000,
                Vec::new(),
            )],
        );
        state.apply_event(CoreEvent::DiskTreeReady(rescanned));
        assert!(!state.preserve_disk_breadcrumb_on_next_scan);
        assert_eq!(state.disk_breadcrumb, vec!["projects".to_string()]);
    }
}
