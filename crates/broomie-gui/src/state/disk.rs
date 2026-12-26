use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use broomie_core::analyzer::{
    AgeMatrixCell, BasketAddOutcome, BasketItem, DiskColorMode, DiskSizeBasis, DiskTreeNode,
    DiskTreeScanExtras, ExtensionBreakdownEntry, FileVisualCategory, FlatFileEntry, LargeFileEntry,
    MediaItem, MediaKind, MediaQualityMetrics, MimeHistogramEntry, NestedTreemapRect,
    NodeProvenanceFlags, SmartSelectStrategy, SpaceQuery, SunburstArc, TreemapRect,
    analyze_image_quality_from_path, build_age_matrix_and_mime_histogram, build_flat_file_index,
    classify_file_visual_category, compute_squarified_treemap, compute_squarified_treemap_v3,
    compute_sunburst_arcs, dynamic_treemap_tile_cap, filter_disk_tree, parse_exif_taken_at,
    read_jpeg_sof_dimensions, select_media_similars, summarize_filtered_disk_tree,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::platform::sandbox::path_starts_with;
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    CleanSummary, DeletionMode, HiddenSpaceInsightGuidance, classify_hidden_space_insight,
    clean_item_from_duplicate_path, clean_item_from_hygiene_path, clean_item_from_large_file,
};
use broomie_i18n::{tr, tr_args};
use chrono::{DateTime, Datelike, Local, Utc};

use super::GuiState;
use super::modals::{GuiCleanAction, GuiConfirmAction, GuiConfirmModal};

type TreemapCacheKey = (PathBuf, usize, u64, u32, u32, usize);
type TreemapV3CacheKey = (PathBuf, usize, u64, u32, u32, usize, DiskSizeBasis);
pub type TreemapNodeMeta = (u64, Option<DateTime<Utc>>);
pub type TreemapRenderData = (Arc<[TreemapRect]>, Arc<[[f32; 4]]>, Option<TreemapNodeMeta>);
pub type TreemapV3RenderData = (
    Arc<[NestedTreemapRect]>,
    Arc<[[f32; 4]]>,
    Option<TreemapNodeMeta>,
);

/// Quantizes a treemap target dimension in pixels to `16.0` px buckets (minimum `16` when `>= 16`).
pub fn quantize_treemap_dim(px: f32) -> u32 {
    if !px.is_finite() || px <= 0.0 {
        return 0;
    }
    if px < 16.0 {
        px.round().max(1.0) as u32
    } else {
        ((px / 16.0).floor() as u32) * 16
    }
}

/// Default Hamming distance threshold for Similar Media duplicate scans.
pub const DEFAULT_MEDIA_MAX_DISTANCE: u32 = 6;

/// Returns the histogram size bucket (`0..=4`) for `bytes`.
pub const fn large_size_bucket_for_bytes(bytes: u64) -> usize {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if bytes >= 5 * GIB {
        4
    } else if bytes >= GIB {
        3
    } else if bytes >= 500 * MIB {
        2
    } else if bytes >= 250 * MIB {
        1
    } else {
        0
    }
}

#[derive(Debug, Clone)]
struct CachedTreemap {
    key: TreemapCacheKey,
    rects: Arc<[TreemapRect]>,
    node_meta_map: HashMap<PathBuf, TreemapNodeMeta>,
    color_key: Option<(DiskColorMode, bool, bool)>,
    tile_colors: Arc<[[f32; 4]]>,
}

#[derive(Debug, Clone)]
struct CachedTreemapV3 {
    key: TreemapV3CacheKey,
    rects: Arc<[NestedTreemapRect]>,
    node_meta_map: HashMap<PathBuf, TreemapNodeMeta>,
    color_key: Option<(DiskColorMode, bool, bool, bool)>,
    tile_colors: Arc<[[f32; 4]]>,
}

/// Thread-safe memoization cache for squarified treemap layout rectangles, child metadata, and tile colors.
#[derive(Debug, Default)]
pub struct TreemapCache {
    inner: Mutex<Option<CachedTreemap>>,
    v3_inner: Mutex<Option<CachedTreemapV3>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Clone for TreemapCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl TreemapCache {
    /// Clears any memoized treemap layout rectangles, metadata map, and tile colors.
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.v3_inner.lock() {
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

    /// Returns cached `(rects, tile_colors, hovered_meta)` for `active`, quantizing `width`/`height`
    /// to `16.0` px buckets and caching `node_meta_map` & `tile_colors` across frames.
    #[allow(clippy::too_many_arguments)]
    pub fn cached_render_data(
        &self,
        active: &DiskTreeNode,
        width: f32,
        height: f32,
        max_items: usize,
        color_mode: DiskColorMode,
        dark: bool,
        high_contrast: bool,
        hovered_path: Option<&Path>,
        compute_colors: impl FnOnce(&[TreemapRect], &HashMap<PathBuf, TreemapNodeMeta>) -> Vec<[f32; 4]>,
    ) -> TreemapRenderData {
        let qw = quantize_treemap_dim(width);
        let qh = quantize_treemap_dim(height);
        let key: TreemapCacheKey = (
            active.path.clone(),
            active.children.len(),
            active.size_bytes,
            qw,
            qh,
            max_items,
        );
        let desired_color_key = (color_mode, dark, high_contrast);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cached = match guard.as_mut() {
            Some(cached) if cached.key == key => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if cached.color_key != Some(desired_color_key) {
                    cached.tile_colors =
                        Arc::from(compute_colors(&cached.rects, &cached.node_meta_map));
                    cached.color_key = Some(desired_color_key);
                }
                cached
            }
            _ => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let rects: Arc<[TreemapRect]> = Arc::from(compute_squarified_treemap(
                    active, qw as f32, qh as f32, max_items,
                ));
                let node_meta_map: HashMap<PathBuf, TreemapNodeMeta> = active
                    .children
                    .iter()
                    .map(|c| (c.path.clone(), (c.file_count, c.modified_at)))
                    .collect();
                let tile_colors: Arc<[[f32; 4]]> =
                    Arc::from(compute_colors(&rects, &node_meta_map));
                guard.insert(CachedTreemap {
                    key,
                    rects,
                    node_meta_map,
                    color_key: Some(desired_color_key),
                    tile_colors,
                })
            }
        };
        let hovered_meta = hovered_path.and_then(|p| cached.node_meta_map.get(p).copied());
        (
            Arc::clone(&cached.rects),
            Arc::clone(&cached.tile_colors),
            hovered_meta,
        )
    }

    /// Returns cached Treemap 3.0 `(nested_rects, tile_colors, hovered_meta)` for `active`
    /// using [`compute_squarified_treemap_v3`], [`dynamic_treemap_tile_cap`], and `basis`.
    #[allow(clippy::too_many_arguments)]
    pub fn cached_v3_render_data(
        &self,
        active: &DiskTreeNode,
        width: f32,
        height: f32,
        basis: DiskSizeBasis,
        max_items: Option<usize>,
        color_mode: DiskColorMode,
        dark: bool,
        high_contrast: bool,
        reflink_overlay: bool,
        hovered_path: Option<&Path>,
        compute_colors: impl FnOnce(&[TreemapRect], &HashMap<PathBuf, TreemapNodeMeta>) -> Vec<[f32; 4]>,
    ) -> TreemapV3RenderData {
        let qw = quantize_treemap_dim(width);
        let qh = quantize_treemap_dim(height);
        let cap = max_items.unwrap_or_else(|| dynamic_treemap_tile_cap(qw as f32, qh as f32));
        let active_bytes = basis.node_bytes(active);
        let key: TreemapV3CacheKey = (
            active.path.clone(),
            active.children.len(),
            active_bytes,
            qw,
            qh,
            cap,
            basis,
        );
        let desired_color_key = (color_mode, dark, high_contrast, reflink_overlay);
        let mut guard = self.v3_inner.lock().unwrap_or_else(|e| e.into_inner());
        let cached = match guard.as_mut() {
            Some(cached) if cached.key == key => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if cached.color_key != Some(desired_color_key) {
                    let flat_rects: Vec<TreemapRect> =
                        cached.rects.iter().map(|nr| nr.rect.clone()).collect();
                    cached.tile_colors =
                        Arc::from(compute_colors(&flat_rects, &cached.node_meta_map));
                    cached.color_key = Some(desired_color_key);
                }
                cached
            }
            _ => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let rects: Arc<[NestedTreemapRect]> = Arc::from(compute_squarified_treemap_v3(
                    active,
                    qw as f32,
                    qh as f32,
                    basis,
                    Some(cap),
                ));
                let node_meta_map: HashMap<PathBuf, TreemapNodeMeta> = active
                    .children
                    .iter()
                    .map(|c| (c.path.clone(), (c.file_count, c.modified_at)))
                    .collect();
                let flat_rects: Vec<TreemapRect> = rects.iter().map(|nr| nr.rect.clone()).collect();
                let tile_colors: Arc<[[f32; 4]]> =
                    Arc::from(compute_colors(&flat_rects, &node_meta_map));
                guard.insert(CachedTreemapV3 {
                    key,
                    rects,
                    node_meta_map,
                    color_key: Some(desired_color_key),
                    tile_colors,
                })
            }
        };
        let hovered_meta = hovered_path.and_then(|p| cached.node_meta_map.get(p).copied());
        (
            Arc::clone(&cached.rects),
            Arc::clone(&cached.tile_colors),
            hovered_meta,
        )
    }
}

/// 4 Space Lens 3.0 view modes rendered over a single cached directory tree.
pub use broomie_core::ui_model::SpaceLensViewMode;

/// Sort column for the full-children Space Lens table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DiskSortBy {
    #[default]
    Size,
    Name,
    Items,
    Modified,
}

impl DiskSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Items, Self::Modified];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "space_lens.sort_size",
            Self::Name => "space_lens.sort_name",
            Self::Items => "space_lens.sort_items",
            Self::Modified => "space_lens.sort_modified",
        }
    }
}

/// Maximum number of roots held in [`GuiState::disk_session_cache`].
pub const MAX_DISK_SESSION_CACHE_ENTRIES: usize = 4;

/// Duration (in ms) of the non-blocking safety countdown for irreversible deletion modes.
pub const IRREVERSIBLE_COUNTDOWN_DURATION_MS: u64 = 5_000;

/// Bounded LRU session cache entry retaining scanned trees across quick root switches.
#[derive(Debug, Clone)]
pub struct DiskSessionCacheEntry {
    pub root: PathBuf,
    pub tree: Arc<DiskTreeNode>,
    pub extras: Option<Arc<DiskTreeScanExtras>>,
    pub scanned_hh_mm: String,
    pub scanned_at_utc: DateTime<Utc>,
}

/// Pending irreversible deletion awaiting the 5-second non-blocking undo bar.
#[derive(Debug, Clone)]
pub struct PendingIrreversibleCountdown {
    pub id: u64,
    pub label: String,
    pub mode: DeletionMode,
    pub item_count: usize,
    pub total_bytes: u64,
    pub action: GuiConfirmAction,
    pub allow_nested_project_markers: bool,
    pub started_at_ms: u64,
    pub duration_ms: u64,
    pub remaining_ms: u64,
}

/// Last execution summary from a custom Space Lens cleanup action hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDiskHookResultState {
    pub hook_id: String,
    pub target_path: PathBuf,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

type SunburstCacheKey = (PathBuf, usize, u64, DiskSizeBasis, u64);
type FlatIndexCacheKey = (PathBuf, u64, DiskSizeBasis, u64, bool);
type AgeMimeCacheKey = (PathBuf, u64, DiskSizeBasis, u64, bool);
type SortedChildrenCacheKey = (
    PathBuf,
    usize,
    u64,
    DiskSizeBasis,
    DiskSortBy,
    bool,
    Option<String>,
    Option<(i32, u8)>,
    Option<String>,
    u64,
);

#[derive(Debug, Default)]
struct SpaceLensAnalyticsCacheInner {
    sunburst_key: Option<SunburstCacheKey>,
    sunburst_arcs: Arc<Vec<SunburstArc>>,
    flat_key: Option<FlatIndexCacheKey>,
    flat_files: Arc<Vec<FlatFileEntry>>,
    extensions: Arc<Vec<ExtensionBreakdownEntry>>,
    age_mime_key: Option<AgeMimeCacheKey>,
    age_matrix: Arc<Vec<AgeMatrixCell>>,
    mime_histogram: Arc<Vec<MimeHistogramEntry>>,
    children_key: Option<SortedChildrenCacheKey>,
    sorted_children: Arc<Vec<usize>>,
    other_display_key: Option<(SortedChildrenCacheKey, usize)>,
    other_display_indices: Arc<Vec<usize>>,
}

/// Classifies a file path + [`FileVisualCategory`] into the same MIME/type bucket label used
/// by `broomie-analyzer::space_lens::build_age_matrix_and_mime_histogram`.
pub(crate) fn space_lens_mime_group_for_path(
    path: &Path,
    category: FileVisualCategory,
) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if let Some(ext) = ext.as_deref() {
        match ext {
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv" | "wmv" => return "video",
            "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus" | "aiff" => return "audio",
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "heif" | "tiff" | "tif" | "bmp"
            | "raw" | "cr2" | "nef" | "arw" | "svg" | "psd" => return "image",
            _ => {}
        }
    }
    match category {
        FileVisualCategory::Media => "media",
        FileVisualCategory::Archive => "archive",
        FileVisualCategory::Code => "code",
        FileVisualCategory::Document => "document",
        FileVisualCategory::AppOrBinary => "binary",
        FileVisualCategory::SystemOrCache => "cache_log",
        FileVisualCategory::Other => "other",
    }
}

/// Canonical config key for [`SmartSelectStrategy`].
pub const fn smart_select_strategy_key(strategy: SmartSelectStrategy) -> &'static str {
    match strategy {
        SmartSelectStrategy::LowestResolution => "lowest_resolution",
        SmartSelectStrategy::SmallestSize => "smallest_size",
        SmartSelectStrategy::OldestModified => "oldest_modified",
        SmartSelectStrategy::NewestModified => "newest_modified",
        SmartSelectStrategy::PathPriority => "path_priority",
    }
}

/// Parses a [`SmartSelectStrategy`] from either its canonical snake_case key or legacy `Debug` name.
pub fn parse_smart_select_strategy(raw: &str) -> Option<SmartSelectStrategy> {
    match raw.trim() {
        "lowest_resolution" | "LowestResolution" => Some(SmartSelectStrategy::LowestResolution),
        "smallest_size" | "SmallestSize" => Some(SmartSelectStrategy::SmallestSize),
        "oldest_modified" | "OldestModified" => Some(SmartSelectStrategy::OldestModified),
        "newest_modified" | "NewestModified" => Some(SmartSelectStrategy::NewestModified),
        "path_priority" | "PathPriority" => Some(SmartSelectStrategy::PathPriority),
        _ => None,
    }
}

/// Localized i18n key for a [`SmartSelectStrategy`] option.
pub const fn media_smart_strategy_i18n_key(strategy: SmartSelectStrategy) -> &'static str {
    match strategy {
        SmartSelectStrategy::LowestResolution => "media_dupes.rule_lowest_res",
        SmartSelectStrategy::SmallestSize => "media_dupes.rule_smallest",
        SmartSelectStrategy::OldestModified => "media_dupes.rule_oldest",
        SmartSelectStrategy::NewestModified => "media_dupes.rule_newest",
        SmartSelectStrategy::PathPriority => "media_dupes.rule_path_prio",
    }
}

/// Thread-safe 60fps memoization cache for Space Lens 3.0 Sunburst arcs, Flat files,
/// Extension breakdown, Age matrix, MIME histogram, and sorted directory children.
#[derive(Debug, Clone, Default)]
pub struct SpaceLensAnalyticsCache {
    inner: Arc<Mutex<SpaceLensAnalyticsCacheInner>>,
}

impl SpaceLensAnalyticsCache {
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = SpaceLensAnalyticsCacheInner::default();
        }
    }
}

/// Preset minimum file size thresholds (in MiB) offered in the Disk & Large Files view.
pub const GUI_LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

/// Sub-tabs within the Disk & Space Lens view.
pub use broomie_core::ui_model::{BasketPathStatus, DiskSubView};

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

/// File category filter chips for the Large & Old Files sub-view.
pub use broomie_core::ui_model::LargeFileCategory;

/// Sort column for the Large & Old Files table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargeFileSortBy {
    #[default]
    Size,
    Age,
    Name,
    Modified,
}

impl LargeFileSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Age, Self::Name, Self::Modified];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "space_lens.sort_size",
            Self::Age => "gui.disk.age_col",
            Self::Name => "space_lens.sort_name",
            Self::Modified => "space_lens.sort_modified",
        }
    }
}

/// Cache invalidation key for Large & Old Files filtered/sorted index list.
pub type LargeFilesCacheKey = (
    usize,
    String,
    AgeThresholdFilter,
    Option<usize>,
    Option<LargeFileCategory>,
    LargeFileSortBy,
    bool,
    bool,
);

/// Selection and cloud-placeholder summary for the Large & Old Files sticky action dock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LargeSelectionStats {
    pub selected_count: usize,
    pub selected_local_bytes: u64,
    pub cloud_selected_count: usize,
    pub cloud_selected_apparent_bytes: u64,
    pub hidden_cloud_count: usize,
    pub visible_count: usize,
    pub selectable_visible_count: usize,
    pub all_visible_selected: bool,
}

/// Returns `true` when `path` appears to live inside a critical OS, credential, or core system tree.
#[must_use]
pub fn is_likely_protected_large_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/");
    let lower = raw.to_ascii_lowercase();
    let protected_prefixes = [
        "/system/",
        "/library/apple/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/private/var/vm/",
        "/proc/",
        "/sys/",
        "/dev/",
        "c:/windows/",
        "c:/program files/windows",
    ];
    if protected_prefixes
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    path.components().any(|comp| {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(s.as_str(), ".ssh" | ".gnupg" | ".aws" | ".kube")
    })
}

/// Formats a compact parent folder label for the 2-line Name + Path cell.
#[must_use]
pub fn format_compact_parent_path(path: &Path) -> String {
    let parent = path.parent().unwrap_or(path);
    let mut display = parent.to_string_lossy().into_owned();
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        let home_str = home.to_string_lossy();
        if let Some(stripped) = display.strip_prefix(home_str.as_ref()) {
            display = if stripped.is_empty() {
                "~".to_string()
            } else {
                format!("~{stripped}")
            };
        }
    }
    if display.chars().count() <= 64 {
        return display;
    }
    let sep = if display.contains('\\') && !display.contains('/') {
        '\\'
    } else {
        '/'
    };
    let parts: Vec<&str> = display.split(sep).filter(|s| !s.is_empty()).collect();
    if parts.len() <= 3 {
        let tail: String = display
            .chars()
            .rev()
            .take(58)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return format!("…{tail}");
    }
    let prefix = if display.starts_with('/') {
        format!("/{}", parts[0])
    } else {
        parts[0].to_string()
    };
    let tail = parts[parts.len().saturating_sub(2)..].join(&sep.to_string());
    format!("{prefix}{sep}…{sep}{tail}")
}

impl GuiState {
    /// Updates the minimum file size threshold (in MiB) used by the Disk & Large Files view.
    pub fn set_large_min_size_mb(&mut self, mb: u64) {
        self.large_min_size_mb = mb;
    }

    /// Updates the local search query for Large & Old Files and rebuilds the filter cache.
    pub fn set_large_search_query(&mut self, query: String) {
        if self.large_search_query != query {
            self.large_search_query = query;
            self.rebuild_large_files_cache();
        }
    }

    /// Updates the category chip filter for Large & Old Files and rebuilds the filter cache.
    pub fn set_large_category_filter(&mut self, category: Option<LargeFileCategory>) {
        if self.large_category_filter != category {
            self.large_category_filter = category;
            self.rebuild_large_files_cache();
        }
    }

    /// Sets the sort column for Large & Old Files (toggles direction when clicking the active column).
    pub fn set_large_sort_by(&mut self, sort_by: LargeFileSortBy) {
        if self.large_sort_by == sort_by {
            self.large_sort_asc = !self.large_sort_asc;
        } else {
            self.large_sort_by = sort_by;
            self.large_sort_asc = matches!(sort_by, LargeFileSortBy::Name);
        }
        self.rebuild_large_files_cache();
    }

    /// Toggles ascending/descending sort direction in Large & Old Files.
    pub fn toggle_large_sort_dir(&mut self) {
        self.large_sort_asc = !self.large_sort_asc;
        self.rebuild_large_files_cache();
    }

    /// Toggles display of cloud-only dataless placeholders (`0 B local`) in Large & Old Files.
    pub fn toggle_large_include_cloud_placeholders(&mut self) {
        self.large_include_cloud_placeholders = !self.large_include_cloud_placeholders;
        self.rebuild_large_files_cache();
    }

    /// Returns the number of active popover filters in Large & Old Files.
    #[must_use]
    pub fn large_filter_active_count(&self) -> usize {
        usize::from(self.large_age_filter != AgeThresholdFilter::Any)
            + usize::from(self.large_category_filter.is_some())
            + usize::from(self.large_include_cloud_placeholders)
    }

    /// Resets all Large & Old Files filter facets, closes any open filter menu, and rebuilds cache.
    pub fn reset_large_file_filters(&mut self) {
        self.large_age_filter = AgeThresholdFilter::Any;
        self.large_category_filter = None;
        self.large_include_cloud_placeholders = false;
        self.large_files_size_bucket = None;
        self.active_filter_menu = None;
        self.keyboard_list_cursor = None;
        self.rebuild_large_files_cache();
    }

    /// Returns the number of active Similar Media duplicate filter options differing from defaults.
    #[must_use]
    pub fn media_filter_active_count(&self) -> usize {
        usize::from(self.media_max_distance != DEFAULT_MEDIA_MAX_DISTANCE)
            + usize::from(self.media_include_video)
    }

    /// Resets Similar Media duplicate filter options to defaults and closes any open filter menu.
    pub fn reset_media_duplicate_filters(&mut self) {
        self.media_max_distance = DEFAULT_MEDIA_MAX_DISTANCE;
        self.media_include_video = false;
        self.active_filter_menu = None;
        self.keyboard_list_cursor = None;
    }

    /// Toggles the collapsed state of the Large & Old Files size-distribution chart.
    pub fn toggle_large_histogram_collapsed(&mut self) {
        self.large_histogram_collapsed = !self.large_histogram_collapsed;
    }

    /// Toggles selection of a large file path for cleaning (skips protected paths).
    pub fn toggle_large_file_selection(&mut self, path: &Path) {
        if !self.selected_large_paths.remove(path) && !is_likely_protected_large_path(path) {
            self.selected_large_paths.insert(path.to_path_buf());
        }
    }

    /// Returns `true` if `path` is currently selected in the Disk & Large Files list.
    pub fn is_large_file_selected(&self, path: &Path) -> bool {
        self.selected_large_paths.contains(path)
    }

    /// Selects or deselects all currently visible non-protected entries in Large & Old Files.
    pub fn toggle_select_visible_large_files(&mut self) {
        let visible_paths: Vec<PathBuf> = self
            .filtered_large_files_with_bucket()
            .into_iter()
            .filter(|e| !is_likely_protected_large_path(&e.path))
            .map(|e| e.path.clone())
            .collect();
        if visible_paths.is_empty() {
            return;
        }
        let all_selected = visible_paths
            .iter()
            .all(|p| self.selected_large_paths.contains(p));
        if all_selected {
            for p in visible_paths {
                self.selected_large_paths.remove(&p);
            }
        } else {
            for p in visible_paths {
                self.selected_large_paths.insert(p);
            }
        }
    }

    /// Selects all visible files at least `min_age_days` old, skipping cloud-only placeholders & protected paths.
    pub fn select_old_large_files(&mut self, min_age_days: u64) {
        let targets: Vec<PathBuf> = self
            .filtered_large_files_with_bucket()
            .into_iter()
            .filter(|e| {
                e.age_days >= min_age_days
                    && !e.is_cloud_placeholder
                    && !is_likely_protected_large_path(&e.path)
            })
            .map(|e| e.path.clone())
            .collect();
        for p in targets {
            self.selected_large_paths.insert(p);
        }
    }

    /// Clears all checked selections in Large & Old Files.
    pub fn clear_large_file_selection(&mut self) {
        self.selected_large_paths.clear();
    }

    /// Converts a [`LargeFileEntry`] to a [`BasketItem`] billed strictly at `local_bytes()`.
    #[must_use]
    pub fn large_file_to_basket_item(entry: &LargeFileEntry) -> BasketItem {
        BasketItem {
            path: entry.path.clone(),
            size_bytes: entry.local_bytes(),
            is_dir: false,
            category: classify_file_visual_category(&entry.path),
        }
    }

    /// Returns selected non-protected large files converted into [`BasketItem`]s in display/scan order.
    #[must_use]
    pub fn selected_large_files_as_basket_items(&self) -> Vec<BasketItem> {
        self.large_files
            .iter()
            .filter(|entry| {
                self.selected_large_paths.contains(&entry.path)
                    && !is_likely_protected_large_path(&entry.path)
            })
            .map(Self::large_file_to_basket_item)
            .collect()
    }

    /// Computes live selection and cloud-placeholder totals for the Large & Old Files view.
    #[must_use]
    pub fn large_selection_stats(&self) -> LargeSelectionStats {
        let mut stats = LargeSelectionStats::default();
        for entry in &self.large_files {
            if entry.is_cloud_placeholder && !self.large_include_cloud_placeholders {
                stats.hidden_cloud_count += 1;
            }
            if self.selected_large_paths.contains(&entry.path) {
                stats.selected_count += 1;
                if entry.is_cloud_placeholder {
                    stats.cloud_selected_count += 1;
                    stats.cloud_selected_apparent_bytes = stats
                        .cloud_selected_apparent_bytes
                        .saturating_add(entry.size_bytes);
                } else {
                    stats.selected_local_bytes = stats
                        .selected_local_bytes
                        .saturating_add(entry.local_bytes());
                }
            }
        }
        let visible = self.filtered_large_files_with_bucket();
        stats.visible_count = visible.len();
        for entry in visible {
            if !is_likely_protected_large_path(&entry.path) {
                stats.selectable_visible_count += 1;
            }
        }
        stats.all_visible_selected = stats.selectable_visible_count > 0
            && self
                .filtered_large_files_with_bucket()
                .into_iter()
                .filter(|e| !is_likely_protected_large_path(&e.path))
                .all(|e| self.selected_large_paths.contains(&e.path));
        stats
    }

    /// Returns count of cloud-only placeholders currently hidden when `large_include_cloud_placeholders == false`.
    #[must_use]
    pub fn large_files_hidden_cloud_count(&self) -> usize {
        if self.large_include_cloud_placeholders {
            return 0;
        }
        self.large_files
            .iter()
            .filter(|e| e.is_cloud_placeholder)
            .count()
    }

    /// Rebuilds cached filtered/sorted large-file indices and histogram buckets on [`GuiState`].
    pub fn rebuild_large_files_cache(&mut self) {
        let base = self.compute_filtered_large_file_indices();
        let mut bucket_counts = [0u32; 5];
        let mut bucket_bytes = [0u64; 5];
        for &idx in &base {
            let sz = self.large_files[idx].local_bytes();
            let b = large_size_bucket_for_bytes(sz);
            bucket_counts[b] += 1;
            bucket_bytes[b] = bucket_bytes[b].saturating_add(sz);
        }
        let bucketed = match self.large_files_size_bucket {
            Some(bucket) => base
                .iter()
                .copied()
                .filter(|&idx| {
                    large_size_bucket_for_bytes(self.large_files[idx].local_bytes()) == bucket
                })
                .collect(),
            None => base.clone(),
        };
        self.cached_filtered_large_file_indices = base;
        self.cached_filtered_large_bucket_indices = bucketed;
        self.cached_large_bucket_counts = bucket_counts;
        self.cached_large_bucket_bytes = bucket_bytes;
        self.cached_large_files_filter_key = self.current_large_files_cache_key();
    }

    fn current_large_files_cache_key(&self) -> LargeFilesCacheKey {
        (
            self.large_files.len(),
            self.large_search_query.clone(),
            self.large_age_filter,
            self.large_files_size_bucket,
            self.large_category_filter,
            self.large_sort_by,
            self.large_sort_asc,
            self.large_include_cloud_placeholders,
        )
    }

    fn is_large_files_cache_valid(&self) -> bool {
        self.cached_large_files_filter_key.0 == self.large_files.len()
            && self.cached_large_files_filter_key.1 == self.large_search_query
            && self.cached_large_files_filter_key.2 == self.large_age_filter
            && self.cached_large_files_filter_key.3 == self.large_files_size_bucket
            && self.cached_large_files_filter_key.4 == self.large_category_filter
            && self.cached_large_files_filter_key.5 == self.large_sort_by
            && self.cached_large_files_filter_key.6 == self.large_sort_asc
            && self.cached_large_files_filter_key.7 == self.large_include_cloud_placeholders
    }

    fn compute_filtered_large_file_indices(&self) -> Vec<usize> {
        let query = self.large_search_query.trim().to_ascii_lowercase();
        let min_age = self.large_age_filter.min_age_days();
        let mut indices: Vec<usize> = self
            .large_files
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                if !self.large_include_cloud_placeholders && entry.is_cloud_placeholder {
                    return None;
                }
                if let Some(days) = min_age
                    && entry.age_days < days
                {
                    return None;
                }
                if let Some(cat) = self.large_category_filter
                    && LargeFileCategory::from_entry(entry) != cat
                {
                    return None;
                }
                if !query.is_empty()
                    && !entry
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&query)
                {
                    return None;
                }
                Some(idx)
            })
            .collect();

        let sort_by = self.large_sort_by;
        let asc = self.large_sort_asc;
        indices.sort_by(|&a_idx, &b_idx| {
            let a = &self.large_files[a_idx];
            let b = &self.large_files[b_idx];
            let primary = match sort_by {
                LargeFileSortBy::Size => a
                    .local_bytes()
                    .cmp(&b.local_bytes())
                    .then_with(|| a.size_bytes.cmp(&b.size_bytes)),
                LargeFileSortBy::Age => a.age_days.cmp(&b.age_days),
                LargeFileSortBy::Modified => a.modified_at.cmp(&b.modified_at),
                LargeFileSortBy::Name => {
                    let an = a
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let bn = b
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    an.cmp(&bn)
                }
            };
            let directed = if asc { primary } else { primary.reverse() };
            directed.then_with(|| a.path.cmp(&b.path))
        });
        indices
    }

    /// Returns cached `(bucket_counts, bucket_bytes)` across all 5 size buckets in `O(1)` when warm.
    pub fn large_file_bucket_histogram(&self) -> ([u32; 5], [u64; 5]) {
        if self.is_large_files_cache_valid() {
            return (
                self.cached_large_bucket_counts,
                self.cached_large_bucket_bytes,
            );
        }
        let mut counts = [0u32; 5];
        let mut bytes = [0u64; 5];
        for idx in self.compute_filtered_large_file_indices() {
            let sz = self.large_files[idx].local_bytes();
            let b = large_size_bucket_for_bytes(sz);
            counts[b] += 1;
            bytes[b] = bytes[b].saturating_add(sz);
        }
        (counts, bytes)
    }

    /// Returns count of filtered large files (ignoring size-bucket filter) in `O(1)` when cache is warm.
    pub fn filtered_large_files_len(&self) -> usize {
        if self.is_large_files_cache_valid() {
            self.cached_filtered_large_file_indices.len()
        } else {
            self.compute_filtered_large_file_indices().len()
        }
    }

    /// Returns count of filtered large files (including active size-bucket filter) in `O(1)` when cache is warm.
    pub fn filtered_large_files_with_bucket_len(&self) -> usize {
        if self.is_large_files_cache_valid() {
            self.cached_filtered_large_bucket_indices.len()
        } else {
            self.filtered_large_files_with_bucket().len()
        }
    }

    /// Returns filtered large file (including size-bucket filter) at `idx` in `O(1)` when cache is warm.
    pub fn filtered_large_file_with_bucket_at(&self, idx: usize) -> Option<&LargeFileEntry> {
        if self.is_large_files_cache_valid() {
            self.cached_filtered_large_bucket_indices
                .get(idx)
                .and_then(|&src| self.large_files.get(src))
        } else {
            self.filtered_large_files_with_bucket().get(idx).copied()
        }
    }

    /// Returns large files matching active search, category, cloud, & minimum age filters.
    pub fn filtered_large_files(&self) -> Vec<&LargeFileEntry> {
        if self.is_large_files_cache_valid() {
            return self
                .cached_filtered_large_file_indices
                .iter()
                .filter_map(|&idx| self.large_files.get(idx))
                .collect();
        }
        self.compute_filtered_large_file_indices()
            .into_iter()
            .filter_map(|idx| self.large_files.get(idx))
            .collect()
    }

    /// Returns large files matching active filters, sorting, and size-bucket filters.
    pub fn filtered_large_files_with_bucket(&self) -> Vec<&LargeFileEntry> {
        if self.is_large_files_cache_valid() {
            return self
                .cached_filtered_large_bucket_indices
                .iter()
                .filter_map(|&idx| self.large_files.get(idx))
                .collect();
        }
        let base = self.filtered_large_files();
        let Some(bucket) = self.large_files_size_bucket else {
            return base;
        };
        base.into_iter()
            .filter(|e| large_size_bucket_for_bytes(e.local_bytes()) == bucket)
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

    /// Returns the currently drilled-in [`DiskTreeNode`] based on [`Self::disk_breadcrumb`],
    /// reflecting any active live [`Self::space_lens_query`] filter without rescanning.
    pub fn active_disk_node(&self) -> Option<&DiskTreeNode> {
        if let Some(filtered) = self.space_lens_filtered_tree.as_deref()
            && let Some(node) = resolve_active_disk_node(Some(filtered), &self.disk_breadcrumb)
        {
            return Some(node);
        }
        resolve_active_disk_node(self.disk_tree.as_deref(), &self.disk_breadcrumb)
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

    /// Pops [`Self::disk_breadcrumb`] back to `depth` (`0` = root), auto-highlighting
    /// the exited child folder so Backspace / `.. Up` keeps orientation clear.
    pub fn navigate_disk_breadcrumb(&mut self, depth: usize) {
        let exited_child_path = if depth < self.disk_breadcrumb.len() {
            resolve_active_disk_node(self.disk_tree.as_deref(), &self.disk_breadcrumb[..=depth])
                .map(|n| n.path.clone())
        } else {
            None
        };
        self.disk_breadcrumb.truncate(depth);
        self.treemap_hovered_path = None;
        self.disk_selected_path = exited_child_path;
        self.disk_children_page = 0;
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
        let Some(root_arc) = self.disk_tree.as_mut() else {
            return false;
        };
        let root_path = root_arc.path.clone();
        // Temporarily release the duplicate cache Arc ref when shared so `Arc::make_mut`
        // mutates in place instead of deep-cloning the full `DiskTreeNode` tree.
        let cache_idx = self
            .disk_session_cache
            .iter()
            .position(|e| e.root == root_path && Arc::ptr_eq(&e.tree, root_arc));
        if let Some(idx) = cache_idx {
            self.disk_session_cache[idx].tree = empty_disk_tree_placeholder();
        }
        let merged = merge_subtree_recursive(Arc::make_mut(root_arc), subtree);
        if let Some(idx) = cache_idx {
            self.disk_session_cache[idx].tree = Arc::clone(root_arc);
        } else if merged
            && let Some(entry) = self
                .disk_session_cache
                .iter_mut()
                .find(|e| e.root == root_path)
        {
            entry.tree = Arc::clone(root_arc);
        }
        merged
    }

    /// Re-synchronizes [`GuiWidgets::disk_tree_model`] to match [`Self::active_disk_node`].
    #[cfg(feature = "rune-ui")]
    pub(crate) fn sync_active_disk_tree_widget(&mut self) {
        if let Some(active) =
            resolve_active_disk_node(self.disk_tree.as_deref(), &self.disk_breadcrumb)
        {
            let lang = self.active_lang();
            self.widgets.sync_disk_tree(lang, active);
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
        let qw = quantize_treemap_dim(width);
        let qh = quantize_treemap_dim(height);
        let key: TreemapCacheKey = (
            tree.path.clone(),
            tree.children.len(),
            tree.size_bytes,
            qw,
            qh,
            max_items,
        );
        if let Ok(guard) = self.treemap_cache.inner.lock()
            && let Some(cached) = guard.as_ref()
            && cached.key == key
        {
            self.treemap_cache.hits.fetch_add(1, Ordering::Relaxed);
            return cached.rects.to_vec();
        }
        self.treemap_cache.misses.fetch_add(1, Ordering::Relaxed);
        let rects = compute_squarified_treemap(tree, qw as f32, qh as f32, max_items);
        let node_meta_map: HashMap<PathBuf, (u64, Option<DateTime<Utc>>)> = tree
            .children
            .iter()
            .map(|c| (c.path.clone(), (c.file_count, c.modified_at)))
            .collect();
        if let Ok(mut guard) = self.treemap_cache.inner.lock() {
            *guard = Some(CachedTreemap {
                key,
                rects: Arc::from(rects.as_slice()),
                node_meta_map,
                color_key: None,
                tile_colors: Arc::from([]),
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
        let message = tr_args(lang, "gui.disk.run_cleanup_for_n", &[&plan.label])
            .replace("{impact_summary}", &impact_summary);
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
            .any(|item| item.is_dir && path != item.path && path_starts_with(path, &item.path))
        {
            return BasketPathStatus::CoveredByAncestor;
        }
        let nested = items
            .iter()
            .filter(|item| item.path != path && path_starts_with(&item.path, path))
            .count();
        if nested > 0 {
            BasketPathStatus::ContainsStagedDescendants(nested)
        } else {
            BasketPathStatus::Unstaged
        }
    }

    /// Adds `path` to [`Self::collector_basket`] with ancestor/descendant deduplication and
    /// localized status feedback. Cloud-only dataless placeholders always stage with `0 B` local.
    pub fn add_to_collector_basket(
        &mut self,
        path: PathBuf,
        size_bytes: u64,
        is_dir: bool,
    ) -> BasketAddOutcome {
        if self.disk_is_remote_readonly {
            let lang = self.active_lang();
            self.status_message = tr(lang, "gui.disk.rclone_readonly_badge").to_string();
            return BasketAddOutcome::AlreadyPresent;
        }
        let is_cloud_placeholder = self
            .disk_tree_extras
            .as_ref()
            .and_then(|ex| ex.provenance_by_path.get(&path))
            .is_some_and(|flags| flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        let effective_size_bytes = if is_cloud_placeholder { 0 } else { size_bytes };
        let outcome = self
            .collector_basket
            .add(&path, effective_size_bytes, is_dir);
        self.basket_item_outcomes
            .retain(|p, _| self.collector_basket.items().iter().any(|i| &i.path == p));
        if matches!(
            outcome,
            BasketAddOutcome::Added | BasketAddOutcome::ReplacedChildren(_)
        ) {
            self.basket_panel_expanded = true;
        }
        let lang = self.active_lang();
        let path_str = path.display().to_string();
        self.status_message = match outcome {
            BasketAddOutcome::Added => {
                tr_args(lang, "gui.disk.staged_in_collector_basket", &[&path_str])
            }
            BasketAddOutcome::AlreadyPresent => tr_args(
                lang,
                "gui.disk.is_already_in_collector_basket",
                &[&path_str],
            ),
            BasketAddOutcome::AlreadyCoveredByAncestor => {
                tr_args(lang, "gui.disk.is_already_covered_by_a", &[&path_str])
            }
            BasketAddOutcome::ReplacedChildren(n) => broomie_i18n::tr_plural_fmt(
                lang,
                "gui_p.basket_replaced_children",
                n,
                &[("path", &path_str)],
            ),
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
            let path_str = path.display().to_string();
            self.status_message =
                tr_args(lang, "gui.disk.removed_from_collector_basket", &[&path_str]);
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
            let path_str = path.display().to_string();
            self.status_message =
                tr_args(lang, "gui.disk.removed_from_collector_basket", &[&path_str]);
        }
        removed
    }

    /// Empties [`Self::collector_basket`] and clears any retained per-item error/skip outcomes.
    pub fn clear_collector_basket(&mut self) {
        self.collector_basket.clear();
        self.basket_item_outcomes.clear();
        let lang = self.active_lang();
        self.status_message = tr(lang, "gui.disk.cleared_collector_basket").to_string();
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

        if self.pending_large_files_clean {
            self.pending_large_files_clean = false;
            let mut pruned_paths = BTreeSet::new();
            for outcome in &summary.outcomes {
                let is_cleaned = outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated"
                    );
                if summary.mode != DeletionMode::DryRun && is_cleaned {
                    pruned_paths.insert(outcome.path.clone());
                }
            }
            if summary.mode != DeletionMode::DryRun && !pruned_paths.is_empty() {
                self.large_files
                    .retain(|entry| !pruned_paths.contains(&entry.path));
                self.selected_large_paths
                    .retain(|path| !pruned_paths.contains(path));
                if self
                    .large_inspect_path
                    .as_ref()
                    .is_some_and(|p| pruned_paths.contains(p))
                {
                    self.large_inspect_path = None;
                }
                self.rebuild_large_files_cache();
                self.prune_cleaned_disk_tree_paths(&pruned_paths);
            }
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

    /// Records or updates a root scan in [`Self::disk_session_cache`] (bounded LRU, max 4 roots).
    pub fn push_disk_session_cache(
        &mut self,
        tree: Arc<DiskTreeNode>,
        extras: Option<Arc<DiskTreeScanExtras>>,
    ) {
        let now_local = Local::now();
        let scanned_hh_mm = now_local.format("%H:%M").to_string();
        let scanned_at_utc = Utc::now();
        self.disk_session_cache.retain(|e| e.root != tree.path);
        self.disk_session_cache.insert(
            0,
            DiskSessionCacheEntry {
                root: tree.path.clone(),
                tree,
                extras,
                scanned_hh_mm,
                scanned_at_utc,
            },
        );
        self.disk_session_cache
            .truncate(MAX_DISK_SESSION_CACHE_ENTRIES);
    }

    /// Switches instantaneously to a cached root from [`Self::disk_session_cache`].
    pub fn restore_disk_session_cache(&mut self, root: &Path) -> bool {
        let Some(pos) = self.disk_session_cache.iter().position(|e| e.root == root) else {
            return false;
        };
        let entry = self.disk_session_cache.remove(pos);
        let cached_tree = Arc::clone(&entry.tree);
        let cached_extras = entry.extras.as_ref().map(Arc::clone);
        self.disk_session_cache.insert(0, entry);
        self.disk_root = cached_tree.path.clone();
        self.disk_scanned_root = Some(cached_tree.path.clone());
        self.disk_tree = Some(cached_tree);
        self.disk_tree_extras = cached_extras;
        self.disk_breadcrumb.clear();
        self.disk_drill_scanning_path = None;
        self.disk_expecting_drill_extras = false;
        self.treemap_hovered_path = None;
        self.disk_selected_path = None;
        self.disk_children_page = 0;
        self.disk_flat_files_page = 0;
        self.disk_rescan_needed = false;
        self.disk_rescanning = false;
        self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
        self.treemap_cache.invalidate();
        self.space_lens_cache.invalidate();
        #[cfg(feature = "rune-ui")]
        self.sync_active_disk_tree_widget();
        true
    }

    /// Returns cached Treemap 3.0 nested rectangles for the active directory.
    pub fn disk_treemap_v3_rects(&self, width: f32, height: f32) -> Arc<[NestedTreemapRect]> {
        let Some(active) = self.active_disk_node() else {
            return Arc::from([]);
        };
        let (rects, _, _) = self.treemap_cache.cached_v3_render_data(
            active,
            width,
            height,
            self.disk_size_basis,
            None,
            self.disk_color_mode,
            true,
            false,
            self.disk_reflink_overlay_enabled,
            None,
            |flat, _| vec![[0.5, 0.5, 0.5, 1.0]; flat.len()],
        );
        rects
    }

    /// Returns cached 3–5 ring [`SunburstArc`] slices for the active Space Lens directory.
    pub fn cached_sunburst_arcs(&self) -> Arc<Vec<SunburstArc>> {
        let Some(active) = self.active_disk_node() else {
            return Arc::new(Vec::new());
        };
        let active_bytes = self.disk_size_basis.node_bytes(active);
        let key: SunburstCacheKey = (
            active.path.clone(),
            active.children.len(),
            active_bytes,
            self.disk_size_basis,
            self.disk_tree_version,
        );
        let mut guard = self
            .space_lens_cache
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.sunburst_key.as_ref() == Some(&key) {
            return Arc::clone(&guard.sunburst_arcs);
        }
        let arcs = Arc::new(compute_sunburst_arcs(active, self.disk_size_basis, 4, 1.5));
        guard.sunburst_key = Some(key);
        guard.sunburst_arcs = Arc::clone(&arcs);
        arcs
    }

    /// Returns either `allocated` or `apparent` bytes according to [`Self::disk_size_basis`].
    #[must_use]
    pub const fn disk_size_basis_bytes(&self, allocated: u64, apparent: u64) -> u64 {
        match self.disk_size_basis {
            DiskSizeBasis::Allocated => allocated,
            DiskSizeBasis::Apparent => apparent,
        }
    }

    /// Returns cached global flat files & extension breakdown, preferring
    /// `DiskTreeScanExtras.precompacted_*` when present and falling back to [`DiskTreeNode`].
    pub fn cached_flat_file_index_and_extensions(
        &self,
    ) -> (Arc<Vec<FlatFileEntry>>, Arc<Vec<ExtensionBreakdownEntry>>) {
        let Some(root) = self.disk_tree.as_ref() else {
            return (Arc::new(Vec::new()), Arc::new(Vec::new()));
        };
        let extras = self.disk_tree_extras.as_deref();
        let has_precompacted = extras.is_some_and(|ex| {
            !ex.precompacted_allocated_flat.is_empty()
                || !ex.precompacted_apparent_flat.is_empty()
                || !ex.precompacted_extensions.is_empty()
                || !ex.precompacted_apparent_extensions.is_empty()
        });
        let key: FlatIndexCacheKey = (
            root.path.clone(),
            self.disk_size_basis.node_bytes(root),
            self.disk_size_basis,
            self.disk_tree_version,
            has_precompacted,
        );
        let mut guard = self
            .space_lens_cache
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.flat_key.as_ref() == Some(&key) {
            return (Arc::clone(&guard.flat_files), Arc::clone(&guard.extensions));
        }

        let (flat, exts) = if let Some(ex) = extras
            && has_precompacted
        {
            let (pre_flat, pre_exts) = match self.disk_size_basis {
                DiskSizeBasis::Allocated => {
                    (&ex.precompacted_allocated_flat, &ex.precompacted_extensions)
                }
                DiskSizeBasis::Apparent => (
                    &ex.precompacted_apparent_flat,
                    &ex.precompacted_apparent_extensions,
                ),
            };
            if !pre_flat.is_empty() && !pre_exts.is_empty() {
                (pre_flat.clone(), pre_exts.clone())
            } else if !pre_flat.is_empty() {
                let (_, fallback_exts) = build_flat_file_index(root, self.disk_size_basis, 1000);
                (pre_flat.clone(), fallback_exts)
            } else if !pre_exts.is_empty() {
                let (fallback_flat, _) = build_flat_file_index(root, self.disk_size_basis, 1000);
                (fallback_flat, pre_exts.clone())
            } else {
                build_flat_file_index(root, self.disk_size_basis, 1000)
            }
        } else {
            build_flat_file_index(root, self.disk_size_basis, 1000)
        };
        let flat_arc = Arc::new(flat);
        let ext_arc = Arc::new(exts);
        guard.flat_key = Some(key);
        guard.flat_files = Arc::clone(&flat_arc);
        guard.extensions = Arc::clone(&ext_arc);
        (flat_arc, ext_arc)
    }

    /// Returns cached Year×Month Age Matrix and MIME histogram, preferring
    /// `DiskTreeScanExtras.precompacted_*` when `Allocated` and non-empty.
    pub fn cached_age_matrix_and_mime(
        &self,
    ) -> (Arc<Vec<AgeMatrixCell>>, Arc<Vec<MimeHistogramEntry>>) {
        let Some(root) = self.disk_tree.as_ref() else {
            return (Arc::new(Vec::new()), Arc::new(Vec::new()));
        };
        let extras = self.disk_tree_extras.as_deref();
        let has_precompacted = self.disk_size_basis == DiskSizeBasis::Allocated
            && extras.is_some_and(|ex| {
                !ex.precompacted_age_matrix.is_empty() && !ex.precompacted_mime_histogram.is_empty()
            });
        let key: AgeMimeCacheKey = (
            root.path.clone(),
            self.disk_size_basis.node_bytes(root),
            self.disk_size_basis,
            self.disk_tree_version,
            has_precompacted,
        );
        let mut guard = self
            .space_lens_cache
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.age_mime_key.as_ref() == Some(&key) {
            return (
                Arc::clone(&guard.age_matrix),
                Arc::clone(&guard.mime_histogram),
            );
        }

        let (age, mime) = if let Some(ex) = extras
            && has_precompacted
        {
            (
                ex.precompacted_age_matrix.clone(),
                ex.precompacted_mime_histogram.clone(),
            )
        } else {
            build_age_matrix_and_mime_histogram(root, self.disk_size_basis)
        };
        let age_arc = Arc::new(age);
        let mime_arc = Arc::new(mime);
        guard.age_mime_key = Some(key);
        guard.age_matrix = Arc::clone(&age_arc);
        guard.mime_histogram = Arc::clone(&mime_arc);
        (age_arc, mime_arc)
    }

    fn sorted_children_cache_key(&self, active: &DiskTreeNode) -> SortedChildrenCacheKey {
        (
            active.path.clone(),
            active.children.len(),
            self.disk_size_basis.node_bytes(active),
            self.disk_size_basis,
            self.disk_sort_by,
            self.disk_sort_desc,
            self.disk_selected_ext_filter.clone(),
            self.disk_selected_age_ym,
            self.disk_selected_mime_group.clone(),
            self.disk_tree_version,
        )
    }

    /// Returns cached sorted child indices for the active Space Lens directory (O(1) on steady frames).
    pub fn cached_sorted_active_child_indices(&self) -> Arc<Vec<usize>> {
        let Some(active) = self.active_disk_node() else {
            return Arc::new(Vec::new());
        };
        let key = self.sorted_children_cache_key(active);
        let mut guard = self
            .space_lens_cache
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.children_key.as_ref() == Some(&key) {
            return Arc::clone(&guard.sorted_children);
        }
        let basis = self.disk_size_basis;
        let mut indices: Vec<usize> = (0..active.children.len())
            .filter(|&i| {
                let child = &active.children[i];
                if let Some(ext_f) = &self.disk_selected_ext_filter {
                    let ext = child
                        .path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| "(no ext)".to_string());
                    if !child.is_dir && &ext != ext_f {
                        return false;
                    }
                }
                if let Some((y, m)) = self.disk_selected_age_ym {
                    if let Some(dt) = child.modified_at {
                        if !child.is_dir && (dt.year() != y || dt.month() as u8 != m) {
                            return false;
                        }
                    } else if !child.is_dir {
                        return false;
                    }
                }
                if let Some(mime_f) = &self.disk_selected_mime_group
                    && !child.is_dir
                {
                    let cat = classify_file_visual_category(&child.path);
                    let mime_group = space_lens_mime_group_for_path(&child.path, cat);
                    let cat_label = format!("{cat:?}");
                    if !mime_group.eq_ignore_ascii_case(mime_f)
                        && !cat_label.eq_ignore_ascii_case(mime_f)
                    {
                        return false;
                    }
                }
                true
            })
            .collect();

        indices.sort_by(|&a, &b| {
            let ca = &active.children[a];
            let cb = &active.children[b];
            let ord = match self.disk_sort_by {
                DiskSortBy::Size => basis
                    .node_bytes(ca)
                    .cmp(&basis.node_bytes(cb))
                    .then_with(|| ca.name.cmp(&cb.name)),
                DiskSortBy::Name => ca
                    .name
                    .to_ascii_lowercase()
                    .cmp(&cb.name.to_ascii_lowercase()),
                DiskSortBy::Items => (ca.file_count + ca.dir_count)
                    .cmp(&(cb.file_count + cb.dir_count))
                    .then_with(|| basis.node_bytes(ca).cmp(&basis.node_bytes(cb))),
                DiskSortBy::Modified => ca
                    .modified_at
                    .cmp(&cb.modified_at)
                    .then_with(|| basis.node_bytes(ca).cmp(&basis.node_bytes(cb))),
            };
            if self.disk_sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        let arc = Arc::new(indices);
        guard.children_key = Some(key);
        guard.sorted_children = Arc::clone(&arc);
        arc
    }

    /// Returns memoized child indices to display below the treemap (`"Other"` filtered when expanded).
    pub fn cached_active_treemap_display_indices(
        &self,
        treemap_w: f32,
        treemap_h: f32,
    ) -> Arc<Vec<usize>> {
        let sorted_indices = self.cached_sorted_active_child_indices();
        if !self.disk_treemap_other_expanded {
            return sorted_indices;
        }
        let Some(active) = self.active_disk_node() else {
            return sorted_indices;
        };
        let qw = quantize_treemap_dim(treemap_w);
        let qh = quantize_treemap_dim(treemap_h);
        let cap = dynamic_treemap_tile_cap(qw as f32, qh as f32);
        if cap == 0 {
            return sorted_indices;
        }
        let key = (self.sorted_children_cache_key(active), cap);
        let mut guard = self
            .space_lens_cache
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.other_display_key.as_ref() == Some(&key) {
            return Arc::clone(&guard.other_display_indices);
        }
        let mut non_zero_by_size: Vec<usize> = (0..active.children.len())
            .filter(|&i| self.disk_size_basis.node_bytes(&active.children[i]) > 0)
            .collect();
        let display_arc = if non_zero_by_size.len() > cap {
            non_zero_by_size.sort_by(|&a, &b| {
                let ca = &active.children[a];
                let cb = &active.children[b];
                self.disk_size_basis
                    .node_bytes(cb)
                    .cmp(&self.disk_size_basis.node_bytes(ca))
                    .then_with(|| ca.name.cmp(&cb.name))
            });
            let keep = if cap >= 2 { cap - 1 } else { cap };
            let mut shown_in_treemap = vec![false; active.children.len()];
            for &idx in non_zero_by_size.iter().take(keep) {
                shown_in_treemap[idx] = true;
            }
            Arc::new(
                sorted_indices
                    .iter()
                    .copied()
                    .filter(|&idx| !shown_in_treemap[idx])
                    .collect(),
            )
        } else {
            Arc::clone(&sorted_indices)
        };
        guard.other_display_key = Some(key);
        guard.other_display_indices = Arc::clone(&display_arc);
        display_arc
    }

    /// Returns `true` when a staged Collector Basket item is a cloud-only dataless placeholder.
    pub fn is_basket_item_cloud_placeholder(&self, item: &BasketItem) -> bool {
        self.disk_tree_extras
            .as_ref()
            .and_then(|ex| ex.provenance_by_path.get(&item.path))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER))
            || (!item.is_dir
                && item.size_bytes == 0
                && broomie_core::platform::detect_cloud_provider_for_path(&item.path).is_some())
    }

    /// Returns provenance flags for `path` from [`Self::disk_tree_extras`] (plus sparse heuristic,
    /// excluding cloud-only placeholders).
    pub fn disk_node_provenance(&self, node: &DiskTreeNode) -> NodeProvenanceFlags {
        let mut flags = self
            .disk_tree_extras
            .as_ref()
            .and_then(|ex| ex.provenance_by_path.get(&node.path).copied())
            .unwrap_or(NodeProvenanceFlags::NONE);
        if !node.is_dir
            && !flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER)
            && node.size_bytes > 0
            && node.apparent_bytes > node.size_bytes.saturating_mul(3) / 2
        {
            flags.insert(NodeProvenanceFlags::SPARSE_FILE);
        }
        flags
    }

    /// Builds OmniDiskSweeper-style columns along [`Self::disk_breadcrumb`]: each entry is `(column_node, selected_child_path)`.
    pub fn miller_columns(&self) -> Vec<(&DiskTreeNode, Option<PathBuf>)> {
        let Some(root) = self.disk_tree.as_deref() else {
            return Vec::new();
        };
        let mut cols = Vec::with_capacity(self.disk_breadcrumb.len() + 1);
        let mut cur = root;
        for seg in &self.disk_breadcrumb {
            if let Some(next) = cur.children.iter().find(|c| &c.name == seg) {
                cols.push((cur, Some(next.path.clone())));
                cur = next;
            } else {
                break;
            }
        }
        let leaf_sel = self
            .disk_selected_path
            .clone()
            .filter(|p| cur.children.iter().any(|c| &c.path == p))
            .or_else(|| cur.children.first().map(|c| c.path.clone()));
        cols.push((cur, leaf_sel));
        cols
    }

    /// Moves Miller column row selection by `delta` (`-1` up, `+1` down) within the active column.
    pub fn miller_move_row(&mut self, delta: i32) {
        let Some(active) = self.active_disk_node() else {
            return;
        };
        if active.children.is_empty() {
            return;
        }
        let cur_idx = self
            .disk_selected_path
            .as_ref()
            .and_then(|p| active.children.iter().position(|c| &c.path == p))
            .unwrap_or(0);
        let next_idx = if delta < 0 {
            cur_idx.saturating_sub(delta.unsigned_abs() as usize)
        } else {
            (cur_idx + delta as usize).min(active.children.len().saturating_sub(1))
        };
        if let Some(child) = active.children.get(next_idx) {
            let p = child.path.clone();
            self.disk_selected_path = Some(p.clone());
            self.treemap_hovered_path = Some(p);
        }
    }

    /// Moves Miller column navigation left (`delta < 0`, up one dir) or right (`delta > 0`, into selected dir).
    pub fn miller_move_column(&mut self, delta: i32) {
        if delta < 0 {
            if !self.disk_breadcrumb.is_empty() {
                let depth = self.disk_breadcrumb.len().saturating_sub(1);
                self.navigate_disk_breadcrumb(depth);
            }
            return;
        }
        let Some(active) = self.active_disk_node() else {
            return;
        };
        let target = self
            .disk_selected_path
            .as_ref()
            .and_then(|p| active.children.iter().find(|c| &c.path == p && c.is_dir))
            .or_else(|| active.children.iter().find(|c| c.is_dir))
            .map(|c| c.path.clone());
        if let Some(dir_path) = target {
            self.drill_into_disk_path(&dir_path);
        }
    }

    /// Explicitly applies a Media Dupes 2.0 `"Select Similars"` rule (never invoked automatically).
    pub fn select_media_similars(&mut self, strategy: SmartSelectStrategy) {
        self.media_smart_strategy = strategy;
        let Some(report) = &self.media_duplicates else {
            return;
        };
        let chosen = select_media_similars(
            &report.groups,
            strategy,
            Some(&self.config.media_selection_learning.path_priority),
        );
        self.selected_media_paths = chosen.into_iter().collect();
        self.prune_media_selection();
        let lang = self.active_lang();
        self.status_message = broomie_i18n::tr_plural_fmt(
            lang,
            "gui_p.media_selected_similars",
            self.selected_media_paths.len(),
            &[],
        );
    }

    /// Explicitly selects every non-recommended-keep item in [`Self::media_duplicates`].
    pub fn select_all_media_non_keep(&mut self) {
        let Some(report) = &self.media_duplicates else {
            return;
        };
        let mut next = BTreeSet::new();
        for group in &report.groups {
            for item in &group.items {
                if !item.is_recommended_keep {
                    next.insert(item.path.clone());
                }
            }
        }
        self.selected_media_paths = next;
        self.prune_media_selection();
        let lang = self.active_lang();
        self.status_message = broomie_i18n::tr_plural_fmt(
            lang,
            "gui_p.media_selected_non_keep",
            self.selected_media_paths.len(),
            &[],
        );
    }

    /// Tracks manual user overrides in Media Dupes 2.0 and suggests a learned strategy after `>= 3` overrides.
    pub fn record_media_manual_override(&mut self, path: &Path) {
        self.media_manual_override_count = self.media_manual_override_count.saturating_add(1);
        let key = path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manual".to_string());
        let entry = self
            .config
            .media_selection_learning
            .override_counts
            .entry(key)
            .or_insert(0);
        *entry = entry.saturating_add(1);
        self.settings_draft.media_selection_learning = self.config.media_selection_learning.clone();
        if self.media_manual_override_count >= 3 && self.media_learning_prompt_strategy.is_none() {
            let dominant_folder_repeats = self
                .config
                .media_selection_learning
                .override_counts
                .values()
                .copied()
                .max()
                .unwrap_or(0)
                >= 2;
            let suggested = if dominant_folder_repeats {
                SmartSelectStrategy::PathPriority
            } else {
                self.media_smart_strategy
            };
            self.media_learning_prompt_strategy = Some(suggested);
        }
    }

    /// Accepts or dismisses the adaptive Media Dupes learning prompt.
    pub fn apply_media_learning_preference(&mut self, accept: bool) {
        if accept && let Some(strategy) = self.media_learning_prompt_strategy.take() {
            let mut sorted_folders: Vec<(String, u32)> = self
                .config
                .media_selection_learning
                .override_counts
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            sorted_folders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            for (folder, _) in sorted_folders {
                if !self
                    .config
                    .media_selection_learning
                    .path_priority
                    .contains(&folder)
                {
                    self.config
                        .media_selection_learning
                        .path_priority
                        .push(folder);
                }
            }
            self.config.media_selection_learning.preferred_strategy =
                Some(smart_select_strategy_key(strategy).to_string());
            self.settings_draft.media_selection_learning =
                self.config.media_selection_learning.clone();
            self.media_smart_strategy = strategy;
            self.media_manual_override_count = 0;
        } else {
            self.media_learning_prompt_strategy = None;
            self.media_manual_override_count = 0;
        }
    }

    /// Returns `true` strictly for irreversible flush actions (`Permanent`, `Shred`, `EmptyTrash`),
    /// AND any non-DryRun container volume prune (`is_volume_prune_item`) even if mode was `Trash`.
    pub fn is_irreversible_confirm_action(action: &GuiConfirmAction) -> bool {
        match action {
            GuiConfirmAction::EmptyTrash => true,
            GuiConfirmAction::CleanItems { items, mode, .. } => {
                matches!(mode, DeletionMode::Permanent | DeletionMode::Shred)
                    || (*mode != DeletionMode::DryRun
                        && items
                            .iter()
                            .any(broomie_core::cleaners::clean_item_is_volume_prune))
            }
            GuiConfirmAction::CleanGitWorktrees { mode, .. }
            | GuiConfirmAction::CleanMediaDuplicates { mode, .. }
            | GuiConfirmAction::CleanExactDuplicates { mode, .. }
            | GuiConfirmAction::CleanHygiene { mode, .. }
            | GuiConfirmAction::CleanBrokenFiles { mode, .. }
            | GuiConfirmAction::CleanOrphans { mode, .. }
            | GuiConfirmAction::CleanExternalVolume { mode, .. }
            | GuiConfirmAction::UninstallApp { mode, .. }
            | GuiConfirmAction::CleanCollectorBasket { mode, .. }
            | GuiConfirmAction::CleanLargeFiles { mode, .. } => {
                matches!(mode, DeletionMode::Permanent | DeletionMode::Shred)
            }
            _ => false,
        }
    }

    /// Stages an irreversible action into the 5-second safety countdown undo bar.
    ///
    /// Returns `false` and keeps any already-active countdown intact so earlier destructive
    /// operations cannot be silently dropped or overwritten before expiry.
    pub fn stage_irreversible_countdown(
        &mut self,
        label: String,
        action: GuiConfirmAction,
        allow_nested_project_markers: bool,
        now_ms: u64,
    ) -> bool {
        if self.pending_irreversible_countdown.is_some() {
            self.status_message = tr(self.active_lang(), "countdown.already_active").to_string();
            return false;
        }
        let (mode, item_count, total_bytes) = match &action {
            GuiConfirmAction::EmptyTrash => (DeletionMode::Permanent, 1, 0),
            GuiConfirmAction::CleanItems { items, mode, .. }
            | GuiConfirmAction::CleanGitWorktrees { items, mode, .. }
            | GuiConfirmAction::CleanMediaDuplicates { items, mode }
            | GuiConfirmAction::CleanExactDuplicates { items, mode }
            | GuiConfirmAction::CleanHygiene { items, mode }
            | GuiConfirmAction::CleanBrokenFiles { items, mode }
            | GuiConfirmAction::CleanOrphans { items, mode }
            | GuiConfirmAction::CleanExternalVolume { items, mode } => {
                let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                (*mode, items.len(), bytes)
            }
            GuiConfirmAction::CleanCollectorBasket { items, mode }
            | GuiConfirmAction::CleanLargeFiles { items, mode } => {
                let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                (*mode, items.len(), bytes)
            }
            GuiConfirmAction::UninstallApp { mode, .. } => (*mode, 1, 0),
            _ => (DeletionMode::Permanent, 1, 0),
        };
        let next_id = self
            .pending_irreversible_countdown
            .as_ref()
            .map_or(1, |p| p.id.saturating_add(1));
        self.pending_irreversible_countdown = Some(Box::new(PendingIrreversibleCountdown {
            id: next_id,
            label,
            mode,
            item_count,
            total_bytes,
            action,
            allow_nested_project_markers,
            started_at_ms: now_ms,
            duration_ms: IRREVERSIBLE_COUNTDOWN_DURATION_MS,
            remaining_ms: IRREVERSIBLE_COUNTDOWN_DURATION_MS,
        }));
        true
    }

    /// Advances [`Self::pending_irreversible_countdown`]; returns `Some((action, allow_nested))` when expired.
    pub fn tick_irreversible_countdown(&mut self, now_ms: u64) -> Option<(GuiConfirmAction, bool)> {
        let countdown = self.pending_irreversible_countdown.as_mut()?;
        let elapsed = now_ms.saturating_sub(countdown.started_at_ms);
        if elapsed >= countdown.duration_ms {
            let done = self.pending_irreversible_countdown.take()?;
            return Some((done.action, done.allow_nested_project_markers));
        }
        countdown.remaining_ms = countdown.duration_ms.saturating_sub(elapsed);
        None
    }

    /// Cancels [`Self::pending_irreversible_countdown`] cleanly with zero bytes deleted.
    pub fn cancel_irreversible_countdown(&mut self) -> bool {
        if self.pending_irreversible_countdown.take().is_some() {
            self.status_message = tr(self.active_lang(), "countdown.cancelled").to_string();
            true
        } else {
            false
        }
    }

    /// Immediately removes cleaned paths from [`Self::disk_tree`] and recomputes parent totals
    /// so Space Lens cards reflect deletions before the background rescan returns.
    pub(crate) fn prune_cleaned_disk_tree_paths(&mut self, pruned_paths: &BTreeSet<PathBuf>) {
        if pruned_paths.is_empty() {
            return;
        }
        if let Some(root_arc) = self.disk_tree.as_mut() {
            let root_path = root_arc.path.clone();
            if pruned_paths.contains(&root_path) {
                self.disk_tree = None;
                self.disk_breadcrumb.clear();
                self.disk_session_cache.retain(|e| e.root != root_path);
            } else if pruned_paths.iter().any(|p| path_starts_with(p, &root_path)) {
                // Temporarily release the duplicate cache Arc ref when shared so `Arc::make_mut`
                // mutates in place instead of deep-cloning the full `DiskTreeNode` tree.
                let cache_idx = self
                    .disk_session_cache
                    .iter()
                    .position(|e| e.root == root_path && Arc::ptr_eq(&e.tree, root_arc));
                if let Some(idx) = cache_idx {
                    self.disk_session_cache[idx].tree = empty_disk_tree_placeholder();
                }
                let root = Arc::make_mut(root_arc);
                prune_disk_tree_node_recursive(root, pruned_paths);
                self.disk_breadcrumb = valid_breadcrumb_prefix(root, &self.disk_breadcrumb);
                if let Some(idx) = cache_idx {
                    self.disk_session_cache[idx].tree = Arc::clone(root_arc);
                } else if let Some(entry) = self
                    .disk_session_cache
                    .iter_mut()
                    .find(|e| e.root == root_path)
                {
                    entry.tree = Arc::clone(root_arc);
                }
            }
        }
        self.treemap_hovered_path = None;
        self.disk_selected_path = None;
        self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
        self.treemap_cache.invalidate();
        self.space_lens_cache.invalidate();
        #[cfg(feature = "rune-ui")]
        self.sync_active_disk_tree_widget();
    }
}

fn empty_disk_tree_placeholder() -> Arc<DiskTreeNode> {
    Arc::new(DiskTreeNode {
        name: String::new(),
        path: PathBuf::new(),
        size_bytes: 0,
        apparent_bytes: 0,
        file_count: 0,
        dir_count: 0,
        is_dir: false,
        modified_at: None,
        children: Vec::new(),
    })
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
            && (child.path == subtree.path || path_starts_with(&subtree.path, &child.path))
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

/// Strictly read-only, zero-write inline Quick Look preview metadata for Space Lens,
/// Large & Old Files, and Media Dupes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickLookState {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub is_cloud_placeholder: bool,
    pub is_remote_readonly: bool,
    pub size_bytes: u64,
    pub apparent_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub dimensions: Option<(u32, u32)>,
    pub exif_summary: Option<String>,
    pub text_excerpt: Option<String>,
    pub has_image_preview: bool,
}

const MAX_QUICK_LOOK_TEXT_BYTES: usize = 2048;
const MAX_QUICK_LOOK_EXIF_READ_BYTES: usize = 256 * 1024;

fn is_image_extension_for_quick_look(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff"
            )
        })
}

fn find_disk_tree_node_by_path<'a>(
    node: &'a DiskTreeNode,
    target: &Path,
) -> Option<&'a DiskTreeNode> {
    if node.path == target {
        return Some(node);
    }
    for child in &node.children {
        if let Some(found) = find_disk_tree_node_by_path(child, target) {
            return Some(found);
        }
    }
    None
}

/// Inspects `path` strictly read-only without mutating metadata or hydrating cloud placeholders.
pub fn inspect_quick_look_readonly(
    path: &Path,
    node_meta: Option<(&DiskTreeNode, bool)>,
    large_entry: Option<&LargeFileEntry>,
    media_item: Option<&MediaItem>,
    quality: Option<&MediaQualityMetrics>,
) -> QuickLookState {
    use std::io::Read;

    let name = node_meta
        .map(|(n, _)| n.name.clone())
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| path.display().to_string());
    if let Some((node, true)) = node_meta {
        return QuickLookState {
            path: path.to_path_buf(),
            name,
            is_dir: node.is_dir,
            is_cloud_placeholder: false,
            is_remote_readonly: true,
            size_bytes: node.size_bytes,
            apparent_bytes: node.apparent_bytes,
            modified_at: node.modified_at,
            dimensions: None,
            exif_summary: None,
            text_excerpt: None,
            has_image_preview: false,
        };
    }

    let fs_meta = std::fs::symlink_metadata(path).ok();
    let is_cloud_placeholder = large_entry.is_some_and(|e| e.is_cloud_placeholder)
        || fs_meta
            .as_ref()
            .is_some_and(broomie_core::platform::is_cloud_placeholder_metadata);
    let is_dir = node_meta
        .map(|(n, _)| n.is_dir)
        .unwrap_or_else(|| fs_meta.as_ref().is_some_and(|m| m.is_dir()));
    let size_bytes = node_meta
        .map(|(n, _)| n.size_bytes)
        .or_else(|| large_entry.map(|e| e.size_bytes))
        .or_else(|| media_item.map(|m| m.size_bytes))
        .or_else(|| fs_meta.as_ref().map(|m| m.len()))
        .unwrap_or(0);
    let apparent_bytes = node_meta
        .map(|(n, _)| n.apparent_bytes)
        .unwrap_or(size_bytes);
    let modified_at = node_meta
        .and_then(|(n, _)| n.modified_at)
        .or_else(|| large_entry.map(|e| e.modified_at))
        .or_else(|| {
            fs_meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .map(DateTime::<Utc>::from)
        });

    let mut dimensions = media_item.and_then(|m| match (m.width, m.height) {
        (Some(w), Some(h)) => Some((w, h)),
        _ => None,
    });
    let mut exif_parts = Vec::new();
    if let Some(exif_ts) = media_item.and_then(|m| m.exif_taken_at) {
        exif_parts.push(format!("EXIF: {}", exif_ts.format("%Y-%m-%d %H:%M:%S UTC")));
    }
    if let Some(q) = quality {
        exif_parts.push(format!("Sharpness: {:.1}", q.sharpness_variance));
        if q.is_blurry {
            exif_parts.push("Blurry".to_string());
        }
        if q.is_overexposed {
            exif_parts.push("Overexposed".to_string());
        }
        if q.is_underexposed {
            exif_parts.push("Underexposed".to_string());
        }
    }

    let mut text_excerpt = None;
    let is_image = is_image_extension_for_quick_look(path);
    if !is_dir
        && !is_cloud_placeholder
        && fs_meta.as_ref().is_some_and(|m| m.file_type().is_file())
        && let Ok(file) = std::fs::File::open(path)
    {
        if is_image {
            let mut head = Vec::new();
            if file
                .take(MAX_QUICK_LOOK_EXIF_READ_BYTES as u64)
                .read_to_end(&mut head)
                .is_ok()
                && !head.is_empty()
            {
                if dimensions.is_none() {
                    dimensions = read_jpeg_sof_dimensions(&head);
                }
                if media_item.and_then(|m| m.exif_taken_at).is_none()
                    && let Some(ts) = parse_exif_taken_at(&head)
                {
                    exif_parts.push(format!("EXIF: {}", ts.format("%Y-%m-%d %H:%M:%S UTC")));
                }
            }
            if quality.is_none()
                && let Some(q) = analyze_image_quality_from_path(path)
            {
                exif_parts.push(format!("Sharpness: {:.1}", q.sharpness_variance));
                if q.is_blurry {
                    exif_parts.push("Blurry".to_string());
                }
                if q.is_overexposed {
                    exif_parts.push("Overexposed".to_string());
                }
                if q.is_underexposed {
                    exif_parts.push("Underexposed".to_string());
                }
            }
        } else {
            let mut head = Vec::new();
            if file
                .take(MAX_QUICK_LOOK_TEXT_BYTES as u64)
                .read_to_end(&mut head)
                .is_ok()
                && !head.is_empty()
                && !head.contains(&0)
            {
                let snippet = String::from_utf8_lossy(&head).trim_end().to_string();
                if !snippet.is_empty() {
                    text_excerpt = Some(snippet);
                }
            }
        }
    }

    let exif_summary = (!exif_parts.is_empty()).then(|| exif_parts.join(" · "));

    QuickLookState {
        path: path.to_path_buf(),
        name,
        is_dir,
        is_cloud_placeholder,
        is_remote_readonly: false,
        size_bytes,
        apparent_bytes,
        modified_at,
        dimensions,
        exif_summary,
        text_excerpt,
        has_image_preview: is_image && !is_cloud_placeholder,
    }
}

impl GuiState {
    /// Updates [`Self::space_lens_query`] and filters the active [`Self::disk_tree`] live
    /// without triggering a disk rescan.
    pub fn set_space_lens_query(&mut self, query: String) {
        if self.space_lens_query == query {
            return;
        }
        self.space_lens_query = query;
        self.refresh_space_lens_filter();
    }

    /// Recomputes [`Self::space_lens_filtered_tree`] from [`Self::disk_tree`] and [`Self::space_lens_query`].
    pub fn refresh_space_lens_filter(&mut self) {
        let trimmed = self.space_lens_query.trim();
        if trimmed.is_empty() {
            self.space_lens_query_error = None;
            self.space_lens_filtered_tree = None;
            self.space_lens_query_matches = None;
            self.disk_children_page = 0;
            self.treemap_cache.invalidate();
            self.space_lens_cache.invalidate();
            #[cfg(feature = "rune-ui")]
            self.sync_active_disk_tree_widget();
            return;
        }
        match SpaceQuery::parse(trimmed) {
            Ok(parsed) => {
                self.space_lens_query_error = None;
                if let Some(root) = self.disk_tree.as_deref() {
                    let filtered =
                        filter_disk_tree(root, &parsed, Utc::now(), self.disk_size_basis)
                            .unwrap_or_else(|| DiskTreeNode {
                                name: root.name.clone(),
                                path: root.path.clone(),
                                size_bytes: 0,
                                apparent_bytes: 0,
                                file_count: 0,
                                dir_count: 0,
                                is_dir: true,
                                modified_at: root.modified_at,
                                children: Vec::new(),
                            });
                    let stats = summarize_filtered_disk_tree(&filtered, self.disk_size_basis);
                    self.space_lens_query_matches =
                        Some((stats.matching_files, stats.matching_bytes));
                    self.space_lens_filtered_tree = Some(Arc::new(filtered));
                } else {
                    self.space_lens_filtered_tree = None;
                    self.space_lens_query_matches = None;
                }
            }
            Err(err) => {
                self.space_lens_query_error = Some(err.to_string());
                self.space_lens_filtered_tree = None;
                self.space_lens_query_matches = None;
            }
        }
        self.disk_children_page = 0;
        self.treemap_cache.invalidate();
        self.space_lens_cache.invalidate();
        #[cfg(feature = "rune-ui")]
        self.sync_active_disk_tree_widget();
    }

    /// Opens the strictly read-only inline Quick Look preview for `path`.
    pub fn open_quick_look_for_path(&mut self, path: &Path) {
        let node_meta = self
            .disk_tree
            .as_deref()
            .and_then(|root| find_disk_tree_node_by_path(root, path))
            .map(|node| (node, self.disk_is_remote_readonly));
        let large_entry = self.large_files.iter().find(|e| e.path == path);
        let media_item = self.media_duplicates.as_ref().and_then(|rep| {
            rep.groups
                .iter()
                .flat_map(|g| g.items.iter())
                .find(|m| m.path == path)
        });
        let quality = self.media_quality_by_path.get(path);
        let state = inspect_quick_look_readonly(path, node_meta, large_entry, media_item, quality);
        #[cfg(feature = "rune-ui")]
        if state.has_image_preview {
            self.widgets.sync_quick_look_image_from_path(path);
        } else {
            self.widgets.clear_quick_look_pixels();
        }
        self.quick_look_gen = self.quick_look_gen.wrapping_add(1);
        self.quick_look = Some(state);
    }

    /// Opens Quick Look immediately using ONLY already-in-memory metadata & cached thumbnails
    /// (zero disk I/O and zero image decoding on the UI thread). Returns `(generation, needs_bg_io)`.
    pub fn open_quick_look_immediate(&mut self, path: &Path) -> (u64, QuickLookBgRequest) {
        self.quick_look_gen = self.quick_look_gen.wrapping_add(1);
        let gen_id = self.quick_look_gen;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| path.display().to_string());
        let node_meta = self
            .disk_tree
            .as_deref()
            .and_then(|root| find_disk_tree_node_by_path(root, path));
        let large_entry = self.large_files.iter().find(|e| e.path == path);
        let media_item = self.media_duplicates.as_ref().and_then(|rep| {
            rep.groups
                .iter()
                .flat_map(|g| g.items.iter())
                .find(|m| m.path == path)
        });
        let quality = self.media_quality_by_path.get(path);
        let is_remote = node_meta.is_some() && self.disk_is_remote_readonly;
        let is_cloud_placeholder = large_entry.is_some_and(|e| e.is_cloud_placeholder);
        let is_dir = node_meta.is_some_and(|n| n.is_dir);
        let size_bytes = node_meta
            .map(|n| n.size_bytes)
            .or_else(|| large_entry.map(|e| e.size_bytes))
            .or_else(|| media_item.map(|m| m.size_bytes))
            .unwrap_or(0);
        let apparent_bytes = node_meta.map(|n| n.apparent_bytes).unwrap_or(size_bytes);
        let modified_at = node_meta
            .and_then(|n| n.modified_at)
            .or_else(|| large_entry.map(|e| e.modified_at));
        let dimensions = media_item.and_then(|m| match (m.width, m.height) {
            (Some(w), Some(h)) => Some((w, h)),
            _ => None,
        });
        let mut exif_parts = Vec::new();
        if let Some(exif_ts) = media_item.and_then(|m| m.exif_taken_at) {
            exif_parts.push(format!("EXIF: {}", exif_ts.format("%Y-%m-%d %H:%M:%S UTC")));
        }
        if let Some(q) = quality {
            exif_parts.push(format!("Sharpness: {:.1}", q.sharpness_variance));
            if q.is_blurry {
                exif_parts.push("Blurry".to_string());
            }
            if q.is_overexposed {
                exif_parts.push("Overexposed".to_string());
            }
            if q.is_underexposed {
                exif_parts.push("Underexposed".to_string());
            }
        }
        let is_image = is_image_extension_for_quick_look(path);
        let has_image_preview = is_image && !is_cloud_placeholder && !is_remote;

        #[cfg(feature = "rune-ui")]
        let has_cached_pixels = if has_image_preview {
            if let Some(cached_thumb) = self.widgets.media_thumbnail_pixels.get(path) {
                self.widgets.quick_look_pixels = Some((path.to_path_buf(), cached_thumb.clone()));
                true
            } else {
                self.widgets.clear_quick_look_pixels();
                false
            }
        } else {
            self.widgets.clear_quick_look_pixels();
            false
        };
        #[cfg(not(feature = "rune-ui"))]
        let has_cached_pixels = false;

        let exif_summary = (!exif_parts.is_empty()).then(|| exif_parts.join(" · "));
        self.quick_look = Some(QuickLookState {
            path: path.to_path_buf(),
            name,
            is_dir,
            is_cloud_placeholder,
            is_remote_readonly: is_remote,
            size_bytes,
            apparent_bytes,
            modified_at,
            dimensions,
            exif_summary,
            text_excerpt: None,
            has_image_preview,
        });

        let req = QuickLookBgRequest {
            gen_id,
            path: path.to_path_buf(),
            skip: is_remote || is_cloud_placeholder || is_dir,
            is_image,
            need_decode_image: has_image_preview && !has_cached_pixels,
            existing_dimensions: dimensions,
            has_existing_exif: media_item.and_then(|m| m.exif_taken_at).is_some(),
            has_existing_quality: quality.is_some(),
        };
        (gen_id, req)
    }

    /// Applies off-thread Quick Look metadata and decoded RGBA preview if `gen_id` still matches.
    pub fn apply_quick_look_bg_result(&mut self, res: QuickLookBgResult) -> bool {
        if self.quick_look_gen != res.gen_id {
            return false;
        }
        let Some(ql) = &mut self.quick_look else {
            return false;
        };
        if ql.path != res.path {
            return false;
        }
        ql.is_dir = res.is_dir;
        if res.is_cloud_placeholder {
            ql.is_cloud_placeholder = true;
            ql.has_image_preview = false;
        }
        if ql.size_bytes == 0 && res.size_bytes > 0 {
            ql.size_bytes = res.size_bytes;
            ql.apparent_bytes = res.size_bytes;
        }
        if ql.modified_at.is_none() {
            ql.modified_at = res.modified_at;
        }
        if ql.dimensions.is_none() {
            ql.dimensions = res.dimensions;
        }
        if let Some(exif) = res.exif_summary {
            ql.exif_summary = Some(exif);
        }
        if ql.text_excerpt.is_none() {
            ql.text_excerpt = res.text_excerpt;
        }
        if let Some(q) = res.quality_metrics {
            self.media_quality_by_path.insert(res.path.clone(), q);
        }
        #[cfg(feature = "rune-ui")]
        if let Some((w, h, rgba)) = res.decoded_rgba
            && w > 0
            && h > 0
            && !rgba.is_empty()
        {
            self.widgets.quick_look_pixels = Some((res.path, rune::Pixels::from_rgba(w, h, rgba)));
        }
        true
    }

    /// Closes any active inline Quick Look preview.
    pub fn close_quick_look(&mut self) {
        self.quick_look = None;
        #[cfg(feature = "rune-ui")]
        self.widgets.clear_quick_look_pixels();
    }

    /// Resolves the focused/selected path in the active Disk sub-view (`SpaceLens`, `LargeOld`,
    /// or `Duplicates(Media)`) for Spacebar Quick Look.
    #[must_use]
    pub fn quick_look_target_for_current_view(&self) -> Option<PathBuf> {
        match self.disk_subview {
            DiskSubView::SpaceLens => self
                .disk_selected_path
                .clone()
                .or_else(|| self.treemap_hovered_path.clone())
                .or_else(|| {
                    self.active_disk_node()
                        .and_then(|n| n.children.first().map(|c| c.path.clone()))
                }),
            DiskSubView::LargeOld => self
                .large_inspect_path
                .clone()
                .or_else(|| self.selected_large_paths.iter().next().cloned())
                .or_else(|| {
                    self.filtered_large_files_with_bucket()
                        .first()
                        .map(|f| f.path.clone())
                }),
            DiskSubView::Duplicates if self.dupes_mode == DupesMode::Media => self
                .selected_media_paths
                .iter()
                .next()
                .cloned()
                .or_else(|| {
                    self.media_duplicates.as_ref().and_then(|r| {
                        r.groups
                            .iter()
                            .flat_map(|g| g.items.iter())
                            .next()
                            .map(|m| m.path.clone())
                    })
                }),
            _ => None,
        }
    }
}

/// Request payload describing off-thread read-only Quick Look inspection work.
#[derive(Debug, Clone)]
pub struct QuickLookBgRequest {
    pub gen_id: u64,
    pub path: PathBuf,
    pub skip: bool,
    pub is_image: bool,
    pub need_decode_image: bool,
    pub existing_dimensions: Option<(u32, u32)>,
    pub has_existing_exif: bool,
    pub has_existing_quality: bool,
}

/// Result produced off the UI thread by [`load_quick_look_background_details`].
#[derive(Debug)]
pub struct QuickLookBgResult {
    pub gen_id: u64,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_cloud_placeholder: bool,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub dimensions: Option<(u32, u32)>,
    pub exif_summary: Option<String>,
    pub quality_metrics: Option<MediaQualityMetrics>,
    pub text_excerpt: Option<String>,
    pub decoded_rgba: Option<(u32, u32, Vec<u8>)>,
}

/// Executes read-only disk metadata, EXIF/quality analysis, text snippet read, and bounded
/// (`<= 16 MiB`) image thumbnail decoding on a background worker thread.
pub fn load_quick_look_background_details(req: QuickLookBgRequest) -> QuickLookBgResult {
    use std::io::Read as _;
    let mut out = QuickLookBgResult {
        gen_id: req.gen_id,
        path: req.path.clone(),
        is_dir: false,
        is_cloud_placeholder: false,
        size_bytes: 0,
        modified_at: None,
        dimensions: req.existing_dimensions,
        exif_summary: None,
        quality_metrics: None,
        text_excerpt: None,
        decoded_rgba: None,
    };
    if req.skip {
        return out;
    }
    let Ok(fs_meta) = std::fs::symlink_metadata(&req.path) else {
        return out;
    };
    out.is_dir = fs_meta.is_dir();
    out.is_cloud_placeholder = broomie_core::platform::is_cloud_placeholder_metadata(&fs_meta);
    out.size_bytes = fs_meta.len();
    out.modified_at = fs_meta.modified().ok().map(DateTime::<Utc>::from);
    if out.is_dir || out.is_cloud_placeholder || !fs_meta.file_type().is_file() {
        return out;
    }

    let Ok(file) = std::fs::File::open(&req.path) else {
        return out;
    };
    if req.is_image {
        let mut exif_parts = Vec::new();
        if !req.has_existing_exif || req.existing_dimensions.is_none() {
            let mut head = Vec::new();
            if file
                .take(MAX_QUICK_LOOK_EXIF_READ_BYTES as u64)
                .read_to_end(&mut head)
                .is_ok()
                && !head.is_empty()
            {
                if out.dimensions.is_none() {
                    out.dimensions = read_jpeg_sof_dimensions(&head);
                }
                if !req.has_existing_exif
                    && let Some(ts) = parse_exif_taken_at(&head)
                {
                    exif_parts.push(format!("EXIF: {}", ts.format("%Y-%m-%d %H:%M:%S UTC")));
                }
            }
        }
        if !req.has_existing_quality
            && let Some(q) = analyze_image_quality_from_path(&req.path)
        {
            exif_parts.push(format!("Sharpness: {:.1}", q.sharpness_variance));
            if q.is_blurry {
                exif_parts.push("Blurry".to_string());
            }
            if q.is_overexposed {
                exif_parts.push("Overexposed".to_string());
            }
            if q.is_underexposed {
                exif_parts.push("Underexposed".to_string());
            }
            out.quality_metrics = Some(q);
        }
        if !exif_parts.is_empty() {
            out.exif_summary = Some(exif_parts.join(" · "));
        }
        #[cfg(feature = "rune-ui")]
        if req.need_decode_image {
            const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;
            if let Ok(img_file) = std::fs::File::open(&req.path) {
                let mut buf = Vec::new();
                if img_file
                    .take((MAX_PREVIEW_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .is_ok()
                    && buf.len() <= MAX_PREVIEW_BYTES
                    && !buf.is_empty()
                    && let Ok(img) = image::load_from_memory(&buf)
                {
                    let thumb = img.thumbnail(480, 360);
                    let rgba = thumb.to_rgba8();
                    let (w, h) = rgba.dimensions();
                    if w > 0 && h > 0 {
                        out.decoded_rgba = Some((w, h, rgba.into_raw()));
                    }
                }
            }
        }
    } else {
        let mut head = Vec::new();
        if file
            .take(MAX_QUICK_LOOK_TEXT_BYTES as u64)
            .read_to_end(&mut head)
            .is_ok()
            && !head.is_empty()
            && !head.contains(&0)
        {
            let snippet = String::from_utf8_lossy(&head).trim_end().to_string();
            if !snippet.is_empty() {
                out.text_excerpt = Some(snippet);
            }
        }
    }
    out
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
                        Some(HiddenSpaceInsightGuidance::ManualOnly { note_key })
                            if note_key.starts_with("insights.manual.")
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

    #[test]
    fn space_lens_v3_lru_session_cache_basis_toggle_and_exited_child_rehighlight() {
        let mut state = test_state(Language::En);
        for idx in 1..=5 {
            let root = PathBuf::from(format!("/vol{idx}"));
            let mut sub = mk_disk_node("sub", &format!("/vol{idx}/sub"), idx * 1000, Vec::new());
            sub.apparent_bytes = idx * 4000;
            let mut tree = mk_disk_node(
                &format!("vol{idx}"),
                &root.display().to_string(),
                idx * 1000,
                vec![sub],
            );
            tree.apparent_bytes = idx * 4000;
            state.apply_event(CoreEvent::DiskTreeReady(tree));
        }
        assert_eq!(state.disk_session_cache.len(), 4);
        assert_eq!(state.disk_session_cache[0].root, PathBuf::from("/vol5"));
        assert!(
            !state
                .disk_session_cache
                .iter()
                .any(|e| e.root == Path::new("/vol1"))
        );

        // Instant LRU restore + drill + navigate back auto-highlights exited child.
        assert!(state.restore_disk_session_cache(Path::new("/vol2")));
        assert_eq!(state.disk_root, PathBuf::from("/vol2"));
        state.drill_into_disk_path(Path::new("/vol2/sub"));
        assert_eq!(state.disk_breadcrumb, vec!["sub".to_string()]);
        state.navigate_disk_breadcrumb(0);
        assert!(state.disk_breadcrumb.is_empty());
        assert_eq!(state.disk_selected_path, Some(PathBuf::from("/vol2/sub")));

        // Basis toggle switches treemap & cached indices between Allocated and Apparent.
        state.disk_size_basis = broomie_core::analyzer::DiskSizeBasis::Apparent;
        let v3 = state.disk_treemap_v3_rects(400.0, 300.0);
        assert!(!v3.is_empty());
        assert_eq!(v3[0].rect.size_bytes, 8000);
    }

    #[test]
    fn space_lens_v3_countdown_media_dupes_and_precompacted_extras() {
        use broomie_core::analyzer::{
            DiskTreeScanExtras, FlatFileEntry, MediaDuplicateGroup, MediaDuplicateReport,
            MediaItem, MediaKind, NodeProvenanceFlags, SmartSelectStrategy,
        };

        let mut state = test_state(Language::En);
        let root = mk_disk_node("root", "/root", 4096, Vec::new());
        state.apply_event(CoreEvent::DiskTreeReady(root));
        let mut extras = DiskTreeScanExtras {
            permission_denied_count: 3,
            unreadable_paths: vec![PathBuf::from("/root/secret")],
            ..Default::default()
        };
        extras.provenance_by_path.insert(
            PathBuf::from("/root/secret"),
            NodeProvenanceFlags::PERMISSION_DENIED,
        );
        extras.precompacted_allocated_flat.push(FlatFileEntry {
            path: PathBuf::from("/root/big.iso"),
            name: "big.iso".to_string(),
            extension: "iso".to_string(),
            category: broomie_core::analyzer::FileVisualCategory::Archive,
            size_bytes: 9_000_000,
            apparent_bytes: 27_000_000,
            modified_at: None,
        });
        extras.precompacted_apparent_flat.push(FlatFileEntry {
            path: PathBuf::from("/root/big.iso"),
            name: "big.iso".to_string(),
            extension: "iso".to_string(),
            category: broomie_core::analyzer::FileVisualCategory::Archive,
            size_bytes: 9_000_000,
            apparent_bytes: 27_000_000,
            modified_at: None,
        });
        extras
            .precompacted_extensions
            .push(broomie_core::analyzer::ExtensionBreakdownEntry {
                extension: "iso".to_string(),
                category: broomie_core::analyzer::FileVisualCategory::Archive,
                file_count: 1,
                total_bytes: 9_000_000,
                ratio: 1.0,
            });
        extras.precompacted_apparent_extensions.push(
            broomie_core::analyzer::ExtensionBreakdownEntry {
                extension: "iso".to_string(),
                category: broomie_core::analyzer::FileVisualCategory::Archive,
                file_count: 1,
                total_bytes: 27_000_000,
                ratio: 1.0,
            },
        );
        state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));
        let (flat, exts) = state.cached_flat_file_index_and_extensions();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].name, "big.iso");
        assert_eq!(exts[0].total_bytes, 9_000_000);
        state.disk_size_basis = DiskSizeBasis::Apparent;
        let (app_flat, app_exts) = state.cached_flat_file_index_and_extensions();
        assert_eq!(app_flat.len(), 1);
        assert_eq!(app_exts[0].total_bytes, 27_000_000);
        state.disk_size_basis = DiskSizeBasis::Allocated;

        // 5-second countdown gates Permanent/Shred/EmptyTrash; Trash & DryRun stay immediate.
        let dummy_item = clean_item_from_large_file(&LargeFileEntry {
            path: PathBuf::from("/tmp/big"),
            size_bytes: 1024,
            allocated_bytes: 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 40,
            modified_at: Utc::now(),
        });
        let trash_action = GuiConfirmAction::CleanItems {
            section: crate::state::GuiSection::Disk,
            items: vec![dummy_item.clone()],
            mode: DeletionMode::Trash,
        };
        assert!(!GuiState::is_irreversible_confirm_action(&trash_action));
        let perm_action = GuiConfirmAction::CleanItems {
            section: crate::state::GuiSection::Disk,
            items: vec![dummy_item],
            mode: DeletionMode::Permanent,
        };
        assert!(GuiState::is_irreversible_confirm_action(&perm_action));
        state.stage_irreversible_countdown("Clean".to_string(), perm_action, false, 1_000);
        assert!(state.tick_irreversible_countdown(3_500).is_none());
        assert!(state.cancel_irreversible_countdown());
        assert!(state.pending_irreversible_countdown.is_none());

        // Media Dupes 2.0: zero auto-select on scan + explicit Select Similars + >=3 adaptive learning.
        state.apply_event(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
            scanned_images: 2,
            scanned_audio: 0,
            scanned_video: 0,
            video_skipped_no_ffmpeg: false,
            cache_hits: 0,
            groups: vec![MediaDuplicateGroup {
                group_key: "g1".to_string(),
                kind: MediaKind::Image,
                max_hamming_distance: 2,
                wasted_bytes: 1000,
                items: vec![
                    MediaItem {
                        path: PathBuf::from("/Photos/keep.jpg"),
                        kind: MediaKind::Image,
                        size_bytes: 2000,
                        width: Some(1000),
                        height: Some(1000),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(1),
                        audio_key: None,
                        exif_taken_at: None,
                        acoustic_fp: None,
                        is_recommended_keep: true,
                    },
                    MediaItem {
                        path: PathBuf::from("/Downloads/small.jpg"),
                        kind: MediaKind::Image,
                        size_bytes: 1000,
                        width: Some(400),
                        height: Some(400),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(2),
                        audio_key: None,
                        exif_taken_at: None,
                        acoustic_fp: None,
                        is_recommended_keep: false,
                    },
                ],
            }],
            total_wasted_bytes: 1000,
        }));
        assert!(state.selected_media_paths.is_empty());
        state.select_media_similars(SmartSelectStrategy::LowestResolution);
        assert!(
            state
                .selected_media_paths
                .contains(Path::new("/Downloads/small.jpg"))
        );
        state.record_media_manual_override(Path::new("/Downloads/a.jpg"));
        state.record_media_manual_override(Path::new("/Downloads/b.jpg"));
        state.record_media_manual_override(Path::new("/Downloads/c.jpg"));
        assert!(state.media_learning_prompt_strategy.is_some());
        state.apply_media_learning_preference(true);
        assert!(
            state
                .config
                .media_selection_learning
                .preferred_strategy
                .is_some()
        );
    }

    #[test]
    fn regression_state_disk_mime_learning_treemap_other_and_countdown() {
        use broomie_core::analyzer::{DiskColorMode, DiskSizeBasis, SmartSelectStrategy};

        // GUI-05: Space Lens MIME filter matches all buckets (video, audio, image, binary, cache_log, code, archive, document).
        let children = vec![
            mk_disk_node("clip.mp4", "/root/clip.mp4", 1000, Vec::new()),
            mk_disk_node("song.flac", "/root/song.flac", 900, Vec::new()),
            mk_disk_node("photo.webp", "/root/photo.webp", 800, Vec::new()),
            mk_disk_node("tool.exe", "/root/tool.exe", 700, Vec::new()),
            mk_disk_node("debug.log", "/root/debug.log", 600, Vec::new()),
            mk_disk_node("src.rs", "/root/src.rs", 500, Vec::new()),
            mk_disk_node("pkg.zip", "/root/pkg.zip", 400, Vec::new()),
            mk_disk_node("notes.txt", "/root/notes.txt", 300, Vec::new()),
        ];
        let mut root = DiskTreeNode {
            name: "root".to_string(),
            path: PathBuf::from("/root"),
            size_bytes: 5200,
            apparent_bytes: 5200,
            is_dir: true,
            file_count: 8,
            dir_count: 1,
            modified_at: None,
            children,
        };
        for c in &mut root.children {
            c.is_dir = false;
        }
        let mut st = test_state(Language::En);
        st.apply_event(CoreEvent::DiskTreeReady(root));
        for (bucket, expected_name) in [
            ("video", "clip.mp4"),
            ("audio", "song.flac"),
            ("image", "photo.webp"),
            ("binary", "tool.exe"),
            ("cache_log", "debug.log"),
            ("code", "src.rs"),
            ("archive", "pkg.zip"),
            ("document", "notes.txt"),
        ] {
            st.disk_selected_mime_group = Some(bucket.to_string());
            let idxs = st.cached_sorted_active_child_indices();
            assert_eq!(idxs.len(), 1, "bucket {bucket} should match 1 file");
            assert_eq!(
                st.active_disk_node().unwrap().children[idxs[0]].name,
                expected_name
            );
        }

        // GUI-08: Loads both snake_case and legacy Debug names from config; persists canonical key + path_priority.
        let backend = MockCoreBackend::new();
        let mut cfg = backend.config();
        cfg.media_selection_learning.preferred_strategy = Some("path_priority".to_string());
        let st_snake = GuiState::new(backend.profile(), cfg.clone());
        assert_eq!(
            st_snake.media_smart_strategy,
            SmartSelectStrategy::PathPriority
        );
        cfg.media_selection_learning.preferred_strategy = Some("OldestModified".to_string());
        let mut st_legacy = GuiState::new(backend.profile(), cfg);
        assert_eq!(
            st_legacy.media_smart_strategy,
            SmartSelectStrategy::OldestModified
        );
        st_legacy.record_media_manual_override(Path::new("/Users/me/RawCamera/a.jpg"));
        st_legacy.record_media_manual_override(Path::new("/Users/me/RawCamera/b.jpg"));
        st_legacy.record_media_manual_override(Path::new("/Users/me/Exports/c.jpg"));
        st_legacy.apply_media_learning_preference(true);
        assert_eq!(
            st_legacy
                .config
                .media_selection_learning
                .preferred_strategy
                .as_deref(),
            Some("path_priority")
        );
        assert_eq!(
            st_legacy
                .config
                .media_selection_learning
                .path_priority
                .first()
                .map(String::as_str),
            Some("RawCamera")
        );

        // GUI-10: Reflink overlay toggle participates in TreemapV3 color cache key.
        let active = st.active_disk_node().unwrap();
        let (_, c_off, _) = st.treemap_cache.cached_v3_render_data(
            active,
            640.0,
            400.0,
            DiskSizeBasis::Allocated,
            None,
            DiskColorMode::ByType,
            true,
            false,
            false,
            None,
            |flat, _| vec![[0.1, 0.2, 0.3, 1.0]; flat.len()],
        );
        let (_, c_on, _) = st.treemap_cache.cached_v3_render_data(
            active,
            640.0,
            400.0,
            DiskSizeBasis::Allocated,
            None,
            DiskColorMode::ByType,
            true,
            false,
            true,
            None,
            |flat, _| vec![[0.9, 0.8, 0.7, 1.0]; flat.len()],
        );
        assert_ne!(c_off, c_on);

        let (r1, tc1, _) = st.treemap_cache.cached_v3_render_data(
            active,
            640.0,
            400.0,
            DiskSizeBasis::Allocated,
            None,
            DiskColorMode::ByType,
            true,
            false,
            true,
            None,
            |flat, _| vec![[0.9, 0.8, 0.7, 1.0]; flat.len()],
        );
        let (r2, tc2, _) = st.treemap_cache.cached_v3_render_data(
            active,
            640.0,
            400.0,
            DiskSizeBasis::Allocated,
            None,
            DiskColorMode::ByType,
            true,
            false,
            true,
            None,
            |flat, _| vec![[0.9, 0.8, 0.7, 1.0]; flat.len()],
        );
        assert!(Arc::ptr_eq(&r1, &r2));
        assert!(Arc::ptr_eq(&tc1, &tc2));

        // GUI-15: Expanded Other slice is memoized by Arc across repeated calls.
        st.disk_selected_mime_group = None;
        st.disk_treemap_other_expanded = true;
        let a1 = st.cached_active_treemap_display_indices(320.0, 200.0);
        let a2 = st.cached_active_treemap_display_indices(320.0, 200.0);
        assert!(std::sync::Arc::ptr_eq(&a1, &a2));

        // GUI-18: stage_irreversible_countdown refuses to overwrite an active countdown.
        assert!(st.stage_irreversible_countdown(
            "First".to_string(),
            GuiConfirmAction::EmptyTrash,
            false,
            1000,
        ));
        assert!(!st.stage_irreversible_countdown(
            "Second".to_string(),
            GuiConfirmAction::EmptyTrash,
            false,
            1200,
        ));
        assert_eq!(
            st.pending_irreversible_countdown.as_ref().unwrap().label,
            "First"
        );
    }

    #[test]
    fn cloud_placeholder_provenance_excludes_sparse_and_stages_zero_local_bytes() {
        let mut state = test_state(Language::En);
        let cloud_path = PathBuf::from("/Users/alice/OneDrive/invoice.zip");
        let cloud_node = DiskTreeNode {
            name: "invoice.zip".to_string(),
            path: cloud_path.clone(),
            size_bytes: 0,
            apparent_bytes: 50_000_000,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        };
        let root = mk_disk_node(
            "OneDrive",
            "/Users/alice/OneDrive",
            0,
            vec![cloud_node.clone()],
        );
        state.apply_event(CoreEvent::DiskTreeReady(root));
        let mut extras = DiskTreeScanExtras::default();
        extras
            .provenance_by_path
            .insert(cloud_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
        state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));

        let flags = state.disk_node_provenance(&cloud_node);
        assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));

        state.disk_size_basis = DiskSizeBasis::Apparent;
        let apparent = state.disk_size_basis.node_bytes(&cloud_node);
        assert_eq!(apparent, 50_000_000);
        state.toggle_collector_basket_item(cloud_path, apparent, false);
        assert_eq!(state.collector_basket.len(), 1);
        assert_eq!(state.collector_basket.items()[0].size_bytes, 0);
        assert!(state.is_basket_item_cloud_placeholder(&state.collector_basket.items()[0]));
    }

    #[test]
    fn disk_session_cache_shares_arc_and_copy_on_writes_only_on_mutation() {
        let mut state = test_state(Language::En);
        let file_a = mk_disk_node("a.bin", "/vol1/a.bin", 4096, Vec::new());
        let sub_dir = mk_disk_node("sub", "/vol1/sub", 8192, Vec::new());
        let root1 = mk_disk_node("vol1", "/vol1", 12_288, vec![file_a.clone(), sub_dir]);
        state.apply_event(CoreEvent::DiskTreeReady(root1));

        let mut extras1 = DiskTreeScanExtras::default();
        extras1.provenance_by_path.insert(
            PathBuf::from("/vol1/a.bin"),
            NodeProvenanceFlags::CLOUD_PLACEHOLDER,
        );
        state.apply_event(CoreEvent::DiskTreeExtrasReady(extras1));

        // Active tree & extras must share the exact Arc allocation with the session cache entry.
        let active_tree = state.disk_tree.as_ref().expect("active tree").clone();
        let active_extras = state
            .disk_tree_extras
            .as_ref()
            .expect("active extras")
            .clone();
        assert!(Arc::ptr_eq(&active_tree, &state.disk_session_cache[0].tree));
        assert!(Arc::ptr_eq(
            &active_extras,
            state.disk_session_cache[0]
                .extras
                .as_ref()
                .expect("cached extras")
        ));

        // Switching to a second root and restoring /vol1 must bump Arc refcounts without deep clone.
        let root2 = mk_disk_node("vol2", "/vol2", 1024, Vec::new());
        state.apply_event(CoreEvent::DiskTreeReady(root2));
        assert!(state.restore_disk_session_cache(Path::new("/vol1")));
        assert!(Arc::ptr_eq(
            &active_tree,
            state.disk_tree.as_ref().expect("restored tree")
        ));
        assert!(Arc::ptr_eq(
            &active_extras,
            state.disk_tree_extras.as_ref().expect("restored extras")
        ));

        // Drill-down extras merge mutates in place (drops shared cache ref first) and keeps cache synced.
        state.disk_expecting_drill_extras = true;
        let mut drill_extras = DiskTreeScanExtras::default();
        drill_extras
            .unreadable_paths
            .push(PathBuf::from("/vol1/sub/secret"));
        drill_extras.permission_denied_count = 1;
        state.apply_event(CoreEvent::DiskTreeExtrasReady(drill_extras));
        let merged_extras = state.disk_tree_extras.as_ref().expect("merged extras");
        assert_eq!(merged_extras.unreadable_paths.len(), 1);
        assert!(Arc::ptr_eq(
            merged_extras,
            state.disk_session_cache[0]
                .extras
                .as_ref()
                .expect("updated cached extras")
        ));

        // Pruning a cleaned path copy-on-writes via Arc::make_mut and updates the cached tree.
        let mut pruned = BTreeSet::new();
        pruned.insert(PathBuf::from("/vol1/a.bin"));
        state.prune_cleaned_disk_tree_paths(&pruned);
        let pruned_tree = state.disk_tree.as_ref().expect("pruned tree");
        assert_eq!(pruned_tree.children.len(), 1);
        assert!(Arc::ptr_eq(pruned_tree, &state.disk_session_cache[0].tree));
    }

    #[test]
    fn merge_and_prune_mutate_cached_disk_tree_in_place_without_deep_clone() {
        let mut state = test_state(Language::En);
        let file_a = mk_disk_node("a.bin", "/vol1/a.bin", 4096, Vec::new());
        let sub_dir = mk_disk_node("sub", "/vol1/sub", 8192, Vec::new());
        let root1 = mk_disk_node("vol1", "/vol1", 12_288, vec![file_a, sub_dir]);
        state.apply_event(CoreEvent::DiskTreeReady(root1));

        // Capture raw pointer without holding an extra strong Arc ref.
        let initial_ptr = Arc::as_ptr(state.disk_tree.as_ref().expect("root tree"));
        assert_eq!(
            Arc::strong_count(state.disk_tree.as_ref().expect("root tree")),
            2
        );

        // 1. Lazy drill-down merge must temporarily drop the cache's Arc ref and mutate in place.
        let drill_child = mk_disk_node("deep.bin", "/vol1/sub/deep.bin", 8192, Vec::new());
        let drill_sub = mk_disk_node("sub", "/vol1/sub", 8192, vec![drill_child]);
        assert!(state.merge_disk_subtree(&drill_sub));
        assert_eq!(
            Arc::as_ptr(state.disk_tree.as_ref().expect("merged tree")),
            initial_ptr,
            "merge_disk_subtree must mutate in place when only disk_tree + cache hold the Arc"
        );
        assert!(Arc::ptr_eq(
            state.disk_tree.as_ref().expect("merged tree"),
            &state.disk_session_cache[0].tree
        ));

        // 2. Pruning unrelated paths outside root_path must skip Arc::make_mut completely
        // (even when an external Arc ref exists).
        let external_ref = Arc::clone(state.disk_tree.as_ref().expect("tree"));
        let mut unrelated = BTreeSet::new();
        unrelated.insert(PathBuf::from("/other_vol/file.bin"));
        state.prune_cleaned_disk_tree_paths(&unrelated);
        assert!(
            Arc::ptr_eq(&external_ref, state.disk_tree.as_ref().expect("tree")),
            "unrelated prune must not clone or touch disk_tree"
        );
        drop(external_ref);

        // 3. Pruning a path inside root_path must mutate in place when only disk_tree + cache hold the Arc.
        let mut inside = BTreeSet::new();
        inside.insert(PathBuf::from("/vol1/a.bin"));
        state.prune_cleaned_disk_tree_paths(&inside);
        let pruned_tree = state.disk_tree.as_ref().expect("pruned tree");
        assert_eq!(
            Arc::as_ptr(pruned_tree),
            initial_ptr,
            "prune_cleaned_disk_tree_paths must mutate in place when only disk_tree + cache hold the Arc"
        );
        assert_eq!(pruned_tree.children.len(), 1);
        assert!(Arc::ptr_eq(pruned_tree, &state.disk_session_cache[0].tree));
    }

    #[test]
    fn path_starts_with_handles_windows_case_and_verbatim_prefixes() {
        assert!(path_starts_with(
            Path::new(r"\\?\c:\users\alice\cache\sub"),
            Path::new(r"C:\Users\Alice\Cache")
        ));
        assert!(path_starts_with(
            Path::new(r"C:\Users\Alice\Cache\item.tmp"),
            Path::new(r"\\?\C:\Users\Alice\Cache")
        ));
        assert!(!path_starts_with(
            Path::new(r"C:\Users\Alice\CacheOther\item.tmp"),
            Path::new(r"C:\Users\Alice\Cache")
        ));
    }
}
