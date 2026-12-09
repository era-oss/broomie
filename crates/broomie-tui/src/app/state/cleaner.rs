use std::collections::{HashMap, HashSet};

use broomie_core::cleaners::privacy::OsTraceEntry;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, RiskLevel,
};
use broomie_core::ui_model::{
    CargoSweepOption, CleanupSortBy, CloudSortBy, DevSortBy, DomainFilterMode, OrphanSortBy,
};
use broomie_core::{DeletionMode, Language};

use crate::i18n::{tr, tr_pick};

use super::*;

/// Localized short labels for shared [`broomie_core::ui_model`] sort/filter enums.
pub trait UiModelLabelExt {
    fn label(self, lang: Language) -> &'static str;
}

/// OS Traces specialized sort label override for [`CleanupSortBy`].
pub trait CleanupSortOsTracesLabelExt {
    fn label_for_os_traces(self, lang: Language) -> &'static str;
}

impl UiModelLabelExt for CleanupSortBy {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Risk => tr_pick(lang, "Risk", "Rủi ro"),
            Self::Category => tr_pick(lang, "Category", "Nhóm"),
        }
    }
}

impl CleanupSortOsTracesLabelExt for CleanupSortBy {
    fn label_for_os_traces(self, lang: Language) -> &'static str {
        match self {
            Self::Category => tr_pick(lang, "Kind", "Loại"),
            _ => self.label(lang),
        }
    }
}

impl UiModelLabelExt for CloudSortBy {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Provider => tr_pick(lang, "Provider", "Nhà cung cấp"),
            Self::Status => tr_pick(lang, "Status", "Trạng thái"),
        }
    }
}

impl UiModelLabelExt for DevSortBy {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Risk => tr_pick(lang, "Risk", "Rủi ro"),
            Self::Ecosystem => tr_pick(lang, "Ecosystem", "Hệ sinh thái"),
        }
    }
}

impl UiModelLabelExt for OrphanSortBy {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Confidence => tr_pick(lang, "Confidence", "Độ tin cậy"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Kind => tr_pick(lang, "Kind", "Loại"),
        }
    }
}

impl UiModelLabelExt for CargoSweepOption {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Off => tr_pick(lang, "Off", "Tắt"),
            Self::Days14 => tr_pick(lang, "14d", "14 ngày"),
            Self::Days30 => tr_pick(lang, "30d", "30 ngày"),
            Self::Days60 => tr_pick(lang, "60d", "60 ngày"),
        }
    }
}

/// Sort field for `[2] Cleaner -> Domain Privacy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainSortBy {
    #[default]
    Size,
    Domain,
    Browser,
    Cookies,
}

impl DomainSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Domain, Self::Browser, Self::Cookies];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Domain,
            Self::Domain => Self::Browser,
            Self::Browser => Self::Cookies,
            Self::Cookies => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Cookies)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Domain => tr_pick(lang, "Domain", "Tên miền"),
            Self::Browser => tr_pick(lang, "Browser", "Trình duyệt"),
            Self::Cookies => tr_pick(lang, "Cookies", "Cookie"),
        }
    }
}

/// Active subview within Tab `[2] Cleaner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerSubView {
    #[default]
    Items,
    OsTraces,
    DomainPrivacy,
    CloudStorage,
    External,
}

/// Active category filter pill on `[2] Cleaner -> Items`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerCategoryFilter {
    #[default]
    All,
    System,
    UserCache,
    Browser,
    App,
    Privacy,
    Installers,
}

pub(crate) fn is_installer_clean_item(item: &CleanItem) -> bool {
    let lower = item.label.to_ascii_lowercase();
    item.cleaner_id.contains("installer")
        || lower.contains("installer")
        || lower.contains(".dmg")
        || lower.contains(".pkg")
}

/// Returns `true` if `item` belongs in the dedicated **User Cache** filter
/// (`~/Library/Caches/*`, `~/.cache/*` common user caches, and per-app cache entries).
pub fn is_user_cache_clean_item(item: &CleanItem) -> bool {
    if is_installer_clean_item(item) {
        return false;
    }
    if item.cleaner_id == "system.macos" {
        return item.id.starts_with("system.macos:cache_")
            || item.id.starts_with("system.macos:cache:")
            || item.label.starts_with("macOS Cache:");
    }
    if item.cleaner_id == "system.common" {
        return item.label == "Thumbnail Cache"
            || item.label == "Fontconfig Cache"
            || item.label.starts_with("User Cache:")
            || item.id.contains("thumbnails")
            || item.id.contains("fontconfig")
            || item.id.contains("user_cache");
    }
    if item.category == CleanerCategory::App {
        let lower_id = item.id.to_ascii_lowercase();
        let lower_label = item.label.to_ascii_lowercase();
        let path_str = item.path.to_string_lossy().to_ascii_lowercase();
        return lower_id.contains("cache")
            || lower_label.contains("cache")
            || path_str.contains("/caches/")
            || path_str.contains("\\caches\\")
            || path_str.contains("/.cache/")
            || path_str.contains("\\.cache\\");
    }
    false
}

#[inline]
pub(super) fn cmp_dir(ord: std::cmp::Ordering, desc: bool) -> std::cmp::Ordering {
    if desc { ord.reverse() } else { ord }
}

/// Returns the deterministic category rank for [`CleanerCategory`] sorting in Standard Cleanup.
pub fn cleaner_category_rank(cat: CleanerCategory) -> u8 {
    match cat {
        CleanerCategory::System => 0,
        CleanerCategory::Browser => 1,
        CleanerCategory::App => 2,
        CleanerCategory::Privacy => 3,
        CleanerCategory::Remnant => 4,
        CleanerCategory::DevGlobal => 5,
        CleanerCategory::DevProject => 6,
        CleanerCategory::AiAgent => 7,
        CleanerCategory::Duplicate => 8,
        CleanerCategory::Disk => 9,
    }
}

/// Classifies a cloud storage [`CleanItem`] into its cloud sync provider display name.
pub fn classify_cloud_provider(item: &CleanItem) -> &'static str {
    let hay = format!("{} {}", item.label, item.path.display()).to_ascii_lowercase();
    if hay.contains("icloud") || hay.contains("clouddocs") {
        "iCloud Drive"
    } else if hay.contains("onedrive") {
        "OneDrive"
    } else if hay.contains("dropbox") {
        "Dropbox"
    } else if hay.contains("google drive") || hay.contains("googledrive") || hay.contains("drivefs")
    {
        "Google Drive"
    } else {
        "Cloud"
    }
}

pub(super) fn os_trace_kind_label(
    kind: broomie_core::cleaners::privacy::OsTraceKind,
    lang: Language,
) -> &'static str {
    use broomie_core::cleaners::privacy::OsTraceKind;
    match kind {
        OsTraceKind::RecentFilesXbel => tr_pick(lang, "Recent Files (XBEL)", "Tệp gần đây (XBEL)"),
        OsTraceKind::MacOsRecentItems => tr_pick(lang, "macOS Recent Items", "Mục gần đây macOS"),
        OsTraceKind::WindowsJumpLists => {
            tr_pick(lang, "Windows Jump Lists", "Danh sách Jump Windows")
        }
        OsTraceKind::WindowsRecentDocs => {
            tr_pick(lang, "Windows Recent Docs", "Tài liệu gần đây Windows")
        }
        OsTraceKind::ShellHistoryAuditNote => tr_pick(lang, "Shell History", "Lịch sử Shell"),
    }
}

pub(super) fn cmp_ascii_ci(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

pub(super) fn cmp_clean_items(
    a: &CleanItem,
    b: &CleanItem,
    sort_by: CleanupSortBy,
    desc: bool,
) -> std::cmp::Ordering {
    let primary = match sort_by {
        CleanupSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
        CleanupSortBy::Name => cmp_dir(cmp_ascii_ci(&a.label, &b.label), desc),
        CleanupSortBy::Risk => cmp_dir(a.risk.cmp(&b.risk), desc),
        CleanupSortBy::Category => cmp_dir(
            cleaner_category_rank(a.category).cmp(&cleaner_category_rank(b.category)),
            desc,
        ),
    };
    primary
        .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        .then_with(|| cmp_ascii_ci(&a.label, &b.label))
        .then_with(|| a.id.cmp(&b.id))
}

pub(crate) fn sort_clean_items_by_cleanup(
    items: &mut [&CleanItem],
    sort_by: CleanupSortBy,
    desc: bool,
) {
    let cmp_fn = |a: &&CleanItem, b: &&CleanItem| cmp_clean_items(a, b, sort_by, desc);
    if !items.is_sorted_by(|a, b| cmp_fn(a, b) != std::cmp::Ordering::Greater) {
        items.sort_unstable_by(cmp_fn);
    }
}

impl AppState {
    /// Returns diagnostic entries matching the active [`LogFilter`] and `/` search query (newest-first).
    /// Returns OS traces matching the active inline search query, sorted by `os_trace_sort_by`.
    pub fn filtered_os_traces(&self) -> Vec<&OsTraceEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut traces: Vec<&OsTraceEntry> = self
            .os_traces
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.note.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.os_trace_sort_desc;
        traces.sort_by(|a, b| {
            let primary = match self.os_trace_sort_by {
                CleanupSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                CleanupSortBy::Name => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
                CleanupSortBy::Risk => {
                    // Safe items sort before audit-only items when ascending.
                    let ra = u8::from(!a.safe_to_clean);
                    let rb = u8::from(!b.safe_to_clean);
                    cmp_dir(ra.cmp(&rb), desc)
                }
                CleanupSortBy::Category => {
                    let ka = os_trace_kind_label(a.kind, self.language);
                    let kb = os_trace_kind_label(b.kind, self.language);
                    cmp_dir(ka.cmp(kb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        traces
    }

    pub(crate) fn cleaner_order_cache(&self) -> Option<std::sync::Arc<CleanerOrderCache>> {
        let summary = self.scan_summary.as_ref()?;
        if !self.search_input.value().trim().is_empty() {
            return None;
        }
        let ptr = summary.items.as_ptr() as usize;
        let len = summary.items.len();
        let total_bytes = summary.total_bytes;
        let first_size = summary.items.first().map_or(0, |i| i.size_bytes);
        let last_size = summary.items.last().map_or(0, |i| i.size_bytes);
        if let Some(existing) = self.cached_cleaner_order.borrow().as_ref()
            && existing.ptr == ptr
            && existing.len == len
            && existing.total_bytes == total_bytes
            && existing.first_size == first_size
            && existing.last_size == last_size
            && existing.filter == self.cleaner_category_filter
            && existing.sort_by == self.cleaner_sort_by
            && existing.sort_desc == self.cleaner_sort_desc
        {
            return Some(std::sync::Arc::clone(existing));
        }

        let mut cat_total_count = 0usize;
        let mut indices: Vec<usize> = Vec::new();
        for (idx, item) in summary.items.iter().enumerate() {
            if !matches!(
                item.category,
                CleanerCategory::System
                    | CleanerCategory::Browser
                    | CleanerCategory::App
                    | CleanerCategory::Privacy
                    | CleanerCategory::Remnant
            ) {
                continue;
            }
            cat_total_count += 1;
            let matches_filter = match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            };
            if matches_filter {
                indices.push(idx);
            }
        }
        let sort_by = self.cleaner_sort_by;
        let sort_desc = self.cleaner_sort_desc;
        if !indices.is_sorted_by(|&a, &b| {
            cmp_clean_items(&summary.items[a], &summary.items[b], sort_by, sort_desc)
                != std::cmp::Ordering::Greater
        }) {
            indices.sort_unstable_by(|&a, &b| {
                cmp_clean_items(&summary.items[a], &summary.items[b], sort_by, sort_desc)
            });
        }

        let items_len = indices.len();
        let mut max_size = 1u64;
        let mut id_to_raw_idx = HashMap::with_capacity(items_len);
        for &idx in &indices {
            let item = &summary.items[idx];
            max_size = max_size.max(item.size_bytes);
            id_to_raw_idx.insert(item.id.clone(), idx);
        }
        let show_cat_tag = sort_by != CleanupSortBy::Category;
        let mut row_map = Vec::with_capacity(items_len + 6);
        let mut item_to_row = vec![0usize; items_len];
        let mut cat_headers = Vec::new();
        if sort_by == CleanupSortBy::Category {
            let categories = if sort_desc {
                [
                    CleanerCategory::Remnant,
                    CleanerCategory::Privacy,
                    CleanerCategory::App,
                    CleanerCategory::Browser,
                    CleanerCategory::System,
                ]
            } else {
                [
                    CleanerCategory::System,
                    CleanerCategory::Browser,
                    CleanerCategory::App,
                    CleanerCategory::Privacy,
                    CleanerCategory::Remnant,
                ]
            };
            let mut cursor = 0usize;
            for cat in categories {
                let start = cursor;
                while cursor < items_len && summary.items[indices[cursor]].category == cat {
                    cursor += 1;
                }
                if cursor == start {
                    continue;
                }
                let cat_bytes = indices[start..cursor].iter().fold(0u64, |acc, &i| {
                    acc.saturating_add(summary.items[i].size_bytes)
                });
                let header_row = row_map.len();
                cat_headers.push((header_row, cat, cursor - start, cat_bytes));
                row_map.push(None);
                for (item_idx, slot) in item_to_row.iter_mut().enumerate().take(cursor).skip(start)
                {
                    *slot = row_map.len();
                    row_map.push(Some(item_idx));
                }
            }
        } else {
            for (item_idx, slot) in item_to_row.iter_mut().enumerate().take(items_len) {
                *slot = row_map.len();
                row_map.push(Some(item_idx));
            }
        }

        let next_epoch = self
            .cached_cleaner_order
            .borrow()
            .as_ref()
            .map_or(1, |prev| prev.epoch.saturating_add(1));
        let built = std::sync::Arc::new(CleanerOrderCache {
            ptr,
            len,
            total_bytes,
            first_size,
            last_size,
            filter: self.cleaner_category_filter,
            sort_by,
            sort_desc,
            epoch: next_epoch,
            indices,
            max_size,
            cat_total_count,
            show_cat_tag,
            row_map,
            item_to_row,
            cat_headers,
            id_to_raw_idx,
        });
        *self.cached_cleaner_order.borrow_mut() = Some(std::sync::Arc::clone(&built));
        Some(built)
    }

    pub fn cleaner_selected_summary(&self) -> (usize, u64) {
        if self.selected_item_ids.is_empty() {
            return (0, 0);
        }
        let Some(summary) = &self.scan_summary else {
            return (0, 0);
        };
        if let Some(cache) = self.cleaner_order_cache() {
            let mut count = 0usize;
            let mut bytes = 0u64;
            if self.selected_item_ids.len().saturating_mul(4) <= cache.indices.len() {
                for id in &self.selected_item_ids {
                    if let Some(&raw_idx) = cache.id_to_raw_idx.get(id)
                        && let Some(item) = summary.items.get(raw_idx)
                    {
                        count += 1;
                        bytes = bytes.saturating_add(item.size_bytes);
                    }
                }
            } else {
                for &raw_idx in &cache.indices {
                    if let Some(item) = summary.items.get(raw_idx)
                        && self.selected_item_ids.contains(&item.id)
                    {
                        count += 1;
                        bytes = bytes.saturating_add(item.size_bytes);
                    }
                }
            }
            return (count, bytes);
        }
        let mut count = 0usize;
        let mut bytes = 0u64;
        for item in self.cleaner_items() {
            if self.selected_item_ids.contains(&item.id) {
                count += 1;
                bytes = bytes.saturating_add(item.size_bytes);
            }
        }
        (count, bytes)
    }

    pub fn cleaner_item_at(&self, selected: usize) -> Option<&CleanItem> {
        if let Some(cache) = self.cleaner_order_cache() {
            let summary = self.scan_summary.as_ref()?;
            let len = cache.indices.len();
            if len == 0 {
                return None;
            }
            let &raw_idx = cache.indices.get(selected.min(len - 1))?;
            return summary.items.get(raw_idx);
        }
        let items = self.cleaner_items();
        if items.is_empty() {
            return None;
        }
        items.get(selected.min(items.len() - 1)).copied()
    }

    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .filter(|item| match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        sort_clean_items_by_cleanup(&mut items, self.cleaner_sort_by, self.cleaner_sort_desc);
        items
    }

    pub fn cleaner_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .count()
    }

    pub fn rail_summary_bytes(&self) -> (u64, u64) {
        let Some(summary) = &self.scan_summary else {
            return (0, 0);
        };
        if self.search_input.value().trim().is_empty() {
            let key = (
                summary.items.len(),
                summary.total_bytes,
                self.cleaner_category_filter,
                self.dev_ecosystem_filter,
            );
            if let Some((len, tot, cat, eco, c_bytes, d_bytes)) = self.cached_rail_totals.get()
                && (len, tot, cat, eco) == key
            {
                return (c_bytes, d_bytes);
            }
            let c_bytes = self.cleaner_total_bytes();
            let d_bytes = self.dev_total_bytes();
            self.cached_rail_totals
                .set(Some((key.0, key.1, key.2, key.3, c_bytes, d_bytes)));
            (c_bytes, d_bytes)
        } else {
            (self.cleaner_total_bytes(), self.dev_total_bytes())
        }
    }

    pub fn cleaner_total_bytes(&self) -> u64 {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .filter(|item| match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes))
    }

    pub fn filtered_browser_domains(&self) -> Vec<&DomainStorageEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut domains: Vec<&DomainStorageEntry> = self
            .browser_domains
            .iter()
            .filter(|entry| match self.domain_filter_mode {
                DomainFilterMode::All => true,
                DomainFilterMode::Protected => entry.is_allowlisted,
                DomainFilterMode::Unprotected => !entry.is_allowlisted,
                DomainFilterMode::SuggestedLogins => entry.is_suggested_login,
            })
            .filter(|entry| {
                needle.is_empty()
                    || entry.domain.to_ascii_lowercase().contains(&needle)
                    || entry
                        .browsers
                        .iter()
                        .any(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .collect();
        let desc = self.domain_sort_desc;
        domains.sort_by(|a, b| {
            let primary = match self.domain_sort_by {
                DomainSortBy::Size => cmp_dir(a.total_bytes.cmp(&b.total_bytes), desc),
                DomainSortBy::Domain => cmp_dir(
                    a.domain
                        .to_ascii_lowercase()
                        .cmp(&b.domain.to_ascii_lowercase()),
                    desc,
                ),
                DomainSortBy::Browser => {
                    let lhs_browser = a
                        .browsers
                        .first()
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    let rhs_browser = b
                        .browsers
                        .first()
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    match (lhs_browser.is_empty(), rhs_browser.is_empty()) {
                        (false, true) => std::cmp::Ordering::Less,
                        (true, false) => std::cmp::Ordering::Greater,
                        _ => cmp_dir(lhs_browser.cmp(&rhs_browser), desc),
                    }
                }
                DomainSortBy::Cookies => cmp_dir(a.cookie_count.cmp(&b.cookie_count), desc),
            };
            primary
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| {
                    a.domain
                        .to_ascii_lowercase()
                        .cmp(&b.domain.to_ascii_lowercase())
                })
        });
        domains
    }

    pub fn cloud_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|item| {
                item.cleaner_id == "system.cloud_dehydrate"
                    || item.cleaner_id == "cloud.dehydrate"
                    || matches!(item.method, CleanMethod::CloudDehydrate)
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.cloud_sort_desc;
        items.sort_by(|a, b| {
            let primary = match self.cloud_sort_by {
                CloudSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                CloudSortBy::Name => cmp_dir(
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase()),
                    desc,
                ),
                CloudSortBy::Provider => cmp_dir(
                    classify_cloud_provider(a).cmp(classify_cloud_provider(b)),
                    desc,
                ),
                CloudSortBy::Status => {
                    let sa = u8::from(!matches!(a.method, CleanMethod::CloudDehydrate));
                    let sb = u8::from(!matches!(b.method, CleanMethod::CloudDehydrate));
                    cmp_dir(sa.cmp(&sb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn eligible_safe_cleaner_items(&self, ignore_filters: bool) -> Vec<CleanItem> {
        let candidates: Vec<&CleanItem> = if ignore_filters {
            self.scan_summary
                .as_ref()
                .map(|s| {
                    s.items
                        .iter()
                        .filter(|item| {
                            matches!(
                                item.category,
                                CleanerCategory::System
                                    | CleanerCategory::Browser
                                    | CleanerCategory::App
                                    | CleanerCategory::Privacy
                                    | CleanerCategory::Remnant
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            self.cleaner_items()
        };
        candidates
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
            })
            .cloned()
            .collect()
    }

    pub fn browser_privacy_clean_items(&self) -> Vec<CleanItem> {
        let Some(scan) = &self.scan_summary else {
            return Vec::new();
        };
        scan.items
            .iter()
            .filter(|item| item.cleaner_id == "privacy.browser")
            .cloned()
            .map(|mut item| {
                if let CleanMethod::SqliteDomainPrune {
                    ref mut whitelist_domains,
                    ..
                } = item.method
                {
                    *whitelist_domains = self.config.whitelist_domains.clone();
                }
                item
            })
            .collect()
    }

    pub fn toggle_domain_allowlist(&mut self, domain: &str) -> Option<bool> {
        let trimmed = domain.trim();
        if trimmed.is_empty() {
            return None;
        }
        let exists = self
            .config
            .whitelist_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(trimmed));
        let protect = !exists;
        if protect {
            self.config.whitelist_domains.push(trimmed.to_string());
        } else {
            self.config
                .whitelist_domains
                .retain(|d| !d.eq_ignore_ascii_case(trimmed));
        }
        for entry in &mut self.browser_domains {
            if entry.domain.eq_ignore_ascii_case(trimmed) {
                entry.is_allowlisted = protect;
            }
        }
        self.config_dirty = true;
        Some(protect)
    }

    /// Opens the Smart Care safe-fixes confirmation modal when safe items exist, or emits
    /// immediate status + toast feedback when blocked, unscanned, or empty.
    pub fn open_smart_care_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.dash.smart_care_readonly").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "smart_care", msg);
            return false;
        }
        let Some(report) = &self.smart_care_report else {
            let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return false;
        };
        if report.safe_clean_items.is_empty() {
            let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return false;
        }
        let safe_count = report.safe_clean_items.len();
        let size_str = crate::components::widgets::format_bytes(report.safe_reclaimable_bytes);
        let skipped = report.skipped_non_safe_count;
        let message = tr_pick(
            lang,
            &format!(
                "Safely move {safe_count} Safe non-elevated item(s) ({size_str}) to Trash?\n{skipped} non-safe or elevated item(s) will remain untouched."
            ),
            &format!(
                "Chuyển an toàn {safe_count} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?\n{skipped} mục không an toàn hoặc cần quyền cao sẽ được giữ nguyên."
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(lang, "modal.confirm_smart_care_title").to_string(),
            message,
            action: ConfirmAction::ApplySmartCareSafe,
        });
        true
    }

    /// Opens the Clean Safe Items confirmation modal when eligible safe non-elevated Cleaner
    /// items exist, or emits immediate toast & banner feedback when blocked, unscanned,
    /// filtered out, or empty.
    pub fn open_clean_safe_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cleaner", msg);
            return false;
        }
        if self.scan_summary.is_none() {
            let msg = tr(lang, "gui.cleaner.clean_safe_empty").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "cleaner", msg);
            return false;
        }
        let ignore_filters = self.active_tab != TabId::Cleaner;
        let items = self.eligible_safe_cleaner_items(ignore_filters);
        if items.is_empty() {
            let filtered_out =
                !ignore_filters && !self.eligible_safe_cleaner_items(true).is_empty();
            let (level, msg) = if filtered_out {
                (
                    StatusLevel::Warning,
                    tr(lang, "gui.cleaner.clean_safe_filtered_empty").to_string(),
                )
            } else {
                (
                    StatusLevel::Info,
                    tr(lang, "gui.cleaner.clean_safe_empty").to_string(),
                )
            };
            self.set_banner_only(level, msg.clone());
            self.push_toast(level, "cleaner", msg);
            return false;
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let size_str = crate::components::widgets::format_bytes(total_bytes);
        let message = tr_pick(
            lang,
            &format!(
                "Move {} Safe non-elevated item(s) ({size_str}) to Trash?",
                items.len()
            ),
            &format!(
                "Chuyển {} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?",
                items.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(lang, "gui.cleaner.clean_safe").to_string(),
            message,
            action: ConfirmAction::CleanExplicitItems {
                items,
                mode: DeletionMode::Trash,
            },
        });
        true
    }

    /// Removes cleaned item IDs from `scan_summary`, `smart_care_report`, and `selected_item_ids`, recomputing totals.
    pub fn prune_cleaned_item_ids(&mut self, cleaned_ids: &[String]) {
        if cleaned_ids.is_empty() {
            return;
        }
        let cleaned: HashSet<&str> = cleaned_ids.iter().map(String::as_str).collect();
        self.selected_item_ids
            .retain(|id| !cleaned.contains(id.as_str()));
        if let Some(summary) = &mut self.scan_summary {
            summary
                .items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let valid_ids: HashSet<&str> = summary.items.iter().map(|i| i.id.as_str()).collect();
            self.selected_item_ids
                .retain(|id| valid_ids.contains(id.as_str()));
            let (total_bytes, selected_bytes) =
                compute_dedup_scan_totals(&summary.items, &self.selected_item_ids);
            summary.total_bytes = total_bytes;
            summary.selected_bytes = selected_bytes;
        }
        if let Some(report) = &mut self.smart_care_report {
            report
                .safe_clean_items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let all_safe_ids: HashSet<String> = report
                .safe_clean_items
                .iter()
                .map(|i| i.id.clone())
                .collect();
            let (dedup_safe_bytes, _) =
                compute_dedup_scan_totals(&report.safe_clean_items, &all_safe_ids);
            report.safe_reclaimable_bytes = dedup_safe_bytes;
        }
        self.mark_dirty_and_clamp_selections();
    }
}
