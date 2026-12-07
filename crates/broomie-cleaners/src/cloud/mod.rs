//! Cloud sync local cache dehydrator (`F02`) and read-only cloud storage summary.
//!
//! Discovers hydrated local copies in iCloud Drive, OneDrive, Dropbox, and Google Drive
//! FileProvider / Cloud Filter sync roots (skipping files that are already dataless
//! placeholders via `is_cloud_placeholder_metadata`), plus non-placeholder internal sync
//! caches (`.dropbox.cache`, `DriveFS/content_cache`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{
    CloudProvider, OsKind, PlatformProfile, StandardPaths, SupportStatus,
    detect_cloud_provider_for_path, is_cloud_placeholder_metadata,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    is_real_dir, list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Default minimum local file size (10 MiB) eligible for cloud dehydration.
pub const DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES: u64 = 10 * 1024 * 1024;

/// Default minimum untouched age (14 days) before a hydrated cloud copy is surfaced.
pub const DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS: u64 = 14;

/// Per-provider local cloud storage statistics returned by [`scan_cloud_storage_summary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudProviderSummary {
    pub provider: CloudProvider,
    pub hydrated_bytes: u64,
    pub hydrated_files: u64,
    pub dataless_placeholders: u64,
    pub cache_bytes: u64,
    pub roots: Vec<PathBuf>,
}

/// Aggregated read-only cloud storage summary across all recognized providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudStorageSummary {
    pub providers: Vec<CloudProviderSummary>,
    pub total_hydrated_bytes: u64,
    pub total_hydrated_files: u64,
    pub total_dataless_placeholders: u64,
    pub total_cache_bytes: u64,
}

#[derive(Debug, Clone)]
struct CloudSyncRoot {
    provider: CloudProvider,
    path: PathBuf,
    dehydrate_capable: bool,
}

#[derive(Debug, Clone)]
struct CloudInternalCache {
    provider: CloudProvider,
    label: &'static str,
    path: PathBuf,
}

/// Cleaner for evicting local SSD blocks of large, aged hydrated cloud files
/// ([`CleanMethod::CloudDehydrate`]) and clearing internal cloud sync caches
/// (`.dropbox.cache`, `DriveFS/content_cache`).
///
/// All emitted items default to `selected_by_default: false`. Dehydrating a file evicts
/// only its local SSD blocks while keeping the authoritative cloud copy intact.
pub struct CloudDehydrationCleaner {
    min_bytes: u64,
    min_age_days: u64,
}

impl Default for CloudDehydrationCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudDehydrationCleaner {
    /// Creates a [`CloudDehydrationCleaner`] with the default 10 MiB / 14-day thresholds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_bytes: DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES,
            min_age_days: DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS,
        }
    }

    /// Creates a [`CloudDehydrationCleaner`] with custom size and age thresholds.
    #[must_use]
    pub const fn with_thresholds(min_bytes: u64, min_age_days: u64) -> Self {
        Self {
            min_bytes,
            min_age_days,
        }
    }
}

/// Scans known cloud sync roots and internal caches read-only to produce a
/// [`CloudStorageSummary`] without opening or rehydrating dataless placeholders.
pub fn scan_cloud_storage_summary(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> CloudStorageSummary {
    let roots = discover_cloud_sync_roots(paths, cancel);
    let internal_caches = discover_cloud_internal_caches(paths, cancel);

    #[derive(Default)]
    struct RootCloudAcc {
        hydrated_bytes: u64,
        hydrated_files: u64,
        dataless_placeholders: u64,
    }

    impl RootCloudAcc {
        fn merge(&mut self, other: Self) {
            self.hydrated_bytes = self.hydrated_bytes.saturating_add(other.hydrated_bytes);
            self.hydrated_files = self.hydrated_files.saturating_add(other.hydrated_files);
            self.dataless_placeholders = self
                .dataless_placeholders
                .saturating_add(other.dataless_placeholders);
        }
    }

    fn walk_cloud_stats_dir(start_dir: PathBuf, cancel: &CancellationToken) -> RootCloudAcc {
        let mut acc = RootCloudAcc::default();
        let mut stack = vec![start_dir];
        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Ok(rd) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            let mut subdirs = Vec::new();
            for entry_res in rd {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let p = entry.path();
                if should_skip_cloud_entry(&p) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if !is_cloud_placeholder_metadata(&meta) {
                        subdirs.push(p);
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                if is_cloud_placeholder_metadata(&meta) {
                    acc.dataless_placeholders = acc.dataless_placeholders.saturating_add(1);
                } else {
                    acc.hydrated_files = acc.hydrated_files.saturating_add(1);
                    acc.hydrated_bytes = acc.hydrated_bytes.saturating_add(meta.len());
                }
            }
            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let sub = subdirs
                    .into_par_iter()
                    .map(|s| walk_cloud_stats_dir(s, cancel))
                    .reduce(RootCloudAcc::default, |mut a, b| {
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

    let root_results: Vec<_> = roots
        .into_par_iter()
        .map(|root| {
            let acc = if cancel.is_cancelled() {
                RootCloudAcc::default()
            } else {
                walk_cloud_stats_dir(root.path.clone(), cancel)
            };
            (root, acc)
        })
        .collect();

    let mut per_provider: HashMap<CloudProvider, CloudProviderSummary> = HashMap::new();
    for (root, acc) in root_results {
        let entry = per_provider
            .entry(root.provider)
            .or_insert_with(|| CloudProviderSummary {
                provider: root.provider,
                hydrated_bytes: 0,
                hydrated_files: 0,
                dataless_placeholders: 0,
                cache_bytes: 0,
                roots: Vec::new(),
            });
        if !entry.roots.contains(&root.path) {
            entry.roots.push(root.path);
        }
        entry.hydrated_bytes = entry.hydrated_bytes.saturating_add(acc.hydrated_bytes);
        entry.hydrated_files = entry.hydrated_files.saturating_add(acc.hydrated_files);
        entry.dataless_placeholders = entry
            .dataless_placeholders
            .saturating_add(acc.dataless_placeholders);
    }

    let cache_results: Vec<_> = internal_caches
        .into_par_iter()
        .filter_map(|cache| {
            if cancel.is_cancelled() {
                return None;
            }
            let (bytes, _files) = measure_path(&cache.path, cancel).ok()?;
            if bytes == 0 {
                return None;
            }
            Some((cache.provider, bytes))
        })
        .collect();

    for (provider, bytes) in cache_results {
        let entry = per_provider
            .entry(provider)
            .or_insert_with(|| CloudProviderSummary {
                provider,
                hydrated_bytes: 0,
                hydrated_files: 0,
                dataless_placeholders: 0,
                cache_bytes: 0,
                roots: Vec::new(),
            });
        entry.cache_bytes = entry.cache_bytes.saturating_add(bytes);
    }

    let ordered_providers = [
        CloudProvider::ICloud,
        CloudProvider::OneDrive,
        CloudProvider::Dropbox,
        CloudProvider::GoogleDrive,
        CloudProvider::Other,
    ];

    let mut summary = CloudStorageSummary::default();
    for provider in ordered_providers {
        if let Some(mut info) = per_provider.remove(&provider) {
            info.roots.sort();
            summary.total_hydrated_bytes = summary
                .total_hydrated_bytes
                .saturating_add(info.hydrated_bytes);
            summary.total_hydrated_files = summary
                .total_hydrated_files
                .saturating_add(info.hydrated_files);
            summary.total_dataless_placeholders = summary
                .total_dataless_placeholders
                .saturating_add(info.dataless_placeholders);
            summary.total_cache_bytes = summary.total_cache_bytes.saturating_add(info.cache_bytes);
            summary.providers.push(info);
        }
    }
    summary
}

/// Scans `root` for hydrated regular files (`>= min_bytes`, `>= min_age_days` old,
/// and NOT already dataless placeholders) suitable for [`CleanMethod::CloudDehydrate`].
pub fn scan_hydratable_cloud_files_in(
    root: &Path,
    provider: CloudProvider,
    min_bytes: u64,
    min_age_days: u64,
    cancel: &CancellationToken,
) -> Vec<CleanItem> {
    if !is_real_dir(root) || is_protected_cleaner_target(root) {
        return Vec::new();
    }

    #[derive(Clone, Copy)]
    struct HydrateWalkCriteria {
        provider: CloudProvider,
        min_bytes: u64,
        min_age_days: u64,
        min_age: Duration,
        now: SystemTime,
    }

    let criteria = HydrateWalkCriteria {
        provider,
        min_bytes,
        min_age_days,
        min_age: Duration::from_secs(min_age_days.saturating_mul(86_400)),
        now: SystemTime::now(),
    };

    fn walk_hydratable_dir(
        start_dir: PathBuf,
        root: &Path,
        criteria: HydrateWalkCriteria,
        cancel: &CancellationToken,
    ) -> Vec<CleanItem> {
        let mut items = Vec::new();
        let mut stack = vec![start_dir];
        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Ok(rd) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            let mut subdirs = Vec::new();
            for entry_res in rd {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                if should_skip_cloud_entry(&path) || is_protected_cleaner_target(&path) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if !is_cloud_placeholder_metadata(&meta) {
                        subdirs.push(path);
                    }
                    continue;
                }
                if !meta.is_file()
                    || is_cloud_placeholder_metadata(&meta)
                    || is_windows_pinned_cloud_metadata(&meta)
                {
                    continue;
                }
                let size_bytes = meta.len();
                if size_bytes < criteria.min_bytes {
                    continue;
                }
                let Ok(mtime) = meta.modified() else {
                    continue;
                };
                if !criteria
                    .now
                    .duration_since(mtime)
                    .is_ok_and(|age| age >= criteria.min_age)
                {
                    continue;
                }
                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "cloud-file".to_string());
                let size_mib = size_bytes as f64 / (1024.0 * 1024.0);

                items.push(CleanItem {
                    id: make_item_id("system.cloud_dehydrate", &path.to_string_lossy()),
                    cleaner_id: "system.cloud_dehydrate".to_string(),
                    label: format!(
                        "{} local copy: {file_name}",
                        criteria.provider.display_name()
                    ),
                    path,
                    allowed_root: Some(root.to_path_buf()),
                    size_bytes,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::CloudDehydrate,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some(format!(
                        "Evicts local SSD blocks via OS cloud provider ({}); authoritative cloud copy is preserved and re-downloads on demand ({size_mib:.1} MiB, >= {}d untouched)",
                        criteria.provider.display_name(),
                        criteria.min_age_days
                    )),
                });
            }
            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let sub = subdirs
                    .into_par_iter()
                    .flat_map(|s| walk_hydratable_dir(s, root, criteria, cancel))
                    .collect::<Vec<_>>();
                items.extend(sub);
            } else {
                stack.extend(subdirs);
            }
        }
        items
    }

    let mut items = walk_hydratable_dir(root.to_path_buf(), root, criteria, cancel);
    items.sort_by(|a, b| a.path.cmp(&b.path));
    items
}

fn is_windows_pinned_cloud_metadata(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
        (meta.file_attributes() & FILE_ATTRIBUTE_PINNED) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn should_skip_cloud_entry(path: &Path) -> bool {
    for comp in path.components() {
        let seg = comp.as_os_str().to_string_lossy();
        if seg.eq_ignore_ascii_case(".dropbox.cache")
            || seg.eq_ignore_ascii_case(".git")
            || seg.eq_ignore_ascii_case(".trash")
            || seg.eq_ignore_ascii_case(".ds_store")
            || seg.eq_ignore_ascii_case("desktop.ini")
        {
            return true;
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".tmp") || lower.ends_with(".partial") || lower.ends_with(".download") {
            return true;
        }
    }
    false
}

fn discover_cloud_sync_roots(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> Vec<CloudSyncRoot> {
    let mut roots = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();

    // 1. macOS iCloud Drive & FileProvider CloudStorage roots
    if let Some(icloud) = paths.expand_template("~/Library/Mobile Documents/com~apple~CloudDocs")
        && is_real_dir(&icloud)
        && seen.insert(icloud.clone())
    {
        roots.push(CloudSyncRoot {
            provider: CloudProvider::ICloud,
            path: icloud,
            dehydrate_capable: true,
        });
    }

    if let Some(cloud_storage_glob) = paths.expand_template("~/Library/CloudStorage/*")
        && let Ok(matched) = expand_glob_path_with_cancel(&cloud_storage_glob, cancel)
    {
        for dir in matched {
            if is_real_dir(&dir) && seen.insert(dir.clone()) {
                let provider = detect_cloud_provider_for_path(&dir).unwrap_or(CloudProvider::Other);
                roots.push(CloudSyncRoot {
                    provider,
                    path: dir,
                    dehydrate_capable: true,
                });
            }
        }
    }

    // 2. OneDrive roots (~/OneDrive, ~/OneDrive - *, and Windows %OneDrive*%)
    for tmpl in ["~/OneDrive", "~/OneDrive - *"] {
        if let Some(expanded) = paths.expand_template(tmpl)
            && let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel)
        {
            for dir in matched {
                if is_real_dir(&dir) && seen.insert(dir.clone()) {
                    roots.push(CloudSyncRoot {
                        provider: CloudProvider::OneDrive,
                        path: dir,
                        dehydrate_capable: true,
                    });
                }
            }
        }
    }

    for env_key in ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"] {
        if let Some(val) = std::env::var_os(env_key) {
            let candidate = PathBuf::from(val);
            if should_use_host_onedrive_env(&paths.home, &candidate)
                && is_real_dir(&candidate)
                && seen.insert(candidate.clone())
            {
                roots.push(CloudSyncRoot {
                    provider: CloudProvider::OneDrive,
                    path: candidate,
                    dehydrate_capable: true,
                });
            }
        }
    }

    // 3. Cross-platform Dropbox user root (counted in summary; dehydration only when FileProvider)
    if let Some(dropbox) = paths.expand_template("~/Dropbox")
        && is_real_dir(&dropbox)
        && seen.insert(dropbox.clone())
    {
        roots.push(CloudSyncRoot {
            provider: CloudProvider::Dropbox,
            path: dropbox,
            dehydrate_capable: false,
        });
    }

    roots
}

fn should_use_host_onedrive_env(configured_home: &Path, env_path: &Path) -> bool {
    if env_path.starts_with(configured_home) {
        return true;
    }
    if !cfg!(target_os = "windows") {
        return false;
    }
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .is_some_and(|real_home| real_home == configured_home)
}

fn discover_cloud_internal_caches(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> Vec<CloudInternalCache> {
    let mut caches = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    let cache_specs: &[(&str, CloudProvider, &str)] = &[
        (
            "~/Dropbox/.dropbox.cache",
            CloudProvider::Dropbox,
            "Dropbox Local Sync Cache (.dropbox.cache)",
        ),
        (
            "~/Library/CloudStorage/Dropbox*/.dropbox.cache",
            CloudProvider::Dropbox,
            "Dropbox FileProvider Cache (.dropbox.cache)",
        ),
        (
            "~/Library/Application Support/Google/DriveFS/*/content_cache",
            CloudProvider::GoogleDrive,
            "Google DriveFS Content Cache",
        ),
        (
            "~/Library/Application Support/Google/DriveFS/content_cache",
            CloudProvider::GoogleDrive,
            "Google DriveFS Content Cache",
        ),
        (
            "%LOCALAPPDATA%/Google/DriveFS/*/content_cache",
            CloudProvider::GoogleDrive,
            "Google DriveFS Content Cache",
        ),
        (
            "%LOCALAPPDATA%/Google/DriveFS/content_cache",
            CloudProvider::GoogleDrive,
            "Google DriveFS Content Cache",
        ),
    ];

    for &(tmpl, provider, label) in cache_specs {
        if cancel.is_cancelled() {
            break;
        }
        let Some(expanded) = paths.expand_template(tmpl) else {
            continue;
        };
        let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel) else {
            continue;
        };
        for p in matched {
            if is_real_dir(&p) && seen.insert(p.clone()) {
                caches.push(CloudInternalCache {
                    provider,
                    label,
                    path: p,
                });
            }
        }
    }

    caches
}

#[async_trait]
impl CleanerModule for CloudDehydrationCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.cloud_dehydrate".to_string(),
            name: "Cloud Sync Local Cache Dehydrator".to_string(),
            description: "Evicts local SSD blocks of aged hydrated cloud files (iCloud, OneDrive, FileProvider) without deleting cloud copies, and clears internal cloud sync caches"
                .to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let os_supports_dehydrate = matches!(
            ctx.profile.os,
            OsKind::MacOs { .. } | OsKind::Windows { .. }
        );
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let min_bytes = self.min_bytes;
        let min_age_days = self.min_age_days;
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut items = Vec::new();
            let mut seen_paths: HashSet<PathBuf> = HashSet::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            if os_supports_dehydrate {
                let roots = discover_cloud_sync_roots(&paths, &cancel_bg);
                for root in roots {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    if !root.dehydrate_capable || is_excluded(&root.path, &excludes) {
                        continue;
                    }
                    let candidates = scan_hydratable_cloud_files_in(
                        &root.path,
                        root.provider,
                        min_bytes,
                        min_age_days,
                        &cancel_bg,
                    );
                    for item in candidates {
                        if is_excluded(&item.path, &excludes) || !seen_paths.insert(item.path.clone())
                        {
                            continue;
                        }
                        total_files = total_files.saturating_add(item.file_count);
                        total_bytes = total_bytes.saturating_add(item.size_bytes);
                        items.push(item);
                    }
                }
            }

            let internal_caches = discover_cloud_internal_caches(&paths, &cancel_bg);
            for cache in internal_caches {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cache.path, &excludes)
                    || is_protected_cleaner_target(&cache.path)
                    || !seen_paths.insert(cache.path.clone())
                {
                    continue;
                }
                let (size_bytes, file_count) = measure_path(&cache.path, &cancel_bg)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let (guard_process_names, risk) = match cache.provider {
                    CloudProvider::Dropbox => (
                        vec![
                            "Dropbox".to_string(),
                            "dropbox".to_string(),
                            "Dropbox.exe".to_string(),
                        ],
                        RiskLevel::Safe,
                    ),
                    CloudProvider::GoogleDrive => (
                        vec![
                            "Google Drive".to_string(),
                            "GoogleDriveFS.exe".to_string(),
                        ],
                        RiskLevel::Moderate,
                    ),
                    CloudProvider::OneDrive => (
                        vec![
                            "OneDrive".to_string(),
                            "OneDrive.exe".to_string(),
                            "onedrive".to_string(),
                        ],
                        RiskLevel::Safe,
                    ),
                    _ => (Vec::new(), RiskLevel::Safe),
                };
                let active_pids = matching_process_pids(&processes, &guard_process_names);

                items.push(CleanItem {
                    id: make_item_id("system.cloud_dehydrate", &cache.path.to_string_lossy()),
                    cleaner_id: "system.cloud_dehydrate".to_string(),
                    label: cache.label.to_string(),
                    allowed_root: cache.path.parent().map(Path::to_path_buf),
                    path: cache.path,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids,
                    activity: None,
                    guard_process_names,
                    guard_app_label: Some(cache.provider.display_name().to_string()),
                    notes: Some(format!(
                        "Internal {} local cache only; authoritative cloud and synced user files are preserved",
                        cache.provider.display_name()
                    )),
                });
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.cloud_dehydrate", total_files, total_bytes);
        }

        Ok(items)
    }
}
