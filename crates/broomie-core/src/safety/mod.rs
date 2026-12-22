pub(in crate::safety) use std::collections::HashSet;
pub(in crate::safety) use std::fs::OpenOptions;
pub(in crate::safety) use std::io::{Read, Seek, SeekFrom, Write};
pub(in crate::safety) use std::path::{Component, Path, PathBuf};
pub(in crate::safety) use std::process::{Command, Stdio};
pub(in crate::safety) use std::sync::atomic::{AtomicU64, Ordering};
pub(in crate::safety) use std::time::{Duration, Instant};

pub(in crate::safety) use broomie_analyzer::{AppRemnant, BasketItem, LargeFileEntry};
pub(in crate::safety) use broomie_cleaners::fs_util::{
    collect_ephemeral_cache_roots, is_ephemeral_build_cache_env_at,
    is_ephemeral_build_cache_env_under_roots, is_ephemeral_cache_git_at,
    is_ephemeral_cache_git_under_roots, is_ephemeral_env_build_cache_root,
    is_ephemeral_git_cache_root, is_excluded, is_protected_credential_component_name,
    is_protected_env_component_name, load_plain_whitelist_file,
};
pub(in crate::safety) use broomie_cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
    execute_sqlite_domain_prune, execute_sqlite_vacuum, matching_process_pids,
};
pub(in crate::safety) use broomie_platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, ElevationTool,
    PrivilegeLevel, ProcessInfo, ProcessInspector, StandardPaths,
};
pub(in crate::safety) use broomie_storage::{AuditRecord, StorageDb};
pub(in crate::safety) use chrono::Utc;
pub(in crate::safety) use tokio_util::sync::CancellationToken;

pub(in crate::safety) use crate::config::DeletionMode;
pub(in crate::safety) use crate::error::{BroomieError, SafetyError};
pub(in crate::safety) use crate::events::{CleanItemOutcome, CleanSummary};

mod executor;
mod guards;
mod path_policy;
mod script_ledger;
mod staging;
#[cfg(all(target_os = "linux", feature = "mutating-engine"))]
mod trash_fallback;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(in crate::safety) use executor::*;
#[allow(unused_imports)]
pub(in crate::safety) use guards::*;
#[allow(unused_imports)]
pub(in crate::safety) use path_policy::*;
#[allow(unused_imports)]
pub(in crate::safety) use script_ledger::*;
pub use script_ledger::{
    cli_command_supports_safe_dir_fallback, is_valid_docker_context_name,
    validate_git_optimize_args, write_clean_report_ledger,
};
pub(crate) use script_ledger::{
    is_cli_tool_unavailable, run_bounded_cli_command, sanitize_cli_shim_error,
};
pub(crate) use staging::StagingPolicy;
#[allow(unused_imports)]
pub(in crate::safety) use staging::*;
pub use staging::{STAGING_DIR_PREFIX, flush_pending_staging_drains};

pub(super) static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

static SAFETY_CLEAN_POOL: std::sync::OnceLock<Option<std::sync::Arc<rayon::ThreadPool>>> =
    std::sync::OnceLock::new();
#[cfg(unix)]
pub(super) static ACTIVE_PARALLEL_DIR_FDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(unix)]
pub(super) const MAX_PARALLEL_DIR_FDS: usize = 96;

thread_local! {
    static IN_SAFETY_CLEAN_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn shared_safety_clean_pool() -> Option<&'static std::sync::Arc<rayon::ThreadPool>> {
    SAFETY_CLEAN_POOL
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            let threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(4, 6));
            #[cfg(target_os = "windows")]
            let threads = 4usize;
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(4, 8));

            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|idx| format!("broomie-safety-{idx}"))
                .start_handler(|_| IN_SAFETY_CLEAN_POOL.with(|c| c.set(true)))
                .exit_handler(|_| IN_SAFETY_CLEAN_POOL.with(|c| c.set(false)))
                .build()
                .map(std::sync::Arc::new)
                .ok()
        })
        .as_ref()
}

pub(super) fn run_in_safety_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    if IN_SAFETY_CLEAN_POOL.with(|c| c.get()) {
        return f();
    }
    if let Some(pool) = shared_safety_clean_pool() {
        pool.install(f)
    } else {
        f()
    }
}

#[cfg(unix)]
pub(super) struct ParallelDirFdGuard;

#[cfg(unix)]
impl ParallelDirFdGuard {
    pub(super) fn try_acquire() -> Option<Self> {
        let cur = ACTIVE_PARALLEL_DIR_FDS.load(Ordering::Relaxed);
        if cur >= MAX_PARALLEL_DIR_FDS {
            return None;
        }
        ACTIVE_PARALLEL_DIR_FDS.fetch_add(1, Ordering::Relaxed);
        Some(Self)
    }
}

#[cfg(unix)]
impl Drop for ParallelDirFdGuard {
    fn drop(&mut self) {
        ACTIVE_PARALLEL_DIR_FDS.fetch_sub(1, Ordering::Relaxed);
    }
}

thread_local! {
    pub(super) static WHITELIST_SNAPSHOT: std::cell::RefCell<Option<std::sync::Arc<Vec<String>>>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII guard clearing the per-thread whitelist snapshot when the outermost walk finishes.
pub(super) struct WhitelistScope {
    pub(super) owner: bool,
}

impl Drop for WhitelistScope {
    fn drop(&mut self) {
        if self.owner {
            WHITELIST_SNAPSHOT.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }
}

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` (NTFS junctions, volume mount points, symlinks, and
/// cloud placeholders).
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` when Win32 file attributes mark a reparse point.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn attrs_indicate_reparse_point(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Returns `true` when `meta` (from `symlink_metadata`) is a symlink or, on Windows, ANY reparse
/// point (NTFS directory junction / volume mount point), which Rust reports as `is_dir()` and
/// `!is_symlink()`. Such entries must never be recursed into (CORE-01).
pub(super) fn is_link_like(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || attrs_indicate_reparse_point(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const ELEVATION_VALIDATE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const ELEVATION_TIMEOUT: Duration = Duration::from_secs(300);

pub(super) const MAX_BASKET_INSPECT_ENTRIES: usize = 200_000;
pub(super) const MAX_BASKET_RISK_SAMPLES: usize = 10;

/// Root-scoped descendant exemption policy applied *only* when inspecting or deleting inside a
/// validated directory root. Never affects top-level target checks.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct DescendantExemptionPolicy {
    pub(super) allow_ephemeral_git: bool,
    pub(super) allow_ephemeral_env: bool,
    pub(super) allow_package_cache_env: bool,
    pub(super) allow_user_confirmed_project_markers: bool,
}

/// Risk classification produced by [`SafetyGuard::inspect_basket_item_risks`] for a staged
/// Space Lens Collector Basket item before confirmation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BasketItemRiskReport {
    pub path: PathBuf,
    /// Non-overridable SafetyGuard block reason (OS/home/ancestor/credential/mount/swap/escape).
    pub hard_blocked_reason: Option<String>,
    /// Bounded sample of nested `.git` marker paths discovered under this directory.
    pub nested_git_samples: Vec<PathBuf>,
    /// Total nested `.git` marker count discovered under this directory.
    pub nested_git_count: usize,
    /// Bounded sample of nested `.env*` secret paths discovered under this directory.
    pub nested_env_samples: Vec<PathBuf>,
    /// Total nested `.env*` secret path count discovered under this directory.
    pub nested_env_count: usize,
    /// `true` when directory inspection hit the entry cap before exhausting the subtree.
    pub scan_truncated: bool,
    /// `true` when this staged item is a cloud-only dataless placeholder (`0 B` local).
    #[serde(default)]
    pub is_cloud_placeholder: bool,
    /// Detected cloud provider display name (e.g. `"OneDrive"`, `"iCloud Drive"`), if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
}

impl BasketItemRiskReport {
    /// Returns `true` when any nested `.git` or `.env*` markers were discovered inside the item.
    pub fn has_nested_project_markers(&self) -> bool {
        self.nested_git_count > 0 || self.nested_env_count > 0
    }
}

/// Enforces protected paths, symlink containment, active-process guards, privilege checks,
/// Trash-by-default deletion, and SQLite audit logging.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    pub(super) exact_protected: Vec<PathBuf>,
    pub(super) prefix_protected: Vec<PathBuf>,
    pub(super) win_prefix_protected: Vec<String>,
    pub(super) ephemeral_cache_roots: Vec<PathBuf>,
    pub(super) ephemeral_root_segments: Vec<Vec<String>>,
    pub(super) home_prefix_segments: Vec<Vec<String>>,
    pub(super) home_dir: PathBuf,
    pub(super) home_norm_lower: String,
    pub(super) canon_home_norm_lower: Option<String>,
    pub(super) privilege: PrivilegeLevel,
    pub(super) paths: StandardPaths,
    #[cfg(test)]
    pub(super) test_cloud_placeholders: HashSet<PathBuf>,
    #[cfg(test)]
    pub(super) test_force_staging_exdev: bool,
}

impl SafetyGuard {
    /// Builds a [`SafetyGuard`] configured for `paths` and `privilege`.
    pub fn new(paths: &StandardPaths, privilege: PrivilegeLevel) -> Self {
        let home_norm = lexical_normalize(&paths.home);
        let home_norm_lower = normalize_slashes_lower(&home_norm);
        let canon_home = std::fs::canonicalize(&paths.home).ok();
        let canon_home_norm_lower = canon_home
            .as_ref()
            .map(|p| normalize_slashes_lower(p))
            .filter(|s| s != &home_norm_lower);
        let mut exact_protected = vec![PathBuf::from("/"), home_norm.clone()];
        if let Some(ref ch) = canon_home
            && *ch != home_norm
        {
            exact_protected.push(ch.clone());
        }
        // Protect shared system temp/var roots themselves from direct deletion while allowing
        // validated children inside `/tmp/*` and `/var/tmp/*` to be cleaned with `allowed_root`.
        for raw in [
            "/tmp",
            "/var",
            "/var/tmp",
            "/private/tmp",
            "/private/var",
            "/private/var/tmp",
        ] {
            let p = PathBuf::from(raw);
            if !exact_protected.contains(&p) {
                exact_protected.push(p.clone());
            }
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !exact_protected.contains(&canon)
            {
                exact_protected.push(canon);
            }
        }

        let mut prefix_protected = Vec::new();
        for raw in UNIX_PROTECTED_PREFIXES {
            let p = PathBuf::from(raw);
            prefix_protected.push(p.clone());
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !prefix_protected.contains(&canon)
            {
                prefix_protected.push(canon);
            }
        }

        for cred in [".ssh", ".gnupg", ".aws"] {
            let p = home_norm.join(cred);
            prefix_protected.push(p.clone());
            if let Some(ref ch) = canon_home {
                let canon_cred = ch.join(cred);
                if !prefix_protected.contains(&canon_cred) {
                    prefix_protected.push(canon_cred);
                }
            }
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !prefix_protected.contains(&canon)
            {
                prefix_protected.push(canon);
            }
        }

        let win_prefix_protected =
            collect_windows_protected_prefixes_with(|var| std::env::var_os(var));

        let raw_ephemeral_roots = collect_ephemeral_cache_roots(paths);
        let mut ephemeral_cache_roots = Vec::with_capacity(raw_ephemeral_roots.len() * 2);
        for root in raw_ephemeral_roots {
            if !ephemeral_cache_roots.contains(&root) {
                ephemeral_cache_roots.push(root.clone());
            }
            if root.is_absolute() && !root.components().any(|c| matches!(c, Component::ParentDir)) {
                let canon = canonicalize_with_existing_prefix(&root);
                if !ephemeral_cache_roots.contains(&canon) {
                    ephemeral_cache_roots.push(canon);
                }
            }
        }
        let mut ephemeral_root_segments = Vec::new();
        for root in &ephemeral_cache_roots {
            let segs = normal_segments(root);
            if !segs.is_empty() && !ephemeral_root_segments.contains(&segs) {
                ephemeral_root_segments.push(segs);
            }
        }
        let mut home_prefix_segments = Vec::new();
        let home_segs = normal_segments(&home_norm);
        if !home_segs.is_empty() {
            home_prefix_segments.push(home_segs);
        }
        if let Some(ref ch) = canon_home {
            let canon_segs = normal_segments(ch);
            if !canon_segs.is_empty() && !home_prefix_segments.contains(&canon_segs) {
                home_prefix_segments.push(canon_segs);
            }
        }

        Self {
            exact_protected,
            prefix_protected,
            win_prefix_protected,
            ephemeral_cache_roots,
            ephemeral_root_segments,
            home_prefix_segments,
            home_dir: home_norm,
            home_norm_lower,
            canon_home_norm_lower,
            privilege,
            paths: paths.clone(),
            #[cfg(test)]
            test_cloud_placeholders: HashSet::new(),
            #[cfg(test)]
            test_force_staging_exdev: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_force_staging_exdev(mut self, force: bool) -> Self {
        self.test_force_staging_exdev = force;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_cloud_placeholders(
        mut self,
        paths: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        for p in paths {
            self.test_cloud_placeholders
                .insert(canonicalize_or_lexical(&p));
            self.test_cloud_placeholders.insert(p);
        }
        self
    }

    fn is_cloud_placeholder_path(&self, path: &Path) -> bool {
        #[cfg(test)]
        if self.test_cloud_placeholders.contains(path) {
            return true;
        }
        broomie_platform::is_cloud_placeholder(path)
    }

    fn is_cloud_placeholder_metadata_path(
        &self,
        path: &Path,
        metadata: &std::fs::Metadata,
    ) -> bool {
        #[cfg(test)]
        if self.test_cloud_placeholders.contains(path) {
            return true;
        }
        broomie_platform::is_cloud_placeholder_metadata_at(path, metadata)
    }

    #[cfg(unix)]
    fn is_unix_stat_cloud_placeholder_entry(
        &self,
        path: &Path,
        st: &nix::sys::stat::FileStat,
    ) -> bool {
        #[cfg(test)]
        if self.test_cloud_placeholders.contains(path) {
            return true;
        }
        is_unix_stat_cloud_placeholder(path, st)
    }

    /// Returns the `StandardPaths` associated with this safety guard.
    pub fn paths(&self) -> &StandardPaths {
        &self.paths
    }

    pub fn privilege(&self) -> PrivilegeLevel {
        self.privilege
    }

    /// Returns the configured user home directory.
    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }
}

/// Breakdown of selected clean items by Trash vs non-trashable elevated vs Cloud Dehydrate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanBatchModeBreakdown {
    pub trash_user_count: usize,
    pub elevated_permanent_count: usize,
    pub cloud_dehydrate_count: usize,
}

/// Classifies `items` into user-trashable, non-trashable elevated, and cloud-dehydrate counts.
#[must_use]
pub fn classify_clean_batch_modes(
    items: &[CleanItem],
    privilege: PrivilegeLevel,
) -> CleanBatchModeBreakdown {
    let mut out = CleanBatchModeBreakdown::default();
    for item in items {
        if privilege == PrivilegeLevel::User && item.requires_elevation.is_some() {
            out.elevated_permanent_count += 1;
        } else if matches!(item.method, CleanMethod::CloudDehydrate) {
            out.cloud_dehydrate_count += 1;
        } else {
            out.trash_user_count += 1;
        }
    }
    out
}

/// Converts an [`AppRemnant`] into a [`CleanItem`] routed through [`SafetyGuard`].
pub fn clean_item_from_remnant(remnant: &AppRemnant) -> CleanItem {
    CleanItem {
        id: format!("remnant:{}", remnant.path.to_string_lossy()),
        cleaner_id: "uninstaller.remnant".to_string(),
        label: format!("{} ({:?})", remnant.app_name, remnant.kind),
        path: remnant.path.clone(),
        allowed_root: remnant.path.parent().map(Path::to_path_buf),
        size_bytes: remnant.size_bytes,
        file_count: 1,
        category: CleanerCategory::Remnant,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(format!(
            "Leftover {:?} data for {}",
            remnant.kind, remnant.app_name
        )),
    }
}

/// Converts a duplicate file path into a [`CleanItem`] routed through [`SafetyGuard`].
pub fn clean_item_from_duplicate_path(path: &Path, size_bytes: u64, group_hash: &str) -> CleanItem {
    let short_hash: String = group_hash.chars().take(12).collect();
    CleanItem {
        id: format!("duplicate:{short_hash}:{}", path.to_string_lossy()),
        cleaner_id: "analyzer.duplicates".to_string(),
        label: format!(
            "Duplicate ({short_hash}): {}",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.to_string_lossy().into_owned())
        ),
        path: path.to_path_buf(),
        allowed_root: path.parent().map(Path::to_path_buf),
        size_bytes,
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
        notes: Some(format!("BLAKE3 group {group_hash}")),
    }
}

/// Converts an empty directory or broken symlink into a [`CleanItem`] routed through [`SafetyGuard`].
pub fn clean_item_from_hygiene_path(path: &Path, is_broken_symlink: bool) -> CleanItem {
    let kind = if is_broken_symlink {
        "Broken Symlink"
    } else {
        "Empty Directory"
    };
    CleanItem {
        id: format!("hygiene:{}", path.to_string_lossy()),
        cleaner_id: "analyzer.hygiene".to_string(),
        label: format!("{kind}: {}", path.display()),
        path: path.to_path_buf(),
        allowed_root: if is_broken_symlink {
            None
        } else {
            path.parent().map(Path::to_path_buf)
        },
        size_bytes: 0,
        file_count: 1,
        category: CleanerCategory::Disk,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(kind.to_string()),
    }
}

/// Converts a [`LargeFileEntry`] into a [`CleanItem`] routed through [`SafetyGuard`].
pub fn clean_item_from_large_file(entry: &LargeFileEntry) -> CleanItem {
    CleanItem {
        id: format!("large_file:{}", entry.path.to_string_lossy()),
        cleaner_id: "analyzer.large_old".to_string(),
        label: format!(
            "Large File ({}d old): {}",
            entry.age_days,
            entry
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.path.to_string_lossy().into_owned())
        ),
        path: entry.path.clone(),
        allowed_root: entry.path.parent().map(Path::to_path_buf),
        size_bytes: entry.local_bytes(),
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
        notes: Some(format!("Modified at {}", entry.modified_at.to_rfc3339())),
    }
}

/// Converts a space-lens [`BasketItem`] into a [`CleanItem`] routed through [`SafetyGuard`].
pub fn clean_item_from_basket_item(item: &BasketItem) -> CleanItem {
    CleanItem {
        id: format!("basket:{}", item.path.to_string_lossy()),
        cleaner_id: "space_lens_basket".to_string(),
        label: format!(
            "Basket ({:?}): {}",
            item.category,
            item.path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| item.path.to_string_lossy().into_owned())
        ),
        path: item.path.clone(),
        allowed_root: item.path.parent().map(Path::to_path_buf),
        size_bytes: item.size_bytes,
        file_count: 1,
        category: CleanerCategory::Disk,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(format!(
            "Space-lens collector basket ({}, {:?})",
            if item.is_dir { "directory" } else { "file" },
            item.category
        )),
    }
}

#[cfg(not(unix))]
pub(super) fn remove_symlink(path: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::remove_file(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            let is_dir = (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0;
            return win32_fast_delete_entry(path, is_dir);
        }
        match win32_fast_delete_entry(path, false) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                win32_fast_delete_entry(path, true)
            }
            Err(err) => Err(err),
        }
    }
}

pub(super) const VANISHED_SKIP_REASON: &str = "Target already removed (no longer exists)";
pub(super) const ACTIVE_MODIFICATION_SKIP_REASON: &str =
    "Directory is actively being modified by another process (skipped)";

pub(super) fn is_not_found_io_err(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound
}

pub(super) fn is_not_found_safety_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Io { source, .. } if is_not_found_io_err(source))
}

pub(super) fn is_directory_not_empty_io_err(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::DirectoryNotEmpty {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(nix::errno::Errno::ENOTEMPTY as i32) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_DIR_NOT_EMPTY as i32) {
        return true;
    }
    false
}

pub(super) fn is_directory_not_empty_safety_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Io { source, .. } if is_directory_not_empty_io_err(source))
}

#[cfg(feature = "mutating-engine")]
pub(super) fn is_directory_not_empty_trash_err(err: &trash::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("directory not empty")
        || msg.contains("enotempty")
        || msg.contains("os error 39")
        || msg.contains("error_dir_not_empty")
}

pub(super) fn is_dependency_package_cache_root_segments(segs: &[String]) -> bool {
    for (i, seg) in segs.iter().enumerate() {
        if seg == "node_modules" || seg == ".pnpm-store" {
            return true;
        }
        let next = segs.get(i + 1).map(String::as_str);
        let third = segs.get(i + 2).map(String::as_str);
        if seg == "go" && next == Some("pkg") && third == Some("mod") {
            return true;
        }
        if seg == ".cargo" && next == Some("registry") {
            return true;
        }
        if seg == ".bun" && next == Some("install") && third == Some("cache") {
            return true;
        }
        if seg == "pnpm" && next == Some("store") {
            return true;
        }
    }
    false
}

pub(super) fn is_dependency_package_cache_env_at(
    segments: &[String],
    env_idx: usize,
    base_idx: usize,
) -> bool {
    if env_idx <= base_idx {
        return false;
    }
    for i in base_idx..env_idx {
        let cur = segments[i].as_str();
        let next = segments.get(i + 1).map(String::as_str);
        let third = segments.get(i + 2).map(String::as_str);
        if (cur == "node_modules" || cur == ".pnpm-store") && i + 1 < env_idx {
            return true;
        }
        if cur == "pnpm" && next == Some("store") && i + 2 < env_idx {
            return true;
        }
        if cur == "go" && next == Some("pkg") && third == Some("mod") && i + 3 < env_idx {
            return true;
        }
        if cur == ".cargo" && next == Some("registry") && i + 2 < env_idx {
            return true;
        }
        if cur == ".bun" && next == Some("install") && third == Some("cache") && i + 3 < env_idx {
            return true;
        }
    }
    false
}

pub(super) fn safety_io_error_code(source: &std::io::Error) -> &'static str {
    if source.raw_os_error() == Some(1) || source.kind() == std::io::ErrorKind::PermissionDenied {
        "FS_EPERM"
    } else {
        "FS_IO"
    }
}

pub(super) fn log_safety_io_failure(item: &CleanItem, mode_label: &str, err: &SafetyError) {
    if let SafetyError::Io { path, source } = err {
        tracing::warn!(
            item_id = %item.id,
            cleaner = %item.cleaner_id,
            path = %path.display(),
            mode = mode_label,
            io_kind = ?source.kind(),
            os_errno = source.raw_os_error(),
            error_code = safety_io_error_code(source),
            %source,
            "clean target safety I/O failure"
        );
    }
}

pub(super) fn format_safety_error_for_outcome(err: &SafetyError) -> String {
    if let SafetyError::Io { source, .. } = err {
        if let Some(code) = source.raw_os_error() {
            return format!("{err} (errno={code}, {:?})", source.kind());
        }
        return format!("{err} ({:?})", source.kind());
    }
    err.to_string()
}

pub(super) fn safety_to_broomie(err: SafetyError) -> BroomieError {
    match err {
        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. } => {
            BroomieError::SafetyViolation(err)
        }
        SafetyError::Io {
            ref path,
            ref source,
        } => {
            tracing::warn!(
                path = %path.display(),
                io_kind = ?source.kind(),
                os_errno = source.raw_os_error(),
                error_code = safety_io_error_code(source),
                %source,
                "clean target I/O failure"
            );
            BroomieError::Other(format_safety_error_for_outcome(&err))
        }
        other => BroomieError::Other(other.to_string()),
    }
}

#[cfg(all(target_os = "macos", feature = "mutating-engine"))]
pub(crate) fn build_macos_trash_context() -> trash::TrashContext {
    use trash::macos::{DeleteMethod as MacTrashMethod, TrashContextExtMacos};
    let mut ctx = trash::TrashContext::new();
    // Avoid `DeleteMethod::Finder` (`osascript` AppleScript), which raises
    // `(-15260) The Finder is busy` on multi-item cleanups and triggers Finder Automation prompts.
    ctx.set_delete_method(MacTrashMethod::NsFileManager);
    ctx
}

/// Moves `target` to the OS Trash using the safest native backend (`NSFileManager` on macOS).
#[cfg(feature = "mutating-engine")]
pub fn trash_path_platform_safe(target: &Path) -> Result<(), trash::Error> {
    #[cfg(target_os = "macos")]
    {
        build_macos_trash_context().delete(target)
    }
    #[cfg(not(target_os = "macos"))]
    {
        match trash::delete(target) {
            Ok(()) => Ok(()),
            Err(err) => {
                #[cfg(target_os = "linux")]
                if trash_fallback::is_trash_quota_or_space_error(&err)
                    && trash_fallback::move_to_linux_home_trash(target).is_ok()
                {
                    return Ok(());
                }
                Err(err)
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub(super) fn execute_native_recycle_bin(
    _path: &Path,
    estimated_bytes: u64,
) -> Result<(String, u64), BroomieError> {
    use windows_sys::Win32::UI::Shell::{
        SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW,
    };

    // SAFETY: Passing null `hwnd` and null `pszRootPath` empties the Windows Recycle Bin across
    // all drives with no confirmation UI, progress UI, or sound.
    let hr = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            std::ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    const E_UNEXPECTED_EMPTY: i32 = 0x8000_FFFF_u32 as i32;
    if hr == 0 {
        Ok(("Emptied".to_string(), estimated_bytes))
    } else if hr == E_UNEXPECTED_EMPTY {
        // Windows returns E_UNEXPECTED when the Recycle Bin is already empty.
        Ok(("Emptied".to_string(), 0))
    } else {
        Err(BroomieError::Other(format!(
            "SHEmptyRecycleBinW failed with HRESULT 0x{:08X}",
            hr as u32
        )))
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn execute_native_recycle_bin(
    _path: &Path,
    _estimated_bytes: u64,
) -> Result<(String, u64), BroomieError> {
    Err(BroomieError::Other(
        "native Recycle Bin API (SHEmptyRecycleBinW) is only supported on Windows".to_string(),
    ))
}

/// Default execution timeout for user-defined custom disk action hooks.
pub const CUSTOM_DISK_HOOK_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum captured stdout/stderr bytes per stream for a custom disk action hook (64 KiB).
pub const MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES: usize = 64 * 1024;

/// Output captured from a shell-free [`execute_custom_disk_hook`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomDiskHookOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

fn basename_any_os(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

fn is_disallowed_shell_program(program: &str) -> bool {
    let file_name = basename_any_os(program).to_ascii_lowercase();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "csh"
            | "tcsh"
            | "ash"
            | "mksh"
            | "cmd"
            | "powershell"
            | "pwsh"
    )
}

fn is_env_wrapper_program(program: &str) -> bool {
    let file_name = basename_any_os(program).to_ascii_lowercase();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    stem == "env"
}

fn validate_no_env_wrapped_shell(argv: &[String]) -> Result<(), BroomieError> {
    let mut idx = 0usize;
    while idx < argv.len() && is_env_wrapper_program(&argv[idx]) {
        idx += 1;
        let mut parsing_flags = true;
        while idx < argv.len() {
            let tok = &argv[idx];
            if parsing_flags {
                if tok == "--" {
                    parsing_flags = false;
                    idx += 1;
                    continue;
                }
                if tok == "-S"
                    || tok.starts_with("-S")
                    || tok == "--split-string"
                    || tok.starts_with("--split-string=")
                {
                    return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                        path: PathBuf::from(tok),
                        reason: "custom disk hooks forbid `env -S` / `--split-string`".to_string(),
                    }));
                }
                if matches!(
                    tok.as_str(),
                    "-u" | "-C" | "-a" | "--unset" | "--chdir" | "--argv0"
                ) {
                    idx = idx.saturating_add(2);
                    continue;
                }
                if tok.starts_with("--") {
                    idx += 1;
                    continue;
                }
                if tok.starts_with('-') && tok.len() > 1 {
                    let mut consumes_next = false;
                    let chars: Vec<char> = tok[1..].chars().collect();
                    for (ci, &ch) in chars.iter().enumerate() {
                        if ch == 'S' {
                            return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                                path: PathBuf::from(tok),
                                reason: "custom disk hooks forbid `env -S` / `--split-string`"
                                    .to_string(),
                            }));
                        }
                        if matches!(ch, 'u' | 'C' | 'a') {
                            // If no attached value follows in this token, the next argv token is the value.
                            if ci + 1 == chars.len() {
                                consumes_next = true;
                            }
                            break;
                        }
                    }
                    idx = idx.saturating_add(if consumes_next { 2 } else { 1 });
                    continue;
                }
            }
            if let Some((key, _)) = tok.split_once('=')
                && !key.is_empty()
            {
                idx += 1;
                continue;
            }
            break;
        }
        if let Some(cmd_tok) = argv.get(idx) {
            if is_disallowed_shell_program(cmd_tok) {
                return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                    path: PathBuf::from(cmd_tok),
                    reason: format!(
                        "custom disk hooks execute shell-free argv directly; env-wrapped shell '{cmd_tok}' is forbidden"
                    ),
                }));
            }
            if !is_env_wrapper_program(cmd_tok) {
                break;
            }
        }
    }
    Ok(())
}

/// Tokenizes a custom disk action hook `command_template` into a shell-free `argv` vector.
///
/// Supports single quotes, double quotes (with `\"`/`\\` escapes), and outside-quote backslash
/// escapes; rejects NUL bytes, unclosed quotes, empty commands, and shell interpreters (`sh`,
/// `bash`, `zsh`, `cmd`, `powershell`, `pwsh`, etc.).
pub fn parse_custom_disk_hook_argv(template: &str) -> Result<Vec<String>, BroomieError> {
    if template.contains('\0') {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: PathBuf::new(),
            reason: "custom hook template cannot contain NUL bytes".to_string(),
        }));
    }

    let mut argv = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\')
                    {
                        current.push(chars.next().unwrap_or(next));
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None => {
                if ch.is_whitespace() {
                    if in_token {
                        argv.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' && !cfg!(windows) {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                            path: PathBuf::new(),
                            reason: "trailing escape in custom hook template".to_string(),
                        }));
                    }
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
        }
    }

    if quote.is_some() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: PathBuf::new(),
            reason: "unclosed quote in custom hook template".to_string(),
        }));
    }
    if in_token {
        argv.push(current);
    }

    if argv.is_empty() || argv[0].is_empty() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: PathBuf::new(),
            reason: "custom hook command template is empty".to_string(),
        }));
    }
    if is_disallowed_shell_program(&argv[0]) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: PathBuf::from(&argv[0]),
            reason: format!(
                "custom disk hooks execute shell-free argv directly; shell interpreter '{}' is forbidden",
                argv[0]
            ),
        }));
    }
    validate_no_env_wrapped_shell(&argv)?;

    Ok(argv)
}

fn substitute_disk_hook_placeholders(token: &str, p_val: &str, f_val: &str, d_val: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('p') => {
                    let _ = chars.next();
                    out.push_str(p_val);
                }
                Some('f') => {
                    let _ = chars.next();
                    out.push_str(f_val);
                }
                Some('d') => {
                    let _ = chars.next();
                    out.push_str(d_val);
                }
                _ => out.push(ch),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Tokenizes `command_template` and substitutes `%p` (full path), `%f` (filename), and `%d`
/// (parent directory) directly inside `argv` elements without shell interpolation.
pub fn build_custom_disk_hook_argv(
    command_template: &str,
    target_path: &Path,
) -> Result<(String, Vec<String>), BroomieError> {
    let tokens = parse_custom_disk_hook_argv(command_template)?;
    let mut iter = tokens.into_iter();
    let program = iter.next().ok_or_else(|| {
        BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: target_path.to_path_buf(),
            reason: "custom hook command template is empty".to_string(),
        })
    })?;
    if program.contains("%p") || program.contains("%f") || program.contains("%d") {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: target_path.to_path_buf(),
            reason: "custom hook executable path cannot use %p/%f/%d placeholders".to_string(),
        }));
    }

    let p_val = target_path.to_string_lossy().into_owned();
    let f_val = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let d_val = target_path
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let args = iter
        .map(|tok| substitute_disk_hook_placeholders(&tok, &p_val, &f_val, &d_val))
        .collect();
    Ok((program, args))
}

/// Validates `target_path` with [`SafetyGuard`] (rejecting protected roots, active swapfiles,
/// and symlinks) and executes `command_template` shell-free with bounded timeout and capped output.
pub fn execute_custom_disk_hook(
    guard: &SafetyGuard,
    command_template: &str,
    target_path: &Path,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<CustomDiskHookOutput, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    if target_path.as_os_str().is_empty() || target_path.to_string_lossy().contains('\0') {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: target_path.to_path_buf(),
            reason: "custom hook target path is empty or contains NUL bytes".to_string(),
        }));
    }
    if target_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: target_path.to_path_buf(),
            reason: "parent traversal '..' is not permitted in custom hook targets".to_string(),
        }));
    }

    let clean_target = normalize_leaf_target(target_path);
    if let Ok(meta) = std::fs::symlink_metadata(&clean_target)
        && meta.file_type().is_symlink()
    {
        let resolved =
            resolve_symlink_target(&clean_target).unwrap_or_else(|_| target_path.to_path_buf());
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: target_path.to_path_buf(),
            target: resolved,
            allowed_root: clean_target.parent().unwrap_or(&clean_target).to_path_buf(),
        }));
    }
    guard
        .validate_path(target_path, None)
        .map_err(safety_to_broomie)?;

    let (program, args) = build_custom_disk_hook_argv(command_template, target_path)?;
    if program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: target_path.to_path_buf(),
            reason: "custom hook arguments cannot contain NUL bytes".to_string(),
        }));
    }

    let resolved_program = broomie_platform::find_executable_in_enriched_path(&program);
    let mut cmd = match resolved_program.as_deref() {
        Some(exe) => Command::new(exe),
        None => Command::new(&program),
    };
    broomie_platform::apply_enriched_path(&mut cmd);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            BroomieError::CommandFailed {
                program: program.clone(),
                reason: format!(
                    "executable '{program}' was not found in PATH or standard toolchain directories"
                ),
            }
        } else {
            BroomieError::CommandFailed {
                program: program.clone(),
                reason: source.to_string(),
            }
        }
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    let cap_limit = (MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES + 1) as u64;
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            drop(r.by_ref().take(cap_limit).read_to_end(&mut buf));
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(out_tx.send(buf));
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            drop(r.by_ref().take(cap_limit).read_to_end(&mut buf));
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(err_tx.send(buf));
    });

    let status = loop {
        if cancel.is_cancelled() {
            terminate_child(&mut child);
            return Err(BroomieError::Cancelled);
        }
        if started.elapsed() >= timeout {
            terminate_child(&mut child);
            return Err(BroomieError::CommandFailed {
                program,
                reason: format!("timed out after {}s", timeout.as_secs()),
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(source) => {
                terminate_child(&mut child);
                return Err(BroomieError::CommandFailed {
                    program,
                    reason: source.to_string(),
                });
            }
        }
    };

    let mut stdout_bytes = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let mut stderr_bytes = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();

    let out_trunc = stdout_bytes.len() > MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES;
    if out_trunc {
        stdout_bytes.truncate(MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES);
    }
    let err_trunc = stderr_bytes.len() > MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES;
    if err_trunc {
        stderr_bytes.truncate(MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES);
    }

    Ok(CustomDiskHookOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
    })
}

#[cfg(not(unix))]
pub(super) fn shred_regular_file(path: &Path) -> Result<(), SafetyError> {
    use std::fs::OpenOptions;

    let meta = std::fs::symlink_metadata(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "cannot shred non-regular file".to_string(),
        });
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) prevents opening symlink/junction targets.
        opts.custom_flags(0x0020_0000);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && clear_readonly_if_non_symlink(path) =>
        {
            opts.open(path).map_err(|source| SafetyError::Io {
                path: path.to_path_buf(),
                source,
            })?
        }
        Err(source) => {
            return Err(SafetyError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    shred_open_file(file, path)
}

pub(super) fn shred_open_file(mut file: std::fs::File, path: &Path) -> Result<(), SafetyError> {
    let meta = file.metadata().map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "cannot shred non-regular file".to_string(),
        });
    }
    let nlink = file_link_count(&file, &meta, path)?;
    if nlink > 1 {
        tracing::warn!(
            path = %path.display(),
            nlink,
            "refusing in-place shred of hardlinked file; unlinking only"
        );
        return Ok(());
    }
    if broomie_platform::is_cloud_placeholder_metadata(&meta) {
        tracing::debug!(
            path = %path.display(),
            "skipping in-place shred of cloud-only dataless placeholder; unlinking only"
        );
        return Ok(());
    }
    let len = meta.len();

    if len > 0 {
        let chunk_ones = [0xAA_u8; 65_536];
        let chunk_zero = [0x00_u8; 65_536];
        for pass in [&chunk_ones, &chunk_zero] {
            file.seek(SeekFrom::Start(0))
                .map_err(|source| SafetyError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            let mut remaining = len;
            while remaining > 0 {
                let to_write = remaining.min(pass.len() as u64) as usize;
                file.write_all(&pass[..to_write])
                    .map_err(|source| SafetyError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                remaining -= to_write as u64;
            }
            file.flush().map_err(|source| SafetyError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    file.sync_all().map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

pub(super) fn file_link_count(
    file: &std::fs::File,
    meta: &std::fs::Metadata,
    path: &Path,
) -> Result<u64, SafetyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = (file, path);
        Ok(meta.nlink())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let _ = meta;
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain POD struct and zero-initialization is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `file` is an open file handle and `info` points to a valid output buffer.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
        if ok == 0 {
            return Err(SafetyError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(u64::from(info.nNumberOfLinks))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, meta, path);
        Ok(1)
    }
}

pub(in crate::safety) fn record_safety_violation(
    item: &CleanItem,
    audit_mode_label: &str,
    err: SafetyError,
    batch: &mut CleanBatchAcc,
    first_safety_violation: &mut Option<SafetyError>,
) {
    let err_msg = format!("safety violation: {err}");
    batch.push_audit_with_mode_label(
        item,
        item.size_bytes,
        audit_mode_label,
        "Failed",
        Some(err_msg.clone()),
    );
    batch.push_failed(item, err_msg);
    if first_safety_violation.is_none() {
        *first_safety_violation = Some(err);
    }
}

pub(in crate::safety) fn finalize_clean_batch(
    mut batch: CleanBatchAcc,
    first_safety_violation: Option<SafetyError>,
    storage: Option<&StorageDb>,
) -> Result<CleanSummary, BroomieError> {
    batch.flush_audits(storage)?;
    if batch.succeeded_count == 0
        && batch.skipped_count == 0
        && let Some(err) = first_safety_violation
    {
        return Err(BroomieError::SafetyViolation(err));
    }
    Ok(batch.into_summary())
}

pub(super) fn elevated_paths_match(a: &Path, b: &Path) -> bool {
    a == b || canonicalize_or_lexical(a) == canonicalize_or_lexical(b)
}

#[cfg(test)]
pub(super) fn is_protected_component_name(name: &str, strip_win_trailing: bool) -> bool {
    let s = if strip_win_trailing {
        name.trim_end_matches(['.', ' '])
    } else {
        name
    };
    s.eq_ignore_ascii_case(".git")
        || broomie_cleaners::fs_util::is_protected_credential_or_env_component_name(s)
}

#[cfg(not(unix))]
pub(super) fn clear_readonly_if_non_symlink(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if is_link_like(&meta) {
        return false;
    }
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return false;
    }
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(path, perms).is_ok()
}

#[cfg(not(unix))]
pub(super) fn relax_readonly_validated_tree_fallback(path: &Path) -> Result<(), SafetyError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(source) if is_not_found_io_err(&source) => return Ok(()),
        Err(source) => {
            return Err(SafetyError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if is_link_like(&meta) {
        return Ok(());
    }
    if meta.file_type().is_dir() {
        let entries = match std::fs::read_dir(path) {
            Ok(e) => e,
            Err(source) if is_not_found_io_err(&source) => return Ok(()),
            Err(source) => {
                return Err(SafetyError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            };
            let child = entry.path();
            let child_meta = match std::fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            };
            if is_link_like(&child_meta) {
                continue;
            }
            if child_meta.file_type().is_dir() {
                if is_mountpoint_boundary(&child, &child_meta) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during trash"
                            .to_string(),
                    });
                }
                relax_readonly_validated_tree_fallback(&child)?;
            } else if child_meta.file_type().is_file() && child_meta.permissions().readonly() {
                let _ = clear_readonly_if_non_symlink(&child);
            }
        }
        if meta.permissions().readonly() {
            let _ = clear_readonly_if_non_symlink(path);
        }
    } else if meta.file_type().is_file() && meta.permissions().readonly() {
        let _ = clear_readonly_if_non_symlink(path);
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn win32_fast_delete_entry(
    path: &Path,
    is_dir_or_reparse_dir: bool,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileDispositionInfo, FileDispositionInfoEx, OPEN_EXISTING, SetFileInformationByHandle,
    };

    struct WinHandle(HANDLE);
    impl Drop for WinHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an open handle returned by `CreateFileW`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if is_dir_or_reparse_dir {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    let open_handle = || -> std::io::Result<WinHandle> {
        // SAFETY: `wide` is NUL-terminated UTF-16 and all optional pointers are null.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE,
                share_mode,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(WinHandle(h))
        }
    };

    let handle = open_handle()?;
    let disp_ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `handle.0` is valid and `disp_ex` matches `FileDispositionInfoEx` size/layout.
    let ok_ex = unsafe {
        SetFileInformationByHandle(
            handle.0,
            FileDispositionInfoEx,
            (&raw const disp_ex).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok_ex != 0 {
        return Ok(());
    }
    // SAFETY: `GetLastError` reads the calling thread's Win32 last-error code.
    let err_ex = unsafe { GetLastError() };
    if err_ex != ERROR_INVALID_PARAMETER && err_ex != ERROR_NOT_SUPPORTED {
        return Err(std::io::Error::from_raw_os_error(err_ex as i32));
    }

    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `handle.0` is valid and `disp` matches `FileDispositionInfo` size/layout.
    let ok_legacy = unsafe {
        SetFileInformationByHandle(
            handle.0,
            FileDispositionInfo,
            (&raw const disp).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok_legacy != 0 {
        return Ok(());
    }
    // SAFETY: `GetLastError` reads the calling thread's Win32 last-error code.
    let err_legacy = unsafe { GetLastError() };
    if err_legacy == ERROR_ACCESS_DENIED && clear_readonly_if_non_symlink(path) {
        drop(handle);
        let retry_handle = open_handle()?;
        // SAFETY: `retry_handle.0` is valid and `disp` matches `FileDispositionInfo`.
        let ok_retry = unsafe {
            SetFileInformationByHandle(
                retry_handle.0,
                FileDispositionInfo,
                (&raw const disp).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok_retry != 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }
    Err(std::io::Error::from_raw_os_error(err_legacy as i32))
}

#[cfg(not(unix))]
pub(super) fn remove_file_clearing_readonly(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32_fast_delete_entry(path, false)
    }
    #[cfg(not(windows))]
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && clear_readonly_if_non_symlink(path) =>
        {
            std::fs::remove_file(path)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
pub(super) fn remove_dir_clearing_readonly(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win32_fast_delete_entry(path, true)
    }
    #[cfg(not(windows))]
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                && clear_readonly_if_non_symlink(path) =>
        {
            std::fs::remove_dir(path)
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
pub(super) fn ensure_fd_user_writable_unix(
    fd: std::os::fd::BorrowedFd<'_>,
    path: &Path,
) -> Result<bool, SafetyError> {
    use nix::sys::stat::{Mode, fchmod, fstat};

    let st = fstat(fd).map_err(|err| SafetyError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::from(err),
    })?;
    let current = Mode::from_bits_truncate(st.st_mode);
    if current.contains(Mode::S_IWUSR) {
        return Ok(false);
    }
    fchmod(fd, current | Mode::S_IWUSR)
        .map(|()| true)
        .map_err(|err| SafetyError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(err),
        })
}

#[cfg(unix)]
pub(super) fn make_fd_user_writable_if_readonly(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    ensure_fd_user_writable_unix(fd, Path::new("")).unwrap_or(false)
}

#[cfg(unix)]
pub(in crate::safety) fn relax_readonly_validated_dir_unix(
    dir: nix::dir::Dir,
    dir_path: &mut PathBuf,
    validated: &ValidatedDir,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<(), SafetyError> {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;

    use nix::dir::Dir;
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, SFlag, fstat};

    let st = fstat(dir.as_fd()).map_err(|err| SafetyError::Io {
        path: dir_path.clone(),
        source: std::io::Error::from(err),
    })?;
    #[allow(clippy::unnecessary_cast)]
    if (st.st_dev as u64) != expected_dev || (st.st_ino as u64) != expected_ino {
        return Err(SafetyError::InvalidPath {
            path: dir_path.clone(),
            reason: "directory changed between validation and trash".to_string(),
        });
    }

    for sub in &validated.subdirs {
        if !sub.tree.needs_writable && !sub.tree.has_readonly_subtree {
            continue;
        }
        let name_cstr = validated.get_cstr(sub.name);
        let sub_dir = match Dir::openat(
            dir.as_fd(),
            name_cstr,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => d,
            Err(Errno::ENOENT) => continue,
            Err(Errno::ELOOP) => {
                return Err(SafetyError::InvalidPath {
                    path: dir_path.join(OsStr::from_bytes(name_cstr.to_bytes())),
                    reason: "subdirectory changed to symlink between validation and trash"
                        .to_string(),
                });
            }
            Err(err) => {
                return Err(SafetyError::Io {
                    path: dir_path.join(OsStr::from_bytes(name_cstr.to_bytes())),
                    source: std::io::Error::from(err),
                });
            }
        };
        dir_path.push(OsStr::from_bytes(name_cstr.to_bytes()));
        relax_readonly_validated_dir_unix(sub_dir, dir_path, &sub.tree, sub.dev, sub.ino)?;
        dir_path.pop();
    }

    for leaf in &validated.leaves {
        if !leaf.needs_writable {
            continue;
        }
        let name_cstr = validated.get_cstr(leaf.name);
        let child_path = dir_path.join(OsStr::from_bytes(name_cstr.to_bytes()));
        match openat(
            dir.as_fd(),
            name_cstr,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = std::fs::File::from(fd);
                let leaf_st = fstat(file.as_fd()).map_err(|err| SafetyError::Io {
                    path: child_path.clone(),
                    source: std::io::Error::from(err),
                })?;
                let kind = SFlag::from_bits_truncate(leaf_st.st_mode) & SFlag::S_IFMT;
                #[allow(clippy::unnecessary_cast)]
                if kind != SFlag::S_IFREG
                    || (leaf_st.st_dev as u64) != leaf.dev
                    || (leaf_st.st_ino as u64) != leaf.ino
                {
                    return Err(SafetyError::InvalidPath {
                        path: child_path,
                        reason: "file changed between validation and trash".to_string(),
                    });
                }
                #[allow(clippy::unnecessary_cast)]
                if (leaf_st.st_nlink as u64) <= 1 {
                    let _ = ensure_fd_user_writable_unix(file.as_fd(), &child_path)?;
                }
            }
            Err(Errno::ENOENT) => continue,
            Err(Errno::ELOOP) => {
                return Err(SafetyError::InvalidPath {
                    path: child_path,
                    reason: "file changed to symlink between validation and trash".to_string(),
                });
            }
            Err(Errno::EACCES | Errno::EPERM) => {}
            Err(err) => {
                return Err(SafetyError::Io {
                    path: child_path,
                    source: std::io::Error::from(err),
                });
            }
        }
    }

    if validated.needs_writable {
        let _ = ensure_fd_user_writable_unix(dir.as_fd(), dir_path)?;
    }

    Ok(())
}

#[cfg(unix)]
pub(super) fn try_make_regular_file_writable_unix<P: ?Sized + nix::NixPath>(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &P,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    use std::os::fd::AsFd;

    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, SFlag, fstat};

    let Ok(fd) = openat(
        dir_fd,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let file = std::fs::File::from(fd);
    let Ok(st) = fstat(file.as_fd()) else {
        return false;
    };
    let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
    if kind != SFlag::S_IFREG {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    if (expected_dev != 0 || expected_ino != 0)
        && ((st.st_dev as u64) != expected_dev || (st.st_ino as u64) != expected_ino)
    {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    if (st.st_nlink as u64) > 1 {
        return false;
    }
    make_fd_user_writable_if_readonly(file.as_fd())
}

#[cfg(unix)]
pub(super) fn unlinkat_with_readonly_dir_retry(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name_cstr: &std::ffi::CStr,
    flags: nix::unistd::UnlinkatFlags,
) -> Result<(), nix::errno::Errno> {
    use nix::errno::Errno;
    use nix::unistd::unlinkat;

    match unlinkat(dir_fd, name_cstr, flags) {
        Ok(()) | Err(Errno::ENOENT) => Ok(()),
        Err(Errno::EACCES | Errno::EPERM) if make_fd_user_writable_if_readonly(dir_fd) => {
            match unlinkat(dir_fd, name_cstr, flags) {
                Ok(()) | Err(Errno::ENOENT) => Ok(()),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn unlink_validated_subdir_unix(
    parent_fd: std::os::fd::BorrowedFd<'_>,
    sub: &ValidatedSubdir,
    name_cstr: &std::ffi::CStr,
    child_path: &mut PathBuf,
    shred: bool,
    cancel: &CancellationToken,
) -> Result<bool, SafetyError> {
    use std::os::fd::AsFd;

    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, fstat};
    use nix::unistd::UnlinkatFlags;

    let sub_fd = match openat(
        parent_fd,
        name_cstr,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(d) => d,
        Err(Errno::ENOENT) => return Ok(true),
        Err(Errno::EMFILE | Errno::ENFILE) => return Ok(false),
        Err(err) => {
            return Err(SafetyError::Io {
                path: child_path.clone(),
                source: std::io::Error::from(err),
            });
        }
    };
    let sub_stat = fstat(sub_fd.as_fd()).map_err(|err| SafetyError::Io {
        path: child_path.clone(),
        source: std::io::Error::from(err),
    })?;
    #[allow(clippy::unnecessary_cast)]
    if (sub_stat.st_dev as u64) != sub.dev || (sub_stat.st_ino as u64) != sub.ino {
        return Err(SafetyError::InvalidPath {
            path: child_path.clone(),
            reason: "subdirectory changed between pre-validation and removal".to_string(),
        });
    }
    unlink_validated_dir_unix(sub_fd, child_path, &sub.tree, shred, cancel)?;
    if let Err(err) =
        unlinkat_with_readonly_dir_retry(parent_fd, name_cstr, UnlinkatFlags::RemoveDir)
    {
        return Err(SafetyError::Io {
            path: child_path.clone(),
            source: std::io::Error::from(err),
        });
    }
    Ok(true)
}

#[cfg(unix)]
pub(in crate::safety) fn unlink_validated_dir_unix(
    dir: std::os::fd::OwnedFd,
    dir_path: &mut PathBuf,
    validated: &ValidatedDir,
    shred: bool,
    cancel: &CancellationToken,
) -> Result<(), SafetyError> {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    use nix::unistd::UnlinkatFlags;
    use rayon::prelude::*;

    for leaf in &validated.leaves {
        let name_cstr = validated.get_cstr(leaf.name);
        if shred && leaf.is_reg {
            let child_path = dir_path.join(OsStr::from_bytes(name_cstr.to_bytes()));
            if leaf.is_dataless {
                tracing::debug!(
                    path = %child_path.display(),
                    "skipping shred overwrite passes for cloud-only dataless leaf; unlinking directly"
                );
            } else {
                let fd = match openat(
                    dir.as_fd(),
                    name_cstr,
                    OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::ENOENT) => continue,
                    Err(Errno::EACCES | Errno::EPERM)
                        if try_make_regular_file_writable_unix(
                            dir.as_fd(),
                            name_cstr,
                            leaf.dev,
                            leaf.ino,
                        ) =>
                    {
                        match openat(
                            dir.as_fd(),
                            name_cstr,
                            OFlag::O_WRONLY
                                | OFlag::O_NOFOLLOW
                                | OFlag::O_NONBLOCK
                                | OFlag::O_CLOEXEC,
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(Errno::ENOENT) => continue,
                            Err(err) => {
                                return Err(SafetyError::Io {
                                    path: child_path,
                                    source: std::io::Error::from(err),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child_path,
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let file = std::fs::File::from(fd);
                let meta = file.metadata().map_err(|source| SafetyError::Io {
                    path: child_path.clone(),
                    source,
                })?;
                if meta.dev() != leaf.dev || meta.ino() != leaf.ino {
                    return Err(SafetyError::InvalidPath {
                        path: child_path,
                        reason: "file changed between pre-validation and shred".to_string(),
                    });
                }
                shred_open_file(file, &child_path)?;
            }
        }
        if let Err(err) =
            unlinkat_with_readonly_dir_retry(dir.as_fd(), name_cstr, UnlinkatFlags::NoRemoveDir)
        {
            return Err(SafetyError::Io {
                path: dir_path.join(OsStr::from_bytes(name_cstr.to_bytes())),
                source: std::io::Error::from(err),
            });
        }
    }

    if validated.subdirs.is_empty() {
        return Ok(());
    }

    let can_parallel = validated.subdirs.len() >= 2
        && !cancel.is_cancelled()
        && ACTIVE_PARALLEL_DIR_FDS.load(Ordering::Relaxed) < MAX_PARALLEL_DIR_FDS;

    if can_parallel {
        let parent_fd = std::sync::Arc::new(dir);
        let base_dir_path = dir_path.clone();
        let emfile_fallback = std::sync::Mutex::new(Vec::<usize>::new());
        let first_err = run_in_safety_pool(|| {
            validated.subdirs.par_iter().enumerate().try_for_each(
                |(idx, sub)| -> Result<(), SafetyError> {
                    if cancel.is_cancelled() {
                        return Ok(());
                    }
                    let Some(_fd_guard) = ParallelDirFdGuard::try_acquire() else {
                        emfile_fallback
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(idx);
                        return Ok(());
                    };
                    let name_cstr = validated.get_cstr(sub.name);
                    let mut child_path =
                        base_dir_path.join(OsStr::from_bytes(name_cstr.to_bytes()));
                    if !unlink_validated_subdir_unix(
                        parent_fd.as_fd(),
                        sub,
                        name_cstr,
                        &mut child_path,
                        shred,
                        cancel,
                    )? {
                        emfile_fallback
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(idx);
                    }
                    Ok(())
                },
            )
        });
        first_err?;
        let mut leftover = emfile_fallback
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        leftover.sort_unstable();
        for idx in leftover {
            let sub = &validated.subdirs[idx];
            let name_cstr = validated.get_cstr(sub.name);
            dir_path.push(OsStr::from_bytes(name_cstr.to_bytes()));
            if !unlink_validated_subdir_unix(
                parent_fd.as_fd(),
                sub,
                name_cstr,
                dir_path,
                shred,
                cancel,
            )? {
                return Err(SafetyError::Io {
                    path: dir_path.clone(),
                    source: std::io::Error::from(Errno::EMFILE),
                });
            }
            dir_path.pop();
        }
        return Ok(());
    }

    for sub in &validated.subdirs {
        let name_cstr = validated.get_cstr(sub.name);
        dir_path.push(OsStr::from_bytes(name_cstr.to_bytes()));
        if !unlink_validated_subdir_unix(dir.as_fd(), sub, name_cstr, dir_path, shred, cancel)? {
            return Err(SafetyError::Io {
                path: dir_path.clone(),
                source: std::io::Error::from(Errno::EMFILE),
            });
        }
        dir_path.pop();
    }

    Ok(())
}

#[cfg(unix)]
pub(super) fn collect_dir_entry_cstrs_from_fd(
    fd: &std::os::fd::OwnedFd,
    dir_path: &Path,
    names_buf: &mut Vec<u8>,
    name_entries: &mut Vec<(usize, usize, Option<nix::dir::Type>)>,
) -> Result<(), SafetyError> {
    let dup_fd = fd.try_clone().map_err(|source| SafetyError::Io {
        path: dir_path.to_path_buf(),
        source,
    })?;
    let mut dir = nix::dir::Dir::from_fd(dup_fd).map_err(|err| SafetyError::Io {
        path: dir_path.to_path_buf(),
        source: std::io::Error::from(err),
    })?;
    collect_dir_entry_cstrs_into(&mut dir, dir_path, names_buf, name_entries)
}

#[cfg(unix)]
pub(super) fn collect_dir_entry_cstrs_into(
    dir: &mut nix::dir::Dir,
    dir_path: &Path,
    names_buf: &mut Vec<u8>,
    name_entries: &mut Vec<(usize, usize, Option<nix::dir::Type>)>,
) -> Result<(), SafetyError> {
    names_buf.clear();
    name_entries.clear();
    for entry_res in dir.iter() {
        let entry = entry_res.map_err(|err| SafetyError::Io {
            path: dir_path.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let raw = entry.file_name();
        let bytes = raw.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let d_type = entry.file_type();
        let start = names_buf.len();
        names_buf.extend_from_slice(raw.to_bytes_with_nul());
        let end = names_buf.len();
        name_entries.push((start, end, d_type));
    }
    Ok(())
}
