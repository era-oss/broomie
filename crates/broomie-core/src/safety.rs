use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use broomie_analyzer::{AppRemnant, BasketItem, LargeFileEntry};
use broomie_cleaners::fs_util::{
    collect_ephemeral_cache_roots, is_ephemeral_build_cache_env_at,
    is_ephemeral_build_cache_env_under_roots, is_ephemeral_cache_git_at,
    is_ephemeral_cache_git_under_roots, is_ephemeral_env_build_cache_root,
    is_ephemeral_git_cache_root, is_excluded, is_protected_credential_component_name,
    is_protected_env_component_name, load_plain_whitelist_file,
};
use broomie_cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
    execute_sqlite_domain_prune, execute_sqlite_vacuum, matching_process_pids,
};
use broomie_platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, ElevationTool,
    PrivilegeLevel, ProcessInfo, ProcessInspector, StandardPaths,
};
use broomie_storage::{AuditRecord, StorageDb};
use chrono::Utc;
use tokio_util::sync::CancellationToken;

use crate::config::DeletionMode;
use crate::error::{BroomieError, SafetyError};
use crate::events::{CleanItemOutcome, CleanSummary};

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static WHITELIST_SNAPSHOT: std::cell::RefCell<Option<std::sync::Arc<Vec<String>>>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII guard clearing the per-thread whitelist snapshot when the outermost walk finishes.
struct WhitelistScope {
    owner: bool,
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
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` when Win32 file attributes mark a reparse point.
#[cfg_attr(not(windows), allow(dead_code))]
fn attrs_indicate_reparse_point(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Returns `true` when `meta` (from `symlink_metadata`) is a symlink or, on Windows, ANY reparse
/// point (NTFS directory junction / volume mount point), which Rust reports as `is_dir()` and
/// `!is_symlink()`. Such entries must never be recursed into (CORE-01).
fn is_link_like(meta: &std::fs::Metadata) -> bool {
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

const MAX_BASKET_INSPECT_ENTRIES: usize = 200_000;
const MAX_BASKET_RISK_SAMPLES: usize = 10;

/// Root-scoped descendant exemption policy applied *only* when inspecting or deleting inside a
/// validated directory root. Never affects top-level target checks.
#[derive(Debug, Clone, Copy, Default)]
struct DescendantExemptionPolicy {
    allow_ephemeral_git: bool,
    allow_ephemeral_env: bool,
    allow_package_cache_env: bool,
    allow_user_confirmed_project_markers: bool,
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

const UNIX_PROTECTED_PREFIXES: &[&str] = &[
    "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/System",
];

fn collect_windows_protected_prefixes_with<F>(mut get_env: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let mut out = Vec::new();
    let mut push_norm = |raw: &std::ffi::OsStr| {
        let norm = normalize_slashes_lower(Path::new(raw));
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    };

    let mut has_win_root = false;
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(val) = get_env(var)
            && !val.is_empty()
        {
            has_win_root = true;
            push_norm(&val);
        }
    }
    if !has_win_root {
        push_norm(std::ffi::OsStr::new(r"C:\Windows"));
    }

    let mut has_program_files = false;
    for var in ["ProgramFiles", "ProgramW6432"] {
        if let Some(val) = get_env(var)
            && !val.is_empty()
        {
            has_program_files = true;
            push_norm(&val);
        }
    }
    if !has_program_files {
        push_norm(std::ffi::OsStr::new(r"C:\Program Files"));
    }

    let mut has_program_files_x86 = false;
    if let Some(val) = get_env("ProgramFiles(x86)")
        && !val.is_empty()
    {
        has_program_files_x86 = true;
        push_norm(&val);
    }
    if !has_program_files_x86 {
        push_norm(std::ffi::OsStr::new(r"C:\Program Files (x86)"));
    }

    out
}

/// Enforces protected paths, symlink containment, active-process guards, privilege checks,
/// Trash-by-default deletion, and SQLite audit logging.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    exact_protected: Vec<PathBuf>,
    prefix_protected: Vec<PathBuf>,
    win_prefix_protected: Vec<String>,
    ephemeral_cache_roots: Vec<PathBuf>,
    ephemeral_root_segments: Vec<Vec<String>>,
    home_prefix_segments: Vec<Vec<String>>,
    home_dir: PathBuf,
    home_norm_lower: String,
    canon_home_norm_lower: Option<String>,
    privilege: PrivilegeLevel,
    paths: StandardPaths,
    #[cfg(test)]
    test_cloud_placeholders: HashSet<PathBuf>,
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
        }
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

    /// Returns `true` if `path` matches any rule in `<config_dir>/whitelist`.
    pub fn is_whitelisted_path(&self, path: &Path) -> bool {
        let excludes = load_plain_whitelist_file(&self.paths);
        if excludes.is_empty() {
            return false;
        }
        is_excluded(path, &excludes)
    }

    /// Loads `<config_dir>/whitelist` once for the duration of a recursive descendant walk on the
    /// current thread (nested scopes reuse the outer snapshot).
    fn whitelist_scope(&self) -> WhitelistScope {
        WHITELIST_SNAPSHOT.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_some() {
                WhitelistScope { owner: false }
            } else {
                *slot = Some(std::sync::Arc::new(load_plain_whitelist_file(&self.paths)));
                WhitelistScope { owner: true }
            }
        })
    }

    #[cfg(unix)]
    fn has_active_whitelist(&self) -> bool {
        WHITELIST_SNAPSHOT.with(|cell| {
            cell.borrow()
                .as_ref()
                .is_none_or(|entries| !entries.is_empty())
        })
    }

    /// Whitelist check for descendants encountered during recursive validation or deletion
    /// (CORE-08): user whitelist entries protect nested paths, not only top-level targets.
    fn is_whitelisted_descendant(&self, path: &Path) -> bool {
        enum SnapshotMatch {
            Hit(bool),
            Unscoped,
        }
        let result = WHITELIST_SNAPSHOT.with(|cell| match &*cell.borrow() {
            Some(entries) => SnapshotMatch::Hit(!entries.is_empty() && is_excluded(path, entries)),
            None => SnapshotMatch::Unscoped,
        });
        match result {
            SnapshotMatch::Hit(matched) => matched,
            SnapshotMatch::Unscoped => self.is_whitelisted_path(path),
        }
    }

    /// Returns the privilege level enforced by this guard.
    pub fn privilege(&self) -> PrivilegeLevel {
        self.privilege
    }

    /// Returns the configured user home directory.
    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Returns `true` if `path` is unconditionally protected from automated or manual cleaning.
    pub fn is_protected_path(&self, path: &Path) -> bool {
        self.is_protected_path_with_policy(path, DescendantExemptionPolicy::default())
    }

    fn descendant_policy_for_automated_root(&self, root: &Path) -> DescendantExemptionPolicy {
        let mut allow_ephemeral_git = false;
        let mut allow_ephemeral_env = false;
        let mut allow_package_cache_env = false;
        let lex = lexical_normalize(root);
        let canon = std::fs::canonicalize(root).ok();

        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let segs = normal_segments(cand);
            if let Some(eph_len) = longest_matching_prefix_len(&segs, &self.ephemeral_root_segments)
            {
                if segs.len() > eph_len {
                    allow_ephemeral_git = true;
                    let suffix = &segs[eph_len..];
                    if suffix[0].eq_ignore_ascii_case("nx")
                        || is_ephemeral_env_build_cache_root(
                            &synthetic_path_from_suffix(suffix),
                            &[],
                        )
                    {
                        allow_ephemeral_env = true;
                    }
                    if is_dependency_package_cache_root_segments(suffix) {
                        allow_package_cache_env = true;
                    }
                }
            } else if let Some(home_len) =
                longest_matching_prefix_len(&segs, &self.home_prefix_segments)
            {
                let suffix = &segs[home_len..];
                if !suffix.is_empty() {
                    let syn = synthetic_path_from_suffix(suffix);
                    if is_ephemeral_git_cache_root(&syn, &[]) {
                        allow_ephemeral_git = true;
                    }
                    if is_ephemeral_env_build_cache_root(&syn, &[]) {
                        allow_ephemeral_env = true;
                    }
                    if is_dependency_package_cache_root_segments(suffix) {
                        allow_package_cache_env = true;
                    }
                }
            } else {
                if is_ephemeral_git_cache_root(cand, &self.ephemeral_cache_roots) {
                    allow_ephemeral_git = true;
                }
                if is_ephemeral_env_build_cache_root(cand, &self.ephemeral_cache_roots) {
                    allow_ephemeral_env = true;
                }
                if is_dependency_package_cache_root_segments(&segs) {
                    allow_package_cache_env = true;
                }
            }
        }

        DescendantExemptionPolicy {
            allow_ephemeral_git,
            allow_ephemeral_env,
            allow_package_cache_env,
            allow_user_confirmed_project_markers: false,
        }
    }

    #[cfg(unix)]
    fn is_protected_path_lexical_with_policy(
        &self,
        normalized_path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if normalized_path.as_os_str().is_empty() {
            return true;
        }
        if cfg!(any(windows, target_os = "macos")) || !normalized_path.starts_with("/") {
            let slash_norm = normalize_slashes_lower(normalized_path);
            if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
                return true;
            }
        }
        self.matches_protected_components_fast(normalized_path, policy)
            || self.matches_protected_roots(normalized_path)
    }

    fn is_protected_path_lexical_check(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = lexical_normalize(path);
        self.matches_protected_components_fast(&lex, policy) || self.matches_protected_roots(&lex)
    }

    fn is_protected_path_without_deref_leaf(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if self.is_protected_path_lexical_check(path, policy) {
            return true;
        }
        let parent_resolved = canonicalize_parent_preserve_leaf(path);
        self.is_protected_path_lexical_check(&parent_resolved, policy)
    }

    fn matches_protected_roots_for_nested_symlink(
        &self,
        path: &Path,
        case_insensitive_prefixes: bool,
    ) -> bool {
        let is_toolchain_leaf_allowed = |prefix: &Path| -> bool {
            if !is_unix_toolchain_prefix(prefix) {
                return false;
            }
            let same_as_prefix = if case_insensitive_prefixes {
                normalize_slashes_lower(path) == normalize_slashes_lower(prefix)
            } else {
                path == prefix
            };
            if same_as_prefix {
                return false;
            }
            match std::fs::metadata(path) {
                Ok(m) if m.is_file() => true,
                Err(err) if is_not_found_io_err(&err) => true,
                _ => false,
            }
        };

        if case_insensitive_prefixes {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected
                .iter()
                .any(|p| normalize_slashes_lower(p) == path_norm)
            {
                return true;
            }
            return self.prefix_protected.iter().any(|prefix| {
                path_starts_with_ci(&path_norm, prefix) && !is_toolchain_leaf_allowed(prefix)
            });
        }

        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected.iter().any(|prefix| {
            (path == prefix || path.starts_with(prefix)) && !is_toolchain_leaf_allowed(prefix)
        })
    }

    fn is_protected_nested_symlink_target_candidate(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = lexical_normalize(path);
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        self.matches_protected_components_fast(&lex, policy)
            || self.matches_protected_roots_for_nested_symlink(&lex, case_insensitive)
    }

    fn is_protected_nested_symlink_target(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if self.is_protected_nested_symlink_target_candidate(path, policy) {
            return true;
        }
        if let Ok(canon) = std::fs::canonicalize(path)
            && self.is_protected_nested_symlink_target_candidate(&canon, policy)
        {
            return true;
        }
        false
    }

    fn is_protected_path_with_policy(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }

        // Check normalized Windows-style prefixes (including `\\?\` verbatim UNC paths and
        // arbitrary drive roots) case-insensitively on all platforms.
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }

        let lex = lexical_normalize(path);
        if self.matches_protected_components_fast(&lex, policy)
            || self.matches_protected_roots(&lex)
        {
            return true;
        }

        // Also check canonicalized path if the target exists on disk (catches e.g. /private/etc
        // or symlinked aliases into protected directories).
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_slash = normalize_slashes_lower(&canon);
            if self.matches_windows_or_case_insensitive_roots(&canon_slash)
                || self.matches_protected_components_fast(&canon, policy)
                || self.matches_protected_roots(&canon)
            {
                return true;
            }
        }

        false
    }

    fn matches_protected_components_fast(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        let mut needs_ephemeral_segment_check = false;
        for comp in path.components() {
            let Component::Normal(seg_os) = comp else {
                continue;
            };
            let raw = seg_os.to_string_lossy();
            let seg = if cfg!(windows) {
                raw.trim_end_matches(['.', ' '])
            } else {
                raw.as_ref()
            };
            if is_protected_credential_component_name(seg) {
                return true;
            }
            if seg.eq_ignore_ascii_case(".git") {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_git {
                    return true;
                }
                needs_ephemeral_segment_check = true;
            } else if is_protected_env_component_name(seg) {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_env && !policy.allow_package_cache_env {
                    return true;
                }
                needs_ephemeral_segment_check = true;
            }
        }
        if !needs_ephemeral_segment_check {
            return false;
        }
        self.matches_protected_components(path, policy)
    }

    fn matches_windows_or_case_insensitive_roots(&self, slash_norm: &str) -> bool {
        self.matches_windows_system_or_cred_roots(slash_norm, true)
    }

    fn matches_windows_system_or_cred_roots(
        &self,
        slash_norm: &str,
        include_exact_home_and_drive_roots: bool,
    ) -> bool {
        // Reject Windows NT namespace / volume mount / raw physical drive paths (CORE-08).
        if slash_norm == "globalroot"
            || slash_norm.starts_with("globalroot/")
            || slash_norm.starts_with("volume{")
            || slash_norm
                .strip_prefix("physicaldrive")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        {
            return true;
        }

        for win_prefix in &self.win_prefix_protected {
            if slash_norm == win_prefix
                || slash_norm
                    .strip_prefix(win_prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }

        if include_exact_home_and_drive_roots {
            // Protect any Windows drive root (`c:`, `c:/`, `d:`, `d:/`, ...).
            let bytes = slash_norm.as_bytes();
            if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
                || (bytes.len() == 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'/')
            {
                return true;
            }
        }

        // On case-insensitive filesystems (Windows & macOS), enforce case-insensitive matching
        // for home directory (including canonicalized symlinked home aliases like `/private/var/...`)
        // and credential directories (`.ssh`, `.gnupg`, `.aws`).
        if cfg!(any(windows, target_os = "macos")) {
            let home_aliases = std::iter::once(self.home_norm_lower.as_str())
                .chain(self.canon_home_norm_lower.as_deref());
            for home_lower in home_aliases {
                if include_exact_home_and_drive_roots && slash_norm == home_lower {
                    return true;
                }
                for cred in [".ssh", ".gnupg", ".aws"] {
                    let cred_prefix = format!("{}/{cred}", home_lower.trim_end_matches('/'));
                    if slash_norm == cred_prefix
                        || slash_norm
                            .strip_prefix(&cred_prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
            }
        }

        false
    }

    fn is_protected_non_toolchain_prefix_ancestor(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_system_or_cred_roots(&slash_norm, false) {
            return true;
        }
        let lex = lexical_normalize(path);
        if self.matches_protected_components_fast(&lex, policy) {
            return true;
        }
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        self.prefix_protected.iter().any(|prefix| {
            if is_unix_toolchain_prefix(prefix) {
                return false;
            }
            if case_insensitive {
                path_starts_with_ci(&slash_norm, prefix)
            } else {
                lex == *prefix || lex.starts_with(prefix)
            }
        })
    }

    fn check_non_toolchain_ancestor(
        &self,
        candidate: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let step_policy = if policy.allow_user_confirmed_project_markers
            && cleanup_root.is_some_and(|root| path_stays_inside_root(candidate, root))
        {
            policy
        } else {
            DescendantExemptionPolicy::default()
        };
        if self.is_protected_non_toolchain_prefix_ancestor(candidate, step_policy) {
            return Err(SafetyError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "symlink resolves into a protected path".to_string(),
            });
        }
        Ok(())
    }

    fn canonicalize_parent_preserve_leaf_guarded(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
    ) -> Result<PathBuf, SafetyError> {
        let mut check_step = |candidate: &Path| -> Result<(), SafetyError> {
            self.check_non_toolchain_ancestor(candidate, policy, cleanup_root)
        };
        match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => {
                let existing_parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                Ok(walk_and_canonicalize_prefix(existing_parent, &mut check_step)?.join(name))
            }
            _ if path.as_os_str().is_empty() => Err(SafetyError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "symlink resolves into a protected path".to_string(),
            }),
            _ => walk_and_canonicalize_prefix(path, &mut check_step),
        }
    }

    fn matches_protected_components(&self, path: &Path, policy: DescendantExemptionPolicy) -> bool {
        let segments = normal_segments(path);
        // Never allow ephemeral cache heuristics (e.g. `.cache/...`) to match path components
        // strictly above `home_dir` or an explicit `ephemeral_cache_root` (such as when `$HOME` or
        // a test `TempDir` resides beneath a `.cache` directory).
        let base_idx = longest_matching_prefix_len(&segments, &self.ephemeral_root_segments)
            .into_iter()
            .chain(longest_matching_prefix_len(
                &segments,
                &self.home_prefix_segments,
            ))
            .max()
            .unwrap_or(0);

        for (idx, seg) in segments.iter().enumerate() {
            if is_protected_credential_component_name(seg) {
                return true;
            }
            if seg.eq_ignore_ascii_case(".git") {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_git
                    || idx < base_idx
                    || (!is_ephemeral_cache_git_at(&segments[base_idx..], idx - base_idx)
                        && !is_ephemeral_cache_git_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ))
                {
                    return true;
                }
            } else if is_protected_env_component_name(seg) {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                let allowed_build_cache = policy.allow_ephemeral_env
                    && idx >= base_idx
                    && (is_ephemeral_build_cache_env_at(&segments[base_idx..], idx - base_idx)
                        || is_ephemeral_build_cache_env_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ));
                let allowed_pkg_cache = policy.allow_package_cache_env
                    && idx >= base_idx
                    && is_dependency_package_cache_env_at(&segments, idx, base_idx);
                if !allowed_build_cache && !allowed_pkg_cache {
                    return true;
                }
            }
        }
        false
    }

    fn matches_protected_roots(&self, path: &Path) -> bool {
        self.matches_protected_roots_inner(
            path,
            cfg!(any(target_os = "macos", target_os = "windows")),
        )
    }

    fn matches_protected_roots_inner(&self, path: &Path, case_insensitive_prefixes: bool) -> bool {
        if case_insensitive_prefixes {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected
                .iter()
                .any(|p| normalize_slashes_lower(p) == path_norm)
            {
                return true;
            }
            return self
                .prefix_protected
                .iter()
                .any(|prefix| path_starts_with_ci(&path_norm, prefix));
        }

        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected
            .iter()
            .any(|prefix| path == prefix || path.starts_with(prefix))
    }

    /// Validates `target` using `symlink_metadata()`, rejecting protected paths, active swapfiles,
    /// and symlink escapes outside `allowed_root`.
    pub fn validate_path(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let active_swaps = load_active_linux_swapfiles();
        self.validate_path_with_swaps(target, allowed_root, &active_swaps)
    }

    fn validate_path_with_swaps(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if self.is_protected_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }
        if self.is_whitelisted_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches user whitelist entry in <config_dir>/whitelist".to_string(),
            });
        }
        if is_active_swapfile(target, active_swaps)
            || contains_active_swapfile(target, active_swaps)
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }

        let clean_target = normalize_leaf_target(target);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(meta) => meta,
            Err(source) => {
                if is_not_found_io_err(&source)
                    && let Some(root) = allowed_root
                {
                    let norm_root = canonicalize_or_lexical(root);
                    let resolved = canonicalize_or_lexical(&clean_target);
                    if self.is_protected_path(&resolved) {
                        return Err(SafetyError::ProtectedPath {
                            path: resolved,
                            reason: "path resolves into a protected path".to_string(),
                        });
                    }
                    if !resolved.starts_with(&norm_root) {
                        return Err(SafetyError::SymlinkEscape {
                            path: target.to_path_buf(),
                            target: resolved,
                            allowed_root: norm_root,
                        });
                    }
                }
                return Err(SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        };

        let norm_root = allowed_root.map(canonicalize_or_lexical);

        if is_link_like(&meta) {
            let resolved = resolve_symlink_target(&clean_target)?;
            if self.is_protected_path(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
            if is_active_swapfile(&resolved, active_swaps)
                || contains_active_swapfile(&resolved, active_swaps)
            {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into an active swapfile".to_string(),
                });
            }
            if let Some(ref root) = norm_root
                && !canonical_path_within(&resolved, root)
            {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: root.clone(),
                });
            }
            return Ok(());
        }

        if let Some(ref root) = norm_root {
            let resolved = canonicalize_or_lexical(&clean_target);
            if self.is_protected_path(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "path resolves into a protected path".to_string(),
                });
            }
            if !canonical_path_within(&resolved, root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: root.clone(),
                });
            }
        }

        Ok(())
    }

    /// Validates a recovery restore, export, or disk-image destination path (which may not exist
    /// yet on disk), rejecting traversal, non-absolute paths, protected OS/home/credential/`.git`/`.env`
    /// paths, and symlink escapes into protected prefixes.
    pub fn validate_recovery_target(&self, target: &Path) -> Result<PathBuf, SafetyError> {
        if target.as_os_str().is_empty() || target.to_string_lossy().contains('\0') {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "recovery target path is empty or contains null bytes".to_string(),
            });
        }
        if target
            .components()
            .any(|comp| matches!(comp, Component::ParentDir))
        {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent traversal '..' is not permitted in recovery targets".to_string(),
            });
        }

        let lex = lexical_normalize(target);
        if !lex.is_absolute() {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "recovery target must be an absolute path".to_string(),
            });
        }

        if self.is_protected_path(&lex) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }

        let mut cursor = lex.as_path();
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(cursor)
                && meta.file_type().is_symlink()
            {
                let resolved = resolve_symlink_target(cursor)?;
                // Ancestor symlinks (e.g. macOS `/var` -> `/private/var`) are only unsafe when
                // they resolve into a protected prefix/component, not an `exact_protected` root.
                let is_protected = if cursor == lex.as_path() {
                    self.is_protected_path(&resolved)
                } else {
                    self.is_protected_path(&resolved.join("__broomie_ancestor_probe__"))
                };
                if is_protected {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into a protected path".to_string(),
                    });
                }
            }
            match cursor.parent() {
                Some(parent) if !parent.as_os_str().is_empty() && parent != cursor => {
                    cursor = parent;
                }
                _ => break,
            }
        }

        let resolved = canonicalize_with_existing_prefix(&lex);
        if self.is_protected_path(&resolved) {
            return Err(SafetyError::ProtectedPath {
                path: resolved,
                reason: "path resolves into a protected path".to_string(),
            });
        }

        Ok(lex)
    }

    /// Returns forbidden prefix paths derived from this guard's protected OS and credential roots
    /// (excluding `home_dir` itself so subdirectories like `~/Recovered` remain permitted).
    pub fn recovery_forbidden_prefixes(&self) -> Vec<PathBuf> {
        let mut prefixes = self.prefix_protected.clone();
        for extra_cred in [".kube", ".docker"] {
            let p = self.home_dir.join(extra_cred);
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
        #[cfg(windows)]
        {
            for win in &self.win_prefix_protected {
                let p = PathBuf::from(win);
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
        }
        prefixes
    }

    /// Verifies no active process is using `item` unless `allow_active` is `true`.
    ///
    /// Uses tri-state process probing: if `inspector.list_processes_light()` fails/is inconclusive
    /// for an item with active PIDs or process guards, returns
    /// [`SafetyError::ProcessProbeInconclusive`] (fail-closed) rather than assuming the target is idle.
    pub fn check_active_process(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
    ) -> Result<(), SafetyError> {
        let mut proc_snapshot = BatchProcessSnapshot::new();
        self.check_active_process_with_snapshot(item, inspector, allow_active, &mut proc_snapshot)
    }

    fn check_active_process_with_snapshot(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
        proc_snapshot: &mut BatchProcessSnapshot,
    ) -> Result<(), SafetyError> {
        if allow_active {
            return Ok(());
        }

        let has_process_guard = item_has_process_guard(item);
        if !has_process_guard {
            return Ok(());
        }

        let (live_procs, live_pids) = match proc_snapshot.get_or_probe_procs(inspector) {
            Ok(data) => data,
            Err(reason) => {
                return Err(SafetyError::ProcessProbeInconclusive {
                    path: item.path.clone(),
                    reason: reason.to_string(),
                });
            }
        };

        let is_pid_active =
            |pid: u32| -> bool { live_pids.contains(&pid) || inspector.is_process_alive(pid) };

        let mut active: Vec<u32> = item
            .active_pids
            .iter()
            .copied()
            .filter(|&pid| is_pid_active(pid))
            .collect();

        if let Some(ProjectActivityStatus::Active { pids }) = &item.activity {
            for &pid in pids {
                if is_pid_active(pid) && !active.contains(&pid) {
                    active.push(pid);
                }
            }
        }

        if !item.guard_process_names.is_empty() {
            for pid in matching_process_pids(live_procs, &item.guard_process_names) {
                if !active.contains(&pid) {
                    active.push(pid);
                }
            }
        }

        if !active.is_empty() {
            active.sort_unstable();
            active.dedup();
            return Err(SafetyError::ActiveProcess {
                path: item.path.clone(),
                pids: active,
            });
        }

        Ok(())
    }

    /// Checks companion `<db>-wal` and `<db>-shm` files alongside `db_path`.
    ///
    /// When `!allow_active` and `<db>-wal` exists with non-zero size and was modified recently
    /// (within 5 seconds, or its companion `<db>-shm` was modified within 5 seconds), returns
    /// [`SafetyError::SqliteWalActive`] so the database is skipped safely instead of being vacuumed
    /// or pruned mid-transaction.
    pub fn check_sqlite_wal_in_use(
        &self,
        db_path: &Path,
        allow_active: bool,
    ) -> Result<(), SafetyError> {
        if allow_active {
            return Ok(());
        }
        const WAL_ACTIVE_WINDOW: Duration = Duration::from_secs(5);

        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);

        let Ok(wal_meta) = std::fs::symlink_metadata(&wal_path) else {
            return Ok(());
        };
        if wal_meta.len() == 0 {
            return Ok(());
        }

        let mut shm_os = db_path.as_os_str().to_os_string();
        shm_os.push("-shm");
        let shm_path = PathBuf::from(shm_os);

        let now = std::time::SystemTime::now();
        let is_recent = |meta: &std::fs::Metadata| -> bool {
            meta.modified().ok().is_some_and(|mtime| {
                now.duration_since(mtime)
                    .map_or(true, |age| age <= WAL_ACTIVE_WINDOW)
            })
        };

        let wal_recent = is_recent(&wal_meta);
        let shm_recent = std::fs::symlink_metadata(&shm_path)
            .ok()
            .is_some_and(|m| is_recent(&m));

        if wal_recent || shm_recent {
            return Err(SafetyError::SqliteWalActive {
                path: db_path.to_path_buf(),
                wal_path,
            });
        }

        Ok(())
    }

    fn active_skip_reason(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
        proc_snapshot: &mut BatchProcessSnapshot,
    ) -> Option<String> {
        match self.check_active_process_with_snapshot(item, inspector, allow_active, proc_snapshot)
        {
            Ok(()) => None,
            Err(SafetyError::ActiveProcess { pids, .. }) => {
                Some(format!("Active process running (PIDs: {pids:?})"))
            }
            Err(SafetyError::ProcessProbeInconclusive { .. }) => {
                Some("Process probe inconclusive (fail-closed)".to_string())
            }
            Err(other) => Some(other.to_string()),
        }
    }

    /// Executes cleanup across `items`, enforcing all safety guards and logging every outcome to `storage`.
    pub fn execute_clean(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_progress(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_progress(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let mut batch = CleanBatchAcc::new(items.len(), mode, &self.paths.state_dir);
        let mut proc_snapshot = BatchProcessSnapshot::new();
        let active_swaps = load_active_linux_swapfiles();
        let mut first_safety_violation: Option<SafetyError> = None;
        let total = items.len();

        for (idx, item) in items.iter().enumerate() {
            if cancel.is_cancelled() {
                drop(batch.flush_audits(storage));
                return Err(BroomieError::Cancelled);
            }

            if item.requires_elevation.is_some() && self.privilege == PrivilegeLevel::User {
                let err_msg = "Requires elevation".to_string();
                batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                batch.push_skipped(item, err_msg);
                if let Some(cb) = progress_cb {
                    cb(idx + 1, total, batch.freed_bytes);
                }
                continue;
            }

            let policy = self.descendant_policy_for_automated_root(&item.path);
            if let Err(err) = self.execute_normal_item_with_policy(
                item,
                mode,
                allow_active,
                inspector,
                &mut proc_snapshot,
                cancel,
                policy,
                false,
                &active_swaps,
                &mut batch,
                &mut first_safety_violation,
            ) {
                drop(batch.flush_audits(storage));
                return Err(err);
            }

            if let Some(cb) = progress_cb {
                cb(idx + 1, total, batch.freed_bytes);
            }
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    /// Inspects staged Collector Basket items for both non-overridable hard-floor blocks
    /// (OS/home/ancestors/credentials/mountpoints/swapfiles/read-only filesystems/escaping symlinks)
    /// and overridable nested `.git` / `.env*` project markers prior to confirmation.
    pub fn inspect_basket_item_risks(
        &self,
        items: &[BasketItem],
        cancel: &CancellationToken,
    ) -> Result<Vec<BasketItemRiskReport>, BroomieError> {
        let active_swaps = load_active_linux_swapfiles();
        let mut reports = Vec::with_capacity(items.len());
        for item in items {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            reports.push(self.inspect_single_basket_item(item, &active_swaps, cancel)?);
        }
        Ok(reports)
    }

    /// Executes cleanup across staged Collector Basket items, always enforcing the hard safety
    /// floor while optionally allowing nested `.git` / `.env*` markers inside explicitly
    /// user-confirmed basket directories (`allow_nested_project_markers = true`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_user_basket_clean_with_progress(
        &self,
        items: &[BasketItem],
        mode: DeletionMode,
        allow_nested_project_markers: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let policy = if allow_nested_project_markers {
            DescendantExemptionPolicy {
                allow_ephemeral_git: true,
                allow_ephemeral_env: true,
                allow_package_cache_env: true,
                allow_user_confirmed_project_markers: true,
            }
        } else {
            DescendantExemptionPolicy::default()
        };

        let clean_items: Vec<CleanItem> = items.iter().map(clean_item_from_basket_item).collect();
        let mut batch = CleanBatchAcc::new(clean_items.len(), mode, &self.paths.state_dir);
        let mut proc_snapshot = BatchProcessSnapshot::new();
        let active_swaps = load_active_linux_swapfiles();
        let mut first_safety_violation: Option<SafetyError> = None;
        let total = clean_items.len();

        for (idx, item) in clean_items.iter().enumerate() {
            if cancel.is_cancelled() {
                drop(batch.flush_audits(storage));
                return Err(BroomieError::Cancelled);
            }

            if let Err(err) = self.execute_normal_item_with_policy(
                item,
                mode,
                false,
                inspector,
                &mut proc_snapshot,
                cancel,
                policy,
                true,
                &active_swaps,
                &mut batch,
                &mut first_safety_violation,
            ) {
                drop(batch.flush_audits(storage));
                return Err(err);
            }

            if let Some(cb) = progress_cb {
                cb(idx + 1, total, batch.freed_bytes);
            }
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    fn inspect_single_basket_item(
        &self,
        item: &BasketItem,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
    ) -> Result<BasketItemRiskReport, BroomieError> {
        let mut report = BasketItemRiskReport {
            path: item.path.clone(),
            hard_blocked_reason: None,
            nested_git_samples: Vec::new(),
            nested_git_count: 0,
            nested_env_samples: Vec::new(),
            nested_env_count: 0,
            scan_truncated: false,
            is_cloud_placeholder: false,
            cloud_provider: None,
        };

        if let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps) {
            report.hard_blocked_reason = Some(err.to_string());
            return Ok(report);
        }

        let clean_target = normalize_leaf_target(&item.path);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => return Ok(report),
            Err(_) => return Ok(report),
        };
        if !is_link_like(&meta) && self.is_cloud_placeholder_metadata_path(&clean_target, &meta) {
            report.is_cloud_placeholder = true;
            report.cloud_provider = broomie_platform::detect_cloud_provider_for_path(&clean_target)
                .map(|p| p.display_name().to_string());
        }
        if is_link_like(&meta) || !meta.file_type().is_dir() {
            return Ok(report);
        }

        let marker_policy = DescendantExemptionPolicy {
            allow_ephemeral_git: true,
            allow_ephemeral_env: true,
            allow_package_cache_env: true,
            allow_user_confirmed_project_markers: true,
        };
        let _whitelist_scope = self.whitelist_scope();

        #[cfg(unix)]
        {
            self.inspect_basket_dir_unix(
                &clean_target,
                marker_policy,
                active_swaps,
                cancel,
                &mut report,
            )?;
        }
        #[cfg(not(unix))]
        {
            self.inspect_basket_dir_fallback(
                &clean_target,
                marker_policy,
                active_swaps,
                cancel,
                &mut report,
            )?;
        }

        Ok(report)
    }

    #[cfg(unix)]
    fn inspect_basket_dir_unix(
        &self,
        clean_root: &Path,
        marker_policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
        report: &mut BasketItemRiskReport,
    ) -> Result<(), BroomieError> {
        use std::ffi::OsStr;
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::Dir;
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};

        let root_dir = match Dir::open(
            clean_root,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => d,
            Err(Errno::ENOENT) => return Ok(()),
            Err(err) => {
                report.hard_blocked_reason = Some(
                    SafetyError::Io {
                        path: clean_root.to_path_buf(),
                        source: std::io::Error::from(err),
                    }
                    .to_string(),
                );
                return Ok(());
            }
        };

        let canon_clean_root = canonicalize_or_lexical(clean_root);
        let mut stack: Vec<(Dir, PathBuf)> = vec![(root_dir, canon_clean_root.clone())];
        let mut seen: usize = 0;
        let mut names_buf: Vec<u8> = Vec::new();
        let mut name_ranges: Vec<(usize, usize, Option<nix::dir::Type>)> = Vec::new();

        while let Some((mut dir, mut dir_path)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if broomie_platform::is_fd_read_only_filesystem(dir.as_fd()) {
                report.hard_blocked_reason = Some(
                    SafetyError::ProtectedPath {
                        path: dir_path,
                        reason: "target resides on a read-only filesystem".to_string(),
                    }
                    .to_string(),
                );
                return Ok(());
            }
            let dir_stat = match fstat(dir.as_fd()) {
                Ok(s) => s,
                Err(err) => {
                    report.hard_blocked_reason = Some(
                        SafetyError::Io {
                            path: dir_path,
                            source: std::io::Error::from(err),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
            };
            if let Err(err) =
                collect_dir_entry_cstrs_into(&mut dir, &dir_path, &mut names_buf, &mut name_ranges)
            {
                report.hard_blocked_reason = Some(err.to_string());
                return Ok(());
            }

            for &(start, end, _d_type) in &name_ranges {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                seen += 1;
                if seen > MAX_BASKET_INSPECT_ENTRIES {
                    report.scan_truncated = true;
                    return Ok(());
                }

                let Ok(name_cstr) = std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end])
                else {
                    continue;
                };
                let st = match fstatat(dir.as_fd(), name_cstr, AtFlags::AT_SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(Errno::ENOENT) => continue,
                    Err(_) => continue,
                };
                let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

                let child_name_os = OsStr::from_bytes(name_cstr.to_bytes());
                dir_path.push(child_name_os);
                let child_name_raw = child_name_os.to_string_lossy();
                let child_name = child_name_raw.as_ref();

                if self.is_whitelisted_descendant(&dir_path) {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: dir_path.clone(),
                            reason: "nested entry matches user whitelist entry".to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }

                if kind == SFlag::S_IFLNK {
                    if is_protected_credential_component_name(child_name)
                        || is_active_swapfile(&dir_path, active_swaps)
                    {
                        let reason = if is_active_swapfile(&dir_path, active_swaps) {
                            "target is or contains an active swapfile"
                        } else {
                            "hard-protected credential or system path encountered inside staged folder"
                        };
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: dir_path.clone(),
                                reason: reason.to_string(),
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }
                    let raw_target = match readlinkat(dir.as_fd(), name_cstr) {
                        Ok(t) => t,
                        Err(Errno::ENOENT) => {
                            dir_path.pop();
                            continue;
                        }
                        Err(err) => {
                            report.hard_blocked_reason = Some(
                                SafetyError::Io {
                                    path: dir_path.clone(),
                                    source: std::io::Error::from(err),
                                }
                                .to_string(),
                            );
                            return Ok(());
                        }
                    };
                    if let Err(err) = self.validate_nested_symlink_with_raw(
                        &dir_path,
                        Some(PathBuf::from(raw_target)),
                        marker_policy,
                        Some(&canon_clean_root),
                        active_swaps,
                    ) {
                        report.hard_blocked_reason = Some(err.to_string());
                        return Ok(());
                    }
                    record_basket_marker(child_name, &dir_path, report);
                } else {
                    if is_protected_credential_component_name(child_name)
                        || is_active_swapfile_lexical(&dir_path, active_swaps)
                        || self.is_protected_path_lexical_with_policy(&dir_path, marker_policy)
                    {
                        let reason = if is_active_swapfile_lexical(&dir_path, active_swaps) {
                            "target is or contains an active swapfile"
                        } else {
                            "hard-protected credential or system path encountered inside staged folder"
                        };
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: dir_path.clone(),
                                reason: reason.to_string(),
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }

                    if kind == SFlag::S_IFDIR {
                        if st.st_dev != dir_stat.st_dev {
                            report.hard_blocked_reason = Some(
                                SafetyError::ProtectedPath {
                                    path: dir_path.clone(),
                                    reason:
                                        "cross-mount filesystem boundary encountered inside staged folder"
                                            .to_string(),
                                }
                                .to_string(),
                            );
                            return Ok(());
                        }
                        record_basket_marker(child_name, &dir_path, report);
                        if let Ok(sub_dir) = Dir::openat(
                            dir.as_fd(),
                            name_cstr,
                            OFlag::O_RDONLY
                                | OFlag::O_DIRECTORY
                                | OFlag::O_NOFOLLOW
                                | OFlag::O_CLOEXEC,
                            Mode::empty(),
                        ) {
                            if fstat(sub_dir.as_fd()).is_ok_and(|s| s.st_dev == dir_stat.st_dev) {
                                stack.push((sub_dir, dir_path.clone()));
                            } else {
                                report.hard_blocked_reason = Some(
                                    SafetyError::ProtectedPath {
                                        path: dir_path.clone(),
                                        reason:
                                            "cross-mount filesystem boundary encountered inside staged folder"
                                                .to_string(),
                                    }
                                    .to_string(),
                                );
                                return Ok(());
                            }
                        }
                    } else {
                        record_basket_marker(child_name, &dir_path, report);
                    }
                }
                dir_path.pop();
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn inspect_basket_dir_fallback(
        &self,
        clean_root: &Path,
        marker_policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
        report: &mut BasketItemRiskReport,
    ) -> Result<(), BroomieError> {
        let mut stack: Vec<PathBuf> = vec![clean_root.to_path_buf()];
        let mut seen: usize = 0;

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if broomie_platform::is_read_only_filesystem(&dir_path) {
                report.hard_blocked_reason = Some(
                    SafetyError::ProtectedPath {
                        path: dir_path,
                        reason: "target resides on a read-only filesystem".to_string(),
                    }
                    .to_string(),
                );
                return Ok(());
            }
            let Ok(entries) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            for entry_res in entries {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                seen += 1;
                if seen > MAX_BASKET_INSPECT_ENTRIES {
                    report.scan_truncated = true;
                    return Ok(());
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                let child_path = entry.path();
                let raw_name = entry.file_name().to_string_lossy().into_owned();
                let child_name = if cfg!(windows) {
                    raw_name.trim_end_matches(['.', ' '])
                } else {
                    raw_name.as_str()
                };
                if is_protected_credential_component_name(child_name)
                    || is_active_swapfile(&child_path, active_swaps)
                    || self.is_protected_path_with_policy(&child_path, marker_policy)
                {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: child_path,
                            reason:
                                "hard-protected credential or system path encountered inside staged folder"
                                    .to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
                let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                    continue;
                };
                if self.is_whitelisted_descendant(&child_path) {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: child_path,
                            reason: "nested entry matches user whitelist entry".to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
                if is_link_like(&meta) {
                    if let Err(err) = self.validate_nested_symlink_with_raw(
                        &child_path,
                        None,
                        marker_policy,
                        Some(clean_root),
                        active_swaps,
                    ) {
                        report.hard_blocked_reason = Some(err.to_string());
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                } else if meta.file_type().is_dir() {
                    if is_mountpoint_boundary(&child_path, &meta) {
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: child_path,
                                reason:
                                    "cross-mount filesystem boundary encountered inside staged folder"
                                        .to_string(),
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                    stack.push(child_path);
                } else {
                    record_basket_marker(child_name, &child_path, report);
                }
            }
        }
        Ok(())
    }

    fn validate_basket_hard_floor_with_swaps(
        &self,
        target: &Path,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if self.is_protected_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }
        if self.is_whitelisted_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches user whitelist entry in <config_dir>/whitelist".to_string(),
            });
        }
        if self.is_protected_root_ancestor(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an ancestor of a protected OS or user home directory"
                    .to_string(),
            });
        }
        if is_active_swapfile(target, active_swaps)
            || contains_active_swapfile(target, active_swaps)
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }

        let clean_target = normalize_leaf_target(target);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => return Ok(()),
            Err(source) => {
                return Err(SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        };

        if is_link_like(&meta) {
            let resolved = resolve_symlink_target(&clean_target)?;
            if self.is_protected_path(&resolved) || self.is_protected_root_ancestor(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into a protected path or ancestor".to_string(),
                });
            }
            if is_active_swapfile(&resolved, active_swaps)
                || contains_active_swapfile(&resolved, active_swaps)
            {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into an active swapfile".to_string(),
                });
            }
        } else if meta.file_type().is_dir() && is_mountpoint_boundary(&clean_target, &meta) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an active filesystem mountpoint".to_string(),
            });
        }

        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }

        Ok(())
    }

    fn is_protected_root_ancestor(&self, target: &Path) -> bool {
        let lex = lexical_normalize(target);
        let canon = std::fs::canonicalize(target).ok();
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));

        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let cand_slash = normalize_slashes_lower(cand);
            if cand_is_ancestor_of(cand, &cand_slash, &self.home_dir, case_insensitive) {
                return true;
            }
            if let Some(ref canon_home) = self.canon_home_norm_lower
                && cand_is_ancestor_of(cand, &cand_slash, Path::new(canon_home), true)
            {
                return true;
            }
            if self
                .prefix_protected
                .iter()
                .chain(self.exact_protected.iter())
                .any(|p| cand_is_ancestor_of(cand, &cand_slash, p, case_insensitive))
            {
                return true;
            }
        }
        false
    }

    /// Executes cleanup across a mixed batch of unprivileged and elevation-required items.
    ///
    /// Fails closed on elevated commands when `mode == DeletionMode::Trash`; callers that have
    /// obtained explicit user consent to permanently remove non-trashable elevated items must call
    /// [`Self::execute_clean_elevated_with_options`] with `allow_permanent_for_elevated = true`.
    ///
    /// When `mode != DeletionMode::DryRun` and `credential` is [`ElevationCredential::Password`],
    /// validates the password **once** before mutating any normal or elevated item so an incorrect
    /// password aborts with [`BroomieError::ElevationAuthFailed`] without leaving partial state or
    /// hammering PAM.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_progress(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_elevated_with_options(
            items,
            mode,
            allow_active,
            false,
            credential,
            runner,
            inspector,
            storage,
            cancel,
            progress_cb,
        )
    }

    /// Executes cleanup across a mixed batch of unprivileged and elevation-required items.
    ///
    /// When `allow_permanent_for_elevated` is `true`, items with `requires_elevation` are permitted
    /// to execute their irreversible elevated command even when `mode == DeletionMode::Trash`,
    /// while unprivileged items in the same batch still move safely to OS Trash. When `false`,
    /// `DeletionMode::Trash` refuses elevated items fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_options(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let has_elevated_items = self.privilege == PrivilegeLevel::User
            && items.iter().any(|item| item.requires_elevation.is_some());
        let will_execute_elevated = mode != DeletionMode::DryRun
            && (mode != DeletionMode::Trash || allow_permanent_for_elevated)
            && has_elevated_items;

        if will_execute_elevated && let ElevationCredential::Password(pwd) = credential {
            if pwd.expose().contains(['\0', '\n', '\r']) {
                return Err(BroomieError::ElevationAuthFailed(
                    "password cannot contain NUL or newline characters".to_string(),
                ));
            }
            if pwd.is_empty() {
                if !runner.has_cached_or_nopasswd_sudo() {
                    // Fail cleanly without invoking `sudo -S -k` so TOCTOU ticket expiry never
                    // triggers a failed PAM password attempt (e.g. `pam_faillock`).
                    return Err(BroomieError::ElevationAuthFailed(
                        "sudo passwordless session is not active; password required".to_string(),
                    ));
                }
            } else {
                let is_cancelled = || cancel.is_cancelled();
                match runner.validate_password(pwd, ELEVATION_VALIDATE_TIMEOUT, &is_cancelled) {
                    ElevationExecOutcome::Succeeded => {}
                    ElevationExecOutcome::AuthFailed(msg) => {
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                    ElevationExecOutcome::Failed(msg) => {
                        return if cancel.is_cancelled() {
                            Err(BroomieError::Cancelled)
                        } else {
                            Err(BroomieError::Other(msg))
                        };
                    }
                }
            }
        }

        let mut batch = CleanBatchAcc::new(items.len(), mode, &self.paths.state_dir);
        let mut proc_snapshot = BatchProcessSnapshot::new();
        let mut first_safety_violation: Option<SafetyError> = None;
        let total = items.len();

        for (idx, item) in items.iter().enumerate() {
            if cancel.is_cancelled() {
                drop(batch.flush_audits(storage));
                return Err(BroomieError::Cancelled);
            }

            if let Some(plan) = &item.requires_elevation
                && self.privilege == PrivilegeLevel::User
            {
                if let Some(err_msg) =
                    self.active_skip_reason(item, inspector, allow_active, &mut proc_snapshot)
                {
                    batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    batch.push_skipped(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                let elev_mode_label = if mode == DeletionMode::DryRun {
                    "DryRun"
                } else {
                    "Elevated"
                };

                let needs_path_validation = matches!(
                    item.method,
                    CleanMethod::FileDelete
                        | CleanMethod::CloudDehydrate
                        | CleanMethod::SqliteVacuum
                        | CleanMethod::SqliteDomainPrune { .. }
                );
                let is_destructive_cli_file_cmd = matches!(
                    &item.method,
                    CleanMethod::CliCommand { program, .. } if is_destructive_file_program(program)
                );
                if (needs_path_validation || is_destructive_cli_file_cmd)
                    && let Err(err) = self.validate_path(&item.path, item.allowed_root.as_deref())
                {
                    if is_not_found_safety_error(&err) {
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(VANISHED_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                        if let Some(cb) = progress_cb {
                            cb(idx + 1, total, batch.freed_bytes);
                        }
                        continue;
                    }
                    if matches!(
                        err,
                        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
                    ) {
                        record_safety_violation(
                            item,
                            elev_mode_label,
                            err,
                            &mut batch,
                            &mut first_safety_violation,
                        );
                    } else {
                        let err_msg = format_safety_error_for_outcome(&err);
                        log_safety_io_failure(item, elev_mode_label, &err);
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            elev_mode_label,
                            "Failed",
                            Some(err_msg.clone()),
                        );
                        batch.push_failed(item, err_msg);
                    }
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                // CORE-08: Validate descendants of elevated directory targets before running
                // privileged removal (`rm -rf` / elevated `FileDelete`), rejecting nested `.git`,
                // `.env`, active swapfiles, cross-mount boundaries, and whitelisted paths.
                if matches!(item.method, CleanMethod::FileDelete) || is_destructive_cli_file_cmd {
                    let clean_target = normalize_leaf_target(&item.path);
                    if let Ok(meta) = std::fs::symlink_metadata(&clean_target)
                        && !is_link_like(&meta)
                        && meta.file_type().is_dir()
                    {
                        let active_swaps = load_active_linux_swapfiles();
                        let policy = self.descendant_policy_for_automated_root(&item.path);
                        let dir_check = if is_mountpoint_boundary(&clean_target, &meta) {
                            Err(SafetyError::ProtectedPath {
                                path: item.path.clone(),
                                reason: "target is an active filesystem mountpoint".to_string(),
                            })
                        } else {
                            self.validate_dir_descendants_safe(
                                &clean_target,
                                policy,
                                Some(&clean_target),
                                &active_swaps,
                            )
                        };
                        if let Err(err) = dir_check {
                            if is_not_found_safety_error(&err) {
                                batch.push_audit(
                                    item,
                                    mode,
                                    "Skipped",
                                    Some(VANISHED_SKIP_REASON.to_string()),
                                );
                                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                            } else if matches!(
                                err,
                                SafetyError::ProtectedPath { .. }
                                    | SafetyError::SymlinkEscape { .. }
                            ) {
                                record_safety_violation(
                                    item,
                                    elev_mode_label,
                                    err,
                                    &mut batch,
                                    &mut first_safety_violation,
                                );
                            } else {
                                let err_msg = format_safety_error_for_outcome(&err);
                                log_safety_io_failure(item, elev_mode_label, &err);
                                batch.push_audit_with_mode_label(
                                    item,
                                    item.size_bytes,
                                    elev_mode_label,
                                    "Failed",
                                    Some(err_msg.clone()),
                                );
                                batch.push_failed(item, err_msg);
                            }
                            if let Some(cb) = progress_cb {
                                cb(idx + 1, total, batch.freed_bytes);
                            }
                            continue;
                        }
                    }
                }

                if matches!(
                    item.method,
                    CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
                ) && let Err(err) = self.check_sqlite_wal_in_use(&item.path, allow_active)
                {
                    let err_msg = err.to_string();
                    batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    batch.push_skipped(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if let Err(err) = self.validate_elevated_plan(item, plan) {
                    if matches!(
                        err,
                        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
                    ) {
                        record_safety_violation(
                            item,
                            elev_mode_label,
                            err,
                            &mut batch,
                            &mut first_safety_violation,
                        );
                    } else {
                        let err_msg = format_safety_error_for_outcome(&err);
                        log_safety_io_failure(item, elev_mode_label, &err);
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            elev_mode_label,
                            "Failed",
                            Some(err_msg.clone()),
                        );
                        batch.push_failed(item, err_msg);
                    }
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if mode == DeletionMode::DryRun {
                    batch.push_audit(item, mode, "DryRun", None);
                    batch.push_succeeded(item, "DryRun".to_string(), item.size_bytes);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if mode == DeletionMode::Trash && !allow_permanent_for_elevated {
                    let msg = "Refused elevated destructive command in Trash mode; elevated system items cannot move to OS Trash — re-run with Permanent or Shred deletion mode (or confirm permanent elevated removal)".to_string();
                    tracing::warn!(
                        item_id = %item.id,
                        cleaner = %item.cleaner_id,
                        path = %item.path.display(),
                        error_code = crate::diagnostics::ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE,
                        "{msg}"
                    );
                    batch.push_audit_with_mode_label(
                        item,
                        item.size_bytes,
                        "Elevated",
                        "Failed",
                        Some(msg.clone()),
                    );
                    batch.push_failed(item, msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                let is_cancelled = || cancel.is_cancelled();
                match runner.execute(plan, credential, ELEVATION_TIMEOUT, &is_cancelled) {
                    ElevationExecOutcome::Succeeded => {
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Deleted",
                            None,
                        );
                        batch.push_succeeded(item, "Deleted".to_string(), item.size_bytes);
                    }
                    ElevationExecOutcome::AuthFailed(msg) => {
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Failed",
                            Some(msg.clone()),
                        );
                        drop(batch.flush_audits(storage));
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                    ElevationExecOutcome::Failed(msg) => {
                        if cancel.is_cancelled() {
                            drop(batch.flush_audits(storage));
                            return Err(BroomieError::Cancelled);
                        }
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Failed",
                            Some(msg.clone()),
                        );
                        batch.push_failed(item, msg);
                    }
                }

                if let Some(cb) = progress_cb {
                    cb(idx + 1, total, batch.freed_bytes);
                }
                continue;
            }

            if let Err(err) = self.execute_normal_item(
                item,
                mode,
                allow_active,
                inspector,
                &mut proc_snapshot,
                cancel,
                &mut batch,
                &mut first_safety_violation,
            ) {
                drop(batch.flush_audits(storage));
                return Err(err);
            }

            if let Some(cb) = progress_cb {
                cb(idx + 1, total, batch.freed_bytes);
            }
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_normal_item(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        proc_snapshot: &mut BatchProcessSnapshot,
        cancel: &CancellationToken,
        batch: &mut CleanBatchAcc,
        first_safety_violation: &mut Option<SafetyError>,
    ) -> Result<(), BroomieError> {
        let active_swaps = load_active_linux_swapfiles();
        let policy = self.descendant_policy_for_automated_root(&item.path);
        self.execute_normal_item_with_policy(
            item,
            mode,
            allow_active,
            inspector,
            proc_snapshot,
            cancel,
            policy,
            false,
            &active_swaps,
            batch,
            first_safety_violation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_normal_item_with_policy(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        proc_snapshot: &mut BatchProcessSnapshot,
        cancel: &CancellationToken,
        policy: DescendantExemptionPolicy,
        enforce_basket_hard_floor: bool,
        active_swaps: &HashSet<PathBuf>,
        batch: &mut CleanBatchAcc,
        first_safety_violation: &mut Option<SafetyError>,
    ) -> Result<(), BroomieError> {
        if let Some(err_msg) = self.active_skip_reason(item, inspector, allow_active, proc_snapshot)
        {
            batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
            batch.push_skipped(item, err_msg);
            return Ok(());
        }

        let needs_path_validation = matches!(
            item.method,
            CleanMethod::FileDelete
                | CleanMethod::CloudDehydrate
                | CleanMethod::SqliteVacuum
                | CleanMethod::SqliteDomainPrune { .. }
        );
        if enforce_basket_hard_floor
            && needs_path_validation
            && let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps)
        {
            if is_not_found_safety_error(&err) {
                batch.push_audit(
                    item,
                    mode,
                    "Skipped",
                    Some(VANISHED_SKIP_REASON.to_string()),
                );
                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                return Ok(());
            }
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }
        if needs_path_validation
            && let Err(err) = self.validate_path_with_swaps(
                &item.path,
                item.allowed_root.as_deref(),
                active_swaps,
            )
        {
            if is_not_found_safety_error(&err) {
                batch.push_audit(
                    item,
                    mode,
                    "Skipped",
                    Some(VANISHED_SKIP_REASON.to_string()),
                );
                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                return Ok(());
            }
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }

        let is_cloud_placeholder = matches!(item.method, CleanMethod::FileDelete)
            && self.is_cloud_placeholder_path(&item.path);
        if is_cloud_placeholder && !enforce_basket_hard_floor {
            let msg = "Cloud-only dataless placeholder skipped (0 local bytes)".to_string();
            batch.push_audit(item, mode, "Skipped", Some(msg.clone()));
            batch.push_skipped(item, msg);
            return Ok(());
        }
        let reported_freed = if is_cloud_placeholder {
            0
        } else {
            item.size_bytes
        };

        if matches!(item.method, CleanMethod::CloudDehydrate)
            && let Err(err) =
                self.validate_cloud_dehydrate_target(&item.path, item.allowed_root.as_deref())
        {
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }

        if matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        ) && let Err(err) = self.check_sqlite_wal_in_use(&item.path, allow_active)
        {
            let err_msg = err.to_string();
            batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
            batch.push_skipped(item, err_msg);
            return Ok(());
        }

        if mode == DeletionMode::DryRun {
            batch.push_audit_with_size(item, reported_freed, mode, "DryRun", None);
            batch.push_succeeded(item, "DryRun".to_string(), reported_freed);
            return Ok(());
        }

        let exec_result: Result<(String, u64), BroomieError> = match &item.method {
            CleanMethod::FileDelete => {
                let file_res = match mode {
                    DeletionMode::Trash => self
                        .safe_trash_target_with_policy(
                            &item.path,
                            item.allowed_root.as_deref(),
                            policy,
                            active_swaps,
                        )
                        .map(|()| ("Trashed".to_string(), reported_freed)),
                    DeletionMode::Permanent => self
                        .safe_remove_target_with_policy(
                            &item.path,
                            item.allowed_root.as_deref(),
                            false,
                            policy,
                            active_swaps,
                        )
                        .map(|()| ("Deleted".to_string(), reported_freed)),
                    DeletionMode::Shred => self
                        .safe_remove_target_with_policy(
                            &item.path,
                            item.allowed_root.as_deref(),
                            true,
                            policy,
                            active_swaps,
                        )
                        .map(|()| ("Deleted".to_string(), reported_freed)),
                    DeletionMode::DryRun => unreachable!("handled above"),
                };
                match file_res {
                    Ok(ok) => Ok(ok),
                    Err(err) if is_not_found_safety_error(&err) => {
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(VANISHED_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    Err(err) if is_directory_not_empty_safety_error(&err) => {
                        tracing::debug!(
                            item_id = %item.id,
                            cleaner = %item.cleaner_id,
                            path = %item.path.display(),
                            mode = deletion_mode_str(mode),
                            %err,
                            "clean target actively modified during deletion; skipping"
                        );
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(ACTIVE_MODIFICATION_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, ACTIVE_MODIFICATION_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    Err(err) => Err(safety_to_broomie(err)),
                }
            }
            CleanMethod::CliCommand { program, args } => {
                match validate_cli_command(self, item, program, args) {
                    Ok(()) => {
                        match execute_cli_command_measured(
                            program,
                            args,
                            &item.path,
                            item.size_bytes,
                            cancel,
                        ) {
                            Ok(freed) => Ok(("Deleted".to_string(), freed)),
                            Err(BroomieError::Cancelled) => Err(BroomieError::Cancelled),
                            Err(err)
                                if is_cli_tool_unavailable(&err)
                                    && cli_command_supports_safe_dir_fallback(
                                        item, program, args,
                                    ) =>
                            {
                                tracing::info!(
                                    item_id = %item.id,
                                    cleaner = %item.cleaner_id,
                                    program,
                                    path = %item.path.display(),
                                    reason = %err,
                                    "CLI tool unavailable or unconfigured shim; falling back to SafetyGuard direct cleanup"
                                );
                                match self.execute_cli_safe_dir_fallback(
                                    item,
                                    mode,
                                    policy,
                                    enforce_basket_hard_floor,
                                    active_swaps,
                                    cancel,
                                ) {
                                    Ok(CliFallbackOutcome::Cleaned {
                                        outcome_label,
                                        freed_bytes,
                                    }) => Ok((outcome_label, freed_bytes)),
                                    Ok(CliFallbackOutcome::Skipped { reason }) => {
                                        batch.push_audit(
                                            item,
                                            mode,
                                            "Skipped",
                                            Some(reason.clone()),
                                        );
                                        batch.push_skipped(item, reason);
                                        return Ok(());
                                    }
                                    Err(fallback_err) => Err(fallback_err),
                                }
                            }
                            Err(err) => Err(sanitize_cli_shim_error(program, err)),
                        }
                    }
                    Err(err) => Err(err),
                }
            }
            CleanMethod::SqliteVacuum => execute_sqlite_vacuum(&item.path)
                .map(|reclaimed| ("Deleted".to_string(), reclaimed))
                .map_err(|e| {
                    BroomieError::Other(
                        SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: e.to_string(),
                        }
                        .to_string(),
                    )
                }),
            CleanMethod::SqliteDomainPrune {
                tables,
                whitelist_domains,
            } => execute_sqlite_domain_prune(&item.path, tables, whitelist_domains)
                .map(|reclaimed| ("Deleted".to_string(), reclaimed))
                .map_err(|e| {
                    BroomieError::Other(
                        SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: e.to_string(),
                        }
                        .to_string(),
                    )
                }),
            CleanMethod::CloudDehydrate => broomie_platform::dehydrate_cloud_file(&item.path)
                .map(|outcome| {
                    let label = if outcome.already_dataless {
                        "AlreadyDataless"
                    } else {
                        "Dehydrated"
                    };
                    (label.to_string(), outcome.freed_bytes)
                })
                .map_err(BroomieError::Platform),
            CleanMethod::NativeRecycleBin => {
                execute_native_recycle_bin(&item.path, item.size_bytes)
            }
        };

        let audit_mode_label = if matches!(item.method, CleanMethod::CloudDehydrate) {
            "cloud_dehydrate"
        } else if matches!(item.method, CleanMethod::NativeRecycleBin) {
            "native_recycle_bin"
        } else {
            deletion_mode_str(mode)
        };

        match exec_result {
            Ok((outcome_label, item_freed)) => {
                batch.push_audit_with_mode_label(
                    item,
                    item_freed,
                    audit_mode_label,
                    &outcome_label,
                    None,
                );
                batch.push_succeeded(item, outcome_label, item_freed);
            }
            Err(BroomieError::Cancelled) => {
                return Err(BroomieError::Cancelled);
            }
            Err(BroomieError::SafetyViolation(err)) => {
                record_safety_violation(item, audit_mode_label, err, batch, first_safety_violation);
            }
            Err(err) => {
                if let BroomieError::Io(ref io_err) = err {
                    if is_directory_not_empty_io_err(io_err) {
                        tracing::debug!(
                            item_id = %item.id,
                            cleaner = %item.cleaner_id,
                            path = %item.path.display(),
                            mode = audit_mode_label,
                            %io_err,
                            "clean target actively modified during deletion; skipping"
                        );
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            audit_mode_label,
                            "Skipped",
                            Some(ACTIVE_MODIFICATION_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, ACTIVE_MODIFICATION_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    tracing::warn!(
                        item_id = %item.id,
                        cleaner = %item.cleaner_id,
                        path = %item.path.display(),
                        mode = audit_mode_label,
                        io_kind = ?io_err.kind(),
                        os_errno = io_err.raw_os_error(),
                        error_code = safety_io_error_code(io_err),
                        %io_err,
                        "clean item I/O failure"
                    );
                }
                let err_msg = err.to_string();
                batch.push_audit_with_mode_label(
                    item,
                    item.size_bytes,
                    audit_mode_label,
                    "Failed",
                    Some(err_msg.clone()),
                );
                batch.push_failed(item, err_msg);
            }
        }

        Ok(())
    }

    fn validate_cloud_dehydrate_target(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let meta = std::fs::symlink_metadata(target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            let resolved = resolve_symlink_target(target).unwrap_or_else(|_| target.to_path_buf());
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolved,
                allowed_root: allowed_root.unwrap_or(target).to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "cloud dehydration requires a regular file".to_string(),
            });
        }
        Ok(())
    }

    fn safe_trash_target_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        self.validate_path_with_swaps(target, allowed_root, active_swaps)?;
        let clean_target = normalize_leaf_target(target);
        let meta = std::fs::symlink_metadata(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;
        let is_real_dir = !is_link_like(&meta) && meta.file_type().is_dir();
        if is_active_swapfile(&clean_target, active_swaps)
            || (is_real_dir && contains_active_swapfile(&clean_target, active_swaps))
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }
        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        if is_real_dir {
            if is_mountpoint_boundary(&clean_target, &meta) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            #[cfg(unix)]
            self.validate_and_relax_readonly_for_trash_unix(
                target,
                &clean_target,
                allowed_root,
                policy,
                active_swaps,
                &meta,
            )?;
            #[cfg(not(unix))]
            {
                let has_readonly = self.validate_dir_descendants_safe_fallback_with_hint(
                    &clean_target,
                    policy,
                    Some(&clean_target),
                    active_swaps,
                )?;
                if has_readonly || meta.permissions().readonly() {
                    relax_readonly_validated_tree_fallback(&clean_target)?;
                }
            }
        } else if !is_link_like(&meta) && meta.file_type().is_file() {
            #[cfg(unix)]
            self.relax_readonly_regular_file_for_trash_unix(
                target,
                &clean_target,
                allowed_root,
                active_swaps,
                &meta,
            )?;
            #[cfg(not(unix))]
            if meta.permissions().readonly() {
                let _ = clear_readonly_if_non_symlink(&clean_target);
            }
        }
        trash_path_platform_safe(target).map_err(|e| {
            if let Err(io_err) = std::fs::symlink_metadata(&clean_target)
                && is_not_found_io_err(&io_err)
            {
                return SafetyError::Io {
                    path: target.to_path_buf(),
                    source: io_err,
                };
            }
            if is_directory_not_empty_trash_err(&e) {
                return SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::DirectoryNotEmpty,
                        e.to_string(),
                    ),
                };
            }
            SafetyError::TrashFailed {
                path: target.to_path_buf(),
                reason: e.to_string(),
            }
        })
    }

    fn validate_dir_descendants_safe(
        &self,
        dir: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        #[cfg(unix)]
        {
            use nix::dir::Dir;
            use nix::fcntl::OFlag;
            use nix::sys::stat::Mode;

            let opened = Dir::open(
                dir,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| SafetyError::Io {
                path: dir.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            let dir_display = canonicalize_with_existing_prefix(dir);
            let root_canon = cleanup_root.map(canonicalize_or_lexical);
            self.validate_dir_descendants_safe_unix(
                opened,
                &dir_display,
                policy,
                root_canon.as_deref(),
                active_swaps,
            )
        }
        #[cfg(not(unix))]
        {
            self.validate_dir_descendants_safe_fallback_with_hint(
                dir,
                policy,
                cleanup_root,
                active_swaps,
            )
            .map(|_| ())
        }
    }

    #[cfg(not(unix))]
    fn validate_dir_descendants_safe_fallback_with_hint(
        &self,
        dir: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<bool, SafetyError> {
        let mut has_readonly = false;
        if broomie_platform::is_read_only_filesystem(dir) {
            return Err(SafetyError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if is_link_like(&dir_meta) || !dir_meta.file_type().is_dir() {
            return Err(SafetyError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "trash target descendant changed to non-directory during validation"
                    .to_string(),
            });
        }
        if dir_meta.permissions().readonly() {
            has_readonly = true;
        }
        let entries = std::fs::read_dir(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: dir.to_path_buf(),
                        source,
                    });
                }
            };
            let child = entry.path();
            if is_active_swapfile(&child, active_swaps) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "active swapfile encountered inside cleanup target".to_string(),
                });
            }
            if self.is_protected_path_with_policy(&child, policy) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "protected entry encountered inside trash target".to_string(),
                });
            }
            if self.is_whitelisted_descendant(&child) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                        .to_string(),
                });
            }
            let meta = match std::fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            };
            if is_link_like(&meta) {
                if let Err(err) = self.validate_nested_symlink_with_raw(
                    &child,
                    None,
                    policy,
                    cleanup_root,
                    active_swaps,
                ) && !is_not_found_safety_error(&err)
                {
                    return Err(err);
                }
            } else if meta.file_type().is_dir() {
                if is_mountpoint_boundary(&child, &meta) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                match self.validate_dir_descendants_safe_fallback_with_hint(
                    &child,
                    policy,
                    cleanup_root,
                    active_swaps,
                ) {
                    Ok(child_readonly) => {
                        has_readonly |= child_readonly;
                    }
                    Err(err) if is_not_found_safety_error(&err) => {}
                    Err(err) => return Err(err),
                }
            } else if meta.file_type().is_file() && meta.permissions().readonly() {
                has_readonly = true;
            }
        }
        Ok(has_readonly)
    }

    #[cfg(unix)]
    fn open_validated_unix_target_parent(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<
        (
            nix::dir::Dir,
            nix::sys::stat::FileStat,
            std::ffi::OsString,
            PathBuf,
        ),
        SafetyError,
    > {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::dir::Dir;
        use nix::fcntl::OFlag;
        use nix::sys::stat::{Mode, fstat};

        let Some(file_name) = clean_target.file_name() else {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target has no file name".to_string(),
            });
        };
        let parent_path = clean_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent =
            std::fs::canonicalize(parent_path).map_err(|source| SafetyError::Io {
                path: parent_path.to_path_buf(),
                source,
            })?;
        let resolved_leaf = canon_parent.join(file_name);
        if let Some(root) = allowed_root {
            let canon_root = canonicalize_or_lexical(root);
            if !canonical_path_within(&resolved_leaf, &canon_root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved_leaf,
                    allowed_root: canon_root,
                });
            }
        }
        if self.is_protected_path_lexical_with_policy(&resolved_leaf, policy) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into a protected path".to_string(),
            });
        }
        if is_active_swapfile(&resolved_leaf, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into an active swapfile".to_string(),
            });
        }
        let parent_meta =
            std::fs::symlink_metadata(&canon_parent).map_err(|source| SafetyError::Io {
                path: canon_parent.clone(),
                source,
            })?;
        if parent_meta.file_type().is_symlink() {
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolve_symlink_target(&canon_parent).unwrap_or(canon_parent),
                allowed_root: allowed_root.unwrap_or(parent_path).to_path_buf(),
            });
        }
        let parent_dir = Dir::open(
            &canon_parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let parent_stat = fstat(parent_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: canon_parent,
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        let dev_mismatch = (parent_stat.st_dev as u64) != parent_meta.dev()
            || (parent_stat.st_ino as u64) != parent_meta.ino();
        if dev_mismatch {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent directory changed during open (possible symlink/mount TOCTOU)"
                    .to_string(),
            });
        }
        if broomie_platform::is_fd_read_only_filesystem(parent_dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        Ok((
            parent_dir,
            parent_stat,
            file_name.to_os_string(),
            resolved_leaf,
        ))
    }

    #[cfg(unix)]
    fn validate_and_relax_readonly_for_trash_unix(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        expected_meta: &std::fs::Metadata,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::dir::Dir;
        use nix::fcntl::OFlag;
        use nix::sys::stat::{Mode, fstat};

        let (parent_dir, parent_stat, file_name, resolved_leaf) = self
            .open_validated_unix_target_parent(
                target,
                clean_target,
                allowed_root,
                policy,
                active_swaps,
            )?;

        let open_flags =
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let validate_dir = Dir::openat(
            parent_dir.as_fd(),
            file_name.as_os_str(),
            open_flags,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let validate_stat = fstat(validate_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        if (validate_stat.st_dev as u64) != expected_meta.dev()
            || (validate_stat.st_ino as u64) != expected_meta.ino()
        {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target directory changed during validation".to_string(),
            });
        }
        #[allow(clippy::unnecessary_cast)]
        if (validate_stat.st_dev as u64) != (parent_stat.st_dev as u64) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an active filesystem mountpoint".to_string(),
            });
        }

        let mut arena = ValidatedArena::default();
        let walk = UnixDirWalkCtx {
            policy,
            cleanup_root: Some(&resolved_leaf),
            active_swaps,
            shred: false,
            stat_readonly_leaves: true,
            has_whitelist: self.has_active_whitelist(),
            may_match_roots: self.may_contain_protected_roots(&resolved_leaf, active_swaps),
        };
        let mut walk_buf = resolved_leaf.clone();
        let validated = self.validate_dir_descendants_unix_inner(
            validate_dir,
            &mut walk_buf,
            &walk,
            Some(&mut arena),
            true,
        )?;

        if validated.needs_writable || validated.has_readonly_subtree {
            let relax_dir = Dir::openat(
                parent_dir.as_fd(),
                file_name.as_os_str(),
                open_flags,
                Mode::empty(),
            )
            .map_err(|err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            walk_buf.clone_from(&resolved_leaf);
            #[allow(clippy::unnecessary_cast)]
            relax_readonly_validated_dir_unix(
                relax_dir,
                &mut walk_buf,
                &validated,
                &arena,
                validate_stat.st_dev as u64,
                validate_stat.st_ino as u64,
            )?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn relax_readonly_regular_file_for_trash_unix(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
        expected_meta: &std::fs::Metadata,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::errno::Errno;
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::{Mode, SFlag, fstat};

        let mode_bits = expected_meta.mode();
        if (mode_bits & 0o200) != 0 || expected_meta.nlink() > 1 {
            return Ok(());
        }

        let (parent_dir, _, file_name, _) = self.open_validated_unix_target_parent(
            target,
            clean_target,
            allowed_root,
            DescendantExemptionPolicy::default(),
            active_swaps,
        )?;

        match openat(
            parent_dir.as_fd(),
            file_name.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = std::fs::File::from(fd);
                let st = fstat(file.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
                #[allow(clippy::unnecessary_cast)]
                if kind != SFlag::S_IFREG
                    || (st.st_dev as u64) != expected_meta.dev()
                    || (st.st_ino as u64) != expected_meta.ino()
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "file changed between validation and trash".to_string(),
                    });
                }
                #[allow(clippy::unnecessary_cast)]
                if (st.st_nlink as u64) <= 1 {
                    let _ = ensure_fd_user_writable_unix(file.as_fd(), clean_target)?;
                }
                Ok(())
            }
            Err(Errno::ELOOP) => Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target changed to symlink before trash".to_string(),
            }),
            Err(Errno::EACCES | Errno::EPERM) if (mode_bits & 0o400) == 0 => Ok(()),
            Err(err) => Err(SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            }),
        }
    }

    #[cfg(unix)]
    fn may_contain_protected_roots(
        &self,
        dir_path: &Path,
        active_swaps: &HashSet<PathBuf>,
    ) -> bool {
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        let dir_slash = normalize_slashes_lower(dir_path);
        if self
            .exact_protected
            .iter()
            .chain(self.prefix_protected.iter())
            .chain(active_swaps.iter())
            .any(|prot| cand_is_ancestor_of(dir_path, &dir_slash, prot, case_insensitive))
        {
            return true;
        }
        if case_insensitive || !dir_path.starts_with("/") {
            for win_prefix in &self.win_prefix_protected {
                if win_prefix == &dir_slash
                    || win_prefix
                        .strip_prefix(&dir_slash)
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    return true;
                }
            }
            if case_insensitive {
                for home_lower in std::iter::once(self.home_norm_lower.as_str())
                    .chain(self.canon_home_norm_lower.as_deref())
                {
                    if home_lower == dir_slash
                        || home_lower
                            .strip_prefix(&dir_slash)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[cfg(unix)]
    fn is_protected_descendant_leaf_lexical(
        &self,
        child_name: &std::ffi::OsStr,
        child_path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        let raw = child_name.to_string_lossy();
        let seg = if cfg!(windows) {
            raw.trim_end_matches(['.', ' '])
        } else {
            raw.as_ref()
        };
        if is_protected_credential_component_name(seg) {
            return true;
        }
        if seg.eq_ignore_ascii_case(".git") {
            if policy.allow_user_confirmed_project_markers {
                return false;
            }
            if !policy.allow_ephemeral_git {
                return true;
            }
            return self.matches_protected_components(child_path, policy);
        }
        if is_protected_env_component_name(seg) {
            if policy.allow_user_confirmed_project_markers {
                return false;
            }
            if !policy.allow_ephemeral_env && !policy.allow_package_cache_env {
                return true;
            }
            return self.matches_protected_components(child_path, policy);
        }
        false
    }

    #[cfg(unix)]
    fn validate_dir_descendants_safe_unix(
        &self,
        dir: nix::dir::Dir,
        dir_path: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let walk = UnixDirWalkCtx {
            policy,
            cleanup_root,
            active_swaps,
            shred: false,
            stat_readonly_leaves: false,
            has_whitelist: self.has_active_whitelist(),
            may_match_roots: self.may_contain_protected_roots(dir_path, active_swaps),
        };
        if self.is_protected_path_lexical_with_policy(dir_path, policy) {
            return Err(SafetyError::ProtectedPath {
                path: dir_path.to_path_buf(),
                reason: "protected entry encountered inside trash target".to_string(),
            });
        }
        let mut child_buf = dir_path.to_path_buf();
        let _ = self.validate_dir_descendants_unix_inner(dir, &mut child_buf, &walk, None, true)?;
        Ok(())
    }

    #[cfg(unix)]
    fn validate_dir_descendants_unix_inner(
        &self,
        mut dir: nix::dir::Dir,
        dir_buf: &mut PathBuf,
        walk: &UnixDirWalkCtx<'_>,
        mut arena: Option<&mut ValidatedArena>,
        check_rofs: bool,
    ) -> Result<ValidatedDir, SafetyError> {
        use std::ffi::OsStr;
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::{Dir, Type};
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};

        if check_rofs && broomie_platform::is_fd_read_only_filesystem(dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: dir_buf.clone(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_stat = fstat(dir.as_fd()).map_err(|err| SafetyError::Io {
            path: dir_buf.clone(),
            source: std::io::Error::from(err),
        })?;

        let mut names_buf: Vec<u8> = Vec::new();
        let mut name_entries: Vec<(usize, usize, Option<Type>)> = Vec::new();
        collect_dir_entry_cstrs_into(&mut dir, dir_buf, &mut names_buf, &mut name_entries)?;

        let mut validated = ValidatedDir {
            needs_writable: !Mode::from_bits_truncate(dir_stat.st_mode).contains(Mode::S_IWUSR),
            ..ValidatedDir::default()
        };

        for &(start, end, d_type) in &name_entries {
            let Ok(name_cstr) = std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end]) else {
                continue;
            };
            let name_bytes = name_cstr.to_bytes();
            let child_name = OsStr::from_bytes(name_bytes);

            let can_skip_fstatat = !walk.shred
                && !(walk.stat_readonly_leaves && matches!(d_type, Some(Type::File)))
                && matches!(
                    d_type,
                    Some(
                        Type::File
                            | Type::Fifo
                            | Type::Socket
                            | Type::CharacterDevice
                            | Type::BlockDevice
                    )
                );

            if can_skip_fstatat {
                let dot_candidate = name_bytes.first() == Some(&b'.');
                if walk.has_whitelist || walk.may_match_roots || dot_candidate {
                    dir_buf.push(child_name);
                    if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason:
                                "descendant matches user whitelist entry in <config_dir>/whitelist"
                                    .to_string(),
                        });
                    }
                    if walk.may_match_roots
                        && is_active_swapfile_lexical(dir_buf, walk.active_swaps)
                    {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason: "active swapfile encountered inside cleanup target".to_string(),
                        });
                    }
                    let is_protected = if walk.may_match_roots {
                        self.is_protected_path_lexical_with_policy(dir_buf, walk.policy)
                    } else {
                        self.is_protected_descendant_leaf_lexical(child_name, dir_buf, walk.policy)
                    };
                    if is_protected {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason: "protected entry encountered inside trash target".to_string(),
                        });
                    }
                    dir_buf.pop();
                }
                if let Some(ar) = arena.as_deref_mut() {
                    validated.leaves.push(ValidatedLeaf {
                        name: ar.push_cstr(name_cstr),
                        is_reg: matches!(d_type, Some(Type::File)),
                        is_dataless: false,
                        needs_writable: false,
                        dev: 0,
                        ino: 0,
                    });
                }
                continue;
            }

            let st = match fstatat(dir.as_fd(), name_cstr, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(err) => {
                    dir_buf.push(child_name);
                    return Err(SafetyError::Io {
                        path: dir_buf.clone(),
                        source: std::io::Error::from(err),
                    });
                }
            };
            let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

            if kind == SFlag::S_IFLNK {
                dir_buf.push(child_name);
                if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                            .to_string(),
                    });
                }
                let raw_target = match readlinkat(dir.as_fd(), name_cstr) {
                    Ok(t) => t,
                    Err(Errno::ENOENT) => {
                        dir_buf.pop();
                        continue;
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: dir_buf.clone(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                self.validate_nested_symlink_with_raw(
                    dir_buf,
                    Some(PathBuf::from(raw_target)),
                    walk.policy,
                    walk.cleanup_root,
                    walk.active_swaps,
                )?;
                if let Some(ar) = arena.as_deref_mut() {
                    #[allow(clippy::unnecessary_cast)]
                    validated.leaves.push(ValidatedLeaf {
                        name: ar.push_cstr(name_cstr),
                        is_reg: false,
                        is_dataless: false,
                        needs_writable: false,
                        dev: st.st_dev as u64,
                        ino: st.st_ino as u64,
                    });
                }
                dir_buf.pop();
                continue;
            }

            let dot_candidate = name_bytes.first() == Some(&b'.');
            if walk.has_whitelist || walk.may_match_roots || dot_candidate {
                dir_buf.push(child_name);
                if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                            .to_string(),
                    });
                }
                if walk.may_match_roots && is_active_swapfile_lexical(dir_buf, walk.active_swaps) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "active swapfile encountered inside cleanup target".to_string(),
                    });
                }
                let is_protected = if walk.may_match_roots {
                    self.is_protected_path_lexical_with_policy(dir_buf, walk.policy)
                } else {
                    self.is_protected_descendant_leaf_lexical(child_name, dir_buf, walk.policy)
                };
                if is_protected {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "protected entry encountered inside trash target".to_string(),
                    });
                }
                if kind != SFlag::S_IFDIR {
                    dir_buf.pop();
                }
            } else if kind == SFlag::S_IFDIR {
                dir_buf.push(child_name);
            }

            if kind == SFlag::S_IFDIR {
                #[allow(clippy::unnecessary_cast)]
                if (st.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                let sub_dir = match Dir::openat(
                    dir.as_fd(),
                    name_cstr,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(d) => d,
                    Err(Errno::ENOENT) => {
                        dir_buf.pop();
                        continue;
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: dir_buf.clone(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: dir_buf.clone(),
                    source: std::io::Error::from(err),
                })?;
                #[allow(clippy::unnecessary_cast)]
                if (sub_stat.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                // Same st_dev as already-checked writable parent -> no per-subdir fstatfs needed.
                let sub_validated = self.validate_dir_descendants_unix_inner(
                    sub_dir,
                    dir_buf,
                    walk,
                    arena.as_deref_mut(),
                    false,
                )?;
                if let Some(ar) = arena.as_deref_mut() {
                    if sub_validated.needs_writable || sub_validated.has_readonly_subtree {
                        validated.has_readonly_subtree = true;
                    }
                    #[allow(clippy::unnecessary_cast)]
                    validated.subdirs.push(ValidatedSubdir {
                        name: ar.push_cstr(name_cstr),
                        dev: sub_stat.st_dev as u64,
                        ino: sub_stat.st_ino as u64,
                        tree: sub_validated,
                    });
                }
                dir_buf.pop();
            } else if let Some(ar) = arena.as_deref_mut() {
                let is_reg = kind == SFlag::S_IFREG;
                #[allow(clippy::unnecessary_cast)]
                let needs_writable = walk.stat_readonly_leaves
                    && is_reg
                    && !Mode::from_bits_truncate(st.st_mode).contains(Mode::S_IWUSR)
                    && (st.st_nlink as u64) <= 1;
                if needs_writable {
                    validated.has_readonly_subtree = true;
                }
                let is_dataless = walk.shred && is_reg && {
                    #[cfg(target_os = "macos")]
                    let os_dataless =
                        if broomie_platform::cloud::is_macos_dataless_flags(st.st_flags) {
                            true
                        } else if st.st_blocks == 0 && st.st_size > 0 {
                            dir_buf.push(child_name);
                            let in_cloud =
                                broomie_platform::detect_cloud_provider_for_path(dir_buf).is_some();
                            dir_buf.pop();
                            in_cloud
                        } else {
                            false
                        };
                    #[cfg(not(target_os = "macos"))]
                    let os_dataless = false;

                    #[cfg(test)]
                    let test_dataless =
                        !os_dataless && !self.test_cloud_placeholders.is_empty() && {
                            dir_buf.push(child_name);
                            let matched = self.test_cloud_placeholders.contains(dir_buf.as_path());
                            dir_buf.pop();
                            matched
                        };
                    #[cfg(not(test))]
                    let test_dataless = false;

                    os_dataless || test_dataless
                };
                #[allow(clippy::unnecessary_cast)]
                validated.leaves.push(ValidatedLeaf {
                    name: ar.push_cstr(name_cstr),
                    is_reg,
                    is_dataless,
                    needs_writable,
                    dev: st.st_dev as u64,
                    ino: st.st_ino as u64,
                });
            }
        }
        Ok(validated)
    }

    /// Validates a nested symlink encountered inside a directory being cleaned.
    ///
    /// Nested symlinks are never followed during Trash or recursive unlink/shred operations, so
    /// symlinks pointing outside `allowed_root` (such as macOS Sparkle DMG symlinks to
    /// `/Applications`) are safe to remove as long as neither the link nor its resolved target
    /// chain touches a protected path.
    fn validate_nested_symlink_with_raw(
        &self,
        symlink_path: &Path,
        first_raw_target: Option<PathBuf>,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let is_project_marker_leaf = symlink_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                let s = if cfg!(windows) {
                    n.trim_end_matches(['.', ' '])
                } else {
                    n
                };
                s.eq_ignore_ascii_case(".git") || is_protected_env_component_name(s)
            });
        let leaf_protected =
            if is_project_marker_leaf && !policy.allow_user_confirmed_project_markers {
                true
            } else {
                // Check the symlink entry's own path without dereferencing the symlink itself:
                // removing a nested symlink only unlinks the link entry and never touches its target.
                self.is_protected_path_without_deref_leaf(symlink_path, policy)
            };
        if leaf_protected || is_active_swapfile(symlink_path, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: symlink_path.to_path_buf(),
                reason: "protected entry encountered during cleanup".to_string(),
            });
        }
        match resolve_symlink_chain(
            symlink_path,
            first_raw_target,
            Some(self),
            policy,
            cleanup_root,
        )? {
            SymlinkChainOutcome::Resolved(resolved) => {
                if is_active_swapfile(&resolved, active_swaps) {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into an active swapfile".to_string(),
                    });
                }
                let resolved_policy = if policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&resolved, root))
                {
                    policy
                } else {
                    DescendantExemptionPolicy::default()
                };
                if self.is_protected_nested_symlink_target(&resolved, resolved_policy) {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into a protected path".to_string(),
                    });
                }
                Ok(())
            }
            SymlinkChainOutcome::Cycle => Ok(()),
        }
    }

    fn safe_remove_target_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        self.validate_path_with_swaps(target, allowed_root, active_swaps)?;

        #[cfg(unix)]
        {
            self.safe_remove_target_unix_with_policy(
                target,
                allowed_root,
                shred,
                policy,
                active_swaps,
            )
        }
        #[cfg(not(unix))]
        {
            self.safe_remove_target_fallback_with_policy(
                target,
                allowed_root,
                shred,
                policy,
                active_swaps,
            )
        }
    }

    #[cfg(unix)]
    fn safe_remove_target_unix_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::dir::Dir;
        use nix::fcntl::{AtFlags, OFlag, openat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};
        use nix::unistd::{UnlinkatFlags, unlinkat};

        let Some(file_name) = target.file_name() else {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target has no file name".to_string(),
            });
        };
        let parent_path = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent =
            std::fs::canonicalize(parent_path).map_err(|source| SafetyError::Io {
                path: parent_path.to_path_buf(),
                source,
            })?;
        if let Some(root) = allowed_root {
            let canon_root = canonicalize_or_lexical(root);
            if !canon_parent.starts_with(&canon_root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: canon_parent,
                    allowed_root: canon_root,
                });
            }
        }
        let resolved_leaf = canon_parent.join(file_name);
        if self.is_protected_path(&resolved_leaf) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into a protected path".to_string(),
            });
        }
        if is_active_swapfile(&resolved_leaf, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into an active swapfile".to_string(),
            });
        }
        let parent_meta =
            std::fs::symlink_metadata(&canon_parent).map_err(|source| SafetyError::Io {
                path: canon_parent.clone(),
                source,
            })?;
        if parent_meta.file_type().is_symlink() {
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolve_symlink_target(&canon_parent).unwrap_or(canon_parent),
                allowed_root: allowed_root.unwrap_or(parent_path).to_path_buf(),
            });
        }
        let parent_dir = Dir::open(
            &canon_parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let fd_stat = fstat(parent_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: canon_parent,
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        let dev_mismatch = (fd_stat.st_dev as u64) != parent_meta.dev()
            || (fd_stat.st_ino as u64) != parent_meta.ino();
        if dev_mismatch {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent directory changed during open (possible symlink/mount TOCTOU)"
                    .to_string(),
            });
        }
        if broomie_platform::is_fd_read_only_filesystem(parent_dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }

        let st = fstatat(parent_dir.as_fd(), file_name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(
            |err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            },
        )?;
        let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

        if kind == SFlag::S_IFLNK {
            self.validate_path_with_swaps(&resolved_leaf, allowed_root, active_swaps)?;
            return unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::NoRemoveDir).map_err(
                |err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                },
            );
        }

        if kind == SFlag::S_IFDIR {
            #[allow(clippy::unnecessary_cast)]
            if (st.st_dev as u64) != (fd_stat.st_dev as u64) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            const MAX_DIR_REMOVE_ATTEMPTS: usize = 5;
            const RETRY_BACKOFF_MS: [u64; 4] = [10, 20, 40, 80];
            let open_flags =
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
            for attempt in 0..MAX_DIR_REMOVE_ATTEMPTS {
                let validate_dir =
                    match Dir::openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty()) {
                        Ok(d) => d,
                        Err(nix::errno::Errno::ENOENT) if attempt > 0 => return Ok(()),
                        Err(err) => {
                            return Err(SafetyError::Io {
                                path: target.to_path_buf(),
                                source: std::io::Error::from(err),
                            });
                        }
                    };
                let validate_stat = fstat(validate_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                #[allow(clippy::unnecessary_cast)]
                if (validate_stat.st_dev as u64) != (fd_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: target.to_path_buf(),
                        reason: "target is an active filesystem mountpoint".to_string(),
                    });
                }
                // Pre-validate every descendant in a single directory-scan FD pass (using lexical
                // checks for non-symlinks) before unlinking any entry so Permanent/Shred cleanups
                // fail atomically without a second readdir/fstatat/canonicalize traversal.
                let mut arena = ValidatedArena::default();
                let walk = UnixDirWalkCtx {
                    policy,
                    cleanup_root: Some(&resolved_leaf),
                    active_swaps,
                    shred,
                    stat_readonly_leaves: false,
                    has_whitelist: self.has_active_whitelist(),
                    may_match_roots: self.may_contain_protected_roots(&resolved_leaf, active_swaps),
                };
                let mut walk_buf = resolved_leaf.clone();
                let validated = self.validate_dir_descendants_unix_inner(
                    validate_dir,
                    &mut walk_buf,
                    &walk,
                    Some(&mut arena),
                    false,
                )?;

                let sub_dir =
                    match Dir::openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty()) {
                        Ok(d) => d,
                        Err(nix::errno::Errno::ENOENT) if attempt > 0 => return Ok(()),
                        Err(err) => {
                            return Err(SafetyError::Io {
                                path: target.to_path_buf(),
                                source: std::io::Error::from(err),
                            });
                        }
                    };
                let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                if sub_stat.st_dev != validate_stat.st_dev
                    || sub_stat.st_ino != validate_stat.st_ino
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "target directory changed between pre-validation and removal"
                            .to_string(),
                    });
                }
                walk_buf.clone_from(&resolved_leaf);
                let unlink_res =
                    unlink_validated_dir_unix(sub_dir, &mut walk_buf, &validated, &arena, shred)
                        .and_then(|()| {
                            unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::RemoveDir)
                                .map_err(|err| SafetyError::Io {
                                    path: target.to_path_buf(),
                                    source: std::io::Error::from(err),
                                })
                        });
                match unlink_res {
                    Ok(()) => return Ok(()),
                    Err(err) if is_not_found_safety_error(&err) && attempt > 0 => return Ok(()),
                    Err(err)
                        if is_directory_not_empty_safety_error(&err)
                            && attempt + 1 < MAX_DIR_REMOVE_ATTEMPTS =>
                    {
                        let delay_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(80);
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    Err(err) => return Err(err),
                }
            }
            unreachable!("MAX_DIR_REMOVE_ATTEMPTS > 0 always returns from loop")
        }

        if shred && kind == SFlag::S_IFREG {
            if self.is_unix_stat_cloud_placeholder_entry(&resolved_leaf, &st) {
                tracing::debug!(
                    path = %resolved_leaf.display(),
                    "skipping shred overwrite passes for cloud-only dataless placeholder; unlinking directly"
                );
            } else {
                let fd = match openat(
                    parent_dir.as_fd(),
                    file_name,
                    OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM)
                        if try_make_regular_file_writable_unix(
                            parent_dir.as_fd(),
                            file_name,
                            #[allow(clippy::unnecessary_cast)]
                            (st.st_dev as u64),
                            #[allow(clippy::unnecessary_cast)]
                            (st.st_ino as u64),
                        ) =>
                    {
                        openat(
                            parent_dir.as_fd(),
                            file_name,
                            OFlag::O_WRONLY
                                | OFlag::O_NOFOLLOW
                                | OFlag::O_NONBLOCK
                                | OFlag::O_CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|err| SafetyError::Io {
                            path: target.to_path_buf(),
                            source: std::io::Error::from(err),
                        })?
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: target.to_path_buf(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let file = std::fs::File::from(fd);
                let opened_meta = file.metadata().map_err(|source| SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                })?;
                #[allow(clippy::unnecessary_cast)]
                if !opened_meta.file_type().is_file()
                    || opened_meta.dev() != (st.st_dev as u64)
                    || opened_meta.ino() != (st.st_ino as u64)
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "file changed between pre-validation and shred".to_string(),
                    });
                }
                if opened_meta.nlink() > 1 {
                    tracing::warn!(
                        path = %target.display(),
                        nlink = opened_meta.nlink(),
                        "refusing in-place shred of hardlinked file; unlinking only"
                    );
                } else {
                    shred_open_file(file, target)?;
                }
            }
        }

        unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::NoRemoveDir).map_err(|err| {
            SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            }
        })
    }

    #[cfg(not(unix))]
    fn safe_remove_target_fallback_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        let clean_target = normalize_leaf_target(target);
        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let meta = std::fs::symlink_metadata(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;

        if is_link_like(&meta) {
            if let Some(root) = allowed_root {
                let resolved = resolve_symlink_target(&clean_target)?;
                let norm_root = canonicalize_or_lexical(root);
                if !canonical_path_within(&resolved, &norm_root) {
                    return Err(SafetyError::SymlinkEscape {
                        path: target.to_path_buf(),
                        target: resolved,
                        allowed_root: norm_root,
                    });
                }
            }
            return remove_symlink(&clean_target).map_err(|source| SafetyError::Io {
                path: target.to_path_buf(),
                source,
            });
        }

        if let Some(root) = allowed_root {
            let norm_root = canonicalize_or_lexical(root);
            let resolved = canonicalize_or_lexical(&clean_target);
            if !canonical_path_within(&resolved, &norm_root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: norm_root,
                });
            }
        }

        if meta.file_type().is_dir() {
            if is_mountpoint_boundary(&clean_target, &meta) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            self.validate_dir_descendants_safe(
                &clean_target,
                policy,
                Some(&clean_target),
                active_swaps,
            )?;
            self.safe_remove_dir_recursive_fallback(
                &clean_target,
                shred,
                policy,
                Some(&clean_target),
                active_swaps,
            )?;
            return Ok(());
        }

        if shred
            && meta.file_type().is_file()
            && !self.is_cloud_placeholder_metadata_path(&clean_target, &meta)
        {
            shred_regular_file(&clean_target)?;
        }
        match std::fs::remove_file(&clean_target) {
            Ok(()) => Ok(()),
            Err(source)
                if source.kind() == std::io::ErrorKind::PermissionDenied
                    && clear_readonly_if_non_symlink(&clean_target) =>
            {
                std::fs::remove_file(&clean_target).map_err(|source| SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                })
            }
            Err(source) => Err(SafetyError::Io {
                path: target.to_path_buf(),
                source,
            }),
        }
    }

    #[cfg(not(unix))]
    fn safe_remove_dir_recursive_fallback(
        &self,
        dir: &Path,
        shred: bool,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        const MAX_DIR_REMOVE_ATTEMPTS: usize = 5;
        const RETRY_BACKOFF_MS: [u64; 4] = [10, 20, 40, 80];
        for attempt in 0..MAX_DIR_REMOVE_ATTEMPTS {
            match self.safe_remove_dir_recursive_fallback_once(
                dir,
                shred,
                policy,
                cleanup_root,
                active_swaps,
            ) {
                Ok(()) => return Ok(()),
                Err(err) if is_not_found_safety_error(&err) && attempt > 0 => return Ok(()),
                Err(err)
                    if is_directory_not_empty_safety_error(&err)
                        && attempt + 1 < MAX_DIR_REMOVE_ATTEMPTS =>
                {
                    let delay_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(80);
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("MAX_DIR_REMOVE_ATTEMPTS > 0 always returns from loop")
    }

    #[cfg(not(unix))]
    fn safe_remove_dir_recursive_fallback_once(
        &self,
        dir: &Path,
        shred: bool,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if broomie_platform::is_read_only_filesystem(dir) {
            return Err(SafetyError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if is_link_like(&dir_meta) || !dir_meta.file_type().is_dir() {
            return Err(SafetyError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "directory target changed to non-directory during recursive removal"
                    .to_string(),
            });
        }
        if dir_meta.permissions().readonly() {
            drop(clear_readonly_if_non_symlink(dir));
        }

        let entries = std::fs::read_dir(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: dir.to_path_buf(),
                        source,
                    });
                }
            };
            let child = entry.path();
            if is_active_swapfile(&child, active_swaps) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "active swapfile encountered during recursive removal".to_string(),
                });
            }
            if self.is_protected_path_with_policy(&child, policy) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "protected entry encountered during recursive removal".to_string(),
                });
            }
            if self.is_whitelisted_descendant(&child) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                        .to_string(),
                });
            }

            let meta = match std::fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            };

            if is_link_like(&meta) {
                if let Err(err) = self.validate_nested_symlink_with_raw(
                    &child,
                    None,
                    policy,
                    cleanup_root,
                    active_swaps,
                ) {
                    if is_not_found_safety_error(&err) {
                        continue;
                    }
                    return Err(err);
                }
                if let Err(source) = remove_symlink(&child)
                    && !is_not_found_io_err(&source)
                {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            } else if meta.file_type().is_dir() {
                if is_mountpoint_boundary(&child, &meta) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during removal"
                            .to_string(),
                    });
                }
                if let Err(err) = self.safe_remove_dir_recursive_fallback_once(
                    &child,
                    shred,
                    policy,
                    cleanup_root,
                    active_swaps,
                ) && !is_not_found_safety_error(&err)
                {
                    return Err(err);
                }
            } else {
                if shred
                    && meta.file_type().is_file()
                    && !self.is_cloud_placeholder_metadata_path(&child, &meta)
                    && let Err(err) = shred_regular_file(&child)
                {
                    if is_not_found_safety_error(&err) {
                        continue;
                    }
                    return Err(err);
                }
                if let Err(source) = remove_file_clearing_readonly(&child)
                    && !is_not_found_io_err(&source)
                {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            }
        }

        if let Err(source) = remove_dir_clearing_readonly(dir)
            && !is_not_found_io_err(&source)
        {
            return Err(SafetyError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
        Ok(())
    }

    fn validate_elevated_plan(
        &self,
        item: &CleanItem,
        plan: &ElevationPlan,
    ) -> Result<(), SafetyError> {
        let Some((target_prog, target_args)) = plan.target_command() else {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan missing target command".to_string(),
            });
        };
        if has_unsafe_control_or_nul(target_prog)
            || target_args.iter().any(|a| has_unsafe_control_or_nul(a))
        {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan contains NUL or control newline characters".to_string(),
            });
        }
        let synthetic_profile = broomie_platform::PlatformProfile {
            os: match plan.tool {
                ElevationTool::Osascript => broomie_platform::OsKind::MacOs {
                    version: String::new(),
                },
                ElevationTool::WindowsUac => broomie_platform::OsKind::Windows {
                    build: String::new(),
                },
                ElevationTool::Pkexec | ElevationTool::Sudo => {
                    broomie_platform::OsKind::Linux(broomie_platform::LinuxDistro::Arch)
                }
            },
            arch: String::new(),
            hostname: String::new(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![plan.tool],
        };
        let target_arg_refs: Vec<&str> = target_args.iter().map(String::as_str).collect();
        let Some(expected_plan) = broomie_platform::ElevationPlan::for_command(
            &synthetic_profile,
            target_prog,
            &target_arg_refs,
            "",
        ) else {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan failed outer command validation".to_string(),
            });
        };
        if plan.command != expected_plan.command || plan.args != expected_plan.args {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan outer command does not match target command".to_string(),
            });
        }

        let check_bound_path_args = |args_to_check: &[String],
                                     require_at_least_one: bool|
         -> Result<(), SafetyError> {
            let mut seen_match = false;
            let mut after_double_dash = false;
            for arg in args_to_check {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.starts_with('-') {
                    continue;
                }
                let arg_path = Path::new(arg);
                if self.is_protected_path(arg_path) {
                    return Err(SafetyError::ProtectedPath {
                        path: arg_path.to_path_buf(),
                        reason: "elevation plan targets protected path".to_string(),
                    });
                }
                if !elevated_paths_match(arg_path, &item.path) {
                    return Err(SafetyError::SymlinkEscape {
                        path: arg_path.to_path_buf(),
                        target: arg_path.to_path_buf(),
                        allowed_root: item.path.clone(),
                    });
                }
                seen_match = true;
            }
            if require_at_least_one && !seen_match {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "elevation plan target args missing validated item.path".to_string(),
                });
            }
            Ok(())
        };

        match &item.method {
            CleanMethod::FileDelete => {
                if !is_bare_or_trusted_system_exe(target_prog)
                    || !is_destructive_file_program(target_prog)
                {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!(
                            "elevation FileDelete only permits rm/rmdir/unlink/shred, rejected '{target_prog}'"
                        ),
                    });
                }
                check_bound_path_args(target_args, true)?;
            }
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. } => {
                if is_disallowed_shell_program(target_prog) || is_env_wrapper_program(target_prog) {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "elevated SQLite clean cannot invoke shell interpreter".to_string(),
                    });
                }
                check_bound_path_args(target_args, false)?;
            }
            CleanMethod::CloudDehydrate => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "cloud dehydration does not execute elevated plans".to_string(),
                });
            }
            CleanMethod::NativeRecycleBin => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "native Recycle Bin emptying does not execute elevated plans"
                        .to_string(),
                });
            }
            CleanMethod::CliCommand { program, args } => {
                if target_prog != program || target_args != args.as_slice() {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "elevation plan command does not match CleanMethod::CliCommand"
                            .to_string(),
                    });
                }
                if is_destructive_file_program(target_prog) {
                    if !is_bare_or_trusted_system_exe(target_prog) {
                        return Err(SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: "destructive elevated executable path must be bare or trusted system path".to_string(),
                        });
                    }
                    check_bound_path_args(target_args, true)?;
                } else {
                    validate_allowlisted_cli_command(self, item, target_prog, target_args)?;
                }
            }
        }

        Ok(())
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
fn remove_symlink(path: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::remove_file(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return std::fs::remove_dir(path);
        }
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                std::fs::remove_dir(path)
            }
            Err(err) => Err(err),
        }
    }
}

const VANISHED_SKIP_REASON: &str = "Target already removed (no longer exists)";
const ACTIVE_MODIFICATION_SKIP_REASON: &str =
    "Directory is actively being modified by another process (skipped)";

fn is_not_found_io_err(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound
}

fn is_not_found_safety_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Io { source, .. } if is_not_found_io_err(source))
}

fn is_directory_not_empty_io_err(err: &std::io::Error) -> bool {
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

fn is_directory_not_empty_safety_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Io { source, .. } if is_directory_not_empty_io_err(source))
}

fn is_directory_not_empty_trash_err(err: &trash::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("directory not empty")
        || msg.contains("enotempty")
        || msg.contains("os error 39")
        || msg.contains("error_dir_not_empty")
}

fn is_dependency_package_cache_root_segments(segs: &[String]) -> bool {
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

fn is_dependency_package_cache_env_at(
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

fn safety_io_error_code(source: &std::io::Error) -> &'static str {
    if source.raw_os_error() == Some(1) || source.kind() == std::io::ErrorKind::PermissionDenied {
        "FS_EPERM"
    } else {
        "FS_IO"
    }
}

fn log_safety_io_failure(item: &CleanItem, mode_label: &str, err: &SafetyError) {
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

fn format_safety_error_for_outcome(err: &SafetyError) -> String {
    if let SafetyError::Io { source, .. } = err {
        if let Some(code) = source.raw_os_error() {
            return format!("{err} (errno={code}, {:?})", source.kind());
        }
        return format!("{err} ({:?})", source.kind());
    }
    err.to_string()
}

fn safety_to_broomie(err: SafetyError) -> BroomieError {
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

fn has_unsafe_control_or_nul(s: &str) -> bool {
    s.contains('\0') || s.contains('\r') || s.contains('\n')
}

fn program_stem_lower(program: &str) -> String {
    let file_name = basename_any_os(program).to_ascii_lowercase();
    file_name
        .strip_suffix(".exe")
        .unwrap_or(&file_name)
        .to_string()
}

fn is_destructive_file_program(program: &str) -> bool {
    matches!(
        program_stem_lower(program).as_str(),
        "rm" | "rmdir" | "unlink" | "shred"
    )
}

fn is_bare_or_trusted_system_exe(program: &str) -> bool {
    if program.is_empty() || program.starts_with('-') || has_unsafe_control_or_nul(program) {
        return false;
    }
    if !program.contains('/') && !program.contains('\\') {
        return true;
    }
    let norm = program.replace('\\', "/").to_ascii_lowercase();
    [
        "/usr/bin/",
        "/bin/",
        "/usr/sbin/",
        "/sbin/",
        "/usr/local/bin/",
        "/opt/homebrew/bin/",
        "c:/windows/system32/",
        "c:/windows/syswow64/",
    ]
    .iter()
    .any(|prefix| {
        norm.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    })
}

fn is_safe_pkg_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.contains("..")
        && !has_unsafe_control_or_nul(s)
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | ':' | '@' | '/')
        })
}

fn is_valid_cln01_windows_powershell_script(script: &str) -> bool {
    const EXACT_CLEAR_FN: &str = "$rp=[System.IO.FileAttributes]::ReparsePoint;$ro=[System.IO.FileAttributes]::ReadOnly;\
$grantAcl={param([string]$ip) & icacls $ip /setowner '*S-1-5-32-544' /L /C /Q | Out-Null; & icacls $ip /grant '*S-1-5-32-544:(F)' /L /C /Q | Out-Null};\
$unlinkFile={param([string]$fp) try{$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}catch{if($takeAcl){& $grantAcl $fp;$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}else{throw}}};\
$unlinkDir={param([string]$dp) try{$a=[System.IO.File]::GetAttributes($dp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($dp,[System.IO.FileAttributes]::Directory)};[System.IO.Directory]::Delete($dp,$false)}catch{if($takeAcl){& $grantAcl $dp;[System.IO.Directory]::Delete($dp,$false)}else{throw}}};\
$clearTree={param([string]$target,[bool]$remSelf,[bool]$takeAcl) if(-not (Test-Path -LiteralPath $target)){return};if(([System.IO.File]::GetAttributes($target) -band $rp) -ne 0){throw \"Refusing reparse-point root: $target\"};$stk=New-Object System.Collections.Generic.Stack[string];$post=New-Object System.Collections.Generic.Stack[string];$stk.Push($target);while($stk.Count -gt 0){$cur=$stk.Pop();if(([System.IO.File]::GetAttributes($cur) -band $rp) -ne 0){continue};if($cur -ne $target -or $remSelf){$post.Push($cur)};$di=New-Object System.IO.DirectoryInfo($cur);try{$entries=$di.GetFileSystemInfos()}catch{if($takeAcl){& $grantAcl $cur;$entries=$di.GetFileSystemInfos()}else{throw}};foreach($e in $entries){if(($e.Attributes -band $rp) -ne 0){if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){& $unlinkDir $e.FullName}else{& $unlinkFile $e.FullName};continue};if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){$stk.Push($e.FullName)}else{& $unlinkFile $e.FullName}}};while($post.Count -gt 0){& $unlinkDir $post.Pop()}};";
    let Some(rest) = script
        .strip_prefix(EXACT_CLEAR_FN)
        .and_then(|s| s.strip_prefix(' '))
    else {
        return false;
    };
    matches!(
        rest,
        "$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportQueue'; & $clearTree $p $false $false"
            | "$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportArchive'; & $clearTree $p $false $false"
            | "$p = Join-Path $env:WINDIR 'ServiceProfiles\\LocalService\\AppData\\Local\\FontCache'; Stop-Service -Name 'FontCache' -Force -ErrorAction SilentlyContinue; try { & $clearTree $p $false $false } finally { Start-Service -Name 'FontCache' -ErrorAction SilentlyContinue }"
            | "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\DeliveryOptimization\\Cache'; & $clearTree $p $false $false"
            | "$p = Join-Path $env:WINDIR 'ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache'; Stop-Service -Name 'dosvc' -Force -ErrorAction SilentlyContinue; try { & $clearTree $p $false $false } finally { Start-Service -Name 'dosvc' -ErrorAction SilentlyContinue }"
            | "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\Download'; Stop-Service -Name 'wuauserv' -Force -ErrorAction Stop; try { & $clearTree $p $false $false } finally { Start-Service -Name 'wuauserv' -ErrorAction SilentlyContinue }"
            | "$root = if ($env:SystemDrive.EndsWith(':')) { $env:SystemDrive + '\\' } else { $env:SystemDrive }; $p = Join-Path $root 'Windows.old'; & $clearTree $p $true $true"
    )
}

fn is_valid_msi_guid_arg(arg: &str) -> bool {
    let Some(guid) = arg.strip_prefix("/X").or_else(|| arg.strip_prefix("/x")) else {
        return false;
    };
    let Some(inner) = guid.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn validate_find_cli_args(
    guard: &SafetyGuard,
    item: &CleanItem,
    args: &[String],
) -> Result<(), SafetyError> {
    if args.is_empty() {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "`find` command requires explicit target directory".to_string(),
        });
    }
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        let flag_name = lower.split('=').next().unwrap_or(lower.as_str());
        if matches!(
            flag_name,
            "-exec"
                | "-execdir"
                | "-ok"
                | "-okdir"
                | "-fprint"
                | "-fprint0"
                | "-fprintf"
                | "-fls"
                | "-follow"
                | "-l"
                | "-h"
        ) || arg == "-L"
            || arg == "-H"
        {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: format!("forbidden `find` flag '{arg}' rejected"),
            });
        }
    }

    let mut idx = 0usize;
    if args.first().map(String::as_str) == Some("-P") {
        idx = 1;
    }
    let mut leading_paths = Vec::new();
    while idx < args.len() {
        let a = &args[idx];
        if a.starts_with('-') || a == "(" || a == ")" || a == "!" {
            break;
        }
        leading_paths.push(a.as_str());
        idx += 1;
    }
    if leading_paths.is_empty() {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "`find` command missing validated target path".to_string(),
        });
    }
    let is_empty_trash_cleaner = item.cleaner_id == "system.common"
        && (item.id == "system.common:empty_trash"
            || item.id.starts_with("system.common:empty_trash:")
            || item.id.starts_with("system.common:empty_trash_"));
    for raw_p in &leading_paths {
        let p = Path::new(raw_p);
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(SafetyError::InvalidPath {
                path: p.to_path_buf(),
                reason: "`find` path cannot contain '..' traversal".to_string(),
            });
        }
        if guard.is_protected_path(p) {
            return Err(SafetyError::ProtectedPath {
                path: p.to_path_buf(),
                reason: "`find` targets protected path".to_string(),
            });
        }
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && is_link_like(&meta)
        {
            return Err(SafetyError::SymlinkEscape {
                path: p.to_path_buf(),
                target: resolve_symlink_target(p).unwrap_or_else(|_| p.to_path_buf()),
                allowed_root: item.path.clone(),
            });
        }
        let matches_item = elevated_paths_match(p, &item.path)
            || (is_empty_trash_cleaner
                && ["files", "info", "expunged"]
                    .iter()
                    .any(|sub| elevated_paths_match(p, &item.path.join(sub))));
        if !matches_item {
            return Err(SafetyError::SymlinkEscape {
                path: p.to_path_buf(),
                target: p.to_path_buf(),
                allowed_root: item.path.clone(),
            });
        }
    }

    let mut has_mindepth_ge_1 = false;
    let mut saw_delete = false;
    let pred_args = &args[idx..];
    let mut pidx = 0usize;
    while pidx < pred_args.len() {
        let tok = pred_args[pidx].as_str();
        match tok {
            "-mindepth" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -mindepth` missing depth argument".to_string(),
                    });
                };
                let depth = val.parse::<u32>().map_err(|_| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("invalid `find -mindepth` value '{val}'"),
                })?;
                if depth >= 1 {
                    has_mindepth_ge_1 = true;
                }
                pidx += 2;
            }
            "-maxdepth" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -maxdepth` missing depth argument".to_string(),
                    });
                };
                let _ = val.parse::<u32>().map_err(|_| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("invalid `find -maxdepth` value '{val}'"),
                })?;
                pidx += 2;
            }
            "-type" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -type` missing type argument".to_string(),
                    });
                };
                if !matches!(val.as_str(), "f" | "d" | "l") {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!("unsupported `find -type` '{val}'"),
                    });
                }
                pidx += 2;
            }
            "-name" | "-iname" | "-path" => {
                if pred_args.get(pidx + 1).is_none() {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!("`find {tok}` missing pattern argument"),
                    });
                }
                pidx += 2;
            }
            "!" | "-not" | "-and" | "-or" | "-o" | "-empty" | "-print" => {
                pidx += 1;
            }
            "-delete" => {
                saw_delete = true;
                pidx += 1;
            }
            other => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported `find` predicate '{other}'"),
                });
            }
        }
    }

    if saw_delete {
        let delete_cleaner_allowed = (item.cleaner_id == "system.linux"
            && matches!(
                item.id.as_str(),
                "system.linux:coredump" | "system.linux:snap"
            ))
            || is_empty_trash_cleaner;
        if !delete_cleaner_allowed || !has_mindepth_ge_1 {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "arbitrary `find -delete` is forbidden outside allowlisted cleaner profiles with -mindepth >= 1".to_string(),
            });
        }
    }
    Ok(())
}

fn validate_allowlisted_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> Result<(), SafetyError> {
    if has_unsafe_control_or_nul(program) || args.iter().any(|a| has_unsafe_control_or_nul(a)) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "CLI command contains NUL or newline control characters".to_string(),
        });
    }
    if is_disallowed_shell_program(program) {
        let stem = program_stem_lower(program);
        if stem == "powershell" {
            if !is_bare_or_trusted_system_exe(program) {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "powershell path must be bare or standard Windows System32 path"
                        .to_string(),
                });
            }
            if item.cleaner_id == "uninstaller.app"
                && item.id.starts_with("app.windows:")
                && args.len() == 4
                && args[0] == "-NoProfile"
                && args[1] == "-NonInteractive"
                && args[2] == "-Command"
                && let Some(pkg) = args[3]
                    .strip_prefix("Remove-AppxPackage -Package '")
                    .and_then(|s| s.strip_suffix('\''))
                && !pkg.is_empty()
                && pkg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
            {
                return Ok(());
            }
            if item.cleaner_id == "system.windows"
                && args.len() == 3
                && args[0] == "-NoProfile"
                && args[1] == "-Command"
                && is_valid_cln01_windows_powershell_script(&args[2])
            {
                return Ok(());
            }
        }
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("disallowed shell interpreter '{program}' in CLI command"),
        });
    }
    if is_env_wrapper_program(program) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "env wrapper is forbidden in CLI commands".to_string(),
        });
    }

    let stem = program_stem_lower(program);
    let is_win_uninstaller_item =
        item.cleaner_id == "uninstaller.app" && item.id.starts_with("app.windows:");

    if stem != "control"
        && stem != "msiexec"
        && !is_win_uninstaller_item
        && !is_bare_or_trusted_system_exe(program)
    {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!(
                "CLI executable '{program}' must be a bare binary name or trusted system path"
            ),
        });
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match stem.as_str() {
        "git" => validate_git_cli_command(guard, item, args),
        "find" => validate_find_cli_args(guard, item, args),
        "journalctl" => {
            let valid = matches!(arg_refs.as_slice(), [flag] if (flag.starts_with("--vacuum-time=")
            || flag.starts_with("--vacuum-size="))
            && flag
                .split_once('=')
                .is_some_and(|(_, v)| {
                    !v.is_empty()
                        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
                }));
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported journalctl args: {}", args.join(" ")),
                })
            }
        }
        "paccache" => {
            if matches!(arg_refs.as_slice(), ["-r", "-k", k] if !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
            {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported paccache args: {}", args.join(" ")),
                })
            }
        }
        "pacman" => {
            let valid = matches!(arg_refs.as_slice(), ["-Sc"] | ["-Sc", "--noconfirm"])
                || matches!(
                    arg_refs.as_slice(),
                    ["-Rs", "--noconfirm", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported pacman args: {}", args.join(" ")),
                })
            }
        }
        "apt-get" => {
            let valid = matches!(arg_refs.as_slice(), ["clean"])
                || matches!(
                    arg_refs.as_slice(),
                    ["remove", "-y", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported apt-get args: {}", args.join(" ")),
                })
            }
        }
        "dnf" => {
            let valid = matches!(arg_refs.as_slice(), ["clean", "all"])
                || matches!(
                    arg_refs.as_slice(),
                    ["remove", "-y", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported dnf args: {}", args.join(" ")),
                })
            }
        }
        "flatpak" => {
            let valid = matches!(
                arg_refs.as_slice(),
                ["uninstall", "--user" | "--system", "--unused", "-y"]
            ) || matches!(
                arg_refs.as_slice(),
                ["uninstall", "-y", pkg] if is_safe_pkg_token(pkg)
            );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported flatpak args: {}", args.join(" ")),
                })
            }
        }
        "brew" => {
            let valid = matches!(arg_refs.as_slice(), ["cleanup", "--prune=all"])
                || matches!(arg_refs.as_slice(), ["uninstall", pkg] if is_safe_pkg_token(pkg))
                || matches!(
                    arg_refs.as_slice(),
                    ["uninstall", "--cask", pkg] if is_safe_pkg_token(pkg)
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported brew args: {}", args.join(" ")),
                })
            }
        }
        "nix-collect-garbage" => {
            if matches!(arg_refs.as_slice(), ["-d"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nix-collect-garbage args: {}", args.join(" ")),
                })
            }
        }
        "nix-env" => {
            let valid_prefix = arg_refs.len() >= 4
                && arg_refs[0] == "--profile"
                && arg_refs[2] == "--delete-generations";
            if !valid_prefix {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nix-env args: {}", args.join(" ")),
                });
            }
            let prof_path = Path::new(arg_refs[1]);
            if prof_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(prof_path)
            {
                return Err(SafetyError::ProtectedPath {
                    path: prof_path.to_path_buf(),
                    reason: "nix-env profile path is protected or invalid".to_string(),
                });
            }
            let gens_ok = arg_refs[3..].iter().all(|g| {
                *g == "old"
                    || (!g.is_empty() && g.chars().all(|c| c.is_ascii_digit()))
                    || g.strip_prefix('+')
                        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            });
            if gens_ok {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "invalid nix-env generation specifiers".to_string(),
                })
            }
        }
        "nh" => {
            if matches!(arg_refs.as_slice(), ["clean", "all", "--keep", k] if !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
            {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nh args: {}", args.join(" ")),
                })
            }
        }
        "tmutil" => {
            if matches!(
                arg_refs.as_slice(),
                ["thinlocalsnapshots", "/", a, b]
                    if !a.is_empty()
                        && a.chars().all(|c| c.is_ascii_digit())
                        && !b.is_empty()
                        && b.chars().all(|c| c.is_ascii_digit())
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported tmutil args: {}", args.join(" ")),
                })
            }
        }
        "xcrun" => {
            if matches!(
                arg_refs.as_slice(),
                ["simctl", "runtime", "delete", rid] if is_safe_pkg_token(rid)
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported xcrun args: {}", args.join(" ")),
                })
            }
        }
        "mise" => {
            if matches!(
                arg_refs.as_slice(),
                ["uninstall", "--yes", spec] if is_safe_pkg_token(spec)
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported mise args: {}", args.join(" ")),
                })
            }
        }
        "uv" => {
            let valid_sub = matches!(
                arg_refs.as_slice(),
                ["cache", "clean" | "prune", "--cache-dir", _]
            );
            if !valid_sub {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported uv args: {}", args.join(" ")),
                });
            }
            let dir = Path::new(arg_refs[3]);
            if dir.components().any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(dir)
            {
                return Err(SafetyError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "uv --cache-dir target is protected or invalid".to_string(),
                });
            }
            if !elevated_paths_match(dir, &item.path) {
                return Err(SafetyError::SymlinkEscape {
                    path: dir.to_path_buf(),
                    target: dir.to_path_buf(),
                    allowed_root: item.path.clone(),
                });
            }
            Ok(())
        }
        "go" => {
            if matches!(arg_refs.as_slice(), ["clean", "-modcache"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported go args: {}", args.join(" ")),
                })
            }
        }
        "docker" | "podman" | "nerdctl" => {
            let valid_prune = matches!(
                arg_refs.as_slice(),
                [
                    "system" | "builder" | "image" | "container" | "volume",
                    "prune",
                    "-f"
                ] | [
                    "system" | "builder" | "image" | "container" | "volume",
                    "prune",
                    "-a",
                    "-f"
                ]
            );
            let valid_buildx = stem == "docker"
                && arg_refs.len() >= 4
                && arg_refs[0] == "buildx"
                && arg_refs[1] == "rm"
                && arg_refs[2] == "-f"
                && arg_refs[3..].iter().all(|b| {
                    !b.is_empty()
                        && !b.starts_with('-')
                        && b.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                });
            if valid_prune || valid_buildx {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported {stem} args: {}", args.join(" ")),
                })
            }
        }
        "dism" => {
            if matches!(
                arg_refs.as_slice(),
                ["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
                    | [
                        "/Online",
                        "/Cleanup-Image",
                        "/StartComponentCleanup",
                        "/ResetBase"
                    ]
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported dism args: {}", args.join(" ")),
                })
            }
        }
        "control" => {
            if matches!(arg_refs.as_slice(), ["appwiz.cpl"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported control.exe args: {}", args.join(" ")),
                })
            }
        }
        "msiexec" if is_win_uninstaller_item => {
            let valid = !arg_refs.is_empty()
                && is_valid_msi_guid_arg(arg_refs[0])
                && arg_refs[1..].iter().all(|a| {
                    *a == "/qn"
                        || *a == "/norestart"
                        || (a.contains('=')
                            && !a.starts_with(['/', '-'])
                            && !a
                                .chars()
                                .any(|c| matches!(c, '&' | '|' | ';' | '<' | '>' | '`' | '$')))
                });
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported msiexec uninstall args: {}", args.join(" ")),
                })
            }
        }
        _ if is_win_uninstaller_item => {
            let blocked_host = matches!(
                stem.as_str(),
                "wscript"
                    | "cscript"
                    | "mshta"
                    | "rundll32"
                    | "regsvr32"
                    | "python"
                    | "python3"
                    | "perl"
                    | "ruby"
                    | "node"
                    | "curl"
                    | "wget"
            );
            let prog_path = Path::new(program);
            let is_exe = program.to_ascii_lowercase().ends_with(".exe")
                && !prog_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir));
            let args_safe = !args.is_empty()
                && args.iter().all(|a| {
                    let lower = a.to_ascii_lowercase();
                    lower != "/c"
                        && lower != "-c"
                        && lower != "-command"
                        && lower != "-encodedcommand"
                        && !a
                            .chars()
                            .any(|c| matches!(c, '&' | '|' | ';' | '<' | '>' | '`' | '$'))
                });
            if !blocked_host && is_exe && args_safe {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("rejected unallowlisted Windows uninstaller '{program}'"),
                })
            }
        }
        _ => Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("executable '{program}' is not in the CLI cleanup allowlist"),
        }),
    }
}

fn validate_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> Result<(), BroomieError> {
    validate_allowlisted_cli_command(guard, item, program, args)
        .map_err(BroomieError::SafetyViolation)
}

fn validate_git_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    args: &[String],
) -> Result<(), SafetyError> {
    if args.iter().any(|a| has_forbidden_git_override_flag(a)) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "forbidden git override flag in CLI command".to_string(),
        });
    }

    let Some(wt_idx) = args.iter().position(|a| a == "worktree") else {
        return validate_git_optimize_args(guard, None, args).map_err(|e| match e {
            BroomieError::SafetyViolation(se) => se,
            other => SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: other.to_string(),
            },
        });
    };

    let mut repo_arg: Option<&str> = None;
    let mut idx = 0usize;
    while idx < wt_idx {
        if args[idx] == "-C" {
            repo_arg = args.get(idx + 1).map(String::as_str);
            idx += 2;
        } else {
            idx += 1;
        }
    }
    let repo_raw = repo_arg.ok_or_else(|| SafetyError::InvalidPath {
        path: item.path.clone(),
        reason: "git worktree cleanup requires explicit `-C <repo_root>` argument".to_string(),
    })?;
    let repo_path = Path::new(repo_raw);
    if !repo_path.is_absolute()
        || repo_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || guard.is_protected_path(repo_path)
    {
        return Err(SafetyError::ProtectedPath {
            path: repo_path.to_path_buf(),
            reason: "invalid or protected repository root for git worktree cleanup".to_string(),
        });
    }

    let subcmd = args.get(wt_idx + 1).map(String::as_str);
    match subcmd {
        Some("prune") => Ok(()),
        Some("remove") => {
            let target_raw = args[wt_idx + 2..]
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .ok_or_else(|| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "git worktree remove requires a target worktree path".to_string(),
                })?;
            let wt_path = Path::new(target_raw);
            if !wt_path.is_absolute()
                || wt_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(wt_path)
            {
                return Err(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "target worktree path is invalid or protected".to_string(),
                });
            }

            let repo_canon = canonicalize_or_lexical(repo_path);
            let wt_canon = canonicalize_or_lexical(wt_path);
            if wt_canon == repo_canon || repo_canon.starts_with(&wt_canon) {
                return Err(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "refusing to remove the primary git repository worktree".to_string(),
                });
            }
            Ok(())
        }
        _ => Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "unsupported git worktree subcommand".to_string(),
        }),
    }
}

fn has_forbidden_git_override_flag(arg: &str) -> bool {
    arg.contains('\0')
        || arg.contains('\r')
        || arg.contains('\n')
        || arg == "-c"
        || arg.starts_with("-c=")
        || (arg.starts_with("-c") && arg.len() > 2 && arg != "-commit")
        || arg == "--config-env"
        || arg.starts_with("--config-env=")
        || arg == "--exec-path"
        || arg.starts_with("--exec-path=")
        || arg == "--git-dir"
        || arg.starts_with("--git-dir=")
        || arg == "--work-tree"
        || arg.starts_with("--work-tree=")
        || arg == "--upload-pack"
        || arg.starts_with("--upload-pack=")
        || arg == "--receive-pack"
        || arg.starts_with("--receive-pack=")
        || arg == "--no-replace-objects"
        || arg == "-P"
        || arg == "--paginate"
        || (arg.starts_with("--prune=") && arg != "--prune=14.days.ago")
}

/// Strictly validates an allowlisted non-destructive Git maintenance / optimization argument vector
/// (`-C <repo_root>` followed by `worktree prune`, `gc`, `repack`, `commit-graph write`, `lfs prune`,
/// or `count-objects -v`).
pub fn validate_git_optimize_args(
    guard: &SafetyGuard,
    expected_repo_root: Option<&Path>,
    args: &[String],
) -> Result<(), BroomieError> {
    if args.iter().any(|a| has_forbidden_git_override_flag(a)) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: expected_repo_root
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            reason: "forbidden git override or unsafe prune flag".to_string(),
        }));
    }
    if args.len() < 3 || args[0] != "-C" {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: expected_repo_root
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            reason: "git maintenance command must begin with `-C <repo_root>`".to_string(),
        }));
    }
    let repo_path = Path::new(&args[1]);
    if !repo_path.is_absolute()
        || repo_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || guard.is_protected_path(repo_path)
    {
        return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
            path: repo_path.to_path_buf(),
            reason: "invalid or protected repository root for git optimization".to_string(),
        }));
    }
    if let Some(expected) = expected_repo_root
        && canonicalize_or_lexical(repo_path) != canonicalize_or_lexical(expected)
    {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: "git `-C` path does not match requested repository root".to_string(),
        }));
    }
    if !std::fs::symlink_metadata(repo_path.join(".git"))
        .is_ok_and(|m| !is_link_like(&m) && m.file_type().is_dir())
    {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: "target directory does not contain a `.git` repository directory".to_string(),
        }));
    }

    let rest: Vec<&str> = args[2..].iter().map(String::as_str).collect();
    let allowed = matches!(
        rest.as_slice(),
        ["worktree", "prune"]
            | ["worktree", "prune", "--dry-run"]
            | ["gc", "--auto"]
            | ["gc", "--prune=14.days.ago"]
            | ["gc", "--aggressive", "--prune=14.days.ago"]
            | ["repack", "-a", "-d", "-f", "--depth=50", "--window=250"]
            | ["repack", "-a", "-d", "--depth=50", "--window=250"]
            | ["commit-graph", "write", "--reachable", "--changed-paths"]
            | ["lfs", "prune"]
            | ["lfs", "prune", "--dry-run"]
            | ["count-objects", "-v"]
    );
    if !allowed {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: format!("unsupported git optimization command: {}", rest.join(" ")),
        }));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn build_macos_trash_context() -> trash::TrashContext {
    use trash::macos::{DeleteMethod as MacTrashMethod, TrashContextExtMacos};
    let mut ctx = trash::TrashContext::new();
    // Avoid `DeleteMethod::Finder` (`osascript` AppleScript), which raises
    // `(-15260) The Finder is busy` on multi-item cleanups and triggers Finder Automation prompts.
    ctx.set_delete_method(MacTrashMethod::NsFileManager);
    ctx
}

/// Moves `target` to the OS Trash using the safest native backend (`NSFileManager` on macOS).
pub fn trash_path_platform_safe(target: &Path) -> Result<(), trash::Error> {
    #[cfg(target_os = "macos")]
    {
        build_macos_trash_context().delete(target)
    }
    #[cfg(not(target_os = "macos"))]
    {
        trash::delete(target)
    }
}

fn is_virtual_container_path(program: &str, path: &Path) -> bool {
    let bin = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let is_container_cli = bin.eq_ignore_ascii_case("docker")
        || bin.eq_ignore_ascii_case("docker.exe")
        || bin.eq_ignore_ascii_case("podman")
        || bin.eq_ignore_ascii_case("podman.exe");
    is_container_cli
        || path == Path::new("/var/lib/docker")
        || path == Path::new("/var/lib/containers")
}

fn parse_reclaimed_bytes_from_cli_stdout(stdout: &str) -> Option<u64> {
    for line in stdout.lines().rev() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("total reclaimed space:") {
            let value_part = &line[pos + "total reclaimed space:".len()..];
            return Some(broomie_cleaners::dev::docker::parse_human_size(
                value_part.trim(),
            ));
        }
        if let Some(pos) = lower.find("reclaimed space:") {
            let value_part = &line[pos + "reclaimed space:".len()..];
            return Some(broomie_cleaners::dev::docker::parse_human_size(
                value_part.trim(),
            ));
        }
    }
    None
}

fn execute_cli_command_measured(
    program: &str,
    args: &[String],
    path: &Path,
    estimated_size_bytes: u64,
    cancel: &CancellationToken,
) -> Result<u64, BroomieError> {
    let is_virtual = is_virtual_container_path(program, path);
    let pre_local_meta = if !is_virtual && !path.as_os_str().is_empty() {
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| !m.file_type().is_symlink())
    } else {
        None
    };

    let before_bytes = if pre_local_meta.is_some() {
        broomie_cleaners::fs_util::measure_path(path, cancel)
            .map(|(bytes, _)| bytes)
            .unwrap_or(0)
    } else {
        0
    };

    let stdout = run_bounded_cli_command(program, args, DEFAULT_CLI_TIMEOUT, Some(path), cancel)?;

    if pre_local_meta.is_some() {
        let after_bytes = if std::fs::symlink_metadata(path).is_ok() {
            broomie_cleaners::fs_util::measure_path(path, cancel)
                .map(|(bytes, _)| bytes)
                .unwrap_or(0)
        } else {
            0
        };
        return Ok(before_bytes.saturating_sub(after_bytes));
    }

    if let Some(parsed) = parse_reclaimed_bytes_from_cli_stdout(&stdout) {
        return Ok(parsed);
    }

    if is_virtual {
        return Ok(estimated_size_bytes);
    }

    // For non-virtual filesystem paths that no longer exist before execution, report 0 rather
    // than claiming phantom freed space.
    Ok(0)
}

enum CliFallbackOutcome {
    Cleaned {
        outcome_label: String,
        freed_bytes: u64,
    },
    Skipped {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliToolUnavailableKind {
    MissingBinary,
    UnconfiguredShim,
}

fn is_version_manager_program(program: &str) -> bool {
    matches!(
        program_stem_lower(program).as_str(),
        "mise"
            | "asdf"
            | "rtx"
            | "pyenv"
            | "rbenv"
            | "nodenv"
            | "goenv"
            | "phpenv"
            | "jenv"
            | "tfenv"
            | "rustup"
            | "volta"
    )
}

fn strip_ansi_and_normalize_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI: ESC [ params/intermediates final
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x40'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x3f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                // OSC / DCS / SOS / PM / APC: terminated by BEL, ST (ESC \), or newline
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if next == '\n' || next == '\r' {
                            break;
                        }
                        chars.next();
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // nF / Fe / Fp sequences
                Some(c) if ('\x20'..='\x2f').contains(&c) => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x30'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x2f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                Some(c) if ('\x30'..='\x7e').contains(&c) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn is_unconfigured_shim_text(lower: &str) -> bool {
    let is_mise_shim = lower.contains("no version is set for shim")
        || (lower.contains("mise error")
            && (lower.contains("shim:")
                || lower.contains("no version")
                || lower.contains("not installed")));
    let is_asdf_rtx_shim = lower.contains("no preset version installed for command")
        || lower.contains("no version is set for command")
        || (lower.contains("asdf:") && lower.contains("no version"));
    let is_langenv_shim = [
        "pyenv:", "rbenv:", "nodenv:", "goenv:", "phpenv:", "jenv:", "tfenv:",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
        && (lower.contains("command not found")
            || lower.contains("is not installed")
            || lower.contains("no version"));
    let is_rustup_shim = lower.contains("no default is configured for toolchain")
        || lower.contains("rustup could not choose a version");
    let is_volta_shim = (lower.contains("volta:") || lower.contains("volta error:"))
        && (lower.contains("is not available")
            || lower.contains("could not locate")
            || lower.contains("no default"));

    is_mise_shim || is_asdf_rtx_shim || is_langenv_shim || is_rustup_shim || is_volta_shim
}

fn is_mise_shim_boilerplate_line(lower: &str) -> bool {
    lower.starts_with("mise error version:")
        || lower.starts_with("mise error run with --verbose")
        || lower.starts_with("mise error run with `mise")
}

fn truncate_chars_with_ellipsis(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = text.char_indices();
    if let Some((cutoff_byte, _)) = iter.nth(max_chars) {
        let prefix_end = text
            .char_indices()
            .nth(max_chars - 1)
            .map_or(cutoff_byte, |(idx, _)| idx);
        let trimmed = text[..prefix_end].trim_end();
        format!("{trimmed}…")
    } else {
        text.to_string()
    }
}

fn classify_cli_tool_unavailable_reason(
    program: &str,
    reason: &str,
) -> Option<CliToolUnavailableKind> {
    let cleaned = strip_ansi_and_normalize_controls(reason);
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("was not found in path or standard toolchain directories") {
        return Some(CliToolUnavailableKind::MissingBinary);
    }
    if is_version_manager_program(program) {
        return None;
    }
    if is_unconfigured_shim_text(&lower) {
        Some(CliToolUnavailableKind::UnconfiguredShim)
    } else {
        None
    }
}

pub(crate) fn is_cli_tool_unavailable(err: &BroomieError) -> bool {
    matches!(
        err,
        BroomieError::CommandFailed { program, reason }
            if classify_cli_tool_unavailable_reason(program, reason).is_some()
    )
}

pub(crate) fn sanitize_cli_shim_error(program: &str, err: BroomieError) -> BroomieError {
    const MAX_SHIM_ERROR_DETAIL_CHARS: usize = 240;

    let BroomieError::CommandFailed {
        program: err_prog,
        reason,
    } = err
    else {
        return err;
    };
    if is_version_manager_program(program)
        || is_version_manager_program(&err_prog)
        || classify_cli_tool_unavailable_reason(program, &reason)
            != Some(CliToolUnavailableKind::UnconfiguredShim)
    {
        return BroomieError::CommandFailed {
            program: err_prog,
            reason,
        };
    }

    let cleaned_full = strip_ansi_and_normalize_controls(&reason);
    let lines: Vec<&str> = cleaned_full
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    let primary_line = lines
        .iter()
        .copied()
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            !is_mise_shim_boilerplate_line(&lower) && is_unconfigured_shim_text(&lower)
        })
        .or_else(|| {
            lines
                .iter()
                .copied()
                .find(|line| !is_mise_shim_boilerplate_line(&line.to_ascii_lowercase()))
        })
        .unwrap_or(cleaned_full.as_str())
        .trim();

    let without_prefix = if primary_line.len() >= 11
        && primary_line.is_char_boundary(11)
        && primary_line[..11].eq_ignore_ascii_case("mise error ")
    {
        primary_line[11..].trim()
    } else {
        primary_line
    };

    let single_line = without_prefix
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let detail = truncate_chars_with_ellipsis(&single_line, MAX_SHIM_ERROR_DETAIL_CHARS);

    BroomieError::CommandFailed {
        program: err_prog,
        reason: format!(
            "version-manager shim for `{program}` has no configured toolchain ({detail})"
        ),
    }
}

/// Returns `true` only for allowlisted non-elevated `CliCommand` items whose `item.path` is a
/// safe, self-contained disposable cache directory where direct `SafetyGuard` cleanup is equivalent
/// to running the CLI tool. Virtual/opaque commands (`docker`, `brew`, `pacman`, `flatpak`,
/// `git`, `tmutil`, `nix-env`, `uv cache prune`, etc.) ALWAYS return `false`.
pub fn cli_command_supports_safe_dir_fallback(
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> bool {
    if item.requires_elevation.is_some() || item.path.as_os_str().is_empty() {
        return false;
    }
    let stem = program_stem_lower(program);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match stem.as_str() {
        "go" => {
            item.cleaner_id == "dev.go" && matches!(arg_refs.as_slice(), ["clean", "-modcache"])
        }
        "uv" => {
            item.cleaner_id == "dev.python"
                && matches!(arg_refs.as_slice(), ["cache", "clean", "--cache-dir", _])
                && elevated_paths_match(Path::new(arg_refs[3]), &item.path)
        }
        _ => false,
    }
}

impl SafetyGuard {
    fn execute_cli_safe_dir_fallback(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        policy: DescendantExemptionPolicy,
        enforce_basket_hard_floor: bool,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
    ) -> Result<CliFallbackOutcome, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if enforce_basket_hard_floor
            && let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps)
        {
            if is_not_found_safety_error(&err) {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            return Err(safety_to_broomie(err));
        }
        if let Err(err) =
            self.validate_path_with_swaps(&item.path, item.allowed_root.as_deref(), active_swaps)
        {
            if is_not_found_safety_error(&err) {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            return Err(safety_to_broomie(err));
        }

        let clean_target = normalize_leaf_target(&item.path);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            Err(source) => {
                return Err(safety_to_broomie(SafetyError::Io {
                    path: item.path.clone(),
                    source,
                }));
            }
        };
        if is_link_like(&meta) {
            let resolved =
                resolve_symlink_target(&clean_target).unwrap_or_else(|_| item.path.clone());
            return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                path: item.path.clone(),
                target: resolved,
                allowed_root: item
                    .allowed_root
                    .clone()
                    .or_else(|| clean_target.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| item.path.clone()),
            }));
        }
        if !meta.file_type().is_dir() {
            return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "CLI fallback cleanup requires an existing directory target".to_string(),
            }));
        }

        if !enforce_basket_hard_floor && self.is_cloud_placeholder_path(&item.path) {
            return Ok(CliFallbackOutcome::Skipped {
                reason: "Cloud-only dataless placeholder skipped (0 local bytes)".to_string(),
            });
        }

        let before_bytes = broomie_cleaners::fs_util::measure_path(&item.path, cancel)
            .map(|(bytes, _)| bytes)
            .unwrap_or(item.size_bytes);

        let fallback_res = match mode {
            DeletionMode::Trash => self
                .safe_trash_target_with_policy(
                    &item.path,
                    item.allowed_root.as_deref(),
                    policy,
                    active_swaps,
                )
                .map(|()| "Trashed".to_string()),
            DeletionMode::Permanent => self
                .safe_remove_target_with_policy(
                    &item.path,
                    item.allowed_root.as_deref(),
                    false,
                    policy,
                    active_swaps,
                )
                .map(|()| "Deleted".to_string()),
            DeletionMode::Shred => self
                .safe_remove_target_with_policy(
                    &item.path,
                    item.allowed_root.as_deref(),
                    true,
                    policy,
                    active_swaps,
                )
                .map(|()| "Deleted".to_string()),
            DeletionMode::DryRun => unreachable!("DryRun returns before executing CleanMethod"),
        };

        match fallback_res {
            Ok(outcome_label) => {
                let after_bytes = if mode != DeletionMode::Trash
                    && std::fs::symlink_metadata(&clean_target).is_ok()
                {
                    broomie_cleaners::fs_util::measure_path(&item.path, cancel)
                        .map(|(bytes, _)| bytes)
                        .unwrap_or(0)
                } else {
                    0
                };
                Ok(CliFallbackOutcome::Cleaned {
                    outcome_label,
                    freed_bytes: before_bytes.saturating_sub(after_bytes),
                })
            }
            Err(err) if is_not_found_safety_error(&err) => Ok(CliFallbackOutcome::Skipped {
                reason: VANISHED_SKIP_REASON.to_string(),
            }),
            Err(err) if is_directory_not_empty_safety_error(&err) => {
                Ok(CliFallbackOutcome::Skipped {
                    reason: ACTIVE_MODIFICATION_SKIP_REASON.to_string(),
                })
            }
            Err(err) => Err(safety_to_broomie(err)),
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn execute_cli_command(
    program: &str,
    args: &[String],
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    run_bounded_cli_command(program, args, DEFAULT_CLI_TIMEOUT, Some(path), cancel).map(|_| ())
}

const MAX_CLI_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) fn run_bounded_cli_command(
    program: &str,
    args: &[String],
    timeout: Duration,
    error_path: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<String, BroomieError> {
    run_bounded_cli_command_with_stdin(program, args, None, timeout, error_path, cancel)
}

pub(crate) fn run_bounded_cli_command_with_stdin(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    error_path: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<String, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason: "invalid command or NUL byte in argument".to_string(),
        });
    }

    let io_err = |source: std::io::Error| {
        if source.kind() == std::io::ErrorKind::NotFound {
            return BroomieError::CommandFailed {
                program: program.to_string(),
                reason: format!(
                    "executable '{program}' was not found in PATH or standard toolchain directories"
                ),
            };
        }
        if let Some(path) = error_path {
            BroomieError::Other(
                SafetyError::Io {
                    path: path.to_path_buf(),
                    source,
                }
                .to_string(),
            )
        } else {
            BroomieError::CommandFailed {
                program: program.to_string(),
                reason: source.to_string(),
            }
        }
    };

    let resolved_program = broomie_platform::find_executable_in_enriched_path(program);
    let mut cmd = match resolved_program.as_deref() {
        Some(exe) => Command::new(exe),
        None => Command::new(program),
    };
    broomie_platform::apply_enriched_path(&mut cmd);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(io_err)?;
    if let (Some(bytes), Some(mut stdin_pipe)) = (stdin_bytes, child.stdin.take()) {
        let payload = bytes.to_vec();
        std::thread::spawn(move || {
            if let Err(err) = stdin_pipe.write_all(&payload) {
                tracing::debug!(%err, "failed writing child stdin");
            } else if let Err(err) = stdin_pipe.flush() {
                tracing::debug!(%err, "failed flushing child stdin");
            }
        });
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            if let Err(err) = r.by_ref().take(MAX_CLI_OUTPUT_BYTES).read_to_end(&mut buf) {
                tracing::debug!(%err, "failed reading child stdout");
            }
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(out_tx.send(buf));
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            if let Err(err) = r.by_ref().take(MAX_CLI_OUTPUT_BYTES).read_to_end(&mut buf) {
                tracing::debug!(%err, "failed reading child stderr");
            }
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
                program: program.to_string(),
                reason: format!("timed out after {}s", timeout.as_secs()),
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(source) => {
                terminate_child(&mut child);
                return Err(io_err(source));
            }
        }
    };

    let stdout_bytes = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let stderr_bytes = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();

    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        let reason = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exited with status {status}")
        };
        Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason,
        })
    }
}

fn terminate_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = i32::try_from(child.id())
        && let Err(err) = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        )
    {
        tracing::debug!(%err, "killpg on timed-out/cancelled child returned error");
    }
    if let Err(err) = child.kill() {
        tracing::debug!(%err, "failed to kill timed-out/cancelled child");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(%err, "failed to reap timed-out/cancelled child");
    }
}

#[cfg(target_os = "windows")]
fn execute_native_recycle_bin(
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
fn execute_native_recycle_bin(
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
fn shred_regular_file(path: &Path) -> Result<(), SafetyError> {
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

fn shred_open_file(mut file: std::fs::File, path: &Path) -> Result<(), SafetyError> {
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

fn file_link_count(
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

fn record_safety_violation(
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

fn finalize_clean_batch(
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

fn elevated_paths_match(a: &Path, b: &Path) -> bool {
    a == b || canonicalize_or_lexical(a) == canonicalize_or_lexical(b)
}

#[cfg(test)]
fn is_protected_component_name(name: &str, strip_win_trailing: bool) -> bool {
    let s = if strip_win_trailing {
        name.trim_end_matches(['.', ' '])
    } else {
        name
    };
    s.eq_ignore_ascii_case(".git")
        || broomie_cleaners::fs_util::is_protected_credential_or_env_component_name(s)
}

#[cfg(unix)]
#[derive(Default)]
struct ValidatedArena {
    names: Vec<u8>,
}

#[cfg(unix)]
impl ValidatedArena {
    fn push_cstr(&mut self, name: &std::ffi::CStr) -> (usize, usize) {
        let start = self.names.len();
        self.names.extend_from_slice(name.to_bytes_with_nul());
        let end = self.names.len();
        (start, end)
    }

    fn get_cstr(&self, range: (usize, usize)) -> &std::ffi::CStr {
        std::ffi::CStr::from_bytes_with_nul(&self.names[range.0..range.1]).unwrap_or(c"")
    }
}

#[cfg(unix)]
fn is_unix_stat_cloud_placeholder(path: &Path, st: &nix::sys::stat::FileStat) -> bool {
    #[cfg(target_os = "macos")]
    {
        if broomie_platform::cloud::is_macos_dataless_flags(st.st_flags) {
            return true;
        }
        let kind =
            nix::sys::stat::SFlag::from_bits_truncate(st.st_mode) & nix::sys::stat::SFlag::S_IFMT;
        kind == nix::sys::stat::SFlag::S_IFREG
            && st.st_blocks == 0
            && st.st_size > 0
            && broomie_platform::detect_cloud_provider_for_path(path).is_some()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, st);
        false
    }
}

#[cfg(unix)]
struct ValidatedLeaf {
    name: (usize, usize),
    is_reg: bool,
    is_dataless: bool,
    needs_writable: bool,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
struct ValidatedSubdir {
    name: (usize, usize),
    dev: u64,
    ino: u64,
    tree: ValidatedDir,
}

#[cfg(unix)]
#[derive(Default)]
struct ValidatedDir {
    leaves: Vec<ValidatedLeaf>,
    subdirs: Vec<ValidatedSubdir>,
    needs_writable: bool,
    has_readonly_subtree: bool,
}

#[cfg(unix)]
struct UnixDirWalkCtx<'a> {
    policy: DescendantExemptionPolicy,
    cleanup_root: Option<&'a Path>,
    active_swaps: &'a HashSet<PathBuf>,
    shred: bool,
    stat_readonly_leaves: bool,
    has_whitelist: bool,
    may_match_roots: bool,
}

#[cfg(not(unix))]
fn clear_readonly_if_non_symlink(path: &Path) -> bool {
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
fn relax_readonly_validated_tree_fallback(path: &Path) -> Result<(), SafetyError> {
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

#[cfg(not(unix))]
fn remove_file_clearing_readonly(path: &Path) -> std::io::Result<()> {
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
fn remove_dir_clearing_readonly(path: &Path) -> std::io::Result<()> {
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
fn ensure_fd_user_writable_unix(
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
fn make_fd_user_writable_if_readonly(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    ensure_fd_user_writable_unix(fd, Path::new("")).unwrap_or(false)
}

#[cfg(unix)]
fn relax_readonly_validated_dir_unix(
    dir: nix::dir::Dir,
    dir_path: &mut PathBuf,
    validated: &ValidatedDir,
    arena: &ValidatedArena,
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
        let name_cstr = arena.get_cstr(sub.name);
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
        relax_readonly_validated_dir_unix(sub_dir, dir_path, &sub.tree, arena, sub.dev, sub.ino)?;
        dir_path.pop();
    }

    for leaf in &validated.leaves {
        if !leaf.needs_writable {
            continue;
        }
        let name_cstr = arena.get_cstr(leaf.name);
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
fn try_make_regular_file_writable_unix<P: ?Sized + nix::NixPath>(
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
fn unlinkat_with_readonly_dir_retry(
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
fn unlink_validated_dir_unix(
    dir: nix::dir::Dir,
    dir_path: &mut PathBuf,
    validated: &ValidatedDir,
    arena: &ValidatedArena,
    shred: bool,
) -> Result<(), SafetyError> {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    use nix::dir::Dir;
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, fstat};
    use nix::unistd::UnlinkatFlags;

    for leaf in &validated.leaves {
        let name_cstr = arena.get_cstr(leaf.name);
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

    for sub in &validated.subdirs {
        let name_cstr = arena.get_cstr(sub.name);
        let sub_dir = match Dir::openat(
            dir.as_fd(),
            name_cstr,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => d,
            Err(Errno::ENOENT) => continue,
            Err(err) => {
                return Err(SafetyError::Io {
                    path: dir_path.join(OsStr::from_bytes(name_cstr.to_bytes())),
                    source: std::io::Error::from(err),
                });
            }
        };
        dir_path.push(OsStr::from_bytes(name_cstr.to_bytes()));
        let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: dir_path.clone(),
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        if (sub_stat.st_dev as u64) != sub.dev || (sub_stat.st_ino as u64) != sub.ino {
            return Err(SafetyError::InvalidPath {
                path: dir_path.clone(),
                reason: "subdirectory changed between pre-validation and removal".to_string(),
            });
        }
        unlink_validated_dir_unix(sub_dir, dir_path, &sub.tree, arena, shred)?;
        if let Err(err) =
            unlinkat_with_readonly_dir_retry(dir.as_fd(), name_cstr, UnlinkatFlags::RemoveDir)
        {
            return Err(SafetyError::Io {
                path: dir_path.clone(),
                source: std::io::Error::from(err),
            });
        }
        dir_path.pop();
    }

    Ok(())
}

#[cfg(unix)]
fn collect_dir_entry_cstrs_into(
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

/// Strips redundant trailing path separators and trailing `/.` without collapsing `..` or
/// stripping trailing whitespace in entry names (e.g. macOS Sparkle DMG `" "` symlinks).
fn normalize_leaf_target(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

enum SymlinkChainOutcome {
    Resolved(PathBuf),
    Cycle,
}

fn resolve_symlink_target(symlink_path: &Path) -> Result<PathBuf, SafetyError> {
    if let Ok(canon) = std::fs::canonicalize(symlink_path) {
        return Ok(canon);
    }
    match resolve_symlink_chain(
        symlink_path,
        None,
        None,
        DescendantExemptionPolicy::default(),
        None,
    )? {
        SymlinkChainOutcome::Resolved(path) => Ok(path),
        SymlinkChainOutcome::Cycle => Err(SafetyError::InvalidPath {
            path: symlink_path.to_path_buf(),
            reason: "symlink loop detected while resolving target".to_string(),
        }),
    }
}

fn resolve_symlink_chain(
    symlink_path: &Path,
    first_raw_target: Option<PathBuf>,
    guard: Option<&SafetyGuard>,
    policy: DescendantExemptionPolicy,
    cleanup_root: Option<&Path>,
) -> Result<SymlinkChainOutcome, SafetyError> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut visited = std::collections::HashSet::new();
    let mut current = symlink_path.to_path_buf();
    let mut pending_raw_target = first_raw_target;

    for hop in 0..MAX_SYMLINK_HOPS {
        if let Some(g) = guard {
            let hop_policy = if hop == 0
                || (policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&current, root)))
            {
                policy
            } else {
                DescendantExemptionPolicy::default()
            };
            let blocked = if hop == 0 {
                g.is_protected_path_without_deref_leaf(&current, hop_policy)
            } else {
                g.is_protected_nested_symlink_target(&current, hop_policy)
            };
            if blocked {
                return Err(SafetyError::ProtectedPath {
                    path: current,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
        }
        if guard.is_none()
            && pending_raw_target.is_none()
            && let Ok(canon) = std::fs::canonicalize(&current)
        {
            return Ok(SymlinkChainOutcome::Resolved(canon));
        }
        let visit_key = canonicalize_parent_preserve_leaf(&current);
        if let Some(g) = guard {
            let hop_policy = if hop == 0
                || (policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&visit_key, root)))
            {
                policy
            } else {
                DescendantExemptionPolicy::default()
            };
            let blocked = if hop == 0 {
                g.is_protected_path_without_deref_leaf(&visit_key, hop_policy)
            } else {
                g.is_protected_nested_symlink_target(&visit_key, hop_policy)
            };
            if blocked {
                return Err(SafetyError::ProtectedPath {
                    path: visit_key,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
        }
        if !visited.insert(visit_key) {
            return Ok(SymlinkChainOutcome::Cycle);
        }

        let raw_target = if let Some(raw) = pending_raw_target.take() {
            raw
        } else {
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if is_link_like(&meta) => {
                    std::fs::read_link(&current).map_err(|source| SafetyError::Io {
                        path: current.clone(),
                        source,
                    })?
                }
                Ok(_) | Err(_) => {
                    return Ok(SymlinkChainOutcome::Resolved(
                        canonicalize_with_existing_prefix(&current),
                    ));
                }
            }
        };

        let combined = if raw_target.is_absolute() {
            raw_target
        } else {
            let parent = current
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            canonicalize_with_existing_prefix(parent).join(raw_target)
        };
        current = if let Some(g) = guard {
            g.canonicalize_parent_preserve_leaf_guarded(&combined, policy, cleanup_root)?
        } else {
            canonicalize_parent_preserve_leaf(&combined)
        };
    }

    Err(SafetyError::InvalidPath {
        path: symlink_path.to_path_buf(),
        reason: format!("too many levels of symbolic links (>{MAX_SYMLINK_HOPS})"),
    })
}

fn is_unix_toolchain_prefix(prefix: &Path) -> bool {
    let norm = normalize_slashes_lower(prefix);
    matches!(
        norm.as_str(),
        "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/usr/bin"
            | "/usr/sbin"
            | "/usr/lib"
            | "/usr/lib64"
    )
}

fn canonicalize_parent_preserve_leaf(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            let existing_parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            canonicalize_with_existing_prefix(existing_parent).join(name)
        }
        _ if path.as_os_str().is_empty() => PathBuf::new(),
        _ => canonicalize_with_existing_prefix(path),
    }
}

fn canonicalize_or_lexical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| canonicalize_with_existing_prefix(path))
}

fn canonicalize_with_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    if !path.components().any(|c| matches!(c, Component::ParentDir)) {
        let lex = lexical_normalize(path);
        if let Ok(canon) = std::fs::canonicalize(&lex) {
            return canon;
        }
        let mut existing = lex.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while let Some(parent) = existing.parent() {
            if let Some(name) = existing.file_name() {
                tail.push(name.to_os_string());
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut out = canon_parent;
                for part in tail.into_iter().rev() {
                    out.push(part);
                }
                return lexical_normalize(&out);
            }
            existing = parent;
        }
        return lex;
    }

    match walk_and_canonicalize_prefix(path, &mut |_| Ok(())) {
        Ok(resolved) => resolved,
        Err(_) => lexical_normalize(path),
    }
}

/// Resolves existing prefix components left-to-right before collapsing `..` so `symlink/..`
/// cannot be bypassed via premature lexical normalization.
fn walk_and_canonicalize_prefix<F>(path: &Path, check_step: &mut F) -> Result<PathBuf, SafetyError>
where
    F: FnMut(&Path) -> Result<(), SafetyError>,
{
    let mut out = PathBuf::new();
    let mut hit_missing = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if out.as_os_str().is_empty() {
                    if let Ok(canon) = std::fs::canonicalize(Path::new(".")) {
                        out = canon;
                        check_step(&out)?;
                    } else {
                        out.push(".");
                        hit_missing = true;
                    }
                }
            }
            Component::ParentDir => {
                if !hit_missing {
                    let parent_candidate = if out.as_os_str().is_empty() {
                        PathBuf::from("..")
                    } else {
                        out.join("..")
                    };
                    if let Ok(canon) = std::fs::canonicalize(&parent_candidate) {
                        out = canon;
                        check_step(&out)?;
                        continue;
                    }
                    hit_missing = true;
                }
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
                check_step(&out)?;
            }
            Component::Normal(seg) => {
                out.push(seg);
                check_step(&out)?;
                if !hit_missing {
                    if let Ok(canon) = std::fs::canonicalize(&out) {
                        out = canon;
                        check_step(&out)?;
                    } else {
                        hit_missing = true;
                    }
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        Ok(PathBuf::from("."))
    } else {
        Ok(out)
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn path_starts_with_ci(path_norm: &str, prefix: &Path) -> bool {
    let prefix_norm = normalize_slashes_lower(prefix);
    path_norm == prefix_norm
        || path_norm
            .strip_prefix(&prefix_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn cand_is_ancestor_of(
    cand: &Path,
    cand_slash: &str,
    protected: &Path,
    case_insensitive: bool,
) -> bool {
    if case_insensitive {
        let prot_slash = normalize_slashes_lower(protected);
        prot_slash == cand_slash
            || (cand_slash == "/" && prot_slash.starts_with('/'))
            || prot_slash
                .strip_prefix(cand_slash)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        protected.starts_with(cand)
    }
}

fn canonical_path_within(resolved: &Path, norm_root: &Path) -> bool {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        let cand_slash = normalize_slashes_lower(resolved);
        path_starts_with_ci(&cand_slash, norm_root)
    } else {
        resolved.starts_with(norm_root)
    }
}

fn path_stays_inside_root(candidate: &Path, root: &Path) -> bool {
    let norm_root = canonicalize_or_lexical(root);
    let norm_cand = canonicalize_or_lexical(candidate);
    canonical_path_within(&norm_cand, &norm_root)
}

fn is_mountpoint_boundary(dir: &Path, dir_meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        std::fs::symlink_metadata(parent)
            .is_ok_and(|parent_meta| dir_meta.dev() != parent_meta.dev())
    }
    #[cfg(windows)]
    {
        let _ = dir_meta;
        let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        match (windows_volume_root(dir), windows_volume_root(parent)) {
            (Some(v_dir), Some(v_parent)) => !v_dir.eq_ignore_ascii_case(&v_parent),
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, dir_meta);
        false
    }
}

#[cfg(windows)]
fn windows_volume_root(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut buf = vec![0u16; wide.len().max(260)];
    // SAFETY: `wide` is NUL-terminated and `buf` has capacity `buf.len()`.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        return None;
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..nul_pos]))
}

fn record_basket_marker(name: &str, path: &Path, report: &mut BasketItemRiskReport) {
    let clean_name = if cfg!(windows) {
        name.trim_end_matches(['.', ' '])
    } else {
        name
    };
    if clean_name.eq_ignore_ascii_case(".git") {
        report.nested_git_count += 1;
        if report.nested_git_samples.len() < MAX_BASKET_RISK_SAMPLES {
            report.nested_git_samples.push(path.to_path_buf());
        }
    } else if is_protected_env_component_name(clean_name) {
        report.nested_env_count += 1;
        if report.nested_env_samples.len() < MAX_BASKET_RISK_SAMPLES {
            report.nested_env_samples.push(path.to_path_buf());
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_active_swapfiles_from_proc_swaps(contents: &str) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for line in contents.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(path_col) = cols.next() else {
            continue;
        };
        let Some(kind_col) = cols.next() else {
            continue;
        };
        if kind_col == "file" {
            let unescaped = path_col.replace("\\040", " ");
            let p = PathBuf::from(&unescaped);
            out.insert(lexical_normalize(&p));
            if let Ok(canon) = std::fs::canonicalize(&p) {
                out.insert(canon);
            }
        }
    }
    out
}

fn load_active_linux_swapfiles() -> HashSet<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/swaps")
            .map(|raw| parse_active_swapfiles_from_proc_swaps(&raw))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        HashSet::new()
    }
}

#[cfg(unix)]
fn is_active_swapfile_lexical(normalized_path: &Path, active_swaps: &HashSet<PathBuf>) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    active_swaps.contains(normalized_path)
}

fn is_active_swapfile(path: &Path, active_swaps: &HashSet<PathBuf>) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    if active_swaps.contains(&lexical_normalize(path)) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .is_some_and(|canon| active_swaps.contains(&canon))
}

fn contains_active_swapfile(dir: &Path, active_swaps: &HashSet<PathBuf>) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    let lex_dir = lexical_normalize(dir);
    let canon_dir = std::fs::canonicalize(dir).ok();
    active_swaps.iter().any(|swap| {
        swap.starts_with(&lex_dir)
            || canon_dir
                .as_ref()
                .is_some_and(|canon| swap.starts_with(canon))
    })
}

fn normal_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => {
                let raw = seg.to_string_lossy();
                let trimmed = if cfg!(windows) {
                    raw.trim_end_matches(['.', ' '])
                } else {
                    raw.as_ref()
                };
                Some(trimmed.to_string())
            }
            _ => None,
        })
        .collect()
}

fn longest_matching_prefix_len(segments: &[String], prefixes: &[Vec<String>]) -> Option<usize> {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    prefixes
        .iter()
        .filter(|prefix| !prefix.is_empty() && segments.len() >= prefix.len())
        .filter(|prefix| {
            prefix.iter().zip(segments.iter()).all(|(p, s)| {
                if case_insensitive {
                    p.eq_ignore_ascii_case(s)
                } else {
                    p == s
                }
            })
        })
        .map(Vec::len)
        .max()
}

fn synthetic_path_from_suffix(suffix: &[String]) -> PathBuf {
    let mut out = PathBuf::from("/__broomie_scope__");
    for seg in suffix {
        out.push(seg);
    }
    out
}

fn normalize_slashes_lower(path: &Path) -> String {
    let raw_owned = path.to_string_lossy().replace('\\', "/");
    let had_win_device_prefix = raw_owned.starts_with("//?/")
        || raw_owned.starts_with("//./")
        || raw_owned.starts_with("//");
    let raw = if let Some(rest) = raw_owned
        .strip_prefix("//?/UNC/")
        .or_else(|| raw_owned.strip_prefix("//?/unc/"))
        .or_else(|| raw_owned.strip_prefix("//./UNC/"))
        .or_else(|| raw_owned.strip_prefix("//./unc/"))
    {
        format!("//{rest}")
    } else if let Some(rest) = raw_owned
        .strip_prefix("//?/")
        .or_else(|| raw_owned.strip_prefix("//./"))
    {
        rest.to_string()
    } else {
        raw_owned
    };
    let is_windows_style = cfg!(windows)
        || had_win_device_prefix
        || path.to_string_lossy().contains('\\')
        || (raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':');
    let mut parts: Vec<&str> = Vec::new();
    let has_leading_slash = raw.starts_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last()
                    && !last.ends_with(':')
                {
                    parts.pop();
                }
            }
            other => {
                let cleaned = if is_windows_style {
                    other.trim_end_matches(['.', ' '])
                } else {
                    other
                };
                if !cleaned.is_empty() {
                    parts.push(cleaned);
                }
            }
        }
    }
    let joined = parts.join("/");
    if has_leading_slash {
        format!("/{joined}").to_ascii_lowercase()
    } else {
        joined.to_ascii_lowercase()
    }
}

fn deletion_mode_str(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => "DryRun",
        DeletionMode::Trash => "Trash",
        DeletionMode::Permanent => "Permanent",
        DeletionMode::Shred => "Shred",
    }
}

fn risk_level_str(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Safe",
        RiskLevel::Moderate => "Moderate",
        RiskLevel::Caution => "Caution",
    }
}

fn item_has_process_guard(item: &CleanItem) -> bool {
    !item.active_pids.is_empty()
        || !item.guard_process_names.is_empty()
        || item.activity.is_some()
        || matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        )
        || matches!(
            item.category,
            CleanerCategory::Browser
                | CleanerCategory::Privacy
                | CleanerCategory::AiAgent
                | CleanerCategory::DevProject
        )
}

type CachedProcessSnapshot = (Vec<ProcessInfo>, HashSet<u32>);

struct BatchProcessSnapshot {
    snapshot: Option<Result<CachedProcessSnapshot, String>>,
}

impl BatchProcessSnapshot {
    fn new() -> Self {
        Self { snapshot: None }
    }

    fn get_or_probe_procs(
        &mut self,
        inspector: &dyn ProcessInspector,
    ) -> Result<(&[ProcessInfo], &HashSet<u32>), &str> {
        if self.snapshot.is_none() {
            let probed = inspector
                .list_processes_light()
                .map(|procs| {
                    let pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
                    (procs, pids)
                })
                .map_err(|err| err.to_string());
            self.snapshot = Some(probed);
        }
        match self.snapshot.as_ref() {
            Some(Ok((procs, pids))) => Ok((procs.as_slice(), pids)),
            Some(Err(reason)) => Err(reason.as_str()),
            None => unreachable!("initialized above"),
        }
    }
}

fn append_operations_log(path: &Path, audits: &[AuditRecord]) {
    if audits.is_empty() {
        return;
    }
    if let Some(parent) = path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(?parent, %err, "failed to create state directory for operations.log");
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        tracing::warn!(?path, "refusing to append operations.log through symlink");
        return;
    }
    let mut file = match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(?path, %err, "failed to open operations.log for append");
            return;
        }
    };
    for rec in audits {
        let clean_path = rec.path.replace(['\r', '\n', '\t', '\0'], " ");
        let clean_err = rec
            .error_msg
            .as_deref()
            .unwrap_or("")
            .replace(['\r', '\n', '\t', '\0'], " ");
        drop(writeln!(
            file,
            "{}\tsession={}\tmode={}\tcleaner={}\toutcome={}\tsize={}\tpath={}\terror={}",
            rec.timestamp.to_rfc3339(),
            rec.session_id,
            rec.deletion_mode,
            rec.cleaner_id,
            rec.outcome,
            rec.size_bytes,
            clean_path,
            clean_err
        ));
    }
}

struct CleanBatchAcc {
    session_id: String,
    mode: DeletionMode,
    operations_log_path: PathBuf,
    freed_bytes: u64,
    succeeded_count: usize,
    failed_count: usize,
    skipped_count: usize,
    outcomes: Vec<CleanItemOutcome>,
    pending_audits: Vec<AuditRecord>,
}

impl CleanBatchAcc {
    fn new(capacity: usize, mode: DeletionMode, state_dir: &Path) -> Self {
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("clean-{}-{seq}", Utc::now().timestamp_millis());
        Self {
            session_id,
            mode,
            operations_log_path: state_dir.join("operations.log"),
            freed_bytes: 0,
            succeeded_count: 0,
            failed_count: 0,
            skipped_count: 0,
            outcomes: Vec::with_capacity(capacity),
            pending_audits: Vec::with_capacity(capacity),
        }
    }

    fn push_audit(
        &mut self,
        item: &CleanItem,
        mode: DeletionMode,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.push_audit_with_size(item, item.size_bytes, mode, outcome, error_msg);
    }

    fn push_audit_with_size(
        &mut self,
        item: &CleanItem,
        size_bytes: u64,
        mode: DeletionMode,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.push_audit_with_mode_label(
            item,
            size_bytes,
            deletion_mode_str(mode),
            outcome,
            error_msg,
        );
    }

    fn push_audit_with_mode_label(
        &mut self,
        item: &CleanItem,
        size_bytes: u64,
        deletion_mode_label: &str,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.pending_audits.push(AuditRecord {
            id: None,
            session_id: self.session_id.clone(),
            timestamp: Utc::now(),
            cleaner_id: item.cleaner_id.clone(),
            path: item.path.to_string_lossy().into_owned(),
            size_bytes,
            deletion_mode: deletion_mode_label.to_string(),
            risk_level: risk_level_str(item.risk).to_string(),
            outcome: outcome.to_string(),
            error_msg,
        });
    }

    fn flush_audits(&mut self, storage: Option<&StorageDb>) -> Result<(), BroomieError> {
        if self.pending_audits.is_empty() {
            return Ok(());
        }
        if let Some(db) = storage {
            db.record_audits_batch(&self.pending_audits)?;
        }
        append_operations_log(&self.operations_log_path, &self.pending_audits);
        self.pending_audits.clear();
        Ok(())
    }

    fn push_succeeded(&mut self, item: &CleanItem, outcome: String, freed: u64) {
        self.succeeded_count += 1;
        self.freed_bytes = self.freed_bytes.saturating_add(freed);
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: freed,
            outcome,
            error: None,
        });
    }

    fn push_skipped(&mut self, item: &CleanItem, err_msg: String) {
        self.skipped_count += 1;
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            outcome: "Skipped".to_string(),
            error: Some(err_msg),
        });
    }

    fn push_failed(&mut self, item: &CleanItem, err_msg: String) {
        self.failed_count += 1;
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            outcome: "Failed".to_string(),
            error: Some(err_msg),
        });
    }

    fn into_summary(self) -> CleanSummary {
        CleanSummary {
            session_id: self.session_id,
            mode: self.mode,
            freed_bytes: self.freed_bytes,
            succeeded_count: self.succeeded_count,
            failed_count: self.failed_count,
            skipped_count: self.skipped_count,
            outcomes: self.outcomes,
        }
    }
}

fn format_bytes_ledger(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

/// Writes a human-readable Broomie Clean Ledger report to `report_path`, creating parent
/// directories if needed.
pub fn write_clean_report_ledger(
    report_path: &Path,
    summary: &CleanSummary,
    selected_items: &[CleanItem],
) -> Result<(), BroomieError> {
    use std::collections::{HashMap, HashSet};
    use std::fmt::Write as _;

    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut risk_by_pair: HashMap<(&str, &Path), RiskLevel> = HashMap::new();
    let mut risk_by_id: HashMap<&str, RiskLevel> = HashMap::new();
    for item in selected_items {
        risk_by_pair.insert((item.id.as_str(), item.path.as_path()), item.risk);
        risk_by_id.insert(item.id.as_str(), item.risk);
    }

    let mut seen: HashSet<(String, PathBuf)> = HashSet::new();
    let mut rows = Vec::new();
    for outcome in &summary.outcomes {
        let key = (outcome.item_id.clone(), outcome.path.clone());
        if !seen.insert(key) {
            continue;
        }
        let risk = risk_by_pair
            .get(&(outcome.item_id.as_str(), outcome.path.as_path()))
            .or_else(|| risk_by_id.get(outcome.item_id.as_str()))
            .map(|r| format!("{r:?}"))
            .unwrap_or_else(|| "Unknown".to_string());
        rows.push((outcome, risk));
    }

    let mut buf = String::new();
    let fmt_err = |e: std::fmt::Error| BroomieError::Other(format!("ledger format error: {e}"));
    writeln!(buf, "Broomie Clean Ledger").map_err(fmt_err)?;
    writeln!(buf, "Session: {}", summary.session_id).map_err(fmt_err)?;
    writeln!(buf, "Mode: {:?}", summary.mode).map_err(fmt_err)?;
    writeln!(
        buf,
        "Items: {} | Total Size: {} | Succeeded: {} | Skipped: {} | Failed: {}",
        rows.len(),
        format_bytes_ledger(summary.freed_bytes),
        summary.succeeded_count,
        summary.skipped_count,
        summary.failed_count
    )
    .map_err(fmt_err)?;
    writeln!(buf).map_err(fmt_err)?;

    if rows.is_empty() {
        writeln!(buf, "(no items selected)").map_err(fmt_err)?;
    } else {
        writeln!(
            buf,
            "{:<36} {:>10} {:<8} {:<10} PATH",
            "ID", "SIZE", "RISK", "OUTCOME"
        )
        .map_err(fmt_err)?;
        for (o, risk) in rows {
            writeln!(
                buf,
                "{:<36} {:>10} {:<8} {:<10} {}",
                o.item_id,
                format_bytes_ledger(o.size_bytes),
                risk,
                o.outcome,
                o.path.display()
            )
            .map_err(fmt_err)?;
        }
    }

    std::fs::write(report_path, buf)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::{
        ElevationPlan, ElevationTool, LinuxDistro, MockElevationRunner, MockProcessBackend, OsKind,
        PlatformProfile,
    };
    use tempfile::TempDir;

    use super::*;

    fn test_user_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "safety-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Sudo],
        }
    }

    #[test]
    fn macos_case_insensitive_unix_protected_prefixes_block_nonexistent_and_broken_paths() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        assert!(
            guard.matches_protected_roots_inner(Path::new("/system/Library/CoreServices"), true)
        );
        assert!(guard.matches_protected_roots_inner(Path::new("/SYSTEM"), true));
        assert!(guard.matches_protected_roots_inner(Path::new("/etc/nonexistent_shadow"), true));
        assert!(guard.matches_protected_roots_inner(Path::new("/ETC/NonExistent"), true));
        assert!(guard.matches_protected_roots_inner(Path::new("/Usr/Local/bin/tool"), true));
        // Non-matching prefix sharing substring must NOT be blocked.
        assert!(!guard.matches_protected_roots_inner(Path::new("/etcetera/app.conf"), true));
        assert!(!guard.matches_protected_roots_inner(Path::new("/systemic/cache"), true));

        // Windows trailing dot/space protected component rules.
        assert!(is_protected_component_name(".git.", true));
        assert!(is_protected_component_name(".GIT ", true));
        assert!(is_protected_component_name(".env ", true));
        assert!(is_protected_component_name(".env.local.", true));
        assert!(!is_protected_component_name(".git.", false));
    }

    #[test]
    fn elevated_file_delete_always_runs_validate_path_even_for_user_privilege() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let cache_dir = home.join(".cache/test");
        std::fs::create_dir_all(&cache_dir).expect("mkdir");
        let paths = StandardPaths::for_home(home);
        let profile = test_user_profile();
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let runner = MockElevationRunner::new().with_passwordless(true);
        let inspector = MockProcessBackend::default();

        // Attempt elevated FileDelete against protected `/etc/passwd`.
        let protected_item = CleanItem {
            id: "elev.protected".to_string(),
            cleaner_id: "test".to_string(),
            label: "Protected File".to_string(),
            path: PathBuf::from("/etc/passwd"),
            allowed_root: None,
            size_bytes: 128,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Caution,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: ElevationPlan::for_command(
                &profile,
                "rm",
                &["-f", "/etc/passwd"],
                "Delete",
            ),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        let res = guard.execute_clean_elevated_with_progress(
            &[protected_item],
            DeletionMode::Permanent,
            false,
            &ElevationCredential::NativePrompt,
            &runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        );
        assert!(
            matches!(
                res,
                Err(BroomieError::SafetyViolation(
                    SafetyError::ProtectedPath { .. }
                ))
            ),
            "elevated FileDelete against /etc/passwd must fail with ProtectedPath, got {res:?}"
        );
        assert!(runner.executed_commands().is_empty());

        // Attempt elevated FileDelete against symlink escaping allowed_root.
        let outside_file = tmp.path().join("outside.txt");
        std::fs::write(&outside_file, b"keep-me").expect("write outside");

        #[cfg(unix)]
        {
            let escape_link = cache_dir.join("escape_link");
            std::os::unix::fs::symlink(&outside_file, &escape_link).expect("symlink");
            let escape_item = CleanItem {
                id: "elev.escape".to_string(),
                cleaner_id: "test".to_string(),
                label: "Escape Symlink".to_string(),
                path: escape_link,
                allowed_root: Some(cache_dir),
                size_bytes: 7,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: ElevationPlan::for_command(
                    &profile,
                    "rm",
                    &["-f", "escape_link"],
                    "Delete",
                ),
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            };
            let res_escape = guard.execute_clean_elevated_with_progress(
                &[escape_item],
                DeletionMode::Permanent,
                false,
                &ElevationCredential::NativePrompt,
                &runner,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            );
            assert!(
                matches!(
                    res_escape,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::SymlinkEscape { .. }
                    ))
                ),
                "elevated FileDelete symlink escape must fail with SymlinkEscape, got {res_escape:?}"
            );
            assert!(runner.executed_commands().is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_cli_command_caps_output_and_never_hangs_on_timeout_with_background_fd() {
        // Background child inherits stdout/stderr and sleeps 30s; timeout must return promptly.
        let started = Instant::now();
        let err = run_bounded_cli_command(
            "sh",
            &["-c".to_string(), "sleep 30 & wait".to_string()],
            Duration::from_millis(120),
            None,
            &CancellationToken::new(),
        )
        .expect_err("command must time out");
        assert!(matches!(err, BroomieError::CommandFailed { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timed-out child with inherited FD hung for {:?}",
            started.elapsed()
        );

        // Excessive output (> MAX_CLI_OUTPUT_BYTES) is capped instead of OOMing.
        let out = run_bounded_cli_command(
            "sh",
            &[
                "-c".to_string(),
                "head -c 5242880 /dev/zero | tr '\\0' 'a'".to_string(),
            ],
            Duration::from_secs(5),
            None,
            &CancellationToken::new(),
        )
        .expect("bounded output succeeds");
        assert_eq!(
            out.len(),
            usize::try_from(MAX_CLI_OUTPUT_BYTES).unwrap_or(0)
        );
    }

    #[test]
    fn normalize_leaf_target_preserves_whitespace_names_and_strips_trailing_dot_or_slash() {
        assert_eq!(
            normalize_leaf_target(Path::new("/tmp/Brave Browser 200.62/ ")),
            PathBuf::from("/tmp/Brave Browser 200.62/ ")
        );
        assert_eq!(
            normalize_leaf_target(Path::new("/tmp/gocache/")),
            PathBuf::from("/tmp/gocache")
        );
        assert_eq!(
            normalize_leaf_target(Path::new("/tmp/symlink_dir/.")),
            PathBuf::from("/tmp/symlink_dir")
        );
        assert_eq!(
            normalize_leaf_target(Path::new("/tmp/link/../outside")),
            PathBuf::from("/tmp/link/../outside")
        );
        assert_eq!(normalize_leaf_target(Path::new("/")), PathBuf::from("/"));
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_with_existing_prefix_resolves_symlink_before_parent_traversal() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let real_parent = root.join("real_parent");
        let real_sub = real_parent.join("sub");
        let alias_dir = root.join("alias_dir");
        std::fs::create_dir_all(&real_sub).expect("mkdir");
        std::os::unix::fs::symlink(&real_sub, &alias_dir).expect("symlink");

        let resolved = canonicalize_with_existing_prefix(&alias_dir.join("../missing_leaf"));
        assert_eq!(
            resolved,
            std::fs::canonicalize(&real_parent)
                .expect("canon")
                .join("missing_leaf")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_trash_context_prefers_nsfilemanager_over_finder_applescript() {
        use trash::macos::{DeleteMethod as MacTrashMethod, TrashContextExtMacos};
        let ctx = build_macos_trash_context();
        assert!(matches!(ctx.delete_method(), MacTrashMethod::NsFileManager));
    }

    #[test]
    fn parse_docker_cli_reclaimed_bytes_handles_units_and_zero() {
        assert_eq!(
            parse_reclaimed_bytes_from_cli_stdout("Deleted Images:\nTotal reclaimed space: 1.5MiB"),
            Some(1_572_864)
        );
        assert_eq!(
            parse_reclaimed_bytes_from_cli_stdout("Total reclaimed space: 0B\n"),
            Some(0)
        );
        assert_eq!(
            parse_reclaimed_bytes_from_cli_stdout("no reclaimed line"),
            None
        );
    }

    #[test]
    fn cli_command_missing_executable_reports_command_not_found_clearly() {
        let err = execute_cli_command_measured(
            "broomie-definitely-nonexistent-cli-tool",
            &["prune".to_string()],
            Path::new("/var/lib/docker"),
            4096,
            &CancellationToken::new(),
        )
        .expect_err("missing executable must error");
        let msg = err.to_string();
        assert!(
            msg.contains("was not found in PATH"),
            "expected explicit missing executable message, got: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_command_measures_before_after_bytes_on_local_target() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let cache_dir = home.join(".cache/uv");
        std::fs::create_dir_all(&cache_dir).expect("mkdir");
        let dead_blob = cache_dir.join("stale.bin");
        let keep_blob = cache_dir.join("live.bin");
        std::fs::write(&dead_blob, vec![1u8; 16 * 1024]).expect("write dead");
        std::fs::write(&keep_blob, vec![2u8; 4 * 1024]).expect("write keep");
        let expected_freed =
            broomie_cleaners::fs_util::measure_path(&dead_blob, &CancellationToken::new())
                .expect("measure dead_blob")
                .0;
        let expected_kept =
            broomie_cleaners::fs_util::measure_path(&keep_blob, &CancellationToken::new())
                .expect("measure keep_blob")
                .0;
        assert!(expected_freed > 0);

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        let item = CleanItem {
            id: "system.common:empty_trash:uv_test".to_string(),
            cleaner_id: "system.common".to_string(),
            label: "Allowlisted Cache Prune".to_string(),
            path: cache_dir.clone(),
            allowed_root: None,
            size_bytes: expected_freed + expected_kept,
            file_count: 2,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args: vec![
                    "-P".to_string(),
                    cache_dir.to_string_lossy().into_owned(),
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-name".to_string(),
                    "stale.bin".to_string(),
                    "-delete".to_string(),
                ],
            },
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        let summary = guard
            .execute_clean(
                &[item],
                DeletionMode::Trash,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("cli prune batch succeeds");
        assert_eq!(summary.succeeded_count, 1);
        assert_eq!(summary.freed_bytes, expected_freed);
        assert_eq!(summary.outcomes[0].size_bytes, expected_freed);
        assert!(!dead_blob.exists());
        assert!(keep_blob.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cli_command_runner_respects_cancellation_token() {
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            cancel_trigger.cancel();
        });
        let started = std::time::Instant::now();
        let res = run_bounded_cli_command(
            "sleep",
            &["30".to_string()],
            Duration::from_secs(30),
            None,
            &cancel,
        );
        assert!(matches!(res, Err(BroomieError::Cancelled)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn safety_guard_rejects_git_worktree_remove_targeting_primary_repo() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = home.join("Projects/my-repo");
        std::fs::create_dir_all(&repo).expect("mkdir repo");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        let crafted = CleanItem {
            id: "dev.git_hygiene:primary".to_string(),
            cleaner_id: "dev.git_hygiene".to_string(),
            label: "Crafted primary removal".to_string(),
            path: repo.clone(),
            allowed_root: None,
            size_bytes: 1024,
            file_count: 1,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "git".to_string(),
                args: vec![
                    "-C".to_string(),
                    repo.to_string_lossy().into_owned(),
                    "worktree".to_string(),
                    "remove".to_string(),
                    "--force".to_string(),
                    repo.to_string_lossy().into_owned(),
                ],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        let res = guard.execute_clean(
            &[crafted],
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        );
        assert!(matches!(
            res,
            Err(BroomieError::SafetyViolation(
                SafetyError::ProtectedPath { .. }
            ))
        ));
        assert!(repo.exists());
    }

    #[test]
    fn proc_swaps_parser_and_root_ancestor_hard_floor_work() {
        let swaps_raw = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/nvme0n1p2                          partition\t8388604\t\t0\t\t-2
/@swap/swapfile                         file\t\t4194300\t\t0\t\t-3
/var/swap\\040dir/my\\040swap            file\t\t1048572\t\t0\t\t-4
";
        let parsed = parse_active_swapfiles_from_proc_swaps(swaps_raw);
        assert!(!parsed.contains(Path::new("/dev/nvme0n1p2")));
        assert!(parsed.contains(Path::new("/@swap/swapfile")));
        assert!(parsed.contains(Path::new("/var/swap dir/my swap")));
        assert!(is_active_swapfile(Path::new("/@swap/swapfile"), &parsed));
        assert!(contains_active_swapfile(Path::new("/@swap"), &parsed));
        assert!(!contains_active_swapfile(Path::new("/home/user"), &parsed));

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("Users/alice");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home.clone());
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // Parent of home_dir (`/Users` equivalent) must fail the basket hard floor!
        let users_dir = home.parent().expect("Users parent");
        assert!(guard.is_protected_root_ancestor(users_dir));
        assert!(
            guard
                .validate_basket_hard_floor_with_swaps(users_dir, &parsed)
                .is_err()
        );
        // Active swapfile / containing dir must also fail the basket hard floor!
        assert!(
            guard
                .validate_basket_hard_floor_with_swaps(Path::new("/@swap"), &parsed)
                .is_err()
        );
        assert!(
            guard
                .validate_basket_hard_floor_with_swaps(Path::new("/@swap/swapfile"), &parsed)
                .is_err()
        );
        // Normal subdirectory inside home passes hard floor.
        let downloads_repo = home.join("Downloads/old-repo");
        assert!(
            guard
                .validate_basket_hard_floor_with_swaps(&downloads_repo, &parsed)
                .is_ok()
        );
    }

    #[test]
    fn windows_protected_prefixes_read_env_vars_dynamically() {
        let prefixes = collect_windows_protected_prefixes_with(|key| match key {
            "SystemRoot" => Some(std::ffi::OsString::from(r"D:\WinOS")),
            "WINDIR" => Some(std::ffi::OsString::from(r"D:\WinOS")),
            "ProgramFiles" => Some(std::ffi::OsString::from(r"E:\Apps")),
            "ProgramFiles(x86)" => Some(std::ffi::OsString::from(r"E:\Apps32")),
            "ProgramW6432" => Some(std::ffi::OsString::from(r"F:\Apps64")),
            _ => None,
        });
        assert!(prefixes.contains(&"d:/winos".to_string()));
        assert!(prefixes.contains(&"e:/apps".to_string()));
        assert!(prefixes.contains(&"e:/apps32".to_string()));
        assert!(prefixes.contains(&"f:/apps64".to_string()));
        assert!(!prefixes.contains(&"c:/windows".to_string()));
    }

    #[test]
    fn core01_reparse_attribute_and_nt_device_paths_blocked() {
        assert!(attrs_indicate_reparse_point(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(attrs_indicate_reparse_point(0x0410)); // DIRECTORY | REPARSE_POINT
        assert!(!attrs_indicate_reparse_point(0x0010)); // plain DIRECTORY

        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // CORE-08: Windows trailing dots/spaces and NT namespace / volume mount paths blocked.
        assert!(guard.is_protected_path(Path::new(r"C:\Windows.\evil.dll")));
        assert!(guard.is_protected_path(Path::new(r"C:\Windows . \System32\cmd.exe")));
        assert!(guard.is_protected_path(Path::new(r"C:\Program Files .\evil")));
        assert!(
            guard.is_protected_path(Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows"))
        );
        assert!(guard.is_protected_path(Path::new(
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Windows\System32"
        )));
        assert!(guard.is_protected_path(Path::new(r"\\.\PhysicalDrive0")));
    }

    #[test]
    fn core02_validate_cli_command_and_elevated_plan_reject_shells_find_exec_and_unallowlisted() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let cache_dir = home.join(".cache/test_core02");
        std::fs::create_dir_all(&cache_dir).expect("mkdir");
        let target_file = cache_dir.join("junk.tmp");
        std::fs::write(&target_file, b"junk").expect("write");

        let paths = StandardPaths::for_home(home);
        let profile = test_user_profile();
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // 1. Unprivileged CliCommand rejects arbitrary shells, curl, python, find -exec, generic find -delete.
        let cases = vec![
            ("sh", vec!["-c", "echo pwned"], "system.common", "sh"),
            ("bash", vec!["-c", "id"], "system.common", "bash"),
            (
                "powershell",
                vec!["-Command", "Get-Process"],
                "system.windows",
                "ps",
            ),
            ("python3", vec!["-c", "print(1)"], "custom", "py"),
            ("curl", vec!["https://example.com"], "custom", "curl"),
            (
                "find",
                vec![
                    target_file.to_str().unwrap(),
                    "-exec",
                    "rm",
                    "-f",
                    "{}",
                    "+",
                ],
                "system.linux",
                "system.linux:coredump",
            ),
            (
                "find",
                vec![cache_dir.to_str().unwrap(), "-delete"],
                "custom",
                "custom.find",
            ),
            (
                "find",
                vec![cache_dir.to_str().unwrap(), "-mindepth", "1", "-delete"],
                "custom",
                "custom.find_mindepth",
            ),
        ];

        for (prog, args, cleaner_id, item_id) in cases {
            let item = CleanItem {
                id: item_id.to_string(),
                cleaner_id: cleaner_id.to_string(),
                label: "Malicious CLI".to_string(),
                path: cache_dir.clone(),
                allowed_root: None,
                size_bytes: 4,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: prog.to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            };
            assert!(
                validate_cli_command(
                    &guard,
                    &item,
                    prog,
                    &args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
                )
                .is_err(),
                "validate_cli_command must reject {prog} {args:?}"
            );

            if let Some(plan) =
                ElevationPlan::for_command(&profile, prog, &args, "Elevated malicious CLI")
            {
                let mut elev_item = item.clone();
                elev_item.requires_elevation = Some(plan.clone());
                assert!(
                    guard.validate_elevated_plan(&elev_item, &plan).is_err(),
                    "validate_elevated_plan must reject {prog} {args:?}"
                );
            }
        }

        // 2. Elevated FileDelete rejects shells including sh/bash/powershell.
        for shell in ["sh", "bash", "powershell", "pwsh", "python3"] {
            let plan = ElevationPlan::for_command(
                &profile,
                shell,
                &[target_file.to_str().unwrap()],
                "Shell FileDelete",
            )
            .expect("plan");
            let item = CleanItem {
                id: "elev.file.shell".to_string(),
                cleaner_id: "test".to_string(),
                label: "Shell".to_string(),
                path: target_file.clone(),
                allowed_root: Some(cache_dir.clone()),
                size_bytes: 4,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: Some(plan.clone()),
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            };
            assert!(
                guard.validate_elevated_plan(&item, &plan).is_err(),
                "elevated FileDelete must reject {shell}"
            );
        }

        // 3. Preserved CLN-01 hardened Windows PowerShell scripts + allowlisted cleaners validate cleanly.
        let win_profile = PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        };
        let win_dir = tmp.path().join("Windows");
        let c_drive = tmp.path().join("CDrive");
        for rel in [
            c_drive.join("ProgramData/Microsoft/Windows/WER/ReportQueue"),
            c_drive.join("ProgramData/Microsoft/Windows/WER/ReportArchive"),
            win_dir.join("ServiceProfiles/LocalService/AppData/Local/FontCache"),
            win_dir.join("SoftwareDistribution/DeliveryOptimization/Cache"),
            win_dir.join(
                "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache",
            ),
            win_dir.join("SoftwareDistribution/Download"),
            c_drive.join("Windows.old"),
        ] {
            std::fs::create_dir_all(&rel).expect("mkdir win cand");
        }
        let win_cands = broomie_cleaners::system::windows::collect_windows_candidates_with_roots(
            &win_profile,
            &paths,
            &win_dir,
            &c_drive,
        );
        // Every hardened CLN-01 Windows PowerShell cleanup script generated by broomie-cleaners
        // must pass both `validate_cli_command` and `validate_elevated_plan`.
        let mut ps_checked = 0usize;
        for cand in &win_cands {
            if let CleanMethod::CliCommand { program, args } = &cand.method
                && program == "powershell"
            {
                let item = CleanItem {
                    id: format!("system.windows:{}", cand.id_suffix),
                    cleaner_id: "system.windows".to_string(),
                    label: cand.label.clone(),
                    path: cand.path.clone(),
                    allowed_root: cand.allowed_root.clone(),
                    size_bytes: 100,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: cand.risk,
                    method: cand.method.clone(),
                    selected_by_default: cand.selected_by_default,
                    requires_elevation: cand.requires_elevation.clone(),
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: cand.guard_process_names.clone(),
                    guard_app_label: None,
                    notes: cand.notes.clone(),
                };
                validate_cli_command(&guard, &item, program, args)
                    .expect("generated CLN-01 PS script must pass validate_cli_command");
                if let Some(plan) = cand.requires_elevation.as_ref() {
                    guard
                        .validate_elevated_plan(&item, plan)
                        .expect("generated CLN-01 PS script must pass validate_elevated_plan");
                }
                ps_checked += 1;
            }
        }
        assert_eq!(ps_checked, 7);
        // Also ensure static Windows CLN-01 scripts created directly pass `validate_cli_command`.
        let _ = win_cands;
        let wer_script = "$rp=[System.IO.FileAttributes]::ReparsePoint;$ro=[System.IO.FileAttributes]::ReadOnly;\
$grantAcl={param([string]$ip) & icacls $ip /setowner '*S-1-5-32-544' /L /C /Q | Out-Null; & icacls $ip /grant '*S-1-5-32-544:(F)' /L /C /Q | Out-Null};\
$unlinkFile={param([string]$fp) try{$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}catch{if($takeAcl){& $grantAcl $fp;$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}else{throw}}};\
$unlinkDir={param([string]$dp) try{$a=[System.IO.File]::GetAttributes($dp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($dp,[System.IO.FileAttributes]::Directory)};[System.IO.Directory]::Delete($dp,$false)}catch{if($takeAcl){& $grantAcl $dp;[System.IO.Directory]::Delete($dp,$false)}else{throw}}};\
$clearTree={param([string]$target,[bool]$remSelf,[bool]$takeAcl) if(-not (Test-Path -LiteralPath $target)){return};if(([System.IO.File]::GetAttributes($target) -band $rp) -ne 0){throw \"Refusing reparse-point root: $target\"};$stk=New-Object System.Collections.Generic.Stack[string];$post=New-Object System.Collections.Generic.Stack[string];$stk.Push($target);while($stk.Count -gt 0){$cur=$stk.Pop();if(([System.IO.File]::GetAttributes($cur) -band $rp) -ne 0){continue};if($cur -ne $target -or $remSelf){$post.Push($cur)};$di=New-Object System.IO.DirectoryInfo($cur);try{$entries=$di.GetFileSystemInfos()}catch{if($takeAcl){& $grantAcl $cur;$entries=$di.GetFileSystemInfos()}else{throw}};foreach($e in $entries){if(($e.Attributes -band $rp) -ne 0){if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){& $unlinkDir $e.FullName}else{& $unlinkFile $e.FullName};continue};if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){$stk.Push($e.FullName)}else{& $unlinkFile $e.FullName}}};while($post.Count -gt 0){& $unlinkDir $post.Pop()}}; \
$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportQueue'; & $clearTree $p $false $false";
        let wer_args = vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            wer_script.to_string(),
        ];
        let wer_plan = ElevationPlan::for_command(
            &win_profile,
            "powershell",
            &["-NoProfile", "-Command", wer_script],
            "Clear WER",
        )
        .expect("win plan");
        let wer_item = CleanItem {
            id: "system.windows:wer:system_report_queue".to_string(),
            cleaner_id: "system.windows".to_string(),
            label: "WER Queue".to_string(),
            path: PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"),
            allowed_root: None,
            size_bytes: 100,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: wer_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(wer_plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        validate_cli_command(&guard, &wer_item, "powershell", &wer_args)
            .expect("CLN-01 hardened PS script must pass validate_cli_command");
        guard
            .validate_elevated_plan(&wer_item, &wer_plan)
            .expect("CLN-01 hardened PS script must pass validate_elevated_plan");
    }

    #[test]
    fn core08_elevated_dir_delete_checks_descendants_and_whitelist() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(tmp.path().join("home/.config/broomie")).expect("mkdir config");
        let mut paths = StandardPaths::for_home(home.clone());
        paths.config_dir = home.join(".config/broomie");

        // 1. Nested .git inside elevated directory deletion target must fail closed!
        let dir_with_git = home.join("cache_with_git");
        std::fs::create_dir_all(dir_with_git.join("sub/.git")).expect("mkdir .git");
        let profile = test_user_profile();
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let runner = MockElevationRunner::new().with_passwordless(true);
        let inspector = MockProcessBackend::default();

        let git_item = CleanItem {
            id: "elev.dir.git".to_string(),
            cleaner_id: "test".to_string(),
            label: "Dir with git".to_string(),
            path: dir_with_git.clone(),
            allowed_root: Some(home.clone()),
            size_bytes: 10,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: ElevationPlan::for_command(
                &profile,
                "rm",
                &["-rf", dir_with_git.to_str().unwrap()],
                "Delete dir",
            ),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let res = guard.execute_clean_elevated_with_progress(
            &[git_item],
            DeletionMode::Permanent,
            false,
            &ElevationCredential::NativePrompt,
            &runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        );
        assert!(matches!(
            res,
            Err(BroomieError::SafetyViolation(
                SafetyError::ProtectedPath { .. }
            ))
        ));
        assert!(runner.executed_commands().is_empty());

        // 2. Descendant matching <config_dir>/whitelist protects parent directory deletion!
        let parent_dir = home.join("cache_parent");
        let kept_child = parent_dir.join("keep_me.dat");
        std::fs::create_dir_all(&parent_dir).expect("mkdir parent");
        std::fs::write(&kept_child, b"important").expect("write kept");
        std::fs::write(
            paths.config_dir.join("whitelist"),
            format!("{}\n", kept_child.display()),
        )
        .expect("write whitelist");

        let wl_item = CleanItem {
            id: "normal.dir.wl".to_string(),
            cleaner_id: "test".to_string(),
            label: "Dir with whitelisted child".to_string(),
            path: parent_dir.clone(),
            allowed_root: Some(home),
            size_bytes: 9,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let wl_res = guard.execute_clean(
            &[wl_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        );
        assert!(matches!(
            wl_res,
            Err(BroomieError::SafetyViolation(
                SafetyError::ProtectedPath { .. }
            ))
        ));
        assert!(kept_child.exists());
    }

    #[test]
    fn core08_ancestor_cache_dir_above_home_never_disables_git_or_env_protection() {
        let tmp = TempDir::new().expect("tempdir");
        // Deliberately nest $HOME beneath a `.cache` directory to mirror sandboxes or TMPDIR=$HOME/.cache/...
        let home = tmp.path().join(".cache/sandbox_root/home");
        let user_repo = home.join("Projects/real_app");
        let top_cache_repo = home.join(".cache/my_cloned_repo");
        let prek_cache = home.join(".cache/prek");
        std::fs::create_dir_all(user_repo.join(".git")).expect("mkdir user repo");
        std::fs::create_dir_all(top_cache_repo.join(".git")).expect("mkdir top cache repo");
        std::fs::create_dir_all(prek_cache.join("repos/abc123/.git")).expect("mkdir prek git");

        let paths = StandardPaths::for_home(home.clone());
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        for (id, target, allowed_root) in [
            ("user-repo", user_repo.clone(), home.join("Projects")),
            (
                "top-cache-repo",
                top_cache_repo.clone(),
                home.join(".cache"),
            ),
        ] {
            let item = CleanItem {
                id: id.to_string(),
                cleaner_id: "test".to_string(),
                label: id.to_string(),
                path: target.clone(),
                allowed_root: Some(allowed_root),
                size_bytes: 10,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            };
            let res = guard.execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            );
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "{id} must stay protected even when $HOME resides under `.cache`"
            );
            assert!(target.join(".git").exists());
        }

        // Known 2+-level cache checkout inside $HOME/.cache/prek still cleans cleanly.
        let prek_item = CleanItem {
            id: "prek-cache".to_string(),
            cleaner_id: "dev.python".to_string(),
            label: "prek".to_string(),
            path: prek_cache.clone(),
            allowed_root: Some(home.join(".cache")),
            size_bytes: 10,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let sum = guard
            .execute_clean(
                &[prek_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("ephemeral ~/.cache/prek checkout must still clean");
        assert_eq!(sum.succeeded_count, 1);
        assert!(!prek_cache.exists());
    }

    #[test]
    fn core02_validate_elevated_plan_rejects_outer_command_forgery_for_osascript_and_uac() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let target = home.join(".cache/junk.tmp");
        std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir");
        std::fs::write(&target, b"junk").expect("write");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let item = CleanItem {
            id: "test.elev".to_string(),
            cleaner_id: "test".to_string(),
            label: "Remove junk".to_string(),
            path: target.clone(),
            allowed_root: None,
            size_bytes: 4,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        let forged_osascript = ElevationPlan {
            tool: ElevationTool::Osascript,
            command: "osascript".to_string(),
            args: vec![
                "-e".to_string(),
                "do shell script \"id > /tmp/pwned\" with administrator privileges".to_string(),
            ],
            description: "Forged osascript".to_string(),
            requires_tty: false,
            target_program: "rm".to_string(),
            target_args: vec![target.to_string_lossy().into_owned()],
            supports_password_stdin: false,
        };
        assert!(
            guard
                .validate_elevated_plan(&item, &forged_osascript)
                .is_err()
        );

        let forged_uac = ElevationPlan {
            tool: ElevationTool::WindowsUac,
            command: "powershell".to_string(),
            args: vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                "Invoke-Evil".to_string(),
            ],
            description: "Forged UAC".to_string(),
            requires_tty: false,
            target_program: "rm".to_string(),
            target_args: vec![target.to_string_lossy().into_owned()],
            supports_password_stdin: false,
        };
        assert!(guard.validate_elevated_plan(&item, &forged_uac).is_err());
    }

    #[test]
    fn cloud_placeholder_automated_skip_vs_explicit_basket_delete_and_shred_no_hydration() {
        use broomie_analyzer::{BasketItem, FileVisualCategory};

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let onedrive = home.join("OneDrive/Docs");
        std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");

        let auto_target = onedrive.join("auto-skip.zip");
        let dry_target = onedrive.join("dry-run.zip");
        let perm_target = onedrive.join("perm-delete.zip");
        let trash_target = onedrive.join("trash-delete.zip");
        let shred_leaf = onedrive.join("shred-readonly.zip");
        let staged_dir = onedrive.join("FolderWithPlaceholder");
        std::fs::create_dir_all(&staged_dir).expect("mkdir staged dir");
        let nested_dataless = staged_dir.join("nested-dataless.zip");
        let nested_local = staged_dir.join("local.txt");

        for f in [
            &auto_target,
            &dry_target,
            &perm_target,
            &trash_target,
            &shred_leaf,
            &nested_dataless,
        ] {
            std::fs::write(f, b"cloud-placeholder-stub").expect("write stub");
        }
        std::fs::write(&nested_local, b"local-hydrated-data").expect("write local");

        // Mark `shred_leaf` and `nested_dataless` read-only (`0o444` on Unix): if `Shred` ever
        // calls `openat(O_WRONLY)` to overwrite them, the OS fails with `EACCES`. Unlinking
        // directly succeeds only when overwrite passes are skipped.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shred_leaf, std::fs::Permissions::from_mode(0o444))
                .expect("chmod 444 leaf");
            std::fs::set_permissions(&nested_dataless, std::fs::Permissions::from_mode(0o444))
                .expect("chmod 444 nested");
        }

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User).with_test_cloud_placeholders([
            auto_target.clone(),
            dry_target.clone(),
            perm_target.clone(),
            trash_target.clone(),
            shred_leaf.clone(),
            nested_dataless.clone(),
        ]);
        let inspector = MockProcessBackend::default();

        // 1. Preflight Basket inspection reports cloud placeholder status & provider without blocking.
        let reports = guard
            .inspect_basket_item_risks(
                &[BasketItem {
                    path: perm_target.clone(),
                    size_bytes: 0,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                &CancellationToken::new(),
            )
            .expect("inspect basket risks");
        assert_eq!(reports.len(), 1);
        assert!(reports[0].is_cloud_placeholder);
        assert_eq!(reports[0].cloud_provider.as_deref(), Some("OneDrive"));
        assert!(reports[0].hard_blocked_reason.is_none());

        // 2. Automated cleaner (`enforce_basket_hard_floor == false`) still skips cloud placeholders.
        let auto_item = CleanItem {
            id: "auto.cloud".to_string(),
            cleaner_id: "auto.cloud".to_string(),
            label: "auto-skip.zip".to_string(),
            path: auto_target.clone(),
            allowed_root: Some(onedrive.clone()),
            size_bytes: 50_000_000,
            file_count: 1,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let auto_sum = guard
            .execute_clean(
                &[auto_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("automated clean runs");
        assert_eq!(auto_sum.skipped_count, 1);
        assert_eq!(auto_sum.succeeded_count, 0);
        assert!(
            auto_sum.outcomes[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Cloud-only dataless placeholder skipped"))
        );
        assert!(auto_target.exists());

        // 3. Explicit Basket DryRun succeeds with 0 freed local bytes (even if BasketItem had apparent bytes).
        let dry_sum = guard
            .execute_user_basket_clean_with_progress(
                &[BasketItem {
                    path: dry_target.clone(),
                    size_bytes: 12_345_678,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                DeletionMode::DryRun,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            )
            .expect("basket dry run succeeds");
        assert_eq!(dry_sum.succeeded_count, 1);
        assert_eq!(dry_sum.freed_bytes, 0);
        assert_eq!(dry_sum.outcomes[0].size_bytes, 0);
        assert!(dry_target.exists());

        // 4. Explicit Basket Permanent deletion removes placeholder and reports 0 local bytes freed.
        let perm_sum = guard
            .execute_user_basket_clean_with_progress(
                &[BasketItem {
                    path: perm_target.clone(),
                    size_bytes: 50_000_000,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            )
            .expect("basket permanent clean succeeds");
        assert_eq!(perm_sum.succeeded_count, 1);
        assert_eq!(perm_sum.skipped_count, 0);
        assert_eq!(perm_sum.freed_bytes, 0);
        assert_eq!(perm_sum.outcomes[0].outcome, "Deleted");
        assert_eq!(perm_sum.outcomes[0].size_bytes, 0);
        assert!(!perm_target.exists());

        // 5. Explicit Basket Trash never hits "Skipped" and reports 0 freed when OS Trash succeeds.
        let trash_sum = guard
            .execute_user_basket_clean_with_progress(
                &[BasketItem {
                    path: trash_target.clone(),
                    size_bytes: 50_000_000,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                DeletionMode::Trash,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            )
            .expect("basket trash clean returns summary");
        assert_eq!(trash_sum.skipped_count, 0);
        if trash_sum.succeeded_count == 1 {
            assert_eq!(trash_sum.outcomes[0].outcome, "Trashed");
            assert_eq!(trash_sum.freed_bytes, 0);
            assert!(!trash_target.exists());
        }

        // 6. Explicit Basket Shred on BOTH a direct 0o444 dataless file AND a staged directory
        // containing a nested 0o444 dataless ValidatedLeaf succeeds without opening dataless
        // leaves `O_WRONLY`.
        let shred_sum = guard
            .execute_user_basket_clean_with_progress(
                &[
                    BasketItem {
                        path: shred_leaf.clone(),
                        size_bytes: 9_999,
                        is_dir: false,
                        category: FileVisualCategory::Archive,
                    },
                    BasketItem {
                        path: staged_dir.clone(),
                        size_bytes: 19,
                        is_dir: true,
                        category: FileVisualCategory::Other,
                    },
                ],
                DeletionMode::Shred,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            )
            .expect("basket shred succeeds without hydrating dataless leaves");
        assert_eq!(shred_sum.succeeded_count, 2);
        assert_eq!(shred_sum.failed_count, 0);
        assert_eq!(shred_sum.skipped_count, 0);
        assert_eq!(shred_sum.outcomes[0].size_bytes, 0);
        assert_eq!(shred_sum.outcomes[1].size_bytes, 19);
        assert!(!shred_leaf.exists());
        assert!(!staged_dir.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_real_zero_block_cloud_placeholder_basket_lifecycle() {
        use std::os::unix::fs::PermissionsExt;

        use broomie_analyzer::{BasketItem, FileVisualCategory};

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let onedrive = home.join("OneDrive/Docs");
        std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");

        let make_placeholder = |name: &str| {
            let p = onedrive.join(name);
            let f = std::fs::File::create(&p).expect("create placeholder");
            f.set_len(1024 * 1024).expect("set apparent len");
            p
        };

        let auto_target = make_placeholder("auto.zip");
        let perm_target = make_placeholder("perm.zip");
        let shred_leaf = make_placeholder("shred-leaf.zip");
        std::fs::set_permissions(&shred_leaf, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 444");

        let staged_dir = onedrive.join("NestedCloudDir");
        std::fs::create_dir_all(&staged_dir).expect("mkdir nested");
        let nested_dataless = staged_dir.join("nested.zip");
        let f = std::fs::File::create(&nested_dataless).expect("create nested");
        f.set_len(2 * 1024 * 1024).expect("set nested apparent len");
        std::fs::set_permissions(&nested_dataless, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 444 nested");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        let reports = guard
            .inspect_basket_item_risks(
                &[BasketItem {
                    path: perm_target.clone(),
                    size_bytes: 0,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                &CancellationToken::new(),
            )
            .expect("inspect");
        assert!(reports[0].is_cloud_placeholder);
        assert_eq!(reports[0].cloud_provider.as_deref(), Some("OneDrive"));

        let auto_sum = guard
            .execute_clean(
                &[CleanItem {
                    id: "auto.mac".to_string(),
                    cleaner_id: "auto.mac".to_string(),
                    label: "auto.zip".to_string(),
                    path: auto_target.clone(),
                    allowed_root: Some(onedrive.clone()),
                    size_bytes: 1024 * 1024,
                    file_count: 1,
                    category: CleanerCategory::Disk,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: true,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: None,
                }],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("auto clean");
        assert_eq!(auto_sum.skipped_count, 1);
        assert!(auto_target.exists());

        let basket_sum = guard
            .execute_user_basket_clean_with_progress(
                &[
                    BasketItem {
                        path: perm_target.clone(),
                        size_bytes: 1024 * 1024,
                        is_dir: false,
                        category: FileVisualCategory::Archive,
                    },
                    BasketItem {
                        path: shred_leaf.clone(),
                        size_bytes: 1024 * 1024,
                        is_dir: false,
                        category: FileVisualCategory::Archive,
                    },
                    BasketItem {
                        path: staged_dir.clone(),
                        size_bytes: 0,
                        is_dir: true,
                        category: FileVisualCategory::Other,
                    },
                ],
                DeletionMode::Shred,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
                None,
            )
            .expect("basket shred");
        assert_eq!(basket_sum.succeeded_count, 3);
        assert_eq!(basket_sum.freed_bytes, 0);
        assert!(!perm_target.exists());
        assert!(!shred_leaf.exists());
        assert!(!staged_dir.exists());
    }

    #[test]
    fn canonicalize_parent_preserve_leaf_handles_single_component_relative_path() {
        let cwd = std::fs::canonicalize(".").expect("canonical cwd");
        assert_eq!(
            canonicalize_parent_preserve_leaf(Path::new("leaf.txt")),
            cwd.join("leaf.txt")
        );
        assert_eq!(
            canonicalize_parent_preserve_leaf(Path::new("./leaf.txt")),
            cwd.join("leaf.txt")
        );
        assert_eq!(
            canonicalize_parent_preserve_leaf(Path::new("")),
            PathBuf::new()
        );
    }

    #[test]
    fn is_directory_not_empty_io_err_respects_os_error_codes() {
        let portable = std::io::Error::from(std::io::ErrorKind::DirectoryNotEmpty);
        assert!(is_directory_not_empty_io_err(&portable));

        #[cfg(target_os = "linux")]
        {
            assert!(is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(39)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(66)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(145)
            ));
        }

        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            assert!(is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(66)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(39)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(145)
            ));
        }

        #[cfg(windows)]
        {
            assert!(is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(145)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(39)
            ));
            assert!(!is_directory_not_empty_io_err(
                &std::io::Error::from_raw_os_error(66)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn is_protected_nested_symlink_target_fails_closed_on_dirs_and_non_notfound_errors() {
        let tmp = TempDir::new().expect("tempdir");
        let guard = SafetyGuard::new(
            &StandardPaths::for_home(tmp.path().join("home")),
            PrivilegeLevel::User,
        );
        let policy = DescendantExemptionPolicy::default();

        let sys_bin = ["/usr/bin/env", "/bin/sh"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .expect("host must provide /usr/bin/env or /bin/sh");

        assert!(!guard.is_protected_nested_symlink_target(sys_bin, policy));
        assert!(!guard.is_protected_nested_symlink_target(
            Path::new("/usr/bin/__broomie_uninstalled_shim_probe__"),
            policy
        ));

        // Directory under toolchain prefix must stay protected.
        assert!(guard.is_protected_nested_symlink_target(Path::new("/usr/bin"), policy));
        // Non-NotFound error (ENOTDIR under an existing regular file) must fail closed.
        assert!(guard.is_protected_nested_symlink_target(&sys_bin.join("child"), policy));
        // Special files and /dev must stay protected.
        assert!(guard.is_protected_nested_symlink_target(Path::new("/dev/null"), policy));
        // Protected-prefix symlink pointing into /usr must be blocked before dereferencing.
        if Path::new("/etc/localtime").exists() {
            assert!(guard.is_protected_nested_symlink_target(Path::new("/etc/localtime"), policy));
        }
    }

    #[test]
    fn non_shim_version_manager_errors_are_not_misclassified_or_rewritten() {
        for vm in [
            "mise",
            "/usr/local/bin/mise",
            "mise.exe",
            "asdf",
            "rtx",
            "pyenv",
            "rbenv",
            "nodenv",
            "goenv",
            "phpenv",
            "jenv",
            "tfenv",
            "rustup",
            "volta",
        ] {
            let reason = format!(
                "{vm} ERROR go@1.22.0 is not installed\n\
                 mise ERROR no version set\n\
                 pyenv: ruby 3.1.0 is not installed\n\
                 volta: node is not available"
            );
            assert_eq!(
                classify_cli_tool_unavailable_reason(vm, &reason),
                None,
                "version manager CLI `{vm}` must not be misclassified as UnconfiguredShim"
            );

            let err = BroomieError::CommandFailed {
                program: vm.to_string(),
                reason: reason.clone(),
            };
            assert!(
                !is_cli_tool_unavailable(&err),
                "is_cli_tool_unavailable must return false for `{vm}` command error"
            );
            let sanitized = sanitize_cli_shim_error(vm, err);
            match sanitized {
                BroomieError::CommandFailed {
                    program,
                    reason: out_reason,
                } => {
                    assert_eq!(program, vm);
                    assert_eq!(out_reason, reason);
                }
                other => panic!("unexpected error variant: {other:?}"),
            }
        }

        // Missing version-manager binary itself still classifies as MissingBinary, without shim rewrite.
        let missing_err = BroomieError::CommandFailed {
            program: "mise".to_string(),
            reason: "executable 'mise' was not found in PATH or standard toolchain directories"
                .to_string(),
        };
        assert_eq!(
            classify_cli_tool_unavailable_reason(
                "mise",
                "executable 'mise' was not found in PATH or standard toolchain directories"
            ),
            Some(CliToolUnavailableKind::MissingBinary)
        );
        assert!(is_cli_tool_unavailable(&missing_err));
        let unchanged = sanitize_cli_shim_error("mise", missing_err);
        assert!(!unchanged.to_string().contains("version-manager shim for"));
    }

    #[test]
    fn sanitize_cli_shim_error_strips_ansi_selects_shim_line_and_caps_single_line() {
        let noisy_ansi = "\x1b[33mmise WARN\x1b[0m\tdeprecated config key ignored\r\n\
                          \x1b[36mconfig notice:\x1b[0m scanning workspace\r\n\
                          \x1b[31mmise ERROR\x1b[0m \x1b]8;;https://mise.jdx.dev\x07No version is set for shim: go\x1b]8;;\x07. Run `mise use -g go@1.27.4`.\n\
                          \x1b[2mmise ERROR Version: 2026.12.4 linux-x64\x1b[0m\n\
                          \x1b[2mmise ERROR Run with --verbose for more information\x1b[0m";
        let err = BroomieError::CommandFailed {
            program: "go".to_string(),
            reason: noisy_ansi.to_string(),
        };
        assert!(is_cli_tool_unavailable(&err));

        let sanitized = sanitize_cli_shim_error("go", err);
        let msg = match sanitized {
            BroomieError::CommandFailed { reason, .. } => reason,
            other => panic!("unexpected error variant: {other:?}"),
        };
        assert!(
            msg.starts_with("version-manager shim for `go` has no configured toolchain ("),
            "unexpected sanitized prefix: {msg}"
        );
        assert!(
            msg.contains("No version is set for shim: go. Run `mise use -g go@1.27.4`."),
            "must select the shim-error line ahead of earlier warnings: {msg}"
        );
        assert!(!msg.contains('\x1b'), "must strip ANSI escapes: {msg:?}");
        assert!(!msg.contains('\n'), "must be single-line: {msg:?}");
        assert!(!msg.contains('\r'), "must strip carriage returns: {msg:?}");
        assert!(!msg.contains('\t'), "must normalize tabs: {msg:?}");
        assert!(
            !msg.contains("deprecated config key") && !msg.contains("Run with --verbose"),
            "must skip unrelated warnings and boilerplate: {msg}"
        );

        // Extremely long boilerplate-only/multi-line stderr must still sanitize to bounded single line.
        let long_tail = "x".repeat(400);
        let long_err = BroomieError::CommandFailed {
            program: "docker".to_string(),
            reason: format!(
                "\x1b[31mmise ERROR No version is set for shim: docker ({long_tail})\x1b[0m\r\n\
                 mise ERROR Run with --verbose"
            ),
        };
        let capped = match sanitize_cli_shim_error("docker", long_err) {
            BroomieError::CommandFailed { reason, .. } => reason,
            other => panic!("unexpected error variant: {other:?}"),
        };
        assert!(!capped.contains('\n') && !capped.contains('\r'));
        assert!(
            capped.ends_with("…)"),
            "expected ellipsis cap, got: {capped}"
        );
        assert!(
            capped.chars().count() <= 320,
            "sanitized message unexpectedly long: {}",
            capped.chars().count()
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_shred_fallback_fifo_nonblocking_and_top_level_readonly_shred() {
        use std::os::fd::AsFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use nix::dir::Dir;
        use nix::fcntl::OFlag;
        use nix::sys::stat::Mode;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let cache = home.join(".cache/shred_probe");
        std::fs::create_dir_all(&cache).expect("mkdir cache");

        // 1. FIFO in place of a regular file must fail immediately (O_NONBLOCK) without hanging.
        let fifo_path = cache.join("pipe.fifo");
        nix::unistd::mkfifo(&fifo_path, Mode::from_bits_truncate(0o644)).expect("mkfifo");
        let dir_fd = Dir::open(
            &cache,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .expect("open cache dir");
        let started = Instant::now();
        assert!(
            !try_make_regular_file_writable_unix(dir_fd.as_fd(), c"pipe.fifo", 0, 0),
            "FIFO must never be treated as writable regular file"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "openat on FIFO blocked for {:?}",
            started.elapsed()
        );

        // 2. Mismatched (dev, ino) must be rejected without chmodding the 0o444 target file.
        let ro_probe = cache.join("probe.bin");
        std::fs::write(&ro_probe, b"readonly-probe").expect("write probe");
        std::fs::set_permissions(&ro_probe, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 0444");
        let meta = std::fs::symlink_metadata(&ro_probe).expect("meta");
        assert!(
            !try_make_regular_file_writable_unix(
                dir_fd.as_fd(),
                c"probe.bin",
                meta.dev(),
                meta.ino().wrapping_add(1),
            ),
            "mismatched inode must fail closed"
        );
        assert_eq!(
            std::fs::symlink_metadata(&ro_probe)
                .expect("meta after")
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        // 3. Top-level DeletionMode::Shred on a 0o444 regular file succeeds cleanly.
        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();
        let item = CleanItem {
            id: "shred.ro.file".to_string(),
            cleaner_id: "test".to_string(),
            label: "Readonly File".to_string(),
            path: ro_probe.clone(),
            allowed_root: Some(cache),
            size_bytes: 14,
            file_count: 1,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let sum = guard
            .execute_clean(
                &[item],
                DeletionMode::Shred,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("top-level shred on 0o444 file must succeed");
        assert_eq!(sum.succeeded_count, 1);
        assert!(!ro_probe.exists());
    }

    #[test]
    fn find_validator_accepts_system_common_empty_trash_underscore_ids() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let trash_dir = home.join(".Trash");
        std::fs::create_dir_all(&trash_dir).expect("mkdir trash");
        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        for id in [
            "system.common:empty_trash",
            "system.common:empty_trash:custom",
            "system.common:empty_trash_macos",
            "system.common:empty_trash_linux",
        ] {
            let item = CleanItem {
                id: id.to_string(),
                cleaner_id: "system.common".to_string(),
                label: "Empty Trash".to_string(),
                path: trash_dir.clone(),
                allowed_root: None,
                size_bytes: 0,
                file_count: 0,
                category: CleanerCategory::Disk,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "find".to_string(),
                    args: vec![
                        trash_dir.to_string_lossy().into_owned(),
                        "-mindepth".to_string(),
                        "1".to_string(),
                        "-delete".to_string(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            };
            assert!(
                validate_cli_command(
                    &guard,
                    &item,
                    "find",
                    &[
                        trash_dir.to_string_lossy().into_owned(),
                        "-mindepth".to_string(),
                        "1".to_string(),
                        "-delete".to_string(),
                    ]
                )
                .is_ok(),
                "item id `{id}` must pass system.common empty_trash find validation"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn package_cache_env_fixtures_exempted_under_cache_roots_while_workspace_and_creds_blocked() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let proj = home.join("proj");
        let node_modules = proj.join("node_modules");
        let nm_env = node_modules.join("dotenv/tests/.env");
        let nm_pnpm_env = node_modules.join(".pnpm/dotenv@16/node_modules/dotenv/.env.test");
        let bun_cache = home.join(".bun/install/cache");
        let bun_env = bun_cache.join("dotenv@16/.env");
        let go_mod = home.join("go/pkg/mod");
        let go_env = go_mod.join("github.com/joho/godotenv@v1.5.1/.env");
        let cargo_reg = home.join(".cargo/registry");
        let cargo_env = cargo_reg.join("src/index/dotenvy-0.15.7/tests/.env");
        let proj_env = proj.join(".env");

        for p in [
            &nm_env,
            &nm_pnpm_env,
            &bun_env,
            &go_env,
            &cargo_env,
            &proj_env,
        ] {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir parent");
            std::fs::write(p, b"TEST=1").expect("write env");
        }
        // Make go/pkg/mod directory hierarchy readonly 0o555 + file 0o444 to verify recursive clean handles it.
        std::fs::set_permissions(&go_env, std::fs::Permissions::from_mode(0o444)).expect("chmod");
        std::fs::set_permissions(
            go_env.parent().expect("go pkg dir"),
            std::fs::Permissions::from_mode(0o555),
        )
        .expect("chmod dir");

        let paths = StandardPaths::for_home(home.clone());
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        // Direct is_protected_path (default policy) stays strict, and workspace .env / parent project clean stay blocked.
        assert!(guard.is_protected_path(&proj_env));
        assert!(guard.is_protected_path(&nm_env));

        let proj_item = CleanItem {
            id: "test:proj".to_string(),
            cleaner_id: "test".to_string(),
            label: "Workspace".to_string(),
            path: proj.clone(),
            allowed_root: None,
            size_bytes: 12,
            file_count: 1,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Caution,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        assert!(
            guard
                .execute_clean(
                    &[proj_item],
                    DeletionMode::Permanent,
                    false,
                    &inspector,
                    None,
                    &CancellationToken::new(),
                )
                .is_err(),
            "workspace containing .env must stay blocked"
        );

        // Cleaning .ssh credential hidden inside node_modules MUST stay strictly blocked.
        let evil_nm = home.join("evil_proj/node_modules");
        let ssh_inside_nm = evil_nm.join("bad_pkg/.ssh/id_rsa");
        std::fs::create_dir_all(ssh_inside_nm.parent().expect("ssh parent")).expect("mkdir ssh");
        std::fs::write(&ssh_inside_nm, b"SECRET_KEY").expect("write key");
        let evil_item = CleanItem {
            id: "test:evil_nm".to_string(),
            cleaner_id: "js.node_modules".to_string(),
            label: "Evil node_modules".to_string(),
            path: evil_nm,
            allowed_root: None,
            size_bytes: 10,
            file_count: 1,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        assert!(
            guard
                .execute_clean(
                    &[evil_item],
                    DeletionMode::Permanent,
                    false,
                    &inspector,
                    None,
                    &CancellationToken::new(),
                )
                .is_err(),
            ".ssh inside node_modules must stay protected"
        );

        // Cleaning the dependency cache roots themselves succeeds despite nested .env test fixtures & 0o555 dirs.
        let cache_items: Vec<CleanItem> = [
            ("node_modules", node_modules.clone()),
            ("bun", bun_cache.clone()),
            ("go", go_mod.clone()),
            ("cargo", cargo_reg.clone()),
        ]
        .into_iter()
        .map(|(tag, path)| CleanItem {
            id: format!("pkg.{tag}"),
            cleaner_id: format!("dev.{tag}"),
            label: tag.to_string(),
            path,
            allowed_root: None,
            size_bytes: 16,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        })
        .collect();

        let sum = guard
            .execute_clean(
                &cache_items,
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("dependency caches with nested .env fixtures must clean cleanly");
        assert_eq!(sum.succeeded_count, 4);
        assert!(!node_modules.exists());
        assert!(!bun_cache.exists());
        assert!(!go_mod.exists());
        assert!(!cargo_reg.exists());
        assert!(proj_env.exists(), "workspace .env must remain untouched");
    }

    #[test]
    fn trash_directory_not_empty_classification_matches_errno_39() {
        let err = trash::Error::Unknown {
            description: "Directory not empty (os error 39)".to_string(),
        };
        assert!(is_directory_not_empty_trash_err(&err));
        let other = trash::Error::Unknown {
            description: "Permission denied".to_string(),
        };
        assert!(!is_directory_not_empty_trash_err(&other));
    }
}
