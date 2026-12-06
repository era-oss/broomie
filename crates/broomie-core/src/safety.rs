use std::collections::HashSet;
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
    is_ephemeral_git_cache_root, is_protected_credential_component_name,
    is_protected_env_component_name,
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

const WINDOWS_PROTECTED_PREFIXES: &[&str] =
    &["c:/windows", "c:/program files", "c:/program files (x86)"];

/// Enforces protected paths, symlink containment, active-process guards, privilege checks,
/// Trash-by-default deletion, and SQLite audit logging.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    exact_protected: Vec<PathBuf>,
    prefix_protected: Vec<PathBuf>,
    win_prefix_protected: Vec<String>,
    ephemeral_cache_roots: Vec<PathBuf>,
    home_dir: PathBuf,
    home_norm_lower: String,
    canon_home_norm_lower: Option<String>,
    privilege: PrivilegeLevel,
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

        let mut win_prefix_protected: Vec<String> = WINDOWS_PROTECTED_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for var in [
            "WINDIR",
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
        ] {
            if let Some(val) = std::env::var_os(var) {
                let norm = normalize_slashes_lower(Path::new(&val));
                if !norm.is_empty() && !win_prefix_protected.contains(&norm) {
                    win_prefix_protected.push(norm);
                }
            }
        }

        let ephemeral_cache_roots = collect_ephemeral_cache_roots(paths);

        Self {
            exact_protected,
            prefix_protected,
            win_prefix_protected,
            ephemeral_cache_roots,
            home_dir: home_norm,
            home_norm_lower,
            canon_home_norm_lower,
            privilege,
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
        DescendantExemptionPolicy {
            allow_ephemeral_git: is_ephemeral_git_cache_root(root, &self.ephemeral_cache_roots),
            allow_ephemeral_env: is_ephemeral_env_build_cache_root(
                root,
                &self.ephemeral_cache_roots,
            ),
            allow_user_confirmed_project_markers: false,
        }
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
        if self.matches_protected_components(&lex, policy) || self.matches_protected_roots(&lex) {
            return true;
        }

        // Also check canonicalized path if the target exists on disk (catches e.g. /private/etc
        // or symlinked aliases into protected directories).
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_slash = normalize_slashes_lower(&canon);
            if self.matches_windows_or_case_insensitive_roots(&canon_slash)
                || self.matches_protected_components(&canon, policy)
                || self.matches_protected_roots(&canon)
            {
                return true;
            }
        }

        false
    }

    fn matches_windows_or_case_insensitive_roots(&self, slash_norm: &str) -> bool {
        for win_prefix in &self.win_prefix_protected {
            if slash_norm == win_prefix
                || slash_norm
                    .strip_prefix(win_prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }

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

        // On case-insensitive filesystems (Windows & macOS), enforce case-insensitive matching
        // for home directory (including canonicalized symlinked home aliases like `/private/var/...`)
        // and credential directories (`.ssh`, `.gnupg`, `.aws`).
        if cfg!(any(windows, target_os = "macos")) {
            let home_aliases = std::iter::once(self.home_norm_lower.as_str())
                .chain(self.canon_home_norm_lower.as_deref());
            for home_lower in home_aliases {
                if slash_norm == home_lower {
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

    fn matches_protected_components(&self, path: &Path, policy: DescendantExemptionPolicy) -> bool {
        let segments: Vec<String> = path
            .components()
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
            .collect();

        for (idx, seg) in segments.iter().enumerate() {
            if is_protected_credential_component_name(seg) {
                return true;
            }
            if seg.eq_ignore_ascii_case(".git") {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_git
                    || (!is_ephemeral_cache_git_at(&segments, idx)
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
                if !policy.allow_ephemeral_env
                    || (!is_ephemeral_build_cache_env_at(&segments, idx)
                        && !is_ephemeral_build_cache_env_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ))
                {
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

        if meta.file_type().is_symlink() {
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
                && !resolved.starts_with(root)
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
            if !resolved.starts_with(root) {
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

        let mut batch = CleanBatchAcc::new(items.len(), mode);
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
                allow_user_confirmed_project_markers: true,
            }
        } else {
            DescendantExemptionPolicy::default()
        };

        let clean_items: Vec<CleanItem> = items.iter().map(clean_item_from_basket_item).collect();
        let mut batch = CleanBatchAcc::new(clean_items.len(), mode);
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
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Ok(report);
        }

        let marker_policy = DescendantExemptionPolicy {
            allow_ephemeral_git: true,
            allow_ephemeral_env: true,
            allow_user_confirmed_project_markers: true,
        };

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

        let mut stack: Vec<(Dir, PathBuf)> = vec![(root_dir, clean_root.to_path_buf())];
        let mut seen: usize = 0;

        while let Some((mut dir, dir_path)) = stack.pop() {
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
            let names = match collect_dir_entry_names(&mut dir, &dir_path) {
                Ok(n) => n,
                Err(err) => {
                    report.hard_blocked_reason = Some(err.to_string());
                    return Ok(());
                }
            };

            for name in names {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                seen += 1;
                if seen > MAX_BASKET_INSPECT_ENTRIES {
                    report.scan_truncated = true;
                    return Ok(());
                }

                let child_name_os = OsStr::from_bytes(name.to_bytes());
                let child_path = dir_path.join(child_name_os);
                let child_name_raw = child_name_os.to_string_lossy();
                let child_name = child_name_raw.as_ref();

                if is_protected_credential_component_name(child_name)
                    || is_active_swapfile(&child_path, active_swaps)
                    || self.is_protected_path_with_policy(&child_path, marker_policy)
                {
                    let reason = if is_active_swapfile(&child_path, active_swaps) {
                        "target is or contains an active swapfile"
                    } else {
                        "hard-protected credential or system path encountered inside staged folder"
                    };
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: child_path,
                            reason: reason.to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }

                let st = match fstatat(dir.as_fd(), name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(Errno::ENOENT) => continue,
                    Err(_) => continue,
                };
                let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

                if kind == SFlag::S_IFLNK {
                    let raw_target = match readlinkat(dir.as_fd(), name.as_c_str()) {
                        Ok(t) => t,
                        Err(Errno::ENOENT) => continue,
                        Err(err) => {
                            report.hard_blocked_reason = Some(
                                SafetyError::Io {
                                    path: child_path,
                                    source: std::io::Error::from(err),
                                }
                                .to_string(),
                            );
                            return Ok(());
                        }
                    };
                    if let Err(err) = self.validate_nested_symlink_with_raw(
                        &child_path,
                        Some(PathBuf::from(raw_target)),
                        marker_policy,
                        Some(clean_root),
                        active_swaps,
                    ) {
                        report.hard_blocked_reason = Some(err.to_string());
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                } else if kind == SFlag::S_IFDIR {
                    if st.st_dev != dir_stat.st_dev {
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: child_path,
                                reason: "cross-mount filesystem boundary encountered inside staged folder"
                                    .to_string(),
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                    if let Ok(sub_dir) = Dir::openat(
                        dir.as_fd(),
                        name.as_c_str(),
                        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    ) {
                        if fstat(sub_dir.as_fd()).is_ok_and(|s| s.st_dev == dir_stat.st_dev) {
                            stack.push((sub_dir, child_path));
                        } else {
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
                    }
                } else {
                    record_basket_marker(child_name, &child_path, report);
                }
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
                if meta.file_type().is_symlink() {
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

        if meta.file_type().is_symlink() {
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
        } else if meta.file_type().is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(parent) = clean_target.parent().filter(|p| !p.as_os_str().is_empty())
                    && let Ok(parent_meta) = std::fs::symlink_metadata(parent)
                    && meta.dev() != parent_meta.dev()
                {
                    return Err(SafetyError::ProtectedPath {
                        path: target.to_path_buf(),
                        reason: "target is an active filesystem mountpoint".to_string(),
                    });
                }
            }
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
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let has_elevated_items = self.privilege == PrivilegeLevel::User
            && items.iter().any(|item| item.requires_elevation.is_some());

        if mode != DeletionMode::DryRun
            && mode != DeletionMode::Trash
            && has_elevated_items
            && let ElevationCredential::Password(pwd) = credential
        {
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

        let mut batch = CleanBatchAcc::new(items.len(), mode);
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
                if needs_path_validation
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
                        let err_msg = err.to_string();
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
                        let err_msg = err.to_string();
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

                if mode == DeletionMode::Trash {
                    let msg = "Refused elevated destructive command in Trash mode; re-run with Permanent or Shred deletion mode".to_string();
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
            let err_msg = err.to_string();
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
            let err_msg = err.to_string();
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }

        if matches!(item.method, CleanMethod::FileDelete)
            && broomie_platform::is_cloud_placeholder(&item.path)
        {
            let msg = "Cloud-only dataless placeholder skipped (0 local bytes)".to_string();
            batch.push_audit(item, mode, "Skipped", Some(msg.clone()));
            batch.push_skipped(item, msg);
            return Ok(());
        }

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
            let err_msg = err.to_string();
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
            batch.push_audit(item, mode, "DryRun", None);
            batch.push_succeeded(item, "DryRun".to_string(), item.size_bytes);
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
                        .map(|()| ("Trashed".to_string(), item.size_bytes)),
                    DeletionMode::Permanent => self
                        .safe_remove_target_with_policy(
                            &item.path,
                            item.allowed_root.as_deref(),
                            false,
                            policy,
                            active_swaps,
                        )
                        .map(|()| ("Deleted".to_string(), item.size_bytes)),
                    DeletionMode::Shred => self
                        .safe_remove_target_with_policy(
                            &item.path,
                            item.allowed_root.as_deref(),
                            true,
                            policy,
                            active_swaps,
                        )
                        .map(|()| ("Deleted".to_string(), item.size_bytes)),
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
                    Err(err) => Err(safety_to_broomie(err)),
                }
            }
            CleanMethod::CliCommand { program, args } => {
                match validate_cli_command(self, item, program, args) {
                    Ok(()) => execute_cli_command_measured(
                        program,
                        args,
                        &item.path,
                        item.size_bytes,
                        cancel,
                    )
                    .map(|freed| ("Deleted".to_string(), freed)),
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
        };

        let audit_mode_label = if matches!(item.method, CleanMethod::CloudDehydrate) {
            "cloud_dehydrate"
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
        self.validate_path_with_swaps(target, allowed_root, active_swaps)?;
        let clean_target = normalize_leaf_target(target);
        let meta = std::fs::symlink_metadata(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;
        if is_active_swapfile(&clean_target, active_swaps)
            || (meta.file_type().is_dir() && contains_active_swapfile(&clean_target, active_swaps))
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
        if meta.file_type().is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(parent) = clean_target.parent().filter(|p| !p.as_os_str().is_empty())
                    && let Ok(parent_meta) = std::fs::symlink_metadata(parent)
                    && meta.dev() != parent_meta.dev()
                {
                    return Err(SafetyError::ProtectedPath {
                        path: target.to_path_buf(),
                        reason: "target is an active filesystem mountpoint".to_string(),
                    });
                }
            }
            self.validate_dir_descendants_safe(
                &clean_target,
                policy,
                Some(&clean_target),
                active_swaps,
            )?;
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
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return Err(SafetyError::InvalidPath {
                    path: dir.to_path_buf(),
                    reason: "trash target descendant changed to non-directory during validation"
                        .to_string(),
                });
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
                if meta.file_type().is_symlink() {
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
                } else if meta.file_type().is_dir()
                    && let Err(err) = self.validate_dir_descendants_safe(
                        &child,
                        policy,
                        cleanup_root,
                        active_swaps,
                    )
                    && !is_not_found_safety_error(&err)
                {
                    return Err(err);
                }
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    fn validate_dir_descendants_safe_unix(
        &self,
        mut dir: nix::dir::Dir,
        dir_path: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        use std::ffi::OsStr;
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::Dir;
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};

        if broomie_platform::is_fd_read_only_filesystem(dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: dir_path.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_stat = fstat(dir.as_fd()).map_err(|err| SafetyError::Io {
            path: dir_path.to_path_buf(),
            source: std::io::Error::from(err),
        })?;

        for name in collect_dir_entry_names(&mut dir, dir_path)? {
            let child_name = OsStr::from_bytes(name.to_bytes());
            let child = dir_path.join(child_name);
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

            let st = match fstatat(dir.as_fd(), name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(err) => {
                    return Err(SafetyError::Io {
                        path: child,
                        source: std::io::Error::from(err),
                    });
                }
            };
            let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

            if kind == SFlag::S_IFLNK {
                let raw_target = match readlinkat(dir.as_fd(), name.as_c_str()) {
                    Ok(t) => t,
                    Err(Errno::ENOENT) => continue,
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                };
                self.validate_nested_symlink_with_raw(
                    &child,
                    Some(PathBuf::from(raw_target)),
                    policy,
                    cleanup_root,
                    active_swaps,
                )?;
            } else if kind == SFlag::S_IFDIR {
                #[allow(clippy::unnecessary_cast)]
                if (st.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                let sub_dir = match Dir::openat(
                    dir.as_fd(),
                    name.as_c_str(),
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(d) => d,
                    Err(Errno::ENOENT) => continue,
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: child.clone(),
                    source: std::io::Error::from(err),
                })?;
                #[allow(clippy::unnecessary_cast)]
                if (sub_stat.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                self.validate_dir_descendants_safe_unix(
                    sub_dir,
                    &child,
                    policy,
                    cleanup_root,
                    active_swaps,
                )?;
            }
        }
        Ok(())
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
                self.is_protected_path_with_policy(symlink_path, policy)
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
                if self.is_protected_path_with_policy(&resolved, resolved_policy) {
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
            let open_flags =
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
            let validate_dir =
                Dir::openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty()).map_err(
                    |err| SafetyError::Io {
                        path: target.to_path_buf(),
                        source: std::io::Error::from(err),
                    },
                )?;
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
            // Pre-validate every descendant before unlinking any child entry so Permanent/Shred
            // cleanups fail atomically before partial deletion just like Trash mode.
            self.validate_dir_descendants_safe_unix(
                validate_dir,
                &resolved_leaf,
                policy,
                Some(&resolved_leaf),
                active_swaps,
            )?;

            let sub_dir = Dir::openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty())
                .map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
            let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            if sub_stat.st_dev != validate_stat.st_dev || sub_stat.st_ino != validate_stat.st_ino {
                return Err(SafetyError::InvalidPath {
                    path: target.to_path_buf(),
                    reason: "target directory changed between pre-validation and removal"
                        .to_string(),
                });
            }
            self.safe_remove_dir_recursive_unix(
                sub_dir,
                &resolved_leaf,
                shred,
                policy,
                Some(&resolved_leaf),
                active_swaps,
            )?;
            return unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::RemoveDir).map_err(
                |err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                },
            );
        }

        if shred && kind == SFlag::S_IFREG {
            let fd = openat(
                parent_dir.as_fd(),
                file_name,
                OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            shred_open_file(std::fs::File::from(fd), target)?;
        }

        unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::NoRemoveDir).map_err(|err| {
            SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            }
        })
    }

    #[cfg(unix)]
    fn safe_remove_dir_recursive_unix(
        &self,
        mut dir: nix::dir::Dir,
        dir_path: &Path,
        shred: bool,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        use std::ffi::OsStr;
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::Dir;
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};
        use nix::unistd::{UnlinkatFlags, unlinkat};

        if broomie_platform::is_fd_read_only_filesystem(dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: dir_path.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_stat = fstat(dir.as_fd()).map_err(|err| SafetyError::Io {
            path: dir_path.to_path_buf(),
            source: std::io::Error::from(err),
        })?;

        for name in collect_dir_entry_names(&mut dir, dir_path)? {
            let child_name = OsStr::from_bytes(name.to_bytes());
            let child = dir_path.join(child_name);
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

            let st = match fstatat(dir.as_fd(), name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(err) => {
                    return Err(SafetyError::Io {
                        path: child,
                        source: std::io::Error::from(err),
                    });
                }
            };
            let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

            if kind == SFlag::S_IFLNK {
                // Verify the nested symlink does not resolve into a protected path, then unlink
                // the symlink itself via the open directory FD without following it.
                let raw_target = match readlinkat(dir.as_fd(), name.as_c_str()) {
                    Ok(t) => t,
                    Err(Errno::ENOENT) => continue,
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                };
                self.validate_nested_symlink_with_raw(
                    &child,
                    Some(PathBuf::from(raw_target)),
                    policy,
                    cleanup_root,
                    active_swaps,
                )?;
                match unlinkat(dir.as_fd(), name.as_c_str(), UnlinkatFlags::NoRemoveDir) {
                    Ok(()) | Err(Errno::ENOENT) => {}
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                }
            } else if kind == SFlag::S_IFDIR {
                #[allow(clippy::unnecessary_cast)]
                if (st.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason:
                            "cross-mount filesystem boundary encountered during recursive removal"
                                .to_string(),
                    });
                }
                let sub_dir = match Dir::openat(
                    dir.as_fd(),
                    name.as_c_str(),
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(d) => d,
                    Err(Errno::ENOENT) => continue,
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: child.clone(),
                    source: std::io::Error::from(err),
                })?;
                #[allow(clippy::unnecessary_cast)]
                if (sub_stat.st_dev as u64) != (dir_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason:
                            "cross-mount filesystem boundary encountered during recursive removal"
                                .to_string(),
                    });
                }
                self.safe_remove_dir_recursive_unix(
                    sub_dir,
                    &child,
                    shred,
                    policy,
                    cleanup_root,
                    active_swaps,
                )?;
                match unlinkat(dir.as_fd(), name.as_c_str(), UnlinkatFlags::RemoveDir) {
                    Ok(()) | Err(Errno::ENOENT) => {}
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                }
            } else {
                if shred && kind == SFlag::S_IFREG {
                    let fd = match openat(
                        dir.as_fd(),
                        name.as_c_str(),
                        OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(Errno::ENOENT) => continue,
                        Err(err) => {
                            return Err(SafetyError::Io {
                                path: child,
                                source: std::io::Error::from(err),
                            });
                        }
                    };
                    shred_open_file(std::fs::File::from(fd), &child)?;
                }
                match unlinkat(dir.as_fd(), name.as_c_str(), UnlinkatFlags::NoRemoveDir) {
                    Ok(()) | Err(Errno::ENOENT) => {}
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source: std::io::Error::from(err),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    #[cfg(not(unix))]
    fn safe_remove_target_fallback_with_policy(
        &self,
        target: &Path,
        _allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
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

        if meta.file_type().is_symlink() {
            return remove_symlink(&clean_target).map_err(|source| SafetyError::Io {
                path: target.to_path_buf(),
                source,
            });
        }

        if meta.file_type().is_dir() {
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

        if shred && meta.file_type().is_file() {
            shred_regular_file(&clean_target)?;
        }
        std::fs::remove_file(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })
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
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(SafetyError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "directory target changed to non-directory during recursive removal"
                    .to_string(),
            });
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

            if meta.file_type().is_symlink() {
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
                if let Err(err) = self.safe_remove_dir_recursive_fallback(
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
                    && let Err(err) = shred_regular_file(&child)
                {
                    if is_not_found_safety_error(&err) {
                        continue;
                    }
                    return Err(err);
                }
                if let Err(source) = std::fs::remove_file(&child)
                    && !is_not_found_io_err(&source)
                {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            }
        }

        if let Err(source) = std::fs::remove_dir(dir)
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
        if matches!(plan.tool, ElevationTool::Sudo | ElevationTool::Pkexec)
            && (plan.args.first().map(String::as_str) != Some(target_prog)
                || plan.args.get(1..) != Some(target_args))
        {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan outer command does not match target command".to_string(),
            });
        }

        let prog_stem = target_prog
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(target_prog)
            .to_ascii_lowercase();
        let is_shell = matches!(
            prog_stem.as_str(),
            "sh" | "bash" | "zsh" | "dash" | "fish" | "cmd" | "cmd.exe"
        );
        let is_destructive_file_cmd =
            matches!(prog_stem.as_str(), "rm" | "rmdir" | "unlink" | "shred");

        let check_non_item_path_arg = |arg: &str| -> Result<(), SafetyError> {
            let arg_path = Path::new(arg);
            if arg_path != item.path && self.is_protected_path(arg_path) {
                return Err(SafetyError::ProtectedPath {
                    path: arg_path.to_path_buf(),
                    reason: "elevation plan references protected path".to_string(),
                });
            }
            Ok(())
        };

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
                if is_shell || matches!(prog_stem.as_str(), "powershell" | "pwsh") {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "elevation FileDelete cannot execute arbitrary shell interpreter"
                            .to_string(),
                    });
                }
                check_bound_path_args(target_args, true)?;
            }
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. } => {
                check_bound_path_args(target_args, false)?;
            }
            CleanMethod::CloudDehydrate => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "cloud dehydration does not execute elevated plans".to_string(),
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
                if is_destructive_file_cmd {
                    check_bound_path_args(target_args, true)?;
                } else if prog_stem == "find" {
                    let leading_paths: Vec<String> = target_args
                        .iter()
                        .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
                        .cloned()
                        .collect();
                    check_bound_path_args(&leading_paths, true)?;
                } else {
                    for arg in target_args {
                        let looks_like_path = arg.starts_with('/')
                            || arg.starts_with("\\\\")
                            || (arg.len() >= 3
                                && arg.as_bytes()[0].is_ascii_alphabetic()
                                && arg.as_bytes()[1] == b':');
                        if looks_like_path {
                            check_non_item_path_arg(arg)?;
                        }
                    }
                }
            }
        }

        Ok(())
    }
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
        if std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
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

fn is_not_found_io_err(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound
}

fn is_not_found_safety_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Io { source, .. } if is_not_found_io_err(source))
}

fn safety_to_broomie(err: SafetyError) -> BroomieError {
    match err {
        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. } => {
            BroomieError::SafetyViolation(err)
        }
        other => BroomieError::Other(other.to_string()),
    }
}

fn validate_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> Result<(), BroomieError> {
    let bin_name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let is_git = bin_name.eq_ignore_ascii_case("git") || bin_name.eq_ignore_ascii_case("git.exe");
    if !is_git {
        return Ok(());
    }

    if args.iter().any(|a| has_forbidden_git_override_flag(a)) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "forbidden git override flag in CLI command".to_string(),
        }));
    }

    let Some(wt_idx) = args.iter().position(|a| a == "worktree") else {
        return validate_git_optimize_args(guard, None, args);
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
    let repo_raw = repo_arg.ok_or_else(|| {
        BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "git worktree cleanup requires explicit `-C <repo_root>` argument".to_string(),
        })
    })?;
    let repo_path = Path::new(repo_raw);
    if !repo_path.is_absolute()
        || repo_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || guard.is_protected_path(repo_path)
    {
        return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
            path: repo_path.to_path_buf(),
            reason: "invalid or protected repository root for git worktree cleanup".to_string(),
        }));
    }

    let subcmd = args.get(wt_idx + 1).map(String::as_str);
    match subcmd {
        Some("prune") => Ok(()),
        Some("remove") => {
            let target_raw = args[wt_idx + 2..]
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .ok_or_else(|| {
                    BroomieError::SafetyViolation(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "git worktree remove requires a target worktree path".to_string(),
                    })
                })?;
            let wt_path = Path::new(target_raw);
            if !wt_path.is_absolute()
                || wt_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(wt_path)
            {
                return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "target worktree path is invalid or protected".to_string(),
                }));
            }

            let repo_canon = canonicalize_or_lexical(repo_path);
            let wt_canon = canonicalize_or_lexical(wt_path);
            if wt_canon == repo_canon || repo_canon.starts_with(&wt_canon) {
                return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "refusing to remove the primary git repository worktree".to_string(),
                }));
            }
            Ok(())
        }
        _ => Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "unsupported git worktree subcommand".to_string(),
        })),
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
    if !repo_path.join(".git").is_dir() {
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
    let file = opts.open(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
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
fn collect_dir_entry_names(
    dir: &mut nix::dir::Dir,
    dir_path: &Path,
) -> Result<Vec<std::ffi::CString>, SafetyError> {
    let mut names = Vec::new();
    for entry_res in dir.iter() {
        let entry = entry_res.map_err(|err| SafetyError::Io {
            path: dir_path.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(entry.file_name().to_owned());
    }
    Ok(names)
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
            if g.is_protected_path_with_policy(&current, hop_policy) {
                return Err(SafetyError::ProtectedPath {
                    path: current,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
        }
        if pending_raw_target.is_none()
            && let Ok(canon) = std::fs::canonicalize(&current)
        {
            return Ok(SymlinkChainOutcome::Resolved(canon));
        }
        let visit_key = canonicalize_with_existing_prefix(&current);
        if let Some(g) = guard {
            let hop_policy = if hop == 0
                || (policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&visit_key, root)))
            {
                policy
            } else {
                DescendantExemptionPolicy::default()
            };
            if g.is_protected_path_with_policy(&visit_key, hop_policy) {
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
                Ok(meta) if meta.file_type().is_symlink() => {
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
        current = canonicalize_with_existing_prefix(&combined);
    }

    Err(SafetyError::InvalidPath {
        path: symlink_path.to_path_buf(),
        reason: format!("too many levels of symbolic links (>{MAX_SYMLINK_HOPS})"),
    })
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

    // Resolve existing prefix components left-to-right before collapsing `..` so `symlink/..`
    // cannot be bypassed via premature lexical normalization.
    let mut out = PathBuf::new();
    let mut hit_missing = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !hit_missing {
                    let parent_candidate = if out.as_os_str().is_empty() {
                        PathBuf::from("..")
                    } else {
                        out.join("..")
                    };
                    if let Ok(canon) = std::fs::canonicalize(&parent_candidate) {
                        out = canon;
                        continue;
                    }
                    hit_missing = true;
                }
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                if !hit_missing {
                    if let Ok(canon) = std::fs::canonicalize(&out) {
                        out = canon;
                    } else {
                        hit_missing = true;
                    }
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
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

fn path_stays_inside_root(candidate: &Path, root: &Path) -> bool {
    let norm_root = canonicalize_or_lexical(root);
    let norm_cand = canonicalize_or_lexical(candidate);
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        let cand_slash = normalize_slashes_lower(&norm_cand);
        path_starts_with_ci(&cand_slash, &norm_root)
    } else {
        norm_cand.starts_with(&norm_root)
    }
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

fn normalize_slashes_lower(path: &Path) -> String {
    let raw_owned = path.to_string_lossy().replace('\\', "/");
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
            other => parts.push(other),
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

struct CleanBatchAcc {
    session_id: String,
    mode: DeletionMode,
    freed_bytes: u64,
    succeeded_count: usize,
    failed_count: usize,
    skipped_count: usize,
    outcomes: Vec<CleanItemOutcome>,
    pending_audits: Vec<AuditRecord>,
}

impl CleanBatchAcc {
    fn new(capacity: usize, mode: DeletionMode) -> Self {
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("clean-{}-{seq}", Utc::now().timestamp_millis());
        Self {
            session_id,
            mode,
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
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        let item = CleanItem {
            id: "dev.missing_cli".to_string(),
            cleaner_id: "dev.docker".to_string(),
            label: "Docker Prune".to_string(),
            path: PathBuf::from("/var/lib/docker"),
            allowed_root: None,
            size_bytes: 4096,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "broomie-definitely-nonexistent-cli-tool".to_string(),
                args: vec!["prune".to_string()],
            },
            selected_by_default: false,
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
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("batch captures failed cli outcome");
        assert_eq!(summary.failed_count, 1);
        assert_eq!(summary.outcomes[0].outcome, "Failed");
        let err = summary.outcomes[0].error.as_deref().unwrap_or("");
        assert!(
            err.contains("was not found in PATH"),
            "expected explicit missing executable message, got: {err}"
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
        std::fs::write(&dead_blob, vec![1u8; 300]).expect("write dead");
        std::fs::write(&keep_blob, vec![2u8; 100]).expect("write keep");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let inspector = MockProcessBackend::default();

        let item = CleanItem {
            id: "dev.uv_prune".to_string(),
            cleaner_id: "dev.python".to_string(),
            label: "uv Cache Prune".to_string(),
            path: cache_dir.clone(),
            allowed_root: None,
            size_bytes: 400,
            file_count: 2,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), format!("rm -f '{}'", dead_blob.display())],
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
        assert_eq!(summary.freed_bytes, 300);
        assert_eq!(summary.outcomes[0].size_bytes, 300);
        assert!(!dead_blob.exists());
        assert!(keep_blob.exists());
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
}
