use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use broomie_platform::ProcessInfo;
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use jwalk::WalkDir;
use tokio::runtime::RuntimeFlavor;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::traits::{CleanerProgress, ScanContext};

pub(crate) const MIN_TEMP_ENTRY_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Creates a serial `jwalk::WalkDir` (safe inside `rayon::into_par_iter()` without deadlocking).
pub(crate) fn serial_walk_dir(path: &Path) -> WalkDir {
    WalkDir::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
}

/// Returns `true` if `path` exists as a non-symlink directory.
pub(crate) fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
}

/// Returns `true` if `path` is a non-symlink file/directory strictly older than `min_age`
/// (fail-closed: returns `false` if mtime is unavailable, in the future, or bounded walk hits cap).
pub(crate) fn is_temp_entry_aged_at_least(
    path: &Path,
    meta: &std::fs::Metadata,
    min_age: Duration,
) -> bool {
    if meta.file_type().is_symlink() {
        return false;
    }
    let now = SystemTime::now();
    let Ok(root_mtime) = meta.modified() else {
        return false;
    };
    let Ok(root_age) = now.duration_since(root_mtime) else {
        return false;
    };
    if root_age < min_age {
        return false;
    }
    if !meta.is_dir() {
        return true;
    }

    let mut visited = 0usize;
    for entry_res in serial_walk_dir(path).max_depth(4) {
        visited += 1;
        if visited > 512 {
            return false;
        }
        let Ok(entry) = entry_res else {
            return false;
        };
        if entry.depth() > 3 || entry.file_type().is_symlink() {
            return false;
        }
        if entry.depth() == 0 {
            continue;
        }
        let Ok(emeta) = entry.metadata() else {
            return false;
        };
        let Ok(mtime) = emeta.modified() else {
            return false;
        };
        let Ok(age) = now.duration_since(mtime) else {
            return false;
        };
        if age < min_age {
            return false;
        }
    }
    true
}

/// Measures total apparent bytes and file count for `path` without following symlinks.
pub fn measure_path(path: &Path, cancel: &CancellationToken) -> Result<(u64, u64), CleanerError> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok((0, 0));
    };

    if meta.file_type().is_symlink() {
        return Ok((0, 0));
    }

    if !meta.is_dir() {
        return Ok((meta.len(), 1));
    }

    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;

    for entry_res in serial_walk_dir(path) {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err.is_busy() {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "jwalk busy timeout during directory measurement"
                    );
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        err.to_string(),
                    )));
                }
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "skipping unreadable entry during measure_path"
                );
                continue;
            }
        };
        let ft = entry.file_type();
        if ft.is_file() || ft.is_symlink() {
            file_count += 1;
            if let Ok(m) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(m.len());
            }
        }
    }

    Ok((total_bytes, file_count))
}

/// Hardlink-aware size measurement summary: `(apparent_bytes, dedup_bytes, unique_file_count)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HardlinkPathStats {
    pub apparent_bytes: u64,
    pub dedup_bytes: u64,
    pub file_count: u64,
}

/// Measures `(apparent_bytes, dedup_bytes, unique_file_count)` in a single traversal,
/// deduplicating hardlinked regular files by `(st_dev, st_ino)` on Unix.
pub(crate) fn measure_path_hardlink_stats(
    path: &Path,
    cancel: &CancellationToken,
) -> Result<HardlinkPathStats, CleanerError> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(HardlinkPathStats::default());
    };

    if meta.file_type().is_symlink() {
        return Ok(HardlinkPathStats::default());
    }

    if !meta.is_dir() {
        let len = meta.len();
        return Ok(HardlinkPathStats {
            apparent_bytes: len,
            dedup_bytes: len,
            file_count: 1,
        });
    }

    let mut stats = HardlinkPathStats::default();
    #[cfg(unix)]
    let mut seen_inodes: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();

    for entry_res in serial_walk_dir(path) {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err.is_busy() {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "jwalk busy timeout during hardlink-aware directory measurement"
                    );
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        err.to_string(),
                    )));
                }
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "skipping unreadable entry during measure_path_dedup_inodes"
                );
                continue;
            }
        };
        let ft = entry.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            let Ok(m) = entry.metadata() else {
                continue;
            };
            let len = m.len();
            stats.apparent_bytes = stats.apparent_bytes.saturating_add(len);

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if m.nlink() > 1 && !seen_inodes.insert((m.dev(), m.ino())) {
                    continue;
                }
            }

            stats.file_count += 1;
            stats.dedup_bytes = stats.dedup_bytes.saturating_add(len);
        }
    }

    Ok(stats)
}

/// Measures `(deduplicated_bytes, unique_file_count)` for `path`, deduplicating Unix hardlinks
/// by `(st_dev, st_ino)` so content-addressable stores (`pnpm`, `uv`, Nix) are not over-counted.
///
/// Symlinks are never followed. On non-Unix platforms this falls back to [`measure_path`].
pub fn measure_path_dedup_inodes(
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    #[cfg(unix)]
    {
        let stats = measure_path_hardlink_stats(path, cancel)?;
        Ok((stats.dedup_bytes, stats.file_count))
    }
    #[cfg(not(unix))]
    {
        measure_path(path, cancel)
    }
}

fn is_allowed_step_non_symlink(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    if meta.file_type().is_symlink() && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc")) {
        return true;
    }
    !meta.file_type().is_symlink()
}

fn path_has_no_symlinks(path: &Path) -> bool {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            Component::ParentDir => {
                acc.push("..");
                if !is_allowed_step_non_symlink(&acc) {
                    return false;
                }
            }
            Component::Normal(seg) => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
                acc.push(seg);
                if !is_allowed_step_non_symlink(&acc) {
                    return false;
                }
            }
        }
    }
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink())
}

/// Expands an already-template-expanded path that may contain glob wildcards (`*`, `?`, `[...]`).
pub fn expand_glob_path(expanded: &Path) -> Result<Vec<PathBuf>, CleanerError> {
    expand_glob_path_with_cancel(expanded, &CancellationToken::new())
}

/// Expands an already-template-expanded path that may contain glob wildcards (`*`, `?`, `[...]`),
/// aborting early if `cancel` is triggered.
pub fn expand_glob_path_with_cancel(
    expanded: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let text = expanded.to_string_lossy();
    let glob_check_text = strip_windows_verbatim_prefix(&text);
    if !has_glob_meta(glob_check_text) {
        return if path_has_no_symlinks(expanded) {
            Ok(vec![expanded.to_path_buf()])
        } else {
            Ok(Vec::new())
        };
    }

    if glob_check_text.contains("**") {
        return expand_recursive_glob(expanded, cancel);
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    for comp in expanded.components() {
        match comp {
            Component::Prefix(prefix) => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(prefix.as_os_str()));
                } else {
                    for r in &mut roots {
                        r.push(prefix.as_os_str());
                    }
                }
            }
            Component::RootDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(Component::RootDir.as_os_str()));
                } else {
                    for r in &mut roots {
                        r.push(Component::RootDir.as_os_str());
                    }
                }
            }
            Component::CurDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from("."));
                }
            }
            Component::ParentDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(".."));
                } else {
                    for r in &mut roots {
                        r.push("..");
                    }
                }
            }
            Component::Normal(seg) => {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if roots.is_empty() {
                    roots.push(PathBuf::from("."));
                }
                let seg_str = seg.to_string_lossy();
                if has_glob_meta(&seg_str) {
                    let matcher = Glob::new(&seg_str)?.compile_matcher();
                    let mut next_roots = Vec::new();
                    for root in roots {
                        if !is_allowed_step_non_symlink(&root) {
                            continue;
                        }
                        let Ok(entries) = std::fs::read_dir(&root) else {
                            continue;
                        };
                        for entry in entries.flatten() {
                            let entry_path = entry.path();
                            if !std::fs::symlink_metadata(&entry_path)
                                .is_ok_and(|m| !m.file_type().is_symlink())
                            {
                                continue;
                            }
                            let name = entry.file_name();
                            if matcher.is_match(name.to_string_lossy().as_ref()) {
                                next_roots.push(entry_path);
                            }
                        }
                    }
                    roots = next_roots;
                } else {
                    let mut next_roots = Vec::new();
                    for root in roots {
                        let candidate = root.join(seg);
                        if is_allowed_step_non_symlink(&candidate) {
                            next_roots.push(candidate);
                        }
                    }
                    roots = next_roots;
                }
                if roots.is_empty() {
                    return Ok(Vec::new());
                }
            }
        }
    }

    let unique: BTreeSet<PathBuf> = roots
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink()))
        .collect();
    Ok(unique.into_iter().collect())
}

fn expand_recursive_glob(
    expanded: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    let mut prefix = PathBuf::new();
    for comp in expanded.components() {
        match comp {
            Component::Normal(seg) if has_glob_meta(&seg.to_string_lossy()) => break,
            other => prefix.push(other.as_os_str()),
        }
    }
    if prefix.as_os_str().is_empty() {
        prefix.push(".");
    }
    if !path_has_no_symlinks(&prefix) || !std::fs::metadata(&prefix).is_ok_and(|m| m.is_dir()) {
        return Ok(Vec::new());
    }

    let normalized = expanded.to_string_lossy().replace('\\', "/");
    let matcher = Glob::new(&normalized)?.compile_matcher();
    let mut results = BTreeSet::new();

    for entry_res in serial_walk_dir(&prefix) {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err.is_busy() {
                    tracing::warn!(
                        path = %prefix.display(),
                        error = %err,
                        "jwalk busy timeout during recursive glob expansion"
                    );
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        err.to_string(),
                    )));
                }
                tracing::debug!(
                    path = %prefix.display(),
                    error = %err,
                    "skipping unreadable entry during recursive glob expansion"
                );
                continue;
            }
        };
        if entry.file_type().is_symlink() {
            continue;
        }
        let p = entry.path();
        let p_norm = p.to_string_lossy().replace('\\', "/");
        if matcher.is_match(p_norm.as_str()) {
            results.insert(p);
        }
    }

    Ok(results.into_iter().collect())
}

fn strip_windows_verbatim_prefix(s: &str) -> &str {
    s.strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\\.\"))
        .unwrap_or(s)
}

pub fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Checks whether `program` exists as an executable in `PATH`.
pub fn is_program_in_path(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(program);
        if is_executable_file(&full) {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in [".exe", ".cmd", ".bat"] {
                if dir.join(format!("{program}{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Returns `true` if `path` falls inside a high-risk protected path that cleaners must never
/// target (Yarn Berry, Jupyter runtime, Homebrew api/bootsnap, AI session/memory/plugin state,
/// browser MV3 Extension Settings / Service Worker ScriptCache & Database, or EDR/MDM caches).
pub fn is_protected_cleaner_target(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }

    const PROTECTED_CHAINS: &[&[&str]] = &[
        &[".yarn", "berry"],
        &[".jupyter", "runtime"],
        &["homebrew", "api"],
        &["homebrew", "bootsnap"],
        &[".claude", "projects"],
        &[".claude", "plans"],
        &[".claude", "tasks"],
        &[".claude", "plugins"],
        &[".claude", "skills"],
        &[".claude", "commands"],
        &[".claude", "agents"],
        &[".claude", "hooks"],
        &[".codex", "auth.json"],
        &[".codex", "config.toml"],
        &[".codex", "sessions"],
        &[".codex", "sqlite"],
        &[".codex", "memories"],
        &[".codex", "skills"],
        &["devin", "cli"],
        &[".gemini", "oauth_creds.json"],
        &[".gemini", "google_accounts.json"],
        &[".gemini", "config", "mcp_config.json"],
        &[".gemini", "antigravity", "brain"],
        &[".gemini", "antigravity-cli"],
        &["opencode", "auth.json"],
        &["amp", "secrets.json"],
        &["goose", "secrets.yaml"],
        &[".factory", "auth.json"],
        &[".pi", "agent", "auth.json"],
        &[".augment", "session.json"],
        &[".qwen", "oauth_creds.json"],
        &[".openclaw", "credentials"],
        &[".openclaw", "workspace"],
        &[".copilot", "mcp-secrets"],
        &[".copilot", "mcp-oauth-config"],
        &[".continue", "config.yaml"],
        &["service worker", "scriptcache"],
        &["service worker", "database"],
    ];

    if PROTECTED_CHAINS
        .iter()
        .any(|chain| has_segment_chain(&segs, chain))
    {
        return true;
    }

    for seg in &segs {
        if *seg == ".claude.json"
            || *seg == ".credentials.json"
            || *seg == ".mcp-auth"
            || *seg == "claude.md"
            || *seg == "agents.md"
            || *seg == "gemini.md"
            || *seg == "threads-db.0.mdb"
            || *seg == "extension settings"
            || seg.contains("extension settings")
            || seg.contains("dev.orbstack")
            || *seg == "com.apple.e5rt.e5bundlecache"
            || *seg == "crowdstrike"
            || *seg == "sentinelone"
            || *seg == "jamf"
            || *seg == "eset"
            || *seg == "globalprotect"
            || *seg == "cisco"
            || seg.starts_with("com.crowdstrike.")
            || seg.starts_with("com.sentinelone.")
            || seg.starts_with("com.jamf.")
            || seg.starts_with("com.eset.")
            || seg.starts_with("com.paloaltonetworks.")
            || seg.starts_with("com.cisco.")
        {
            return true;
        }
    }

    false
}

fn has_segment_chain(segs: &[&str], chain: &[&str]) -> bool {
    if chain.is_empty() || segs.len() < chain.len() {
        return false;
    }
    segs.windows(chain.len()).any(|w| w == chain)
}

const MAX_EXCLUDE_CACHE_ENTRIES: usize = 64;

struct PlainExclude {
    raw_path: PathBuf,
    cmp_norm: String,
}

struct CompiledExcludes {
    all_globs: GlobSet,
    has_all_globs: bool,
    segment_globs: GlobSet,
    has_segment_globs: bool,
    plain: Vec<PlainExclude>,
}

impl CompiledExcludes {
    fn compile(excludes: &[String]) -> Self {
        let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"));
        let mut all_builder = GlobSetBuilder::new();
        let mut has_all_globs = false;
        let mut seg_builder = GlobSetBuilder::new();
        let mut has_segment_globs = false;
        let mut plain = Vec::new();

        for raw in excludes {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            let pat_norm = pat.replace('\\', "/");
            if has_glob_meta(&pat_norm) {
                if let Ok(glob) = GlobBuilder::new(&pat_norm)
                    .case_insensitive(case_insensitive)
                    .build()
                {
                    all_builder.add(glob.clone());
                    has_all_globs = true;
                    if !pat_norm.contains('/') {
                        seg_builder.add(glob);
                        has_segment_globs = true;
                    }
                }
            } else {
                let cmp_norm = if case_insensitive {
                    pat_norm.to_ascii_lowercase()
                } else {
                    pat_norm
                };
                plain.push(PlainExclude {
                    raw_path: PathBuf::from(pat),
                    cmp_norm,
                });
            }
        }

        let all_globs = if has_all_globs {
            all_builder.build().unwrap_or_else(|_| GlobSet::empty())
        } else {
            GlobSet::empty()
        };
        let segment_globs = if has_segment_globs {
            seg_builder.build().unwrap_or_else(|_| GlobSet::empty())
        } else {
            GlobSet::empty()
        };

        Self {
            all_globs,
            has_all_globs,
            segment_globs,
            has_segment_globs,
            plain,
        }
    }
}

static EXCLUDE_CACHE: OnceLock<Mutex<HashMap<Vec<String>, Arc<CompiledExcludes>>>> =
    OnceLock::new();

fn compiled_excludes_for(excludes: &[String]) -> Arc<CompiledExcludes> {
    let cache = EXCLUDE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(excludes)
        .cloned()
    {
        return hit;
    }

    let compiled = Arc::new(CompiledExcludes::compile(excludes));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_EXCLUDE_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(excludes.to_vec(), Arc::clone(&compiled));
    compiled
}

/// Returns `true` if `path` matches any user-configured exclude pattern or path prefix.
pub fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let compiled = compiled_excludes_for(excludes);
    if !compiled.has_all_globs && !compiled.has_segment_globs && compiled.plain.is_empty() {
        return false;
    }

    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"));
    let path_lossy = path.to_string_lossy();
    let path_norm: Cow<'_, str> = if path_lossy.contains('\\') {
        Cow::Owned(path_lossy.replace('\\', "/"))
    } else {
        Cow::Borrowed(path_lossy.as_ref())
    };

    if compiled.has_all_globs {
        if compiled.all_globs.is_match(path_norm.as_ref()) {
            return true;
        }
        if let Some(name) = path.file_name()
            && compiled.all_globs.is_match(name.to_string_lossy().as_ref())
        {
            return true;
        }
    }

    if compiled.has_segment_globs
        && path.components().any(|c| {
            matches!(
                c,
                Component::Normal(seg) if compiled.segment_globs.is_match(seg.to_string_lossy().as_ref())
            )
        })
    {
        return true;
    }

    if !compiled.plain.is_empty() {
        let path_cmp: Cow<'_, str> = if case_insensitive {
            Cow::Owned(path_norm.to_ascii_lowercase())
        } else {
            Cow::Borrowed(path_norm.as_ref())
        };
        for ex in &compiled.plain {
            if path == ex.raw_path
                || path.starts_with(&ex.raw_path)
                || path_cmp.contains(ex.cmp_norm.as_str())
            {
                return true;
            }
        }
    }

    false
}

/// Returns PIDs of running processes matching any name in `process_names`.
pub fn matching_process_pids(processes: &[ProcessInfo], process_names: &[String]) -> Vec<u32> {
    if process_names.is_empty() {
        return Vec::new();
    }

    let targets: Vec<String> = process_names
        .iter()
        .map(|n| normalize_proc_token(n))
        .filter(|n| !n.is_empty())
        .collect();

    let mut pids = Vec::new();
    for proc_info in processes {
        if proc_matches_any(proc_info, &targets) {
            pids.push(proc_info.pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn proc_matches_any(proc_info: &ProcessInfo, targets: &[String]) -> bool {
    let name_norm = normalize_proc_token(&proc_info.name);
    if targets.iter().any(|t| t == &name_norm) {
        return true;
    }

    if let Some(exe_name) = proc_info
        .exe
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| normalize_proc_token(&n.to_string_lossy()))
        && targets.iter().any(|t| t == &exe_name)
    {
        return true;
    }

    if let Some(cmd0) = proc_info.cmd.first() {
        let cmd_base = Path::new(cmd0)
            .file_name()
            .map(|n| normalize_proc_token(&n.to_string_lossy()))
            .unwrap_or_else(|| normalize_proc_token(cmd0));
        if targets.iter().any(|t| t == &cmd_base) {
            return true;
        }
    }

    false
}

pub fn normalize_proc_token(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Sends an incremental progress update if a channel sender was provided.
pub fn emit_progress(ctx: &ScanContext<'_>, module_id: &str, scanned_files: u64, found_bytes: u64) {
    if let Some(tx) = &ctx.progress_tx
        && tx
            .send(CleanerProgress {
                module_id: module_id.to_string(),
                scanned_files,
                found_bytes,
            })
            .is_err()
    {
        tracing::trace!(module_id, "progress receiver dropped");
    }
}

/// Lists running processes without starving Tokio worker threads on multi-threaded runtimes.
pub(crate) fn list_processes_blocking_safe(
    inspector: &dyn broomie_platform::ProcessInspector,
) -> Result<Vec<ProcessInfo>, CleanerError> {
    let is_multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread);
    if is_multi_thread {
        Ok(tokio::task::block_in_place(|| inspector.list_processes())?)
    } else {
        Ok(inspector.list_processes()?)
    }
}

/// Runs a blocking scan closure on Tokio's blocking pool (`spawn_blocking`).
pub(crate) async fn run_blocking_scan<F, T>(f: F) -> Result<T, CleanerError>
where
    F: FnOnce() -> Result<T, CleanerError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| CleanerError::Io(std::io::Error::other(err.to_string())))?
}

/// Builds a deterministic, collision-resistant item ID from cleaner ID and target path.
pub fn make_item_id(cleaner_id: &str, suffix: &str) -> String {
    let mut needs_hash = false;
    let sanitized: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                needs_hash = true;
                '_'
            }
        })
        .collect();
    if needs_hash {
        let hash = fnv1a_64(suffix.as_bytes());
        format!("{cleaner_id}:{sanitized}_{hash:016x}")
    } else {
        format!("{cleaner_id}:{sanitized}")
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn expand_glob_supports_wildcards_and_recursive_globs() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        std::fs::create_dir_all(root.join("profiles/p1/cache2")).expect("mkdir");
        std::fs::create_dir_all(root.join("profiles/p2/cache2")).expect("mkdir");
        std::fs::create_dir_all(root.join("deep/a/b/cache")).expect("mkdir");

        let single = expand_glob_path(&root.join("profiles/*/cache2")).expect("single glob");
        assert_eq!(single.len(), 2);

        let rec = expand_glob_path(&root.join("deep/**/cache")).expect("recursive glob");
        assert_eq!(rec, vec![root.join("deep/a/b/cache")]);

        let missing = expand_glob_path(&root.join("nonexistent/*/cache")).expect("missing glob");
        assert!(missing.is_empty());
    }

    #[test]
    fn is_excluded_matches_prefix_substring_and_glob() {
        let excludes = vec![
            "/tmp/skip-me".to_string(),
            "*.bak".to_string(),
            "secret-proj".to_string(),
        ];
        assert!(is_excluded(Path::new("/tmp/skip-me/sub"), &excludes));
        assert!(is_excluded(Path::new("/var/data/file.bak"), &excludes));
        assert!(is_excluded(
            Path::new("/home/u/secret-proj/target"),
            &excludes
        ));
        assert!(!is_excluded(
            Path::new("/home/u/normal-proj/target"),
            &excludes
        ));
        assert!(is_excluded(
            Path::new("/home/u/secret-proj/target"),
            &["secret-*".to_string()]
        ));
        assert!(!is_excluded(Path::new("/home/u/anything"), &[]));
        // Repeated calls with same and updated exclude lists hit and refresh cache cleanly.
        assert!(is_excluded(Path::new("/var/data/file.bak"), &excludes));
        assert!(!is_excluded(
            Path::new("/var/data/file.bak"),
            &["*.tmp".to_string()]
        ));
    }

    #[test]
    fn make_item_id_avoids_collisions_while_preserving_plain_ids() {
        assert_eq!(
            make_item_id("dev.docker", "docker_system_prune"),
            "dev.docker:docker_system_prune"
        );
        let id_space = make_item_id("dev.projects", "/home/u/my app/target");
        let id_under = make_item_id("dev.projects", "/home/u/my_app/target");
        let id_uni1 = make_item_id("dev.projects", "/home/u/dự_án/target");
        let id_uni2 = make_item_id("dev.projects", "/home/u/dữ_án/target");
        assert_ne!(id_space, id_under);
        assert_ne!(id_uni1, id_uni2);
    }

    #[test]
    fn expand_glob_respects_cancellation() {
        let tmp = TempDir::new().expect("tempdir");
        let cancel = CancellationToken::new();
        cancel.cancel();
        let res = expand_glob_path_with_cancel(&tmp.path().join("**/*"), &cancel);
        assert!(matches!(res, Err(CleanerError::Cancelled)));
    }
}
