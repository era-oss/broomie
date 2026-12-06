use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

pub use broomie_platform::is_container_or_vm_storage_path;
use broomie_platform::{
    ProcessInfo, StandardPaths, collect_mount_points_under, is_read_only_filesystem,
};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use jwalk::WalkDir;
use tokio::runtime::RuntimeFlavor;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::traits::{CleanerProgress, ScanContext};

pub(crate) const MIN_TEMP_ENTRY_AGE: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const VAR_TMP_MIN_ENTRY_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Returns the effective Unix UID of the current process.
#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Option<u32> {
    Some(nix::unistd::geteuid().as_raw())
}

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

/// Checks whether `program` exists as an executable in `PATH` or standard toolchain directories.
pub fn is_program_in_path(program: &str) -> bool {
    broomie_platform::find_executable_in_enriched_path(program).is_some()
}

/// Returns `true` if `path` falls inside a high-risk protected path that cleaners must never
/// target (Yarn Berry, Jupyter runtime, Homebrew api/bootsnap, AI session/memory/plugin state,
/// browser MV3 Extension Settings / Service Worker ScriptCache & Database, or EDR/MDM caches).
pub fn is_protected_cleaner_target(path: &Path) -> bool {
    if is_container_or_vm_storage_path(path, None) {
        return true;
    }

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

const NON_SECRET_ENV_TEMPLATE_SUFFIXES: &[&str] = &[
    "example", "sample", "template", "tmpl", "tpl", "dist", "default", "defaults", "schema",
];

/// Returns `true` if a single path component names a protected credential directory/file
/// (`.ssh`, `.gnupg`, `.aws`), which is never exempted anywhere including inside build caches.
pub fn is_protected_credential_component_name(s: &str) -> bool {
    s.eq_ignore_ascii_case(".ssh")
        || s.eq_ignore_ascii_case(".gnupg")
        || s.eq_ignore_ascii_case(".aws")
}

/// Returns `true` if a single path component names a potentially secret environment file
/// (`.env`, or `.env.<suffix>`), while allowing non-secret template/example files such as
/// `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.defaults`, `.env.schema`,
/// and compound names like `.env.local.example`.
pub fn is_protected_env_component_name(s: &str) -> bool {
    if s.eq_ignore_ascii_case(".env") {
        return true;
    }
    if let Some(prefix) = s.get(..5)
        && prefix.eq_ignore_ascii_case(".env.")
    {
        let Some(rest) = s.get(5..) else {
            return true;
        };
        if rest.is_empty() {
            return true;
        }
        let final_ext = rest.rsplit('.').next().unwrap_or(rest);
        return !NON_SECRET_ENV_TEMPLATE_SUFFIXES
            .iter()
            .any(|tpl| final_ext.eq_ignore_ascii_case(tpl));
    }
    false
}

/// Returns `true` if a single path component names a protected credential/secret entry
/// (`.ssh`, `.gnupg`, `.aws`, `.env`, or `.env.<suffix>`), while allowing non-secret
/// template/example files.
pub fn is_protected_credential_or_env_component_name(s: &str) -> bool {
    is_protected_credential_component_name(s) || is_protected_env_component_name(s)
}

/// Known package-manager, hook-runner, and build-cache directories inside a standard cache root
/// (`~/.cache/<tool>`, `~/Library/Caches/<tool>`, `%LOCALAPPDATA%/<tool>`) whose nested `.git`
/// checkouts/repositories are ephemeral cache artifacts rather than user source repositories.
const KNOWN_CACHE_TOOL_DIRS: &[&str] = &[
    "prek",
    "pre-commit",
    "uv",
    "pip",
    "pypoetry",
    "pipenv",
    "homebrew",
    "go-build",
    "golangci-lint",
    "cargo",
    "sccache",
    "ccache",
    "zig",
    "deno",
    "nix",
    "mise",
    "composer",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "node",
    "nx",
    "turbo",
    "bazel",
    "ruff",
    "mypy",
    "gem",
    "dart",
    "terraform",
    "helm",
    "coursier",
    "vcpkg",
    "trivy",
    "puppeteer",
    "ms-playwright",
];

fn is_known_cache_tool_dir(seg: &str) -> bool {
    KNOWN_CACHE_TOOL_DIRS
        .iter()
        .any(|tool| seg.eq_ignore_ascii_case(tool))
}

/// Returns `true` when `segments[git_idx]` (`.git`) resides strictly inside a recognized
/// ephemeral dependency checkout, hook-runner cache, or build-cache subtree (e.g.
/// `.build/checkouts/<dep>/.git`, `DerivedData/.../SourcePackages/checkouts/<dep>/.git`,
/// `.cargo/git/{checkouts,db}/.../.git`, `prek/repos/<hash>/.git`, `pre-commit/repo.../.git`,
/// `uv/git-v0/.../.git`, `~/.cache/<known_tool>/<sub...>/.git`, `~/Library/Caches/<known_tool>/<sub...>/.git`,
/// `Pods/.../.git`, `node_modules/.../.git`) while still returning `false` for user repository
/// `.git` directories and unowned/arbitrary cache directories.
pub fn is_ephemeral_cache_git_at<S: AsRef<str>>(segments: &[S], git_idx: usize) -> bool {
    if git_idx < 2 {
        return false;
    }
    for i in 0..git_idx {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        // Swift Package Manager: `.build/checkouts/<dep>/.../.git`,
        // `.build/index-build/checkouts/<dep>/.../.git`, or
        // `.build/<triple>/checkouts/<dep>/.../.git`
        if cur.eq_ignore_ascii_case(".build")
            && segments[i + 1..git_idx]
                .iter()
                .enumerate()
                .any(|(offset, seg)| {
                    seg.as_ref().eq_ignore_ascii_case("checkouts") && i + offset + 2 < git_idx
                })
        {
            return true;
        }
        // Nx / Moon workspace build caches: `.nx/cache/<entry>/.../.git`,
        // `.moon/cache/<entry>/.../.git`
        if (cur.eq_ignore_ascii_case(".nx") || cur.eq_ignore_ascii_case(".moon"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Xcode DerivedData / SwiftPM SourcePackages:
        // `DerivedData/.../SourcePackages/checkouts/<dep>/.../.git` or `SourcePackages/checkouts/<dep>/.../.git`
        if cur.eq_ignore_ascii_case("SourcePackages")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("checkouts"))
            && i + 2 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("DerivedData")
            && i + 3 < git_idx
            && segments[i + 1..git_idx].windows(2).any(|w| {
                w[0].as_ref().eq_ignore_ascii_case("SourcePackages")
                    && w[1].as_ref().eq_ignore_ascii_case("checkouts")
            })
        {
            return true;
        }
        // Cargo git cache: `.cargo/git/{checkouts,db}/<dep>/.../.git` (or `cargo/git/{checkouts,db}/...`)
        if (cur == ".cargo" || cur.eq_ignore_ascii_case("cargo"))
            && next == Some("git")
            && third.is_some_and(|t| t == "checkouts" || t == "db")
            && i + 3 < git_idx
        {
            return true;
        }
        // Cargo/Rust build directory: `target/<profile_or_dir>/.../.git` (never `target/.git`)
        if cur == "target" && i + 1 < git_idx {
            return true;
        }
        // Node.js / CocoaPods / Elixir / Haskell / Dart / Zig / Terragrunt caches
        if (cur == "node_modules"
            || cur.eq_ignore_ascii_case("Pods")
            || cur.eq_ignore_ascii_case("CocoaPods")
            || cur == "_build"
            || cur == "deps"
            || cur == ".stack-work"
            || cur == "dist-newstyle"
            || cur == ".dart_tool"
            || cur == ".zig-cache"
            || cur == ".terragrunt-cache")
            && i + 1 < git_idx
        {
            return true;
        }
        // Python virtualenvs: `.venv/{src,lib,build}/<pkg>/.../.git`
        if (cur == ".venv" || cur == "venv")
            && next.is_some_and(|n| matches!(n, "src" | "lib" | "build"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Terraform: `.terraform/{modules,providers}/<mod>/.../.git`
        if cur == ".terraform"
            && next.is_some_and(|n| matches!(n, "modules" | "providers"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Composer vendor: `vendor/<org>/<pkg>/.../.git`
        if cur == "vendor" && i + 2 < git_idx {
            return true;
        }
        // Go module cache: `pkg/mod/<mod>/.../.git`
        if cur == "pkg" && next == Some("mod") && i + 2 < git_idx {
            return true;
        }
        // prek hook cache: `prek/repos/<repo>/.../.git` (including custom PREK_HOME named `prek`)
        if cur.eq_ignore_ascii_case("prek")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("repos"))
            && i + 2 < git_idx
        {
            return true;
        }
        // pre-commit hook cache: `pre-commit/repo<id>/.../.git`
        if cur.eq_ignore_ascii_case("pre-commit")
            && next.is_some_and(|n| {
                n.get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("repo"))
            })
            && i + 1 < git_idx
        {
            return true;
        }
        // uv git dependency cache: `uv/git-v0/<sub...>/.../.git`
        if cur.eq_ignore_ascii_case("uv")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("git-v0"))
            && i + 2 < git_idx
        {
            return true;
        }
        // pip VCS/wheel/HTTP cache: `pip/{vcs,wheels,http,http-v2}/<sub...>/.../.git`
        if cur.eq_ignore_ascii_case("pip")
            && next.is_some_and(|n| {
                n.eq_ignore_ascii_case("vcs")
                    || n.eq_ignore_ascii_case("wheels")
                    || n.eq_ignore_ascii_case("http")
                    || n.eq_ignore_ascii_case("http-v2")
            })
            && i + 2 < git_idx
        {
            return true;
        }
        // Dart/Flutter Pub git cache: `.pub-cache/git/<pkg>/.../.git` or `Pub/Cache/git/<pkg>/.../.git`
        if cur == ".pub-cache"
            && next.is_some_and(|n| n.eq_ignore_ascii_case("git"))
            && i + 2 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Pub")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Cache"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("git"))
            && i + 3 < git_idx
        {
            return true;
        }
        // Composer / mise / Homebrew / npm / bun cache checkouts
        if (cur.eq_ignore_ascii_case("composer")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("vcs"))
            && i + 2 < git_idx)
            || (cur == ".composer"
                && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
                && i + 2 < git_idx)
            || (cur.eq_ignore_ascii_case("mise")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("downloads"))
                && i + 2 < git_idx)
            || (cur.eq_ignore_ascii_case("Homebrew")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
                && i + 2 < git_idx)
            || (cur == ".npm" && next == Some("_cacache") && i + 2 < git_idx)
            || (cur == ".bun"
                && next == Some("install")
                && third == Some("cache")
                && i + 3 < git_idx)
        {
            return true;
        }
        // Standard cache roots (XDG / macOS / Windows):
        // - `.cache/<tool>/<sub...>/.../.git` (allows `~/.cache/prek/repos/<hash>/.git`,
        //   `~/.cache/helm/plugins/.../.git`, `~/.cache/yay/<pkg>/.git`, `~/.cache/uv/.../.git`,
        //   etc., while STILL protecting top-level `~/.cache/<repo>/.git` where `i + 2 == git_idx`)
        // - `Library/Caches/<tool>/<sub...>/.../.git` (protects `Library/Caches/<repo>/.git`)
        // - `AppData/Local/<tool>/Cache/<sub...>/.../.git` or `AppData/Local/<known_tool>/<sub...>/.../.git`
        if cur == ".cache" && i + 2 < git_idx {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && i + 3 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
        {
            if third.is_some_and(is_known_cache_tool_dir) && i + 3 < git_idx {
                return true;
            }
            if segments.get(i + 3).is_some_and(|s| {
                let s = s.as_ref();
                s.eq_ignore_ascii_case("Cache") || s.eq_ignore_ascii_case("Caches")
            }) && i + 4 < git_idx
            {
                return true;
            }
        }
    }
    false
}

fn path_starts_with_segments<S: AsRef<str>>(segments: &[S], prefix: &[String]) -> bool {
    if prefix.is_empty() || segments.len() < prefix.len() {
        return false;
    }
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        prefix
            .iter()
            .zip(segments.iter())
            .all(|(r, s)| r.eq_ignore_ascii_case(s.as_ref()))
    } else {
        prefix
            .iter()
            .zip(segments.iter())
            .all(|(r, s)| r == s.as_ref())
    }
}

/// Returns `true` when `path`'s `.git` segment at `git_idx` (out of `segments`) lies at least
/// two components inside any configured `ephemeral_cache_roots` (for example custom
/// `$XDG_CACHE_HOME/<tool>/<sub...>/.git`), never matching `<cache_root>/.git` or
/// `<cache_root>/<top_level_repo>/.git`.
pub fn is_ephemeral_cache_git_under_roots<S: AsRef<str>>(
    segments: &[S],
    git_idx: usize,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if root_segs.is_empty() || root_segs.len() + 1 >= git_idx {
            continue;
        }
        if path_starts_with_segments(segments, &root_segs) {
            return true;
        }
    }
    false
}

/// Returns `true` when `segments[env_idx]` (`.env*`) is a compiled/staged artifact copied into a
/// recognized ephemeral build-output cache (`.nx/cache/<entry>/...`, `.cache/nx/<entry>/...`,
/// `Library/Caches/nx/<entry>/...`, `AppData/Local/nx/cache/<entry>/...`,
/// `.moon/cache/<entry>/...`, `.next/standalone/...`, `.turbo/cache/<entry>/...`).
///
/// Dependency checkouts (`.build/checkouts`, `node_modules`, `Pods`, `.venv`, `vendor`) and
/// generic `~/.cache/<tool>` directories are intentionally excluded so developer secrets in
/// dependency caches or arbitrary cache paths are never silently deleted.
pub fn is_ephemeral_build_cache_env_at<S: AsRef<str>>(segments: &[S], env_idx: usize) -> bool {
    if env_idx < 2 {
        return false;
    }
    for i in 0..env_idx {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        // Workspace Nx / Moon / Turborepo caches:
        // `.nx/cache/<hash>/.../.env*`, `.moon/cache/<hash>/.../.env*`, `.turbo/cache/<hash>/.../.env*`
        if (cur.eq_ignore_ascii_case(".nx")
            || cur.eq_ignore_ascii_case(".moon")
            || cur.eq_ignore_ascii_case(".turbo"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
            && i + 2 < env_idx
        {
            return true;
        }
        // Next.js standalone build output: `.next/standalone/.../.env*` (never `.next/.env`)
        if cur.eq_ignore_ascii_case(".next")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("standalone"))
            && i + 1 < env_idx
        {
            return true;
        }
        // Standard OS cache locations for Nx:
        // `~/.cache/nx/<hash>/.../.env*`, `~/Library/Caches/nx/<hash>/.../.env*`,
        // `AppData/Local/nx/{cache,Cache}/<hash>/.../.env*`
        if cur.eq_ignore_ascii_case(".cache")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("nx"))
            && i + 2 < env_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
            && i + 3 < env_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
            && i + 3 < env_idx
        {
            return true;
        }
    }
    false
}

/// Variant of [`is_ephemeral_build_cache_env_at`] for custom `$XDG_CACHE_HOME/nx/<hash>/.../.env*`.
pub fn is_ephemeral_build_cache_env_under_roots<S: AsRef<str>>(
    segments: &[S],
    env_idx: usize,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if root_segs.is_empty() || root_segs.len() + 1 >= env_idx {
            continue;
        }
        if path_starts_with_segments(segments, &root_segs)
            && segments
                .get(root_segs.len())
                .is_some_and(|s| s.as_ref().eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `path` contains at least one `.env*` component, contains no `.ssh`/`.gnupg`/`.aws`
/// credential components, and every `.env*` component resides inside a recognized ephemeral
/// build-output cache subtree.
pub fn is_ephemeral_build_cache_env_path_with_roots(
    path: &Path,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let segments = normal_path_segments(path, cfg!(windows));
    let mut saw_env = false;
    for (idx, seg) in segments.iter().enumerate() {
        if is_protected_credential_component_name(seg) {
            return false;
        }
        if is_protected_env_component_name(seg) {
            saw_env = true;
            if !is_ephemeral_build_cache_env_at(&segments, idx)
                && !is_ephemeral_build_cache_env_under_roots(&segments, idx, ephemeral_cache_roots)
            {
                return false;
            }
        }
    }
    saw_env
}

fn is_ephemeral_git_cache_root_segments<S: AsRef<str>>(
    segments: &[S],
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if !root_segs.is_empty()
            && segments.len() > root_segs.len()
            && path_starts_with_segments(segments, &root_segs)
        {
            return true;
        }
    }
    for i in 0..segments.len() {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        if cur.eq_ignore_ascii_case(".build")
            || cur.eq_ignore_ascii_case("DerivedData")
            || cur.eq_ignore_ascii_case("SourcePackages")
            || cur == "target"
            || matches!(
                cur,
                "node_modules"
                    | "_build"
                    | "deps"
                    | ".stack-work"
                    | "dist-newstyle"
                    | ".dart_tool"
                    | ".zig-cache"
                    | ".terragrunt-cache"
                    | ".venv"
                    | "venv"
                    | ".terraform"
                    | "vendor"
                    | ".pub-cache"
            )
            || cur.eq_ignore_ascii_case("Pods")
            || cur.eq_ignore_ascii_case("CocoaPods")
            || cur.eq_ignore_ascii_case("prek")
            || cur.eq_ignore_ascii_case("pre-commit")
            || cur.eq_ignore_ascii_case("uv")
            || cur.eq_ignore_ascii_case("pip")
        {
            return true;
        }
        if (cur == ".cargo" || cur.eq_ignore_ascii_case("cargo")) && next == Some("git") {
            return true;
        }
        if cur == "pkg" && next == Some("mod") {
            return true;
        }
        if cur.eq_ignore_ascii_case("Pub") && next.is_some_and(|n| n.eq_ignore_ascii_case("Cache"))
        {
            return true;
        }
        if (cur.eq_ignore_ascii_case("composer")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("vcs")))
            || (cur == ".composer" && next.is_some_and(|n| n.eq_ignore_ascii_case("cache")))
            || (cur.eq_ignore_ascii_case("mise")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("downloads")))
            || (cur.eq_ignore_ascii_case("Homebrew")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches")))
            || (cur == ".npm" && next == Some("_cacache"))
            || (cur == ".bun" && next == Some("install") && third == Some("cache"))
            || ((cur.eq_ignore_ascii_case(".nx") || cur.eq_ignore_ascii_case(".moon"))
                && next.is_some_and(|n| n.eq_ignore_ascii_case("cache")))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case(".cache") && i + 1 < segments.len() {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && i + 2 < segments.len()
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && ((third.is_some_and(is_known_cache_tool_dir) && i + 2 < segments.len())
                || (segments.get(i + 3).is_some_and(|s| {
                    let s = s.as_ref();
                    s.eq_ignore_ascii_case("Cache") || s.eq_ignore_ascii_case("Caches")
                }) && i + 3 < segments.len()))
        {
            return true;
        }
    }
    false
}

fn is_ephemeral_env_build_cache_root_segments<S: AsRef<str>>(
    segments: &[S],
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if !root_segs.is_empty()
            && segments.len() > root_segs.len()
            && path_starts_with_segments(segments, &root_segs)
            && segments
                .get(root_segs.len())
                .is_some_and(|s| s.as_ref().eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    for i in 0..segments.len() {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);
        if (cur.eq_ignore_ascii_case(".nx")
            || cur.eq_ignore_ascii_case(".moon")
            || cur.eq_ignore_ascii_case(".turbo"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
        {
            return true;
        }
        // `HomeProjectScanner` emits `<proj>/.next`, so `.next` itself must qualify as a root
        // while `is_ephemeral_build_cache_env_at` strictly confines `.env*` to `.next/standalone/...`.
        if cur.eq_ignore_ascii_case(".next") {
            return true;
        }
        if cur.eq_ignore_ascii_case(".cache") && next.is_some_and(|n| n.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `root` itself (either lexically or canonicalized) is an eligible ephemeral
/// cache root under which nested ephemeral dependency `.git` checkouts may be exempted.
pub fn is_ephemeral_git_cache_root(root: &Path, ephemeral_cache_roots: &[PathBuf]) -> bool {
    let strip_win = cfg!(windows);
    if is_ephemeral_git_cache_root_segments(
        &normal_path_segments(root, strip_win),
        ephemeral_cache_roots,
    ) {
        return true;
    }
    std::fs::canonicalize(root).ok().is_some_and(|canon| {
        is_ephemeral_git_cache_root_segments(
            &normal_path_segments(&canon, strip_win),
            ephemeral_cache_roots,
        )
    })
}

/// Returns `true` when `root` itself (either lexically or canonicalized) is an eligible ephemeral
/// build-output cache root under which generated `.env*` copies may be exempted.
pub fn is_ephemeral_env_build_cache_root(root: &Path, ephemeral_cache_roots: &[PathBuf]) -> bool {
    let strip_win = cfg!(windows);
    if is_ephemeral_env_build_cache_root_segments(
        &normal_path_segments(root, strip_win),
        ephemeral_cache_roots,
    ) {
        return true;
    }
    std::fs::canonicalize(root).ok().is_some_and(|canon| {
        is_ephemeral_env_build_cache_root_segments(
            &normal_path_segments(&canon, strip_win),
            ephemeral_cache_roots,
        )
    })
}

/// Returns `true` when `path` contains at least one `.git` component and every `.git` component
/// resides inside a recognized ephemeral cache checkout subtree.
pub fn is_ephemeral_cache_git_path(path: &Path) -> bool {
    is_ephemeral_cache_git_path_with_roots(path, &[])
}

/// Variant of [`is_ephemeral_cache_git_path`] that also recognizes explicit `ephemeral_cache_roots`
/// (such as a custom non-`.cache` `$XDG_CACHE_HOME`).
pub fn is_ephemeral_cache_git_path_with_roots(
    path: &Path,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let segments = normal_path_segments(path, cfg!(windows));
    let mut saw_git = false;
    for (idx, seg) in segments.iter().enumerate() {
        if seg.eq_ignore_ascii_case(".git") {
            saw_git = true;
            if !is_ephemeral_cache_git_at(&segments, idx)
                && !is_ephemeral_cache_git_under_roots(&segments, idx, ephemeral_cache_roots)
            {
                return false;
            }
        }
    }
    saw_git
}

/// Collects normalized and canonicalized user cache roots (`$XDG_CACHE_HOME`, `~/.cache`,
/// `~/Library/Caches`) for [`StandardPaths`].
pub fn collect_ephemeral_cache_roots(paths: &StandardPaths) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for tmpl in ["$XDG_CACHE_HOME", "~/.cache", "~/Library/Caches"] {
        let Some(raw) = paths.expand_template(tmpl) else {
            continue;
        };
        let norm = normalize_lexical_path(&raw);
        if !roots.contains(&norm) {
            roots.push(norm);
        }
        if let Ok(canon) = std::fs::canonicalize(&raw)
            && !roots.contains(&canon)
        {
            roots.push(canon);
        }
    }
    roots
}

fn normal_path_segments(path: &Path, strip_win_trailing: bool) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => {
                let raw = seg.to_string_lossy();
                let trimmed = if strip_win_trailing {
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

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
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

pub(crate) fn canonicalize_with_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    if !path.components().any(|c| matches!(c, Component::ParentDir)) {
        let lex = normalize_lexical_path(path);
        if let Ok(canon) = std::fs::canonicalize(&lex) {
            return canon;
        }
        let mut cur = lex.as_path();
        let mut tail = Vec::new();
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                tail.push(name.to_os_string());
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut out = canon_parent;
                for seg in tail.into_iter().rev() {
                    out.push(seg);
                }
                return normalize_lexical_path(&out);
            }
            cur = parent;
        }
        return lex;
    }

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

const SCAN_UNIX_PROTECTED_PREFIXES: &[&str] = &[
    "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/System",
];

const SCAN_WINDOWS_PROTECTED_PREFIXES: &[&str] =
    &["c:/windows", "c:/program files", "c:/program files (x86)"];

/// Pre-resolved protected root/credential context used by cache scanners to pre-screen
/// unowned cache directories in a single traversal so cleaners never emit targets that
/// `SafetyGuard` will reject.
pub(crate) struct ProtectedScanContext {
    home_dir: Option<PathBuf>,
    exact_protected: Vec<PathBuf>,
    prefix_protected: Vec<PathBuf>,
    win_prefix_protected: Vec<String>,
    ephemeral_cache_roots: Vec<PathBuf>,
    home_norm_lower: Option<String>,
    canon_home_norm_lower: Option<String>,
}

impl ProtectedScanContext {
    pub(crate) fn for_paths(paths: &StandardPaths) -> Self {
        Self::new_with_roots(Some(&paths.home), collect_ephemeral_cache_roots(paths))
    }

    fn new_with_roots(home: Option<&Path>, ephemeral_cache_roots: Vec<PathBuf>) -> Self {
        let mut exact_protected = Vec::new();
        for raw in [
            "/",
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
        for raw in SCAN_UNIX_PROTECTED_PREFIXES {
            let p = PathBuf::from(raw);
            prefix_protected.push(p.clone());
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !prefix_protected.contains(&canon)
            {
                prefix_protected.push(canon);
            }
        }

        let mut home_norm_lower = None;
        let mut canon_home_norm_lower = None;
        if let Some(home_raw) = home {
            let home_norm = normalize_lexical_path(home_raw);
            let h_lower = normalize_slashes_lower(&home_norm);
            let canon_home = std::fs::canonicalize(home_raw).ok();
            canon_home_norm_lower = canon_home
                .as_ref()
                .map(|p| normalize_slashes_lower(p))
                .filter(|s| s != &h_lower);
            home_norm_lower = Some(h_lower);
            if !exact_protected.contains(&home_norm) {
                exact_protected.push(home_norm.clone());
            }
            if let Some(ref ch) = canon_home
                && !exact_protected.contains(ch)
            {
                exact_protected.push(ch.clone());
            }
            for cred in [".ssh", ".gnupg", ".aws"] {
                let p = home_norm.join(cred);
                if !prefix_protected.contains(&p) {
                    prefix_protected.push(p.clone());
                }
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
        }

        let mut win_prefix_protected: Vec<String> = SCAN_WINDOWS_PROTECTED_PREFIXES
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

        Self {
            home_dir: home.map(Path::to_path_buf),
            exact_protected,
            prefix_protected,
            win_prefix_protected,
            ephemeral_cache_roots,
            home_norm_lower,
            canon_home_norm_lower,
        }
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
        let bytes = slash_norm.as_bytes();
        if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
            || (bytes.len() == 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'/')
        {
            return true;
        }
        if cfg!(any(windows, target_os = "macos")) {
            for home_lower in self
                .home_norm_lower
                .as_deref()
                .into_iter()
                .chain(self.canon_home_norm_lower.as_deref())
            {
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

    fn matches_protected_roots(&self, path: &Path) -> bool {
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected
                .iter()
                .any(|p| normalize_slashes_lower(p) == path_norm)
            {
                return true;
            }
            return self.prefix_protected.iter().any(|prefix| {
                let prefix_norm = normalize_slashes_lower(prefix);
                path_norm == prefix_norm
                    || path_norm
                        .strip_prefix(&prefix_norm)
                        .is_some_and(|rest| rest.starts_with('/'))
            });
        }
        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected
            .iter()
            .any(|prefix| path == prefix || path.starts_with(prefix))
    }

    fn is_protected_resolved_path(&self, path: &Path) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = normalize_lexical_path(path);
        if self.matches_protected_roots(&lex)
            || is_protected_cleaner_target(&lex)
            || normal_path_segments(&lex, cfg!(windows)).iter().any(|seg| {
                seg.eq_ignore_ascii_case(".git")
                    || is_protected_credential_or_env_component_name(seg)
            })
        {
            return true;
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_slash = normalize_slashes_lower(&canon);
            if self.matches_windows_or_case_insensitive_roots(&canon_slash)
                || self.matches_protected_roots(&canon)
                || is_protected_cleaner_target(&canon)
                || normal_path_segments(&canon, cfg!(windows))
                    .iter()
                    .any(|seg| {
                        seg.eq_ignore_ascii_case(".git")
                            || is_protected_credential_or_env_component_name(seg)
                    })
            {
                return true;
            }
        }
        false
    }

    fn symlink_points_to_protected(&self, symlink_path: &Path) -> bool {
        const MAX_SYMLINK_HOPS: usize = 40;
        let mut visited = HashSet::new();
        let mut current = symlink_path.to_path_buf();

        for hop in 0..MAX_SYMLINK_HOPS {
            if hop > 0 {
                if self.is_protected_resolved_path(&current) {
                    return true;
                }
                if let Ok(canon) = std::fs::canonicalize(&current) {
                    return self.is_protected_resolved_path(&canon);
                }
            }
            let visit_key = canonicalize_with_existing_prefix(&current);
            if hop > 0 && self.is_protected_resolved_path(&visit_key) {
                return true;
            }
            if !visited.insert(visit_key) {
                // Self-contained symlink cycle inside a cache dir is safe to unlink.
                return false;
            }

            let raw_target = match std::fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let Ok(target) = std::fs::read_link(&current) else {
                        return true;
                    };
                    target
                }
                Ok(_) | Err(_) => {
                    return self
                        .is_protected_resolved_path(&canonicalize_with_existing_prefix(&current));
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

        // Fail closed if symlink chain exceeds MAX_SYMLINK_HOPS.
        true
    }
}

/// Single-pass non-following measurement for an unowned cache/temp entry that verifies it
/// contains no sockets, FIFOs, device nodes, protected credentials/env/VCS entries, protected
/// cleaner targets, or symlinks resolving into protected paths.
///
/// Returns `Ok(None)` if the target is missing, a symlink, or contains any unsafe entry so
/// callers never propose targets that `SafetyGuard` will reject.
pub(crate) fn measure_dir_if_safe_for_clean(
    path: &Path,
    ctx: &ProtectedScanContext,
    cancel: &CancellationToken,
) -> Result<Option<(u64, u64)>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(None);
    };
    let root_ft = meta.file_type();
    if root_ft.is_symlink()
        || is_protected_cleaner_target(path)
        || is_container_or_vm_storage_path(path, ctx.home_dir.as_deref())
        || is_read_only_filesystem(path)
    {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if root_ft.is_socket()
            || root_ft.is_fifo()
            || root_ft.is_block_device()
            || root_ft.is_char_device()
        {
            return Ok(None);
        }
    }
    if normal_path_segments(path, cfg!(windows)).iter().any(|seg| {
        seg.eq_ignore_ascii_case(".git") || is_protected_credential_or_env_component_name(seg)
    }) {
        return Ok(None);
    }
    if !meta.is_dir() {
        return Ok(Some((meta.len(), 1)));
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        meta.dev()
    };
    let child_mounts = collect_mount_points_under(path);
    let allow_root_git = is_ephemeral_git_cache_root(path, &ctx.ephemeral_cache_roots);
    let allow_root_env = is_ephemeral_env_build_cache_root(path, &ctx.ephemeral_cache_roots);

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
                        "jwalk busy timeout during safe directory measurement"
                    );
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        err.to_string(),
                    )));
                }
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "skipping unreadable entry during safe directory measurement"
                );
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let ft = entry.file_type();
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
                return Ok(None);
            }
        }

        let raw_name = entry.file_name().to_string_lossy();
        let name = if cfg!(windows) {
            raw_name.trim_end_matches(['.', ' '])
        } else {
            raw_name.as_ref()
        };
        let entry_path = entry.path();
        if is_protected_credential_component_name(name) {
            return Ok(None);
        }
        if is_protected_env_component_name(name)
            && (!allow_root_env
                || ft.is_symlink()
                || !is_ephemeral_build_cache_env_path_with_roots(
                    &entry_path,
                    &ctx.ephemeral_cache_roots,
                ))
        {
            return Ok(None);
        }
        if ft.is_dir() {
            if child_mounts.contains(&entry_path) {
                return Ok(None);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let Ok(dir_meta) = entry.metadata() else {
                    return Ok(None);
                };
                if dir_meta.file_type().is_symlink() || dir_meta.dev() != root_dev {
                    return Ok(None);
                }
            }
        }
        if name.eq_ignore_ascii_case(".git")
            && (!allow_root_git
                || ft.is_symlink()
                || !is_ephemeral_cache_git_path_with_roots(&entry_path, &ctx.ephemeral_cache_roots))
        {
            return Ok(None);
        }
        if is_protected_cleaner_target(&entry_path)
            || is_container_or_vm_storage_path(&entry_path, ctx.home_dir.as_deref())
        {
            return Ok(None);
        }
        if ft.is_symlink() && ctx.symlink_points_to_protected(&entry_path) {
            return Ok(None);
        }

        if ft.is_file() || ft.is_symlink() {
            file_count += 1;
            if let Ok(m) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(m.len());
            }
        }
    }

    Ok(Some((total_bytes, file_count)))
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

    #[test]
    fn root_scoped_ephemeral_git_and_env_exemptions_match_only_valid_cache_roots() {
        let tmp = TempDir::new().expect("tempdir");
        let cancel = CancellationToken::new();
        let xdg_cache = tmp.path().join("xdg_cache");
        let home = tmp.path().join("home");
        let ctx = ProtectedScanContext::new_with_roots(Some(&home), vec![xdg_cache.clone()]);

        // 1. Nx cache with nested dist/.../.env is safe when measured at `.nx/cache`,
        //    but unsafe when measured from parent project root!
        let monorepo = tmp.path().join("Projects/vtalent-nestjs-monorepo");
        let nx_cache = monorepo.join(".nx/cache");
        let nx_env = nx_cache.join("123456789/dist/apps/vtalent-api/.env");
        std::fs::create_dir_all(nx_env.parent().expect("parent")).expect("mkdir nx");
        std::fs::write(&nx_env, b"PORT=3000\n").expect("write nx env");
        assert!(
            measure_dir_if_safe_for_clean(&nx_cache, &ctx, &cancel)
                .expect("measure nx")
                .is_some(),
            ".nx/cache with nested compiled .env must be safely cleanable"
        );
        assert!(
            measure_dir_if_safe_for_clean(&monorepo, &ctx, &cancel)
                .expect("measure monorepo")
                .is_none(),
            "whole monorepo root must NOT inherit .nx/cache .env exemption"
        );

        // 2. `.moon/cache`, `.next/standalone`, `<proj>/.next` (containing `.next/standalone/.env`),
        //    `.turbo/cache`, and `<xdg_cache>/nx` exempt build `.env*`, while `.next/.env` directly fails.
        for cache_root in [
            tmp.path().join("moon-app/.moon/cache"),
            tmp.path().join("next-app/.next/standalone"),
            tmp.path().join("next-whole-root/.next"),
            tmp.path().join("turbo-app/.turbo/cache"),
            xdg_cache.join("nx"),
        ] {
            let env_file = if cache_root.file_name().is_some_and(|n| n == ".next") {
                cache_root.join("standalone/apps/web/.env.production")
            } else {
                cache_root.join("entry/app/.env.production")
            };
            std::fs::create_dir_all(env_file.parent().expect("parent")).expect("mkdir cache");
            std::fs::write(&env_file, b"K=V\n").expect("write env");
            assert!(
                measure_dir_if_safe_for_clean(&cache_root, &ctx, &cancel)
                    .expect("measure")
                    .is_some(),
                "cache root {} must exempt nested build .env",
                cache_root.display()
            );
        }
        let next_shallow_env = tmp.path().join("next-shallow/.next/.env");
        std::fs::create_dir_all(next_shallow_env.parent().expect("parent")).expect("mkdir .next");
        std::fs::write(&next_shallow_env, b"SECRET=keep\n").expect("write shallow .env");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("next-shallow/.next"), &ctx, &cancel)
                .expect("measure shallow .next")
                .is_none(),
            "<proj>/.next/.env directly outside standalone must remain rejected"
        );

        // 3. SwiftPM `.build/index-build/checkouts/Alamofire/.git` and triple checkouts pass,
        //    while `.build/.git`, `.build/checkouts/.git`, `.build/index-build/checkouts/.git`,
        //    and `.build/checkouts/Alamofire/.env` stay rejected.
        let spm_build = tmp.path().join("bino-api-client/.build");
        let spm_git = spm_build.join("index-build/checkouts/Alamofire/.git/HEAD");
        std::fs::create_dir_all(spm_git.parent().expect("parent")).expect("mkdir spm git");
        std::fs::write(&spm_git, b"ref: refs/heads/main\n").expect("write HEAD");
        assert!(
            measure_dir_if_safe_for_clean(&spm_build, &ctx, &cancel)
                .expect("measure spm build")
                .is_some(),
            ".build/index-build/checkouts/Alamofire/.git must be allowed"
        );

        let spm_env_bad = tmp
            .path()
            .join("spm-bad-env/.build/checkouts/Alamofire/.env");
        std::fs::create_dir_all(spm_env_bad.parent().expect("parent")).expect("mkdir spm bad env");
        std::fs::write(&spm_env_bad, b"SECRET=1\n").expect("write spm bad env");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("spm-bad-env/.build"), &ctx, &cancel)
                .expect("measure spm bad env")
                .is_none(),
            ".build/checkouts/.../.env must remain rejected"
        );

        // 4. `.ssh` inside `.nx/cache` must ALWAYS fail closed.
        let nx_ssh = tmp.path().join("nx-ssh/.nx/cache/abc/.ssh/id_rsa");
        std::fs::create_dir_all(nx_ssh.parent().expect("parent")).expect("mkdir nx ssh");
        std::fs::write(&nx_ssh, b"KEY\n").expect("write ssh");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("nx-ssh/.nx/cache"), &ctx, &cancel)
                .expect("measure nx ssh")
                .is_none(),
            ".ssh inside .nx/cache must always be rejected"
        );

        // 5. Direct negative checks for helper boundaries.
        assert!(is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/index-build/checkouts/Alamofire/.git"
        )));
        assert!(is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/arm64-apple-macosx/checkouts/Foo/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/index-build/checkouts/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/user-repo/.git"
        )));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/.nx/.env"),
            &[]
        ));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/.next/.env"),
            &[]
        ));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/node_modules/pkg/.env"),
            &[]
        ));
    }
}
