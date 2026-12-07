use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
#[cfg(unix)]
use crate::fs_util::current_unix_uid;
use crate::fs_util::{
    MIN_TEMP_ENTRY_AGE, ProtectedScanContext, emit_progress, is_excluded,
    is_protected_cleaner_target, is_real_dir, is_temp_entry_aged_at_least, make_item_id,
    measure_dir_if_safe_for_clean, measure_path, run_blocking_scan, shared_protected_scan_context,
};
use crate::system::linux::{
    LinuxTempRootSpec, collect_linux_tmp_candidates_with_roots_and_cancel,
    default_linux_temp_roots, is_protected_linux_tmp_entry_name,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Cross-platform user-level system cleaner (temp files, thumbnails, font cache).
pub struct CommonSystemCleaner;

#[derive(Debug, Clone)]
pub struct CommonCandidate {
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub risk: RiskLevel,
    pub notes: Option<String>,
}

/// Collects pure candidate paths for [`CommonSystemCleaner`] from [`StandardPaths`].
pub fn collect_common_candidates(paths: &StandardPaths) -> Vec<CommonCandidate> {
    let protected_ctx = shared_protected_scan_context(paths);
    collect_common_candidates_inner(
        paths,
        true,
        cfg!(target_os = "linux"),
        &protected_ctx,
        None,
        &CancellationToken::new(),
    )
    .unwrap_or_default()
}

/// Collects pure candidate paths for [`CommonSystemCleaner`] scoped by [`PlatformProfile`].
///
/// On Windows, `%TEMP%` is handled exclusively by [`crate::system::WindowsSystemCleaner`]
/// so `%TEMP%` is not scanned twice and `%TEMP%\chocolatey` stays deduplicated.
/// On Linux, covers `paths.temp_dir`, `/tmp`, and `/var/tmp` (deduplicated by canonical path)
/// using the 5-layer Linux temporary directory safety architecture.
pub fn collect_common_candidates_for_profile(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<CommonCandidate> {
    let protected_ctx = shared_protected_scan_context(paths);
    collect_common_candidates_for_profile_with_cancel(
        profile,
        paths,
        &protected_ctx,
        None,
        &CancellationToken::new(),
    )
    .unwrap_or_default()
}

fn collect_common_candidates_for_profile_with_cancel(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    protected_ctx: &ProtectedScanContext,
    premeasured: Option<&mut HashMap<PathBuf, (u64, u64)>>,
    cancel: &CancellationToken,
) -> Result<Vec<CommonCandidate>, CleanerError> {
    let include_temp = !matches!(profile.os, OsKind::Windows { .. });
    let is_linux = matches!(profile.os, OsKind::Linux(_));
    collect_common_candidates_inner(
        paths,
        include_temp,
        is_linux,
        protected_ctx,
        premeasured,
        cancel,
    )
}

fn collect_common_candidates_inner(
    paths: &StandardPaths,
    include_temp: bool,
    is_linux: bool,
    protected_ctx: &ProtectedScanContext,
    mut premeasured: Option<&mut HashMap<PathBuf, (u64, u64)>>,
    cancel: &CancellationToken,
) -> Result<Vec<CommonCandidate>, CleanerError> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    // 1. User temp entries (skipped on Windows where WindowsSystemCleaner owns %TEMP%)
    if include_temp {
        if is_linux {
            let roots = default_linux_temp_roots(paths);
            for cand in
                collect_linux_tmp_candidates_with_roots_and_cancel(paths, &roots, None, cancel)?
            {
                if seen.insert(cand.path.clone()) {
                    candidates.push(CommonCandidate {
                        label: cand.label,
                        allowed_root: Some(cand.allowed_root),
                        path: cand.path,
                        risk: cand.risk,
                        notes: Some(cand.notes),
                    });
                }
            }
        } else {
            for entry_path in collect_safe_temp_entries(&paths.temp_dir) {
                if seen.insert(entry_path.clone()) {
                    candidates.push(CommonCandidate {
                        label: "User Temporary Files".to_string(),
                        allowed_root: Some(paths.temp_dir.clone()),
                        path: entry_path,
                        risk: RiskLevel::Safe,
                        notes: None,
                    });
                }
            }
        }
    }

    // 2. Thumbnail caches
    for tmpl in ["$XDG_CACHE_HOME/thumbnails", "~/.cache/thumbnails"] {
        if let Some(p) = paths.expand_template(tmpl)
            && std::fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink())
            && seen.insert(p.clone())
        {
            candidates.push(CommonCandidate {
                label: "Thumbnail Cache".to_string(),
                allowed_root: p.parent().map(Path::to_path_buf),
                path: p,
                risk: RiskLevel::Safe,
                notes: None,
            });
        }
    }

    // 3. Fontconfig cache
    for tmpl in ["$XDG_CACHE_HOME/fontconfig", "~/.cache/fontconfig"] {
        if let Some(p) = paths.expand_template(tmpl)
            && std::fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink())
            && seen.insert(p.clone())
        {
            candidates.push(CommonCandidate {
                label: "Fontconfig Cache".to_string(),
                allowed_root: p.parent().map(Path::to_path_buf),
                path: p,
                risk: RiskLevel::Safe,
                notes: None,
            });
        }
    }

    // 4. General unowned user application caches under $XDG_CACHE_HOME/* / ~/.cache/*
    let mut seen_cache_roots = HashSet::new();
    for root_tmpl in ["$XDG_CACHE_HOME", "~/.cache"] {
        let Some(cache_root) = paths.expand_template(root_tmpl) else {
            continue;
        };
        if !is_real_dir(&cache_root) {
            continue;
        }
        let canon_root = std::fs::canonicalize(&cache_root).unwrap_or_else(|_| cache_root.clone());
        if !seen_cache_roots.insert(canon_root) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&cache_root) else {
            continue;
        };
        let mut child_paths: Vec<(String, PathBuf, (u64, u64))> = Vec::new();
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name.starts_with('.') || should_skip_xdg_user_cache(&name) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if dir_contains_socket_or_fifo(&path) || is_protected_cleaner_target(&path) {
                continue;
            }
            let Some(measured) = measure_dir_if_safe_for_clean(&path, protected_ctx, cancel)?
            else {
                continue;
            };
            child_paths.push((name, path, measured));
        }
        child_paths.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path, measured) in child_paths {
            if seen.insert(path.clone()) {
                if let Some(cache_map) = premeasured.as_deref_mut() {
                    cache_map.insert(path.clone(), measured);
                }
                candidates.push(CommonCandidate {
                    label: format!("User Cache: {name}"),
                    allowed_root: Some(cache_root.clone()),
                    path,
                    risk: RiskLevel::Safe,
                    notes: Some("General user application cache (~/.cache)".to_string()),
                });
            }
        }
    }

    Ok(candidates)
}

/// Subdirectories under `~/.cache` / `$XDG_CACHE_HOME` already handled by dedicated
/// system, dev/AI, coding-agent, browser, or application cleaners so `system.common`
/// never duplicates or bypasses their dedicated guards.
const XDG_SKIPPED_CACHE_NAMES: &[&str] = &[
    // Dedicated system / Broomie entries
    "thumbnails",
    "fontconfig",
    "tracker3",
    "yay",
    "paru",
    "broomie",
    // Dev & AI Model / Toolchain caches
    "huggingface",
    "lm-studio",
    "mlx",
    "llama.cpp",
    "torch",
    "vllm",
    "gpt4all",
    "fastembed",
    "chroma",
    "ms-playwright",
    "puppeteer",
    "chrome-devtools-mcp",
    "opencode",
    "aider",
    "uv",
    "mise",
    "nix",
    "go-build",
    "golangci-lint",
    "bazel",
    "gh",
    "node",
    "nx",
    "pnpm",
    "yarn",
    "bun",
    ".bun",
    "cargo",
    "pip",
    "pypoetry",
    "mamba",
    "micromamba",
    "composer",
    "ccache",
    "sccache",
    "cypress",
    "ruff",
    "mypy",
    "pre-commit",
    "prek",
    "turbo",
    "deno",
    "zig",
    "gem",
    "dart",
    "terraform",
    "trivy",
    // Coding agent rules
    "claude-cli-nodejs",
    "copilot",
    "orca",
    "devin",
    "gemini",
    "windsurf",
    "kiro",
    "amazon-q",
    "goose",
    "continue",
    "conductor",
    "superset",
    "claude-squad",
    "vibe-kanban",
    "gastown",
    "amp",
    "junie",
    "factory",
    "pi-coding-agent",
    "vibe",
    "qwen-code",
    "augment",
    "warp-terminal",
    "openhands",
    "openclaw",
    "crush",
    // Browser rules
    "google-chrome",
    "chromium",
    "bravesoftware",
    "mozilla",
    "zen",
    "microsoft-edge",
    "vivaldi",
    "opera",
    // App & virtualization rules
    "zed",
    "sublime-text",
    "sublime-text-3",
    "thunderbird",
    "vmware",
    "lima",
    "onedrive",
    "spotify",
    "jetbrains",
];

const XDG_SKIPPED_CACHE_PREFIXES: &[&str] = &[
    "com.apple.",
    "com.crowdstrike.",
    "com.sentinelone.",
    "com.jamf.",
    "com.eset.",
    "com.paloaltonetworks.",
    "com.cisco.",
];

/// Returns `true` if a `~/.cache/<name>` directory is owned by a dedicated cleaner or system/EDR guard.
pub fn should_skip_xdg_user_cache(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("orbstack") {
        return true;
    }
    if XDG_SKIPPED_CACHE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    XDG_SKIPPED_CACHE_NAMES
        .iter()
        .any(|skipped| skipped.eq_ignore_ascii_case(name))
}

fn is_shared_tmp_dir(temp_dir: &Path) -> bool {
    const SHARED_ROOTS: [&str; 4] = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"];
    if SHARED_ROOTS.iter().any(|r| temp_dir == Path::new(r)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(temp_dir) {
        return SHARED_ROOTS.iter().any(|r| canon == Path::new(r));
    }
    false
}

fn dir_contains_socket_or_fifo(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten().take(64) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_socket() || ft.is_fifo() {
                return true;
            }
            if ft.is_dir()
                && let Ok(sub_entries) = std::fs::read_dir(entry.path())
            {
                for sub in sub_entries.flatten().take(32) {
                    if let Ok(sft) = sub.file_type()
                        && (sft.is_socket() || sft.is_fifo())
                    {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    false
}

fn collect_safe_temp_entries(temp_dir: &Path) -> Vec<PathBuf> {
    if !is_real_dir(temp_dir) {
        return Vec::new();
    }

    let is_shared_tmp = is_shared_tmp_dir(temp_dir);
    #[cfg(unix)]
    let current_uid = if is_shared_tmp {
        let Some(uid) = current_unix_uid() else {
            // Fail closed on shared /tmp if current UID cannot be verified.
            return Vec::new();
        };
        Some(uid)
    } else {
        None
    };

    let Ok(entries) = std::fs::read_dir(temp_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_protected_linux_tmp_entry_name(&name_str) {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        // Never pick sockets/FIFOs/devices, and verify ownership on shared /tmp.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let ft = meta.file_type();
            if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
                continue;
            }
            if let Some(uid) = current_uid
                && meta.uid() != uid
            {
                continue;
            }
        }

        if meta.is_dir() && dir_contains_socket_or_fifo(&path) {
            continue;
        }

        if !is_temp_entry_aged_at_least(&path, &meta, MIN_TEMP_ENTRY_AGE) {
            continue;
        }

        if is_shared_tmp {
            // On shared /tmp, only target unambiguous temporary scratch files/dirs.
            let matches_safe_tmp = name_str.starts_with("broomie-")
                || name_str.starts_with("tmp.")
                || name_str.ends_with(".tmp");
            if !matches_safe_tmp {
                continue;
            }
        }

        out.push(path);
    }

    out.sort();
    out
}

#[async_trait]
impl CleanerModule for CommonSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.common".to_string(),
            name: "Common User Caches".to_string(),
            description: "User temporary files, thumbnail caches, and font cache".to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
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

        let profile = ctx.profile.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut premeasured = HashMap::new();
            let candidates = collect_common_candidates_for_profile_with_cancel(
                &profile,
                &paths,
                &protected_ctx,
                Some(&mut premeasured),
                &cancel_bg,
            )?;
            let (mut items, mut total_files, mut total_bytes) = common_candidates_to_clean_items(
                candidates,
                &protected_ctx,
                Some(&premeasured),
                &excludes,
                &cancel_bg,
            )?;

            for trash_item in collect_empty_trash_items(&profile, &paths, &excludes, &cancel_bg)? {
                total_files = total_files.saturating_add(trash_item.file_count);
                total_bytes = total_bytes.saturating_add(trash_item.size_bytes);
                items.push(trash_item);
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.common", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Converts pure Linux temporary candidates across explicit roots into [`CleanItem`]s using the
/// same measurement, exclude filtering, and selection defaults as [`CommonSystemCleaner::scan`].
pub fn scan_linux_tmp_items_with_roots(
    paths: &StandardPaths,
    roots: &[LinuxTempRootSpec],
    open_paths_override: Option<&HashSet<PathBuf>>,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let linux_cands = collect_linux_tmp_candidates_with_roots_and_cancel(
        paths,
        roots,
        open_paths_override,
        cancel,
    )?;
    let candidates = linux_cands
        .into_iter()
        .map(|cand| CommonCandidate {
            label: cand.label,
            allowed_root: Some(cand.allowed_root),
            path: cand.path,
            risk: cand.risk,
            notes: Some(cand.notes),
        })
        .collect();
    let protected_ctx = shared_protected_scan_context(paths);
    let (items, _, _) =
        common_candidates_to_clean_items(candidates, &protected_ctx, None, excludes, cancel)?;
    Ok(items)
}

fn escape_find_path_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        #[cfg(unix)]
        let needs_escape = matches!(ch, '\\' | '*' | '?' | '[' | ']');
        #[cfg(not(unix))]
        let needs_escape = matches!(ch, '*' | '?' | '[' | ']');
        if needs_escape {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn common_candidates_to_clean_items(
    candidates: Vec<CommonCandidate>,
    protected_ctx: &ProtectedScanContext,
    premeasured: Option<&HashMap<PathBuf, (u64, u64)>>,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<(Vec<CleanItem>, u64, u64), CleanerError> {
    let mut items = Vec::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    for cand in candidates {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if is_excluded(&cand.path, excludes) || is_protected_cleaner_target(&cand.path) {
            continue;
        }
        let (size_bytes, file_count) = if let Some(&(b, f)) =
            premeasured.and_then(|map| map.get(&cand.path))
        {
            (b, f)
        } else {
            let Some(measured) = measure_dir_if_safe_for_clean(&cand.path, protected_ctx, cancel)?
            else {
                continue;
            };
            measured
        };
        if size_bytes == 0 && file_count == 0 {
            continue;
        }
        total_files = total_files.saturating_add(file_count);
        total_bytes = total_bytes.saturating_add(size_bytes);

        items.push(CleanItem {
            id: make_item_id("system.common", &cand.path.to_string_lossy()),
            cleaner_id: "system.common".to_string(),
            label: cand.label,
            path: cand.path,
            allowed_root: cand.allowed_root,
            size_bytes,
            file_count,
            category: CleanerCategory::System,
            risk: cand.risk,
            method: CleanMethod::FileDelete,
            selected_by_default: cand.risk == RiskLevel::Safe,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: cand.notes,
        });
    }

    Ok((items, total_files, total_bytes))
}

fn collect_empty_trash_items(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    match &profile.os {
        OsKind::Linux(_) => {
            let mut trash_roots = Vec::new();
            for tmpl in ["$XDG_DATA_HOME/Trash", "~/.local/share/Trash"] {
                if let Some(p) = paths.expand_template(tmpl) {
                    trash_roots.push(p);
                }
            }
            trash_roots.extend(paths.trash_dirs.iter().cloned());

            for trash_dir in trash_roots {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !is_real_dir(&trash_dir)
                    || !seen.insert(trash_dir.clone())
                    || is_excluded(&trash_dir, excludes)
                {
                    continue;
                }

                let mut subdirs = Vec::new();
                let mut total_bytes = 0u64;
                let mut total_files = 0u64;
                for sub in ["files", "info", "expunged"] {
                    let sub_path = trash_dir.join(sub);
                    if is_real_dir(&sub_path) {
                        let (b, f) = measure_path(&sub_path, cancel)?;
                        total_bytes = total_bytes.saturating_add(b);
                        total_files = total_files.saturating_add(f);
                        subdirs.push(sub_path);
                    }
                }
                if subdirs.is_empty() || (total_bytes == 0 && total_files == 0) {
                    continue;
                }

                let mut args = vec!["-P".to_string()];
                args.extend(subdirs.iter().map(|p| p.to_string_lossy().into_owned()));
                args.extend([
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-delete".to_string(),
                ]);

                items.push(CleanItem {
                    id: make_item_id(
                        "system.common",
                        &format!("empty_trash:{}", trash_dir.to_string_lossy()),
                    ),
                    cleaner_id: "system.common".to_string(),
                    label: "Empty User Trash".to_string(),
                    path: trash_dir,
                    allowed_root: None,
                    size_bytes: total_bytes,
                    file_count: total_files,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::CliCommand {
                        program: "find".to_string(),
                        args,
                    },
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some(
                        "Empties FreeDesktop Trash ({files,info,expunged}) directly without moving Trash into Trash"
                            .to_string(),
                    ),
                });
            }
        }
        OsKind::MacOs { .. } => {
            let mut trash_roots = Vec::new();
            if let Some(p) = paths.expand_template("~/.Trash") {
                trash_roots.push(p);
            }
            trash_roots.extend(paths.trash_dirs.iter().cloned());

            for trash_dir in trash_roots {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !is_real_dir(&trash_dir)
                    || !seen.insert(trash_dir.clone())
                    || is_excluded(&trash_dir, excludes)
                {
                    continue;
                }

                let has_user_entries = std::fs::read_dir(&trash_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|entry| entry.file_name().to_string_lossy() != ".localized");
                if !has_user_entries {
                    continue;
                }

                let (size_bytes, file_count) = measure_path(&trash_dir, cancel)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                let trash_str = trash_dir.to_string_lossy();
                let escaped_trash_base = escape_find_path_pattern(trash_str.trim_end_matches('/'));
                let top_localized_path = format!("{escaped_trash_base}/.localized");

                items.push(CleanItem {
                    id: make_item_id(
                        "system.common",
                        &format!("empty_trash:{}", trash_dir.to_string_lossy()),
                    ),
                    cleaner_id: "system.common".to_string(),
                    label: "Empty User Trash".to_string(),
                    path: trash_dir.clone(),
                    allowed_root: None,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::CliCommand {
                        program: "find".to_string(),
                        args: vec![
                            "-P".to_string(),
                            trash_dir.to_string_lossy().into_owned(),
                            "-mindepth".to_string(),
                            "1".to_string(),
                            "!".to_string(),
                            "-path".to_string(),
                            top_localized_path,
                            "-delete".to_string(),
                        ],
                    },
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some(
                        "Empties ~/.Trash contents directly without moving Trash into Trash"
                            .to_string(),
                    ),
                });
            }
        }
        OsKind::Windows { .. } => {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if let Some(stats) = query_windows_recycle_bin() {
                let trash_dir = paths
                    .trash_dirs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from(r"C:\$Recycle.Bin"));
                if let Some(item) = build_windows_recycle_bin_item(stats, trash_dir, excludes) {
                    items.push(item);
                }
            }
        }
    }

    Ok(items)
}

/// Measured Recycle Bin size and item count returned by [`parse_recycle_bin_query_result`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecycleBinStats {
    pub size_bytes: u64,
    pub item_count: u64,
}

/// Converts raw `SHQueryRecycleBinW` `(HRESULT, i64Size, i64NumItems)` outputs into
/// [`RecycleBinStats`], returning `None` on failure (`hr < 0`) or when the bin is empty.
#[must_use]
pub fn parse_recycle_bin_query_result(
    hr: i32,
    size_bytes: i64,
    num_items: i64,
) -> Option<RecycleBinStats> {
    if hr < 0 {
        return None;
    }
    let size = u64::try_from(size_bytes).unwrap_or(0);
    let count = u64::try_from(num_items).unwrap_or(0);
    if size == 0 && count == 0 {
        return None;
    }
    Some(RecycleBinStats {
        size_bytes: size,
        item_count: count.max(u64::from(size > 0)),
    })
}

/// Builds the [`CleanItem`] representing the Windows Recycle Bin from queried [`RecycleBinStats`].
#[must_use]
pub fn build_windows_recycle_bin_item(
    stats: RecycleBinStats,
    trash_dir: PathBuf,
    excludes: &[String],
) -> Option<CleanItem> {
    if stats.size_bytes == 0 && stats.item_count == 0 {
        return None;
    }
    if is_excluded(&trash_dir, excludes) {
        return None;
    }

    Some(CleanItem {
        id: make_item_id(
            "system.common",
            &format!("empty_trash:{}", trash_dir.to_string_lossy()),
        ),
        cleaner_id: "system.common".to_string(),
        label: "Empty Recycle Bin".to_string(),
        path: trash_dir,
        allowed_root: None,
        size_bytes: stats.size_bytes,
        file_count: stats.item_count.max(u64::from(stats.size_bytes > 0)),
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::NativeRecycleBin,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(
            "Empties the Windows Recycle Bin via native Shell API (SHEmptyRecycleBinW)".to_string(),
        ),
    })
}

#[cfg(target_os = "windows")]
fn query_windows_recycle_bin() -> Option<RecycleBinStats> {
    use windows_sys::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};

    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    // SAFETY: `pszRootPath` is null to query across all Recycle Bin drives, and `info`
    // is a properly initialized, stack-pinned `SHQUERYRBINFO` with `cbSize` set.
    let hr = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
    parse_recycle_bin_query_result(hr, info.i64Size, info.i64NumItems)
}

#[cfg(not(target_os = "windows"))]
fn query_windows_recycle_bin() -> Option<RecycleBinStats> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_recycle_bin_parser_and_item_builder() {
        assert_eq!(parse_recycle_bin_query_result(-2147467259, 1024, 2), None);
        assert_eq!(parse_recycle_bin_query_result(0, 0, 0), None);
        assert_eq!(parse_recycle_bin_query_result(0, -1, 0), None);

        let stats = parse_recycle_bin_query_result(0, 4096, 3).expect("non-empty bin");
        assert_eq!(
            stats,
            RecycleBinStats {
                size_bytes: 4096,
                item_count: 3,
            }
        );

        let size_only = parse_recycle_bin_query_result(0, 512, 0).expect("size-only bin");
        assert_eq!(size_only.item_count, 1);

        let item = build_windows_recycle_bin_item(stats, PathBuf::from(r"C:\$Recycle.Bin"), &[])
            .expect("recycle bin item");
        assert_eq!(item.cleaner_id, "system.common");
        assert_eq!(item.method, CleanMethod::NativeRecycleBin);
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert!(!item.selected_by_default);
        assert_eq!(item.size_bytes, 4096);
        assert_eq!(item.file_count, 3);

        assert!(
            build_windows_recycle_bin_item(
                stats,
                PathBuf::from(r"C:\$Recycle.Bin"),
                &[r"C:\$Recycle.Bin".to_string()],
            )
            .is_none()
        );
    }
}
