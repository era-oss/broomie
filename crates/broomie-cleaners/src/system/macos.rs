use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus,
};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    ProtectedScanContext, emit_progress, expand_glob_path, is_excluded,
    is_protected_cleaner_target, is_real_dir, make_item_id, measure_dir_if_safe_for_clean,
    measure_dir_if_safe_for_clean_with_ownership, measure_path, run_blocking_scan,
    shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// macOS-specific system cleaner (Library Caches, Logs, DiagnosticReports, Homebrew, Time Machine, `.DS_Store`).
pub struct MacosSystemCleaner;

/// Pure candidate descriptor for macOS system cleaners (testable on all hosts).
#[derive(Debug, Clone)]
pub struct MacosCandidate {
    pub id_suffix: String,
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub risk: RiskLevel,
    pub method: CleanMethod,
    pub requires_elevation: Option<ElevationPlan>,
    pub notes: Option<String>,
}

/// Directories under `~/Library/Caches` managed by dedicated browser, app, or dev cleaners,
/// Apple system/CoreML daemons, virtualization containers, or EDR/MDM security tools so
/// `system.macos` never double-counts, bypasses active guards, or disrupts endpoint security.
const MACOS_SKIPPED_CACHE_NAMES: &[&str] = &[
    "Homebrew",
    "CloudKit",
    "FamilyCircle",
    "GeoServices",
    "Google",
    "Microsoft Edge",
    "Arc",
    "Vivaldi",
    "com.operasoftware.Opera",
    "Firefox",
    "BraveSoftware",
    "Chromium",
    "zen",
    "com.spotify.client",
    "com.microsoft.VSCode",
    "com.hnc.Discord",
    "com.tinyspeck.slackmacgap",
    "com.todesktop.230313mzl4w4u92",
    "claude-cli-nodejs",
    "com.anthropic.claudefordesktop",
    "com.anthropic.claudefordesktop.ShipIt",
    "codex",
    "com.openai.codex",
    "Antigravity",
    "dev.warp.Warp-Stable",
    "aider",
    "amp",
    "crush",
    "devin",
    "factory",
    "gemini",
    "openhands",
    "openclaw",
    "com.conductor.app",
    "superset",
    "claude-squad",
    "vibe-kanban",
    "gastown",
    "pi-coding-agent",
    "vibe",
    "qwen-code",
    "augment",
    "chrome-devtools-mcp",
    "fastembed",
    "chroma",
    "JetBrains",
    "CocoaPods",
    "Mozilla.sccache",
    "go-build",
    "golangci-lint",
    "Yarn",
    "ms-playwright",
    "puppeteer",
    "Cypress",
    "pip",
    "uv",
    "pypoetry",
    "composer",
    "ccache",
    "ruff",
    "mypy",
    "pre-commit",
    "prek",
    "turbo",
    "deno",
    "zig",
    "opencode",
    // CoreML compiled bundle cache
    "com.apple.e5rt.e5bundlecache",
    // EDR / MDM / endpoint security vendors
    "CrowdStrike",
    "SentinelOne",
    "Jamf",
    "ESET",
    "GlobalProtect",
    "Cisco",
    // Dedicated app/dev rule caches
    "com.microsoft.OneDrive",
    "com.microsoft.OneDriveUpdater",
    "com.google.drivefs",
    "com.getdropbox.dropbox",
    "com.utmapp.UTM",
    "com.parallels.desktop.console",
    "com.vmware.fusion",
    "lima",
    "com.valvesoftware.steam",
    "dev.zed.Zed",
    "com.sublimetext.4",
    "com.sublimetext.3",
    "ru.keepcoder.Telegram",
    "Thunderbird",
    "copilot",
    "gh",
    "mise",
    "llama.cpp",
    "mlx",
    "orca",
    "node",
    "nx",
    "pnpm",
    "bun",
    "trivy",
    "bazel",
    "nix",
    "mamba",
    "micromamba",
];

const MACOS_SKIPPED_CACHE_PREFIXES: &[&str] = &[
    "com.apple.",
    "com.crowdstrike.",
    "com.sentinelone.",
    "com.jamf.",
    "com.eset.",
    "com.paloaltonetworks.",
    "com.cisco.",
];

const MACOS_SKIPPED_LOG_NAMES: &[&str] = &[
    "JetBrains",
    "OneDrive",
    "com.microsoft.OneDrive",
    "com.microsoft.OneDriveUpdater",
    "Zed",
    "dev.zed.Zed",
    "VMware",
    "VMware Fusion",
    "com.vmware.fusion",
    "Claude",
    "Codex",
    "Antigravity",
    "Windsurf",
    "Trae",
    "Void",
    "Kiro",
    "Orca",
    "Conductor",
    "Superset",
    "Dropbox",
    "CrowdStrike",
    "SentinelOne",
    "Jamf",
    "ESET",
    "GlobalProtect",
    "Cisco",
];

const MACOS_SKIPPED_LOG_PREFIXES: &[&str] = &[
    "com.apple.",
    "com.jetbrains.",
    "com.microsoft.onedrive",
    "dev.zed.",
    "com.vmware.",
    "warp.log",
    "com.crowdstrike.",
    "com.sentinelone.",
    "com.jamf.",
    "com.eset.",
    "com.paloaltonetworks.",
    "com.cisco.",
];

/// Returns `true` if a `~/Library/Logs/<name>` entry must be skipped by `system.macos`.
pub fn should_skip_macos_library_log(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("dev.orbstack") {
        return true;
    }
    if MACOS_SKIPPED_LOG_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    MACOS_SKIPPED_LOG_NAMES
        .iter()
        .any(|skipped| skipped.eq_ignore_ascii_case(name))
}

/// Returns `true` if a `~/Library/Caches/<name>` entry must be skipped by `system.macos`.
pub fn should_skip_macos_library_cache(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("dev.orbstack") {
        return true;
    }
    if MACOS_SKIPPED_CACHE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    MACOS_SKIPPED_CACHE_NAMES
        .iter()
        .any(|skipped| skipped.eq_ignore_ascii_case(name))
}

/// Builds macOS system cleaner candidates from [`PlatformProfile`] and [`StandardPaths`].
pub fn collect_macos_candidates(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<MacosCandidate> {
    let protected_ctx = shared_protected_scan_context(paths);
    collect_macos_candidates_inner(
        profile,
        paths,
        &protected_ctx,
        None,
        &CancellationToken::new(),
    )
    .unwrap_or_default()
}

/// Resolves optional elevation plan + note when a macOS cleaner path cannot be removed unprivileged.
fn resolve_macos_file_delete_elevation(
    profile: &PlatformProfile,
    needs_elev: bool,
    path_needs_elev: bool,
    path: &Path,
    description: String,
    elevated_note: Option<&str>,
) -> Option<(Option<ElevationPlan>, Option<String>)> {
    if !needs_elev || !path_needs_elev {
        return Some((None, None));
    }
    let path_str = path.to_string_lossy();
    let plan = ElevationPlan::for_command(profile, "rm", &["-rf", path_str.as_ref()], description)?;
    Some((Some(plan), elevated_note.map(str::to_string)))
}

fn collect_macos_candidates_inner(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    protected_ctx: &ProtectedScanContext,
    mut premeasured: Option<&mut HashMap<PathBuf, (u64, u64)>>,
    cancel: &CancellationToken,
) -> Result<Vec<MacosCandidate>, CleanerError> {
    if !matches!(profile.os, OsKind::MacOs { .. }) {
        return Ok(Vec::new());
    }

    let needs_elev = profile.privilege != PrivilegeLevel::Root;
    let mut candidates = Vec::new();

    // ~/Library/Caches/*
    if let Some(caches_glob) = paths.expand_template("~/Library/Caches/*")
        && let Ok(matched) = expand_glob_path(&caches_glob)
    {
        for path in matched {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if should_skip_macos_library_cache(&name) || is_protected_cleaner_target(&path) {
                continue;
            }
            let Some(measured) =
                measure_dir_if_safe_for_clean_with_ownership(&path, protected_ctx, cancel)?
            else {
                continue;
            };
            let Some((requires_elevation, notes)) = resolve_macos_file_delete_elevation(
                profile,
                needs_elev,
                measured.requires_elevation,
                &path,
                format!("Clean elevated macOS cache: {name}"),
                Some(
                    "Requires administrator privileges (owned by another user or non-writable parent)",
                ),
            ) else {
                continue;
            };
            if let Some(cache_map) = premeasured.as_deref_mut() {
                cache_map.insert(path.clone(), (measured.bytes, measured.files));
            }
            candidates.push(MacosCandidate {
                id_suffix: format!("cache:{name}"),
                label: format!("macOS Cache: {name}"),
                allowed_root: path.parent().map(Path::to_path_buf),
                path,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation,
                notes,
            });
        }
    }

    // ~/Library/Logs
    if let Some(logs_dir) = paths.expand_template("~/Library/Logs")
        && is_real_dir(&logs_dir)
        && let Ok(entries) = std::fs::read_dir(&logs_dir)
    {
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let path = entry.path();
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if should_skip_macos_library_log(&name) || is_protected_cleaner_target(&path) {
                continue;
            }
            let Some(measured) =
                measure_dir_if_safe_for_clean_with_ownership(&path, protected_ctx, cancel)?
            else {
                continue;
            };
            let Some((requires_elevation, notes)) = resolve_macos_file_delete_elevation(
                profile,
                needs_elev,
                measured.requires_elevation,
                &path,
                format!("Clean elevated macOS logs: {name}"),
                Some(
                    "Requires administrator privileges (owned by another user or non-writable parent)",
                ),
            ) else {
                continue;
            };
            if let Some(cache_map) = premeasured.as_deref_mut() {
                cache_map.insert(path.clone(), (measured.bytes, measured.files));
            }
            let is_diag = name == "DiagnosticReports";
            candidates.push(MacosCandidate {
                id_suffix: format!("log:{name}"),
                label: if is_diag {
                    "macOS DiagnosticReports".to_string()
                } else {
                    format!("macOS Logs: {name}")
                },
                allowed_root: Some(logs_dir.clone()),
                path,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation,
                notes,
            });
        }
    }

    // Homebrew cache (respects HOMEBREW_CACHE, ~/Library/Caches/Homebrew, and /Library/Caches/Homebrew)
    if profile.has_pkg_manager(PackageManager::Brew) {
        let brew_cache_env = std::env::var_os("HOMEBREW_CACHE");
        let system_brew_cache = Path::new("/Library/Caches/Homebrew");
        if let Some(brew_cache) =
            resolve_homebrew_cache_dir(paths, brew_cache_env.as_deref(), system_brew_cache)
        {
            candidates.push(MacosCandidate {
                id_suffix: "brew".to_string(),
                label: "Homebrew Cache".to_string(),
                allowed_root: None,
                path: brew_cache.clone(),
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "brew".to_string(),
                    args: vec!["cleanup".to_string(), "--prune=all".to_string()],
                },
                requires_elevation: None,
                notes: Some("Runs brew cleanup --prune=all".to_string()),
            });

            if paths.is_real_home()
                && brew_cache != system_brew_cache
                && is_real_dir(system_brew_cache)
                && let Some(measured) = measure_dir_if_safe_for_clean_with_ownership(
                    system_brew_cache,
                    protected_ctx,
                    cancel,
                )?
                && let Some((elev, _)) = resolve_macos_file_delete_elevation(
                    profile,
                    needs_elev,
                    measured.requires_elevation,
                    system_brew_cache,
                    "Clean Homebrew System Cache (/Library/Caches/Homebrew)".to_string(),
                    None,
                )
            {
                if let Some(cache_map) = premeasured {
                    cache_map.insert(
                        system_brew_cache.to_path_buf(),
                        (measured.bytes, measured.files),
                    );
                }
                candidates.push(MacosCandidate {
                    id_suffix: "brew_system".to_string(),
                    label: "Homebrew System Cache (/Library/Caches/Homebrew)".to_string(),
                    allowed_root: system_brew_cache.parent().map(Path::to_path_buf),
                    path: system_brew_cache.to_path_buf(),
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    requires_elevation: elev,
                    notes: Some("System-wide Homebrew download cache".to_string()),
                });
            }
        }
    }

    // .DS_Store files in top-level standard user directories
    for rel in ["Desktop", "Downloads", "Documents"] {
        let ds_store = paths.home.join(rel).join(".DS_Store");
        if std::fs::symlink_metadata(&ds_store)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            #[cfg(unix)]
            let ds_elev_res = crate::fs_util::path_requires_elevation_for_uid(
                &ds_store,
                nix::unistd::geteuid().as_raw(),
            );
            #[cfg(not(unix))]
            let ds_elev_res: Result<bool, ()> = Ok(false);
            let Ok(ds_needs_elev) = ds_elev_res else {
                continue;
            };
            let Some((requires_elevation, _)) = resolve_macos_file_delete_elevation(
                profile,
                needs_elev,
                ds_needs_elev,
                &ds_store,
                format!("Remove protected .DS_Store ({rel})"),
                None,
            ) else {
                continue;
            };
            candidates.push(MacosCandidate {
                id_suffix: format!("ds_store:{rel}"),
                label: format!(".DS_Store ({rel})"),
                allowed_root: ds_store.parent().map(Path::to_path_buf),
                path: ds_store,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation,
                notes: None,
            });
        }
    }

    // MacPorts distfiles & logs (when running against real macOS root)
    if paths.is_real_home() {
        candidates.extend(collect_macports_candidates_in(
            profile,
            Path::new("/opt/local/var/macports"),
        ));
    }

    // Time Machine local snapshots (only if tmutil exists or root volume is present on macOS)
    if std::fs::symlink_metadata("/usr/bin/tmutil").is_ok_and(|m| !m.file_type().is_symlink()) {
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "tmutil",
                &["thinlocalsnapshots", "/", "10737418240", "4"],
                "Thin Time Machine local snapshots",
            )
        } else {
            None
        };
        candidates.push(MacosCandidate {
            id_suffix: "tmutil".to_string(),
            label: "Time Machine Local Snapshots".to_string(),
            path: PathBuf::from("/"),
            allowed_root: None,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "tmutil".to_string(),
                args: vec![
                    "thinlocalsnapshots".to_string(),
                    "/".to_string(),
                    "10737418240".to_string(),
                    "4".to_string(),
                ],
            },
            requires_elevation: elevation,
            notes: Some("Thins local APFS snapshots via tmutil".to_string()),
        });
    }

    Ok(candidates)
}

/// Collects MacPorts `distfiles` and `logs` cache candidates under `macports_var_dir`
/// (typically `/opt/local/var/macports`).
pub fn collect_macports_candidates_in(
    profile: &PlatformProfile,
    macports_var_dir: &Path,
) -> Vec<MacosCandidate> {
    if !matches!(profile.os, OsKind::MacOs { .. }) {
        return Vec::new();
    }
    let needs_elev = profile.privilege != PrivilegeLevel::Root;
    let mut out = Vec::new();
    for (sub, id_suffix, label, notes) in [
        (
            "distfiles",
            "macports_distfiles",
            "MacPorts Distfiles Cache",
            "MacPorts downloaded source tarballs (/opt/local/var/macports/distfiles)",
        ),
        (
            "logs",
            "macports_logs",
            "MacPorts Build Logs",
            "MacPorts port build logs (/opt/local/var/macports/logs)",
        ),
    ] {
        let dir = macports_var_dir.join(sub);
        if !is_real_dir(&dir) {
            continue;
        }
        let dir_str = dir.to_string_lossy().into_owned();
        let args = vec![
            dir_str,
            "-mindepth".to_string(),
            "1".to_string(),
            "-delete".to_string(),
        ];
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let elevation = if needs_elev {
            ElevationPlan::for_command(profile, "find", &arg_refs, label)
        } else {
            None
        };
        out.push(MacosCandidate {
            id_suffix: id_suffix.to_string(),
            label: label.to_string(),
            path: dir,
            allowed_root: None,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args,
            },
            requires_elevation: elevation,
            notes: Some(notes.to_string()),
        });
    }
    out
}

#[async_trait]
impl CleanerModule for MacosSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.macos".to_string(),
            name: "macOS System & Homebrew Caches".to_string(),
            description:
                "~/Library/Caches, ~/Library/Logs, DiagnosticReports, Homebrew, .DS_Store, and Time Machine"
                    .to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        match &profile.os {
            OsKind::MacOs { .. } => SupportStatus::Supported,
            _ => SupportStatus::Unavailable {
                reason: "macOS system cleaner only applies on macOS".to_string(),
            },
        }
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
            let candidates = collect_macos_candidates_inner(
                &profile,
                &paths,
                &protected_ctx,
                Some(&mut premeasured),
                &cancel_bg,
            )?;
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for cand in candidates {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cand.path, &excludes)
                    || (matches!(cand.method, CleanMethod::FileDelete)
                        && is_protected_cleaner_target(&cand.path))
                {
                    continue;
                }

                let (size_bytes, file_count) = if cand.id_suffix == "tmutil" {
                    match resolve_tmutil_snapshot_stats(estimate_tmutil_local_snapshots()) {
                        Some(stats) => stats,
                        None => continue,
                    }
                } else if let Some(&(b, f)) = premeasured.get(&cand.path) {
                    (b, f)
                } else if matches!(cand.method, CleanMethod::FileDelete) {
                    let Some(measured) =
                        measure_dir_if_safe_for_clean(&cand.path, &protected_ctx, &cancel_bg)?
                    else {
                        continue;
                    };
                    measured
                } else {
                    measure_path(&cand.path, &cancel_bg)?
                };

                if size_bytes == 0
                    && file_count == 0
                    && matches!(cand.method, CleanMethod::FileDelete)
                {
                    continue;
                }

                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default =
                    cand.requires_elevation.is_none() && cand.risk == RiskLevel::Safe;

                items.push(CleanItem {
                    id: make_item_id("system.macos", &cand.id_suffix),
                    cleaner_id: "system.macos".to_string(),
                    label: cand.label,
                    path: cand.path,
                    allowed_root: cand.allowed_root,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: cand.risk,
                    method: cand.method,
                    selected_by_default,
                    requires_elevation: cand.requires_elevation,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: cand.notes,
                });
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.macos", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Resolves the active Homebrew cache directory, honoring `HOMEBREW_CACHE` first, then
/// `~/Library/Caches/Homebrew`, and falling back to `/Library/Caches/Homebrew` when present.
pub fn resolve_homebrew_cache_dir(
    paths: &StandardPaths,
    homebrew_cache_env: Option<&OsStr>,
    system_brew_cache: &Path,
) -> Option<PathBuf> {
    if let Some(raw) = homebrew_cache_env
        && !raw.is_empty()
    {
        let env_path = PathBuf::from(raw);
        let has_parent_dir = env_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        let isolated_ok = paths.is_real_home()
            || (!has_parent_dir && broomie_platform::path_starts_with(&env_path, &paths.home));
        if env_path.is_absolute()
            && !has_parent_dir
            && isolated_ok
            && !std::fs::symlink_metadata(&env_path).is_ok_and(|m| m.file_type().is_symlink())
            && (is_real_dir(&env_path) || !env_path.exists())
        {
            return Some(env_path);
        }
    }

    let user_brew = paths.expand_template("~/Library/Caches/Homebrew");
    if let Some(ref p) = user_brew
        && is_real_dir(p)
    {
        return user_brew;
    }

    if paths.is_real_home() && is_real_dir(system_brew_cache) {
        return Some(system_brew_cache.to_path_buf());
    }

    user_brew
}

fn parse_apfs_bytes_after_colon(line: &str) -> Option<u64> {
    let (_, rhs) = line.split_once(':')?;
    let trimmed = rhs.trim();
    let first_tok = trimmed.split_whitespace().next()?;
    if let Ok(val) = first_tok.replace(',', "").parse::<u64>()
        && trimmed.contains(" B")
    {
        return Some(val);
    }
    first_tok.replace(',', "").parse::<u64>().ok()
}

/// Parses `tmutil listlocalsnapshots` and optional `diskutil apfs list` outputs to estimate
/// `(snapshot_bytes, snapshot_count)` for Time Machine local APFS snapshots.
pub fn parse_tmutil_and_apfs_snapshot_estimate(
    tmutil_output: &str,
    apfs_output: Option<&str>,
) -> (u64, u64) {
    let mut snapshot_names = HashSet::new();
    for line in tmutil_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Snapshots for ")
            || trimmed.starts_with("No local snapshots")
        {
            continue;
        }
        let name = trimmed.split_whitespace().next().unwrap_or("").trim();
        if !name.is_empty() && name.contains('.') {
            snapshot_names.insert(name.to_string());
        }
    }

    let count = snapshot_names.len() as u64;
    if count == 0 {
        return (0, 0);
    }

    let mut snapshot_bytes = 0u64;
    if let Some(raw_apfs) = apfs_output {
        for raw_line in raw_apfs.lines() {
            let line = raw_line
                .trim()
                .trim_start_matches(['|', '+', '-', '>', '<'])
                .trim();
            if (line.starts_with("Snapshot Size:") || line.starts_with("Size:"))
                && let Some(bytes) = parse_apfs_bytes_after_colon(line)
            {
                snapshot_bytes = snapshot_bytes.saturating_add(bytes);
            }
        }
    }

    (snapshot_bytes, count)
}

fn resolve_tmutil_snapshot_stats(estimate: Option<(u64, u64)>) -> Option<(u64, u64)> {
    match estimate {
        Some((_, 0)) => None,
        Some((bytes, count)) => Some((bytes, count)),
        None => None,
    }
}

fn estimate_tmutil_local_snapshots() -> Option<(u64, u64)> {
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;

        use broomie_platform::run_command_bounded;

        let mut combined_tmutil = String::new();
        let mut any_ok = false;
        for target in ["/", "/System/Volumes/Data"] {
            if target != "/" && !Path::new(target).exists() {
                continue;
            }
            if let Ok(out) = run_command_bounded(
                "tmutil",
                &["listlocalsnapshots", target],
                &[],
                Duration::from_secs(2),
                256 * 1024,
            ) && out.status.success()
            {
                any_ok = true;
                combined_tmutil.push_str(&String::from_utf8_lossy(&out.stdout));
                combined_tmutil.push('\n');
            }
        }
        if !any_ok {
            return None;
        }

        let apfs_out = run_command_bounded(
            "diskutil",
            &["apfs", "list"],
            &[],
            Duration::from_secs(2),
            512 * 1024,
        )
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

        Some(parse_tmutil_and_apfs_snapshot_estimate(
            &combined_tmutil,
            apfs_out.as_deref(),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn homebrew_cache_resolution_honors_env_and_system_fallback() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let custom_cache = home.join("custom-brew-cache");
        let user_cache = home.join("Library/Caches/Homebrew");
        let sys_cache = tmp.path().join("Library/Caches/Homebrew");
        std::fs::create_dir_all(&custom_cache).unwrap();
        std::fs::create_dir_all(&user_cache).unwrap();
        std::fs::create_dir_all(&sys_cache).unwrap();

        let paths = StandardPaths::for_home(home);
        assert_eq!(
            resolve_homebrew_cache_dir(&paths, Some(custom_cache.as_os_str()), &sys_cache),
            Some(custom_cache)
        );
        assert_eq!(
            resolve_homebrew_cache_dir(&paths, None, &sys_cache),
            Some(user_cache)
        );
    }

    #[test]
    fn tmutil_snapshot_parser_extracts_count_and_snapshot_bytes() {
        let tm = "\
Snapshots for disk3s5 on /:
com.apple.TimeMachine.2026-12-01-100000.local
com.apple.TimeMachine.2026-12-02-100000.local
";
        let apfs = "\
|   Snapshot Size:          1073741824 B (1.07 GB)
|   Snapshot Size:          536870912 B (536.9 MB)
";
        assert_eq!(
            parse_tmutil_and_apfs_snapshot_estimate(tm, Some(apfs)),
            (1_610_612_736, 2)
        );
        assert_eq!(
            parse_tmutil_and_apfs_snapshot_estimate("No local snapshots found\n", None),
            (0, 0)
        );
        assert_eq!(resolve_tmutil_snapshot_stats(Some((0, 0))), None);
        assert_eq!(resolve_tmutil_snapshot_stats(None), None);
        assert_eq!(
            resolve_tmutil_snapshot_stats(Some((1024, 2))),
            Some((1024, 2))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn macos_user_cache_unwritable_parent_requires_elevation_and_deselects_default() {
        use std::os::unix::fs::PermissionsExt;

        if nix::unistd::geteuid().is_root() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let caches_dir = home.join("Library/Caches");
        let normal_cache = caches_dir.join("NormalApp");
        std::fs::create_dir_all(&normal_cache).unwrap();
        std::fs::write(normal_cache.join("cache.bin"), vec![1u8; 2048]).unwrap();

        let paths = StandardPaths::for_home(home);
        let profile = PlatformProfile {
            os: OsKind::MacOs {
                version: "27.2.1".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "mac".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![broomie_platform::ElevationTool::Osascript],
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 30,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let cancel = CancellationToken::new();

        // 1. Normal writable ~/Library/Caches/* entry is unprivileged and selected by default.
        let writable_items = MacosSystemCleaner.scan(&ctx, &cancel).await.unwrap();
        let normal = writable_items
            .iter()
            .find(|i| i.path.ends_with("NormalApp"))
            .expect("NormalApp cache item");
        assert!(normal.requires_elevation.is_none());
        assert!(normal.selected_by_default);

        // 2. Entry in an unwritable caches parent requires elevation and is deselected by default.
        let tv_cache = caches_dir.join("TeamViewer Host");
        std::fs::create_dir_all(&tv_cache).unwrap();
        std::fs::write(tv_cache.join("tv.log"), vec![2u8; 4096]).unwrap();
        std::fs::set_permissions(&caches_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let locked_items = MacosSystemCleaner.scan(&ctx, &cancel).await.unwrap();
        std::fs::set_permissions(&caches_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let tv = locked_items
            .iter()
            .find(|i| i.path.ends_with("TeamViewer Host"))
            .expect("TeamViewer Host cache item");
        assert!(
            tv.requires_elevation.is_some(),
            "cache under unwritable parent must require elevation instead of failing Trash"
        );
        assert!(
            !tv.selected_by_default,
            "elevated cache must not be selected by default for Smart Care"
        );
    }

    #[test]
    fn resolve_homebrew_cache_dir_rejects_parent_dir_traversal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let fallback_brew = home.join("Library/Caches/Homebrew");
        std::fs::create_dir_all(&fallback_brew).unwrap();
        let paths = StandardPaths::for_home(home.clone());
        let escaping = home.join("cache").join("..").join("..").join("outside");
        let resolved = resolve_homebrew_cache_dir(
            &paths,
            Some(escaping.as_os_str()),
            Path::new("/nonexistent/brew"),
        );
        assert_eq!(resolved, Some(fallback_brew));
    }
}
