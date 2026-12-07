use std::collections::HashMap;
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
    measure_path, run_blocking_scan, shared_protected_scan_context,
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
            let Some(measured) = measure_dir_if_safe_for_clean(&path, protected_ctx, cancel)?
            else {
                continue;
            };
            if let Some(cache_map) = premeasured.as_deref_mut() {
                cache_map.insert(path.clone(), measured);
            }
            candidates.push(MacosCandidate {
                id_suffix: format!("cache:{name}"),
                label: format!("macOS Cache: {name}"),
                allowed_root: path.parent().map(Path::to_path_buf),
                path,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                notes: None,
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
            let Some(measured) = measure_dir_if_safe_for_clean(&path, protected_ctx, cancel)?
            else {
                continue;
            };
            if let Some(cache_map) = premeasured.as_deref_mut() {
                cache_map.insert(path.clone(), measured);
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
                requires_elevation: None,
                notes: None,
            });
        }
    }

    // Homebrew cache
    if profile.has_pkg_manager(PackageManager::Brew)
        && let Some(brew_cache) = paths.expand_template("~/Library/Caches/Homebrew")
    {
        candidates.push(MacosCandidate {
            id_suffix: "brew".to_string(),
            label: "Homebrew Cache".to_string(),
            allowed_root: None,
            path: brew_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "brew".to_string(),
                args: vec!["cleanup".to_string(), "--prune=all".to_string()],
            },
            requires_elevation: None,
            notes: Some("Runs brew cleanup --prune=all".to_string()),
        });
    }

    // .DS_Store files in top-level standard user directories
    for rel in ["Desktop", "Downloads", "Documents"] {
        let ds_store = paths.home.join(rel).join(".DS_Store");
        if std::fs::symlink_metadata(&ds_store)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            candidates.push(MacosCandidate {
                id_suffix: format!("ds_store:{rel}"),
                label: format!(".DS_Store ({rel})"),
                allowed_root: ds_store.parent().map(Path::to_path_buf),
                path: ds_store,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                notes: None,
            });
        }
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
                    (0, 1)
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
