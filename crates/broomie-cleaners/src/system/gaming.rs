//! Gaming launchers, GPU shader caches, Steam Proton compatdata (with save-game protection),
//! uninstalled Flatpak `~/.var/app` orphans, and disabled Snap revisions.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir,
    is_symlink_or_reparse_point, list_processes_blocking_safe, make_item_id, matching_process_pids,
    measure_dir_if_safe_for_clean, normalize_lexical_path, run_blocking_scan,
    run_walk_with_serial_fallback, shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Steam Proton `compatdata` save-game guard classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SteamCompatdataGuardStatus {
    /// App is currently installed (`appmanifest_<appid>.acf` exists in a Steam library).
    Installed,
    /// Orphaned `compatdata`, protected because unbacked local save files were detected.
    ProtectedLocalSaves { sample_paths: Vec<PathBuf> },
    /// Orphaned `compatdata` safe to offer as `Caution` (no unbacked local saves or Steam Cloud verified).
    OrphanCleanable { steam_cloud_verified: bool },
}

/// Discovered Steam Proton `compatdata` entry with save-game guard outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteamCompatdataEntry {
    pub appid: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub guard: SteamCompatdataGuardStatus,
}

/// Aggregated Steam gaming cache & Proton `compatdata` inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteamGamingInventory {
    pub installed_appids: Vec<String>,
    pub shadercache_paths: Vec<(String, PathBuf, u64, u64)>,
    pub compatdata_entries: Vec<SteamCompatdataEntry>,
    pub protected_compatdata: Vec<SteamCompatdataEntry>,
}

/// Gaming & Linux sandbox cleaner module.
pub struct GamingSandboxesCleaner;

#[async_trait]
impl CleanerModule for GamingSandboxesCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.gaming_sandboxes".to_string(),
            name: "Gaming, Shader Caches & Sandbox Remnants".to_string(),
            description: "Steam shadercache & orphaned Proton compatdata (save-protected), Epic/Lutris/Heroic/Bottles/PrismLauncher, Mesa/Vulkan/NVIDIA shader caches, uninstalled Flatpak data, and disabled Snap revisions".to_string(),
            category: CleanerCategory::App,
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

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let paths = ctx.paths.clone();
        let profile = ctx.profile.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut items = Vec::new();
            let mut seen_paths = HashSet::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            // 1. Steam shadercache & orphaned Proton compatdata (save-game guarded).
            let steam_roots = discover_steam_roots(&paths, &profile);
            let steam_inv = scan_steam_gaming_inventory_with_roots(&steam_roots, &cancel_bg)?;
            let steam_procs = vec![
                "steam".to_string(),
                "steam.exe".to_string(),
                "steam_osx".to_string(),
                "gamescope".to_string(),
            ];
            let steam_pids = matching_process_pids(&procs, &steam_procs);

            for (appid, shader_dir, size_bytes, file_count) in steam_inv.shadercache_paths {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&shader_dir, &excludes)
                    || is_protected_cleaner_target(&shader_dir)
                    || !seen_paths.insert(shader_dir.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);
                items.push(CleanItem {
                    id: make_item_id(
                        "system.gaming_sandboxes",
                        &format!("steam_shader:{appid}:{}", shader_dir.display()),
                    ),
                    cleaner_id: "system.gaming_sandboxes".to_string(),
                    label: format!("Steam Shader Cache (App {appid})"),
                    allowed_root: shader_dir.parent().map(Path::to_path_buf),
                    path: shader_dir,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::App,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: steam_pids.is_empty(),
                    requires_elevation: None,
                    active_pids: steam_pids.clone(),
                    activity: None,
                    guard_process_names: steam_procs.clone(),
                    guard_app_label: Some("Steam".to_string()),
                    notes: Some(
                        "Compiled Steam shader cache; safely regenerated on next game launch"
                            .to_string(),
                    ),
                });
            }

            for entry in steam_inv.compatdata_entries {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let SteamCompatdataGuardStatus::OrphanCleanable {
                    steam_cloud_verified,
                } = entry.guard
                else {
                    continue;
                };
                if is_excluded(&entry.path, &excludes)
                    || is_protected_cleaner_target(&entry.path)
                    || !seen_paths.insert(entry.path.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(entry.file_count);
                total_bytes = total_bytes.saturating_add(entry.size_bytes);
                let guard_note = if steam_cloud_verified {
                    "Orphaned Proton compatdata (no appmanifest; Steam Cloud sync marker present)"
                } else {
                    "Orphaned Proton compatdata (no appmanifest; no local save files detected)"
                };
                items.push(CleanItem {
                    id: make_item_id(
                        "system.gaming_sandboxes",
                        &format!("proton_compatdata:{}", entry.appid),
                    ),
                    cleaner_id: "system.gaming_sandboxes".to_string(),
                    label: format!("Orphaned Proton Compatdata (App {})", entry.appid),
                    allowed_root: entry.path.parent().map(Path::to_path_buf),
                    path: entry.path,
                    size_bytes: entry.size_bytes,
                    file_count: entry.file_count,
                    category: CleanerCategory::Remnant,
                    risk: RiskLevel::Caution,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: steam_pids.clone(),
                    activity: None,
                    guard_process_names: steam_procs.clone(),
                    guard_app_label: Some("Steam Proton".to_string()),
                    notes: Some(guard_note.to_string()),
                });
            }

            // 2. Gaming launchers & Linux Mesa/Vulkan/NVIDIA shader caches.
            struct LauncherCacheSpec<'a> {
                label: &'a str,
                templates: &'a [&'a str],
                procs: &'a [&'a str],
                app_label: &'a str,
                risk: RiskLevel,
                notes: &'a str,
            }

            const SPECS: &[LauncherCacheSpec<'_>] = &[
                LauncherCacheSpec {
                    label: "Heroic Games Launcher Caches",
                    templates: &[
                        "$XDG_CONFIG_HOME/heroic/Cache",
                        "$XDG_CONFIG_HOME/heroic/GPUCache",
                        "$XDG_CONFIG_HOME/heroic/Code Cache",
                        "~/.var/app/com.heroicgameslauncher.hgl/config/heroic/Cache",
                        "~/.var/app/com.heroicgameslauncher.hgl/config/heroic/GPUCache",
                        "~/Library/Application Support/heroic/Cache",
                        "%APPDATA%/heroic/Cache",
                        "%APPDATA%/heroic/GPUCache",
                    ],
                    procs: &["heroic", "Heroic", "Heroic.exe"],
                    app_label: "Heroic",
                    risk: RiskLevel::Safe,
                    notes: "Heroic HTTP/GPU caches only; installed games and prefixes are untouched",
                },
                LauncherCacheSpec {
                    label: "Lutris Cache",
                    templates: &[
                        "$XDG_CACHE_HOME/lutris",
                        "~/.cache/lutris",
                        "~/.var/app/net.lutris.Lutris/cache/lutris",
                    ],
                    procs: &["lutris"],
                    app_label: "Lutris",
                    risk: RiskLevel::Safe,
                    notes: "Lutris runner/installer cache only; Wine prefixes and games are untouched",
                },
                LauncherCacheSpec {
                    label: "Bottles Cache & Temp",
                    templates: &[
                        "~/.var/app/com.usebottles.bottles/cache",
                        "$XDG_DATA_HOME/bottles/temp",
                        "~/.local/share/bottles/temp",
                    ],
                    procs: &["bottles"],
                    app_label: "Bottles",
                    risk: RiskLevel::Safe,
                    notes: "Bottles temporary installers/cache only; bottle prefixes are untouched",
                },
                LauncherCacheSpec {
                    label: "PrismLauncher Caches & Logs",
                    templates: &[
                        "$XDG_CACHE_HOME/PrismLauncher",
                        "~/.cache/PrismLauncher",
                        "$XDG_DATA_HOME/PrismLauncher/logs",
                        "~/.local/share/PrismLauncher/logs",
                        "~/.var/app/org.prismlauncher.PrismLauncher/cache",
                        "~/Library/Application Support/PrismLauncher/logs",
                        "%APPDATA%/PrismLauncher/logs",
                    ],
                    procs: &["prismlauncher", "PrismLauncher", "prismlauncher.exe"],
                    app_label: "PrismLauncher",
                    risk: RiskLevel::Safe,
                    notes: "PrismLauncher caches and logs only; Minecraft instances and saves are untouched",
                },
                LauncherCacheSpec {
                    label: "Epic Games Launcher Caches & Logs",
                    templates: &[
                        "%LOCALAPPDATA%/EpicGamesLauncher/Saved/webcache",
                        "%LOCALAPPDATA%/EpicGamesLauncher/Saved/webcache_4147",
                        "%LOCALAPPDATA%/EpicGamesLauncher/Saved/webcache_4430",
                        "%LOCALAPPDATA%/EpicGamesLauncher/Saved/Logs",
                        "~/Library/Caches/com.epicgames.EpicGamesLauncher",
                        "~/Library/Logs/Unreal Engine/EpicGamesLauncher",
                    ],
                    procs: &["EpicGamesLauncher", "EpicGamesLauncher.exe"],
                    app_label: "Epic Games Launcher",
                    risk: RiskLevel::Safe,
                    notes: "Epic Games Launcher webcache and logs only; installed games are untouched",
                },
                LauncherCacheSpec {
                    label: "Linux Mesa / Vulkan / NVIDIA Shader Cache",
                    templates: &[
                        "$XDG_CACHE_HOME/mesa_shader_cache",
                        "~/.cache/mesa_shader_cache",
                        "$XDG_CACHE_HOME/mesa_shader_cache_db",
                        "~/.cache/mesa_shader_cache_db",
                        "$XDG_CACHE_HOME/radv_builtin_shaders64",
                        "~/.cache/radv_builtin_shaders64",
                        "$XDG_CACHE_HOME/nvidia/GLCache",
                        "~/.cache/nvidia/GLCache",
                        "~/.nv/ComputeCache",
                        "~/.nv/GLCache",
                        "$XDG_CACHE_HOME/vulkan",
                        "~/.cache/vulkan",
                        "$XDG_CACHE_HOME/AMD/DxCache",
                    ],
                    procs: &[],
                    app_label: "GPU Shader Cache",
                    risk: RiskLevel::Safe,
                    notes: "GPU shader cache; rebuilt automatically on demand",
                },
            ];

            for spec in SPECS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let guard_names: Vec<String> =
                    spec.procs.iter().map(|s| (*s).to_string()).collect();
                let active_pids = if guard_names.is_empty() {
                    Vec::new()
                } else {
                    matching_process_pids(&procs, &guard_names)
                };
                for tmpl in spec.templates {
                    let Some(dir) = paths.expand_template(tmpl) else {
                        continue;
                    };
                    if !is_real_dir(&dir)
                        || is_excluded(&dir, &excludes)
                        || is_protected_cleaner_target(&dir)
                        || !seen_paths.insert(dir.clone())
                    {
                        continue;
                    }
                    let Some((size_bytes, file_count)) =
                        measure_dir_if_safe_for_clean(&dir, &protected_ctx, &cancel_bg)?
                    else {
                        continue;
                    };
                    if size_bytes == 0 && file_count == 0 {
                        continue;
                    }
                    total_files = total_files.saturating_add(file_count);
                    total_bytes = total_bytes.saturating_add(size_bytes);
                    items.push(CleanItem {
                        id: make_item_id("system.gaming_sandboxes", &dir.to_string_lossy()),
                        cleaner_id: "system.gaming_sandboxes".to_string(),
                        label: spec.label.to_string(),
                        allowed_root: dir.parent().map(Path::to_path_buf),
                        path: dir,
                        size_bytes,
                        file_count,
                        category: CleanerCategory::App,
                        risk: spec.risk,
                        method: CleanMethod::FileDelete,
                        selected_by_default: active_pids.is_empty() && spec.risk == RiskLevel::Safe,
                        requires_elevation: None,
                        active_pids: active_pids.clone(),
                        activity: None,
                        guard_process_names: guard_names.clone(),
                        guard_app_label: Some(spec.app_label.to_string()),
                        notes: Some(spec.notes.to_string()),
                    });
                }
            }

            // 3. Uninstalled Flatpak `~/.var/app/*` orphans & disabled Snap `~/snap/*/<rev>` revisions.
            if matches!(profile.os, OsKind::Linux(_)) {
                let sys_flatpak = paths.is_real_home().then(|| PathBuf::from("/var/lib/flatpak/app"));
                for orphan in scan_uninstalled_flatpak_app_orphans(
                    &paths,
                    sys_flatpak.as_deref(),
                    &cancel_bg,
                )? {
                    if is_excluded(&orphan.path, &excludes)
                        || is_protected_cleaner_target(&orphan.path)
                        || !seen_paths.insert(orphan.path.clone())
                    {
                        continue;
                    }
                    total_files = total_files.saturating_add(orphan.file_count);
                    total_bytes = total_bytes.saturating_add(orphan.size_bytes);
                    items.push(orphan);
                }

                for rev_item in scan_disabled_snap_revisions(&paths, &cancel_bg)? {
                    if is_excluded(&rev_item.path, &excludes)
                        || is_protected_cleaner_target(&rev_item.path)
                        || !seen_paths.insert(rev_item.path.clone())
                    {
                        continue;
                    }
                    total_files = total_files.saturating_add(rev_item.file_count);
                    total_bytes = total_bytes.saturating_add(rev_item.size_bytes);
                    items.push(rev_item);
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.gaming_sandboxes", total_files, total_bytes);
        }

        Ok(items)
    }
}

fn discover_steam_roots(paths: &StandardPaths, profile: &PlatformProfile) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let templates: &[&str] = match &profile.os {
        OsKind::Linux(_) => &[
            "~/.local/share/Steam",
            "~/.steam/steam",
            "~/.steam/debian-installation",
            "~/.var/app/com.valvesoftware.Steam/.local/share/Steam",
            "~/snap/steam/common/.local/share/Steam",
        ],
        OsKind::MacOs { .. } => &["~/Library/Application Support/Steam"],
        OsKind::Windows { .. } => &["%PROGRAMFILES(X86)%/Steam", "%LOCALAPPDATA%/Steam"],
    };

    for tmpl in templates {
        if let Some(root) = paths.expand_template(tmpl)
            && is_real_dir(&root)
        {
            let canon = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
            if seen.insert(canon) {
                roots.push(root);
            }
        }
    }
    roots
}

/// Scans Steam `shadercache` and Proton `compatdata` across `steam_roots` with explicit
/// Steam Cloud and local save-game protection.
pub fn scan_steam_gaming_inventory_with_roots(
    steam_roots: &[PathBuf],
    cancel: &CancellationToken,
) -> Result<SteamGamingInventory, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut library_steamapps = Vec::new();
    let mut seen_steamapps = HashSet::new();
    let mut userdata_dirs = Vec::new();

    for root in steam_roots {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(root) {
            continue;
        }
        let ud = root.join("userdata");
        if is_real_dir(&ud) {
            userdata_dirs.push(ud);
        }
        let primary_sa = root.join("steamapps");
        if is_real_dir(&primary_sa) {
            let canon = std::fs::canonicalize(&primary_sa).unwrap_or_else(|_| primary_sa.clone());
            if seen_steamapps.insert(canon) {
                library_steamapps.push(primary_sa.clone());
            }
            let vdf = primary_sa.join("libraryfolders.vdf");
            if let Ok(raw) = std::fs::read_to_string(&vdf) {
                for extra_root in parse_steam_libraryfolders_vdf(&raw) {
                    let extra_sa = extra_root.join("steamapps");
                    if is_real_dir(&extra_sa) {
                        let c =
                            std::fs::canonicalize(&extra_sa).unwrap_or_else(|_| extra_sa.clone());
                        if seen_steamapps.insert(c) {
                            library_steamapps.push(extra_sa);
                        }
                    }
                }
            }
        }
    }

    // Collect all installed appids from `appmanifest_<appid>.acf` across every Steam library.
    let mut installed_set = HashSet::new();
    for sa in &library_steamapps {
        if let Ok(rd) = std::fs::read_dir(sa) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if let Some(rest) = name_str.strip_prefix("appmanifest_")
                    && let Some(appid) = rest.strip_suffix(".acf")
                    && !appid.is_empty()
                    && appid.bytes().all(|b| b.is_ascii_digit())
                {
                    installed_set.insert(appid.to_string());
                }
            }
        }
    }

    let mut installed_appids: Vec<String> = installed_set.iter().cloned().collect();
    installed_appids.sort();

    let mut shadercache_paths = Vec::new();
    let mut compatdata_entries = Vec::new();
    let mut protected_compatdata = Vec::new();

    for sa in &library_steamapps {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let sc_dir = sa.join("shadercache");
        if is_real_dir(&sc_dir)
            && let Ok(rd) = std::fs::read_dir(&sc_dir)
        {
            let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                if !is_real_dir(&sub) {
                    continue;
                }
                let appid = sub
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                if appid.is_empty() || !appid.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let (bytes, files) = crate::fs_util::measure_path(&sub, cancel)?;
                if bytes > 0 || files > 0 {
                    shadercache_paths.push((appid, sub, bytes, files));
                }
            }
        }

        let cd_dir = sa.join("compatdata");
        if is_real_dir(&cd_dir)
            && let Ok(rd) = std::fs::read_dir(&cd_dir)
        {
            let mut subdirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            subdirs.sort();
            for sub in subdirs {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !is_real_dir(&sub) {
                    continue;
                }
                let appid = sub
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                if appid.is_empty() || appid == "0" || !appid.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }

                let (size_bytes, file_count) = crate::fs_util::measure_path(&sub, cancel)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                if installed_set.contains(&appid) {
                    compatdata_entries.push(SteamCompatdataEntry {
                        appid,
                        path: sub,
                        size_bytes,
                        file_count,
                        guard: SteamCompatdataGuardStatus::Installed,
                    });
                    continue;
                }

                let cloud_verified = is_steam_cloud_verified(&userdata_dirs, &appid);
                let local_saves = find_proton_prefix_local_saves(&sub, cancel)?;

                let guard = if !local_saves.is_empty() && !cloud_verified {
                    SteamCompatdataGuardStatus::ProtectedLocalSaves {
                        sample_paths: local_saves,
                    }
                } else {
                    SteamCompatdataGuardStatus::OrphanCleanable {
                        steam_cloud_verified: cloud_verified,
                    }
                };

                let entry = SteamCompatdataEntry {
                    appid,
                    path: sub,
                    size_bytes,
                    file_count,
                    guard: guard.clone(),
                };
                if matches!(
                    guard,
                    SteamCompatdataGuardStatus::ProtectedLocalSaves { .. }
                ) {
                    protected_compatdata.push(entry.clone());
                }
                compatdata_entries.push(entry);
            }
        }
    }

    Ok(SteamGamingInventory {
        installed_appids,
        shadercache_paths,
        compatdata_entries,
        protected_compatdata,
    })
}

fn parse_steam_libraryfolders_vdf(raw: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"path\"") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            && !inner.is_empty()
        {
            paths.push(PathBuf::from(inner.replace("\\\\", "\\")));
        }
    }
    paths
}

fn is_steam_cloud_verified(userdata_dirs: &[PathBuf], appid: &str) -> bool {
    for ud in userdata_dirs {
        let Ok(users) = std::fs::read_dir(ud) else {
            continue;
        };
        for user_entry in users.flatten() {
            let remote_vdf = user_entry.path().join(appid).join("remotecache.vdf");
            if let Ok(meta) = std::fs::symlink_metadata(&remote_vdf)
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && let Ok(content) = std::fs::read_to_string(&remote_vdf)
                && (content.contains("\"syncstate\"") || content.contains("\"root\""))
            {
                return true;
            }
        }
    }
    false
}

fn find_proton_prefix_local_saves(
    compatdata_dir: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    let steamuser = compatdata_dir.join("pfx/drive_c/users/steamuser");
    if !is_real_dir(&steamuser) {
        return Ok(Vec::new());
    }

    const SAVE_SUBDIRS: &[&str] = &[
        "Saved Games",
        "Documents",
        "My Documents",
        "AppData/LocalLow",
        "AppData/Roaming",
    ];
    const IGNORED_BOILERPLATE_SEGMENTS: &[&str] = &[
        "microsoft",
        "empty",
        "steam",
        "crashdumps",
        "crash_reports",
        "logs",
        "cache",
        "shadercache",
    ];

    let mut samples = Vec::new();
    for rel in SAVE_SUBDIRS {
        let root = steamuser.join(rel);
        if !is_real_dir(&root) {
            continue;
        }
        run_walk_with_serial_fallback(&root, |walker| {
            for entry_res in walker {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                if entry.depth() == 0 {
                    continue;
                }
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if is_symlink_or_reparse_point(&meta) || !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let rel_lower = p
                    .strip_prefix(&root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase();
                let is_boilerplate = rel_lower
                    .split('/')
                    .any(|seg| IGNORED_BOILERPLATE_SEGMENTS.contains(&seg));
                if is_boilerplate {
                    continue;
                }
                samples.push(p);
                if samples.len() >= 8 {
                    return Ok(());
                }
            }
            Ok(())
        })?;
        if samples.len() >= 8 {
            break;
        }
    }
    Ok(samples)
}

/// Scans `~/.var/app/*` for uninstalled Flatpak app data directories by comparing against
/// user (`~/.local/share/flatpak/app`) and optional system (`/var/lib/flatpak/app`) registries.
pub fn scan_uninstalled_flatpak_app_orphans(
    paths: &StandardPaths,
    system_flatpak_app_dir: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Some(var_app_dir) = paths.expand_template("~/.var/app") else {
        return Ok(Vec::new());
    };
    if !is_real_dir(&var_app_dir) {
        return Ok(Vec::new());
    }

    let user_flatpak_app_dir = paths
        .expand_template("$XDG_DATA_HOME/flatpak/app")
        .or_else(|| paths.expand_template("~/.local/share/flatpak/app"));
    let has_user_registry = user_flatpak_app_dir.as_deref().is_some_and(is_real_dir);
    let has_sys_registry = system_flatpak_app_dir.is_some_and(is_real_dir);
    if !has_user_registry && !has_sys_registry {
        // Safety gate: never flag `~/.var/app/*` if no Flatpak app registry is visible.
        return Ok(Vec::new());
    }

    let mut installed_ids = HashSet::new();
    for reg_dir in [user_flatpak_app_dir.as_deref(), system_flatpak_app_dir]
        .into_iter()
        .flatten()
    {
        if let Ok(rd) = std::fs::read_dir(reg_dir) {
            for entry in rd.flatten() {
                if is_real_dir(&entry.path())
                    && let Some(name) = entry.file_name().to_str()
                {
                    installed_ids.insert(name.to_string());
                }
            }
        }
    }

    let protected_ctx = shared_protected_scan_context(paths);
    let Ok(rd) = std::fs::read_dir(&var_app_dir) else {
        return Ok(Vec::new());
    };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    dirs.sort();

    let mut out = Vec::new();
    for app_dir in dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&app_dir) {
            continue;
        }
        let Some(app_id) = app_dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if installed_ids.contains(&app_id) {
            continue;
        }
        let Some((size_bytes, file_count)) =
            measure_dir_if_safe_for_clean(&app_dir, &protected_ctx, cancel)?
        else {
            continue;
        };
        if size_bytes == 0 && file_count == 0 {
            continue;
        }
        out.push(CleanItem {
            id: make_item_id("system.gaming_sandboxes", &format!("flatpak_orphan:{app_id}")),
            cleaner_id: "system.gaming_sandboxes".to_string(),
            label: format!("Uninstalled Flatpak App Data ({app_id})"),
            allowed_root: Some(var_app_dir.clone()),
            path: app_dir,
            size_bytes,
            file_count,
            category: CleanerCategory::Remnant,
            risk: RiskLevel::Caution,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: vec!["flatpak".to_string()],
            guard_app_label: Some(app_id.to_string()),
            notes: Some(
                "Orphaned ~/.var/app data for uninstalled Flatpak app; verify no saved app data is needed"
                    .to_string(),
            ),
        });
    }

    Ok(out)
}

/// Scans `~/snap/<pkg>/<rev>` for disabled Snap revisions while strictly preserving `current` and `common`.
pub fn scan_disabled_snap_revisions(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Some(snap_root) = paths.expand_template("~/snap") else {
        return Ok(Vec::new());
    };
    if !is_real_dir(&snap_root) {
        return Ok(Vec::new());
    }

    let protected_ctx = shared_protected_scan_context(paths);
    let Ok(pkg_rd) = std::fs::read_dir(&snap_root) else {
        return Ok(Vec::new());
    };
    let mut pkg_dirs: Vec<PathBuf> = pkg_rd.flatten().map(|e| e.path()).collect();
    pkg_dirs.sort();

    let mut out = Vec::new();
    for pkg_dir in pkg_dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&pkg_dir) {
            continue;
        }
        let Some(pkg_name) = pkg_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let current_link = pkg_dir.join("current");
        let Ok(current_meta) = std::fs::symlink_metadata(&current_link) else {
            continue;
        };
        if !current_meta.file_type().is_symlink() {
            continue;
        }
        let Ok(raw_target) = std::fs::read_link(&current_link) else {
            continue;
        };
        let resolved = if raw_target.is_absolute() {
            normalize_lexical_path(&raw_target)
        } else {
            normalize_lexical_path(&pkg_dir.join(raw_target))
        };
        let Some(active_rev) = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };

        let Ok(rev_rd) = std::fs::read_dir(&pkg_dir) else {
            continue;
        };
        let mut rev_dirs: Vec<PathBuf> = rev_rd.flatten().map(|e| e.path()).collect();
        rev_dirs.sort();

        for rev_dir in rev_dirs {
            if !is_real_dir(&rev_dir) {
                continue;
            }
            let Some(rev_name) = rev_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            if rev_name == "common"
                || rev_name == active_rev
                || !rev_name.bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            let Some((size_bytes, file_count)) =
                measure_dir_if_safe_for_clean(&rev_dir, &protected_ctx, cancel)?
            else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            out.push(CleanItem {
                id: make_item_id(
                    "system.gaming_sandboxes",
                    &format!("snap_disabled:{pkg_name}:{rev_name}"),
                ),
                cleaner_id: "system.gaming_sandboxes".to_string(),
                label: format!("Disabled Snap Revision ({pkg_name} rev {rev_name})"),
                allowed_root: Some(pkg_dir.clone()),
                path: rev_dir,
                size_bytes,
                file_count,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: vec![pkg_name.to_string()],
                guard_app_label: Some(pkg_name.to_string()),
                notes: Some(format!(
                    "Disabled Snap user revision {rev_name} (active revision '{active_rev}' and 'common' are preserved)"
                )),
            });
        }
    }

    Ok(out)
}
