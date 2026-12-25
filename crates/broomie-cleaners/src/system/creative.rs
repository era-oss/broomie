//! Creative Studio Caches & Executable iOS MobileSync Backup Cleaner.
//!
//! Covers Adobe Media Cache / Lightroom, DaVinci Resolve (`CacheClip` / `ProxyMedia`),
//! Final Cut Pro render caches, Blender, OBS Studio, GIMP, Krita, Audacity, and
//! iOS `MobileSync` backups (`Caution` risk with explicit data-loss warning).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, StandardPaths, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    is_real_dir, list_processes_blocking_safe, make_item_id, matching_process_pids,
    measure_dir_if_safe_for_clean, run_blocking_scan, shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Creative studio & iOS backup cleaner module.
pub struct CreativeStudioCleaner;

#[async_trait]
impl CleanerModule for CreativeStudioCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.creative_studio".to_string(),
            name: "Creative Studio & iOS Backup Caches".to_string(),
            description: "Adobe Media Cache/Lightroom, DaVinci Resolve CacheClip/ProxyMedia, Final Cut Pro render caches, Blender, OBS, GIMP, Krita, Audacity, and iOS MobileSync backups".to_string(),
            category: CleanerCategory::App,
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

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut items = Vec::new();
            let mut seen_paths = HashSet::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            struct CreativeSpec<'a> {
                label: &'a str,
                templates: &'a [&'a str],
                procs: &'a [&'a str],
                app_label: &'a str,
                risk: RiskLevel,
                notes: &'a str,
            }

            const SPECS: &[CreativeSpec<'_>] = &[
                CreativeSpec {
                    label: "Adobe Media Cache & Peak Files",
                    templates: &[
                        "~/Library/Application Support/Adobe/Common/Media Cache Files",
                        "~/Library/Application Support/Adobe/Common/Media Cache",
                        "~/Library/Application Support/Adobe/Common/Peak Files",
                        "~/Library/Caches/Adobe",
                        "%APPDATA%/Adobe/Common/Media Cache Files",
                        "%APPDATA%/Adobe/Common/Media Cache",
                        "%APPDATA%/Adobe/Common/Peak Files",
                    ],
                    procs: &[
                        "Adobe Premiere Pro",
                        "Adobe Premiere Pro.exe",
                        "AfterFX",
                        "AfterFX.exe",
                        "Adobe Media Encoder",
                    ],
                    app_label: "Adobe Creative Cloud",
                    risk: RiskLevel::Safe,
                    notes: "Adobe Media Cache & audio peak files; automatically regenerated on project open",
                },
                CreativeSpec {
                    label: "Adobe Lightroom Caches",
                    templates: &[
                        "~/Library/Caches/Adobe/Lightroom",
                        "%LOCALAPPDATA%/Adobe/Lightroom/Caches",
                    ],
                    procs: &["Adobe Lightroom", "Lightroom.exe", "lightroom.exe"],
                    app_label: "Adobe Lightroom",
                    risk: RiskLevel::Safe,
                    notes: "Lightroom transient caches only; catalogs and original RAW photos are untouched",
                },
                CreativeSpec {
                    label: "DaVinci Resolve CacheClip",
                    templates: &[
                        "$XDG_DATA_HOME/DaVinciResolve/CacheClip",
                        "~/.local/share/DaVinciResolve/CacheClip",
                        "~/Movies/CacheClip",
                        "~/Videos/Resolve/CacheClip",
                        "~/Library/Application Support/Blackmagic Design/DaVinci Resolve/CacheClip",
                        "%APPDATA%/Blackmagic Design/DaVinci Resolve/Support/CacheClip",
                        "%USERPROFILE%/Videos/CacheClip",
                    ],
                    procs: &["Resolve", "Resolve.exe", "DaVinci Resolve"],
                    app_label: "DaVinci Resolve",
                    risk: RiskLevel::Moderate,
                    notes: "DaVinci Resolve render cache (CacheClip); project timelines and source media are untouched",
                },
                CreativeSpec {
                    label: "DaVinci Resolve ProxyMedia",
                    templates: &[
                        "$XDG_DATA_HOME/DaVinciResolve/ProxyMedia",
                        "~/.local/share/DaVinciResolve/ProxyMedia",
                        "~/Movies/ProxyMedia",
                        "~/Library/Application Support/Blackmagic Design/DaVinci Resolve/ProxyMedia",
                        "%APPDATA%/Blackmagic Design/DaVinci Resolve/Support/ProxyMedia",
                    ],
                    procs: &["Resolve", "Resolve.exe", "DaVinci Resolve"],
                    app_label: "DaVinci Resolve",
                    risk: RiskLevel::Caution,
                    notes: "DaVinci Resolve generated proxy media; deleting requires re-generating proxies",
                },
                CreativeSpec {
                    label: "Final Cut Pro Render & Analysis Caches",
                    templates: &[
                        "~/Library/Caches/com.apple.FinalCut",
                        "~/Movies/*.fcpbundle/*/Render Files",
                        "~/Movies/*.fcpbundle/*/Analysis Files",
                    ],
                    procs: &["Final Cut Pro"],
                    app_label: "Final Cut Pro",
                    risk: RiskLevel::Moderate,
                    notes: "Final Cut Pro render/analysis caches only; Original Media and library timelines are preserved",
                },
                CreativeSpec {
                    label: "Blender Cache",
                    templates: &[
                        "$XDG_CACHE_HOME/blender",
                        "~/.cache/blender",
                        "~/Library/Caches/Blender",
                        "%LOCALAPPDATA%/Blender Foundation/Blender/Cache",
                    ],
                    procs: &["blender", "Blender", "blender.exe"],
                    app_label: "Blender",
                    risk: RiskLevel::Safe,
                    notes: "Blender shader/asset cache only; .blend project files are untouched",
                },
                CreativeSpec {
                    label: "OBS Studio Logs & Crash Reports",
                    templates: &[
                        "$XDG_CONFIG_HOME/obs-studio/logs",
                        "$XDG_CONFIG_HOME/obs-studio/crashes",
                        "~/.var/app/com.obsproject.Studio/config/obs-studio/logs",
                        "~/.var/app/com.obsproject.Studio/config/obs-studio/crashes",
                        "~/Library/Application Support/obs-studio/logs",
                        "~/Library/Application Support/obs-studio/crashes",
                        "%APPDATA%/obs-studio/logs",
                        "%APPDATA%/obs-studio/crashes",
                    ],
                    procs: &["obs", "obs64.exe", "OBS"],
                    app_label: "OBS Studio",
                    risk: RiskLevel::Safe,
                    notes: "OBS Studio diagnostic logs and crash dumps only; scenes and recordings are untouched",
                },
                CreativeSpec {
                    label: "GIMP Cache & Temp",
                    templates: &[
                        "$XDG_CACHE_HOME/gimp",
                        "~/.cache/gimp",
                        "~/.var/app/org.gimp.GIMP/cache/gimp",
                        "~/Library/Caches/org.gimp.gimp",
                        "%LOCALAPPDATA%/GIMP/2.10/tmp",
                    ],
                    procs: &["gimp", "gimp-2.10", "gimp-3.0", "gimp.exe"],
                    app_label: "GIMP",
                    risk: RiskLevel::Safe,
                    notes: "GIMP swap/tile cache and temp files only",
                },
                CreativeSpec {
                    label: "Krita Cache",
                    templates: &[
                        "$XDG_CACHE_HOME/krita",
                        "~/.cache/krita",
                        "~/.var/app/org.kde.krita/cache/krita",
                        "~/Library/Caches/krita",
                        "%LOCALAPPDATA%/krita",
                    ],
                    procs: &["krita", "krita.exe"],
                    app_label: "Krita",
                    risk: RiskLevel::Safe,
                    notes: "Krita cache files only; artwork files are untouched",
                },
                CreativeSpec {
                    label: "Audacity SessionData",
                    templates: &[
                        "$XDG_DATA_HOME/audacity/SessionData",
                        "~/.audacity-data/SessionData",
                        "~/Library/Application Support/audacity/SessionData",
                        "%LOCALAPPDATA%/Audacity/SessionData",
                    ],
                    procs: &["audacity", "Audacity", "audacity.exe"],
                    app_label: "Audacity",
                    risk: RiskLevel::Caution,
                    notes: "Audacity SessionData temp blocks; verify no unsaved crash-recovery project is open",
                },
            ];

            for spec in SPECS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let guard_names: Vec<String> =
                    spec.procs.iter().map(|s| (*s).to_string()).collect();
                let active_pids = matching_process_pids(&procs, &guard_names);

                for tmpl in spec.templates {
                    let Some(expanded) = paths.expand_template(tmpl) else {
                        continue;
                    };
                    let matched_dirs = expand_glob_path_with_cancel(&expanded, &cancel_bg)?;
                    for dir in matched_dirs {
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
                            id: make_item_id("system.creative_studio", &dir.to_string_lossy()),
                            cleaner_id: "system.creative_studio".to_string(),
                            label: spec.label.to_string(),
                            allowed_root: dir.parent().map(Path::to_path_buf),
                            path: dir,
                            size_bytes,
                            file_count,
                            category: CleanerCategory::App,
                            risk: spec.risk,
                            method: CleanMethod::FileDelete,
                            selected_by_default: active_pids.is_empty()
                                && spec.risk == RiskLevel::Safe,
                            requires_elevation: None,
                            active_pids: active_pids.clone(),
                            activity: None,
                            guard_process_names: guard_names.clone(),
                            guard_app_label: Some(spec.app_label.to_string()),
                            notes: Some(spec.notes.to_string()),
                        });
                    }
                }
            }

            // Executable iOS MobileSync Backup Cleaner (Caution risk with clear warning).
            let ios_items = scan_ios_mobilesync_backups(&paths, &procs, &cancel_bg)?;
            for item in ios_items {
                if is_excluded(&item.path, &excludes)
                    || is_protected_cleaner_target(&item.path)
                    || !seen_paths.insert(item.path.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(item.file_count);
                total_bytes = total_bytes.saturating_add(item.size_bytes);
                items.push(item);
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.creative_studio", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Scans iOS `MobileSync/Backup/*` directories into executable [`CleanItem`]s at
/// [`RiskLevel::Caution`] with explicit backup-loss warnings.
pub fn scan_ios_mobilesync_backups(
    paths: &StandardPaths,
    procs: &[broomie_platform::ProcessInfo],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let protected_ctx = shared_protected_scan_context(paths);
    let guard_names = vec![
        "Finder".to_string(),
        "AMPDevicesAgent".to_string(),
        "iTunes".to_string(),
        "AppleMobileDeviceHelper".to_string(),
    ];
    let active_pids = matching_process_pids(procs, &guard_names);

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for tmpl in [
        "~/Library/Application Support/MobileSync/Backup",
        "%APPDATA%/Apple Computer/MobileSync/Backup",
        "%USERPROFILE%/Apple/MobileSync/Backup",
    ] {
        let Some(root) = paths.expand_template(tmpl) else {
            continue;
        };
        if !is_real_dir(&root) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut backups: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        backups.sort();

        for backup_dir in backups {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if !is_real_dir(&backup_dir) || !seen.insert(backup_dir.clone()) {
                continue;
            }
            let Some((size_bytes, file_count)) =
                measure_dir_if_safe_for_clean(&backup_dir, &protected_ctx, cancel)?
            else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }

            let udid = backup_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("backup");
            let device_name = read_mobilesync_device_name(&backup_dir);
            let label = match &device_name {
                Some(dev) => format!("iOS Device Backup ({dev})"),
                None => format!("iOS Device Backup ({udid})"),
            };

            out.push(CleanItem {
                id: make_item_id("system.creative_studio", &format!("mobilesync:{udid}")),
                cleaner_id: "system.creative_studio".to_string(),
                label,
                allowed_root: Some(root.clone()),
                path: backup_dir,
                size_bytes,
                file_count,
                category: CleanerCategory::App,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: active_pids.clone(),
                activity: None,
                guard_process_names: guard_names.clone(),
                guard_app_label: Some("Apple MobileSync".to_string()),
                notes: Some(
                    "CAUTION: Permanently removes local iPhone/iPad MobileSync backup; ensure an iCloud or newer local backup exists before deleting."
                        .to_string(),
                ),
            });
        }
    }

    Ok(out)
}

fn read_mobilesync_device_name(backup_dir: &Path) -> Option<String> {
    let info_plist = backup_dir.join("Info.plist");
    let meta = std::fs::symlink_metadata(&info_plist).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let raw = std::fs::read_to_string(&info_plist).ok()?;
    let key_idx = raw.find("<key>Device Name</key>")?;
    let after_key = &raw[key_idx + "<key>Device Name</key>".len()..];
    let str_open = after_key.find("<string>")?;
    let after_open = &after_key[str_open + "<string>".len()..];
    let str_close = after_open.find("</string>")?;
    let name = after_open[..str_close].trim();
    (!name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{LinuxDistro, MockProcessBackend, OsKind, PrivilegeLevel};
    use tempfile::TempDir;

    #[tokio::test]
    async fn creative_studio_discovers_linux_davinci_resolve_caches() {
        let tmp = TempDir::new().expect("tempdir");
        let cache_clip = tmp.path().join(".local/share/DaVinciResolve/CacheClip");
        let proxy_media = tmp.path().join(".local/share/DaVinciResolve/ProxyMedia");
        std::fs::create_dir_all(&cache_clip).expect("mkdir cache_clip");
        std::fs::create_dir_all(&proxy_media).expect("mkdir proxy_media");
        std::fs::write(cache_clip.join("clip.dvcc"), vec![1u8; 2048]).expect("write cache_clip");
        std::fs::write(proxy_media.join("proxy.mov"), vec![2u8; 4096]).expect("write proxy_media");

        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Ubuntu),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let items = CreativeStudioCleaner
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("scan");
        assert!(items.iter().any(|i| i.path == cache_clip));
        assert!(items.iter().any(|i| i.path == proxy_media));
    }
}
