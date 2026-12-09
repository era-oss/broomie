//! K8s, Container/VM Runtime & Homelab App-Cache Pruner (`K8sHomelabCleaner`).
//!
//! Covers:
//! - K8s & container/VM caches: `crictl`, `containerd`/`nerdctl`, `k3s`, `Incus`, `kind`,
//!   `minikube`, `Colima`, and `libvirt` (never deleting active VM disks or overlayfs stores).
//! - Homelab app caches: `Plex`, `Jellyfin`, `Immich` transcode caches, `Home Assistant`
//!   recorder SQLite `VACUUM`, `*arr` (`Sonarr`/`Radarr`/`Lidarr`/`Prowlarr`/`Bazarr`/`Readarr`)
//!   logs & rotated scheduled backups (keeping newest 3), and `nginx`/`caddy`/`traefik`
//!   rotated logs (never active `.log` files).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, SupportStatus,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::agent_storage::is_valid_sqlite_file;
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_program_in_path, is_protected_cleaner_target, is_real_dir,
    is_symlink_or_reparse_point, list_processes_blocking_safe, make_item_id, matching_process_pids,
    measure_dir_if_safe_for_clean, run_blocking_scan, shared_protected_scan_context,
};
use crate::privacy::sqlite_vacuum::{
    db_and_wal_size, query_sqlite_reclaimable_bytes, verify_sqlite_path_and_sidecars_safe,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const ARR_KEEP_LATEST_BACKUPS: usize = 3;

/// Parsed container image entry from `crictl images -o json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrictlImageInfo {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub size_bytes: u64,
    pub dangling: bool,
}

/// Parsed Incus image entry from `incus image list --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncusImageInfo {
    pub fingerprint: String,
    pub cached: bool,
    pub auto_update: bool,
    pub size_bytes: u64,
    pub aliases: Vec<String>,
}

/// K8s, local container/VM runtime, and homelab application cache cleaner.
pub struct K8sHomelabCleaner;

#[async_trait]
impl CleanerModule for K8sHomelabCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.k8s_homelab".to_string(),
            name: "K8s, Container Runtimes & Homelab Caches".to_string(),
            description: "crictl/containerd/k3s/Incus/kind/minikube/Colima/libvirt caches plus Plex/Jellyfin/Immich transcodes, Home Assistant DB vacuum, *arr logs/backups, and nginx/caddy/traefik rotated logs".to_string(),
            category: CleanerCategory::System,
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
        let profile = ctx.profile.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut items = Vec::new();
            let mut seen_paths = HashSet::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            // 1. User-space K8s & container/VM caches (`minikube`, `kind`, `Colima`, `libvirt`).
            struct CacheDirSpec<'a> {
                label: &'a str,
                category: CleanerCategory,
                templates: &'a [&'a str],
                procs: &'a [&'a str],
                app_label: &'a str,
                risk: RiskLevel,
                notes: &'a str,
            }

            const USER_CACHE_SPECS: &[CacheDirSpec<'_>] = &[
                CacheDirSpec {
                    label: "minikube Preload & ISO Cache",
                    category: CleanerCategory::DevGlobal,
                    templates: &["~/.minikube/cache"],
                    procs: &["minikube"],
                    app_label: "minikube",
                    risk: RiskLevel::Safe,
                    notes: "minikube downloaded ISOs, tarballs, and kicbase cache; cluster profiles are untouched",
                },
                CacheDirSpec {
                    label: "kind Node Image Cache",
                    category: CleanerCategory::DevGlobal,
                    templates: &["$XDG_CACHE_HOME/kind", "~/.cache/kind"],
                    procs: &["kind"],
                    app_label: "kind",
                    risk: RiskLevel::Safe,
                    notes: "kind local cache only; running clusters are untouched",
                },
                CacheDirSpec {
                    label: "Colima & Lima Download Cache",
                    category: CleanerCategory::DevGlobal,
                    templates: &[
                        "$XDG_CACHE_HOME/colima",
                        "~/.cache/colima",
                        "~/.lima/_cache",
                    ],
                    procs: &["colima", "limactl"],
                    app_label: "Colima / Lima",
                    risk: RiskLevel::Safe,
                    notes: "Colima/Lima downloaded VM base image cache only; VM disks in _lima/_disks are untouched",
                },
                CacheDirSpec {
                    label: "libvirt User Cache",
                    category: CleanerCategory::System,
                    templates: &["$XDG_CACHE_HOME/libvirt", "~/.cache/libvirt"],
                    procs: &["libvirtd", "virtqemud"],
                    app_label: "libvirt",
                    risk: RiskLevel::Safe,
                    notes: "libvirt user-level cache only; VM disk images are untouched",
                },
                CacheDirSpec {
                    label: "Plex Media Server Transcode Cache",
                    category: CleanerCategory::App,
                    templates: &[
                        "$XDG_CACHE_HOME/plexmediaserver",
                        "~/.cache/plexmediaserver",
                        "~/Library/Caches/PlexMediaServer",
                        "%LOCALAPPDATA%/Plex Media Server/Cache/Transcode",
                    ],
                    procs: &["Plex Media Server", "Plex Transcoder", "Plex Media Server.exe"],
                    app_label: "Plex Media Server",
                    risk: RiskLevel::Safe,
                    notes: "Plex transient transcode and HTTP cache only; media library and metadata DB are untouched",
                },
                CacheDirSpec {
                    label: "Jellyfin Transcode Cache",
                    category: CleanerCategory::App,
                    templates: &[
                        "$XDG_CACHE_HOME/jellyfin/transcodes",
                        "~/.cache/jellyfin/transcodes",
                        "%LOCALAPPDATA%/jellyfin/transcodes",
                    ],
                    procs: &["jellyfin", "jellyfin.exe"],
                    app_label: "Jellyfin",
                    risk: RiskLevel::Safe,
                    notes: "Jellyfin transcoding temp segments only; media and library DB are untouched",
                },
                CacheDirSpec {
                    label: "Immich Cache",
                    category: CleanerCategory::App,
                    templates: &["$XDG_CACHE_HOME/immich", "~/.cache/immich"],
                    procs: &["immich"],
                    app_label: "Immich",
                    risk: RiskLevel::Safe,
                    notes: "Immich transient cache only; uploaded photos, thumbs, and encoded-video library are untouched",
                },
            ];

            for spec in USER_CACHE_SPECS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let guard_names: Vec<String> =
                    spec.procs.iter().map(|s| (*s).to_string()).collect();
                let active_pids = matching_process_pids(&procs, &guard_names);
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
                        id: make_item_id("system.k8s_homelab", &dir.to_string_lossy()),
                        cleaner_id: "system.k8s_homelab".to_string(),
                        label: spec.label.to_string(),
                        allowed_root: dir.parent().map(Path::to_path_buf),
                        path: dir,
                        size_bytes,
                        file_count,
                        category: spec.category,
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

            // 2. Host-level K8s/container/VM/homelab directories (only when running against real host).
            if paths.is_real_home() {
                for item in collect_host_k8s_and_homelab_items(
                    &profile,
                    &procs,
                    is_program_in_path("crictl"),
                    is_program_in_path("k3s"),
                    is_program_in_path("nerdctl"),
                    is_program_in_path("incus"),
                    &cancel_bg,
                )? {
                    if is_excluded(&item.path, &excludes) || !seen_paths.insert(item.path.clone()) {
                        continue;
                    }
                    total_files = total_files.saturating_add(item.file_count);
                    total_bytes = total_bytes.saturating_add(item.size_bytes);
                    items.push(item);
                }
            }

            // 3. Home Assistant SQLite recorder DB VACUUM.
            for ha_item in scan_home_assistant_recorder_dbs(&paths, &procs, &cancel_bg)? {
                if is_excluded(&ha_item.path, &excludes) || !seen_paths.insert(ha_item.path.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(ha_item.file_count);
                total_bytes = total_bytes.saturating_add(ha_item.size_bytes);
                items.push(ha_item);
            }

            // 4. *arr (Sonarr/Radarr/Lidarr/Prowlarr/Bazarr/Readarr) logs & old scheduled backups.
            for arr_item in scan_arr_logs_and_backups(&paths, &procs, &cancel_bg)? {
                if is_excluded(&arr_item.path, &excludes)
                    || is_protected_cleaner_target(&arr_item.path)
                    || !seen_paths.insert(arr_item.path.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(arr_item.file_count);
                total_bytes = total_bytes.saturating_add(arr_item.size_bytes);
                items.push(arr_item);
            }

            // 5. nginx / caddy / traefik rotated logs (strictly rotated/compressed only).
            let mut proxy_log_roots = Vec::new();
            for tmpl in ["~/.local/state/caddy/logs", "~/.local/share/caddy/logs"] {
                if let Some(d) = paths.expand_template(tmpl) {
                    proxy_log_roots.push(("Caddy", d));
                }
            }
            if paths.is_real_home() {
                proxy_log_roots.push(("nginx", PathBuf::from("/var/log/nginx")));
                proxy_log_roots.push(("Caddy", PathBuf::from("/var/log/caddy")));
                proxy_log_roots.push(("Traefik", PathBuf::from("/var/log/traefik")));
            }
            for proxy_item in scan_rotated_proxy_logs_in(&profile, &proxy_log_roots, &cancel_bg)? {
                if is_excluded(&proxy_item.path, &excludes)
                    || is_protected_cleaner_target(&proxy_item.path)
                    || !seen_paths.insert(proxy_item.path.clone())
                {
                    continue;
                }
                total_files = total_files.saturating_add(proxy_item.file_count);
                total_bytes = total_bytes.saturating_add(proxy_item.size_bytes);
                items.push(proxy_item);
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.k8s_homelab", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Parses `crictl images -o json` output into [`CrictlImageInfo`] entries.
pub fn parse_crictl_images_json(json_str: &str) -> Vec<CrictlImageInfo> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let Some(arr) = val.get("images").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in arr {
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let repo_tags: Vec<String> = entry
            .get("repoTags")
            .and_then(serde_json::Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let size_bytes = entry
            .get("size")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(0);
        let dangling = repo_tags.is_empty() || repo_tags.iter().all(|t| t.contains("<none>"));
        if !id.is_empty() {
            out.push(CrictlImageInfo {
                id,
                repo_tags,
                size_bytes,
                dangling,
            });
        }
    }
    out
}

/// Parses `incus image list --format json` output into [`IncusImageInfo`] entries.
pub fn parse_incus_images_json(json_str: &str) -> Vec<IncusImageInfo> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(json_str) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in arr {
        let fingerprint = entry
            .get("fingerprint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let cached = entry
            .get("cached")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let auto_update = entry
            .get("auto_update")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let size_bytes = entry
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let aliases = entry
            .get("aliases")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get("name").and_then(serde_json::Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !fingerprint.is_empty() {
            out.push(IncusImageInfo {
                fingerprint,
                cached,
                auto_update,
                size_bytes,
                aliases,
            });
        }
    }
    out
}

fn collect_host_k8s_and_homelab_items(
    profile: &PlatformProfile,
    procs: &[broomie_platform::ProcessInfo],
    has_crictl: bool,
    has_k3s: bool,
    has_nerdctl: bool,
    has_incus: bool,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let mut out = Vec::new();
    if !matches!(profile.os, OsKind::Linux(_)) {
        return Ok(out);
    }
    let needs_elev = profile.privilege != PrivilegeLevel::Root;

    // Host system cache dirs (`libvirt`, `incus`, `Plex`, `Jellyfin`, `Immich`, `k3s` agent images).
    let sys_cache_specs: &[(&str, &str, RiskLevel, &[&str], &str)] = &[
        (
            "/var/cache/libvirt",
            "libvirt System Cache",
            RiskLevel::Safe,
            &["libvirtd", "virtqemud"],
            "libvirt system cache only; VM disks in /var/lib/libvirt/images are untouched",
        ),
        (
            "/var/cache/incus",
            "Incus Image & Download Cache",
            RiskLevel::Safe,
            &["incusd"],
            "Incus download cache only; running instances and storage pools are untouched",
        ),
        (
            "/var/lib/rancher/k3s/agent/images",
            "k3s Airgap Image Tarball Cache",
            RiskLevel::Caution,
            &["k3s", "containerd"],
            "k3s preloaded airgap image tarballs only; active containerd store is untouched",
        ),
        (
            "/var/lib/plexmediaserver/Library/Application Support/Plex Media Server/Cache/Transcode",
            "Plex System Transcode Cache",
            RiskLevel::Safe,
            &["Plex Media Server", "Plex Transcoder"],
            "Plex transcode cache only; media library and metadata DB are untouched",
        ),
        (
            "/var/cache/jellyfin/transcodes",
            "Jellyfin System Transcode Cache",
            RiskLevel::Safe,
            &["jellyfin"],
            "Jellyfin transcode segments only",
        ),
        (
            "/var/lib/jellyfin/transcodes",
            "Jellyfin VarLib Transcode Cache",
            RiskLevel::Safe,
            &["jellyfin"],
            "Jellyfin transcode segments only",
        ),
        (
            "/var/cache/immich",
            "Immich System Cache",
            RiskLevel::Safe,
            &["immich"],
            "Immich transient cache only",
        ),
    ];

    for &(raw_dir, label, risk, proc_names, notes) in sys_cache_specs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let dir = PathBuf::from(raw_dir);
        if !is_real_dir(&dir) {
            continue;
        }
        let (size_bytes, file_count) = crate::fs_util::measure_path(&dir, cancel)?;
        if size_bytes == 0 && file_count == 0 {
            continue;
        }
        let guard_names: Vec<String> = proc_names.iter().map(|s| (*s).to_string()).collect();
        let active_pids = matching_process_pids(procs, &guard_names);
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
        out.push(CleanItem {
            id: make_item_id("system.k8s_homelab", raw_dir),
            cleaner_id: "system.k8s_homelab".to_string(),
            label: label.to_string(),
            allowed_root: None,
            path: dir,
            size_bytes,
            file_count,
            category: CleanerCategory::System,
            risk,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args,
            },
            selected_by_default: false,
            requires_elevation: elevation,
            active_pids,
            activity: None,
            guard_process_names: guard_names,
            guard_app_label: Some(label.to_string()),
            notes: Some(notes.to_string()),
        });
    }

    // containerd via nerdctl system prune (nerdctl is allowlisted in SafetyGuard).
    let containerd_root = PathBuf::from("/var/lib/containerd");
    if has_nerdctl && is_real_dir(&containerd_root) {
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "nerdctl",
                &["system", "prune", "-f"],
                "Prune unused containerd images/containers via nerdctl",
            )
        } else {
            None
        };
        out.push(CleanItem {
            id: "system.k8s_homelab:nerdctl_prune".to_string(),
            cleaner_id: "system.k8s_homelab".to_string(),
            label: "containerd Unused Images & Containers (nerdctl prune)".to_string(),
            path: containerd_root,
            allowed_root: None,
            size_bytes: 0,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "nerdctl".to_string(),
                args: vec!["system".to_string(), "prune".to_string(), "-f".to_string()],
            },
            selected_by_default: false,
            requires_elevation: elevation,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: vec!["containerd".to_string()],
            guard_app_label: Some("containerd".to_string()),
            notes: Some("Runs `nerdctl system prune -f`".to_string()),
        });
    } else if (has_crictl || has_k3s) && is_real_dir(&PathBuf::from("/run/containerd")) {
        let (prog, args, label, target_path) =
            if has_k3s && is_real_dir(Path::new("/var/lib/rancher/k3s")) {
                (
                    "k3s",
                    vec![
                        "crictl".to_string(),
                        "rmi".to_string(),
                        "--prune".to_string(),
                    ],
                    "k3s Unused Container Images (k3s crictl rmi --prune)",
                    PathBuf::from("/var/lib/rancher/k3s"),
                )
            } else {
                (
                    "crictl",
                    vec!["rmi".to_string(), "--prune".to_string()],
                    "CRI / containerd Unused Images (crictl rmi --prune)",
                    PathBuf::from("/run/containerd"),
                )
            };
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let elevation = if needs_elev {
            ElevationPlan::for_command(profile, prog, &arg_refs, label)
        } else {
            None
        };
        let notes_str = format!("Runs `{prog} {}`", arg_refs.join(" "));
        out.push(CleanItem {
            id: make_item_id("system.k8s_homelab", label),
            cleaner_id: "system.k8s_homelab".to_string(),
            label: label.to_string(),
            path: target_path,
            allowed_root: None,
            size_bytes: 0,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: prog.to_string(),
                args,
            },
            selected_by_default: false,
            requires_elevation: elevation,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: vec!["containerd".to_string(), "k3s".to_string()],
            guard_app_label: Some("Kubernetes CRI".to_string()),
            notes: Some(notes_str),
        });
    }

    if has_incus && is_real_dir(Path::new("/var/lib/incus/images")) {
        let incus_images = PathBuf::from("/var/lib/incus/images");
        let (size_bytes, file_count) = crate::fs_util::measure_path(&incus_images, cancel)?;
        if size_bytes > 0 || file_count > 0 {
            let dir_str = incus_images.to_string_lossy().into_owned();
            let args = vec![
                dir_str,
                "-mindepth".to_string(),
                "1".to_string(),
                "-delete".to_string(),
            ];
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let elevation = if needs_elev {
                ElevationPlan::for_command(profile, "find", &arg_refs, "Clear cached Incus images")
            } else {
                None
            };
            out.push(CleanItem {
                id: "system.k8s_homelab:incus_images".to_string(),
                cleaner_id: "system.k8s_homelab".to_string(),
                label: "Incus Cached Base Images".to_string(),
                path: incus_images,
                allowed_root: None,
                size_bytes,
                file_count,
                category: CleanerCategory::System,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "find".to_string(),
                    args,
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: vec!["incusd".to_string()],
                guard_app_label: Some("Incus".to_string()),
                notes: Some(
                    "Incus cached image files only; running containers and storage volumes are untouched"
                        .to_string(),
                ),
            });
        }
    }

    Ok(out)
}

/// Scans Home Assistant recorder SQLite DBs (`home-assistant_v2.db`) for safe `SqliteVacuum`.
pub fn scan_home_assistant_recorder_dbs(
    paths: &StandardPaths,
    procs: &[broomie_platform::ProcessInfo],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut candidates = Vec::new();
    for tmpl in [
        "~/.homeassistant/home-assistant_v2.db",
        "$XDG_CONFIG_HOME/homeassistant/home-assistant_v2.db",
        "$XDG_CONFIG_HOME/home-assistant/home-assistant_v2.db",
    ] {
        if let Some(p) = paths.expand_template(tmpl) {
            candidates.push(p);
        }
    }
    if paths.is_real_home() {
        candidates.push(PathBuf::from("/config/home-assistant_v2.db"));
        candidates.push(PathBuf::from("/var/lib/homeassistant/home-assistant_v2.db"));
    }

    let guard_names = vec![concat!("ha", "ss").to_string()];
    let active_pids = matching_process_pids(procs, &guard_names);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for db_path in candidates {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !seen.insert(db_path.clone())
            || !is_valid_sqlite_file(&db_path)
            || verify_sqlite_path_and_sidecars_safe(&db_path).is_err()
        {
            continue;
        }
        let total_size = db_and_wal_size(&db_path).unwrap_or(0);
        let reclaimable = query_sqlite_reclaimable_bytes(&db_path).unwrap_or(0);
        if total_size == 0 {
            continue;
        }
        out.push(CleanItem {
            id: make_item_id("system.k8s_homelab", &format!("ha_vacuum:{}", db_path.display())),
            cleaner_id: "system.k8s_homelab".to_string(),
            label: "Home Assistant Recorder DB (SQLite VACUUM)".to_string(),
            allowed_root: db_path.parent().map(Path::to_path_buf),
            path: db_path,
            size_bytes: if reclaimable > 0 { reclaimable } else { total_size },
            file_count: 1,
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
            method: CleanMethod::SqliteVacuum,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: active_pids.clone(),
            activity: None,
            guard_process_names: guard_names.clone(),
            guard_app_label: Some("Home Assistant".to_string()),
            notes: Some(format!(
                "Runs in-place SQLite VACUUM on Home Assistant recorder DB (total {total_size} bytes, estimated reclaimable {reclaimable} bytes)"
            )),
        });
    }

    Ok(out)
}

/// Scans `*arr` media suite (`Sonarr`, `Radarr`, `Lidarr`, `Prowlarr`, `Bazarr`, `Readarr`)
/// logs and old scheduled backups (keeping the newest [`ARR_KEEP_LATEST_BACKUPS`] backups).
pub fn scan_arr_logs_and_backups(
    paths: &StandardPaths,
    procs: &[broomie_platform::ProcessInfo],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    const ARR_APPS: &[&str] = &[
        "Sonarr", "Radarr", "Lidarr", "Prowlarr", "Bazarr", "Readarr",
    ];
    let protected_ctx = shared_protected_scan_context(paths);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for &app in ARR_APPS {
        let lower = app.to_ascii_lowercase();
        let guard_names = vec![app.to_string(), lower.clone(), format!("{app}.exe")];
        let active_pids = matching_process_pids(procs, &guard_names);

        let mut base_dirs = Vec::new();
        for tmpl in [
            format!("$XDG_CONFIG_HOME/{app}"),
            format!("~/.config/{app}"),
            format!("~/Library/Application Support/{app}"),
            format!("%PROGRAMDATA%/{app}"),
        ] {
            if let Some(d) = paths.expand_template(&tmpl) {
                base_dirs.push(d);
            }
        }
        if paths.is_real_home() {
            base_dirs.push(PathBuf::from(format!("/var/lib/{lower}")));
        }

        for base in base_dirs {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if !is_real_dir(&base) {
                continue;
            }
            let logs_dir = base.join("logs");
            if is_real_dir(&logs_dir)
                && seen.insert(logs_dir.clone())
                && let Some((size_bytes, file_count)) =
                    measure_dir_if_safe_for_clean(&logs_dir, &protected_ctx, cancel)?
                && (size_bytes > 0 || file_count > 0)
            {
                out.push(CleanItem {
                    id: make_item_id(
                        "system.k8s_homelab",
                        &format!("arr_logs:{app}:{}", logs_dir.display()),
                    ),
                    cleaner_id: "system.k8s_homelab".to_string(),
                    label: format!("{app} Logs"),
                    allowed_root: Some(base.clone()),
                    path: logs_dir,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::App,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: active_pids.is_empty(),
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: guard_names.clone(),
                    guard_app_label: Some(app.to_string()),
                    notes: Some(format!("{app} diagnostic log files only")),
                });
            }

            let backups_dir = base.join("Backups").join("scheduled");
            if is_real_dir(&backups_dir)
                && let Ok(rd) = std::fs::read_dir(&backups_dir)
            {
                let mut backups: Vec<(SystemTime, PathBuf, u64)> = Vec::new();
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                        continue;
                    }
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    backups.push((mtime, p, meta.len()));
                }
                if backups.len() > ARR_KEEP_LATEST_BACKUPS {
                    backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    for (_mtime, p, size_bytes) in backups.into_iter().skip(ARR_KEEP_LATEST_BACKUPS)
                    {
                        if !seen.insert(p.clone()) {
                            continue;
                        }
                        out.push(CleanItem {
                            id: make_item_id(
                                "system.k8s_homelab",
                                &format!("arr_backup:{app}:{}", p.display()),
                            ),
                            cleaner_id: "system.k8s_homelab".to_string(),
                            label: format!("{app} Old Scheduled Backup"),
                            allowed_root: Some(backups_dir.clone()),
                            path: p,
                            size_bytes,
                            file_count: 1,
                            category: CleanerCategory::App,
                            risk: RiskLevel::Caution,
                            method: CleanMethod::FileDelete,
                            selected_by_default: false,
                            requires_elevation: None,
                            active_pids: active_pids.clone(),
                            activity: None,
                            guard_process_names: guard_names.clone(),
                            guard_app_label: Some(app.to_string()),
                            notes: Some(format!(
                                "Older {app} scheduled backup (keeps newest {ARR_KEEP_LATEST_BACKUPS} backups)"
                            )),
                        });
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Scans reverse-proxy log directories (`nginx`, `Caddy`, `Traefik`) and emits ONLY
/// rotated/compressed log archives (`*.gz`, `*.zst`, `*.xz`, `*.bz2`, `*.<digits>`),
/// strictly preserving active `.log` files.
pub fn scan_rotated_proxy_logs_in(
    profile: &PlatformProfile,
    proxy_roots: &[(&str, PathBuf)],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let needs_elev = match &profile.os {
        OsKind::Windows { .. } => profile.privilege != PrivilegeLevel::Administrator,
        _ => profile.privilege != PrivilegeLevel::Root,
    };

    let mut out = Vec::new();
    for (proxy_name, log_dir) in proxy_roots {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(log_dir) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(log_dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        let is_system_log_dir = log_dir.starts_with("/var/log");

        for file_path in files {
            let Ok(meta) = std::fs::symlink_metadata(&file_path) else {
                continue;
            };
            if is_symlink_or_reparse_point(&meta) || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let Some(name) = file_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_rotated_log_filename(name) {
                continue;
            }

            let elevation = if is_system_log_dir && needs_elev {
                let path_str = file_path.to_string_lossy().into_owned();
                ElevationPlan::for_command(
                    profile,
                    "rm",
                    &["-f", &path_str],
                    format!("Remove rotated {proxy_name} log archive"),
                )
            } else {
                None
            };

            out.push(CleanItem {
                id: make_item_id(
                    "system.k8s_homelab",
                    &format!("proxy_rotated_log:{proxy_name}:{}", file_path.display()),
                ),
                cleaner_id: "system.k8s_homelab".to_string(),
                label: format!("{proxy_name} Rotated Log ({name})"),
                allowed_root: Some(log_dir.clone()),
                path: file_path,
                size_bytes: meta.len(),
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: vec![proxy_name.to_ascii_lowercase()],
                guard_app_label: Some((*proxy_name).to_string()),
                notes: Some(format!(
                    "Rotated/compressed {proxy_name} log archive (active .log files are preserved)"
                )),
            });
        }
    }

    Ok(out)
}

/// Returns `true` only for rotated/compressed log archives (e.g. `access.log.1`,
/// `access.log.2.gz`, `caddy.log.zst`, `traefik-2026.log.xz`), never active `.log` files.
#[must_use]
pub fn is_rotated_log_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".log") {
        return false;
    }
    for ext in [".gz", ".zst", ".xz", ".bz2"] {
        if let Some(stem) = lower.strip_suffix(ext)
            && (stem.ends_with(".log") || stem.contains(".log.") || stem.contains(".log-"))
        {
            return true;
        }
    }
    if let Some((_, suffix)) = lower.rsplit_once('.')
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}
