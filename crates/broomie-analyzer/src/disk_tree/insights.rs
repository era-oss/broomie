use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "macos")]
use super::ApfsCloneInfo;
use super::aggregation::{modified_utc, probe_entry_identity_and_phys};
use super::policy::{
    FirmlinkWalkPolicy, collect_live_firmlink_policy, is_virtual_pseudo_fs_root,
    is_windows_reparse_point_metadata,
};
#[cfg(target_os = "macos")]
use super::query_apfs_clone_info;
#[cfg(target_os = "macos")]
use super::walkers_macos::macos_bulk;
use super::{ApfsCloneTracker, HiddenSpaceInsight};

fn is_real_home_dir(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) struct MeasureSharedCandidate {
    pub(super) path: PathBuf,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) clone_id: Option<u64>,
    pub(super) phys: u64,
    pub(super) is_hardlink: bool,
}

pub(super) fn finalize_measured_shared(
    mut total: u64,
    mut shared: Vec<MeasureSharedCandidate>,
) -> u64 {
    if shared.is_empty() {
        return total;
    }
    shared.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, unused_mut))]
    let mut clone_tracker = ApfsCloneTracker::new();

    for cand in shared {
        if cand.is_hardlink && !seen_hardlinks.insert((cand.dev, cand.ino)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if let Some(cid) = cand.clone_id
            && clone_tracker.is_duplicate_full_clone(
                cand.dev,
                ApfsCloneInfo {
                    clone_id: cid,
                    shares_all_blocks: true,
                },
            )
        {
            continue;
        }
        total = total.saturating_add(cand.phys);
    }
    total
}

#[derive(Default)]
struct MeasureParallelAcc {
    total: u64,
    shared: Vec<MeasureSharedCandidate>,
}

impl MeasureParallelAcc {
    fn merge(&mut self, other: Self) {
        self.total = self.total.saturating_add(other.total);
        self.shared.extend(other.shared);
    }
}

fn measure_dir_parallel_inner(
    start_dir: PathBuf,
    expected_dev: u64,
    cluster_size: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    min_age_days: Option<u64>,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> MeasureParallelAcc {
    let mut acc = MeasureParallelAcc::default();
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return MeasureParallelAcc::default();
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let child_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_windows_reparse_point_metadata(&meta) {
                continue;
            }
            if meta.is_dir() {
                if firmlink_policy.is_twin(&child_path)
                    || is_virtual_pseudo_fs_root(&child_path)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(meta.dev()),
                        false,
                    ) else {
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                subdirs.push((child_path, next_dev));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = modified_utc(&meta) else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let is_placeholder =
                broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
            let (dev, ino, is_hardlink, phys) =
                probe_entry_identity_and_phys(&child_path, &meta, cluster_size, is_placeholder);
            if phys == 0 {
                continue;
            }

            #[cfg(target_os = "macos")]
            let clone_id = if meta.is_file()
                && let Some(info) = query_apfs_clone_info(&child_path)
                && info.shares_all_blocks
                && info.clone_id != 0
            {
                Some(info.clone_id)
            } else {
                None
            };
            #[cfg(not(target_os = "macos"))]
            let clone_id: Option<u64> = None;

            if is_hardlink || clone_id.is_some() {
                acc.shared.push(MeasureSharedCandidate {
                    path: child_path,
                    dev,
                    ino,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|(s, sub_dev)| {
                    measure_dir_parallel_inner(
                        s,
                        sub_dev,
                        cluster_size,
                        firmlink_policy,
                        min_age_days,
                        now,
                        cancel,
                    )
                })
                .reduce(MeasureParallelAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        } else {
            stack.extend(subdirs);
        }
    }

    acc
}

fn measure_dir_physical_bytes(root: &Path, min_age_days: Option<u64>) -> u64 {
    measure_dir_physical_bytes_with_cancel(root, min_age_days, &CancellationToken::new())
}

pub(crate) fn measure_dir_physical_bytes_with_cancel(
    root: &Path,
    min_age_days: Option<u64>,
    cancel: &CancellationToken,
) -> u64 {
    if cancel.is_cancelled() || !root.is_dir() {
        return 0;
    }

    let Ok(root_meta) = std::fs::metadata(root) else {
        return 0;
    };
    if !root_meta.is_dir() {
        return 0;
    }
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some(total) = macos_bulk::try_measure_dir_physical_bytes_bulk(
            &walk_root,
            &root_meta,
            &firmlink_policy,
            min_age_days,
            now,
            cancel,
        ) {
            return total;
        }
        if cancel.is_cancelled() {
            return 0;
        }
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    #[cfg(windows)]
    let cluster_size = super::walkers_windows::query_windows_volume_cluster_size(&walk_root);
    #[cfg(not(windows))]
    let cluster_size = 4096u64;

    let acc = measure_dir_parallel_inner(
        walk_root,
        root_dev,
        cluster_size,
        &firmlink_policy,
        min_age_days,
        now,
        cancel,
    );
    if cancel.is_cancelled() {
        return 0;
    }
    finalize_measured_shared(acc.total, acc.shared)
}

/// Pure read-only helper surfacing high-value heavy directories that exist under `paths`:
/// `Old Downloads 90d+`, `Xcode DerivedData/Simulators`, `iOS Backups`, `Docker/OrbStack Data`,
/// `Steam Library`, and `mise installs`.
pub fn collect_hidden_space_insights(paths: &StandardPaths) -> Vec<HiddenSpaceInsight> {
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Old Downloads (90+ days untouched) + 2. High-value heavy directories
    let mut candidates: Vec<(&str, &str, PathBuf, &str, Option<u64>)> = Vec::with_capacity(16);

    let downloads = paths.home.join("Downloads");
    if downloads.is_dir() {
        candidates.push((
            "old_downloads_90d",
            "Old Downloads (90d+)",
            downloads,
            "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.",
            Some(90),
        ));
    }

    let mut dir_candidates: Vec<(&str, &str, PathBuf, &str)> = vec![
        (
            "xcode_derived_data",
            "Xcode DerivedData",
            paths.home.join("Library/Developer/Xcode/DerivedData"),
            "Xcode build intermediates; safe to clean stale project build caches when Xcode is closed.",
        ),
        (
            "xcode_simulators",
            "Xcode Simulators",
            paths.home.join("Library/Developer/CoreSimulator/Devices"),
            "iOS/tvOS/watchOS simulator device volumes; prune unavailable runtimes with 'xcrun simctl delete unavailable'.",
        ),
        (
            "xcode_simulator_caches",
            "Xcode Simulator Caches",
            paths.home.join("Library/Developer/CoreSimulator/Caches"),
            "Xcode CoreSimulator dyld and runtime caches; clean safely when simulators are stopped.",
        ),
        (
            "ios_backups",
            "iOS Backups",
            paths
                .home
                .join("Library/Application Support/MobileSync/Backup"),
            "Local iPhone/iPad device backups; remove obsolete device backups via Finder or Apple Devices.",
        ),
        (
            "orbstack_data",
            "OrbStack Data",
            paths.home.join("OrbStack"),
            "OrbStack Linux VM and container storage; reclaim space via 'orb' or 'docker system prune'.",
        ),
        (
            "orbstack_state",
            "OrbStack State",
            paths.home.join(".orbstack"),
            "OrbStack VM disk images and state; inspect unused volumes and images before pruning.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("Library/Containers/com.docker.docker/Data"),
            "Docker Desktop VM disk images and container layers; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join(".local/share/docker"),
            "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("AppData/Local/Docker"),
            "Docker Desktop WSL/VM disk images; prune unused data with 'docker system prune'.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("Library/Application Support/Steam"),
            "Installed Steam games and shader caches; uninstall unused titles from the Steam client.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".local/share/Steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".steam/steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("AppData/Local/Steam"),
            "Steam local library and caches; uninstall unused titles from the Steam client.",
        ),
        (
            "mise_installs",
            "mise installs",
            paths.home.join(".local/share/mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ),
    ];

    if is_real_home_dir(&paths.home)
        && let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        dir_candidates.push((
            "mise_installs",
            "mise installs",
            xdg_data.join("mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ));
    }

    for (id, label, path, hint) in dir_candidates {
        if !path.is_dir() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !visited_dirs.insert(canonical) {
            continue;
        }
        candidates.push((id, label, path, hint, None));
    }

    let mut insights: Vec<HiddenSpaceInsight> = candidates
        .into_par_iter()
        .filter_map(|(id, label, path, hint, min_age)| {
            let size_bytes = measure_dir_physical_bytes(&path, min_age);
            if size_bytes == 0 {
                return None;
            }
            Some(HiddenSpaceInsight {
                id: id.to_string(),
                label: label.to_string(),
                path,
                size_bytes,
                hint: hint.to_string(),
            })
        })
        .collect();

    if cfg!(target_os = "linux") && is_real_home_dir(&paths.home) {
        insights.extend(crate::btrfs::collect_live_btrfs_hidden_space_insights());
    }

    insights.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.path.cmp(&b.path))
    });

    insights
}
