use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use broomie_storage::DirSnapshot;

const MAX_DIR_DEPTH: usize = 8;
const MAX_ENTRIES_PER_DIR: usize = 50_000;

/// Captures directory size and file-count snapshots for hot cache, temp, container,
/// trash, and AI-agent directories without following symlinks.
pub fn capture_hot_dir_snapshots(
    paths: &StandardPaths,
    profile: &PlatformProfile,
) -> Vec<DirSnapshot> {
    capture_hot_dir_snapshots_with_entry_limit(paths, profile, MAX_ENTRIES_PER_DIR)
}

/// Captures directory snapshots with a configurable per-directory entry cap.
///
/// Directories that hit `max_entries_per_dir` are omitted rather than emitted with partial
/// byte totals so cross-session growth deltas never report bogus shrinkage or growth.
pub fn capture_hot_dir_snapshots_with_entry_limit(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    max_entries_per_dir: usize,
) -> Vec<DirSnapshot> {
    let mut candidates: Vec<(PathBuf, &str)> = Vec::new();

    if let Some(user_cache) = paths.cache_dir.parent()
        && user_cache != paths.home
    {
        candidates.push((user_cache.to_path_buf(), "Cache"));
    }
    candidates.push((paths.cache_dir.clone(), "Cache"));
    candidates.push((paths.temp_dir.clone(), "Temp"));

    // Dev toolchains
    candidates.push((paths.home.join(".cargo").join("registry"), "DevCache"));
    candidates.push((paths.home.join(".npm"), "DevCache"));
    candidates.push((paths.home.join(".pnpm-store"), "DevCache"));
    candidates.push((paths.home.join(".cache").join("pip"), "DevCache"));
    candidates.push((paths.home.join(".cache").join("uv"), "DevCache"));
    candidates.push((paths.home.join(".gradle").join("caches"), "DevCache"));

    // AI / coding agent data & logs
    candidates.push((paths.home.join(".claude"), "AiAgent"));
    candidates.push((paths.home.join(".codex"), "AiAgent"));
    candidates.push((paths.home.join(".cursor"), "AiAgent"));
    candidates.push((paths.home.join(".gemini"), "AiAgent"));
    candidates.push((
        paths.home.join(".local").join("share").join("opencode"),
        "AiAgent",
    ));

    // Containers
    candidates.push((paths.home.join(".docker"), "Container"));

    // Trash directories
    for trash_dir in &paths.trash_dirs {
        candidates.push((trash_dir.clone(), "Trash"));
    }

    match &profile.os {
        OsKind::MacOs { .. } => {
            candidates.push((paths.home.join("Library").join("Caches"), "Cache"));
            candidates.push((paths.home.join("Library").join("Logs"), "Logs"));
        }
        OsKind::Windows { .. } => {
            candidates.push((
                paths.home.join("AppData").join("Local").join("Temp"),
                "Temp",
            ));
        }
        OsKind::Linux(_) => {
            candidates.push((paths.home.join(".local").join("state"), "Logs"));
        }
    }

    let mut seen = HashSet::new();
    let mut resolved: Vec<(PathBuf, PathBuf, &str)> = Vec::new();

    for (dir, category) in candidates {
        if !dir.is_dir() {
            continue;
        }
        let canonical = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(canonical.clone()) {
            continue;
        }
        resolved.push((dir, canonical, category));
    }

    let all_canonicals: Vec<PathBuf> = resolved.iter().map(|(_, c, _)| c.clone()).collect();
    let mut snapshots = Vec::with_capacity(resolved.len());

    for (dir, canonical, category) in resolved {
        // Skip nested candidate directories inside a broader parent (e.g. `~/.cache/pip` inside `~/.cache`)
        // so `total_growth_bytes` never double-counts overlapping directories.
        let excluded: HashSet<PathBuf> = all_canonicals
            .iter()
            .filter(|other| *other != &canonical && other.starts_with(&canonical))
            .cloned()
            .collect();
        let (size_bytes, file_count, hit_entry_cap) =
            measure_dir_bounded(&dir, &canonical, &excluded, max_entries_per_dir);
        if hit_entry_cap {
            tracing::warn!(
                dir = %dir.display(),
                max_entries = max_entries_per_dir,
                "directory hit snapshot entry cap; omitting incomplete snapshot to avoid bogus growth delta"
            );
            continue;
        }
        snapshots.push(DirSnapshot {
            dir_path: dir.to_string_lossy().into_owned(),
            category: category.to_string(),
            size_bytes,
            file_count,
        });
    }

    snapshots
}

fn measure_dir_bounded(
    root: &Path,
    canonical_root: &Path,
    excluded_subdirs: &HashSet<PathBuf>,
    max_entries_per_dir: usize,
) -> (u64, u64, bool) {
    let mut total_bytes = 0_u64;
    let mut total_files = 0_u64;
    let mut visited_entries = 0_usize;
    let mut hit_entry_cap = false;
    let mut stack = vec![(root.to_path_buf(), canonical_root.to_path_buf(), 0_usize)];
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    while let Some((dir, canon_dir, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH {
            continue;
        }
        if visited_entries >= max_entries_per_dir {
            hit_entry_cap = true;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited_entries >= max_entries_per_dir {
                hit_entry_cap = true;
                break;
            }
            visited_entries += 1;

            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let entry_path = entry.path();
            if ft.is_dir() {
                let child_canon = if excluded_subdirs.is_empty() {
                    PathBuf::new()
                } else {
                    let canon = canon_dir.join(entry.file_name());
                    if excluded_subdirs.contains(&canon) {
                        continue;
                    }
                    canon
                };
                if depth < MAX_DIR_DEPTH {
                    stack.push((entry_path, child_canon, depth + 1));
                }
            } else if ft.is_file()
                && let Ok(meta) = entry.metadata()
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                        continue;
                    }
                }
                total_files = total_files.saturating_add(1);
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
        if hit_entry_cap {
            break;
        }
    }

    (total_bytes, total_files, hit_entry_cap)
}
