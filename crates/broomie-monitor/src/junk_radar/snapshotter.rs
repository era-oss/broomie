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
        let (size_bytes, file_count) = measure_dir_bounded(&dir, &excluded);
        snapshots.push(DirSnapshot {
            dir_path: dir.to_string_lossy().into_owned(),
            category: category.to_string(),
            size_bytes,
            file_count,
        });
    }

    snapshots
}

fn measure_dir_bounded(root: &Path, excluded_subdirs: &HashSet<PathBuf>) -> (u64, u64) {
    let mut total_bytes = 0_u64;
    let mut total_files = 0_u64;
    let mut visited_entries = 0_usize;
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH || visited_entries >= MAX_ENTRIES_PER_DIR {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited_entries >= MAX_ENTRIES_PER_DIR {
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
                if !excluded_subdirs.is_empty() {
                    let canon =
                        std::fs::canonicalize(&entry_path).unwrap_or_else(|_| entry_path.clone());
                    if excluded_subdirs.contains(&canon) {
                        continue;
                    }
                }
                if depth < MAX_DIR_DEPTH {
                    stack.push((entry_path, depth + 1));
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
    }

    (total_bytes, total_files)
}
