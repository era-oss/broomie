//! Zero-driver install snapshot diff uninstaller (F12).
//!
//! Captures lightweight read-only filesystem metadata snapshots before and after running an
//! installer, then diffs them to identify every added file, newly created directory, LaunchAgent,
//! and modified configuration file without requiring any kernel driver.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use broomie_platform::{StandardPaths, is_cloud_placeholder_metadata, is_real_home_dir};
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Lightweight file or directory metadata captured in an [`InstallSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracedFileMeta {
    /// File byte length (`0` for directories).
    pub size_bytes: u64,
    /// Last modification timestamp in whole seconds since the Unix epoch.
    pub modified_epoch_secs: i64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
}

/// Read-only filesystem snapshot captured across watched install roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallSnapshot {
    /// Unique snapshot identifier.
    pub id: String,
    /// Human-readable snapshot label (e.g. `"before-myapp"`).
    pub label: String,
    /// UTC timestamp when the snapshot was captured.
    pub captured_at: DateTime<Utc>,
    /// Root directories watched by this snapshot.
    pub roots: Vec<PathBuf>,
    /// Sorted map of captured paths to metadata.
    pub entries: BTreeMap<PathBuf, TracedFileMeta>,
    /// `true` if `max_entries` was reached before scanning all roots completely.
    pub truncated: bool,
}

/// Single added or modified path reported by [`diff_install_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracedPathEntry {
    /// Path on disk.
    pub path: PathBuf,
    /// File size in bytes, or rolled-up sum of added descendant files for collapsed directories.
    pub size_bytes: u64,
    /// Whether this entry represents a directory.
    pub is_dir: bool,
}

/// Diff report comparing a baseline [`InstallSnapshot`] against a post-install snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallDiffReport {
    /// Baseline snapshot trace identifier.
    pub trace_id: String,
    /// Name of the installed application being traced.
    pub app_name: String,
    /// Baseline snapshot capture timestamp.
    pub baseline_at: DateTime<Utc>,
    /// Post-install snapshot capture timestamp.
    pub completed_at: DateTime<Utc>,
    /// Root directories covered by the trace.
    pub roots: Vec<PathBuf>,
    /// Newly added top-level directories (with rolled-up sizes) and leaf files, sorted descending by `size_bytes`.
    pub added_paths: Vec<TracedPathEntry>,
    /// Existing files whose size or modification timestamp changed, sorted descending by `size_bytes`.
    pub modified_paths: Vec<TracedPathEntry>,
    /// Total bytes across all newly added files.
    pub total_added_bytes: u64,
}

fn push_unique_root(roots: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if !seen.insert(path.clone()) {
        return;
    }
    if roots.iter().any(|existing| path.starts_with(existing)) {
        return;
    }
    roots.retain(|existing| !existing.starts_with(&path));
    roots.push(path);
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn parent_xdg_root(dir: &Path) -> Option<PathBuf> {
    if dir.file_name().and_then(|n| n.to_str()) == Some("broomie") {
        return dir.parent().map(Path::to_path_buf);
    }
    None
}

/// Returns platform-aware standard application, configuration, and support directories to watch
/// during an install trace, respecting [`is_real_home_dir`] for system-wide paths.
#[must_use]
pub fn default_install_trace_roots(paths: &StandardPaths) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let real_home = is_real_home_dir(&paths.home);

    #[cfg(target_os = "macos")]
    {
        let library = paths.home.join("Library");
        for rel in [
            paths.home.join("Applications"),
            library.join("Application Support"),
            library.join("Preferences"),
            library.join("LaunchAgents"),
            library.join("Caches"),
            library.join("Containers"),
            library.join("Group Containers"),
            library.join("Logs"),
        ] {
            push_unique_root(&mut roots, &mut seen, rel);
        }
        if real_home {
            for sys_root in [
                "/Applications",
                "/Library/Application Support",
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
                "/Library/Preferences",
            ] {
                push_unique_root(&mut roots, &mut seen, PathBuf::from(sys_root));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let config_root =
            parent_xdg_root(&paths.config_dir).unwrap_or_else(|| paths.home.join(".config"));
        let data_root = parent_xdg_root(&paths.data_dir)
            .unwrap_or_else(|| paths.home.join(".local").join("share"));
        let cache_root =
            parent_xdg_root(&paths.cache_dir).unwrap_or_else(|| paths.home.join(".cache"));

        for user_root in [
            config_root.clone(),
            data_root.clone(),
            cache_root.clone(),
            paths.home.join(".config"),
            paths.home.join(".local").join("share"),
            paths.home.join(".cache"),
            paths.home.join(".local").join("bin"),
            config_root.join("autostart"),
            config_root.join("systemd").join("user"),
        ] {
            push_unique_root(&mut roots, &mut seen, user_root);
        }

        if real_home {
            for sys_root in [
                "/opt",
                "/usr/local/bin",
                "/usr/local/share/applications",
                "/etc/systemd/system",
                "/etc/xdg/autostart",
            ] {
                push_unique_root(&mut roots, &mut seen, PathBuf::from(sys_root));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let roaming = if real_home {
            std::env::var_os("APPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        } else {
            None
        }
        .unwrap_or_else(|| paths.home.join("AppData").join("Roaming"));
        let local = if real_home {
            std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        } else {
            None
        }
        .unwrap_or_else(|| paths.home.join("AppData").join("Local"));
        for user_root in [roaming, local, paths.home.join("AppData").join("LocalLow")] {
            push_unique_root(&mut roots, &mut seen, user_root);
        }
        if real_home {
            for env_key in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
                if let Some(val) = std::env::var_os(env_key) {
                    push_unique_root(&mut roots, &mut seen, PathBuf::from(val));
                }
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = real_home;
        push_unique_root(&mut roots, &mut seen, paths.home.join(".config"));
        push_unique_root(
            &mut roots,
            &mut seen,
            paths.home.join(".local").join("share"),
        );
    }

    roots
}

fn modified_epoch_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn build_snapshot_id(label: &str, captured_at: DateTime<Utc>) -> String {
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let slug: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("trace-{}-{seq}", captured_at.timestamp_millis())
    } else {
        format!("trace-{}-{seq}-{slug}", captured_at.timestamp_millis())
    }
}

/// Captures a read-only metadata snapshot across `roots` using single-threaded `jwalk` traversal,
/// skipping symlinks and cloud placeholders, and stopping cleanly when `max_entries` or `cancel`
/// is triggered.
pub fn capture_install_snapshot(
    label: &str,
    roots: &[PathBuf],
    max_entries: usize,
    cancel: &CancellationToken,
) -> Result<InstallSnapshot, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let captured_at = Utc::now();
    let id = build_snapshot_id(label, captured_at);
    let mut entries = BTreeMap::new();
    let mut truncated = false;

    'outer: for root in roots {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(root_meta) = std::fs::symlink_metadata(root) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || is_cloud_placeholder_metadata(&root_meta) {
            continue;
        }

        if root_meta.is_file() {
            if entries.len() >= max_entries {
                truncated = true;
                break 'outer;
            }
            entries.insert(
                root.clone(),
                TracedFileMeta {
                    size_bytes: root_meta.len(),
                    modified_epoch_secs: modified_epoch_secs(&root_meta),
                    is_dir: false,
                },
            );
            continue;
        }

        if !root_meta.is_dir() {
            continue;
        }

        for item in WalkDir::new(root)
            .parallelism(jwalk::Parallelism::Serial)
            .skip_hidden(false)
            .follow_links(false)
        {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let Ok(entry) = item else {
                continue;
            };
            // Skip the watched root directory itself so additions inside it are tracked individually.
            if entry.depth() == 0 {
                continue;
            }
            if entry.file_type().is_symlink() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() || is_cloud_placeholder_metadata(&meta) {
                continue;
            }

            if entries.len() >= max_entries {
                truncated = true;
                break 'outer;
            }

            let is_dir = meta.is_dir();
            entries.insert(
                entry.path(),
                TracedFileMeta {
                    size_bytes: if is_dir { 0 } else { meta.len() },
                    modified_epoch_secs: modified_epoch_secs(&meta),
                    is_dir,
                },
            );
        }
    }

    Ok(InstallSnapshot {
        id,
        label: label.to_string(),
        captured_at,
        roots: roots.to_vec(),
        entries,
        truncated,
    })
}

fn find_top_newly_added_dir<'a>(
    path: &'a Path,
    added_dirs: &HashSet<&'a Path>,
) -> Option<&'a Path> {
    let mut top: Option<&'a Path> = None;
    for ancestor in path.ancestors().skip(1) {
        if added_dirs.contains(ancestor) {
            top = Some(ancestor);
        }
    }
    top
}

/// Computes the diff between `before` and `after` [`InstallSnapshot`]s, collapsing newly added
/// child entries under newly created top-level directories while rolling up their byte sizes.
#[must_use]
pub fn diff_install_snapshots(
    app_name: &str,
    before: &InstallSnapshot,
    after: &InstallSnapshot,
) -> InstallDiffReport {
    let roots = if after.roots.is_empty() {
        before.roots.clone()
    } else {
        after.roots.clone()
    };

    // Fail closed if either snapshot was truncated at `max_entries`, because omitted entries in
    // `before` would otherwise make pre-existing directories appear newly added in `after`.
    if before.truncated || after.truncated {
        return InstallDiffReport {
            trace_id: before.id.clone(),
            app_name: app_name.to_string(),
            baseline_at: before.captured_at,
            completed_at: after.captured_at,
            roots,
            added_paths: Vec::new(),
            modified_paths: Vec::new(),
            total_added_bytes: 0,
        };
    }

    let mut added_dirs: HashSet<&Path> = HashSet::new();
    for (path, meta) in &after.entries {
        if meta.is_dir && !before.entries.contains_key(path) {
            added_dirs.insert(path.as_path());
        }
    }

    let mut top_dir_sizes: BTreeMap<PathBuf, u64> = BTreeMap::new();
    for &dir in &added_dirs {
        if find_top_newly_added_dir(dir, &added_dirs).is_none() {
            top_dir_sizes.insert(dir.to_path_buf(), 0);
        }
    }

    let mut added_leaf_files: Vec<TracedPathEntry> = Vec::new();
    let mut modified_paths: Vec<TracedPathEntry> = Vec::new();
    let mut total_added_bytes: u64 = 0;

    for (path, after_meta) in &after.entries {
        if let Some(before_meta) = before.entries.get(path) {
            if !after_meta.is_dir
                && (after_meta.size_bytes != before_meta.size_bytes
                    || after_meta.modified_epoch_secs != before_meta.modified_epoch_secs)
            {
                modified_paths.push(TracedPathEntry {
                    path: path.clone(),
                    size_bytes: after_meta.size_bytes,
                    is_dir: false,
                });
            }
            continue;
        }

        if after_meta.is_dir {
            continue;
        }

        total_added_bytes = total_added_bytes.saturating_add(after_meta.size_bytes);
        if let Some(top_dir) = find_top_newly_added_dir(path, &added_dirs) {
            if let Some(acc) = top_dir_sizes.get_mut(top_dir) {
                *acc = acc.saturating_add(after_meta.size_bytes);
            }
        } else {
            added_leaf_files.push(TracedPathEntry {
                path: path.clone(),
                size_bytes: after_meta.size_bytes,
                is_dir: false,
            });
        }
    }

    let mut added_paths: Vec<TracedPathEntry> = top_dir_sizes
        .into_iter()
        .map(|(path, size_bytes)| TracedPathEntry {
            path,
            size_bytes,
            is_dir: true,
        })
        .chain(added_leaf_files)
        .collect();

    added_paths.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    modified_paths.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    InstallDiffReport {
        trace_id: before.id.clone(),
        app_name: app_name.to_string(),
        baseline_at: before.captured_at,
        completed_at: after.captured_at,
        roots,
        added_paths,
        modified_paths,
        total_added_bytes,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn diff_install_snapshots_fails_closed_when_either_snapshot_is_truncated() {
        let mut entries_after = BTreeMap::new();
        entries_after.insert(
            PathBuf::from("/tmp/new_app"),
            TracedFileMeta {
                size_bytes: 4096,
                is_dir: true,
                modified_epoch_secs: 100,
            },
        );
        let before = InstallSnapshot {
            id: "snap".into(),
            label: "before".into(),
            captured_at: Utc::now(),
            roots: vec![PathBuf::from("/tmp")],
            entries: BTreeMap::new(),
            truncated: true,
        };
        let after = InstallSnapshot {
            id: "snap".into(),
            label: "after".into(),
            captured_at: Utc::now(),
            roots: vec![PathBuf::from("/tmp")],
            entries: entries_after,
            truncated: false,
        };
        let diff = diff_install_snapshots("DemoApp", &before, &after);
        assert!(diff.added_paths.is_empty());
        assert!(diff.modified_paths.is_empty());
        assert_eq!(diff.total_added_bytes, 0);
    }
}
