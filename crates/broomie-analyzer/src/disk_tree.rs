use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

/// Recursive `ncdu`-style disk usage tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTreeNode {
    /// File or directory basename.
    pub name: String,
    /// Full path to this entry.
    pub path: PathBuf,
    /// Allocated physical size in bytes (`blocks() * 512` on Unix, `len()` elsewhere).
    pub size_bytes: u64,
    /// Apparent file size in bytes (`metadata.len()`), summed recursively for directories.
    pub apparent_bytes: u64,
    /// Total regular/non-directory files contained recursively.
    pub file_count: u64,
    /// Total subdirectories contained recursively.
    pub dir_count: u64,
    /// Whether this node is a directory.
    pub is_dir: bool,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
    /// Child nodes sorted by `size_bytes` descending.
    pub children: Vec<DiskTreeNode>,
}

/// Filter parameters for finding large and/or old files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeOldFilter {
    /// Minimum apparent file size in bytes.
    pub min_size_bytes: u64,
    /// Optional minimum age in days since last modification.
    pub min_age_days: Option<u64>,
    /// Maximum number of entries to return.
    pub top: usize,
}

/// A file matching [`LargeOldFilter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    /// Full path to the file.
    pub path: PathBuf,
    /// Apparent file size in bytes.
    pub size_bytes: u64,
    /// Age in whole days since `modified_at`.
    pub age_days: u64,
    /// Last modification timestamp.
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug)]
struct TempNode {
    name: String,
    path: PathBuf,
    depth: usize,
    parent: Option<PathBuf>,
    is_dir: bool,
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    modified_at: Option<DateTime<Utc>>,
    children_paths: Vec<PathBuf>,
}

#[cfg(unix)]
fn physical_size(meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn physical_size(meta: &Metadata) -> u64 {
    meta.len()
}

fn modified_utc(meta: &Metadata) -> Option<DateTime<Utc>> {
    meta.modified().ok().map(DateTime::<Utc>::from)
}

fn node_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    cancel: &CancellationToken,
) -> jwalk::WalkDir {
    let cancel_walk = cancel.clone();
    WalkDir::new(root)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            if cancel_walk.is_cancelled() {
                children.clear();
                return;
            }
            children.retain_mut(|res| {
                let Ok(entry) = res else {
                    return true;
                };
                if !entry.file_type.is_dir() {
                    return true;
                }
                let entry_path = entry.path();
                if is_virtual_pseudo_fs_root(&entry_path) {
                    return false;
                }
                #[cfg(unix)]
                if let Some(expected_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = entry.metadata()
                        && meta.dev() != expected_dev
                    {
                        entry.read_children = None;
                        return false;
                    }
                }
                true
            });
        })
}

/// Scans `root` in parallel (`jwalk`/`rayon`) and builds a recursive [`DiskTreeNode`] tree
/// sorted by `size_bytes` descending, respecting `max_depth` and `cancel`.
pub fn scan_disk_tree(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<DiskTreeNode, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if !root_meta.is_dir() {
        let is_file = root_meta.is_file();
        return Ok(DiskTreeNode {
            name: node_name(root),
            path: root.to_path_buf(),
            size_bytes: physical_size(&root_meta),
            apparent_bytes: root_meta.len(),
            file_count: u64::from(is_file),
            dir_count: 0,
            is_dir: false,
            modified_at: modified_utc(&root_meta),
            children: Vec::new(),
        });
    }

    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };

    let mut nodes: HashMap<PathBuf, TempNode> = HashMap::new();
    nodes.insert(
        walk_root.clone(),
        TempNode {
            name: node_name(root),
            path: root.to_path_buf(),
            depth: 0,
            parent: None,
            is_dir: true,
            size_bytes: 0,
            apparent_bytes: 0,
            file_count: 0,
            dir_count: 0,
            modified_at: modified_utc(&root_meta),
            children_paths: Vec::new(),
        },
    );

    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let keep_limit = max_depth.unwrap_or(usize::MAX);
    let mut max_kept_depth = 0usize;
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during disk tree scan");
                continue;
            }
        };

        let depth = entry.depth;
        if depth == 0 {
            continue;
        }

        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %path.display(), error = %err, "skipping entry metadata error");
                continue;
            }
        };

        let is_dir = entry.file_type().is_dir();
        if !is_dir {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                    continue;
                }
            }
        }
        let phys = if is_dir { 0 } else { physical_size(&meta) };
        let apparent = if is_dir { 0 } else { meta.len() };
        let mod_at = modified_utc(&meta);

        if depth <= keep_limit {
            max_kept_depth = max_kept_depth.max(depth);
            let parent_path = entry.parent_path().to_path_buf();
            if let Some(parent_node) = nodes.get_mut(&parent_path) {
                parent_node.children_paths.push(path.clone());
            }
            nodes.insert(
                path.clone(),
                TempNode {
                    name: node_name(&path),
                    path,
                    depth,
                    parent: Some(parent_path),
                    is_dir,
                    size_bytes: phys,
                    apparent_bytes: apparent,
                    file_count: u64::from(!is_dir),
                    dir_count: 0,
                    modified_at: mod_at,
                    children_paths: Vec::new(),
                },
            );
        } else {
            // Roll entries deeper than `max_depth` directly into their kept ancestor.
            let steps_up = depth - keep_limit;
            let mut ancestor = path.as_path();
            for _ in 0..steps_up {
                if let Some(p) = ancestor.parent() {
                    ancestor = p;
                }
            }
            if let Some(ancestor_node) = nodes.get_mut(ancestor) {
                if is_dir {
                    ancestor_node.dir_count = ancestor_node.dir_count.saturating_add(1);
                } else {
                    ancestor_node.size_bytes = ancestor_node.size_bytes.saturating_add(phys);
                    ancestor_node.apparent_bytes =
                        ancestor_node.apparent_bytes.saturating_add(apparent);
                    ancestor_node.file_count = ancestor_node.file_count.saturating_add(1);
                }
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    // Group kept paths by depth so we can aggregate bottom-up in O(N).
    let mut by_depth: Vec<Vec<PathBuf>> = vec![Vec::new(); max_kept_depth + 1];
    for (path, node) in &nodes {
        by_depth[node.depth].push(path.clone());
    }

    for depth in (1..=max_kept_depth).rev() {
        for path in &by_depth[depth] {
            let (parent_opt, sz, app, fc, dc, is_dir) = match nodes.get(path) {
                Some(n) => (
                    n.parent.clone(),
                    n.size_bytes,
                    n.apparent_bytes,
                    n.file_count,
                    n.dir_count,
                    n.is_dir,
                ),
                None => continue,
            };
            if let Some(parent_path) = parent_opt
                && let Some(parent) = nodes.get_mut(&parent_path)
            {
                parent.size_bytes = parent.size_bytes.saturating_add(sz);
                parent.apparent_bytes = parent.apparent_bytes.saturating_add(app);
                parent.file_count = parent.file_count.saturating_add(fc);
                parent.dir_count = parent
                    .dir_count
                    .saturating_add(dc)
                    .saturating_add(u64::from(is_dir));
            }
        }
    }

    build_tree_node_iterative(&walk_root, &mut nodes).ok_or_else(|| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: "root missing after scan".to_string(),
    })
}

fn build_tree_node_iterative(
    root_path: &Path,
    nodes: &mut HashMap<PathBuf, TempNode>,
) -> Option<DiskTreeNode> {
    enum Frame {
        Enter(PathBuf),
        Exit { temp: TempNode, child_count: usize },
    }

    let mut stack = vec![Frame::Enter(root_path.to_path_buf())];
    let mut built: Vec<DiskTreeNode> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(path) => {
                let Some(mut temp) = nodes.remove(&path) else {
                    continue;
                };
                let child_paths = std::mem::take(&mut temp.children_paths);
                let existing_children: Vec<PathBuf> = child_paths
                    .into_iter()
                    .filter(|p| nodes.contains_key(p))
                    .collect();
                let child_count = existing_children.len();
                stack.push(Frame::Exit { temp, child_count });
                for child_path in existing_children.into_iter().rev() {
                    stack.push(Frame::Enter(child_path));
                }
            }
            Frame::Exit { temp, child_count } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);
                children.sort_by(|a, b| {
                    b.size_bytes
                        .cmp(&a.size_bytes)
                        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                        .then_with(|| a.name.cmp(&b.name))
                });
                built.push(DiskTreeNode {
                    name: temp.name,
                    path: temp.path,
                    size_bytes: temp.size_bytes,
                    apparent_bytes: temp.apparent_bytes,
                    file_count: temp.file_count,
                    dir_count: temp.dir_count,
                    is_dir: temp.is_dir,
                    modified_at: temp.modified_at,
                    children,
                });
            }
        }
    }

    built.pop()
}

/// Finds files under `root` matching size and age criteria in `filter`, sorted largest-first
/// and truncated to `filter.top`.
pub fn find_large_old_files(
    root: &Path,
    filter: &LargeOldFilter,
    cancel: &CancellationToken,
) -> Result<Vec<LargeFileEntry>, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let mut matches = Vec::new();
    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during large/old scan");
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %entry.path().display(), error = %err, "skipping metadata error");
                continue;
            }
        };

        let size_bytes = meta.len();
        if size_bytes < filter.min_size_bytes {
            continue;
        }

        let Some(modified_at) = modified_utc(&meta) else {
            continue;
        };

        let age_days = now
            .signed_duration_since(modified_at)
            .num_days()
            .max(0)
            .cast_unsigned();

        if let Some(min_age) = filter.min_age_days
            && age_days < min_age
        {
            continue;
        }

        matches.push(LargeFileEntry {
            path: entry.path(),
            size_bytes,
            age_days,
            modified_at,
        });
    }

    matches.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.age_days.cmp(&a.age_days))
            .then_with(|| a.path.cmp(&b.path))
    });
    matches.truncate(filter.top);
    Ok(matches)
}
