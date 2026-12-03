//! Cycle-safe virtual directory tree reconstruction for Tier 3 deleted filesystem records.

use std::collections::{HashMap, HashSet};

use crate::model::{RecoveryCandidate, VirtualTreeNode};
use crate::safety::portable_name;

/// Directory metadata node extracted from NTFS `$MFT`, FAT/exFAT directories, or ext journals.
#[derive(Debug, Clone)]
pub struct DirNodeInput {
    /// Filesystem record ID (FRN, cluster ID, or inode number).
    pub id: u64,
    /// Parent directory record ID.
    pub parent_id: u64,
    /// Directory name.
    pub name: String,
    /// `true` if this node represents the filesystem root directory (e.g. NTFS FRN 5, ext inode 2).
    pub is_root: bool,
}

/// Resolves each directory `id` to its reconstructed relative path under `<Deleted Root>`.
#[must_use]
pub fn resolve_parent_paths(nodes: &[DirNodeInput]) -> HashMap<u64, String> {
    let mut by_id: HashMap<u64, &DirNodeInput> = HashMap::with_capacity(nodes.len());
    for n in nodes {
        by_id.entry(n.id).or_insert(n);
    }

    let mut resolved: HashMap<u64, String> = HashMap::with_capacity(nodes.len());
    for n in nodes {
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut cur_id = n.id;
        let mut is_rooted = false;

        for _ in 0..64 {
            if !visited.insert(cur_id) {
                break;
            }
            let Some(node) = by_id.get(&cur_id) else {
                break;
            };
            if node.is_root || node.id == node.parent_id {
                is_rooted = true;
                break;
            }
            chain.push(portable_name(&node.name));
            cur_id = node.parent_id;
        }

        chain.reverse();
        let prefix = if is_rooted {
            "<Deleted Root>"
        } else {
            "[Orphaned Files]"
        };
        let path = if chain.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}/{}", chain.join("/"))
        };
        resolved.insert(n.id, path);
    }

    resolved
}

/// Builds a hierarchical [`VirtualTreeNode`] rooted at `<Deleted Root>` from `dir_nodes` and
/// `candidates`, guarding against cyclic parent links and grouping parentless files under
/// `[Orphaned Files]`.
pub fn build_virtual_tree(
    dir_nodes: &[DirNodeInput],
    candidates: &mut [RecoveryCandidate],
    _dir_path_map: &HashMap<u64, String>,
) -> Option<VirtualTreeNode> {
    if candidates.is_empty() && dir_nodes.is_empty() {
        return None;
    }

    let mut root = VirtualTreeNode {
        name: "<Deleted Root>".to_string(),
        virtual_path: "<Deleted Root>".to_string(),
        is_dir: true,
        candidate_id: None,
        size_bytes: 0,
        children: Vec::new(),
    };

    for cand in candidates.iter_mut() {
        let raw_vpath = cand.virtual_path.clone().unwrap_or_else(|| {
            let leaf = cand
                .original_name
                .as_deref()
                .map(portable_name)
                .unwrap_or_else(|| format!("file_{}.{}", cand.id, cand.extension));
            format!("[Orphaned Files]/{leaf}")
        });

        let segments: Vec<String> = raw_vpath
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();

        let normalized_segments = if segments.first().map(String::as_str) == Some("<Deleted Root>")
        {
            segments[1..].to_vec()
        } else {
            segments
        };

        if normalized_segments.is_empty() {
            continue;
        }

        cand.virtual_path = Some(format!("<Deleted Root>/{}", normalized_segments.join("/")));
        insert_tree_path(&mut root, &normalized_segments, cand.id, cand.size_bytes);
    }

    sort_and_aggregate(&mut root);
    Some(root)
}

fn insert_tree_path(
    node: &mut VirtualTreeNode,
    segments: &[String],
    candidate_id: u64,
    size_bytes: u64,
) {
    if segments.is_empty() {
        return;
    }
    if segments.len() == 1 {
        let leaf = &segments[0];
        let vpath = format!("{}/{}", node.virtual_path, leaf);
        node.children.push(VirtualTreeNode {
            name: leaf.clone(),
            virtual_path: vpath,
            is_dir: false,
            candidate_id: Some(candidate_id),
            size_bytes,
            children: Vec::new(),
        });
        return;
    }

    let dir_name = &segments[0];
    let child_vpath = format!("{}/{}", node.virtual_path, dir_name);
    let pos = node
        .children
        .iter()
        .position(|c| c.is_dir && c.name == *dir_name);
    let idx = match pos {
        Some(i) => i,
        None => {
            node.children.push(VirtualTreeNode {
                name: dir_name.clone(),
                virtual_path: child_vpath,
                is_dir: true,
                candidate_id: None,
                size_bytes: 0,
                children: Vec::new(),
            });
            node.children.len() - 1
        }
    };
    insert_tree_path(
        &mut node.children[idx],
        &segments[1..],
        candidate_id,
        size_bytes,
    );
}

fn sort_and_aggregate(node: &mut VirtualTreeNode) -> u64 {
    if !node.is_dir {
        return node.size_bytes;
    }
    let mut sum = 0u64;
    for child in &mut node.children {
        sum = sum.saturating_add(sort_and_aggregate(child));
    }
    node.size_bytes = sum;
    node.children.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then(b.size_bytes.cmp(&a.size_bytes))
            .then(a.name.cmp(&b.name))
    });
    sum
}
