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
    let mut chain: Vec<(u64, String)> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();

    for n in nodes {
        if resolved.contains_key(&n.id) {
            continue;
        }
        chain.clear();
        visited.clear();
        let mut cur_id = n.id;
        let mut base_prefix: Option<String> = None;
        let mut hit_cycle = false;

        for _ in 0..4096 {
            if let Some(cached) = resolved.get(&cur_id) {
                base_prefix = Some(cached.clone());
                break;
            }
            if !visited.insert(cur_id) {
                hit_cycle = true;
                break;
            }
            let Some(node) = by_id.get(&cur_id) else {
                break;
            };
            if node.is_root || node.id == node.parent_id {
                resolved.insert(node.id, "<Deleted Root>".to_string());
                base_prefix = Some("<Deleted Root>".to_string());
                break;
            }
            chain.push((node.id, portable_name(&node.name)));
            cur_id = node.parent_id;
        }

        let mut acc = base_prefix.unwrap_or_else(|| "[Orphaned Files]".to_string());
        if hit_cycle {
            // Do not memoize intermediate cycle members since cycle entry order is start-dependent.
            for (_, name) in chain.iter().rev() {
                acc.push('/');
                acc.push_str(name);
            }
            resolved.insert(n.id, acc);
        } else {
            for (ancestor_id, name) in chain.iter().rev() {
                acc.push('/');
                acc.push_str(name);
                resolved.entry(*ancestor_id).or_insert_with(|| acc.clone());
            }
        }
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

    let mut arena = vec![VirtualTreeNode {
        name: "<Deleted Root>".to_string(),
        virtual_path: "<Deleted Root>".to_string(),
        is_dir: true,
        candidate_id: None,
        size_bytes: 0,
        children: Vec::new(),
    }];
    let mut children_links: Vec<Vec<usize>> = vec![Vec::new()];
    let mut dir_index: HashMap<(usize, String), usize> = HashMap::with_capacity(dir_nodes.len());

    for cand in candidates.iter_mut() {
        let raw_vpath = cand.virtual_path.clone().unwrap_or_else(|| {
            let leaf = cand
                .original_name
                .as_deref()
                .map(portable_name)
                .unwrap_or_else(|| format!("file_{}.{}", cand.id, cand.extension));
            format!("[Orphaned Files]/{leaf}")
        });

        let mut segs = raw_vpath.split('/').filter(|s| !s.is_empty());
        let first = segs.next();
        let mut normalized_segments: Vec<&str> = Vec::new();
        if let Some(f) = first
            && f != "<Deleted Root>"
        {
            normalized_segments.push(f);
        }
        normalized_segments.extend(segs);

        if normalized_segments.is_empty() {
            continue;
        }

        let mut full_vpath = String::from("<Deleted Root>");
        for seg in &normalized_segments {
            full_vpath.push('/');
            full_vpath.push_str(seg);
        }
        cand.virtual_path = Some(full_vpath);

        let last_idx = normalized_segments.len() - 1;
        let mut parent_idx = 0usize;
        for &dir_name in &normalized_segments[..last_idx] {
            let key = (parent_idx, dir_name.to_string());
            if let Some(&child_idx) = dir_index.get(&key) {
                parent_idx = child_idx;
            } else {
                let child_vpath = format!("{}/{}", arena[parent_idx].virtual_path, dir_name);
                let child_idx = arena.len();
                arena.push(VirtualTreeNode {
                    name: dir_name.to_string(),
                    virtual_path: child_vpath,
                    is_dir: true,
                    candidate_id: None,
                    size_bytes: 0,
                    children: Vec::new(),
                });
                children_links.push(Vec::new());
                children_links[parent_idx].push(child_idx);
                dir_index.insert(key, child_idx);
                parent_idx = child_idx;
            }
        }

        let leaf_name = normalized_segments[last_idx];
        let leaf_vpath = format!("{}/{}", arena[parent_idx].virtual_path, leaf_name);
        let leaf_idx = arena.len();
        arena.push(VirtualTreeNode {
            name: leaf_name.to_string(),
            virtual_path: leaf_vpath,
            is_dir: false,
            candidate_id: Some(cand.id),
            size_bytes: cand.size_bytes,
            children: Vec::new(),
        });
        children_links.push(Vec::new());
        children_links[parent_idx].push(leaf_idx);
    }

    let mut slots: Vec<Option<VirtualTreeNode>> = arena.into_iter().map(Some).collect();
    let mut root = materialize_arena_node(0, &mut slots, &children_links)?;
    sort_and_aggregate(&mut root);
    Some(root)
}

fn materialize_arena_node(
    idx: usize,
    slots: &mut [Option<VirtualTreeNode>],
    links: &[Vec<usize>],
) -> Option<VirtualTreeNode> {
    let mut node = slots[idx].take()?;
    if !links[idx].is_empty() {
        node.children = Vec::with_capacity(links[idx].len());
        for &child_idx in &links[idx] {
            if let Some(child) = materialize_arena_node(child_idx, slots, links) {
                node.children.push(child);
            }
        }
    }
    Some(node)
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
