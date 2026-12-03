use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use broomie_platform::{ProcessInfo, ProcessInspector};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::agents::classifier::{AgentState, ClassifierThresholds, classify_process};
use crate::agents::signatures::{AgentRole, AgentSignatures};
use crate::error::MonitorError;

/// Coding agent harness or helper process node in a scanned process tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNode {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier, if known.
    pub ppid: Option<u32>,
    /// Process group identifier, if known.
    pub pgid: Option<u32>,
    /// Matched harness identifier (e.g. `"claude"`, `"codex"`) or helper rule ID.
    pub harness_id: String,
    /// Process name.
    pub name: String,
    /// Functional role in the agent hierarchy.
    pub role: AgentRole,
    /// Classified health/lifecycle state.
    pub state: AgentState,
    /// Human-readable reason for the assigned [`AgentState`].
    pub reason: String,
    /// Working directory, if inspectable.
    pub cwd: Option<PathBuf>,
    /// Current Git branch or detached short SHA detected from `cwd`, if any.
    pub git_branch: Option<String>,
    /// Whether `cwd` resides inside a linked Git worktree (`.git` file with `gitdir:`).
    pub is_git_worktree: bool,
    /// TCP ports bound in LISTEN state by this process.
    pub listening_ports: Vec<u16>,
    /// Instantaneous CPU utilization percentage.
    pub cpu_percent: f32,
    /// Resident memory usage in bytes.
    pub memory_bytes: u64,
    /// Elapsed runtime in seconds.
    pub age_secs: u64,
    /// Process start timestamp in Unix epoch seconds (used for PID-reuse validation).
    #[serde(default)]
    pub start_time_secs: u64,
    /// Child agent/helper nodes grouped under this process.
    pub children: Vec<AgentNode>,
}

/// Complete snapshot of all detected coding agent harnesses, helpers, and state tallies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentTreeSnapshot {
    /// UTC timestamp when the process tree was scanned.
    pub captured_at: DateTime<Utc>,
    /// Top-level agent harness or detached helper roots.
    pub roots: Vec<AgentNode>,
    /// Total number of nodes across the entire tree (roots + descendants).
    pub total_agents: usize,
    /// Count of nodes in [`AgentState::Active`].
    pub active_count: usize,
    /// Count of nodes in [`AgentState::TrueZombie`].
    pub zombie_count: usize,
    /// Count of nodes in [`AgentState::OrphanedHelper`].
    pub orphan_count: usize,
    /// Count of nodes in [`AgentState::Runaway`].
    pub runaway_count: usize,
}

#[derive(Debug, Clone)]
struct ClassifiedMeta {
    harness_id: String,
    role: AgentRole,
    has_live_harness_ancestor: bool,
}

/// Scans running processes via `inspector`, matches agent signatures, enriches nodes with
/// CWD/Git/worktree/port metadata, classifies states, and builds the hierarchical tree.
pub fn scan_agent_tree(
    inspector: &dyn ProcessInspector,
    signatures: &AgentSignatures,
    thresholds: &ClassifierThresholds,
) -> Result<AgentTreeSnapshot, MonitorError> {
    let procs = inspector.list_processes()?;
    let self_pid = inspector.current_pid();

    let mut procs_by_pid: HashMap<u32, &ProcessInfo> = HashMap::with_capacity(procs.len());
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut live_pids: HashSet<u32> = HashSet::with_capacity(procs.len());

    for proc in &procs {
        procs_by_pid.insert(proc.pid, proc);
        live_pids.insert(proc.pid);
    }

    for proc in &procs {
        if let Some(ppid) = proc.ppid
            && ppid != proc.pid
            && procs_by_pid
                .get(&ppid)
                .is_some_and(|parent| is_valid_parent_link(proc, parent))
        {
            children_by_ppid.entry(ppid).or_default().push(proc.pid);
        }
    }

    // Step 1: Identify direct signature matches.
    let mut direct_matches: HashMap<u32, (String, AgentRole)> = HashMap::new();
    for proc in &procs {
        if proc.pid == self_pid || proc.pid <= 1 {
            continue;
        }
        if let Some(matched) = signatures.match_process(proc) {
            direct_matches.insert(proc.pid, matched);
        }
    }

    // Step 2: Propagate harness context downward to descendants of matched harnesses.
    let mut included: HashMap<u32, ClassifiedMeta> = HashMap::new();
    for (&pid, (harness_id, role)) in &direct_matches {
        let has_harness_ancestor = has_harness_ancestor_in(pid, &procs_by_pid, &direct_matches);
        let effective_harness_id = if *role == AgentRole::Harness {
            harness_id.clone()
        } else {
            nearest_harness_ancestor_id(pid, &procs_by_pid, &direct_matches)
                .unwrap_or_else(|| harness_id.clone())
        };

        included.insert(
            pid,
            ClassifiedMeta {
                harness_id: effective_harness_id,
                role: *role,
                has_live_harness_ancestor: has_harness_ancestor,
            },
        );
    }

    // Include unmatched direct/transitive children of any matched harness so tree kills & views
    // reflect the full agent subtree.
    let harness_roots: Vec<(u32, String)> = direct_matches
        .iter()
        .filter(|(_, (_, role))| *role == AgentRole::Harness)
        .map(|(&pid, (id, _))| (pid, id.clone()))
        .collect();

    for (root_pid, harness_id) in harness_roots {
        let mut stack: Vec<u32> = children_by_ppid.get(&root_pid).cloned().unwrap_or_default();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(root_pid);

        while let Some(child_pid) = stack.pop() {
            if !visited.insert(child_pid) || child_pid == self_pid || child_pid <= 1 {
                continue;
            }
            included.entry(child_pid).or_insert_with(|| ClassifiedMeta {
                harness_id: harness_id.clone(),
                role: AgentRole::Helper,
                has_live_harness_ancestor: true,
            });
            if let Some(grand_children) = children_by_ppid.get(&child_pid) {
                stack.extend(grand_children.iter().copied());
            }
        }
    }

    // Step 3: Build nodes and tree hierarchy among included PIDs.
    let mut git_cache: HashMap<PathBuf, (Option<String>, bool)> = HashMap::new();
    let mut nodes_by_pid: HashMap<u32, AgentNode> = HashMap::with_capacity(included.len());
    let mut tree_children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut root_pids: Vec<u32> = Vec::new();

    for (&pid, meta) in &included {
        let Some(proc) = procs_by_pid.get(&pid) else {
            continue;
        };
        let (state, reason) = classify_process(
            proc,
            meta.role,
            meta.has_live_harness_ancestor,
            &procs_by_pid,
            &live_pids,
            thresholds,
        );
        let (git_branch, is_git_worktree) = match proc.cwd.as_ref() {
            Some(cwd) => git_cache
                .entry(cwd.clone())
                .or_insert_with(|| detect_git_info(cwd))
                .clone(),
            None => (None, false),
        };

        nodes_by_pid.insert(
            pid,
            AgentNode {
                pid: proc.pid,
                ppid: proc.ppid,
                pgid: proc.pgid,
                harness_id: meta.harness_id.clone(),
                name: proc.name.clone(),
                role: meta.role,
                state,
                reason,
                cwd: proc.cwd.clone(),
                git_branch,
                is_git_worktree,
                listening_ports: proc.listening_ports.clone(),
                cpu_percent: proc.cpu_percent,
                memory_bytes: proc.memory_bytes,
                age_secs: proc.run_time_secs,
                start_time_secs: proc.start_time_secs,
                children: Vec::new(),
            },
        );

        let attached_parent = find_included_ancestor(pid, &procs_by_pid, &included);
        if let Some(parent_pid) = attached_parent {
            tree_children.entry(parent_pid).or_default().push(pid);
        } else {
            root_pids.push(pid);
        }
    }

    root_pids.sort_unstable();
    let mut roots = Vec::with_capacity(root_pids.len());
    let mut visiting = HashSet::new();
    for root_pid in root_pids {
        if let Some(node) =
            build_subtree(root_pid, &mut nodes_by_pid, &tree_children, &mut visiting)
        {
            roots.push(node);
        }
    }

    // Break any remaining closed PPID cycles deterministically so cyclic nodes are never dropped.
    if !nodes_by_pid.is_empty() {
        let mut remaining_pids: Vec<u32> = nodes_by_pid.keys().copied().collect();
        remaining_pids.sort_by_key(|pid| {
            let is_non_harness = nodes_by_pid
                .get(pid)
                .is_none_or(|n| n.role != AgentRole::Harness);
            (is_non_harness, *pid)
        });
        for cycle_root_pid in remaining_pids {
            if !nodes_by_pid.contains_key(&cycle_root_pid) {
                continue;
            }
            if let Some(node) = build_subtree(
                cycle_root_pid,
                &mut nodes_by_pid,
                &tree_children,
                &mut visiting,
            ) {
                roots.push(node);
            }
        }
    }

    let mut counts = StateCounts::default();
    tally_counts(&roots, &mut counts);
    Ok(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots,
        total_agents: counts.total,
        active_count: counts.active,
        zombie_count: counts.zombie,
        orphan_count: counts.orphan,
        runaway_count: counts.runaway,
    })
}

#[derive(Default)]
struct StateCounts {
    total: usize,
    active: usize,
    zombie: usize,
    orphan: usize,
    runaway: usize,
}

pub(crate) fn is_valid_parent_link(child: &ProcessInfo, parent: &ProcessInfo) -> bool {
    if child.pid == parent.pid {
        return false;
    }
    if child.start_time_secs > 0 && parent.start_time_secs > 0 {
        parent.start_time_secs <= child.start_time_secs
    } else {
        true
    }
}

fn has_harness_ancestor_in(
    pid: u32,
    procs_by_pid: &HashMap<u32, &ProcessInfo>,
    direct_matches: &HashMap<u32, (String, AgentRole)>,
) -> bool {
    nearest_harness_ancestor_id(pid, procs_by_pid, direct_matches).is_some()
}

fn nearest_harness_ancestor_id(
    pid: u32,
    procs_by_pid: &HashMap<u32, &ProcessInfo>,
    direct_matches: &HashMap<u32, (String, AgentRole)>,
) -> Option<String> {
    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut child_proc = procs_by_pid.get(&pid).copied();
    let mut cur = child_proc.and_then(|p| p.ppid);
    while let Some(ppid) = cur {
        if !visited.insert(ppid) {
            break;
        }
        let Some(parent_proc) = procs_by_pid.get(&ppid).copied() else {
            break;
        };
        if let Some(c) = child_proc
            && !is_valid_parent_link(c, parent_proc)
        {
            break;
        }
        if let Some((id, role)) = direct_matches.get(&ppid)
            && *role == AgentRole::Harness
        {
            return Some(id.clone());
        }
        child_proc = Some(parent_proc);
        cur = parent_proc.ppid;
    }
    None
}

fn find_included_ancestor(
    pid: u32,
    procs_by_pid: &HashMap<u32, &ProcessInfo>,
    included: &HashMap<u32, ClassifiedMeta>,
) -> Option<u32> {
    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut child_proc = procs_by_pid.get(&pid).copied();
    let mut cur = child_proc.and_then(|p| p.ppid);
    while let Some(ppid) = cur {
        if !visited.insert(ppid) {
            break;
        }
        let Some(parent_proc) = procs_by_pid.get(&ppid).copied() else {
            break;
        };
        if let Some(c) = child_proc
            && !is_valid_parent_link(c, parent_proc)
        {
            break;
        }
        if included.contains_key(&ppid) {
            return Some(ppid);
        }
        child_proc = Some(parent_proc);
        cur = parent_proc.ppid;
    }
    None
}

fn build_subtree(
    pid: u32,
    nodes_by_pid: &mut HashMap<u32, AgentNode>,
    tree_children: &HashMap<u32, Vec<u32>>,
    visiting: &mut HashSet<u32>,
) -> Option<AgentNode> {
    if !visiting.insert(pid) {
        return None;
    }
    let mut node = nodes_by_pid.remove(&pid)?;
    if let Some(child_pids) = tree_children.get(&pid) {
        let mut sorted = child_pids.clone();
        sorted.sort_unstable();
        for child_pid in sorted {
            if let Some(child_node) =
                build_subtree(child_pid, nodes_by_pid, tree_children, visiting)
            {
                node.children.push(child_node);
            }
        }
    }
    visiting.remove(&pid);
    Some(node)
}

fn tally_counts(nodes: &[AgentNode], counts: &mut StateCounts) {
    for node in nodes {
        counts.total += 1;
        match node.state {
            AgentState::Active => counts.active += 1,
            AgentState::TrueZombie => counts.zombie += 1,
            AgentState::OrphanedHelper => counts.orphan += 1,
            AgentState::Runaway => counts.runaway += 1,
        }
        tally_counts(&node.children, counts);
    }
}

/// Reads Git branch and worktree status from `cwd` (walking ancestor directories) without spawning `git`.
pub(crate) fn detect_git_info(cwd: &Path) -> (Option<String>, bool) {
    let mut current = Some(cwd);
    for _ in 0..16 {
        let Some(dir) = current else {
            break;
        };
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            let branch = read_head_branch(&dot_git.join("HEAD"));
            return (branch, false);
        }
        if dot_git.is_file() {
            if let Ok(content) = std::fs::read_to_string(&dot_git)
                && let Some(gitdir_raw) = parse_gitdir_line(&content)
            {
                let gitdir_path = if Path::new(gitdir_raw).is_absolute() {
                    PathBuf::from(gitdir_raw)
                } else {
                    dir.join(gitdir_raw)
                };
                let normalized = gitdir_path.to_string_lossy().replace('\\', "/");
                let is_worktree =
                    normalized.contains("/worktrees/") || gitdir_path.join("commondir").is_file();
                let branch = read_head_branch(&gitdir_path.join("HEAD"));
                return (branch, is_worktree);
            }
            return (None, true);
        }
        current = dir.parent();
    }
    (None, false)
}

fn parse_gitdir_line(content: &str) -> Option<&str> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gitdir:") {
            let path = rest.trim();
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    None
}

fn read_head_branch(head_path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(head_path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        return Some(branch.trim().to_string());
    }
    if let Some(other_ref) = trimmed.strip_prefix("ref:") {
        return Some(other_ref.trim().to_string());
    }
    Some(trimmed.chars().take(8).collect())
}
