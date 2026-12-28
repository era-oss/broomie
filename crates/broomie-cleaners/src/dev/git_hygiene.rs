//! Git-Dirty & Risk-Badge Project Guard + Orphaned Agent Worktree & Repo Bloat Cleaner (`F07`).
//!
//! Read-only inspection of Git repositories and `.git/worktrees/*` admin entries:
//! - Detects orphaned / prunable worktrees where the target checkout directory is missing
//! - Measures `.git`, `.git/objects`, `.git/lfs/objects`, and loose object fanout counts
//! - Safely inspects dirty state, untracked files, branch, and stash count using
//!   `GIT_OPTIONAL_LOCKS=0` without ever mutating repository state.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{
    PlatformProfile, ProcessInfo, SupportStatus, collect_mount_points_under,
    is_container_or_vm_storage_path, is_read_only_filesystem, path_device_id, run_command_bounded,
    run_command_bounded_in_dir, try_cow_clone_file,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::rust::is_cargo_lock_actively_locked;
use crate::error::CleanerError;
use crate::fs_util::{
    allocated_regular_file_bytes, emit_progress, is_excluded, is_protected_cleaner_target,
    is_real_dir, is_symlink_or_reparse_point, jwalk_busy_to_timed_out,
    list_processes_blocking_safe, make_item_id, measure_path, normalize_lexical_path,
    normalize_proc_token, run_blocking_scan, run_walk_with_serial_fallback,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const BLOAT_GIT_DIR_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const BLOAT_LFS_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const BLOAT_GARBAGE_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024;
const BLOAT_COMMIT_GRAPH_MIN_OBJECTS_BYTES: u64 = 50 * 1024 * 1024;
const BLOAT_LOOSE_OBJECTS_THRESHOLD: u64 = 256;
const BLOAT_PACK_COUNT_THRESHOLD: usize = 4;

/// Metadata for a linked Git worktree registered under `<repo_root>/.git/worktrees/*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWorktreeInfo {
    pub repo_root: PathBuf,
    pub worktree_name: String,
    pub worktree_path: PathBuf,
    pub gitdir_admin_path: PathBuf,
    pub is_orphaned: bool,
    pub is_prunable: bool,
    #[serde(default)]
    pub is_stale_agent_worktree: bool,
    pub size_bytes: u64,
    pub branch: Option<String>,
    #[serde(default)]
    pub is_primary: bool,
    #[serde(default)]
    pub is_locked: bool,
    #[serde(default)]
    pub is_dirty: bool,
    #[serde(default)]
    pub dirty_count: usize,
    #[serde(default)]
    pub untracked_count: usize,
    #[serde(default)]
    pub is_unmerged: bool,
    /// Number of commits on this branch ahead of its upstream tracking branch (`@{u}..HEAD`).
    #[serde(default)]
    pub ahead_count: usize,
    /// `true` when `index.lock` or an active merge/rebase/cherry-pick/revert state exists.
    #[serde(default)]
    pub has_active_lock: bool,
    /// Active `git` process PIDs currently running inside this worktree checkout/admin directory.
    #[serde(default)]
    pub active_git_pids: Vec<u32>,
}

impl GitWorktreeInfo {
    /// Deterministic item ID matching [`CleanItem::id`] for selection and outcome tracking.
    pub fn clean_item_id(&self) -> String {
        if self.is_orphaned {
            make_item_id("dev.git_hygiene", &self.gitdir_admin_path.to_string_lossy())
        } else if self.is_stale_agent_worktree {
            make_item_id(
                "dev.git_hygiene",
                &format!("stale:{}", self.worktree_path.to_string_lossy()),
            )
        } else {
            make_item_id(
                "dev.git_hygiene",
                &format!("wt:{}", self.worktree_path.to_string_lossy()),
            )
        }
    }

    /// Returns `true` if this entry points to the main/primary repository checkout, which must
    /// never be selected or deleted as a linked worktree.
    pub fn is_primary_worktree(&self) -> bool {
        self.is_primary || same_worktree_path(&self.worktree_path, &self.repo_root)
    }

    /// Returns `true` if this worktree is eligible for explicit user selection and removal.
    ///
    /// Primary repository checkouts, locked worktrees, lock-file/active-git checkouts,
    /// active-CWD worktrees, and protected paths are strictly excluded.
    pub fn is_removable(&self) -> bool {
        !self.is_primary_worktree()
            && !self.is_locked
            && !self.has_active_lock
            && self.active_git_pids.is_empty()
            && !is_active_cwd(&self.worktree_path)
            && !is_protected_cleaner_target(&self.worktree_path)
            && !(self.is_orphaned && is_protected_cleaner_target(&self.gitdir_admin_path))
    }

    /// Returns `true` if this worktree is safe for bulk "Select All" (never selects primary,
    /// locked, dirty, unpushed, or non-orphaned unmerged worktrees).
    pub fn is_safe_for_select_all(&self) -> bool {
        self.is_removable()
            && !self.is_dirty
            && (self.is_orphaned || (!self.is_unmerged && self.ahead_count == 0))
    }

    /// Returns `true` if this worktree should be auto-selected on scan completion (orphaned &
    /// prunable admin metadata entries only).
    pub fn is_default_selected(&self) -> bool {
        self.is_removable() && self.is_orphaned && self.is_prunable
    }
}

fn same_worktree_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let a_canon = std::fs::canonicalize(a).ok();
    let b_canon = std::fs::canonicalize(b).ok();
    match (a_canon, b_canon) {
        (Some(ca), Some(cb)) => ca == cb,
        _ => normalize_lexical(a).is_some_and(|la| normalize_lexical(b) == Some(la)),
    }
}

/// Disk bloat and working-tree status summary for a Git repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoBloatInfo {
    pub repo_root: PathBuf,
    pub git_dir_bytes: u64,
    pub objects_bytes: u64,
    pub lfs_bytes: u64,
    pub loose_objects_estimate: u64,
    pub is_dirty: bool,
    pub untracked_count: usize,
    pub stash_count: usize,
    pub branch: Option<String>,
    pub recommendations: Vec<String>,
    /// Total bytes occupied by packfiles under `.git/objects/pack`.
    #[serde(default)]
    pub pack_bytes: u64,
    /// Number of `.pack` files under `.git/objects/pack`.
    #[serde(default)]
    pub pack_count: usize,
    /// Reclaimable temporary/garbage bytes reported by `git count-objects -v` (`size-garbage`).
    #[serde(default)]
    pub garbage_bytes: u64,
    /// Whether `.git/objects/info/commit-graph` (or multi-pack commit-graph chain) is present.
    #[serde(default)]
    pub has_commit_graph: bool,
    /// `true` when `.git` contains `index.lock`, `gc.pid`, or an active merge/rebase/bisect state.
    #[serde(default)]
    pub has_active_lock: bool,
    /// `true` when `.git/worktrees` contains at least one orphaned/prunable entry.
    #[serde(default)]
    pub has_orphaned_worktrees: bool,
    /// Active `git` process PIDs currently running against this repository.
    #[serde(default)]
    pub active_git_pids: Vec<u32>,
}

impl GitRepoBloatInfo {
    /// Returns `true` when this repository qualifies as bloated or in need of maintenance.
    pub fn is_bloated(&self) -> bool {
        self.git_dir_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
            || self.objects_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
            || self.lfs_bytes >= BLOAT_LFS_THRESHOLD_BYTES
            || self.loose_objects_estimate >= BLOAT_LOOSE_OBJECTS_THRESHOLD
            || self.pack_count > BLOAT_PACK_COUNT_THRESHOLD
            || self.garbage_bytes >= BLOAT_GARBAGE_THRESHOLD_BYTES
            || self.has_orphaned_worktrees
            || (!self.has_commit_graph
                && self.objects_bytes >= BLOAT_COMMIT_GRAPH_MIN_OBJECTS_BYTES)
    }

    /// Returns `true` when running non-destructive optimization (`gc`/`repack`/commit-graph/prune)
    /// is safe against lock/process/protected-path constraints.
    pub fn is_safe_to_optimize(&self) -> bool {
        !self.has_active_lock
            && self.active_git_pids.is_empty()
            && !is_protected_cleaner_target(&self.repo_root)
    }
}

/// Optimization depth preset for large or fragmented Git repositories.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum GitRepoOptimizePreset {
    /// Safe everyday maintenance: `worktree prune` (if needed), `gc --auto` (or `--prune=14.days.ago`
    /// when bloated), and `commit-graph write --reachable --changed-paths`.
    #[default]
    StandardSafe,
    /// Full delta compaction: `worktree prune` (if needed), `repack -a -d -f --depth=50 --window=250`,
    /// `gc --prune=14.days.ago`, and `commit-graph write --reachable --changed-paths`.
    DeepRepack,
    /// Prunes stale local Git LFS cache versions (`git lfs prune`) alongside standard safe GC.
    LfsPrune,
}

/// Target request passed to `CoreCommand::OptimizeGitRepos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoOptimizeRequest {
    pub repo_root: PathBuf,
    #[serde(default)]
    pub preset: GitRepoOptimizePreset,
}

/// Per-repository result produced after optimizing a Git repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoOptimizeOutcome {
    pub repo_root: PathBuf,
    pub preset: GitRepoOptimizePreset,
    pub succeeded: bool,
    pub skipped_reason: Option<String>,
    pub error: Option<String>,
    pub before_git_bytes: u64,
    pub after_git_bytes: u64,
    pub reclaimed_bytes: u64,
    pub loose_before: u64,
    pub loose_after: u64,
    pub commands_run: Vec<String>,
}

/// Aggregate summary returned by `CoreEvent::GitReposOptimized`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOptimizeSummary {
    pub dry_run: bool,
    pub attempted: usize,
    pub succeeded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub total_before_bytes: u64,
    pub total_after_bytes: u64,
    pub total_reclaimed_bytes: u64,
    pub outcomes: Vec<GitRepoOptimizeOutcome>,
}

/// Plans exact allowlisted `git -C <repo_root> ...` argument vectors for optimizing `repo`.
pub fn plan_git_repo_optimize_commands(
    repo: &GitRepoBloatInfo,
    preset: GitRepoOptimizePreset,
) -> Vec<Vec<String>> {
    let repo_arg = repo.repo_root.to_string_lossy().into_owned();
    let mut cmds = Vec::new();
    if repo.has_orphaned_worktrees {
        cmds.push(vec![
            "-C".to_string(),
            repo_arg.clone(),
            "worktree".to_string(),
            "prune".to_string(),
        ]);
    }
    let needs_full_gc = repo.git_dir_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
        || repo.objects_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
        || repo.loose_objects_estimate >= BLOAT_LOOSE_OBJECTS_THRESHOLD
        || repo.pack_count > BLOAT_PACK_COUNT_THRESHOLD
        || repo.garbage_bytes > 0;
    match preset {
        GitRepoOptimizePreset::StandardSafe => {
            if needs_full_gc {
                cmds.push(vec![
                    "-C".to_string(),
                    repo_arg.clone(),
                    "gc".to_string(),
                    "--prune=14.days.ago".to_string(),
                ]);
            } else {
                cmds.push(vec![
                    "-C".to_string(),
                    repo_arg.clone(),
                    "gc".to_string(),
                    "--auto".to_string(),
                ]);
            }
        }
        GitRepoOptimizePreset::DeepRepack => {
            cmds.push(vec![
                "-C".to_string(),
                repo_arg.clone(),
                "repack".to_string(),
                "-a".to_string(),
                "-d".to_string(),
                "-f".to_string(),
                "--depth=50".to_string(),
                "--window=250".to_string(),
            ]);
            cmds.push(vec![
                "-C".to_string(),
                repo_arg.clone(),
                "gc".to_string(),
                "--prune=14.days.ago".to_string(),
            ]);
        }
        GitRepoOptimizePreset::LfsPrune => {
            if repo.lfs_bytes > 0 {
                cmds.push(vec![
                    "-C".to_string(),
                    repo_arg.clone(),
                    "lfs".to_string(),
                    "prune".to_string(),
                ]);
            }
            if needs_full_gc {
                cmds.push(vec![
                    "-C".to_string(),
                    repo_arg.clone(),
                    "gc".to_string(),
                    "--prune=14.days.ago".to_string(),
                ]);
            } else {
                cmds.push(vec![
                    "-C".to_string(),
                    repo_arg.clone(),
                    "gc".to_string(),
                    "--auto".to_string(),
                ]);
            }
        }
    }
    cmds.push(vec![
        "-C".to_string(),
        repo_arg,
        "commit-graph".to_string(),
        "write".to_string(),
        "--reachable".to_string(),
        "--changed-paths".to_string(),
    ]);
    cmds
}

fn looks_like_absolute_path_str(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.starts_with('/') || raw.starts_with(r"\\?\") || raw.starts_with(r"\\") {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn looks_like_absolute_path(path: &Path) -> bool {
    path.to_str().is_some_and(looks_like_absolute_path_str) || path.is_absolute()
}

struct CachedProcessPaths {
    pid: u32,
    is_git: bool,
    cwd: Vec<PathBuf>,
    exe: Vec<PathBuf>,
    cmd_abs: Vec<PathBuf>,
}

struct ProcessPathSnapshot {
    entries: Vec<CachedProcessPaths>,
}

impl ProcessPathSnapshot {
    fn new(processes: &[ProcessInfo]) -> Self {
        let mut canon_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
        let mut resolve_pair = |raw: &Path| -> Vec<PathBuf> {
            let norm = normalize_lexical_path(raw);
            let mut out = vec![norm];
            if looks_like_absolute_path(raw) {
                let canon_opt = canon_cache
                    .entry(raw.to_path_buf())
                    .or_insert_with(|| std::fs::canonicalize(raw).ok());
                if let Some(canon) = canon_opt
                    && !out.iter().any(|p| p == canon)
                {
                    out.push(canon.clone());
                }
            }
            out
        };

        let mut entries = Vec::with_capacity(processes.len());
        for proc_info in processes {
            let exe_name = proc_info
                .exe
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or(&proc_info.name);
            let norm_proc = normalize_proc_token(&proc_info.name);
            let norm_exe = normalize_proc_token(exe_name);
            let is_git = norm_proc == "git"
                || norm_proc.starts_with("git-")
                || norm_exe == "git"
                || norm_exe.starts_with("git-");

            let cwd = proc_info
                .cwd
                .as_deref()
                .filter(|p| looks_like_absolute_path(p))
                .map(&mut resolve_pair)
                .unwrap_or_default();
            let exe = proc_info
                .exe
                .as_deref()
                .filter(|p| looks_like_absolute_path(p))
                .map(&mut resolve_pair)
                .unwrap_or_default();
            let mut cmd_abs = Vec::new();
            for arg in &proc_info.cmd {
                if looks_like_absolute_path_str(arg) {
                    cmd_abs.extend(resolve_pair(Path::new(arg)));
                }
            }

            entries.push(CachedProcessPaths {
                pid: proc_info.pid,
                is_git,
                cwd,
                exe,
                cmd_abs,
            });
        }
        Self { entries }
    }

    fn matches_root(candidate: &Path, target_root: &Path, canon_root: Option<&Path>) -> bool {
        broomie_platform::path_starts_with(candidate, target_root)
            || canon_root.is_some_and(|rc| broomie_platform::path_starts_with(candidate, rc))
    }

    fn active_git_pids_for_path(&self, target_root: &Path) -> Vec<u32> {
        if target_root.as_os_str().is_empty() {
            return Vec::new();
        }
        let canon_root = std::fs::canonicalize(target_root).ok();
        let canon_ref = canon_root.as_deref();
        let mut pids = Vec::new();
        for entry in &self.entries {
            if !entry.is_git {
                continue;
            }
            let matched = entry
                .cwd
                .iter()
                .chain(entry.cmd_abs.iter())
                .any(|cand| Self::matches_root(cand, target_root, canon_ref));
            if matched {
                pids.push(entry.pid);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    fn active_worktree_pids(&self, worktree_path: &Path, admin_dir: Option<&Path>) -> Vec<u32> {
        if worktree_path.as_os_str().is_empty() {
            return Vec::new();
        }
        let canon_wt = std::fs::canonicalize(worktree_path).ok();
        let canon_wt_ref = canon_wt.as_deref();
        let canon_admin = admin_dir.and_then(|d| std::fs::canonicalize(d).ok());
        let canon_admin_ref = canon_admin.as_deref();

        let mut pids = Vec::new();
        for entry in &self.entries {
            let matched = entry
                .cwd
                .iter()
                .chain(entry.exe.iter())
                .chain(entry.cmd_abs.iter())
                .any(|cand| {
                    Self::matches_root(cand, worktree_path, canon_wt_ref)
                        || admin_dir.is_some_and(|ad| Self::matches_root(cand, ad, canon_admin_ref))
                });
            if matched {
                pids.push(entry.pid);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    fn pid_in_child_checkout(&self, proc_idx: usize, child_checkout_roots: &[&PathBuf]) -> bool {
        if child_checkout_roots.is_empty() {
            return false;
        }
        let entry = &self.entries[proc_idx];
        entry
            .cwd
            .iter()
            .chain(entry.exe.iter())
            .chain(entry.cmd_abs.iter())
            .any(|cand| {
                child_checkout_roots
                    .iter()
                    .any(|child_root| broomie_platform::path_starts_with(cand, child_root))
            })
    }
}

/// Returns PIDs of active `git` processes whose working directory or absolute command arguments reference `target_root`.
pub fn find_active_git_pids_for_path(processes: &[ProcessInfo], target_root: &Path) -> Vec<u32> {
    if target_root.as_os_str().is_empty() {
        return Vec::new();
    }
    ProcessPathSnapshot::new(processes).active_git_pids_for_path(target_root)
}

/// Checks whether a `.git` or `.git/worktrees/<name>` directory currently holds active lock or operation markers.
pub fn has_git_lock_markers(git_or_admin_dir: &Path) -> bool {
    if !git_or_admin_dir.is_dir() {
        return false;
    }
    const MARKERS: &[&str] = &[
        "index.lock",
        "gc.pid",
        "packed-refs.lock",
        "shallow.lock",
        "config.lock",
        "HEAD.lock",
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
    ];
    MARKERS
        .iter()
        .any(|marker| std::fs::symlink_metadata(git_or_admin_dir.join(marker)).is_ok())
}

/// Inspects live bloat metrics, lock markers, and active git PIDs for a single repository root.
pub fn inspect_single_git_repo(
    repo_root: &Path,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Option<GitRepoBloatInfo> {
    let proc_snap = ProcessPathSnapshot::new(processes);
    inspect_single_git_repo_with_worktrees(repo_root, &proc_snap, cancel).map(|(repo, _)| repo)
}

fn inspect_single_git_repo_with_worktrees(
    repo_root: &Path,
    proc_snap: &ProcessPathSnapshot,
    cancel: &CancellationToken,
) -> Option<(GitRepoBloatInfo, Vec<GitWorktreeInfo>)> {
    let git_dir = repo_root.join(".git");
    if !is_real_dir(&git_dir) {
        return None;
    }

    let repo_worktrees = inspect_worktrees(repo_root, &git_dir, proc_snap, cancel);
    let has_orphaned_worktrees = repo_worktrees
        .iter()
        .any(|w| w.is_orphaned && w.is_prunable);

    let dir_metrics = inspect_git_dir_metrics(&git_dir, cancel);
    let git_dir_bytes = dir_metrics.git_dir_bytes;
    let objects_bytes = dir_metrics.objects_bytes;
    let lfs_bytes = dir_metrics.lfs_bytes;
    let fs_loose = dir_metrics.loose_objects;
    let (fs_pack_bytes, fs_pack_count) = (dir_metrics.pack_bytes, dir_metrics.pack_count);
    let count_obj = inspect_git_count_objects(repo_root);
    let loose_objects_estimate = fs_loose.max(count_obj.loose_count);
    let pack_bytes = fs_pack_bytes.max(count_obj.pack_bytes);
    let pack_count = fs_pack_count.max(count_obj.pack_count);
    let garbage_bytes = count_obj.garbage_bytes;
    let has_commit_graph = dir_metrics.has_commit_graph;
    let has_active_lock =
        has_git_lock_markers(&git_dir) || repo_worktrees.iter().any(|wt| wt.has_active_lock);
    let mut active_git_pids = proc_snap.active_git_pids_for_path(repo_root);
    for wt in &repo_worktrees {
        active_git_pids.extend(wt.active_git_pids.iter().copied());
    }
    active_git_pids.sort_unstable();
    active_git_pids.dedup();

    let stash_count = count_stashes(&git_dir);
    let dirty = inspect_git_dirty_state(repo_root, &git_dir);
    let branch = dirty.branch.or_else(|| read_head_branch(&git_dir));

    let mut recommendations = Vec::new();
    if loose_objects_estimate >= BLOAT_LOOSE_OBJECTS_THRESHOLD {
        recommendations.push(format!(
            "Run `git gc --auto` ({loose_objects_estimate} loose objects in .git/objects)"
        ));
    }
    if pack_count > BLOAT_PACK_COUNT_THRESHOLD {
        recommendations.push(format!(
            "Repack {pack_count} fragmented pack files into a single packed store"
        ));
    }
    if objects_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES {
        recommendations.push(
            "Large .git/objects pack store; run `git count-objects -vH` or Deep Repack".to_string(),
        );
    }
    if garbage_bytes >= BLOAT_GARBAGE_THRESHOLD_BYTES {
        recommendations.push(format!(
            "Run `git gc` to reclaim {garbage_bytes} B of temporary/garbage pack objects"
        ));
    }
    if !has_commit_graph && objects_bytes >= BLOAT_COMMIT_GRAPH_MIN_OBJECTS_BYTES {
        recommendations
            .push("Write `.git/objects/info/commit-graph` for faster git log/status".to_string());
    }
    if lfs_bytes >= BLOAT_LFS_THRESHOLD_BYTES {
        recommendations
            .push("Run `git lfs prune` to remove old local Git LFS object versions".to_string());
    }
    if has_orphaned_worktrees {
        recommendations
            .push("Run `git worktree prune` to clean orphaned .git/worktrees metadata".to_string());
    }

    let info = GitRepoBloatInfo {
        repo_root: repo_root.to_path_buf(),
        git_dir_bytes,
        objects_bytes,
        lfs_bytes,
        loose_objects_estimate,
        is_dirty: dirty.is_dirty,
        untracked_count: dirty.untracked_count,
        stash_count,
        branch,
        recommendations,
        pack_bytes,
        pack_count,
        garbage_bytes,
        has_commit_graph,
        has_active_lock,
        has_orphaned_worktrees,
        active_git_pids,
    };
    Some((info, repo_worktrees))
}

/// Aggregated Git repository bloat and orphaned worktree report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHygieneReport {
    pub repos: Vec<GitRepoBloatInfo>,
    pub worktrees: Vec<GitWorktreeInfo>,
    pub total_orphaned_worktree_bytes: u64,
    pub total_bloated_git_bytes: u64,
}

/// Lightweight Git status summary used by [`crate::dev::HomeProjectScanner`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GitDirtyContext {
    pub is_dirty: bool,
    pub dirty_count: usize,
    pub untracked_count: usize,
    pub branch: Option<String>,
}

/// Scans `roots` for Git repositories, `.git` object/LFS bloat, and orphaned `.git/worktrees/*`
/// admin entries without mutating any repository.
pub fn scan_git_hygiene(roots: &[PathBuf], cancel: &CancellationToken) -> GitHygieneReport {
    let resolved_home = broomie_platform::StandardPaths::resolve()
        .ok()
        .map(|p| p.home);
    scan_git_hygiene_with_home(roots, resolved_home.as_deref(), cancel)
}

/// Scans `roots` for Git repositories using an explicit `home` directory for `$HOME`-relative
/// container/VM runtime storage exclusions (such as `$HOME/OrbStack` or `$HOME/.colima`).
pub fn scan_git_hygiene_with_home(
    roots: &[PathBuf],
    home: Option<&Path>,
    cancel: &CancellationToken,
) -> GitHygieneReport {
    scan_git_hygiene_with_processes(roots, home, &[], cancel)
}

/// Scans `roots` for Git repositories and worktrees with live OS `processes` awareness so
/// active `git` processes can be surfaced and guarded on both repositories and worktrees.
pub fn scan_git_hygiene_with_processes(
    roots: &[PathBuf],
    home: Option<&Path>,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> GitHygieneReport {
    scan_git_hygiene_with_processes_and_excludes(roots, home, processes, &[], None, cancel)
}

/// Scans `roots` for Git repositories and worktrees while pruning `excludes` during discovery
/// (before spawning `git` subprocesses) and optionally reusing pre-discovered `pre_repos`.
pub fn scan_git_hygiene_with_processes_and_excludes(
    roots: &[PathBuf],
    home: Option<&Path>,
    processes: &[ProcessInfo],
    excludes: &[String],
    pre_repos: Option<Vec<PathBuf>>,
    cancel: &CancellationToken,
) -> GitHygieneReport {
    if cancel.is_cancelled() {
        return GitHygieneReport::default();
    }

    let mut repo_roots = Vec::new();
    let mut seen_repos = HashSet::new();

    if let Some(discovered) = pre_repos {
        for repo_root in discovered {
            if !is_excluded(&repo_root, excludes) && seen_repos.insert(repo_root.clone()) {
                repo_roots.push(repo_root);
            }
        }
    } else {
        for root in roots {
            if cancel.is_cancelled() {
                return GitHygieneReport::default();
            }
            if !is_real_dir(root) || is_excluded(root, excludes) {
                continue;
            }
            for repo_root in discover_git_repos_with_excludes(root, home, excludes, cancel) {
                if !is_excluded(&repo_root, excludes) && seen_repos.insert(repo_root.clone()) {
                    repo_roots.push(repo_root);
                }
            }
        }
    }
    repo_roots.sort();

    // Run blocking `git` subprocess inspections on a dedicated bounded worker pool instead of
    // the global Rayon pool so CPU-bound Rayon work is never starved.
    const MAX_GIT_INSPECT_WORKERS: usize = 4;
    let results: Vec<(GitRepoBloatInfo, Vec<GitWorktreeInfo>)> = if repo_roots.is_empty() {
        Vec::new()
    } else {
        let worker_count = std::thread::available_parallelism()
            .map_or(2, |n| n.get().clamp(1, MAX_GIT_INSPECT_WORKERS))
            .min(repo_roots.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let (tx, rx) = std::sync::mpsc::channel();
        let proc_snap = ProcessPathSnapshot::new(processes);
        let proc_snap_ref = &proc_snap;
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let tx_w = tx.clone();
                let roots_ref = &repo_roots;
                let idx_ref = &next_idx;
                scope.spawn(move || {
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let idx = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(repo_root) = roots_ref.get(idx) else {
                            break;
                        };
                        if let Some(item) =
                            inspect_single_git_repo_with_worktrees(repo_root, proc_snap_ref, cancel)
                            && tx_w.send(item).is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        drop(tx);
        rx.into_iter().collect()
    };
    if cancel.is_cancelled() {
        return GitHygieneReport::default();
    }

    let mut repos = Vec::with_capacity(results.len());
    let mut worktrees = Vec::new();
    let mut total_orphaned_worktree_bytes = 0u64;
    let mut total_bloated_git_bytes = 0u64;

    for (repo_info, repo_worktrees) in results {
        for wt in &repo_worktrees {
            if wt.is_orphaned {
                total_orphaned_worktree_bytes =
                    total_orphaned_worktree_bytes.saturating_add(wt.size_bytes);
            }
        }
        if repo_info.is_bloated() {
            total_bloated_git_bytes =
                total_bloated_git_bytes.saturating_add(repo_info.git_dir_bytes);
        }
        worktrees.extend(repo_worktrees);
        repos.push(repo_info);
    }

    GitHygieneReport {
        repos,
        worktrees,
        total_orphaned_worktree_bytes,
        total_bloated_git_bytes,
    }
}

/// Converts orphaned/prunable worktree admin metadata and stale clean/merged intact agent
/// worktrees into [`CleanItem`]s.
///
/// Dirty or active-CWD worktrees are never flagged as stale and are never auto-selected.
pub fn git_worktrees_to_clean_items(report: &GitHygieneReport) -> Vec<CleanItem> {
    let mut items = Vec::new();
    for wt in &report.worktrees {
        if ((wt.is_orphaned && wt.is_prunable) || (!wt.is_orphaned && wt.is_stale_agent_worktree))
            && let Some(item) = git_worktree_to_clean_item(wt, false)
        {
            items.push(item);
        }
    }
    items
}

/// Converts any user-selected removable [`GitWorktreeInfo`] entries from `report` into validated
/// [`CleanItem`]s for confirmation & execution via `git worktree remove` / `git worktree prune`.
///
/// Primary/main repository checkouts, locked worktrees, active-CWD checkouts, and protected
/// paths are strictly refused even if their ID appears in `selected_ids`.
pub fn git_worktrees_to_selected_clean_items(
    report: &GitHygieneReport,
    selected_ids: &std::collections::BTreeSet<String>,
) -> Vec<CleanItem> {
    report
        .worktrees
        .iter()
        .filter(|wt| selected_ids.contains(&wt.clean_item_id()))
        .filter_map(|wt| git_worktree_to_clean_item(wt, wt.is_dirty))
        .collect()
}

/// Converts a single removable [`GitWorktreeInfo`] into a [`CleanItem`] if and only if it passes
/// all safety checks (never primary repo, never locked, never active CWD, never protected).
pub fn git_worktree_to_clean_item(wt: &GitWorktreeInfo, force_dirty: bool) -> Option<CleanItem> {
    if !wt.is_removable() {
        return None;
    }

    let branch_info = wt
        .branch
        .as_deref()
        .map(|b| format!(" (branch: {b})"))
        .unwrap_or_default();
    let repo_arg = wt.repo_root.to_string_lossy().into_owned();
    let wt_arg = wt.worktree_path.to_string_lossy().into_owned();

    if wt.is_orphaned {
        if !wt.is_prunable || is_protected_cleaner_target(&wt.gitdir_admin_path) {
            return None;
        }
        return Some(CleanItem {
            id: wt.clean_item_id(),
            cleaner_id: "dev.git_hygiene".to_string(),
            label: format!("Orphaned Git Worktree: {}{}", wt.worktree_name, branch_info),
            path: wt.gitdir_admin_path.clone(),
            allowed_root: None,
            size_bytes: wt.size_bytes,
            file_count: 1,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "git".to_string(),
                args: vec![
                    "-C".to_string(),
                    repo_arg,
                    "worktree".to_string(),
                    "prune".to_string(),
                ],
            },
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(format!(
                "Runs `git worktree prune` to clean orphaned metadata; missing target: {}",
                wt.worktree_path.display()
            )),
        });
    }

    if wt.is_dirty && !force_dirty {
        return None;
    }
    if wt_arg.trim_start().starts_with('-') {
        return None;
    }

    let mut args = vec![
        "-C".to_string(),
        repo_arg,
        "worktree".to_string(),
        "remove".to_string(),
    ];
    if wt.is_dirty {
        args.push("--force".to_string());
    }
    args.push("--".to_string());
    args.push(wt_arg);

    let (label, mut risk, mut notes) = if wt.is_dirty {
        (
            format!("Dirty Git Worktree: {}{}", wt.worktree_name, branch_info),
            RiskLevel::Caution,
            format!(
                "Dirty worktree ({} uncommitted change(s)); runs `git worktree remove --force`",
                wt.dirty_count.max(1)
            ),
        )
    } else if wt.is_stale_agent_worktree {
        (
            format!(
                "Stale Merged Agent Worktree: {}{}",
                wt.worktree_name, branch_info
            ),
            RiskLevel::Moderate,
            "Clean & merged intact coding-agent worktree; runs `git worktree remove`".to_string(),
        )
    } else if wt.is_unmerged {
        (
            format!("Unmerged Git Worktree: {}{}", wt.worktree_name, branch_info),
            RiskLevel::Caution,
            "Branch contains commits not merged into HEAD/main; runs `git worktree remove`"
                .to_string(),
        )
    } else {
        (
            format!("Git Worktree: {}{}", wt.worktree_name, branch_info),
            RiskLevel::Moderate,
            "Linked Git worktree; runs `git worktree remove`".to_string(),
        )
    };
    if wt.ahead_count > 0 {
        risk = RiskLevel::Caution;
        notes = format!(
            "{notes}; {} unpushed commit(s) ahead of upstream",
            wt.ahead_count
        );
    }

    Some(CleanItem {
        id: wt.clean_item_id(),
        cleaner_id: "dev.git_hygiene".to_string(),
        label,
        path: wt.worktree_path.clone(),
        allowed_root: None,
        size_bytes: wt.size_bytes,
        file_count: 1,
        category: CleanerCategory::DevProject,
        risk,
        method: CleanMethod::CliCommand {
            program: "git".to_string(),
            args,
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: wt.active_git_pids.clone(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(notes),
    })
}

pub(crate) fn inspect_git_dirty_root(git_root: &Path) -> GitDirtyContext {
    let git_dot = git_root.join(".git");
    inspect_git_dirty_state(git_root, &git_dot)
}

pub(crate) fn find_enclosing_git_root(project_dir: &Path, scan_root: &Path) -> Option<PathBuf> {
    let base_dev = path_device_id(project_dir);
    let mut current = Some(project_dir);
    while let Some(dir) = current {
        #[cfg(unix)]
        if let Some(expected_dev) = base_dev
            && path_device_id(dir) != Some(expected_dev)
        {
            break;
        }
        #[cfg(not(unix))]
        let _ = base_dev;
        let dot_git = dir.join(".git");
        if std::fs::symlink_metadata(&dot_git).is_ok() {
            return Some(dir.to_path_buf());
        }
        if dir == scan_root {
            break;
        }
        current = dir.parent();
    }
    None
}

pub(crate) fn validate_and_resolve_git_entry(
    dot_git_path: &Path,
    is_dir: bool,
    child_mounts: &HashSet<PathBuf>,
    home: Option<&Path>,
    root_dev: Option<u64>,
) -> Option<PathBuf> {
    let parent = dot_git_path.parent()?;
    if is_dir {
        if is_safe_discovered_repo_root(parent, dot_git_path, child_mounts, home, root_dev) {
            return Some(parent.to_path_buf());
        }
    } else if let Some(main_repo) = resolve_linked_git_repo_root(dot_git_path) {
        let main_git = main_repo.join(".git");
        if is_real_dir(&main_git)
            && is_safe_discovered_repo_root(&main_repo, &main_git, child_mounts, home, root_dev)
        {
            return Some(main_repo);
        }
    }
    None
}

#[cfg(test)]
#[allow(dead_code)]
fn discover_git_repos(
    root: &Path,
    home: Option<&Path>,
    cancel: &CancellationToken,
) -> Vec<PathBuf> {
    discover_git_repos_with_excludes(root, home, &[], cancel)
}

fn discover_git_repos_with_excludes(
    root: &Path,
    home: Option<&Path>,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Vec<PathBuf> {
    if !is_real_dir(root)
        || is_read_only_filesystem(root)
        || is_container_or_vm_storage_path(root, home)
        || is_excluded(root, excludes)
    {
        return Vec::new();
    }

    let root_dev = path_device_id(root);
    #[cfg(not(unix))]
    let _ = root_dev;
    let child_mounts = Arc::new(collect_mount_points_under(root));
    run_walk_with_serial_fallback(root, |walker| {
        let child_mounts_cb = Arc::clone(&child_mounts);
        let root_owned = root.to_path_buf();
        let home_owned = home.map(Path::to_path_buf);
        let excludes_owned = excludes.to_vec();

        let walker = walker.process_read_dir(move |depth, dir_path, _state, children| {
            if depth.is_none() {
                return;
            }
            if dir_path != root_owned
                && (is_excluded(dir_path, &excludes_owned)
                    || is_protected_cleaner_target(dir_path)
                    || is_container_or_vm_storage_path(dir_path, home_owned.as_deref()))
            {
                for child in children.iter_mut().flatten() {
                    child.read_children = None;
                }
                return;
            }
            for child in children.iter_mut().flatten() {
                if !child.file_type().is_dir() {
                    continue;
                }
                let name = child.file_name().to_string_lossy();
                let is_home_media_root = home_owned.as_deref() == Some(dir_path)
                    && matches!(name.as_ref(), "Movies" | "Music" | "Pictures");
                if is_home_media_root
                    || matches!(
                        name.as_ref(),
                        ".git"
                            | "node_modules"
                            | "target"
                            | ".venv"
                            | "venv"
                            | "__pycache__"
                            | ".cargo"
                            | ".rustup"
                            | ".cache"
                            | ".local"
                            | ".npm"
                            | ".pnpm"
                            | "Library"
                            | "AppData"
                            | ".Trash"
                            | "Trash"
                    )
                {
                    child.read_children = None;
                    continue;
                }

                let child_path = child.path();
                if is_excluded(&child_path, &excludes_owned)
                    || child_mounts_cb.contains(&child_path)
                    || is_protected_cleaner_target(&child_path)
                    || is_container_or_vm_storage_path(&child_path, home_owned.as_deref())
                {
                    child.read_children = None;
                    continue;
                }

                #[cfg(unix)]
                if let Some(expected_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    let same_dev = child
                        .metadata()
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.dev() == expected_dev);
                    if !same_dev {
                        child.read_children = None;
                    }
                }
            }
        });

        let mut repos = Vec::new();
        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            root,
                            "git repository discovery",
                            &err,
                        ));
                    }
                    continue;
                }
            };
            if entry.file_name() == ".git"
                && !entry.file_type().is_symlink()
                && let Some(parent) = entry.path().parent()
            {
                if entry.file_type().is_dir() {
                    let git_path = entry.path();
                    if is_safe_discovered_repo_root(
                        parent,
                        &git_path,
                        &child_mounts,
                        home,
                        root_dev,
                    ) {
                        repos.push(parent.to_path_buf());
                    }
                } else if entry.file_type().is_file()
                    && let Some(main_repo) = resolve_linked_git_repo_root(&entry.path())
                {
                    let main_git = main_repo.join(".git");
                    if is_real_dir(&main_git)
                        && is_safe_discovered_repo_root(
                            &main_repo,
                            &main_git,
                            &child_mounts,
                            home,
                            root_dev,
                        )
                    {
                        repos.push(main_repo);
                    }
                }
            }
        }
        Ok(repos)
    })
    .unwrap_or_default()
}

fn is_safe_discovered_repo_root(
    repo_root: &Path,
    git_dir: &Path,
    child_mounts: &HashSet<PathBuf>,
    home: Option<&Path>,
    root_dev: Option<u64>,
) -> bool {
    if child_mounts.contains(git_dir)
        || child_mounts.contains(repo_root)
        || is_protected_cleaner_target(repo_root)
        || is_container_or_vm_storage_path(repo_root, home)
        || is_read_only_filesystem(repo_root)
        || is_read_only_filesystem(git_dir)
    {
        return false;
    }
    #[cfg(unix)]
    if let Some(expected_dev) = root_dev
        && (path_device_id(git_dir) != Some(expected_dev)
            || path_device_id(repo_root) != Some(expected_dev))
    {
        return false;
    }
    #[cfg(not(unix))]
    let _ = root_dev;
    true
}

fn resolve_linked_git_repo_root(dot_git_file: &Path) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(dot_git_file).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let raw = std::fs::read_to_string(dot_git_file).ok()?;
    let gitdir_raw = raw.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("gitdir:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })?;
    let parent_dir = dot_git_file.parent()?;
    let gitdir_candidate = Path::new(gitdir_raw);
    let resolved_gitdir = if gitdir_candidate.is_absolute() {
        normalize_lexical(gitdir_candidate)?
    } else {
        normalize_lexical(&parent_dir.join(gitdir_candidate))?
    };
    if !is_real_dir(&resolved_gitdir) {
        return None;
    }
    let commondir_path = resolved_gitdir.join("commondir");
    let common_git_dir = if let Ok(cmeta) = std::fs::symlink_metadata(&commondir_path)
        && !cmeta.file_type().is_symlink()
        && cmeta.is_file()
        && cmeta.len() <= 4096
        && let Ok(craw) = std::fs::read_to_string(&commondir_path)
        && !craw.trim().is_empty()
    {
        let crel = Path::new(craw.trim());
        if crel.is_absolute() {
            normalize_lexical(crel)?
        } else {
            normalize_lexical(&resolved_gitdir.join(crel))?
        }
    } else {
        resolved_gitdir.parent()?.parent()?.to_path_buf()
    };
    if !is_real_dir(&common_git_dir) {
        return None;
    }
    if common_git_dir.file_name().is_some_and(|n| n == ".git") {
        common_git_dir.parent().map(Path::to_path_buf)
    } else {
        None
    }
}

fn inspect_worktrees(
    repo_root: &Path,
    git_dir: &Path,
    proc_snap: &ProcessPathSnapshot,
    cancel: &CancellationToken,
) -> Vec<GitWorktreeInfo> {
    let worktrees_dir = git_dir.join("worktrees");
    if !is_real_dir(&worktrees_dir) {
        return Vec::new();
    }

    let Ok(entries) = std::fs::read_dir(&worktrees_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();

    let mut out = Vec::new();
    for admin_dir in dirs {
        if cancel.is_cancelled() {
            break;
        }
        if !is_real_dir(&admin_dir) {
            continue;
        }
        let worktree_name = admin_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "worktree".to_string());

        let gitdir_file = admin_dir.join("gitdir");
        let raw_gitdir = std::fs::read_to_string(&gitdir_file).unwrap_or_default();
        let raw_trimmed = raw_gitdir.trim();
        let target_dot_git = if raw_trimmed.is_empty() {
            admin_dir.clone()
        } else {
            let p = PathBuf::from(raw_trimmed);
            let resolved = if p.is_absolute() {
                p
            } else {
                admin_dir.join(p)
            };
            normalize_lexical(&resolved).unwrap_or(resolved)
        };

        let worktree_path = if target_dot_git.file_name().is_some_and(|n| n == ".git") {
            target_dot_git
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| target_dot_git.clone())
        } else {
            target_dot_git.clone()
        };

        let target_exists = !raw_trimmed.is_empty() && is_real_dir(&worktree_path);
        let is_orphaned = !target_exists;
        let is_locked = std::fs::symlink_metadata(admin_dir.join("locked")).is_ok();
        let is_prunable = is_orphaned && !is_locked;
        let is_primary = !is_orphaned && same_worktree_path(&worktree_path, repo_root);

        let admin_bytes = measure_path(&admin_dir, cancel)
            .map(|(b, _)| b)
            .unwrap_or(0);
        let checkout_bytes = if !is_orphaned && !is_primary {
            measure_path(&worktree_path, cancel)
                .map(|(b, _)| b)
                .unwrap_or(0)
        } else {
            0
        };
        let size_bytes = admin_bytes.saturating_add(checkout_bytes);
        let branch = read_head_branch(&admin_dir);

        let (is_dirty, dirty_count, untracked_count, is_unmerged, ahead_count) = if !is_orphaned
            && !is_primary
        {
            let wt_dirty = inspect_git_dirty_state(&worktree_path, &admin_dir);
            let unmerged =
                match run_git_readonly_result(&worktree_path, &["rev-parse", "--verify", "HEAD"]) {
                    Ok(raw_head) => {
                        let wt_head = raw_head.trim();
                        wt_head.is_empty() || !is_head_ancestor_of_main(repo_root, wt_head)
                    }
                    Err(_) => true,
                };
            let ahead = inspect_ahead_count(&worktree_path, repo_root);
            (
                wt_dirty.is_dirty,
                wt_dirty.dirty_count,
                wt_dirty.untracked_count,
                unmerged,
                ahead,
            )
        } else {
            (false, 0, 0, false, 0)
        };

        let has_active_lock = has_git_lock_markers(&admin_dir);
        let mut active_git_pids = proc_snap.active_git_pids_for_path(&worktree_path);
        if is_orphaned {
            active_git_pids.extend(proc_snap.active_git_pids_for_path(&admin_dir));
            active_git_pids.sort_unstable();
            active_git_pids.dedup();
        }

        let is_stale_agent_worktree = !is_orphaned
            && !is_locked
            && !has_active_lock
            && active_git_pids.is_empty()
            && !is_primary
            && is_agent_worktree_path(&worktree_path)
            && !is_active_cwd(&worktree_path)
            && !is_dirty
            && !is_unmerged
            && ahead_count == 0
            && run_git_status_readonly(&worktree_path).is_some()
            && run_git_readonly_stdout(&worktree_path, &["rev-parse", "--verify", "HEAD"])
                .is_some();

        out.push(GitWorktreeInfo {
            repo_root: repo_root.to_path_buf(),
            worktree_name,
            worktree_path,
            gitdir_admin_path: admin_dir,
            is_orphaned,
            is_prunable,
            is_stale_agent_worktree,
            size_bytes,
            branch,
            is_primary,
            is_locked,
            is_dirty,
            dirty_count,
            untracked_count,
            is_unmerged,
            ahead_count,
            has_active_lock,
            active_git_pids,
        });
    }

    out
}

#[derive(Debug, Clone, Copy, Default)]
struct GitCountObjects {
    loose_count: u64,
    pack_bytes: u64,
    pack_count: usize,
    garbage_bytes: u64,
}

fn parse_git_count_objects_output(raw: &str) -> GitCountObjects {
    let mut out = GitCountObjects::default();
    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let Ok(num) = val.trim().parse::<u64>() else {
            continue;
        };
        match key {
            "count" => out.loose_count = num,
            "size-pack" => out.pack_bytes = num.saturating_mul(1024),
            "packs" => out.pack_count = usize::try_from(num).unwrap_or(usize::MAX),
            "size-garbage" => out.garbage_bytes = num.saturating_mul(1024),
            _ => {}
        }
    }
    out
}

fn inspect_git_count_objects(repo_root: &Path) -> GitCountObjects {
    run_git_readonly_stdout(repo_root, &["count-objects", "-v"])
        .map(|raw| parse_git_count_objects_output(&raw))
        .unwrap_or_default()
}

fn inspect_ahead_count(worktree_path: &Path, repo_root: &Path) -> usize {
    match run_git_readonly_result(worktree_path, &["rev-list", "--count", "@{u}..HEAD"]) {
        Ok(s) => s.trim().parse::<usize>().unwrap_or(1),
        Err(GitReadOnlyErr::TimedOut) => 1,
        Err(GitReadOnlyErr::FailedOrMissing) => {
            if let Ok(raw_head) =
                run_git_readonly_result(worktree_path, &["rev-parse", "--verify", "HEAD"])
                && !raw_head.trim().is_empty()
                && is_head_ancestor_of_main(repo_root, raw_head.trim())
            {
                0
            } else {
                1
            }
        }
    }
}

#[derive(Default)]
struct GitDirMetrics {
    git_dir_bytes: u64,
    objects_bytes: u64,
    lfs_bytes: u64,
    loose_objects: u64,
    pack_bytes: u64,
    pack_count: usize,
    has_commit_graph: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GitDirZone {
    Root,
    ObjectsRoot,
    ObjectsInfoRoot,
    ObjectsInfoCommitGraphs,
    ObjectsLooseFanout,
    ObjectsPackRoot,
    ObjectsPackSub,
    ObjectsOther,
    LfsRoot,
    LfsObjects,
    Other,
}

fn inspect_git_dir_metrics(git_dir: &Path, cancel: &CancellationToken) -> GitDirMetrics {
    const MASK_GIT: u8 = 1 << 0;
    const MASK_OBJECTS: u8 = 1 << 1;
    const MASK_PACK: u8 = 1 << 2;
    const MASK_LFS: u8 = 1 << 3;

    let mut metrics = GitDirMetrics::default();
    if !is_real_dir(git_dir) {
        return metrics;
    }

    #[cfg(unix)]
    let mut seen_inodes: HashMap<(u64, u64), u8> = HashMap::new();
    let mut stack = vec![(git_dir.to_path_buf(), GitDirZone::Root)];

    while let Some((dir_path, zone)) = stack.pop() {
        if cancel.is_cancelled() {
            return GitDirMetrics::default();
        }
        let Ok(entries) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return GitDirMetrics::default();
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let entry_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_reparse_point(&meta) {
                continue;
            }

            if meta.is_dir() {
                let name = entry.file_name();
                let name_lossy = name.to_string_lossy();
                let child_zone = match zone {
                    GitDirZone::Root => {
                        if name_lossy == "objects" {
                            GitDirZone::ObjectsRoot
                        } else if name_lossy == "lfs" {
                            GitDirZone::LfsRoot
                        } else {
                            GitDirZone::Other
                        }
                    }
                    GitDirZone::LfsRoot => {
                        if name_lossy == "objects" {
                            GitDirZone::LfsObjects
                        } else {
                            GitDirZone::Other
                        }
                    }
                    GitDirZone::LfsObjects => GitDirZone::LfsObjects,
                    GitDirZone::ObjectsRoot => {
                        if name_lossy == "pack" {
                            GitDirZone::ObjectsPackRoot
                        } else if name_lossy == "info" {
                            GitDirZone::ObjectsInfoRoot
                        } else if name_lossy.len() == 2
                            && name_lossy.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            GitDirZone::ObjectsLooseFanout
                        } else {
                            GitDirZone::ObjectsOther
                        }
                    }
                    GitDirZone::ObjectsInfoRoot => {
                        if name_lossy == "commit-graphs" {
                            GitDirZone::ObjectsInfoCommitGraphs
                        } else {
                            GitDirZone::ObjectsOther
                        }
                    }
                    GitDirZone::ObjectsInfoCommitGraphs
                    | GitDirZone::ObjectsLooseFanout
                    | GitDirZone::ObjectsOther => GitDirZone::ObjectsOther,
                    GitDirZone::ObjectsPackRoot | GitDirZone::ObjectsPackSub => {
                        GitDirZone::ObjectsPackSub
                    }
                    GitDirZone::Other => GitDirZone::Other,
                };
                stack.push((entry_path, child_zone));
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            if zone == GitDirZone::ObjectsLooseFanout {
                metrics.loose_objects = metrics.loose_objects.saturating_add(1);
            } else if zone == GitDirZone::ObjectsPackRoot
                && entry_path.extension().is_some_and(|ext| ext == "pack")
            {
                metrics.pack_count = metrics.pack_count.saturating_add(1);
            } else if (zone == GitDirZone::ObjectsInfoRoot && entry.file_name() == "commit-graph")
                || (zone == GitDirZone::ObjectsInfoCommitGraphs
                    && (entry.file_name() == "commit-graph-chain"
                        || entry_path.extension().is_some_and(|ext| ext == "graph")))
            {
                metrics.has_commit_graph = true;
            }

            let in_objects = matches!(
                zone,
                GitDirZone::ObjectsRoot
                    | GitDirZone::ObjectsInfoRoot
                    | GitDirZone::ObjectsInfoCommitGraphs
                    | GitDirZone::ObjectsLooseFanout
                    | GitDirZone::ObjectsPackRoot
                    | GitDirZone::ObjectsPackSub
                    | GitDirZone::ObjectsOther
            );
            let in_pack = matches!(
                zone,
                GitDirZone::ObjectsPackRoot | GitDirZone::ObjectsPackSub
            );
            let in_lfs = zone == GitDirZone::LfsObjects;
            let bytes = allocated_regular_file_bytes(&entry_path, &meta);

            #[cfg(unix)]
            let mask = {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    let entry_mask = seen_inodes.entry((meta.dev(), meta.ino())).or_insert(0);
                    let mut needed = MASK_GIT;
                    if in_objects {
                        needed |= MASK_OBJECTS;
                    }
                    if in_pack {
                        needed |= MASK_PACK;
                    }
                    if in_lfs {
                        needed |= MASK_LFS;
                    }
                    let fresh = needed & !*entry_mask;
                    *entry_mask |= needed;
                    fresh
                } else {
                    MASK_GIT | MASK_OBJECTS | MASK_PACK | MASK_LFS
                }
            };
            #[cfg(not(unix))]
            let mask = MASK_GIT | MASK_OBJECTS | MASK_PACK | MASK_LFS;

            if (mask & MASK_GIT) != 0 {
                metrics.git_dir_bytes = metrics.git_dir_bytes.saturating_add(bytes);
            }
            if in_objects && (mask & MASK_OBJECTS) != 0 {
                metrics.objects_bytes = metrics.objects_bytes.saturating_add(bytes);
            }
            if in_pack && (mask & MASK_PACK) != 0 {
                metrics.pack_bytes = metrics.pack_bytes.saturating_add(bytes);
            }
            if in_lfs && (mask & MASK_LFS) != 0 {
                metrics.lfs_bytes = metrics.lfs_bytes.saturating_add(bytes);
            }
        }
    }

    metrics
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    Some(out)
}

fn count_stashes(git_dir: &Path) -> usize {
    let log_path = git_dir.join("logs/refs/stash");
    if let Ok(meta) = std::fs::symlink_metadata(&log_path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && let Ok(raw) = std::fs::read_to_string(&log_path)
    {
        return raw.lines().filter(|l| !l.trim().is_empty()).count();
    }
    let ref_path = git_dir.join("refs/stash");
    if std::fs::symlink_metadata(&ref_path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return 1;
    }
    0
}

fn read_head_branch(git_or_admin_dir: &Path) -> Option<String> {
    let head_path = git_or_admin_dir.join("HEAD");
    let raw = std::fs::read_to_string(head_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        return Some(branch.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("ref: ") {
        return Some(rest.trim().to_string());
    }
    Some(trimmed.chars().take(12).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitReadOnlyErr {
    TimedOut,
    FailedOrMissing,
}

fn inspect_git_dirty_state(repo_root: &Path, git_dir: &Path) -> GitDirtyContext {
    let mut ctx = GitDirtyContext {
        branch: if git_dir.is_dir() {
            read_head_branch(git_dir)
        } else {
            None
        },
        ..Default::default()
    };

    match run_git_status_readonly_result(repo_root) {
        Ok(stdout) => {
            for line in stdout.lines() {
                if let Some(branch_line) = line.strip_prefix("## ") {
                    let branch_name = branch_line
                        .split("...")
                        .next()
                        .unwrap_or(branch_line)
                        .trim();
                    if !branch_name.is_empty() && !branch_name.starts_with("No commits yet") {
                        ctx.branch = Some(branch_name.to_string());
                    }
                    continue;
                }
                if line.trim().is_empty() {
                    continue;
                }
                ctx.is_dirty = true;
                ctx.dirty_count += 1;
                if line.starts_with("?? ") {
                    ctx.untracked_count += 1;
                }
            }
            return ctx;
        }
        Err(GitReadOnlyErr::TimedOut) => {
            ctx.is_dirty = true;
            ctx.dirty_count = 1;
            return ctx;
        }
        Err(GitReadOnlyErr::FailedOrMissing) => {
            // If `repo_root/.git` exists and appears to be a real initialized repo (HEAD +
            // objects dir), fail closed rather than misreporting dirty/corrupted repos as clean.
            let dot_git = repo_root.join(".git");
            if std::fs::symlink_metadata(&dot_git).is_ok()
                && (dot_git.is_file()
                    || (git_dir.join("HEAD").is_file() && git_dir.join("objects").is_dir()))
            {
                // Still fall through to check marker files first; if non-synthetic real repo failed
                // git status (corrupt index/missing git), treat as dirty.
                ctx.is_dirty = true;
                ctx.dirty_count = 1;
            }
        }
    }

    // Fallback when `git` is unavailable or `.git` is synthetic: inspect non-mutating marker files.
    let marker_dir = if git_dir.is_dir() {
        Some(git_dir.to_path_buf())
    } else {
        None
    };
    if let Some(dir) = marker_dir {
        for marker in [
            "index.lock",
            "MERGE_HEAD",
            "REBASE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
        ] {
            if std::fs::symlink_metadata(dir.join(marker)).is_ok() {
                ctx.is_dirty = true;
                ctx.dirty_count = ctx.dirty_count.max(1);
                break;
            }
        }
    }

    ctx
}

fn run_git_status_readonly_result(repo_root: &Path) -> Result<String, GitReadOnlyErr> {
    run_git_readonly_result(
        repo_root,
        &[
            "status",
            "--porcelain=v1",
            "--branch",
            "--untracked-files=normal",
        ],
    )
}

fn run_git_status_readonly(repo_root: &Path) -> Option<String> {
    run_git_status_readonly_result(repo_root).ok()
}

fn run_git_readonly_result(repo_root: &Path, args: &[&str]) -> Result<String, GitReadOnlyErr> {
    let output = match run_command_bounded_in_dir(
        "git",
        args,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        Some(repo_root),
        GIT_STATUS_TIMEOUT,
        1024 * 1024,
    ) {
        Ok(out) => out,
        Err(broomie_platform::BoundedCommandError::TimedOut) => {
            return Err(GitReadOnlyErr::TimedOut);
        }
        Err(_) => return Err(GitReadOnlyErr::FailedOrMissing),
    };
    if !output.status.success() {
        return Err(GitReadOnlyErr::FailedOrMissing);
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_readonly_stdout(repo_root: &Path, args: &[&str]) -> Option<String> {
    run_git_readonly_result(repo_root, args).ok()
}

fn is_agent_worktree_path(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    const CHAINS: &[&[&str]] = &[
        &[".claude", "worktrees"],
        &[".codex", "worktrees"],
        &[".cursor", "worktrees"],
        &["conductor", "workspaces"],
        &[".superset", "worktrees"],
        &[".claude-squad", "worktrees"],
        &[".local", "share", "opencode", "worktree"],
        &[".local", "share", "vibe-kanban", "worktrees"],
        &[".cline", "worktrees"],
        &[".worktrees"],
        &["gt", "crew"],
        &["gt", "polecats"],
    ];
    if CHAINS
        .iter()
        .any(|c| segs.len() >= c.len() && segs.windows(c.len()).any(|w| w == *c))
    {
        return true;
    }
    path.parent()
        .is_some_and(|parent| parent.join(".gastown").exists())
}

fn is_active_cwd(worktree_path: &Path) -> bool {
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let cwd_canon = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    let wt_canon =
        std::fs::canonicalize(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
    broomie_platform::path_starts_with(&cwd_canon, &wt_canon)
}

fn is_head_ancestor_of_main(repo_root: &Path, wt_head: &str) -> bool {
    for target_ref in ["HEAD", "refs/heads/main", "refs/heads/master"] {
        if run_git_readonly_stdout(
            repo_root,
            &["merge-base", "--is-ancestor", wt_head, target_ref],
        )
        .is_some()
        {
            return true;
        }
    }
    false
}

/// Heavy dependency directory kind eligible for cross-worktree CoW reflink deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WorktreeDependencyKind {
    NodeModules,
    Venv,
    CargoTarget,
}

impl WorktreeDependencyKind {
    /// Canonical directory name inside a worktree checkout.
    #[must_use]
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::NodeModules => "node_modules",
            Self::Venv => ".venv",
            Self::CargoTarget => "target",
        }
    }
}

/// Single worktree dependency directory belonging to a [`WorktreeSharedDependencyCluster`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeDependencyMember {
    pub worktree_path: PathBuf,
    pub worktree_name: String,
    pub is_primary: bool,
    pub branch: Option<String>,
    pub dependency_dir: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub has_cargo_lock: bool,
    pub has_git_index_lock: bool,
    pub active_pids: Vec<u32>,
    pub is_safe_to_dedupe: bool,
    pub skip_reason: Option<String>,
}

/// Cluster of parallel Git worktrees sharing `common_dir` that duplicate `node_modules`,
/// `.venv`, or `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeSharedDependencyCluster {
    pub repo_root: PathBuf,
    pub common_dir: PathBuf,
    pub kind: WorktreeDependencyKind,
    pub members: Vec<WorktreeDependencyMember>,
    pub safe_member_count: usize,
    pub total_apparent_bytes: u64,
    pub estimated_duplicate_bytes: u64,
    pub has_blocked_members: bool,
}

/// Finds active PIDs (Git, Cargo/rustc, Node/pnpm/uv/Python, AI agents) referencing `worktree_path`
/// or its optional `admin_dir`.
#[must_use]
pub fn find_active_worktree_pids(
    processes: &[ProcessInfo],
    worktree_path: &Path,
    admin_dir: Option<&Path>,
) -> Vec<u32> {
    if worktree_path.as_os_str().is_empty() {
        return Vec::new();
    }
    ProcessPathSnapshot::new(processes).active_worktree_pids(worktree_path, admin_dir)
}

fn has_active_cargo_lock_under_worktree(wt_path: &Path) -> bool {
    let target_dir = wt_path.join("target");
    if !is_real_dir(&target_dir) {
        return false;
    }
    if is_cargo_lock_actively_locked(&target_dir.join(".cargo-lock")) {
        return true;
    }
    for prof in ["debug", "release"] {
        if is_cargo_lock_actively_locked(&target_dir.join(prof).join(".cargo-lock")) {
            return true;
        }
    }
    false
}

/// Discovers parallel AI-agent Git worktrees sharing `common_dir` with duplicate `node_modules`,
/// `.venv`, or `target` directories, flagging active `.cargo-lock`, `index.lock`, and active PIDs.
#[must_use]
pub fn discover_worktree_shared_dependency_clusters(
    roots: &[PathBuf],
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Vec<WorktreeSharedDependencyCluster> {
    let resolved_home = broomie_platform::StandardPaths::resolve()
        .ok()
        .map(|p| p.home);
    discover_worktree_shared_dependency_clusters_with_home(
        roots,
        resolved_home.as_deref(),
        processes,
        cancel,
    )
}

/// Variant of [`discover_worktree_shared_dependency_clusters`] accepting an explicit `home`
/// path for isolated container/VM exclusions.
#[must_use]
pub fn discover_worktree_shared_dependency_clusters_with_home(
    roots: &[PathBuf],
    home: Option<&Path>,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Vec<WorktreeSharedDependencyCluster> {
    if cancel.is_cancelled() {
        return Vec::new();
    }

    let mut repo_roots = Vec::new();
    let mut seen_repos = HashSet::new();
    for root in roots {
        if cancel.is_cancelled() {
            return Vec::new();
        }
        if !is_real_dir(root) {
            continue;
        }
        for repo_root in discover_git_repos_with_excludes(root, home, &[], cancel) {
            let key = std::fs::canonicalize(&repo_root).unwrap_or_else(|_| repo_root.clone());
            if seen_repos.insert(key) {
                repo_roots.push(repo_root);
            }
        }
    }
    repo_roots.sort();

    let proc_snap = ProcessPathSnapshot::new(processes);
    let mut clusters = Vec::new();

    for repo_root in repo_roots {
        if cancel.is_cancelled() {
            return Vec::new();
        }
        let git_dir = repo_root.join(".git");
        if !is_real_dir(&git_dir) {
            continue;
        }
        let common_dir = std::fs::canonicalize(&git_dir).unwrap_or_else(|_| git_dir.clone());
        let linked_worktrees = inspect_worktrees(&repo_root, &git_dir, &proc_snap, cancel);

        // Candidate checkouts sharing `common_dir`: primary checkout + all non-orphaned linked worktrees.
        struct CheckoutSpec {
            worktree_path: PathBuf,
            worktree_name: String,
            is_primary: bool,
            branch: Option<String>,
            admin_or_git_dir: PathBuf,
            has_active_git_lock: bool,
        }

        let mut checkouts = Vec::new();
        let mut seen_wt_paths = HashSet::new();

        let primary_canon = std::fs::canonicalize(&repo_root).unwrap_or_else(|_| repo_root.clone());
        seen_wt_paths.insert(primary_canon);
        checkouts.push(CheckoutSpec {
            worktree_path: repo_root.clone(),
            worktree_name: repo_root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "main".to_string()),
            is_primary: true,
            branch: read_head_branch(&git_dir),
            admin_or_git_dir: git_dir.clone(),
            has_active_git_lock: has_git_lock_markers(&git_dir),
        });

        for wt in linked_worktrees {
            if wt.is_orphaned || wt.is_primary_worktree() || !is_real_dir(&wt.worktree_path) {
                continue;
            }
            let wt_canon = std::fs::canonicalize(&wt.worktree_path)
                .unwrap_or_else(|_| wt.worktree_path.clone());
            if !seen_wt_paths.insert(wt_canon) {
                continue;
            }
            checkouts.push(CheckoutSpec {
                worktree_path: wt.worktree_path,
                worktree_name: wt.worktree_name,
                is_primary: false,
                branch: wt.branch,
                admin_or_git_dir: wt.gitdir_admin_path,
                has_active_git_lock: wt.has_active_lock,
            });
        }

        if checkouts.len() < 2 {
            continue;
        }

        let mut by_kind: BTreeMap<WorktreeDependencyKind, Vec<WorktreeDependencyMember>> =
            BTreeMap::new();

        let all_checkout_roots: Vec<PathBuf> = checkouts
            .iter()
            .map(|c| {
                std::fs::canonicalize(&c.worktree_path)
                    .unwrap_or_else(|_| normalize_lexical_path(&c.worktree_path))
            })
            .collect();

        for (co_idx, co) in checkouts.iter().enumerate() {
            if cancel.is_cancelled() {
                return Vec::new();
            }
            let has_cargo_lock = has_active_cargo_lock_under_worktree(&co.worktree_path);
            let has_git_index_lock =
                co.has_active_git_lock || has_git_lock_markers(&co.admin_or_git_dir);

            let co_canon = &all_checkout_roots[co_idx];
            let child_checkout_roots: Vec<&PathBuf> = all_checkout_roots
                .iter()
                .enumerate()
                .filter(|(i, other)| {
                    *i != co_idx && broomie_platform::path_starts_with(other, co_canon)
                })
                .map(|(_, p)| p)
                .collect();

            let mut scoped_processes: Vec<ProcessInfo> = Vec::new();
            for (p_idx, p) in processes.iter().enumerate() {
                if !proc_snap.pid_in_child_checkout(p_idx, &child_checkout_roots) {
                    scoped_processes.push(p.clone());
                }
            }

            let scoped_snap = if scoped_processes.len() == processes.len() {
                None
            } else {
                Some(ProcessPathSnapshot::new(&scoped_processes))
            };
            let active_snap = scoped_snap.as_ref().unwrap_or(&proc_snap);
            let mut active_pids = active_snap.active_git_pids_for_path(&co.worktree_path);
            active_pids.extend(
                active_snap.active_worktree_pids(&co.worktree_path, Some(&co.admin_or_git_dir)),
            );
            active_pids.sort_unstable();
            active_pids.dedup();

            for kind in [
                WorktreeDependencyKind::NodeModules,
                WorktreeDependencyKind::Venv,
                WorktreeDependencyKind::CargoTarget,
            ] {
                let dep_dir = co.worktree_path.join(kind.dir_name());
                if !is_real_dir(&dep_dir) || is_protected_cleaner_target(&dep_dir) {
                    continue;
                }
                let Ok((size_bytes, file_count)) = measure_path(&dep_dir, cancel) else {
                    continue;
                };
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                let mut reasons = Vec::new();
                if has_cargo_lock {
                    reasons.push("active .cargo-lock".to_string());
                }
                if has_git_index_lock {
                    reasons.push("active git lock (index.lock)".to_string());
                }
                if !active_pids.is_empty() {
                    reasons.push(format!("active process PID(s): {:?}", active_pids));
                }
                let is_safe_to_dedupe = reasons.is_empty();
                let skip_reason = if reasons.is_empty() {
                    None
                } else {
                    Some(reasons.join("; "))
                };

                by_kind
                    .entry(kind)
                    .or_default()
                    .push(WorktreeDependencyMember {
                        worktree_path: co.worktree_path.clone(),
                        worktree_name: co.worktree_name.clone(),
                        is_primary: co.is_primary,
                        branch: co.branch.clone(),
                        dependency_dir: dep_dir,
                        size_bytes,
                        file_count,
                        has_cargo_lock,
                        has_git_index_lock,
                        active_pids: active_pids.clone(),
                        is_safe_to_dedupe,
                        skip_reason,
                    });
            }
        }

        for (kind, mut members) in by_kind {
            if members.len() < 2 {
                continue;
            }
            members.sort_by(|a, b| {
                b.is_primary
                    .cmp(&a.is_primary)
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                    .then_with(|| a.worktree_path.cmp(&b.worktree_path))
            });
            let safe_member_count = members.iter().filter(|m| m.is_safe_to_dedupe).count();
            let has_blocked_members = members.iter().any(|m| !m.is_safe_to_dedupe);
            let total_apparent_bytes = members
                .iter()
                .fold(0u64, |acc, m| acc.saturating_add(m.size_bytes));
            let max_member_bytes = members.iter().map(|m| m.size_bytes).max().unwrap_or(0);
            let estimated_duplicate_bytes = total_apparent_bytes.saturating_sub(max_member_bytes);

            clusters.push(WorktreeSharedDependencyCluster {
                repo_root: repo_root.clone(),
                common_dir: common_dir.clone(),
                kind,
                members,
                safe_member_count,
                total_apparent_bytes,
                estimated_duplicate_bytes,
                has_blocked_members,
            });
        }
    }

    clusters.sort_by(|a, b| {
        b.estimated_duplicate_bytes
            .cmp(&a.estimated_duplicate_bytes)
            .then_with(|| a.repo_root.cmp(&b.repo_root))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    clusters
}

/// Request to create an isolated AI-agent Git worktree (`worktrunk`-style).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWorktreeCreateRequest {
    pub repo_root: PathBuf,
    pub branch: String,
    pub target_path: Option<PathBuf>,
    pub base_ref: Option<String>,
    #[serde(default = "default_true_flag")]
    pub create_branch: bool,
    #[serde(default = "default_true_flag")]
    pub cow_seed_dependencies: bool,
}

fn default_true_flag() -> bool {
    true
}

/// Non-mutating plan for creating a new AI-agent Git worktree and CoW-seeding dependency dirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWorktreeCreatePlan {
    pub repo_root: PathBuf,
    pub branch: String,
    pub target_path: PathBuf,
    pub create_branch: bool,
    pub git_program: String,
    pub git_args: Vec<String>,
    pub cow_seed_dirs: Vec<WorktreeDependencyKind>,
    pub blocked_reason: Option<String>,
}

/// Execution outcome of [`execute_create_agent_worktree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWorktreeCreateOutcome {
    pub plan: AgentWorktreeCreatePlan,
    pub succeeded: bool,
    pub created_path: Option<PathBuf>,
    pub cow_seeded_files: u64,
    pub cow_seeded_bytes: u64,
    pub error: Option<String>,
}

fn is_valid_git_branch_name(branch: &str) -> bool {
    let trimmed = branch.trim();
    if trimmed.is_empty()
        || trimmed != branch
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
    {
        return false;
    }
    !trimmed.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    })
}

fn sanitize_branch_dir_name(branch: &str) -> String {
    branch
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Builds a validated `worktrunk`-style plan to create a linked Git worktree for an AI agent.
#[must_use]
pub fn create_agent_worktree_plan(req: &AgentWorktreeCreateRequest) -> AgentWorktreeCreatePlan {
    let branch = req.branch.clone();
    let default_target = req
        .repo_root
        .join(".worktrees")
        .join(sanitize_branch_dir_name(&branch));
    let target_path = req
        .target_path
        .as_ref()
        .map(|p| normalize_lexical_path(p))
        .unwrap_or(default_target);

    let mut blocked_reason = None;
    let git_dir = req.repo_root.join(".git");
    if is_protected_cleaner_target(&req.repo_root) || !is_real_dir(&git_dir) {
        blocked_reason = Some(format!(
            "Repository '{}' is protected or missing a valid .git directory",
            req.repo_root.display()
        ));
    } else if !is_valid_git_branch_name(&branch) {
        blocked_reason = Some(format!("Invalid Git branch name '{branch}'"));
    } else if target_path.to_string_lossy().trim_start().starts_with('-') {
        blocked_reason = Some(format!(
            "Target worktree path '{}' cannot start with '-'",
            target_path.display()
        ));
    } else if is_protected_cleaner_target(&target_path)
        || same_worktree_path(&target_path, &req.repo_root)
    {
        blocked_reason = Some(format!(
            "Target worktree path '{}' is protected or matches primary repository",
            target_path.display()
        ));
    } else if std::fs::symlink_metadata(&target_path).is_ok() {
        blocked_reason = Some(format!(
            "Target worktree path '{}' already exists",
            target_path.display()
        ));
    } else if has_git_lock_markers(&git_dir) {
        blocked_reason = Some(format!(
            "Repository '{}' holds an active Git lock (index.lock / merge / rebase)",
            req.repo_root.display()
        ));
    } else if let Some(ref base) = req.base_ref
        && (base.trim().is_empty() || base.trim().starts_with('-'))
    {
        blocked_reason = Some(format!("Invalid base ref '{base}'"));
    }

    let mut git_args = vec![
        "-C".to_string(),
        req.repo_root.to_string_lossy().into_owned(),
        "worktree".to_string(),
        "add".to_string(),
    ];
    let target_str = target_path.to_string_lossy().into_owned();
    if req.create_branch {
        git_args.push("-b".to_string());
        git_args.push(branch.clone());
        git_args.push("--".to_string());
        git_args.push(target_str);
        if let Some(ref base) = req.base_ref {
            git_args.push(base.trim().to_string());
        }
    } else {
        git_args.push("--".to_string());
        git_args.push(target_str);
        git_args.push(branch.clone());
    }

    let mut cow_seed_dirs = Vec::new();
    if req.cow_seed_dependencies && blocked_reason.is_none() {
        let cargo_locked = has_active_cargo_lock_under_worktree(&req.repo_root);
        for kind in [
            WorktreeDependencyKind::NodeModules,
            WorktreeDependencyKind::Venv,
            WorktreeDependencyKind::CargoTarget,
        ] {
            if kind == WorktreeDependencyKind::CargoTarget && cargo_locked {
                continue;
            }
            let src_dep = req.repo_root.join(kind.dir_name());
            if is_real_dir(&src_dep) && !is_protected_cleaner_target(&src_dep) {
                cow_seed_dirs.push(kind);
            }
        }
    }

    AgentWorktreeCreatePlan {
        repo_root: req.repo_root.clone(),
        branch,
        target_path,
        create_branch: req.create_branch,
        git_program: "git".to_string(),
        git_args,
        cow_seed_dirs,
        blocked_reason,
    }
}

fn cow_seed_dependency_dir(src_dir: &Path, dst_dir: &Path) -> (u64, u64) {
    if !is_real_dir(src_dir) {
        return (0, 0);
    }
    let src_canon =
        std::fs::canonicalize(src_dir).unwrap_or_else(|_| normalize_lexical_path(src_dir));
    if std::fs::create_dir_all(dst_dir).is_err() {
        return (0, 0);
    }

    let (seeded_files, seeded_bytes, cow_verified, failed) =
        run_walk_with_serial_fallback(src_dir, |walker| {
            let mut seeded_files = 0u64;
            let mut seeded_bytes = 0u64;
            let mut cow_verified = false;
            let mut failed = false;

            for entry_res in walker {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        if err.is_busy() {
                            return Err(jwalk_busy_to_timed_out(
                                src_dir,
                                "worktree dependency CoW seeding",
                                &err,
                            ));
                        }
                        continue;
                    }
                };
                if entry.depth() == 0 {
                    continue;
                }
                let ft = entry.file_type();
                let entry_path = entry.path();
                let Ok(rel) = entry_path.strip_prefix(src_dir) else {
                    continue;
                };
                let target_path = dst_dir.join(rel);
                if ft.is_symlink() {
                    let Ok(link_target) = std::fs::read_link(&entry_path) else {
                        continue;
                    };
                    // Only recreate intra-tree symlinks resolving inside `src_dir` (e.g. `node_modules/.bin/*`,
                    // pnpm stores, `.venv/bin/python*`).
                    let resolved_link = if link_target.is_absolute() {
                        link_target.clone()
                    } else if let Some(parent) = entry_path.parent() {
                        parent.join(&link_target)
                    } else {
                        continue;
                    };
                    let resolved_norm = std::fs::canonicalize(&resolved_link)
                        .unwrap_or_else(|_| normalize_lexical_path(&resolved_link));
                    if !broomie_platform::path_starts_with(&resolved_norm, &src_canon) {
                        continue;
                    }
                    if let Some(parent) = target_path.parent()
                        && std::fs::create_dir_all(parent).is_err()
                    {
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        if std::os::unix::fs::symlink(&link_target, &target_path).is_ok() {
                            seeded_files += 1;
                        }
                    }
                    #[cfg(windows)]
                    {
                        let is_dir_target = resolved_norm.is_dir();
                        let res = if is_dir_target {
                            std::os::windows::fs::symlink_dir(&link_target, &target_path)
                        } else {
                            std::os::windows::fs::symlink_file(&link_target, &target_path)
                        };
                        if res.is_ok() {
                            seeded_files += 1;
                        }
                    }
                    continue;
                }
                if ft.is_dir() {
                    if let Err(err) = std::fs::create_dir_all(&target_path) {
                        tracing::debug!(path = %target_path.display(), error = %err, "failed creating CoW seed dir");
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if let Some(parent) = target_path.parent()
                    && std::fs::create_dir_all(parent).is_err()
                {
                    continue;
                }
                let file_len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                match try_cow_clone_file(&entry.path(), &target_path) {
                    Ok(true) => {
                        cow_verified = true;
                        seeded_files += 1;
                        seeded_bytes = seeded_bytes.saturating_add(file_len);
                    }
                    Ok(false) => {
                        if let Err(err) = std::fs::remove_file(&target_path) {
                            tracing::debug!(path = %target_path.display(), error = %err, "failed removing non-CoW probe file");
                        }
                        failed = true;
                        break;
                    }
                    Err(_) => {
                        if let Err(err) = std::fs::remove_file(&target_path) {
                            tracing::debug!(path = %target_path.display(), error = %err, "failed removing partial CoW clone file");
                        }
                    }
                }
            }

            Ok((seeded_files, seeded_bytes, cow_verified, failed))
        })
        .unwrap_or((0, 0, false, true));

    if failed && !cow_verified {
        if let Err(err) = std::fs::remove_dir_all(dst_dir) {
            tracing::debug!(path = %dst_dir.display(), error = %err, "failed removing non-CoW staging dir");
        }
        return (0, 0);
    }

    (seeded_files, seeded_bytes)
}

/// Executes a validated [`AgentWorktreeCreatePlan`], creating the Git worktree and (when native
/// CoW reflinks are supported) CoW-seeding dependency directories.
pub fn execute_create_agent_worktree(
    plan: &AgentWorktreeCreatePlan,
) -> Result<AgentWorktreeCreateOutcome, CleanerError> {
    if let Some(ref reason) = plan.blocked_reason {
        return Ok(AgentWorktreeCreateOutcome {
            plan: plan.clone(),
            succeeded: false,
            created_path: None,
            cow_seeded_files: 0,
            cow_seeded_bytes: 0,
            error: Some(reason.clone()),
        });
    }

    if let Some(parent) = plan.target_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let arg_refs: Vec<&str> = plan.git_args.iter().map(String::as_str).collect();
    let out = run_command_bounded(
        &plan.git_program,
        &arg_refs,
        &[],
        Duration::from_secs(60),
        1024 * 1024,
    )
    .map_err(|e| {
        CleanerError::Io(std::io::Error::other(format!(
            "failed to execute git worktree add: {e}"
        )))
    })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Ok(AgentWorktreeCreateOutcome {
            plan: plan.clone(),
            succeeded: false,
            created_path: None,
            cow_seeded_files: 0,
            cow_seeded_bytes: 0,
            error: Some(if stderr.is_empty() {
                format!("git worktree add exited with {}", out.status)
            } else {
                stderr
            }),
        });
    }

    let mut cow_seeded_files = 0u64;
    let mut cow_seeded_bytes = 0u64;
    for kind in &plan.cow_seed_dirs {
        let src = plan.repo_root.join(kind.dir_name());
        let dst = plan.target_path.join(kind.dir_name());
        if std::fs::symlink_metadata(&dst).is_ok() {
            continue;
        }
        let (f, b) = cow_seed_dependency_dir(&src, &dst);
        cow_seeded_files = cow_seeded_files.saturating_add(f);
        cow_seeded_bytes = cow_seeded_bytes.saturating_add(b);
    }

    Ok(AgentWorktreeCreateOutcome {
        plan: plan.clone(),
        succeeded: true,
        created_path: Some(plan.target_path.clone()),
        cow_seeded_files,
        cow_seeded_bytes,
        error: None,
    })
}

/// Decision for a single worktree evaluated by [`prune_stale_agent_worktrees_plan`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneWorktreeDecision {
    pub worktree: GitWorktreeInfo,
    pub prune_eligible: bool,
    pub protection_reasons: Vec<String>,
    pub clean_item: Option<CleanItem>,
}

/// Safe `worktrunk`-style pruning plan for stale/orphaned agent worktrees in a repository.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentWorktreePrunePlan {
    pub repo_root: PathBuf,
    pub candidates: Vec<PruneWorktreeDecision>,
    pub prunable_count: usize,
    pub protected_count: usize,
    pub reclaimable_bytes: u64,
}

/// Inspects `repo_root` and builds a `worktrunk`-style prune plan protecting primary, locked,
/// dirty, unpushed, unmerged, active-lock (`.cargo-lock`/`index.lock`), active-PID, and
/// active-CWD worktrees.
#[must_use]
pub fn prune_stale_agent_worktrees_plan(
    repo_root: &Path,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> AgentWorktreePrunePlan {
    let git_dir = repo_root.join(".git");
    if !is_real_dir(&git_dir) {
        return AgentWorktreePrunePlan {
            repo_root: repo_root.to_path_buf(),
            ..Default::default()
        };
    }
    let proc_snap = ProcessPathSnapshot::new(processes);
    let worktrees = inspect_worktrees(repo_root, &git_dir, &proc_snap, cancel);
    prune_stale_agent_worktrees_plan_for_infos(repo_root, &worktrees, processes)
}

/// Evaluates [`AgentWorktreePrunePlan`] from pre-inspected [`GitWorktreeInfo`] records.
#[must_use]
pub fn prune_stale_agent_worktrees_plan_for_infos(
    repo_root: &Path,
    worktrees: &[GitWorktreeInfo],
    processes: &[ProcessInfo],
) -> AgentWorktreePrunePlan {
    let mut candidates = Vec::with_capacity(worktrees.len());
    let mut prunable_count = 0usize;
    let mut protected_count = 0usize;
    let mut reclaimable_bytes = 0u64;

    for wt in worktrees {
        let mut reasons = Vec::new();
        if wt.is_primary_worktree() {
            reasons.push("primary repository checkout".to_string());
        }
        if wt.is_locked {
            reasons.push("locked git worktree".to_string());
        }
        if wt.has_active_lock {
            reasons.push("active git lock (index.lock / merge / rebase)".to_string());
        }
        if !wt.is_orphaned && has_active_cargo_lock_under_worktree(&wt.worktree_path) {
            reasons.push("active Cargo .cargo-lock".to_string());
        }
        let mut active_pids = wt.active_git_pids.clone();
        if !wt.is_orphaned {
            active_pids.extend(find_active_worktree_pids(
                processes,
                &wt.worktree_path,
                Some(&wt.gitdir_admin_path),
            ));
        }
        active_pids.sort_unstable();
        active_pids.dedup();
        if !active_pids.is_empty() {
            reasons.push(format!("active process PID(s): {:?}", active_pids));
        }
        if is_active_cwd(&wt.worktree_path) {
            reasons.push("active current working directory".to_string());
        }
        if is_protected_cleaner_target(&wt.worktree_path)
            || (wt.is_orphaned && is_protected_cleaner_target(&wt.gitdir_admin_path))
        {
            reasons.push("protected cleaner path".to_string());
        }
        if !wt.is_orphaned && wt.is_dirty {
            reasons.push(format!(
                "dirty working tree ({} uncommitted change(s))",
                wt.dirty_count.max(1)
            ));
        }
        if !wt.is_orphaned && wt.ahead_count > 0 {
            reasons.push(format!(
                "{} unpushed commit(s) ahead of upstream",
                wt.ahead_count
            ));
        }
        if !wt.is_orphaned && wt.is_unmerged {
            reasons.push("unmerged branch commits".to_string());
        }
        if wt.is_orphaned && !wt.is_prunable {
            reasons.push("orphaned worktree is not prunable".to_string());
        }

        let clean_item = if reasons.is_empty() {
            git_worktree_to_clean_item(wt, false)
        } else {
            None
        };
        let prune_eligible = clean_item.is_some();

        if prune_eligible {
            prunable_count += 1;
            reclaimable_bytes = reclaimable_bytes.saturating_add(wt.size_bytes);
        } else {
            protected_count += 1;
        }

        candidates.push(PruneWorktreeDecision {
            worktree: wt.clone(),
            prune_eligible,
            protection_reasons: reasons,
            clean_item,
        });
    }

    AgentWorktreePrunePlan {
        repo_root: repo_root.to_path_buf(),
        candidates,
        prunable_count,
        protected_count,
        reclaimable_bytes,
    }
}

/// Built-in cleaner module exposing orphaned and stale Git worktree cleanup via
/// `git worktree prune` / `git worktree remove` when home project scanning is enabled.
pub struct GitHygieneCleaner;

#[async_trait]
impl CleanerModule for GitHygieneCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.git_hygiene".to_string(),
            name: "Orphaned Git Worktrees & Repo Bloat".to_string(),
            description: "Finds orphaned and stale agent Git worktrees for safe git worktree prune/remove cleanup".to_string(),
            category: CleanerCategory::DevProject,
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
        if !ctx.scan_home_projects {
            return Ok(Vec::new());
        }

        let scan_root = ctx.paths.home.clone();
        if !is_real_dir(&scan_root) || is_read_only_filesystem(&scan_root) {
            return Ok(Vec::new());
        }

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let excludes = ctx.excludes.to_vec();
        let pre_repos = crate::registry::take_discovered_git_repos(&scan_root);
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let report = scan_git_hygiene_with_processes_and_excludes(
                std::slice::from_ref(&scan_root),
                Some(&scan_root),
                &processes,
                &excludes,
                pre_repos,
                &cancel_bg,
            );
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let mut items = git_worktrees_to_clean_items(&report);
            items.retain(|item| !is_excluded(&item.path, &excludes));
            let total_files = items
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.file_count));
            let total_bytes = items
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "dev.git_hygiene", total_files, total_bytes);
        }

        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worktree_selection_and_primary_protection_guards() {
        let repo_root = PathBuf::from("/tmp/repo-main");
        let primary_wt = GitWorktreeInfo {
            repo_root: repo_root.clone(),
            worktree_name: "main".to_string(),
            worktree_path: repo_root.clone(),
            gitdir_admin_path: repo_root.join(".git/worktrees/main"),
            is_primary: true,
            ..Default::default()
        };
        assert!(primary_wt.is_primary_worktree());
        assert!(!primary_wt.is_removable());
        assert!(!primary_wt.is_safe_for_select_all());
        assert!(git_worktree_to_clean_item(&primary_wt, true).is_none());

        let dirty_wt = GitWorktreeInfo {
            repo_root: repo_root.clone(),
            worktree_name: "feat-dirty".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-dirty"),
            gitdir_admin_path: repo_root.join(".git/worktrees/feat-dirty"),
            is_dirty: true,
            dirty_count: 2,
            size_bytes: 2048,
            ..Default::default()
        };
        assert!(dirty_wt.is_removable());
        assert!(!dirty_wt.is_safe_for_select_all());
        assert!(git_worktree_to_clean_item(&dirty_wt, false).is_none());
        let forced = git_worktree_to_clean_item(&dirty_wt, true).expect("explicit dirty clean");
        assert!(matches!(
            forced.method,
            CleanMethod::CliCommand { ref program, ref args }
                if program == "git" && args.contains(&"--force".to_string())
        ));

        let locked_wt = GitWorktreeInfo {
            repo_root: repo_root.clone(),
            worktree_name: "feat-locked".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-locked"),
            gitdir_admin_path: repo_root.join(".git/worktrees/feat-locked"),
            is_locked: true,
            ..Default::default()
        };
        assert!(!locked_wt.is_removable());
        assert!(git_worktree_to_clean_item(&locked_wt, true).is_none());

        let orphan_wt = GitWorktreeInfo {
            repo_root: repo_root.clone(),
            worktree_name: "feat-orphan".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-missing"),
            gitdir_admin_path: repo_root.join(".git/worktrees/feat-orphan"),
            is_orphaned: true,
            is_prunable: true,
            size_bytes: 512,
            ..Default::default()
        };
        assert!(orphan_wt.is_safe_for_select_all());
        let clean_wt = GitWorktreeInfo {
            repo_root: repo_root.clone(),
            worktree_name: "feat-clean".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-clean"),
            gitdir_admin_path: repo_root.join(".git/worktrees/feat-clean"),
            size_bytes: 4096,
            ..Default::default()
        };
        assert!(clean_wt.is_safe_for_select_all());

        let report = GitHygieneReport {
            repos: Vec::new(),
            worktrees: vec![
                primary_wt.clone(),
                dirty_wt.clone(),
                locked_wt.clone(),
                orphan_wt.clone(),
                clean_wt.clone(),
            ],
            total_orphaned_worktree_bytes: 512,
            total_bloated_git_bytes: 0,
        };
        let mut selected = std::collections::BTreeSet::new();
        selected.insert(primary_wt.clean_item_id());
        selected.insert(locked_wt.clean_item_id());
        selected.insert(orphan_wt.clean_item_id());
        selected.insert(clean_wt.clean_item_id());

        let items = git_worktrees_to_selected_clean_items(&report, &selected);
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|i| i.path == orphan_wt.gitdir_admin_path));
        assert!(items.iter().any(|i| i.path == clean_wt.worktree_path));
    }

    #[test]
    fn linked_git_file_discovers_parent_repo_and_respects_lock_and_ahead_guards() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let main_repo = tmp.path().join("workspace/main-repo");
        let worktree_dir = tmp.path().join("agent-worktrees/wt-feature");
        let admin_dir = main_repo.join(".git/worktrees/wt-feature");
        std::fs::create_dir_all(main_repo.join(".git/objects/info")).expect("mkdir objects");
        std::fs::create_dir_all(main_repo.join(".git/objects/pack")).expect("mkdir pack");
        std::fs::create_dir_all(&admin_dir).expect("mkdir admin");
        std::fs::create_dir_all(&worktree_dir).expect("mkdir wt");

        // Linked worktree .git file points into main_repo/.git/worktrees/wt-feature.
        std::fs::write(
            worktree_dir.join(".git"),
            format!("gitdir: {}\n", admin_dir.display()),
        )
        .expect("write .git file");
        std::fs::write(admin_dir.join("commondir"), "../..\n").expect("write commondir");
        std::fs::write(
            admin_dir.join("gitdir"),
            format!("{}\n", worktree_dir.join(".git").display()),
        )
        .expect("write admin gitdir");
        std::fs::write(admin_dir.join("HEAD"), "ref: refs/heads/feat/abc\n").expect("HEAD");
        std::fs::write(main_repo.join(".git/HEAD"), "ref: refs/heads/main\n").expect("main HEAD");

        // Scanning ONLY the agent-worktrees folder resolves back to main_repo.
        let report = scan_git_hygiene_with_home(
            &[tmp.path().join("agent-worktrees")],
            Some(tmp.path()),
            &CancellationToken::new(),
        );
        assert_eq!(report.repos.len(), 1);
        assert_eq!(report.repos[0].repo_root, main_repo);
        assert_eq!(report.worktrees.len(), 1);
        assert_eq!(report.worktrees[0].worktree_path, worktree_dir);

        // Active index.lock blocks worktree removal and blocks repo optimization.
        let locked_wt = GitWorktreeInfo {
            repo_root: main_repo.clone(),
            worktree_name: "wt-feature".to_string(),
            worktree_path: worktree_dir.clone(),
            gitdir_admin_path: admin_dir.clone(),
            has_active_lock: true,
            ..Default::default()
        };
        assert!(!locked_wt.is_removable());
        assert!(git_worktree_to_clean_item(&locked_wt, true).is_none());

        // Active git PID blocks worktree removal and repo optimization.
        let busy_wt = GitWorktreeInfo {
            repo_root: main_repo.clone(),
            worktree_name: "wt-feature".to_string(),
            worktree_path: worktree_dir.clone(),
            gitdir_admin_path: admin_dir.clone(),
            active_git_pids: vec![4242],
            ..Default::default()
        };
        assert!(!busy_wt.is_removable());

        // Ahead commits prevent Select-All but allow explicit user selection with warning note.
        let ahead_wt = GitWorktreeInfo {
            repo_root: main_repo.clone(),
            worktree_name: "wt-feature".to_string(),
            worktree_path: worktree_dir,
            gitdir_admin_path: admin_dir,
            ahead_count: 3,
            ..Default::default()
        };
        assert!(ahead_wt.is_removable());
        assert!(!ahead_wt.is_safe_for_select_all());
        let item = git_worktree_to_clean_item(&ahead_wt, false).expect("explicit clean item");
        assert_eq!(item.risk, RiskLevel::Caution);
        assert!(
            item.notes
                .as_deref()
                .is_some_and(|n| n.contains("3 unpushed commit(s)"))
        );
    }

    #[test]
    fn git_count_objects_parser_and_optimize_planner_cover_all_presets() {
        let parsed = parse_git_count_objects_output(
            "count: 412\nsize: 1850\nin-pack: 9800\npacks: 7\nsize-pack: 262144\nprune-packable: 12\ngarbage: 4\nsize-garbage: 20480\n",
        );
        assert_eq!(parsed.loose_count, 412);
        assert_eq!(parsed.pack_count, 7);
        assert_eq!(parsed.pack_bytes, 262_144 * 1024);
        assert_eq!(parsed.garbage_bytes, 20_480 * 1024);

        let repo = GitRepoBloatInfo {
            repo_root: PathBuf::from("/tmp/big-repo"),
            git_dir_bytes: 300 * 1024 * 1024,
            objects_bytes: 280 * 1024 * 1024,
            lfs_bytes: 150 * 1024 * 1024,
            loose_objects_estimate: 412,
            pack_count: 7,
            garbage_bytes: 20 * 1024 * 1024,
            has_orphaned_worktrees: true,
            ..Default::default()
        };
        assert!(repo.is_bloated());
        assert!(repo.is_safe_to_optimize());

        let std_cmds = plan_git_repo_optimize_commands(&repo, GitRepoOptimizePreset::StandardSafe);
        assert!(
            std_cmds
                .iter()
                .any(|c| c.ends_with(&["worktree".into(), "prune".into()]))
        );
        assert!(std_cmds.iter().any(
            |c| c.contains(&"gc".to_string()) && c.contains(&"--prune=14.days.ago".to_string())
        ));
        assert!(
            std_cmds
                .iter()
                .any(|c| c.contains(&"commit-graph".to_string()))
        );

        let deep_cmds = plan_git_repo_optimize_commands(&repo, GitRepoOptimizePreset::DeepRepack);
        assert!(
            deep_cmds
                .iter()
                .any(|c| c.contains(&"repack".to_string())
                    && c.contains(&"--window=250".to_string()))
        );

        let lfs_cmds = plan_git_repo_optimize_commands(&repo, GitRepoOptimizePreset::LfsPrune);
        assert!(
            lfs_cmds
                .iter()
                .any(|c| c.ends_with(&["lfs".into(), "prune".into()]))
        );
    }

    #[test]
    fn cln12_gastown_agent_worktree_marker_avoids_repo_false_positives() {
        assert!(!is_agent_worktree_path(Path::new("/home/u/gt/myrepo")));
        assert!(!is_agent_worktree_path(Path::new("/home/u/gt")));
        assert!(is_agent_worktree_path(Path::new(
            "/home/u/gt/crew/worker-1"
        )));
        assert!(is_agent_worktree_path(Path::new(
            "/home/u/gt/polecats/rig-2"
        )));
        assert!(is_agent_worktree_path(Path::new(
            "/home/u/.cursor/worktrees/proj/w1"
        )));
    }

    #[tokio::test]
    async fn git_hygiene_cleaner_respects_scan_home_projects_and_finds_orphans() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = broomie_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        let repo_root = tmp.path().join("proj");
        let admin_dir = repo_root.join(".git/worktrees/wt-orphan");
        std::fs::create_dir_all(&admin_dir).expect("mkdir admin");
        let missing_checkout = tmp.path().join("deleted-checkout");
        std::fs::write(
            admin_dir.join("gitdir"),
            format!("{}/.git\n", missing_checkout.display()),
        )
        .expect("write gitdir");
        std::fs::write(admin_dir.join("HEAD"), "ref: refs/heads/feature/test\n")
            .expect("write HEAD");

        let profile = broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let cancel = CancellationToken::new();

        let ctx_disabled = ScanContext {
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
        assert!(
            GitHygieneCleaner
                .scan(&ctx_disabled, &cancel)
                .await
                .expect("scan disabled")
                .is_empty()
        );

        let ctx_enabled = ScanContext {
            scan_home_projects: true,
            ..ctx_disabled
        };
        let items = GitHygieneCleaner
            .scan(&ctx_enabled, &cancel)
            .await
            .expect("scan enabled");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cleaner_id, "dev.git_hygiene");
        assert_eq!(items[0].path, admin_dir);
    }

    #[test]
    fn discover_git_repos_with_excludes_prunes_excluded_subtrees() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let kept_repo = root.join("kept");
        let skipped_parent = root.join("archive");
        let skipped_repo = skipped_parent.join("old_repo");
        std::fs::create_dir_all(kept_repo.join(".git")).expect("mkdir kept .git");
        std::fs::create_dir_all(skipped_repo.join(".git")).expect("mkdir skipped .git");

        let excludes = vec![skipped_parent.to_string_lossy().into_owned()];
        let found = discover_git_repos_with_excludes(
            root,
            Some(root),
            &excludes,
            &CancellationToken::new(),
        );
        assert_eq!(found, vec![kept_repo]);
    }
}
