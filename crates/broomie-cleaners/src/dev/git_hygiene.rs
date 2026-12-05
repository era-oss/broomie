//! Git-Dirty & Risk-Badge Project Guard + Orphaned Agent Worktree & Repo Bloat Cleaner (`F07`).
//!
//! Read-only inspection of Git repositories and `.git/worktrees/*` admin entries:
//! - Detects orphaned / prunable worktrees where the target checkout directory is missing
//! - Measures `.git`, `.git/objects`, `.git/lfs/objects`, and loose object fanout counts
//! - Safely inspects dirty state, untracked files, branch, and stash count using
//!   `GIT_OPTIONAL_LOCKS=0` without ever mutating repository state.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use jwalk::WalkDirGeneric;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::fs_util::{is_protected_cleaner_target, is_real_dir, make_item_id, measure_path};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const BLOAT_GIT_DIR_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const BLOAT_LFS_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const BLOAT_LOOSE_OBJECTS_THRESHOLD: u64 = 256;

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
    /// Primary repository checkouts, locked worktrees, active-CWD worktrees, and protected paths
    /// are strictly excluded.
    pub fn is_removable(&self) -> bool {
        !self.is_primary_worktree()
            && !self.is_locked
            && !is_active_cwd(&self.worktree_path)
            && !is_protected_cleaner_target(&self.worktree_path)
            && !(self.is_orphaned && is_protected_cleaner_target(&self.gitdir_admin_path))
    }

    /// Returns `true` if this worktree is safe for bulk "Select All" (never selects primary,
    /// locked, dirty, or non-orphaned unmerged worktrees).
    pub fn is_safe_for_select_all(&self) -> bool {
        self.is_removable() && !self.is_dirty && (self.is_orphaned || !self.is_unmerged)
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    if cancel.is_cancelled() {
        return GitHygieneReport::default();
    }

    let mut repo_roots = Vec::new();
    let mut seen_repos = HashSet::new();

    for root in roots {
        if cancel.is_cancelled() {
            return GitHygieneReport::default();
        }
        if !is_real_dir(root) {
            continue;
        }
        for repo_root in discover_git_repos(root, cancel) {
            if seen_repos.insert(repo_root.clone()) {
                repo_roots.push(repo_root);
            }
        }
    }
    repo_roots.sort();

    let mut repos = Vec::with_capacity(repo_roots.len());
    let mut worktrees = Vec::new();
    let mut total_orphaned_worktree_bytes = 0u64;
    let mut total_bloated_git_bytes = 0u64;

    for repo_root in repo_roots {
        if cancel.is_cancelled() {
            return GitHygieneReport::default();
        }
        let git_dir = repo_root.join(".git");
        if !is_real_dir(&git_dir) {
            continue;
        }

        let repo_worktrees = inspect_worktrees(&repo_root, &git_dir, cancel);
        let has_orphaned_wt = repo_worktrees.iter().any(|w| w.is_orphaned);
        for wt in &repo_worktrees {
            if wt.is_orphaned {
                total_orphaned_worktree_bytes =
                    total_orphaned_worktree_bytes.saturating_add(wt.size_bytes);
            }
        }
        worktrees.extend(repo_worktrees);

        let git_dir_bytes = measure_path(&git_dir, cancel).map(|(b, _)| b).unwrap_or(0);
        let objects_bytes = measure_path(&git_dir.join("objects"), cancel)
            .map(|(b, _)| b)
            .unwrap_or(0);
        let lfs_bytes = measure_path(&git_dir.join("lfs").join("objects"), cancel)
            .map(|(b, _)| b)
            .unwrap_or(0);
        let loose_objects_estimate = count_loose_objects(&git_dir.join("objects"), cancel);
        let stash_count = count_stashes(&git_dir);
        let dirty = inspect_git_dirty_state(&repo_root, &git_dir);
        let branch = dirty.branch.or_else(|| read_head_branch(&git_dir));

        let mut recommendations = Vec::new();
        if loose_objects_estimate >= BLOAT_LOOSE_OBJECTS_THRESHOLD {
            recommendations.push(format!(
                "Run `git gc --auto` ({loose_objects_estimate} loose objects in .git/objects)"
            ));
        }
        if objects_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES {
            recommendations.push(
                "Large .git/objects pack store; run `git count-objects -vH` or `git gc --aggressive`"
                    .to_string(),
            );
        }
        if lfs_bytes >= BLOAT_LFS_THRESHOLD_BYTES {
            recommendations.push(
                "Run `git lfs prune` to remove old local Git LFS object versions".to_string(),
            );
        }
        if has_orphaned_wt {
            recommendations.push(
                "Run `git worktree prune` to clean orphaned .git/worktrees metadata".to_string(),
            );
        }

        let is_bloated = git_dir_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
            || objects_bytes >= BLOAT_GIT_DIR_THRESHOLD_BYTES
            || lfs_bytes >= BLOAT_LFS_THRESHOLD_BYTES
            || loose_objects_estimate >= BLOAT_LOOSE_OBJECTS_THRESHOLD;
        if is_bloated {
            total_bloated_git_bytes = total_bloated_git_bytes.saturating_add(git_dir_bytes);
        }

        repos.push(GitRepoBloatInfo {
            repo_root,
            git_dir_bytes,
            objects_bytes,
            lfs_bytes,
            loose_objects_estimate,
            is_dirty: dirty.is_dirty,
            untracked_count: dirty.untracked_count,
            stash_count,
            branch,
            recommendations,
        });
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
            notes: Some(format!(
                "Runs `git worktree prune` to clean orphaned metadata; missing target: {}",
                wt.worktree_path.display()
            )),
        });
    }

    if wt.is_dirty && !force_dirty {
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
    args.push(wt_arg);

    let (label, risk, notes) = if wt.is_dirty {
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
        active_pids: Vec::new(),
        activity: None,
        notes: Some(notes),
    })
}

/// Checks whether `project_dir` belongs to a Git repository inside `scan_root` and inspects its
/// uncommitted/untracked dirty state without mutating the repository.
pub(crate) fn inspect_project_git_dirty(
    project_dir: &Path,
    scan_root: &Path,
) -> Option<GitDirtyContext> {
    let git_root = find_enclosing_git_root(project_dir, scan_root)?;
    let git_dot = git_root.join(".git");
    let ctx = inspect_git_dirty_state(&git_root, &git_dot);
    Some(ctx)
}

fn find_enclosing_git_root(project_dir: &Path, scan_root: &Path) -> Option<PathBuf> {
    let mut current = Some(project_dir);
    while let Some(dir) = current {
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

fn discover_git_repos(root: &Path, cancel: &CancellationToken) -> Vec<PathBuf> {
    let mut repos = Vec::new();
    let walker = WalkDirGeneric::<((), ())>::new(root)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(|depth, _dir_path, _state, children| {
            if depth.is_none() {
                return;
            }
            for child in children.iter_mut().flatten() {
                if !child.file_type().is_dir() {
                    continue;
                }
                let name = child.file_name().to_string_lossy();
                if matches!(
                    name.as_ref(),
                    ".git"
                        | "node_modules"
                        | "target"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".cargo"
                        | ".rustup"
                ) {
                    child.read_children = None;
                }
            }
        });

    for entry_res in walker {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_name() == ".git"
            && entry.file_type().is_dir()
            && !entry.file_type().is_symlink()
            && let Some(parent) = entry.path().parent()
        {
            repos.push(parent.to_path_buf());
        }
    }

    repos
}

fn inspect_worktrees(
    repo_root: &Path,
    git_dir: &Path,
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

        let (is_dirty, dirty_count, untracked_count, is_unmerged) = if !is_orphaned && !is_primary {
            let wt_dirty = inspect_git_dirty_state(&worktree_path, &admin_dir);
            let unmerged =
                match run_git_readonly_stdout(&worktree_path, &["rev-parse", "--verify", "HEAD"]) {
                    Some(raw_head) => {
                        let wt_head = raw_head.trim();
                        !wt_head.is_empty() && !is_head_ancestor_of_main(repo_root, wt_head)
                    }
                    None => false,
                };
            (
                wt_dirty.is_dirty,
                wt_dirty.dirty_count,
                wt_dirty.untracked_count,
                unmerged,
            )
        } else {
            (false, 0, 0, false)
        };

        let is_stale_agent_worktree = !is_orphaned
            && !is_locked
            && !is_primary
            && is_agent_worktree_path(&worktree_path)
            && !is_active_cwd(&worktree_path)
            && !is_dirty
            && !is_unmerged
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
        });
    }

    out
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

fn count_loose_objects(objects_dir: &Path, cancel: &CancellationToken) -> u64 {
    if !is_real_dir(objects_dir) {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(objects_dir) else {
        return 0;
    };

    let mut count = 0u64;
    for entry in entries.flatten() {
        if cancel.is_cancelled() {
            break;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.len() != 2 || !name_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let fanout_dir = entry.path();
        if !is_real_dir(&fanout_dir) {
            continue;
        }
        if let Ok(objs) = std::fs::read_dir(&fanout_dir) {
            for obj in objs.flatten() {
                if obj.file_type().is_ok_and(|ft| ft.is_file()) {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    count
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

fn inspect_git_dirty_state(repo_root: &Path, git_dir: &Path) -> GitDirtyContext {
    let mut ctx = GitDirtyContext {
        branch: if git_dir.is_dir() {
            read_head_branch(git_dir)
        } else {
            None
        },
        ..Default::default()
    };

    if let Some(stdout) = run_git_status_readonly(repo_root) {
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

fn run_git_status_readonly(repo_root: &Path) -> Option<String> {
    run_git_readonly_stdout(
        repo_root,
        &[
            "status",
            "--porcelain=v1",
            "--branch",
            "--untracked-files=normal",
        ],
    )
}

fn run_git_readonly_stdout(repo_root: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = match broomie_platform::find_executable_in_enriched_path("git") {
        Some(exe) => Command::new(exe),
        None => Command::new("git"),
    };
    broomie_platform::apply_enriched_path(&mut cmd);
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + GIT_STATUS_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut stdout_buf = String::new();
                if let Some(mut out) = child.stdout.take() {
                    use std::io::Read;
                    if let Err(err) = out.read_to_string(&mut stdout_buf) {
                        tracing::debug!(error = %err, "failed reading git stdout");
                        return None;
                    }
                }
                return Some(stdout_buf);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Err(err) = child.kill() {
                        tracing::debug!(error = %err, "failed killing timed-out git command");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(error = %err, "failed waiting on timed-out git command");
                    }
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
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
    ];
    if CHAINS
        .iter()
        .any(|c| segs.len() >= c.len() && segs.windows(c.len()).any(|w| w == *c))
    {
        return true;
    }
    segs.contains(&"gt")
}

fn is_active_cwd(worktree_path: &Path) -> bool {
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let cwd_canon = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    let wt_canon =
        std::fs::canonicalize(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
    cwd_canon.starts_with(&wt_canon)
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
}
