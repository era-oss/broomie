//! Agent Quota Guard (`M3`).
//!
//! Evaluates declarative per-harness/workspace storage budgets across AI coding agent
//! worktrees, session transcripts, `flight_vault` checkpoints, agent caches, and stopped
//! sandboxes.
//!
//! **Two-Tier Autonomous Boundary**: this module is strictly read-only and NEVER deletes
//! or mutates files directly. It emits structured violations and reclaim candidates for
//! `broomie-core` to assemble into a `SignedCleanupProposal` + alert notification, while
//! strictly excluding any workspace with an active agent PID or dirty/unpushed Git worktree.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use broomie_platform::{ProcessInfo, ProcessInspector, StandardPaths, run_command_bounded_in_dir};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::agents::{AgentSignatures, FLIGHT_VAULT_MAX_BYTES};

const GIT_GUARD_TIMEOUT: Duration = Duration::from_secs(4);
const GIT_GUARD_MAX_BYTES: usize = 512 * 1024;
const ACTIVE_TRANSCRIPT_GRACE_SECS: i64 = 600;
const MAX_WALK_DEPTH: usize = 6;
const MAX_WALK_ENTRIES: usize = 20_000;

/// Default maximum idle clean worktrees retained per coding agent harness.
pub const DEFAULT_MAX_IDLE_WORKTREES: usize = 4;
/// Default maximum transcript storage budget (512 MiB) per harness.
pub const DEFAULT_MAX_TRANSCRIPT_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum stopped sandbox age (72 hours) before surfacing a reclaim candidate.
pub const DEFAULT_MAX_STOPPED_SANDBOX_AGE_HOURS: u64 = 72;
/// Default maximum agent log/scratch cache footprint (1 GiB) per harness.
pub const DEFAULT_MAX_AGENT_CACHE_BYTES: u64 = 1024 * 1024 * 1024;

/// Declarative storage budget and safety-guard rule for a coding agent harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessQuotaRule {
    /// Harness identifier (e.g. `"claude"`, `"codex"`, `"cursor"`, or `"*"` default).
    pub harness_id: String,
    /// Maximum number of idle, clean, pushed worktrees to retain before flagging oldest excess.
    pub max_idle_worktrees: usize,
    /// Maximum total transcript bytes before flagging oldest inactive transcripts.
    pub max_transcript_bytes: u64,
    /// Maximum `flight_vault` checkpoint bytes before flagging oldest inactive sessions.
    pub max_flight_vault_bytes: u64,
    /// Maximum age (hours) of stopped agent sandboxes before flagging for reclaim proposal.
    pub max_stopped_sandbox_age_hours: u64,
    /// Maximum auxiliary agent cache/log bytes before flagging oldest unprotected entries.
    #[serde(default = "default_max_cache_bytes")]
    pub max_cache_bytes: u64,
    /// Strictly exclude any workspace/file/sandbox referenced by an active agent PID.
    #[serde(default = "default_true")]
    pub enforce_active_pid_guard: bool,
    /// Strictly exclude any Git worktree with uncommitted changes, unpushed commits, or locks.
    #[serde(default = "default_true")]
    pub enforce_dirty_git_guard: bool,
}

const fn default_max_cache_bytes() -> u64 {
    DEFAULT_MAX_AGENT_CACHE_BYTES
}

const fn default_true() -> bool {
    true
}

impl Default for HarnessQuotaRule {
    fn default() -> Self {
        Self {
            harness_id: "*".to_string(),
            max_idle_worktrees: DEFAULT_MAX_IDLE_WORKTREES,
            max_transcript_bytes: DEFAULT_MAX_TRANSCRIPT_BYTES,
            max_flight_vault_bytes: FLIGHT_VAULT_MAX_BYTES,
            max_stopped_sandbox_age_hours: DEFAULT_MAX_STOPPED_SANDBOX_AGE_HOURS,
            max_cache_bytes: DEFAULT_MAX_AGENT_CACHE_BYTES,
            enforce_active_pid_guard: true,
            enforce_dirty_git_guard: true,
        }
    }
}

/// Top-level declarative storage policy evaluated by [`evaluate_agent_quotas`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuotaPolicy {
    pub default_rule: HarnessQuotaRule,
    #[serde(default)]
    pub per_harness: BTreeMap<String, HarnessQuotaRule>,
    #[serde(default)]
    pub extra_worktree_roots: Vec<(String, PathBuf)>,
    #[serde(default)]
    pub extra_transcript_roots: Vec<(String, PathBuf)>,
    #[serde(default)]
    pub extra_cache_roots: Vec<(String, PathBuf)>,
    #[serde(default)]
    pub extra_flight_vault_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub extra_sandbox_dirs: Vec<(String, PathBuf)>,
}

impl AgentQuotaPolicy {
    /// Registers or replaces a per-harness [`HarnessQuotaRule`].
    #[must_use]
    pub fn with_rule(mut self, mut rule: HarnessQuotaRule) -> Self {
        let key = rule.harness_id.trim().to_ascii_lowercase();
        rule.harness_id = key.clone();
        self.per_harness.insert(key, rule);
        self
    }

    /// Resolves the effective [`HarnessQuotaRule`] for `harness_id`.
    #[must_use]
    pub fn rule_for(&self, harness_id: &str) -> &HarnessQuotaRule {
        let key = harness_id.trim().to_ascii_lowercase();
        self.per_harness.get(&key).unwrap_or(&self.default_rule)
    }
}

/// Category of coding agent storage evaluated by Agent Quota Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentQuotaResourceKind {
    IdleWorktrees,
    Transcripts,
    FlightVault,
    StoppedSandboxes,
    AgentCaches,
}

/// Reason a discovered workspace or artifact was strictly protected from reclaim candidacy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardExclusionReason {
    ActiveAgentPid,
    DirtyGitWorktree,
    UnpushedGitWorktree,
    ActiveGitLock,
    ActiveSandbox,
}

/// Workspace, sandbox, or transcript explicitly excluded by safety guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuotaProtectedItem {
    pub harness_id: String,
    pub resource_kind: AgentQuotaResourceKind,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub active_pids: Vec<u32>,
    pub reason: GuardExclusionReason,
    pub detail: String,
}

/// Non-destructive reclaim candidate path surfaced for `broomie-core` proposal signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuotaReclaimCandidate {
    pub id: String,
    pub harness_id: String,
    pub resource_kind: AgentQuotaResourceKind,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub age_hours: u64,
    pub is_directory: bool,
    pub reason: String,
}

/// Budget breach finding for one `(harness_id, resource_kind)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuotaViolation {
    pub harness_id: String,
    pub resource_kind: AgentQuotaResourceKind,
    pub observed_value: u64,
    pub limit_value: u64,
    pub reclaimable_bytes: u64,
    pub candidate_paths: Vec<PathBuf>,
    pub summary: String,
}

/// Observed storage summary per coding agent harness.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessQuotaUsage {
    pub harness_id: String,
    pub total_worktrees: usize,
    pub idle_clean_worktrees: usize,
    pub protected_worktrees: usize,
    pub transcript_bytes: u64,
    pub flight_vault_bytes: u64,
    pub sandbox_bytes: u64,
    pub cache_bytes: u64,
}

/// Complete non-destructive evaluation output returned by [`evaluate_agent_quotas`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuotaReport {
    pub evaluated_at: DateTime<Utc>,
    pub harness_usages: Vec<HarnessQuotaUsage>,
    pub violations: Vec<AgentQuotaViolation>,
    pub reclaim_candidates: Vec<AgentQuotaReclaimCandidate>,
    pub protected_items: Vec<AgentQuotaProtectedItem>,
    pub total_reclaimable_bytes: u64,
    pub alert_summary: Option<String>,
}

/// Scans coding agent worktrees, transcripts, `flight_vault`, caches, and sandboxes against
/// `policy` using live process telemetry from `inspector`.
///
/// Strictly read-only: never deletes or modifies files.
#[must_use]
pub fn evaluate_agent_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    inspector: &dyn ProcessInspector,
) -> AgentQuotaReport {
    let processes = inspector.list_processes_light().unwrap_or_default();
    evaluate_agent_quotas_with_processes(paths, policy, &processes, Utc::now())
}

/// Deterministic process-snapshot variant of [`evaluate_agent_quotas`] for repeatable testing.
#[must_use]
pub fn evaluate_agent_quotas_with_processes(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    now: DateTime<Utc>,
) -> AgentQuotaReport {
    let signatures = AgentSignatures::default();
    let mut active_harnesses: HashSet<String> = HashSet::new();
    for proc in processes {
        if let Some((hid, _role)) = signatures.match_process(proc) {
            active_harnesses.insert(hid.to_ascii_lowercase());
        }
    }

    let mut usages: BTreeMap<String, HarnessQuotaUsage> = BTreeMap::new();
    let mut violations = Vec::new();
    let mut reclaim_candidates = Vec::new();
    let mut protected_items = Vec::new();

    evaluate_worktree_quotas(
        paths,
        policy,
        processes,
        now,
        &mut usages,
        &mut violations,
        &mut reclaim_candidates,
        &mut protected_items,
    );
    evaluate_transcript_quotas(
        paths,
        policy,
        processes,
        &active_harnesses,
        now,
        &mut usages,
        &mut violations,
        &mut reclaim_candidates,
        &mut protected_items,
    );
    evaluate_flight_vault_quotas(
        paths,
        policy,
        processes,
        now,
        &mut usages,
        &mut violations,
        &mut reclaim_candidates,
        &mut protected_items,
    );
    evaluate_sandbox_quotas(
        paths,
        policy,
        processes,
        now,
        &mut usages,
        &mut violations,
        &mut reclaim_candidates,
        &mut protected_items,
    );
    evaluate_cache_quotas(
        paths,
        policy,
        processes,
        now,
        &mut usages,
        &mut violations,
        &mut reclaim_candidates,
        &mut protected_items,
    );

    reclaim_candidates.sort_by(|a, b| a.path.cmp(&b.path));
    protected_items.sort_by(|a, b| a.path.cmp(&b.path));
    violations.sort_by(|a, b| {
        a.harness_id
            .cmp(&b.harness_id)
            .then_with(|| a.resource_kind.cmp(&b.resource_kind))
    });

    let total_reclaimable_bytes = reclaim_candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));

    let alert_summary = if violations.is_empty() {
        None
    } else {
        Some(format!(
            "{} agent storage quota violation(s); {} reclaim candidate(s) ({} B) awaiting signed proposal",
            violations.len(),
            reclaim_candidates.len(),
            total_reclaimable_bytes
        ))
    };

    AgentQuotaReport {
        evaluated_at: now,
        harness_usages: usages.into_values().collect(),
        violations,
        reclaim_candidates,
        protected_items,
        total_reclaimable_bytes,
        alert_summary,
    }
}

// ---------------------------------------------------------------------------
// 1. Worktrees (Active PID Guard + Dirty/Unpushed Git Guard)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct WorktreeCandidate {
    path: PathBuf,
    size_bytes: u64,
    age_hours: u64,
    mtime: SystemTime,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_worktree_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    now: DateTime<Utc>,
    usages: &mut BTreeMap<String, HarnessQuotaUsage>,
    violations: &mut Vec<AgentQuotaViolation>,
    reclaim_candidates: &mut Vec<AgentQuotaReclaimCandidate>,
    protected_items: &mut Vec<AgentQuotaProtectedItem>,
) {
    let mut roots: Vec<(String, PathBuf)> = [
        ("claude", ".claude/worktrees"),
        ("codex", ".codex/worktrees"),
        ("cursor", ".cursor/worktrees"),
        ("conductor", "conductor/workspaces"),
        ("superset", ".superset/worktrees"),
        ("claude-squad", ".claude-squad/worktrees"),
        ("opencode", ".local/share/opencode/worktree"),
        ("vibe-kanban", ".local/share/vibe-kanban/worktrees"),
        ("cline", ".cline/worktrees"),
        ("gastown", "gt"),
    ]
    .into_iter()
    .map(|(h, rel)| (h.to_string(), paths.home.join(rel)))
    .collect();
    roots.extend(policy.extra_worktree_roots.iter().cloned());

    let mut by_harness: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut seen_wt = HashSet::new();

    for (harness_id, root) in roots {
        if !is_real_dir(&root) {
            continue;
        }
        let harness_key = harness_id.to_ascii_lowercase();
        let discovered = discover_worktree_dirs(&root);
        for wt_dir in discovered {
            let canon = fs::canonicalize(&wt_dir).unwrap_or_else(|_| wt_dir.clone());
            if seen_wt.insert(canon) {
                by_harness
                    .entry(harness_key.clone())
                    .or_default()
                    .push(wt_dir);
            }
        }
    }

    for (harness_id, wt_dirs) in by_harness {
        let rule = policy.rule_for(&harness_id);
        let usage = usages
            .entry(harness_id.clone())
            .or_insert_with(|| HarnessQuotaUsage {
                harness_id: harness_id.clone(),
                ..Default::default()
            });

        let mut clean_idle = Vec::new();
        for wt_dir in wt_dirs {
            usage.total_worktrees += 1;
            let size_bytes = measure_path_bounded(&wt_dir);

            if rule.enforce_active_pid_guard {
                let mut pids = find_active_pids_for_path(processes, &wt_dir);
                if is_current_process_cwd_under(&wt_dir) {
                    pids.push(std::process::id());
                    pids.sort_unstable();
                    pids.dedup();
                }
                if !pids.is_empty() {
                    usage.protected_worktrees += 1;
                    protected_items.push(AgentQuotaProtectedItem {
                        harness_id: harness_id.clone(),
                        resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                        path: wt_dir,
                        size_bytes,
                        active_pids: pids,
                        reason: GuardExclusionReason::ActiveAgentPid,
                        detail: "active process PID referencing workspace".to_string(),
                    });
                    continue;
                }
            }

            if rule.enforce_dirty_git_guard
                && let Some((reason, detail)) = inspect_worktree_git_guard(&wt_dir)
            {
                usage.protected_worktrees += 1;
                protected_items.push(AgentQuotaProtectedItem {
                    harness_id: harness_id.clone(),
                    resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                    path: wt_dir,
                    size_bytes,
                    active_pids: Vec::new(),
                    reason,
                    detail,
                });
                continue;
            }

            let mtime = latest_entry_mtime(&wt_dir).unwrap_or(SystemTime::UNIX_EPOCH);
            let age_hours = age_hours_from_system_time(now, mtime);
            usage.idle_clean_worktrees += 1;
            clean_idle.push(WorktreeCandidate {
                path: wt_dir,
                size_bytes,
                age_hours,
                mtime,
            });
        }

        if clean_idle.len() > rule.max_idle_worktrees {
            // Sort oldest-first so newest worktrees up to `max_idle_worktrees` are retained.
            clean_idle.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)));
            let excess = clean_idle.len() - rule.max_idle_worktrees;
            let mut candidate_paths = Vec::with_capacity(excess);
            let mut reclaimable_bytes = 0u64;

            for cand in clean_idle.into_iter().take(excess) {
                reclaimable_bytes = reclaimable_bytes.saturating_add(cand.size_bytes);
                candidate_paths.push(cand.path.clone());
                reclaim_candidates.push(AgentQuotaReclaimCandidate {
                    id: format!("quota:worktree:{harness_id}:{}", cand.path.display()),
                    harness_id: harness_id.clone(),
                    resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                    path: cand.path,
                    size_bytes: cand.size_bytes,
                    age_hours: cand.age_hours,
                    is_directory: true,
                    reason: format!(
                        "idle clean worktree exceeds max_idle_worktrees ({})",
                        rule.max_idle_worktrees
                    ),
                });
            }

            violations.push(AgentQuotaViolation {
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                observed_value: usage.idle_clean_worktrees as u64,
                limit_value: rule.max_idle_worktrees as u64,
                reclaimable_bytes,
                candidate_paths,
                summary: format!(
                    "{harness_id}: {} idle clean worktree(s) exceed budget of {}",
                    usage.idle_clean_worktrees, rule.max_idle_worktrees
                ),
            });
        }
    }
}

fn discover_worktree_dirs(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return out;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();

    for child in children {
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !is_real_dir(&child) {
            continue;
        }
        // Handle nested workspace containers (e.g. `conductor/workspaces/<repo>/<ws>` or `gt/crew/<name>`).
        let has_git_here = fs::symlink_metadata(child.join(".git")).is_ok();
        if !has_git_here && matches!(name, "crew" | "polecats")
            || !has_git_here && has_child_git_dirs(&child)
        {
            if let Ok(sub_entries) = fs::read_dir(&child) {
                let mut subs: Vec<PathBuf> = sub_entries.flatten().map(|e| e.path()).collect();
                subs.sort();
                for sub in subs {
                    if is_real_dir(&sub) {
                        out.push(sub);
                    }
                }
            }
        } else {
            out.push(child);
        }
    }
    out
}

fn has_child_git_dirs(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().take(32).any(|e| {
        let p = e.path();
        is_real_dir(&p) && fs::symlink_metadata(p.join(".git")).is_ok()
    })
}

fn inspect_worktree_git_guard(wt_dir: &Path) -> Option<(GuardExclusionReason, String)> {
    let dot_git = wt_dir.join(".git");
    let Ok(dot_git_meta) = fs::symlink_metadata(&dot_git) else {
        return None;
    };
    if dot_git_meta.file_type().is_symlink() {
        return Some((
            GuardExclusionReason::DirtyGitWorktree,
            "symlinked .git metadata protected".to_string(),
        ));
    }

    let git_admin_dir = resolve_git_admin_dir(wt_dir, &dot_git, &dot_git_meta);
    if let Some(ref admin) = git_admin_dir {
        if fs::symlink_metadata(admin.join("locked")).is_ok() {
            return Some((
                GuardExclusionReason::ActiveGitLock,
                "worktree is locked (`.git/worktrees/.../locked`)".to_string(),
            ));
        }
        for marker in [
            "index.lock",
            "gc.pid",
            "MERGE_HEAD",
            "REBASE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "BISECT_LOG",
        ] {
            if fs::symlink_metadata(admin.join(marker)).is_ok() {
                return Some((
                    GuardExclusionReason::ActiveGitLock,
                    format!("active git marker `{marker}` present"),
                ));
            }
        }
    }

    // Single read-only `git status --porcelain=v1 -b` call checks both dirty state and upstream
    // ahead count in one subprocess spawn instead of invoking `rev-list @{u}..HEAD` separately.
    let branch_line = match run_git_readonly(
        wt_dir,
        &["status", "--porcelain=v1", "-b", "--untracked-files=normal"],
    ) {
        Some(stdout) => {
            let mut branch_hdr: Option<&str> = None;
            for line in stdout.lines() {
                if let Some(hdr) = line.strip_prefix("## ") {
                    branch_hdr = Some(hdr);
                    continue;
                }
                if !line.trim().is_empty() {
                    return Some((
                        GuardExclusionReason::DirtyGitWorktree,
                        "uncommitted or untracked changes present".to_string(),
                    ));
                }
            }
            branch_hdr.map(str::to_string)
        }
        None => {
            // Fail closed on real or unreadable git repositories.
            return Some((
                GuardExclusionReason::DirtyGitWorktree,
                "unable to verify clean git status (failing closed)".to_string(),
            ));
        }
    };

    if let Some(ref hdr) = branch_line
        && hdr.contains("...")
        && !hdr.contains("[gone]")
    {
        if let Some(ahead_str) = hdr
            .split_once('[')
            .and_then(|(_, rest)| rest.split_once(']').map(|(inner, _)| inner))
            .and_then(|bracket| {
                bracket
                    .split(',')
                    .find_map(|tok| tok.trim().strip_prefix("ahead "))
            })
            && let Ok(ahead) = ahead_str.trim().parse::<u64>()
            && ahead > 0
        {
            return Some((
                GuardExclusionReason::UnpushedGitWorktree,
                format!("{ahead} unpushed commit(s) ahead of upstream"),
            ));
        }
        return None;
    }

    // No `@{u}` upstream configured: check against remote-tracking refs or main/master.
    if let Some(remotes_raw) =
        run_git_readonly(wt_dir, &["for-each-ref", "--count=1", "refs/remotes"])
        && !remotes_raw.trim().is_empty()
    {
        match run_git_readonly(
            wt_dir,
            &["rev-list", "--count", "HEAD", "--not", "--remotes"],
        ) {
            Some(cnt_raw) if cnt_raw.trim().parse::<u64>().ok() == Some(0) => return None,
            Some(cnt_raw) => {
                let cnt = cnt_raw.trim().parse::<u64>().unwrap_or(1);
                return Some((
                    GuardExclusionReason::UnpushedGitWorktree,
                    format!("{cnt} commit(s) not pushed to any remote"),
                ));
            }
            None => {
                return Some((
                    GuardExclusionReason::UnpushedGitWorktree,
                    "unable to verify remote push status".to_string(),
                ));
            }
        }
    }

    // Local-only repo (no remotes): verify HEAD is an ancestor of `main` or `master`.
    if let Some(head_sha) = run_git_readonly(wt_dir, &["rev-parse", "--verify", "HEAD"]) {
        let head = head_sha.trim();
        let mut merged_into_default = false;
        for target_ref in ["refs/heads/main", "refs/heads/master"] {
            if run_git_readonly(wt_dir, &["merge-base", "--is-ancestor", head, target_ref])
                .is_some()
            {
                merged_into_default = true;
                break;
            }
        }
        if !merged_into_default {
            return Some((
                GuardExclusionReason::UnpushedGitWorktree,
                "branch has commits not merged into main/master or pushed".to_string(),
            ));
        }
    } else {
        return Some((
            GuardExclusionReason::UnpushedGitWorktree,
            "unable to resolve git HEAD".to_string(),
        ));
    }

    None
}

fn resolve_git_admin_dir(
    wt_dir: &Path,
    dot_git: &Path,
    dot_git_meta: &fs::Metadata,
) -> Option<PathBuf> {
    if dot_git_meta.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    let raw = fs::read_to_string(dot_git).ok()?;
    let target = raw.trim().strip_prefix("gitdir:")?.trim();
    let p = PathBuf::from(target);
    let resolved = if p.is_absolute() { p } else { wt_dir.join(p) };
    Some(normalize_lexical_path(&resolved))
}

fn run_git_readonly(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = run_command_bounded_in_dir(
        "git",
        args,
        &[("GIT_OPTIONAL_LOCKS", "0")],
        Some(cwd),
        GIT_GUARD_TIMEOUT,
        GIT_GUARD_MAX_BYTES,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---------------------------------------------------------------------------
// 2. Transcripts
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FileQuotaEntry {
    path: PathBuf,
    size_bytes: u64,
    mtime: SystemTime,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_transcript_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    active_harnesses: &HashSet<String>,
    now: DateTime<Utc>,
    usages: &mut BTreeMap<String, HarnessQuotaUsage>,
    violations: &mut Vec<AgentQuotaViolation>,
    reclaim_candidates: &mut Vec<AgentQuotaReclaimCandidate>,
    protected_items: &mut Vec<AgentQuotaProtectedItem>,
) {
    let mut roots: Vec<(String, PathBuf)> = [
        ("claude", paths.home.join(".claude/projects")),
        ("codex", paths.home.join(".codex/sessions")),
        ("codex", paths.home.join(".codex/archived_sessions")),
        ("cursor", paths.home.join(".cursor/chats")),
        ("gemini", paths.home.join(".gemini/tmp")),
        ("copilot", paths.home.join(".copilot/session-state")),
        ("opencode", paths.home.join(".local/share/opencode/storage")),
    ]
    .into_iter()
    .map(|(h, p)| (h.to_string(), p))
    .collect();
    roots.extend(policy.extra_transcript_roots.iter().cloned());

    let mut files_by_harness: BTreeMap<String, Vec<FileQuotaEntry>> = BTreeMap::new();
    let mut seen_files = HashSet::new();

    for (harness_id, root) in roots {
        if !is_real_dir(&root) {
            continue;
        }
        let harness_key = harness_id.to_ascii_lowercase();
        let files = collect_regular_files_bounded(&root);
        for f in files {
            if seen_files.insert(f.path.clone()) {
                files_by_harness
                    .entry(harness_key.clone())
                    .or_default()
                    .push(f);
            }
        }
    }

    for (harness_id, files) in files_by_harness {
        let rule = policy.rule_for(&harness_id);
        let usage = usages
            .entry(harness_id.clone())
            .or_insert_with(|| HarnessQuotaUsage {
                harness_id: harness_id.clone(),
                ..Default::default()
            });

        let harness_running = active_harnesses.contains(&harness_id);
        let mut total_bytes = 0u64;
        let mut unprotected = Vec::new();
        let mut protected_bytes = 0u64;

        for f in files {
            total_bytes = total_bytes.saturating_add(f.size_bytes);
            if rule.enforce_active_pid_guard {
                let direct_pids = find_active_pids_for_path(processes, &f.path);
                let recent_while_running = harness_running
                    && now
                        .signed_duration_since(DateTime::<Utc>::from(f.mtime))
                        .num_seconds()
                        <= ACTIVE_TRANSCRIPT_GRACE_SECS;
                if !direct_pids.is_empty() || recent_while_running {
                    protected_bytes = protected_bytes.saturating_add(f.size_bytes);
                    protected_items.push(AgentQuotaProtectedItem {
                        harness_id: harness_id.clone(),
                        resource_kind: AgentQuotaResourceKind::Transcripts,
                        path: f.path,
                        size_bytes: f.size_bytes,
                        active_pids: direct_pids,
                        reason: GuardExclusionReason::ActiveAgentPid,
                        detail: "active agent session transcript".to_string(),
                    });
                    continue;
                }
            }
            unprotected.push(f);
        }

        usage.transcript_bytes = total_bytes;
        if total_bytes <= rule.max_transcript_bytes || unprotected.is_empty() {
            continue;
        }

        unprotected.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)));
        let excess_bytes = total_bytes.saturating_sub(rule.max_transcript_bytes);
        let mut planned_bytes = 0u64;
        let mut candidate_paths = Vec::new();

        for cand in unprotected {
            if planned_bytes >= excess_bytes {
                break;
            }
            planned_bytes = planned_bytes.saturating_add(cand.size_bytes);
            let age_hours = age_hours_from_system_time(now, cand.mtime);
            candidate_paths.push(cand.path.clone());
            reclaim_candidates.push(AgentQuotaReclaimCandidate {
                id: format!("quota:transcript:{harness_id}:{}", cand.path.display()),
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::Transcripts,
                path: cand.path,
                size_bytes: cand.size_bytes,
                age_hours,
                is_directory: false,
                reason: format!(
                    "oldest inactive transcript exceeding max_transcript_bytes ({} B)",
                    rule.max_transcript_bytes
                ),
            });
        }

        if !candidate_paths.is_empty() {
            violations.push(AgentQuotaViolation {
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::Transcripts,
                observed_value: total_bytes,
                limit_value: rule.max_transcript_bytes,
                reclaimable_bytes: planned_bytes,
                candidate_paths,
                summary: format!(
                    "{harness_id}: transcripts ({total_bytes} B) exceed budget ({} B; {protected_bytes} B active protected)",
                    rule.max_transcript_bytes
                ),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Flight Vault Checkpoints
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_flight_vault_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    now: DateTime<Utc>,
    usages: &mut BTreeMap<String, HarnessQuotaUsage>,
    violations: &mut Vec<AgentQuotaViolation>,
    reclaim_candidates: &mut Vec<AgentQuotaReclaimCandidate>,
    protected_items: &mut Vec<AgentQuotaProtectedItem>,
) {
    let mut vault_dirs = vec![paths.data_dir.join("flight_vault")];
    vault_dirs.extend(policy.extra_flight_vault_dirs.iter().cloned());

    let mut seen_sessions = HashSet::new();
    let mut sessions = Vec::new();

    for vault_dir in vault_dirs {
        if !is_real_dir(&vault_dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&vault_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !is_real_dir(&p) || !seen_sessions.insert(p.clone()) {
                continue;
            }
            let size_bytes = measure_path_bounded(&p);
            let mtime = latest_entry_mtime(&p).unwrap_or(SystemTime::UNIX_EPOCH);
            let active_pids = find_active_pids_for_flight_session(processes, &p);
            sessions.push((p, size_bytes, mtime, active_pids));
        }
    }

    if sessions.is_empty() {
        return;
    }

    let harness_id = "flight_vault".to_string();
    let rule = policy.rule_for(&harness_id);
    let total_bytes: u64 = sessions
        .iter()
        .fold(0u64, |acc, (_, sz, _, _)| acc.saturating_add(*sz));

    let usage = usages
        .entry(harness_id.clone())
        .or_insert_with(|| HarnessQuotaUsage {
            harness_id: harness_id.clone(),
            ..Default::default()
        });
    usage.flight_vault_bytes = total_bytes;

    let mut unprotected = Vec::new();
    for (p, sz, mtime, pids) in sessions {
        if rule.enforce_active_pid_guard && !pids.is_empty() {
            protected_items.push(AgentQuotaProtectedItem {
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::FlightVault,
                path: p,
                size_bytes: sz,
                active_pids: pids,
                reason: GuardExclusionReason::ActiveAgentPid,
                detail: "active flight_vault checkpoint session".to_string(),
            });
            continue;
        }
        unprotected.push((p, sz, mtime));
    }

    if total_bytes <= rule.max_flight_vault_bytes || unprotected.is_empty() {
        return;
    }

    unprotected.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
    let excess_bytes = total_bytes.saturating_sub(rule.max_flight_vault_bytes);
    let mut planned = 0u64;
    let mut candidate_paths = Vec::new();

    for (p, sz, mtime) in unprotected {
        if planned >= excess_bytes {
            break;
        }
        planned = planned.saturating_add(sz);
        let age_hours = age_hours_from_system_time(now, mtime);
        candidate_paths.push(p.clone());
        reclaim_candidates.push(AgentQuotaReclaimCandidate {
            id: format!("quota:flight_vault:{}", p.display()),
            harness_id: harness_id.clone(),
            resource_kind: AgentQuotaResourceKind::FlightVault,
            path: p,
            size_bytes: sz,
            age_hours,
            is_directory: true,
            reason: format!(
                "inactive flight_vault checkpoint exceeds max_flight_vault_bytes ({} B)",
                rule.max_flight_vault_bytes
            ),
        });
    }

    if !candidate_paths.is_empty() {
        violations.push(AgentQuotaViolation {
            harness_id,
            resource_kind: AgentQuotaResourceKind::FlightVault,
            observed_value: total_bytes,
            limit_value: rule.max_flight_vault_bytes,
            reclaimable_bytes: planned,
            candidate_paths,
            summary: format!(
                "flight_vault ({total_bytes} B) exceeds budget ({} B)",
                rule.max_flight_vault_bytes
            ),
        });
    }
}

fn find_active_pids_for_flight_session(processes: &[ProcessInfo], session_dir: &Path) -> Vec<u32> {
    let mut pids = find_active_pids_for_path(processes, session_dir);
    let meta_path = session_dir.join("session.json");
    if let Ok(raw) = fs::read_to_string(meta_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(pid_u64) = val.get("pid").and_then(|v| v.as_u64())
            && let Ok(pid) = u32::try_from(pid_u64)
            && processes.iter().any(|p| p.pid == pid)
        {
            pids.push(pid);
        }
        if let Some(cwd_str) = val.get("cwd").and_then(|v| v.as_str()) {
            pids.extend(find_active_pids_for_path(processes, Path::new(cwd_str)));
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

// ---------------------------------------------------------------------------
// 4. Stopped Sandboxes
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_sandbox_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    now: DateTime<Utc>,
    usages: &mut BTreeMap<String, HarnessQuotaUsage>,
    violations: &mut Vec<AgentQuotaViolation>,
    reclaim_candidates: &mut Vec<AgentQuotaReclaimCandidate>,
    protected_items: &mut Vec<AgentQuotaProtectedItem>,
) {
    let mut sandbox_roots: Vec<(String, PathBuf)> = vec![
        (
            "docker-sandbox".to_string(),
            paths.home.join(".docker/sandboxes/vms"),
        ),
        ("sbx".to_string(), paths.home.join(".sbx/vms")),
        (
            "apple-container".to_string(),
            paths
                .home
                .join("Library/Application Support/com.apple.container/containers"),
        ),
    ];
    sandbox_roots.extend(policy.extra_sandbox_dirs.iter().cloned());

    let mut seen_sbx = HashSet::new();
    for (harness_id, root) in sandbox_roots {
        if !is_real_dir(&root) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let rule = policy.rule_for(&harness_id);
        let usage = usages
            .entry(harness_id.clone())
            .or_insert_with(|| HarnessQuotaUsage {
                harness_id: harness_id.clone(),
                ..Default::default()
            });

        let mut max_observed_age_hours = 0u64;
        let mut reclaimable_bytes = 0u64;
        let mut candidate_paths = Vec::new();

        for entry in entries.flatten() {
            let p = entry.path();
            if !is_real_dir(&p) || !seen_sbx.insert(p.clone()) {
                continue;
            }
            let size_bytes = measure_path_bounded(&p);
            usage.sandbox_bytes = usage.sandbox_bytes.saturating_add(size_bytes);

            let active_pids = find_active_sandbox_pids(processes, &p);
            if rule.enforce_active_pid_guard && !active_pids.is_empty() {
                protected_items.push(AgentQuotaProtectedItem {
                    harness_id: harness_id.clone(),
                    resource_kind: AgentQuotaResourceKind::StoppedSandboxes,
                    path: p,
                    size_bytes,
                    active_pids,
                    reason: GuardExclusionReason::ActiveSandbox,
                    detail: "running sandbox instance protected".to_string(),
                });
                continue;
            }

            let mtime = latest_entry_mtime(&p).unwrap_or(SystemTime::UNIX_EPOCH);
            let age_hours = age_hours_from_system_time(now, mtime);
            max_observed_age_hours = max_observed_age_hours.max(age_hours);

            if age_hours > rule.max_stopped_sandbox_age_hours {
                reclaimable_bytes = reclaimable_bytes.saturating_add(size_bytes);
                candidate_paths.push(p.clone());
                reclaim_candidates.push(AgentQuotaReclaimCandidate {
                    id: format!("quota:sandbox:{harness_id}:{}", p.display()),
                    harness_id: harness_id.clone(),
                    resource_kind: AgentQuotaResourceKind::StoppedSandboxes,
                    path: p,
                    size_bytes,
                    age_hours,
                    is_directory: true,
                    reason: format!(
                        "stopped sandbox age ({age_hours}h) exceeds max_stopped_sandbox_age_hours ({}h)",
                        rule.max_stopped_sandbox_age_hours
                    ),
                });
            }
        }

        if !candidate_paths.is_empty() {
            violations.push(AgentQuotaViolation {
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::StoppedSandboxes,
                observed_value: max_observed_age_hours,
                limit_value: rule.max_stopped_sandbox_age_hours,
                reclaimable_bytes,
                candidate_paths,
                summary: format!(
                    "{harness_id}: stopped sandbox(es) older than {}h budget",
                    rule.max_stopped_sandbox_age_hours
                ),
            });
        }
    }
}

fn find_active_sandbox_pids(processes: &[ProcessInfo], sandbox_dir: &Path) -> Vec<u32> {
    let mut pids = find_active_pids_for_path(processes, sandbox_dir);
    for pid_name in ["sandbox.pid", "vm.pid", "pid"] {
        let pid_file = sandbox_dir.join(pid_name);
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
            && processes.iter().any(|p| p.pid == pid)
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

// ---------------------------------------------------------------------------
// 5. Auxiliary Agent Caches
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_cache_quotas(
    paths: &StandardPaths,
    policy: &AgentQuotaPolicy,
    processes: &[ProcessInfo],
    now: DateTime<Utc>,
    usages: &mut BTreeMap<String, HarnessQuotaUsage>,
    violations: &mut Vec<AgentQuotaViolation>,
    reclaim_candidates: &mut Vec<AgentQuotaReclaimCandidate>,
    protected_items: &mut Vec<AgentQuotaProtectedItem>,
) {
    let mut roots: Vec<(String, PathBuf)> = [
        ("codex", paths.home.join(".codex/log")),
        ("codex", paths.home.join(".codex/tmp")),
        ("claude", paths.home.join(".claude/debug")),
        ("opencode", paths.home.join(".cache/opencode")),
        (
            "antigravity",
            paths.home.join(".gemini/antigravity/browser_recordings"),
        ),
    ]
    .into_iter()
    .map(|(h, p)| (h.to_string(), p))
    .collect();
    roots.extend(policy.extra_cache_roots.iter().cloned());

    let mut files_by_harness: BTreeMap<String, Vec<FileQuotaEntry>> = BTreeMap::new();
    let mut seen_files = HashSet::new();

    for (harness_id, root) in roots {
        if !is_real_dir(&root) {
            continue;
        }
        let key = harness_id.to_ascii_lowercase();
        for f in collect_regular_files_bounded(&root) {
            if seen_files.insert(f.path.clone()) {
                files_by_harness.entry(key.clone()).or_default().push(f);
            }
        }
    }

    for (harness_id, files) in files_by_harness {
        let rule = policy.rule_for(&harness_id);
        let usage = usages
            .entry(harness_id.clone())
            .or_insert_with(|| HarnessQuotaUsage {
                harness_id: harness_id.clone(),
                ..Default::default()
            });

        let mut total_bytes = 0u64;
        let mut unprotected = Vec::new();
        for f in files {
            total_bytes = total_bytes.saturating_add(f.size_bytes);
            if rule.enforce_active_pid_guard {
                let pids = find_active_pids_for_path(processes, &f.path);
                if !pids.is_empty() {
                    protected_items.push(AgentQuotaProtectedItem {
                        harness_id: harness_id.clone(),
                        resource_kind: AgentQuotaResourceKind::AgentCaches,
                        path: f.path,
                        size_bytes: f.size_bytes,
                        active_pids: pids,
                        reason: GuardExclusionReason::ActiveAgentPid,
                        detail: "active process PID referencing cache file".to_string(),
                    });
                    continue;
                }
            }
            unprotected.push(f);
        }

        usage.cache_bytes = total_bytes;
        if total_bytes <= rule.max_cache_bytes || unprotected.is_empty() {
            continue;
        }

        unprotected.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path)));
        let excess = total_bytes.saturating_sub(rule.max_cache_bytes);
        let mut planned = 0u64;
        let mut candidate_paths = Vec::new();

        for cand in unprotected {
            if planned >= excess {
                break;
            }
            planned = planned.saturating_add(cand.size_bytes);
            let age_hours = age_hours_from_system_time(now, cand.mtime);
            candidate_paths.push(cand.path.clone());
            reclaim_candidates.push(AgentQuotaReclaimCandidate {
                id: format!("quota:cache:{harness_id}:{}", cand.path.display()),
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::AgentCaches,
                path: cand.path,
                size_bytes: cand.size_bytes,
                age_hours,
                is_directory: false,
                reason: format!(
                    "agent cache file exceeds max_cache_bytes ({} B)",
                    rule.max_cache_bytes
                ),
            });
        }

        if !candidate_paths.is_empty() {
            violations.push(AgentQuotaViolation {
                harness_id: harness_id.clone(),
                resource_kind: AgentQuotaResourceKind::AgentCaches,
                observed_value: total_bytes,
                limit_value: rule.max_cache_bytes,
                reclaimable_bytes: planned,
                candidate_paths,
                summary: format!(
                    "{harness_id}: cache ({total_bytes} B) exceeds budget ({} B)",
                    rule.max_cache_bytes
                ),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Read-Only Filesystem & Process Guard Helpers
// ---------------------------------------------------------------------------

fn find_active_pids_for_path(processes: &[ProcessInfo], target_path: &Path) -> Vec<u32> {
    if target_path.as_os_str().is_empty() {
        return Vec::new();
    }
    let lex_target = normalize_lexical_path(target_path);
    let canon_target = fs::canonicalize(target_path).ok();

    let matches_target = |cand: &Path| -> bool {
        let cand_lex = normalize_lexical_path(cand);
        if cand_lex == lex_target || cand_lex.starts_with(&lex_target) {
            return true;
        }
        if let Some(ref ct) = canon_target {
            if cand == ct || cand.starts_with(ct) {
                return true;
            }
            if let Ok(cc) = fs::canonicalize(cand) {
                return cc == *ct || cc.starts_with(ct);
            }
        }
        false
    };

    let mut pids = Vec::new();
    for p in processes {
        let cwd_hit = p.cwd.as_deref().is_some_and(matches_target);
        let exe_hit = p.exe.as_deref().is_some_and(matches_target);
        let cmd_hit = p
            .cmd
            .iter()
            .any(|arg| !arg.is_empty() && matches_target(Path::new(arg)));
        if cwd_hit || exe_hit || cmd_hit {
            pids.push(p.pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn is_current_process_cwd_under(root: &Path) -> bool {
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let cwd_norm = fs::canonicalize(&cwd).unwrap_or_else(|_| normalize_lexical_path(&cwd));
    let root_norm = fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical_path(root));
    cwd_norm.starts_with(&root_norm)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn measure_path_bounded(root: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH || visited >= MAX_WALK_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                break;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                total = total.saturating_add(m.len());
            } else if m.is_dir() && depth < MAX_WALK_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }
    total
}

fn collect_regular_files_bounded(root: &Path) -> Vec<FileQuotaEntry> {
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH || visited >= MAX_WALK_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                break;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                let mtime = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                out.push(FileQuotaEntry {
                    path: p,
                    size_bytes: m.len(),
                    mtime,
                });
            } else if m.is_dir() && depth < MAX_WALK_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }
    out
}

fn latest_entry_mtime(root: &Path) -> Option<SystemTime> {
    let root_meta = fs::symlink_metadata(root).ok()?;
    if root_meta.file_type().is_symlink() {
        return None;
    }
    if !root_meta.is_dir() {
        return root_meta.modified().ok();
    }
    let mut latest_file: Option<SystemTime> = None;
    let mut latest_dir = root_meta.modified().ok();
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 || visited > 2048 {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > 2048 {
                break;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                if let Ok(mt) = m.modified() {
                    latest_dir = Some(latest_dir.map_or(mt, |prev| prev.max(mt)));
                }
                if depth < 4 {
                    stack.push((p, depth + 1));
                }
            } else if let Ok(mt) = m.modified() {
                latest_file = Some(latest_file.map_or(mt, |prev| prev.max(mt)));
            }
        }
    }
    latest_file.or(latest_dir)
}

fn age_hours_from_system_time(now: DateTime<Utc>, ts: SystemTime) -> u64 {
    let dt = DateTime::<Utc>::from(ts);
    let secs = now.signed_duration_since(dt).num_seconds().max(0);
    (secs as u64) / 3600
}
