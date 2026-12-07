use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use broomie_platform::process::{compute_protected_ancestors, is_critical_session_process};
use broomie_platform::{ProcessInfo, ProcessInspector, ProcessSignaler, ProcessStatus, SignalKind};
use serde::{Deserialize, Serialize};

use crate::agents::classifier::AgentState;
use crate::agents::tree::{AgentNode, AgentTreeSnapshot};
use crate::error::MonitorError;

/// User-initiated or automated action to reap misbehaving coding agent processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReapAction {
    /// Sends `SIGTERM`, waits up to `grace_period`, then sends `SIGKILL` if still alive.
    GracefulKill {
        /// Target PID to terminate.
        pid: u32,
    },
    /// Forcefully terminates the target PID and its entire descendant subtree.
    ForceTreeKill {
        /// Subtree root PID to terminate.
        pid: u32,
    },
    /// Reaps a `TrueZombie` (`Z`) process by sending `SIGCHLD` to its parent first,
    /// and optionally terminating the parent if `force_parent_kill` is set.
    ReapZombieParent {
        /// The zombie child PID (never signaled directly with `SIGKILL`).
        zombie_pid: u32,
        /// The parent PID responsible for reaping `zombie_pid`.
        parent_pid: u32,
        /// Whether to terminate the parent if `SIGCHLD` does not clear the zombie.
        force_parent_kill: bool,
    },
    /// Reaps all [`AgentState::OrphanedHelper`] nodes in the snapshot.
    ReapAllOrphans {
        /// If `true`, skips graceful `SIGTERM` and immediately kills orphan subtrees.
        force: bool,
    },
}

/// Summary report returned after executing or dry-running a [`ReapAction`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReapReport {
    /// Whether execution was simulated without sending any OS signals.
    pub dry_run: bool,
    /// PIDs targeted for signaling.
    pub attempted_pids: Vec<u32>,
    /// PIDs successfully signaled/reaped.
    pub reaped_pids: Vec<u32>,
    /// Protected PIDs (`0`, `1`, self, shell, terminal) that were safely skipped.
    pub skipped_protected_pids: Vec<u32>,
    /// Per-PID failures with error descriptions.
    pub failed: Vec<(u32, String)>,
}

/// Safe coding-agent process reaper enforcing self-protection and zombie semantics.
#[derive(Debug, Clone)]
pub struct AgentReaper {
    grace_period: Duration,
}

impl Default for AgentReaper {
    fn default() -> Self {
        Self::new(Duration::from_secs(2))
    }
}

impl AgentReaper {
    /// Creates an [`AgentReaper`] with the specified `SIGTERM` -> `SIGKILL` grace period.
    pub fn new(grace_period: Duration) -> Self {
        Self { grace_period }
    }

    /// Executes `action` against `snapshot` using `inspector` and `signaler`.
    ///
    /// When `dry_run` is `true`, populates `attempted_pids` and `skipped_protected_pids`
    /// without invoking `signaler`.
    pub fn execute(
        &self,
        action: &ReapAction,
        snapshot: &AgentTreeSnapshot,
        inspector: &dyn ProcessInspector,
        signaler: &dyn ProcessSignaler,
        dry_run: bool,
    ) -> Result<ReapReport, MonitorError> {
        let initial_procs = inspector.list_processes()?;
        let mut protected = compute_protected_set(inspector, &initial_procs);

        let node_map = flatten_nodes(&snapshot.roots);
        let live_procs: HashMap<u32, ProcessInfo> =
            initial_procs.into_iter().map(|p| (p.pid, p)).collect();
        let mut report = ReapReport {
            dry_run,
            ..Default::default()
        };

        match *action {
            ReapAction::GracefulKill { pid } => {
                let is_critical = live_procs
                    .get(&pid)
                    .is_some_and(is_critical_session_process);
                if protected.contains(&pid) || is_critical {
                    report.skipped_protected_pids.push(pid);
                    return Ok(report);
                }
                if let Some(node) = node_map.get(&pid)
                    && node.state == AgentState::TrueZombie
                {
                    report.attempted_pids.push(pid);
                    report.failed.push((
                        pid,
                        "TrueZombie process cannot be killed directly; signal parent with ReapZombieParent".to_string(),
                    ));
                    return Ok(report);
                }

                report.attempted_pids.push(pid);
                if dry_run {
                    return Ok(report);
                }
                let Some(live_proc) =
                    verify_process_identity(node_map.get(&pid).copied(), live_procs.get(&pid))
                else {
                    report.failed.push((
                        pid,
                        "process exited or PID was reused before signal delivery".to_string(),
                    ));
                    return Ok(report);
                };
                if is_critical_session_process(live_proc) {
                    report.skipped_protected_pids.push(pid);
                    return Ok(report);
                }
                let expected = Some((live_proc.name.clone(), live_proc.start_time_secs));
                self.graceful_terminate_pid(pid, expected, inspector, signaler, &mut report);
            }

            ReapAction::ForceTreeKill { pid } => {
                let is_critical = live_procs
                    .get(&pid)
                    .is_some_and(is_critical_session_process);
                if protected.contains(&pid) || is_critical {
                    report.skipped_protected_pids.push(pid);
                    return Ok(report);
                }
                if let Some(node) = node_map.get(&pid)
                    && node.state == AgentState::TrueZombie
                {
                    report.attempted_pids.push(pid);
                    report.failed.push((
                        pid,
                        "TrueZombie process cannot be force-killed directly; use ReapZombieParent"
                            .to_string(),
                    ));
                    return Ok(report);
                }

                let subtree_pids = collect_merged_subtree_postorder(pid, &node_map, &live_procs);
                let mut has_protected_descendant = false;
                for target in &subtree_pids {
                    let target_critical = live_procs
                        .get(target)
                        .is_some_and(is_critical_session_process);
                    if protected.contains(target) || target_critical {
                        if !report.skipped_protected_pids.contains(target) {
                            report.skipped_protected_pids.push(*target);
                        }
                        has_protected_descendant = true;
                    } else if let Some(node) = node_map.get(target)
                        && node.state == AgentState::TrueZombie
                    {
                        // Never send SIGKILL to a zombie PID itself.
                        continue;
                    } else {
                        report.attempted_pids.push(*target);
                    }
                }

                if dry_run {
                    return Ok(report);
                }

                if has_protected_descendant {
                    report.failed.push((
                        pid,
                        "subtree contains a protected or critical session process".to_string(),
                    ));
                    return Ok(report);
                }

                let Some(live_proc) =
                    verify_process_identity(node_map.get(&pid).copied(), live_procs.get(&pid))
                else {
                    report.failed.push((
                        pid,
                        "process exited or PID was reused before signal delivery".to_string(),
                    ));
                    return Ok(report);
                };
                if is_critical_session_process(live_proc) {
                    report.skipped_protected_pids.push(pid);
                    return Ok(report);
                }

                match signaler.terminate_tree(pid, true) {
                    Ok(killed) => {
                        for k in killed {
                            if !report.reaped_pids.contains(&k) {
                                report.reaped_pids.push(k);
                            }
                        }
                    }
                    Err(err) => {
                        report.failed.push((pid, err.to_string()));
                    }
                }
            }

            ReapAction::ReapZombieParent {
                zombie_pid,
                parent_pid,
                force_parent_kill,
            } => {
                if parent_pid <= 1 || protected.contains(&parent_pid) {
                    report.skipped_protected_pids.push(parent_pid);
                    return Ok(report);
                }

                let parent_is_critical = live_procs
                    .get(&parent_pid)
                    .is_some_and(is_critical_session_process);
                if force_parent_kill && parent_is_critical {
                    // Send SIGCHLD first if allowed, but never kill a critical session parent.
                    report.skipped_protected_pids.push(parent_pid);
                    if !dry_run
                        && verify_process_identity(
                            node_map.get(&parent_pid).copied(),
                            live_procs.get(&parent_pid),
                        )
                        .is_some()
                        && let Err(err) = signaler.send_signal(parent_pid, SignalKind::SigChld)
                    {
                        tracing::debug!(
                            pid = parent_pid,
                            %err,
                            "SIGCHLD to protected zombie parent returned error"
                        );
                    }
                    return Ok(report);
                }

                report.attempted_pids.push(parent_pid);
                if dry_run {
                    return Ok(report);
                }

                let Some(parent_live) = verify_process_identity(
                    node_map.get(&parent_pid).copied(),
                    live_procs.get(&parent_pid),
                ) else {
                    report.failed.push((
                        parent_pid,
                        "parent process exited or PID was reused before signal delivery"
                            .to_string(),
                    ));
                    return Ok(report);
                };
                let Some(zombie_live) = verify_process_identity(
                    node_map.get(&zombie_pid).copied(),
                    live_procs.get(&zombie_pid),
                ) else {
                    report.failed.push((
                        zombie_pid,
                        "zombie process exited or PID was reused before signal delivery"
                            .to_string(),
                    ));
                    return Ok(report);
                };
                if zombie_live.status != ProcessStatus::Zombie
                    || zombie_live.ppid != Some(parent_pid)
                {
                    report.failed.push((
                        zombie_pid,
                        "target is not a zombie child of parent_pid".to_string(),
                    ));
                    return Ok(report);
                }
                let parent_expected = (parent_live.name.clone(), parent_live.start_time_secs);
                let zombie_expected = (zombie_live.name.clone(), zombie_live.start_time_secs);

                // Step 1: Notify parent with SIGCHLD so well-behaved parents can waitpid().
                if let Err(err) = signaler.send_signal(parent_pid, SignalKind::SigChld) {
                    report.failed.push((parent_pid, err.to_string()));
                    return Ok(report);
                }

                if !force_parent_kill {
                    report.reaped_pids.push(parent_pid);
                    return Ok(report);
                }

                // Step 2: Check briefly if zombie cleared after SIGCHLD; if still present as a
                // zombie child of parent_pid, re-verify parent identity and terminate parent.
                let brief_wait = self.grace_period.min(Duration::from_millis(50));
                if !brief_wait.is_zero() {
                    std::thread::sleep(brief_wait);
                }

                let fresh_list = inspector.list_processes()?;
                let fresh_protected = compute_protected_set(inspector, &fresh_list);
                let fresh_procs: HashMap<u32, ProcessInfo> =
                    fresh_list.into_iter().map(|p| (p.pid, p)).collect();

                let zombie_still_present = fresh_procs.get(&zombie_pid).is_some_and(|z| {
                    z.status == ProcessStatus::Zombie
                        && z.ppid == Some(parent_pid)
                        && matches_expected_identity(
                            Some((&zombie_expected.0, zombie_expected.1)),
                            z,
                        )
                });

                if !zombie_still_present {
                    report.reaped_pids.push(parent_pid);
                    return Ok(report);
                }

                if fresh_protected.contains(&parent_pid) {
                    report.skipped_protected_pids.push(parent_pid);
                    return Ok(report);
                }

                let Some(fresh_parent) = fresh_procs.get(&parent_pid) else {
                    report.reaped_pids.push(parent_pid);
                    return Ok(report);
                };
                if !matches_expected_identity(
                    Some((&parent_expected.0, parent_expected.1)),
                    fresh_parent,
                ) {
                    report.failed.push((
                        parent_pid,
                        "parent PID was reused before escalation".to_string(),
                    ));
                    return Ok(report);
                }
                if is_critical_session_process(fresh_parent) {
                    report.skipped_protected_pids.push(parent_pid);
                    return Ok(report);
                }

                self.graceful_terminate_pid(
                    parent_pid,
                    Some(parent_expected),
                    inspector,
                    signaler,
                    &mut report,
                );
            }

            ReapAction::ReapAllOrphans { force } => {
                let mut orphan_pids = Vec::new();
                collect_orphan_pids(&snapshot.roots, &mut orphan_pids);

                let mut seen = HashSet::new();
                let mut current_procs = live_procs;
                let mut need_refresh = false;
                for pid in orphan_pids {
                    if !seen.insert(pid) {
                        continue;
                    }
                    if !dry_run && need_refresh {
                        let fresh_list = inspector.list_processes()?;
                        protected = compute_protected_set(inspector, &fresh_list);
                        current_procs = fresh_list.into_iter().map(|p| (p.pid, p)).collect();
                    }
                    let is_critical = current_procs
                        .get(&pid)
                        .is_some_and(is_critical_session_process);
                    if protected.contains(&pid) || is_critical {
                        if !report.skipped_protected_pids.contains(&pid) {
                            report.skipped_protected_pids.push(pid);
                        }
                        continue;
                    }
                    if force {
                        let subtree_pids =
                            collect_merged_subtree_postorder(pid, &node_map, &current_procs);
                        let protected_descendants =
                            find_protected_descendants(&subtree_pids, &protected, &current_procs);
                        if !protected_descendants.is_empty() {
                            for p in protected_descendants {
                                if !report.skipped_protected_pids.contains(&p) {
                                    report.skipped_protected_pids.push(p);
                                }
                            }
                            if !dry_run {
                                report.failed.push((
                                    pid,
                                    "subtree contains a protected or critical session process"
                                        .to_string(),
                                ));
                            }
                            continue;
                        }
                    }
                    report.attempted_pids.push(pid);
                    if dry_run {
                        continue;
                    }

                    let Some(live_proc) = verify_process_identity(
                        node_map.get(&pid).copied(),
                        current_procs.get(&pid),
                    ) else {
                        report.failed.push((
                            pid,
                            "process exited or PID was reused before signal delivery".to_string(),
                        ));
                        continue;
                    };
                    if is_critical_session_process(live_proc) {
                        report.skipped_protected_pids.push(pid);
                        continue;
                    }
                    let expected = (live_proc.name.clone(), live_proc.start_time_secs);
                    need_refresh = true;

                    if force {
                        match signaler.terminate_tree(pid, true) {
                            Ok(killed) => {
                                for k in killed {
                                    if !report.reaped_pids.contains(&k) {
                                        report.reaped_pids.push(k);
                                    }
                                }
                            }
                            Err(err) => report.failed.push((pid, err.to_string())),
                        }
                    } else {
                        self.graceful_terminate_pid(
                            pid,
                            Some(expected),
                            inspector,
                            signaler,
                            &mut report,
                        );
                    }
                }
            }
        }

        Ok(report)
    }

    fn graceful_terminate_pid(
        &self,
        pid: u32,
        expected_identity: Option<(String, u64)>,
        inspector: &dyn ProcessInspector,
        signaler: &dyn ProcessSignaler,
        report: &mut ReapReport,
    ) {
        let expected_ref = expected_identity
            .as_ref()
            .map(|(name, start)| (name.as_str(), *start));

        if let Err(err) = signaler.send_signal(pid, SignalKind::SigTerm) {
            report.failed.push((pid, err.to_string()));
            return;
        }

        if !inspector.is_process_alive(pid) {
            report.reaped_pids.push(pid);
            return;
        }

        let deadline = Instant::now() + self.grace_period;
        let poll_step = Duration::from_millis(25);
        while Instant::now() < deadline {
            if !inspector.is_process_alive(pid) {
                report.reaped_pids.push(pid);
                return;
            }
            if let Ok(maybe_proc) = inspector.inspect_process_light(pid) {
                match maybe_proc {
                    None => {
                        report.reaped_pids.push(pid);
                        return;
                    }
                    Some(p) if p.status == ProcessStatus::Zombie => {
                        report.reaped_pids.push(pid);
                        return;
                    }
                    Some(p) if !matches_expected_identity(expected_ref, &p) => {
                        report.reaped_pids.push(pid);
                        return;
                    }
                    Some(p) if is_critical_session_process(&p) => {
                        report.skipped_protected_pids.push(pid);
                        return;
                    }
                    Some(_) => {}
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(poll_step));
        }

        if !inspector.is_process_alive(pid) {
            report.reaped_pids.push(pid);
            return;
        }

        // Re-verify process identity and zombie state right before escalating to SIGKILL
        // so a recycled PID or newly-exited zombie is never killed/stalled. Fail closed on error.
        let maybe_proc = match inspector.inspect_process_light(pid) {
            Ok(p) => p,
            Err(err) => {
                report.failed.push((
                    pid,
                    format!("failed to re-verify process identity before SIGKILL: {err}"),
                ));
                return;
            }
        };
        match maybe_proc {
            None => {
                report.reaped_pids.push(pid);
                return;
            }
            Some(p) if p.status == ProcessStatus::Zombie => {
                report.reaped_pids.push(pid);
                return;
            }
            Some(p) if !matches_expected_identity(expected_ref, &p) => {
                report.reaped_pids.push(pid);
                return;
            }
            Some(p) if is_critical_session_process(&p) => {
                report.skipped_protected_pids.push(pid);
                return;
            }
            Some(_) => {}
        }

        match signaler.send_signal(pid, SignalKind::SigKill) {
            Ok(()) => report.reaped_pids.push(pid),
            Err(err) => report.failed.push((pid, err.to_string())),
        }
    }
}

fn compute_protected_set(inspector: &dyn ProcessInspector, procs: &[ProcessInfo]) -> HashSet<u32> {
    let self_pid = inspector.current_pid();
    let mut protected: HashSet<u32> = inspector.protected_ancestor_pids().into_iter().collect();
    protected.extend(compute_protected_ancestors(self_pid, procs));
    protected.insert(0);
    protected.insert(1);
    protected.insert(self_pid);
    protected
}

fn verify_process_identity<'a>(
    node: Option<&AgentNode>,
    live: Option<&'a ProcessInfo>,
) -> Option<&'a ProcessInfo> {
    let live_proc = live?;
    if let Some(n) = node {
        if !n.name.is_empty() && !live_proc.name.eq_ignore_ascii_case(&n.name) {
            return None;
        }
        if is_pid_reused(Some(n.start_time_secs), live_proc.start_time_secs) {
            return None;
        }
    }
    Some(live_proc)
}

fn matches_expected_identity(expected: Option<(&str, u64)>, live: &ProcessInfo) -> bool {
    let Some((expected_name, expected_start)) = expected else {
        return true;
    };
    if !expected_name.is_empty() && !live.name.eq_ignore_ascii_case(expected_name) {
        return false;
    }
    !is_pid_reused(Some(expected_start), live.start_time_secs)
}

fn is_pid_reused(expected_start: Option<u64>, current_start: u64) -> bool {
    match expected_start {
        Some(expected) if expected > 0 && current_start > 0 => expected.abs_diff(current_start) > 1,
        _ => false,
    }
}

fn flatten_nodes(roots: &[AgentNode]) -> HashMap<u32, &AgentNode> {
    let mut map = HashMap::new();
    let mut stack: Vec<&AgentNode> = roots.iter().collect();
    while let Some(node) = stack.pop() {
        map.insert(node.pid, node);
        for child in &node.children {
            stack.push(child);
        }
    }
    map
}

fn collect_node_postorder(root: &AgentNode) -> Vec<u32> {
    let mut out = Vec::new();
    for child in &root.children {
        out.extend(collect_node_postorder(child));
    }
    out.push(root.pid);
    out
}

fn collect_live_descendants_postorder(
    root_pid: u32,
    live_procs: &HashMap<u32, ProcessInfo>,
) -> Vec<u32> {
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    for proc_info in live_procs.values() {
        if let Some(ppid) = proc_info.ppid
            && ppid != proc_info.pid
        {
            children_by_ppid
                .entry(ppid)
                .or_default()
                .push(proc_info.pid);
        }
    }
    for children in children_by_ppid.values_mut() {
        children.sort_unstable();
    }

    fn dfs(
        pid: u32,
        children_by_ppid: &HashMap<u32, Vec<u32>>,
        visited: &mut HashSet<u32>,
        out: &mut Vec<u32>,
    ) {
        if !visited.insert(pid) {
            return;
        }
        if let Some(children) = children_by_ppid.get(&pid) {
            for &child in children {
                dfs(child, children_by_ppid, visited, out);
            }
        }
        out.push(pid);
    }

    let mut visited = HashSet::new();
    let mut out = Vec::new();
    dfs(root_pid, &children_by_ppid, &mut visited, &mut out);
    out
}

fn collect_merged_subtree_postorder(
    root_pid: u32,
    node_map: &HashMap<u32, &AgentNode>,
    live_procs: &HashMap<u32, ProcessInfo>,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(node) = node_map.get(&root_pid) {
        for p in collect_node_postorder(node) {
            if p != root_pid && seen.insert(p) {
                out.push(p);
            }
        }
    }
    for p in collect_live_descendants_postorder(root_pid, live_procs) {
        if p != root_pid && seen.insert(p) {
            out.push(p);
        }
    }
    out.push(root_pid);
    out
}

fn find_protected_descendants(
    subtree_pids: &[u32],
    protected: &HashSet<u32>,
    live_procs: &HashMap<u32, ProcessInfo>,
) -> Vec<u32> {
    subtree_pids
        .iter()
        .copied()
        .filter(|target| {
            protected.contains(target)
                || live_procs
                    .get(target)
                    .is_some_and(is_critical_session_process)
        })
        .collect()
}

fn collect_orphan_pids(nodes: &[AgentNode], out: &mut Vec<u32>) {
    for node in nodes {
        collect_orphan_pids(&node.children, out);
        if node.state == AgentState::OrphanedHelper {
            out.push(node.pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use broomie_platform::{PlatformError, ProcessStatus};
    use chrono::Utc;

    struct TestBackend {
        procs: Vec<ProcessInfo>,
        self_pid: u32,
        trees_killed: Mutex<Vec<u32>>,
    }

    impl ProcessInspector for TestBackend {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            Ok(self.procs.clone())
        }
        fn is_process_alive(&self, pid: u32) -> bool {
            self.procs.iter().any(|p| p.pid == pid)
        }
        fn current_pid(&self) -> u32 {
            self.self_pid
        }
        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![0, 1, self.self_pid]
        }
    }

    impl ProcessSignaler for TestBackend {
        fn send_signal(&self, _pid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }
        fn send_signal_pgid(&self, _pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }
        fn terminate_tree(&self, root_pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
            if let Ok(mut guard) = self.trees_killed.lock() {
                guard.push(root_pid);
            }
            Ok(vec![root_pid])
        }
    }

    fn proc_entry(pid: u32, ppid: Option<u32>, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            pgid: Some(pid),
            name: name.into(),
            cmd: vec![name.into()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn mon06_force_tree_kill_and_reap_all_orphans_block_protected_live_descendants() {
        let procs = vec![
            proc_entry(1, None, "systemd"),
            proc_entry(300, Some(1), "broomie"),
            proc_entry(500, Some(1), "orphan-helper"),
            // Newly spawned protected/critical descendant NOT present in stale snapshot.
            proc_entry(501, Some(500), "zsh"),
        ];
        let backend = TestBackend {
            procs,
            self_pid: 300,
            trees_killed: Mutex::new(Vec::new()),
        };
        let snapshot = AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![AgentNode {
                pid: 500,
                ppid: Some(1),
                pgid: Some(500),
                harness_id: String::new(),
                name: "orphan-helper".into(),
                role: crate::agents::AgentRole::Helper,
                state: AgentState::OrphanedHelper,
                reason: "orphaned".into(),
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.0,
                memory_bytes: 1024,
                age_secs: 300,
                start_time_secs: 100,
                children: Vec::new(),
            }],
            total_agents: 1,
            active_count: 0,
            zombie_count: 0,
            orphan_count: 1,
            runaway_count: 0,
            duplicate_mcp_alerts: Vec::new(),
        };

        let reaper = AgentReaper::new(std::time::Duration::from_millis(1));
        let force_tree = reaper
            .execute(
                &ReapAction::ForceTreeKill { pid: 500 },
                &snapshot,
                &backend,
                &backend,
                false,
            )
            .unwrap_or_default();
        assert!(force_tree.skipped_protected_pids.contains(&501));
        assert!(!force_tree.failed.is_empty());

        let reap_all = reaper
            .execute(
                &ReapAction::ReapAllOrphans { force: true },
                &snapshot,
                &backend,
                &backend,
                false,
            )
            .unwrap_or_default();
        assert!(reap_all.skipped_protected_pids.contains(&501));
        assert!(reap_all.reaped_pids.is_empty());
        assert!(
            backend.trees_killed.lock().is_ok_and(|v| v.is_empty()),
            "terminate_tree must NOT run when live subtree has protected descendant"
        );
    }
}
