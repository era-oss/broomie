use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use broomie_platform::process::compute_protected_ancestors;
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

                let subtree_pids = if let Some(node) = node_map.get(&pid) {
                    collect_node_postorder(node)
                } else {
                    vec![pid]
                };

                let mut has_protected_descendant = false;
                for target in &subtree_pids {
                    let target_critical = live_procs
                        .get(target)
                        .is_some_and(is_critical_session_process);
                    if protected.contains(target) || target_critical {
                        report.skipped_protected_pids.push(*target);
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
                        report.skipped_protected_pids.push(pid);
                        continue;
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
            if let Ok(procs) = inspector.list_processes() {
                match procs.into_iter().find(|p| p.pid == pid) {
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
        let procs = match inspector.list_processes() {
            Ok(p) => p,
            Err(err) => {
                report.failed.push((
                    pid,
                    format!("failed to re-verify process identity before SIGKILL: {err}"),
                ));
                return;
            }
        };
        match procs.into_iter().find(|p| p.pid == pid) {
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
        if n.ppid.is_some() && live_proc.ppid != n.ppid {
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
        Some(expected) if expected > 0 && current_start > 0 => expected != current_start,
        _ => false,
    }
}

fn is_critical_session_process(proc: &ProcessInfo) -> bool {
    let lower = proc.name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        base,
        "systemd"
            | "init"
            | "launchd"
            | "dbus-daemon"
            | "dbus-broker"
            | "hyprland"
            | "sway"
            | "gnome-shell"
            | "gnome-session"
            | "gnome-session-binary"
            | "kwin_wayland"
            | "kwin_x11"
            | "plasmashell"
            | "wayfire"
            | "river"
            | "niri"
            | "i3"
            | "xfwm4"
            | "tmux"
            | "tmux: server"
            | "screen"
            | "sshd"
            | "login"
            | "bash"
            | "zsh"
            | "fish"
            | "sh"
            | "dash"
            | "nu"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "kitty"
            | "alacritty"
            | "foot"
            | "ghostty"
            | "wezterm-gui"
            | "konsole"
            | "gnome-terminal-server"
            | "explorer"
            | "winlogon"
            | "csrss"
            | "services"
            | "svchost"
            | "windowserver"
            | "loginwindow"
    )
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

fn collect_orphan_pids(nodes: &[AgentNode], out: &mut Vec<u32>) {
    for node in nodes {
        collect_orphan_pids(&node.children, out);
        if node.state == AgentState::OrphanedHelper {
            out.push(node.pid);
        }
    }
}
