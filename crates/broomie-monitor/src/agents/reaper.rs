use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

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
        let mut protected: HashSet<u32> = inspector.protected_ancestor_pids().into_iter().collect();
        protected.insert(0);
        protected.insert(1);
        protected.insert(inspector.current_pid());

        let node_map = flatten_nodes(&snapshot.roots);
        let live_procs: HashMap<u32, ProcessInfo> = inspector
            .list_processes()
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.pid, p))
            .collect();
        let mut report = ReapReport {
            dry_run,
            ..Default::default()
        };

        match *action {
            ReapAction::GracefulKill { pid } => {
                if protected.contains(&pid) {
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
                if !verify_snapshot_identity(pid, node_map.get(&pid).copied(), live_procs.get(&pid))
                {
                    report.failed.push((
                        pid,
                        "process exited or PID was reused before signal delivery".to_string(),
                    ));
                    return Ok(report);
                }
                let expected_start = live_procs.get(&pid).map(|p| p.start_time_secs);
                self.graceful_terminate_pid(pid, expected_start, inspector, signaler, &mut report);
            }

            ReapAction::ForceTreeKill { pid } => {
                if protected.contains(&pid) {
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

                for target in subtree_pids {
                    if protected.contains(&target) {
                        report.skipped_protected_pids.push(target);
                    } else if let Some(node) = node_map.get(&target)
                        && node.state == AgentState::TrueZombie
                    {
                        // Never send SIGKILL to a zombie PID itself.
                        continue;
                    } else {
                        report.attempted_pids.push(target);
                    }
                }

                if dry_run {
                    return Ok(report);
                }

                if !verify_snapshot_identity(pid, node_map.get(&pid).copied(), live_procs.get(&pid))
                {
                    report.failed.push((
                        pid,
                        "process exited or PID was reused before signal delivery".to_string(),
                    ));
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
                if parent_pid <= 1 {
                    report.skipped_protected_pids.push(parent_pid);
                    return Ok(report);
                }

                let parent_is_critical = live_procs
                    .get(&parent_pid)
                    .is_some_and(is_critical_session_process);
                if force_parent_kill && (protected.contains(&parent_pid) || parent_is_critical) {
                    // Send SIGCHLD first if allowed, but never kill a protected or critical session parent.
                    report.skipped_protected_pids.push(parent_pid);
                    if !dry_run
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

                // Step 1: Notify parent with SIGCHLD so well-behaved parents can waitpid().
                if let Err(err) = signaler.send_signal(parent_pid, SignalKind::SigChld) {
                    report.failed.push((parent_pid, err.to_string()));
                    return Ok(report);
                }

                if !force_parent_kill {
                    report.reaped_pids.push(parent_pid);
                    return Ok(report);
                }

                // Step 2: Check briefly if zombie cleared after SIGCHLD; if still present, kill parent.
                let brief_wait = self.grace_period.min(Duration::from_millis(50));
                if !brief_wait.is_zero() {
                    std::thread::sleep(brief_wait);
                }

                if inspector.is_process_alive(zombie_pid) {
                    let expected_start = live_procs.get(&parent_pid).map(|p| p.start_time_secs);
                    self.graceful_terminate_pid(
                        parent_pid,
                        expected_start,
                        inspector,
                        signaler,
                        &mut report,
                    );
                } else {
                    report.reaped_pids.push(parent_pid);
                }
            }

            ReapAction::ReapAllOrphans { force } => {
                let mut orphan_pids = Vec::new();
                collect_orphan_pids(&snapshot.roots, &mut orphan_pids);

                let mut seen = HashSet::new();
                for pid in orphan_pids {
                    if !seen.insert(pid) {
                        continue;
                    }
                    if protected.contains(&pid) {
                        report.skipped_protected_pids.push(pid);
                        continue;
                    }
                    report.attempted_pids.push(pid);
                    if dry_run {
                        continue;
                    }

                    if !verify_snapshot_identity(
                        pid,
                        node_map.get(&pid).copied(),
                        live_procs.get(&pid),
                    ) {
                        report.failed.push((
                            pid,
                            "process exited or PID was reused before signal delivery".to_string(),
                        ));
                        continue;
                    }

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
                        let expected_start = live_procs.get(&pid).map(|p| p.start_time_secs);
                        self.graceful_terminate_pid(
                            pid,
                            expected_start,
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
        expected_start_time: Option<u64>,
        inspector: &dyn ProcessInspector,
        signaler: &dyn ProcessSignaler,
        report: &mut ReapReport,
    ) {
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
        let mut checked_zombie = false;
        while Instant::now() < deadline {
            if !inspector.is_process_alive(pid) {
                report.reaped_pids.push(pid);
                return;
            }
            if !checked_zombie && let Ok(procs) = inspector.list_processes() {
                checked_zombie = true;
                match procs.into_iter().find(|p| p.pid == pid) {
                    None => {
                        report.reaped_pids.push(pid);
                        return;
                    }
                    Some(p) if p.status == ProcessStatus::Zombie => {
                        report.reaped_pids.push(pid);
                        return;
                    }
                    Some(p) if is_pid_reused(expected_start_time, p.start_time_secs) => {
                        report.reaped_pids.push(pid);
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
        // so a recycled PID or newly-exited zombie is never killed/stalled.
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
                Some(p) if is_pid_reused(expected_start_time, p.start_time_secs) => {
                    report.reaped_pids.push(pid);
                    return;
                }
                Some(_) => {}
            }
        }

        match signaler.send_signal(pid, SignalKind::SigKill) {
            Ok(()) => report.reaped_pids.push(pid),
            Err(err) => report.failed.push((pid, err.to_string())),
        }
    }
}

fn verify_snapshot_identity(
    pid: u32,
    node: Option<&AgentNode>,
    live: Option<&ProcessInfo>,
) -> bool {
    let Some(live_proc) = live else {
        // If list_processes failed or wasn't populated, let signaler handle ESRCH.
        return node.is_none();
    };
    let _ = pid;
    if let Some(n) = node {
        if !n.name.is_empty() && !live_proc.name.eq_ignore_ascii_case(&n.name) {
            return false;
        }
        if n.ppid.is_some() && live_proc.ppid != n.ppid {
            return false;
        }
    }
    true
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
