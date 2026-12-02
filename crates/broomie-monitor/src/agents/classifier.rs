use std::collections::{HashMap, HashSet};

use broomie_platform::{ProcessInfo, ProcessStatus};
use serde::{Deserialize, Serialize};

use crate::agents::signatures::AgentRole;
use crate::agents::tree::is_valid_parent_link;

const DEFAULT_RUNAWAY_RSS_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

/// Health and lifecycle classification for a coding agent or helper process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentState {
    /// Healthy running harness or attached helper.
    Active,
    /// Process in OS zombie (`Z`) state awaiting parent `waitpid`.
    TrueZombie,
    /// Helper process detached from its parent harness (`ppid == 1` / subreaper / dead parent).
    OrphanedHelper,
    /// Process exceeding CPU or memory thresholds past minimum age.
    Runaway,
}

/// Thresholds governing [`AgentState::Runaway`] detection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ClassifierThresholds {
    /// CPU utilization percentage above which a sustained process is flagged as runaway.
    pub runaway_cpu_percent: f32,
    /// Resident set size (bytes) above which a sustained process is flagged as runaway.
    pub runaway_rss_bytes: u64,
    /// Minimum process age (seconds) before runaway thresholds trigger.
    pub min_runaway_age_secs: u64,
}

impl Default for ClassifierThresholds {
    fn default() -> Self {
        Self {
            runaway_cpu_percent: 90.0,
            runaway_rss_bytes: DEFAULT_RUNAWAY_RSS_BYTES,
            min_runaway_age_secs: 60,
        }
    }
}

/// Classifies an agent/helper process into one of the four [`AgentState`] variants.
pub(crate) fn classify_process(
    proc: &ProcessInfo,
    role: AgentRole,
    has_live_harness_ancestor: bool,
    procs_by_pid: &HashMap<u32, &ProcessInfo>,
    live_pids: &HashSet<u32>,
    thresholds: &ClassifierThresholds,
) -> (AgentState, String) {
    if proc.status == ProcessStatus::Zombie {
        let ppid_str = proc
            .ppid
            .map_or_else(|| "unknown".to_string(), |p| p.to_string());
        return (
            AgentState::TrueZombie,
            format!("Zombie (Z) process awaiting reap by parent PID {ppid_str}"),
        );
    }

    if role != AgentRole::Harness
        && !has_live_harness_ancestor
        && is_orphaned(proc, procs_by_pid, live_pids)
    {
        let reason = match proc.ppid {
            None => "Helper has no parent PID".to_string(),
            Some(0 | 1) => "Helper reparented to init/PID 1 without an active harness".to_string(),
            Some(ppid) if !live_pids.contains(&ppid) => {
                format!("Parent process PID {ppid} is no longer running")
            }
            Some(ppid)
                if procs_by_pid
                    .get(&ppid)
                    .is_some_and(|parent| !is_valid_parent_link(proc, parent)) =>
            {
                format!("Original parent PID {ppid} exited and PID was reused")
            }
            Some(ppid) => {
                format!(
                    "Helper reparented to user service manager PID {ppid} without an active harness"
                )
            }
        };
        return (AgentState::OrphanedHelper, reason);
    }

    if proc.run_time_secs >= thresholds.min_runaway_age_secs {
        let cpu_hit = proc.cpu_percent >= thresholds.runaway_cpu_percent;
        let rss_hit = proc.memory_bytes >= thresholds.runaway_rss_bytes;
        if cpu_hit || rss_hit {
            let reason = match (cpu_hit, rss_hit) {
                (true, true) => format!(
                    "CPU {:.1}% (>= {:.1}%) and RSS {} MiB (>= {} MiB) for {}s",
                    proc.cpu_percent,
                    thresholds.runaway_cpu_percent,
                    proc.memory_bytes / (1024 * 1024),
                    thresholds.runaway_rss_bytes / (1024 * 1024),
                    proc.run_time_secs,
                ),
                (true, false) => format!(
                    "Sustained CPU {:.1}% (>= {:.1}%) for {}s",
                    proc.cpu_percent, thresholds.runaway_cpu_percent, proc.run_time_secs,
                ),
                (false, true) => format!(
                    "Sustained RSS {} MiB (>= {} MiB) for {}s",
                    proc.memory_bytes / (1024 * 1024),
                    thresholds.runaway_rss_bytes / (1024 * 1024),
                    proc.run_time_secs,
                ),
                (false, false) => unreachable!(),
            };
            return (AgentState::Runaway, reason);
        }
    }

    (AgentState::Active, "Running normally".to_string())
}

fn is_orphaned(
    proc: &ProcessInfo,
    procs_by_pid: &HashMap<u32, &ProcessInfo>,
    live_pids: &HashSet<u32>,
) -> bool {
    match proc.ppid {
        None | Some(0 | 1) => true,
        Some(ppid) => {
            if !live_pids.contains(&ppid) {
                return true;
            }
            if let Some(parent) = procs_by_pid.get(&ppid) {
                if !is_valid_parent_link(proc, parent) {
                    return true;
                }
                return is_subreaper_service_manager(parent);
            }
            false
        }
    }
}

fn is_subreaper_service_manager(parent: &ProcessInfo) -> bool {
    let name_lower = parent.name.to_ascii_lowercase();
    let base = name_lower.strip_suffix(".exe").unwrap_or(&name_lower);
    if base == "systemd" {
        return parent.cmd.iter().any(|arg| arg == "--user");
    }
    matches!(
        base,
        "tini"
            | "dumb-init"
            | "catatonit"
            | "docker-init"
            | "gnome-session-binary"
            | "gnome-session"
    )
}
