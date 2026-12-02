#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(not(target_os = "linux"))]
pub mod linux {
    //! Pure `/proc` parsing helpers available on all targets for testing.
    include!("linux_parsers.rs");
}

pub mod macos;
pub mod mock;
pub mod windows;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;

/// Simplified cross-platform process state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessStatus {
    /// Actively running (`R`).
    Running,
    /// Sleeping / waiting (`S`, `D`).
    Sleeping,
    /// Defunct zombie waiting to be reaped (`Z`).
    Zombie,
    /// Stopped / traced (`T`, `t`).
    Stopped,
    /// Kernel idle thread / macOS fork idle (`I`).
    Idle,
    /// Any other or unknown state.
    Unknown,
}

/// Snapshot of a running or zombie OS process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier, if known.
    pub ppid: Option<u32>,
    /// Process group identifier, if known.
    pub pgid: Option<u32>,
    /// Process short executable name.
    pub name: String,
    /// Command-line arguments (`argv`).
    pub cmd: Vec<String>,
    /// Path to executable binary, if readable.
    pub exe: Option<PathBuf>,
    /// Current working directory, if readable.
    pub cwd: Option<PathBuf>,
    /// Normalized process status.
    pub status: ProcessStatus,
    /// Instantaneous CPU utilization percentage.
    pub cpu_percent: f32,
    /// Resident set size (RSS) in bytes.
    pub memory_bytes: u64,
    /// Cumulative written bytes reported by OS I/O counters.
    pub written_bytes: u64,
    /// Process start time in UNIX epoch seconds.
    pub start_time_secs: u64,
    /// Process elapsed runtime in seconds.
    pub run_time_secs: u64,
    /// TCP ports currently bound in LISTEN state by this process.
    pub listening_ports: Vec<u16>,
}

/// Cross-platform process signal abstraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    /// Graceful termination (`SIGTERM` on Unix, terminate request on Windows).
    SigTerm,
    /// Forced termination (`SIGKILL` on Unix, `TerminateProcess` on Windows).
    SigKill,
    /// Notify parent to reap zombie child (`SIGCHLD` on Unix).
    SigChld,
}

/// Read-only process inspection interface (implemented by OS backend and [`mock::MockProcessBackend`]).
pub trait ProcessInspector: Send + Sync {
    /// Enumerates processes visible to the current user.
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError>;

    /// Returns `true` if `pid` currently exists in the process table.
    fn is_process_alive(&self, pid: u32) -> bool;

    /// Returns the PID of the current `broomie` process.
    fn current_pid(&self) -> u32;

    /// Returns PIDs that must never be terminated (`0`, `1`, self, and ancestor shell/terminal chain).
    fn protected_ancestor_pids(&self) -> Vec<u32>;
}

/// Process signaling and tree-termination interface.
pub trait ProcessSignaler: Send + Sync {
    /// Sends `signal` to a single `pid`.
    fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError>;

    /// Sends `signal` to an entire process group (`pgid`).
    fn send_signal_pgid(&self, pgid: u32, signal: SignalKind) -> Result<(), PlatformError>;

    /// Terminates `root_pid` and all of its descendants (children first or group kill).
    fn terminate_tree(&self, root_pid: u32, force: bool) -> Result<Vec<u32>, PlatformError>;
}

/// Live OS-backed process inspector and signaler.
#[derive(Debug)]
pub struct SysProcessBackend {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    sys: std::sync::Mutex<Option<sysinfo::System>>,
}

impl Default for SysProcessBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SysProcessBackend {
    /// Creates a new OS process backend, retaining a `sysinfo::System` instance so repeated
    /// inspections compute real CPU usage deltas.
    pub fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            sys: std::sync::Mutex::new(sysinfo::System::new().ok()),
        }
    }
}

impl ProcessInspector for SysProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        #[cfg(target_os = "linux")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            linux::list_processes_with_system(&mut guard)
        }
        #[cfg(target_os = "macos")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            macos::list_processes_with_system(&mut guard)
        }
        #[cfg(target_os = "windows")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            windows::list_processes_with_system(&mut guard)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Err(PlatformError::Unsupported(
                "process listing not implemented for this OS".to_string(),
            ))
        }
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            linux::is_process_alive(pid)
        }
        #[cfg(target_os = "macos")]
        {
            macos::is_process_alive(pid)
        }
        #[cfg(target_os = "windows")]
        {
            windows::is_process_alive(pid)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            false
        }
    }

    fn current_pid(&self) -> u32 {
        std::process::id()
    }

    fn protected_ancestor_pids(&self) -> Vec<u32> {
        let self_pid = self.current_pid();
        match self.list_processes() {
            Ok(procs) => compute_protected_ancestors(self_pid, &procs),
            Err(_) => vec![0, 1, self_pid],
        }
    }
}

impl ProcessSignaler for SysProcessBackend {
    fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        if signal != SignalKind::SigChld {
            ensure_not_protected(pid, &self.protected_ancestor_pids())?;
        } else if pid <= 1 {
            return Err(PlatformError::ProtectedProcess {
                pid,
                reason: "PID 0/1 cannot be signaled".to_string(),
            });
        }

        #[cfg(target_os = "linux")]
        {
            linux::send_signal(pid, signal)
        }
        #[cfg(target_os = "macos")]
        {
            macos::send_signal(pid, signal)
        }
        #[cfg(target_os = "windows")]
        {
            windows::send_signal(pid, signal)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (pid, signal);
            Err(PlatformError::Unsupported(
                "process signaling not implemented for this OS".to_string(),
            ))
        }
    }

    fn send_signal_pgid(&self, pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        if pgid <= 1 {
            return Err(PlatformError::ProtectedProcess {
                pid: pgid,
                reason: "process group 0/1 is protected".to_string(),
            });
        }
        if signal != SignalKind::SigChld {
            #[cfg(unix)]
            if let Ok(own_pgid) = nix::unistd::getpgid(None)
                && u32::try_from(own_pgid.as_raw()).ok() == Some(pgid)
            {
                return Err(PlatformError::ProtectedProcess {
                    pid: self.current_pid(),
                    reason: format!("process group {pgid} is broomie's own process group"),
                });
            }

            // Fail closed if process enumeration fails so we never signal an unverified PGID.
            let procs = self.list_processes()?;
            let protected: HashSet<u32> = compute_protected_ancestors(self.current_pid(), &procs)
                .into_iter()
                .collect();
            for p in &procs {
                if p.pgid == Some(pgid) && protected.contains(&p.pid) {
                    return Err(PlatformError::ProtectedProcess {
                        pid: p.pid,
                        reason: format!(
                            "process group {pgid} contains protected ancestor PID {}",
                            p.pid
                        ),
                    });
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            linux::send_signal_pgid(pgid, signal)
        }
        #[cfg(target_os = "macos")]
        {
            macos::send_signal_pgid(pgid, signal)
        }
        #[cfg(target_os = "windows")]
        {
            windows::send_signal_pgid(pgid, signal)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (pgid, signal);
            Err(PlatformError::Unsupported(
                "PGID signaling not implemented for this OS".to_string(),
            ))
        }
    }

    fn terminate_tree(&self, root_pid: u32, force: bool) -> Result<Vec<u32>, PlatformError> {
        let procs = self.list_processes()?;
        let protected: HashSet<u32> = compute_protected_ancestors(self.current_pid(), &procs)
            .into_iter()
            .collect();
        if protected.contains(&root_pid) {
            return Err(PlatformError::ProtectedProcess {
                pid: root_pid,
                reason: "root PID is in protected ancestor set".to_string(),
            });
        }

        let tree_pids = collect_descendants_postorder(root_pid, &procs);
        let signal = if force {
            SignalKind::SigKill
        } else {
            SignalKind::SigTerm
        };

        let mut signaled = Vec::new();
        for pid in tree_pids {
            if protected.contains(&pid) {
                continue;
            }
            if self.send_signal(pid, signal).is_ok() {
                signaled.push(pid);
            }
        }
        Ok(signaled)
    }
}

pub(crate) fn ensure_not_protected(pid: u32, protected: &[u32]) -> Result<(), PlatformError> {
    if pid == 0 || pid == 1 || protected.contains(&pid) {
        return Err(PlatformError::ProtectedProcess {
            pid,
            reason: "PID is 0, 1, self, or an ancestor shell/terminal".to_string(),
        });
    }
    Ok(())
}

/// Computes `[0, 1, self_pid, parent, grandparent, ...]` without looping on cycles.
pub fn compute_protected_ancestors(self_pid: u32, procs: &[ProcessInfo]) -> Vec<u32> {
    let parent_map: HashMap<u32, u32> = procs
        .iter()
        .filter_map(|p| p.ppid.map(|ppid| (p.pid, ppid)))
        .collect();

    let mut set = HashSet::new();
    let mut out = vec![0, 1];
    set.insert(0);
    set.insert(1);

    let mut cur = Some(self_pid);
    while let Some(pid) = cur {
        if !set.insert(pid) {
            break;
        }
        out.push(pid);
        cur = parent_map.get(&pid).copied();
    }
    out
}

/// Collects `root_pid` and all descendants ordered deepest-children-first (`post-order`).
pub fn collect_descendants_postorder(root_pid: u32, procs: &[ProcessInfo]) -> Vec<u32> {
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if let Some(ppid) = p.ppid {
            children_map.entry(ppid).or_default().push(p.pid);
        }
    }

    let mut bfs_order = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);
    visited.insert(root_pid);

    while let Some(pid) = queue.pop_front() {
        bfs_order.push(pid);
        if let Some(children) = children_map.get(&pid) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }

    bfs_order.reverse();
    bfs_order
}

pub(crate) fn map_sysinfo_status(status: sysinfo::ProcessStatus) -> ProcessStatus {
    match status {
        sysinfo::ProcessStatus::Run => ProcessStatus::Running,
        sysinfo::ProcessStatus::Sleep
        | sysinfo::ProcessStatus::Dead
        | sysinfo::ProcessStatus::Wakekill
        | sysinfo::ProcessStatus::Waking => ProcessStatus::Sleeping,
        sysinfo::ProcessStatus::Zombie => ProcessStatus::Zombie,
        sysinfo::ProcessStatus::Stop | sysinfo::ProcessStatus::Tracing => ProcessStatus::Stopped,
        sysinfo::ProcessStatus::Idle => ProcessStatus::Idle,
        _ => ProcessStatus::Unknown,
    }
}
