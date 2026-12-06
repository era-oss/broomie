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
use std::path::{Path, PathBuf};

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

    /// Enumerates processes without resolving listening TCP ports (faster for hot paths like
    /// 1 Hz I/O tracking, ancestor protection, and clean-batch active-PID checks).
    fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        self.list_processes()
    }

    /// Returns `true` if `pid` currently exists in the process table.
    fn is_process_alive(&self, pid: u32) -> bool;

    /// Returns the PID of the current `broomie` process.
    fn current_pid(&self) -> u32;

    /// Fallible ancestor protection lookup propagating enumeration errors so callers fail closed.
    fn try_protected_ancestor_pids(&self) -> Result<Vec<u32>, PlatformError> {
        let self_pid = self.current_pid();
        let procs = self.list_processes_light()?;
        Ok(compute_protected_ancestors(self_pid, &procs))
    }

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

    /// Requests a graceful application-level quit where supported by the OS (macOS AppleScript
    /// `tell application ... to quit`, Windows `taskkill /PID` without `/F`). Returns `Ok(true)`
    /// if handled at the application layer, or `Ok(false)` when callers should fall back to
    /// [`Self::send_signal`] with [`SignalKind::SigTerm`].
    fn request_graceful_app_quit(&self, _proc_info: &ProcessInfo) -> Result<bool, PlatformError> {
        Ok(false)
    }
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

    fn send_signal_with_protected(
        &self,
        pid: u32,
        signal: SignalKind,
        protected: &[u32],
    ) -> Result<(), PlatformError> {
        if signal != SignalKind::SigChld {
            ensure_not_protected(pid, protected)?;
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

    fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        #[cfg(target_os = "linux")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            linux::list_processes_light_with_system(&mut guard)
        }
        #[cfg(target_os = "macos")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            macos::list_processes_light_with_system(&mut guard)
        }
        #[cfg(target_os = "windows")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            windows::list_processes_light_with_system(&mut guard)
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
        match self.try_protected_ancestor_pids() {
            Ok(pids) => pids,
            Err(_) => {
                #[cfg(unix)]
                {
                    let ppid = nix::unistd::getppid().as_raw().cast_unsigned();
                    if ppid > 1 && ppid != self_pid {
                        return vec![0, 1, self_pid, ppid];
                    }
                }
                vec![0, 1, self_pid]
            }
        }
    }
}

impl ProcessSignaler for SysProcessBackend {
    fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        if signal != SignalKind::SigChld {
            // Fail closed on ancestor lookup error so parent shell/terminal cannot lose protection.
            let protected = self.try_protected_ancestor_pids()?;
            self.send_signal_with_protected(pid, signal, &protected)
        } else {
            self.send_signal_with_protected(pid, signal, &[])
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
            let procs = self.list_processes_light()?;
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
        let procs = self.list_processes_light()?;
        let protected = compute_protected_ancestors(self.current_pid(), &procs);
        let protected_set: HashSet<u32> = protected.iter().copied().collect();
        if protected_set.contains(&root_pid) {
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
            if protected_set.contains(&pid) {
                continue;
            }
            if self
                .send_signal_with_protected(pid, signal, &protected)
                .is_ok()
            {
                signaled.push(pid);
            }
        }
        Ok(signaled)
    }

    fn request_graceful_app_quit(&self, proc_info: &ProcessInfo) -> Result<bool, PlatformError> {
        let protected = self.try_protected_ancestor_pids()?;
        ensure_not_protected(proc_info.pid, &protected)?;
        if is_critical_session_process(proc_info) {
            return Err(PlatformError::ProtectedProcess {
                pid: proc_info.pid,
                reason: "critical OS or desktop session process cannot be quit".to_string(),
            });
        }

        #[cfg(target_os = "macos")]
        {
            if let Some(app_name) =
                extract_macos_app_bundle_name(proc_info.exe.as_deref(), &proc_info.cmd)
            {
                return macos::request_graceful_app_quit(&app_name);
            }
            Ok(false)
        }
        #[cfg(target_os = "windows")]
        {
            windows::request_graceful_close(proc_info.pid)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Ok(false)
        }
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
///
/// Rejects parent-child edges where both processes have positive `start_time_secs` and the child
/// started earlier than the parent (tolerating 1s integer-second clock granularity), preventing
/// PID-reuse collateral termination.
pub fn collect_descendants_postorder(root_pid: u32, procs: &[ProcessInfo]) -> Vec<u32> {
    let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if let Some(ppid) = p.ppid {
            if let Some(parent) = proc_by_pid.get(&ppid)
                && p.start_time_secs > 0
                && parent.start_time_secs > 0
                && p.start_time_secs.saturating_add(1) < parent.start_time_secs
            {
                continue;
            }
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

/// Extracts the enclosing macOS `.app` bundle name (without `.app`) from `exe` or `cmd[0]`,
/// preferring the outermost `.app` directory for nested helper binaries.
pub fn extract_macos_app_bundle_name(exe: Option<&Path>, cmd: &[String]) -> Option<String> {
    let candidate = exe.or_else(|| cmd.first().map(Path::new))?;
    for component in candidate.components() {
        let std::path::Component::Normal(seg) = component else {
            continue;
        };
        let text = seg.to_string_lossy();
        let seg_path = Path::new(text.as_ref());
        if seg_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            && let Some(stem) = seg_path.file_stem()
        {
            let name = stem.to_string_lossy();
            if !name.is_empty() {
                return Some(name.into_owned());
            }
        }
    }
    None
}

/// Returns `true` if `proc` is a critical OS, init, compositor, session daemon, shell, or
/// interactive terminal emulator process that must never be killed automatically.
pub fn is_critical_session_process(proc_info: &ProcessInfo) -> bool {
    let lower = proc_info.name.to_ascii_lowercase();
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::process::mock::{MockProcessBackend, RecordedSignal};

    fn make_proc(
        pid: u32,
        ppid: Option<u32>,
        pgid: Option<u32>,
        name: &str,
        start_time_secs: u64,
    ) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            pgid,
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: None,
            cwd: Some(PathBuf::from("/tmp")),
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn list_processes_light_returns_self_without_listening_ports() {
        let sys = SysProcessBackend::new();
        let self_pid = sys.current_pid();
        let procs = sys
            .list_processes_light()
            .expect("list_processes_light should succeed");
        assert!(procs.iter().any(|p| p.pid == self_pid));
        assert!(
            procs.iter().all(|p| p.listening_ports.is_empty()),
            "light listing must skip port enumeration"
        );
        let procs2 = sys
            .list_processes_light()
            .expect("second list_processes_light should reuse System");
        assert!(procs2.iter().any(|p| p.pid == self_pid));
    }

    #[test]
    fn collect_descendants_postorder_guards_against_pid_reuse_by_start_time() {
        let procs = vec![
            make_proc(500, Some(1), Some(500), "agent", 1_000),
            make_proc(501, Some(500), Some(500), "worker", 1_002),
            // Within 1s integer-second clock granularity tolerance (999 + 1 >= 1000).
            make_proc(502, Some(500), Some(500), "helper", 999),
            make_proc(503, Some(501), Some(500), "subworker", 1_005),
            // Started long before parent 500 -> PID reuse / stale PPID link, must be excluded.
            make_proc(504, Some(500), Some(504), "unrelated-old", 500),
            make_proc(505, Some(504), Some(504), "unrelated-child", 510),
        ];

        let order = collect_descendants_postorder(500, &procs);
        assert_eq!(order.last().copied(), Some(500));
        assert!(order.contains(&501));
        assert!(order.contains(&502));
        assert!(order.contains(&503));
        assert!(
            !order.contains(&504),
            "must not collect older PID-reused child"
        );
        assert!(
            !order.contains(&505),
            "must not collect descendants of older child"
        );
        let pos_503 = order.iter().position(|&p| p == 503).expect("503");
        let pos_501 = order.iter().position(|&p| p == 501).expect("501");
        assert!(pos_503 < pos_501, "grandchild must precede child");
    }

    #[test]
    fn terminate_tree_uses_single_snapshot_and_skips_reused_or_protected_pids() {
        let procs = vec![
            make_proc(1, None, Some(1), "init", 1),
            make_proc(200, Some(1), Some(200), "zsh", 100),
            make_proc(300, Some(200), Some(300), "broomie", 200),
            make_proc(400, Some(1), Some(400), "target-root", 1_000),
            make_proc(401, Some(400), Some(400), "child", 1_001),
            make_proc(402, Some(400), Some(402), "older-reused", 500),
        ];
        let mock = MockProcessBackend::new(procs, 300);

        struct SingleSnapshotSpy<'a> {
            inner: &'a MockProcessBackend,
            light_calls: AtomicUsize,
            full_calls: AtomicUsize,
        }
        impl ProcessInspector for SingleSnapshotSpy<'_> {
            fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
                self.full_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_processes()
            }
            fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
                self.light_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_processes_light()
            }
            fn is_process_alive(&self, pid: u32) -> bool {
                self.inner.is_process_alive(pid)
            }
            fn current_pid(&self) -> u32 {
                self.inner.current_pid()
            }
            fn protected_ancestor_pids(&self) -> Vec<u32> {
                self.inner.protected_ancestor_pids()
            }
        }
        impl ProcessSignaler for SingleSnapshotSpy<'_> {
            fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
                self.inner.send_signal(pid, signal)
            }
            fn send_signal_pgid(&self, pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
                self.inner.send_signal_pgid(pgid, signal)
            }
            fn terminate_tree(
                &self,
                root_pid: u32,
                force: bool,
            ) -> Result<Vec<u32>, PlatformError> {
                let procs = self.list_processes_light()?;
                let protected = compute_protected_ancestors(self.current_pid(), &procs);
                let protected_set: HashSet<u32> = protected.iter().copied().collect();
                if protected_set.contains(&root_pid) {
                    return Err(PlatformError::ProtectedProcess {
                        pid: root_pid,
                        reason: "protected".to_string(),
                    });
                }
                let order = collect_descendants_postorder(root_pid, &procs);
                let signal = if force {
                    SignalKind::SigKill
                } else {
                    SignalKind::SigTerm
                };
                let mut signaled = Vec::new();
                for pid in order {
                    if !protected_set.contains(&pid) && self.send_signal(pid, signal).is_ok() {
                        signaled.push(pid);
                    }
                }
                Ok(signaled)
            }
        }

        let spy = SingleSnapshotSpy {
            inner: &mock,
            light_calls: AtomicUsize::new(0),
            full_calls: AtomicUsize::new(0),
        };
        let reaped = spy.terminate_tree(400, false).expect("terminate_tree");
        assert_eq!(reaped, vec![401, 400]);
        assert_eq!(spy.light_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spy.full_calls.load(Ordering::SeqCst), 0);
        assert!(mock.is_process_alive(402), "older reused PID must survive");
        assert_eq!(
            mock.recorded_signals(),
            vec![
                RecordedSignal::Pid {
                    pid: 401,
                    signal: SignalKind::SigTerm,
                },
                RecordedSignal::Pid {
                    pid: 400,
                    signal: SignalKind::SigTerm,
                },
            ]
        );
    }

    #[test]
    fn sys_process_backend_send_signal_fails_closed_on_ancestor_lookup_error() {
        let sys = Arc::new(SysProcessBackend::new());
        let sys_poison = Arc::clone(&sys);
        let handle = std::thread::spawn(move || {
            let _guard = sys_poison.sys.lock().expect("lock sys mutex");
            panic!("intentional panic to poison sys mutex");
        });
        assert!(handle.join().is_err());

        assert!(
            sys.list_processes_light().is_err(),
            "poisoned mutex must error on list_processes_light"
        );
        assert!(
            sys.try_protected_ancestor_pids().is_err(),
            "ancestor lookup must propagate error"
        );
        let sig_err = sys
            .send_signal(999_999, SignalKind::SigTerm)
            .expect_err("send_signal must fail closed when ancestor lookup fails");
        assert!(matches!(sig_err, PlatformError::System(_)));

        let pgid_err = sys
            .send_signal_pgid(999_999, SignalKind::SigTerm)
            .expect_err("send_signal_pgid must fail closed when process lookup fails");
        assert!(matches!(pgid_err, PlatformError::System(_)));

        let tree_err = sys
            .terminate_tree(999_999, false)
            .expect_err("terminate_tree must fail closed when process lookup fails");
        assert!(matches!(tree_err, PlatformError::System(_)));
    }
}
