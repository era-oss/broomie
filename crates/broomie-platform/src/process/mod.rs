#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(not(target_os = "linux"))]
pub mod linux {
    //! Pure `/proc` parsing helpers available on all targets for testing.
    include!("linux_parsers.rs");
}

pub mod macos;
#[cfg(target_os = "macos")]
pub use macos::macos_pid_uid;
pub mod mock;
pub mod windows;
#[cfg(target_os = "windows")]
pub use windows::WindowsJobGuard;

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
    /// Interrupt signal (`SIGINT` on Unix, console break / graceful close fallback on Windows).
    SigInt,
    /// Forced termination (`SIGKILL` on Unix, `TerminateProcess` on Windows).
    SigKill,
    /// Notify parent to reap zombie child (`SIGCHLD` on Unix).
    SigChld,
    /// Reversible suspension (`SIGSTOP` on Unix, `NtSuspendProcess` on Windows).
    SigStop,
    /// Resume suspended process (`SIGCONT` on Unix, `NtResumeProcess` on Windows).
    SigCont,
}

/// Source used to classify a process into a logical application or service group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AppGroupSource {
    /// Linux systemd cgroup v2 unit (`.scope` / `.service`).
    SystemdCgroup,
    /// Flatpak sandbox (`app-flatpak-<app_id>-*.scope`).
    Flatpak,
    /// Snap package (`snap.<pkg>.*`).
    Snap,
    /// macOS `.app` bundle or LaunchAgent/LaunchDaemon bundle identifier.
    MacAppBundle,
    /// Windows Packaged / Store Application User Model ID (AUMID).
    WindowsAppUserModel,
    /// Windows executable or job object group.
    WindowsJobOrExe,
    /// Generic fallback using executable stem or process name.
    ParentExecutable,
}

/// Compatibility alias for [`AppGroupSource`].
pub type AppGroupKind = AppGroupSource;

/// Logical application or background-service grouping key for a process.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessGroupKey {
    /// Stable normalized group identifier (e.g., `"flatpak:org.mozilla.firefox"`).
    pub group_id: String,
    /// Human-readable display name for UI grouping.
    pub display_name: String,
    /// Classification mechanism that produced this group key.
    pub source: AppGroupSource,
    /// `true` when this group represents a system/session background service rather than a user app.
    pub is_background_service: bool,
}

/// Compatibility alias for [`ProcessGroupKey`].
pub type ProcessAppGroupMetadata = ProcessGroupKey;

/// Read-only process inspection interface (implemented by OS backend and [`mock::MockProcessBackend`]).
pub trait ProcessInspector: Send + Sync {
    /// Enumerates processes visible to the current user.
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError>;

    /// Enumerates processes without resolving listening TCP ports (faster for hot paths like
    /// 1 Hz I/O tracking, ancestor protection, and clean-batch active-PID checks).
    fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        self.list_processes()
    }

    /// Resolves listening TCP ports for the requested `pids` without re-scanning the full OS
    /// process table where supported by the OS backend.
    fn list_listening_ports(&self, pids: &[u32]) -> Result<HashMap<u32, Vec<u16>>, PlatformError> {
        if pids.is_empty() {
            return Ok(HashMap::new());
        }
        let wanted: HashSet<u32> = pids.iter().copied().collect();
        let mut ports_by_pid = HashMap::new();
        for proc_info in self.list_processes()? {
            if wanted.contains(&proc_info.pid) && !proc_info.listening_ports.is_empty() {
                ports_by_pid.insert(proc_info.pid, proc_info.listening_ports);
            }
        }
        Ok(ports_by_pid)
    }

    /// Inspects a single process by `pid` without resolving listening TCP ports or scanning
    /// unrelated processes where supported by the OS backend.
    fn inspect_process_light(&self, pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
        Ok(self
            .list_processes_light()?
            .into_iter()
            .find(|p| p.pid == pid))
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

    fn list_listening_ports(&self, pids: &[u32]) -> Result<HashMap<u32, Vec<u16>>, PlatformError> {
        if pids.is_empty() {
            return Ok(HashMap::new());
        }
        #[cfg(target_os = "linux")]
        {
            Ok(linux::collect_listening_ports_by_pid(pids))
        }
        #[cfg(target_os = "macos")]
        {
            Ok(macos::collect_listening_ports_by_pid(pids))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(windows::collect_listening_ports_by_pid(pids))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = pids;
            Ok(HashMap::new())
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

    fn inspect_process_light(&self, pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
        if pid == 0 {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            linux::inspect_process_light_with_system(&mut guard, pid)
        }
        #[cfg(target_os = "macos")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            macos::inspect_process_light_with_system(&mut guard, pid)
        }
        #[cfg(target_os = "windows")]
        {
            let mut guard = self
                .sys
                .lock()
                .map_err(|_| PlatformError::System("process system mutex poisoned".to_string()))?;
            windows::inspect_process_light_with_system(&mut guard, pid)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = pid;
            Err(PlatformError::Unsupported(
                "process inspection not implemented for this OS".to_string(),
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
        if signal == SignalKind::SigStop {
            // Fail closed on process lookup error and block critical sleep targets (audio/compositor/init/self).
            let procs = self.list_processes_light()?;
            let protected = compute_protected_ancestors(self.current_pid(), &procs);
            ensure_not_protected(pid, &protected)?;
            if let Some(target_proc) = procs.iter().find(|p| p.pid == pid) {
                ensure_not_critical_sleep_target(target_proc)?;
            }
            self.send_signal_with_protected(pid, signal, &protected)
        } else if signal != SignalKind::SigChld {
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
                if signal == SignalKind::SigStop && p.pgid == Some(pgid) {
                    ensure_not_critical_sleep_target(p)?;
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
        #[cfg(target_os = "linux")]
        {
            linux::request_graceful_app_quit(proc_info)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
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

/// Returns `true` if `proc_info` must never be paused (`SIGSTOP` / `NtSuspendProcess`) or
/// unprivileged-reniced (init, self/ancestors, session compositors, audio daemons, D-Bus, kernel threads).
pub fn is_critical_sleep_target(proc_info: &ProcessInfo) -> bool {
    if proc_info.pid <= 1 {
        return true;
    }
    if is_critical_session_process(proc_info) {
        return true;
    }
    let lower = proc_info.name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    if matches!(
        base,
        "pipewire"
            | "pipewire-pulse"
            | "wireplumber"
            | "pulseaudio"
            | "jackd"
            | "coreaudiod"
            | "audiodg"
            | "dwm"
            | "smss"
            | "wininit"
            | "lsass"
            | "fontdrvhost"
            | "sihost"
            | "xorg"
            | "xwayland"
            | "weston"
            | "labwc"
            | "mutter"
            | "picom"
            | "seatd"
            | "elogind"
            | "systemd-logind"
            | "systemd-journald"
            | "systemd-udevd"
            | "kthreadd"
            | "broomie"
            | "broomie-helper"
            | "broomie-gui"
            | "broomie-tui"
    ) {
        return true;
    }
    proc_info.ppid == Some(2)
        || base.starts_with("kworker/")
        || base.starts_with("ksoftirqd/")
        || base.starts_with("migration/")
        || base.starts_with("rcu_")
}

/// Ensures `proc_info` is not a critical OS, audio, compositor, or session target before
/// suspending or lowering priority.
pub fn ensure_not_critical_sleep_target(proc_info: &ProcessInfo) -> Result<(), PlatformError> {
    if is_critical_sleep_target(proc_info) {
        return Err(PlatformError::ProtectedProcess {
            pid: proc_info.pid,
            reason: format!(
                "critical OS, compositor, audio, or session process '{}' cannot be paused or restrained",
                proc_info.name
            ),
        });
    }
    Ok(())
}

/// Validates unprivileged priority lowering invariants (never boosts `< current_nice`, `0..=19`,
/// rejects protected/critical/realtime processes).
pub fn validate_unprivileged_renice(
    proc_info: &ProcessInfo,
    protected_pids: &[u32],
    current_nice: i8,
    target_nice: i8,
    is_realtime: bool,
) -> Result<(), PlatformError> {
    ensure_not_protected(proc_info.pid, protected_pids)?;
    ensure_not_critical_sleep_target(proc_info)?;
    if !(0..=19).contains(&target_nice) {
        return Err(PlatformError::SignalFailed {
            pid: proc_info.pid,
            reason: format!("target nice {target_nice} out of safe non-boost range 0..=19"),
        });
    }
    if is_realtime {
        return Err(PlatformError::ProtectedProcess {
            pid: proc_info.pid,
            reason: format!(
                "refusing to adjust priority of realtime-scheduled process '{}'",
                proc_info.name
            ),
        });
    }
    if target_nice < current_nice {
        return Err(PlatformError::SignalFailed {
            pid: proc_info.pid,
            reason: format!(
                "priority boost denied: requested nice {target_nice} < current nice {current_nice}"
            ),
        });
    }
    Ok(())
}

/// Lowers the scheduling priority of `pid` without requiring elevated privileges.
///
/// Enforces `0 <= target_nice <= 19`, never boosts (`target_nice >= current_nice`), and refuses
/// protected, critical audio/compositor/session, or realtime processes.
pub fn lower_process_priority_unprivileged(pid: u32, target_nice: i8) -> Result<i8, PlatformError> {
    if pid <= 1 {
        return Err(PlatformError::ProtectedProcess {
            pid,
            reason: "PID 0/1 is protected".to_string(),
        });
    }
    if !(0..=19).contains(&target_nice) {
        return Err(PlatformError::SignalFailed {
            pid,
            reason: format!("target nice {target_nice} out of safe non-boost range 0..=19"),
        });
    }

    let backend = SysProcessBackend::new();
    let procs = backend.list_processes_light()?;
    let protected = compute_protected_ancestors(backend.current_pid(), &procs);
    ensure_not_protected(pid, &protected)?;

    let proc_info =
        procs
            .iter()
            .find(|p| p.pid == pid)
            .ok_or_else(|| PlatformError::SignalFailed {
                pid,
                reason: "target process does not exist".to_string(),
            })?;

    #[cfg(unix)]
    {
        let current_nice = read_unix_current_nice(pid)?;
        let is_realtime = is_unix_realtime_scheduled(pid);
        validate_unprivileged_renice(
            proc_info,
            &protected,
            current_nice,
            target_nice,
            is_realtime,
        )?;
        // SAFETY: `setpriority(PRIO_PROCESS, pid, target_nice)` is validated to never boost (`target_nice >= current_nice`, `0..=19`).
        let rc = unsafe {
            libc::setpriority(
                libc::PRIO_PROCESS,
                pid as libc::id_t,
                i32::from(target_nice),
            )
        };
        if rc != 0 {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(target_nice)
    }

    #[cfg(target_os = "windows")]
    {
        let current_nice = windows::read_current_nice(pid)?;
        let is_realtime = windows::is_realtime_priority(pid)?;
        validate_unprivileged_renice(
            proc_info,
            &protected,
            current_nice,
            target_nice,
            is_realtime,
        )?;
        windows::lower_priority_class(pid, target_nice)
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = proc_info;
        Err(PlatformError::Unsupported(
            "unprivileged priority adjustment not supported on this OS".to_string(),
        ))
    }
}

#[cfg(unix)]
fn set_unix_errno(val: i32) {
    #[cfg(target_os = "linux")]
    // SAFETY: `__errno_location()` returns a valid pointer to this thread's `errno`.
    unsafe {
        *libc::__errno_location() = val;
    }
    #[cfg(target_os = "macos")]
    // SAFETY: `__error()` returns a valid pointer to this thread's `errno`.
    unsafe {
        *libc::__error() = val;
    }
}

#[cfg(unix)]
fn read_unix_current_nice(pid: u32) -> Result<i8, PlatformError> {
    let id = pid as libc::id_t;
    set_unix_errno(0);
    // SAFETY: `getpriority(PRIO_PROCESS, id)` queries the process nice value after clearing `errno`.
    let prio = unsafe { libc::getpriority(libc::PRIO_PROCESS, id) };
    let err = std::io::Error::last_os_error();
    if prio == -1 && err.raw_os_error().unwrap_or(0) != 0 {
        return Err(PlatformError::SignalFailed {
            pid,
            reason: err.to_string(),
        });
    }
    Ok(prio.clamp(i8::MIN as i32, i8::MAX as i32) as i8)
}

#[cfg(target_os = "linux")]
fn is_unix_realtime_scheduled(pid: u32) -> bool {
    // `SCHED_DEADLINE` is `6` in `<linux/sched.h>`.
    const SCHED_DEADLINE: libc::c_int = 6;
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `sched_getscheduler` reads scheduling policy for `raw_pid`.
    let policy = unsafe { libc::sched_getscheduler(raw_pid) };
    matches!(policy, libc::SCHED_FIFO | libc::SCHED_RR | SCHED_DEADLINE)
}

#[cfg(target_os = "macos")]
fn is_unix_realtime_scheduled(pid: u32) -> bool {
    macos::is_realtime_scheduled(pid)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn is_unix_realtime_scheduled(_pid: u32) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
pub(crate) fn live_process_name_matches(expected: &str, observed: &str) -> bool {
    let obs = observed.trim();
    if obs.is_empty() {
        return false;
    }
    let exp = expected.trim();
    let exp_lower = exp.to_ascii_lowercase();
    let obs_lower = obs.to_ascii_lowercase();
    exp_lower == obs_lower || exp_lower.starts_with(&obs_lower) || obs_lower.starts_with(&exp_lower)
}

/// Returns `true` when `pid` uses a host real-time scheduling policy or priority class.
pub fn is_process_realtime_scheduled(pid: u32) -> bool {
    #[cfg(unix)]
    {
        is_unix_realtime_scheduled(pid)
    }
    #[cfg(target_os = "windows")]
    {
        windows::is_realtime_priority(pid).unwrap_or(false)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        false
    }
}

/// Returns `true` when `proc_info.pid` uses host real-time scheduling AND its live OS identity
/// has not diverged from `proc_info` (preventing false positives from synthetic or reused PIDs).
pub fn is_live_process_realtime_scheduled(proc_info: &ProcessInfo) -> bool {
    if !is_process_realtime_scheduled(proc_info.pid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", proc_info.pid)) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() && !live_process_name_matches(&proc_info.name, trimmed) {
                return false;
            }
        }
        true
    }
    #[cfg(target_os = "macos")]
    {
        macos::matches_live_process_identity(proc_info)
    }
    #[cfg(target_os = "windows")]
    {
        windows::matches_live_process_identity(proc_info)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = proc_info;
        true
    }
}

/// Parses Linux `/proc/<pid>/cgroup` v2 text into a logical [`ProcessGroupKey`].
pub fn parse_linux_cgroup_v2(raw: &str, comm: &str, exe: Option<&Path>) -> ProcessGroupKey {
    let cgroup_path = raw
        .lines()
        .find_map(|line| {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("0::") {
                Some(rest.trim())
            } else {
                line.splitn(3, ':').nth(2).map(str::trim)
            }
        })
        .unwrap_or("");

    let is_bg_slice =
        cgroup_path.contains("/background.slice/") || cgroup_path.contains("/system.slice/");

    let last_segment = cgroup_path
        .split('/')
        .rfind(|s| !s.is_empty())
        .unwrap_or("");

    if !last_segment.is_empty() {
        // 1. Flatpak: app-flatpak-org.mozilla.firefox-12345.scope
        if let Some(rest) = last_segment.strip_prefix("app-flatpak-")
            && let Some(stem) = rest.strip_suffix(".scope")
        {
            let app_id = unescape_systemd_unit(&strip_systemd_instance_suffix(stem));
            if !app_id.is_empty() {
                return ProcessGroupKey {
                    group_id: format!("flatpak:{app_id}"),
                    display_name: display_name_from_app_id(&app_id),
                    source: AppGroupSource::Flatpak,
                    is_background_service: is_bg_slice,
                };
            }
        }

        // 2. Snap: snap.code.code.scope or snap.code.code-123.scope or snap.docker.dockerd.service
        if let Some(rest) = last_segment.strip_prefix("snap.") {
            let is_service = last_segment.ends_with(".service");
            let trimmed = rest
                .strip_suffix(".scope")
                .or_else(|| rest.strip_suffix(".service"))
                .unwrap_or(rest);
            let pkg = trimmed.split('.').next().unwrap_or(trimmed).trim();
            if !pkg.is_empty() {
                return ProcessGroupKey {
                    group_id: format!("snap:{pkg}"),
                    display_name: title_case_if_lower(pkg),
                    source: AppGroupSource::Snap,
                    is_background_service: is_service || is_bg_slice,
                };
            }
        }

        // 3. Systemd desktop app scope: app-gnome-firefox-123.scope / app-kitty-42.scope
        if let Some(rest) = last_segment.strip_prefix("app-")
            && let Some(stem) = rest.strip_suffix(".scope")
        {
            let mut app_id = strip_systemd_instance_suffix(stem);
            for launcher in ["gnome-", "kde-", "KDE-", "xfce-", "lxqt-", "mate-"] {
                if let Some(after) = app_id.strip_prefix(launcher)
                    && !after.is_empty()
                {
                    app_id = after.to_string();
                    break;
                }
            }
            let app_id = unescape_systemd_unit(&app_id);
            if !app_id.is_empty() {
                return ProcessGroupKey {
                    group_id: format!("systemd:{app_id}"),
                    display_name: display_name_from_app_id(&app_id),
                    source: AppGroupSource::SystemdCgroup,
                    is_background_service: is_bg_slice,
                };
            }
        }

        // 4. Systemd service (excluding generic session/user manager container units)
        if last_segment.ends_with(".service")
            && !last_segment.starts_with("user@")
            && !last_segment.starts_with("user-runtime-dir@")
        {
            let stem = last_segment
                .strip_suffix(".service")
                .unwrap_or(last_segment);
            let display = stem.split('@').next().unwrap_or(stem);
            return ProcessGroupKey {
                group_id: format!("systemd:{last_segment}"),
                display_name: display.to_string(),
                source: AppGroupSource::SystemdCgroup,
                is_background_service: true,
            };
        }
    }

    fallback_executable_group(comm, exe, is_bg_slice)
}

/// Parses a macOS `.app` bundle / XPC helper / LaunchAgent executable path + `Info.plist`
/// metadata into a [`ProcessGroupKey`].
pub fn parse_macos_bundle_group(
    exe: Option<&Path>,
    info_plist_id: Option<&str>,
    info_plist_name: Option<&str>,
) -> Option<ProcessGroupKey> {
    let bid = info_plist_id.map(str::trim).filter(|s| !s.is_empty());
    let bname = info_plist_name.map(str::trim).filter(|s| !s.is_empty());
    let exe_str = exe.map(|p| p.to_string_lossy().into_owned());

    if let Some(bundle_name) = extract_macos_app_bundle_name(exe, &[]) {
        let is_bg = exe_str.as_deref().is_some_and(|s| {
            s.contains("/Contents/Library/LaunchAgents/")
                || s.contains("/Contents/Library/LaunchDaemons/")
        });
        let group_id = match bid {
            Some(id) => format!("macos-bundle:{id}"),
            None => format!("macos-app:{}", bundle_name.to_ascii_lowercase()),
        };
        let display_name = bname.unwrap_or(&bundle_name).to_string();
        return Some(ProcessGroupKey {
            group_id,
            display_name,
            source: AppGroupSource::MacAppBundle,
            is_background_service: is_bg,
        });
    }

    if let Some(id) = bid {
        let is_bg = exe_str
            .as_deref()
            .is_some_and(|s| s.contains("/LaunchAgents/") || s.contains("/LaunchDaemons/"));
        return Some(ProcessGroupKey {
            group_id: format!("macos-bundle:{id}"),
            display_name: bname.unwrap_or(id).to_string(),
            source: AppGroupSource::MacAppBundle,
            is_background_service: is_bg,
        });
    }

    if let Some(path) = exe
        && exe_str
            .as_deref()
            .is_some_and(|s| s.contains("/LaunchAgents/") || s.contains("/LaunchDaemons/"))
        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && !stem.is_empty()
    {
        return Some(ProcessGroupKey {
            group_id: format!("macos-service:{}", stem.to_ascii_lowercase()),
            display_name: stem.to_string(),
            source: AppGroupSource::MacAppBundle,
            is_background_service: true,
        });
    }

    None
}

/// Classifies a Windows process using its optional AUMID, executable path, and process name into
/// a [`ProcessGroupKey`].
pub fn classify_windows_app_group(
    aumid: Option<&str>,
    exe: Option<&Path>,
    process_name: &str,
) -> ProcessGroupKey {
    if let Some(raw_aumid) = aumid.map(str::trim).filter(|s| !s.is_empty()) {
        let pkg_part = raw_aumid.split('!').next().unwrap_or(raw_aumid);
        let family_part = pkg_part.split('_').next().unwrap_or(pkg_part);
        let short = family_part.rsplit('.').next().unwrap_or(family_part);
        let display_name = if short.is_empty() {
            process_name
                .strip_suffix(".exe")
                .or_else(|| process_name.strip_suffix(".EXE"))
                .unwrap_or(process_name)
                .to_string()
        } else {
            short.to_string()
        };
        return ProcessGroupKey {
            group_id: format!("win-aumid:{raw_aumid}"),
            display_name,
            source: AppGroupSource::WindowsAppUserModel,
            is_background_service: false,
        };
    }

    let raw_name = exe
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            process_name
                .strip_suffix(".exe")
                .or_else(|| process_name.strip_suffix(".EXE"))
                .unwrap_or(process_name)
        });
    let clean = if raw_name.is_empty() {
        "unknown"
    } else {
        raw_name
    };
    let lower = clean.to_ascii_lowercase();
    let is_bg = matches!(
        lower.as_str(),
        "svchost"
            | "services"
            | "lsass"
            | "csrss"
            | "smss"
            | "wininit"
            | "spoolsv"
            | "searchindexer"
            | "dllhost"
            | "taskhostw"
            | "runtimebroker"
            | "audiodg"
            | "conhost"
            | "sihost"
            | "fontdrvhost"
    );

    ProcessGroupKey {
        group_id: format!("win-exe:{lower}"),
        display_name: clean.to_string(),
        source: AppGroupSource::WindowsJobOrExe,
        is_background_service: is_bg,
    }
}

/// Resolves the logical application/service group for a live [`ProcessInfo`].
pub fn resolve_process_app_group(proc_info: &ProcessInfo) -> ProcessGroupKey {
    #[cfg(target_os = "linux")]
    {
        let raw_cgroup =
            std::fs::read_to_string(format!("/proc/{}/cgroup", proc_info.pid)).unwrap_or_default();
        parse_linux_cgroup_v2(&raw_cgroup, &proc_info.name, proc_info.exe.as_deref())
    }

    #[cfg(target_os = "macos")]
    {
        let (plist_id, plist_name) = proc_info
            .exe
            .as_deref()
            .and_then(read_macos_bundle_plist_metadata)
            .unwrap_or((None, None));
        if let Some(group) = parse_macos_bundle_group(
            proc_info.exe.as_deref(),
            plist_id.as_deref(),
            plist_name.as_deref(),
        ) {
            return group;
        }
        fallback_executable_group(&proc_info.name, proc_info.exe.as_deref(), false)
    }

    #[cfg(target_os = "windows")]
    {
        let aumid = windows::query_process_aumid(proc_info.pid);
        classify_windows_app_group(aumid.as_deref(), proc_info.exe.as_deref(), &proc_info.name)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        fallback_executable_group(&proc_info.name, proc_info.exe.as_deref(), false)
    }
}

fn fallback_executable_group(
    comm: &str,
    exe: Option<&Path>,
    is_background_service: bool,
) -> ProcessGroupKey {
    let raw_name = exe
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(comm);
    let clean = if raw_name.is_empty() {
        "unknown"
    } else {
        raw_name
    };
    ProcessGroupKey {
        group_id: format!("exe:{}", clean.to_ascii_lowercase()),
        display_name: clean.to_string(),
        source: AppGroupSource::ParentExecutable,
        is_background_service,
    }
}

fn strip_systemd_instance_suffix(stem: &str) -> String {
    let base = stem.split('@').next().unwrap_or(stem);
    if let Some((head, tail)) = base.rsplit_once('-')
        && !head.is_empty()
        && (tail.bytes().all(|b| b.is_ascii_digit())
            || (tail.len() >= 6 && tail.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return head.to_string();
    }
    base.to_string()
}

fn unescape_systemd_unit(raw: &str) -> String {
    raw.replace(r"\x2d", "-").replace(r"\x2e", ".")
}

fn display_name_from_app_id(app_id: &str) -> String {
    let tail = app_id.rsplit('.').next().unwrap_or(app_id).trim();
    if tail.is_empty() {
        app_id.to_string()
    } else {
        title_case_if_lower(tail)
    }
}

fn title_case_if_lower(s: &str) -> String {
    if s.chars().any(|c| c.is_ascii_uppercase()) {
        return s.to_string();
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

#[cfg(target_os = "macos")]
fn read_macos_bundle_plist_metadata(exe: &Path) -> Option<(Option<String>, Option<String>)> {
    let mut bundle_root = PathBuf::new();
    let mut found_app = false;
    for comp in exe.components() {
        bundle_root.push(comp);
        if let std::path::Component::Normal(seg) = comp
            && Path::new(seg)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            found_app = true;
            break;
        }
    }
    if !found_app {
        return None;
    }
    let plist_path = bundle_root.join("Contents").join("Info.plist");
    let plist = crate::plist::parse_plist_file(&plist_path).ok()?;
    Some(extract_macos_bundle_plist_metadata(&plist))
}

#[cfg(any(target_os = "macos", test))]
fn extract_macos_bundle_plist_metadata(
    plist: &crate::plist::PlistValue,
) -> (Option<String>, Option<String>) {
    let bid = plist
        .get_str("CFBundleIdentifier")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let bname = plist
        .get_str("CFBundleDisplayName")
        .or_else(|| plist.get_str("CFBundleName"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    (bid, bname)
}

#[cfg(test)]
fn parse_macos_bundle_plist_metadata_bytes(
    bytes: &[u8],
) -> Option<(Option<String>, Option<String>)> {
    let plist = crate::plist::parse_plist_bytes(bytes).ok()?;
    Some(extract_macos_bundle_plist_metadata(&plist))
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

    #[test]
    fn inspect_process_light_tracks_mock_calls_and_inspects_single_sys_pid() {
        let mut p1 = make_proc(400, Some(1), Some(400), "claude", 1_000);
        p1.listening_ports = vec![3000];
        let p2 = make_proc(401, Some(400), Some(400), "worker", 1_001);
        let mock = MockProcessBackend::new(vec![p1, p2], 300);

        let single = mock
            .inspect_process_light(400)
            .expect("inspect_process_light")
            .expect("pid 400 present");
        assert_eq!(single.pid, 400);
        assert!(single.listening_ports.is_empty());
        assert!(
            mock.inspect_process_light(999_999)
                .expect("missing pid")
                .is_none()
        );
        let light_list = mock.list_processes_light().expect("list light");
        assert_eq!(light_list.len(), 2);
        assert!(light_list.iter().all(|p| p.listening_ports.is_empty()));
        assert_eq!(mock.inspect_light_calls(), 2);
        assert_eq!(mock.list_light_calls(), 1);
        assert_eq!(mock.list_full_calls(), 0);

        let full_list = mock.list_processes().expect("list full");
        assert_eq!(full_list[0].listening_ports, vec![3000]);
        assert_eq!(mock.list_full_calls(), 1);

        let sys = SysProcessBackend::new();
        let self_pid = sys.current_pid();
        let self_info = sys
            .inspect_process_light(self_pid)
            .expect("inspect self")
            .expect("self process must exist");
        assert_eq!(self_info.pid, self_pid);
        assert!(self_info.listening_ports.is_empty());
        assert!(self_info.start_time_secs > 0);
        assert!(sys.inspect_process_light(0).expect("pid 0").is_none());
        assert!(
            sys.inspect_process_light(u32::MAX)
                .expect("nonexistent pid")
                .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_inspect_process_light_with_system_prunes_dead_pid_without_dropping_others() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn child");
        let child_pid = child.id();
        let self_pid = std::process::id();

        let mut sys = Some(sysinfo::System::new().expect("System::new"));
        assert!(
            linux::inspect_process_light_with_system(&mut sys, self_pid)
                .expect("inspect self")
                .is_some()
        );
        assert!(
            linux::inspect_process_light_with_system(&mut sys, child_pid)
                .expect("inspect child")
                .is_some()
        );

        drop(child.kill());
        drop(child.wait());

        assert!(
            linux::inspect_process_light_with_system(&mut sys, child_pid)
                .expect("inspect dead child")
                .is_none()
        );
        let guard = sys.as_ref().expect("sys present");
        assert!(
            guard.process(sysinfo::Pid::from_u32(child_pid)).is_none(),
            "dead child PID must be pruned from cached sysinfo::System"
        );
        assert!(
            guard.process(sysinfo::Pid::from_u32(self_pid)).is_some(),
            "unrelated live PID must remain in cached sysinfo::System"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_request_graceful_app_quit_terminates_child_process() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .expect("spawn sleep child");
        let child_pid = child.id();
        let sys = SysProcessBackend::new();
        let proc_info = sys
            .inspect_process_light(child_pid)
            .expect("inspect child")
            .expect("child process present");
        let handled = sys
            .request_graceful_app_quit(&proc_info)
            .expect("request_graceful_app_quit should succeed");
        assert!(handled, "Linux graceful quit should return Ok(true)");
        let status = child.wait().expect("wait for terminated child");
        assert!(!status.success(), "sleep child should exit via SIGTERM");

        // PLAT-12: verify D-Bus app ID validation rejects leading '-' and invalid segments,
        // and GetConnectionUnixProcessID parser extracts owner PID strictly.
        assert!(!linux::is_valid_dbus_app_id("-org.evil.App"));
        assert!(!linux::is_valid_dbus_app_id("org..evil"));
        assert!(!linux::is_valid_dbus_app_id("org.1bad.App"));
        assert!(linux::is_valid_dbus_app_id("org.gnome.Evince-previewer"));
        assert_eq!(
            linux::parse_dbus_connection_unix_pid("(uint32 4242,)\n"),
            Some(4242)
        );
        assert_eq!(linux::parse_dbus_connection_unix_pid("(uint32 0,)\n"), None);
    }

    #[test]
    fn live_process_name_matches_handles_case_and_comm_truncation() {
        assert!(live_process_name_matches(
            "background-indexer",
            "background-inde"
        ));
        assert!(live_process_name_matches("CoreAudioD", "coreaudiod"));
        assert!(!live_process_name_matches("background-indexer", "launchd"));
        assert!(!live_process_name_matches("worker", ""));
    }

    #[test]
    fn binary_bplist_bundle_metadata_extracts_id_and_name() {
        let mut dict = std::collections::BTreeMap::new();
        dict.insert(
            "CFBundleIdentifier".to_string(),
            crate::plist::PlistValue::String("com.example.App".to_string()),
        );
        dict.insert(
            "CFBundleDisplayName".to_string(),
            crate::plist::PlistValue::String("Example App".to_string()),
        );
        let bytes = crate::plist::encode_bplist00(&crate::plist::PlistValue::Dict(dict))
            .expect("encode bplist00");
        assert!(bytes.starts_with(b"bplist00"));
        assert_eq!(
            parse_macos_bundle_plist_metadata_bytes(&bytes),
            Some((
                Some("com.example.App".to_string()),
                Some("Example App".to_string()),
            ))
        );
    }
}
