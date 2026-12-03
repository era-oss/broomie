#[path = "linux_parsers.rs"]
mod parsers;

use std::fs;
use std::path::PathBuf;

use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::error::PlatformError;
use crate::process::{ProcessInfo, SignalKind, map_sysinfo_status};

pub use parsers::{ProcStat, collect_listening_ports_by_pid, parse_proc_net_tcp, parse_proc_stat};

/// Lists processes on Linux by combining `sysinfo` telemetry with `/proc/<pid>/{stat,cwd,fd}`
/// and `/proc/net/{tcp,tcp6}` listening socket resolution.
pub fn list_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
    let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
    list_processes_with_system(&mut sys)
}

/// Lists processes on Linux without scanning `/proc/*/fd/*` or `/proc/net/{tcp,tcp6}`.
pub fn list_processes_light() -> Result<Vec<ProcessInfo>, PlatformError> {
    let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
    list_processes_light_with_system(&mut sys)
}

/// Lists processes reusing a persistent `sysinfo::System` so CPU usage deltas are populated.
pub fn list_processes_with_system(
    sys_slot: &mut Option<System>,
) -> Result<Vec<ProcessInfo>, PlatformError> {
    list_processes_inner(sys_slot, true)
}

/// Lists processes reusing a persistent `sysinfo::System` without resolving listening TCP ports.
pub fn list_processes_light_with_system(
    sys_slot: &mut Option<System>,
) -> Result<Vec<ProcessInfo>, PlatformError> {
    list_processes_inner(sys_slot, false)
}

fn list_processes_inner(
    sys_slot: &mut Option<System>,
    include_ports: bool,
) -> Result<Vec<ProcessInfo>, PlatformError> {
    let sys = match sys_slot {
        Some(s) => s,
        None => {
            let created = System::new().map_err(|e| PlatformError::System(e.to_string()))?;
            *sys_slot = Some(created);
            sys_slot
                .as_mut()
                .ok_or_else(|| PlatformError::System("missing System instance".to_string()))?
        }
    };
    let refresh = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_disk_usage()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cwd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    let ports_by_pid = if include_ports {
        let pids: Vec<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
        collect_listening_ports_by_pid(&pids)
    } else {
        std::collections::HashMap::new()
    };

    let mut out = Vec::with_capacity(sys.processes().len());
    for (sys_pid, proc_entry) in sys.processes() {
        let pid = sys_pid.as_u32();
        let proc_stat = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| parse_proc_stat(&s));

        let ppid = proc_stat
            .as_ref()
            .map(|st| st.ppid)
            .or_else(|| proc_entry.parent().map(|p| p.as_u32()));
        let pgid = proc_stat.as_ref().map(|st| st.pgid);
        let status = proc_stat
            .as_ref()
            .map(ProcStat::process_status)
            .unwrap_or_else(|| map_sysinfo_status(proc_entry.status()));

        let cwd = proc_entry
            .cwd()
            .map(PathBuf::from)
            .or_else(|| fs::read_link(format!("/proc/{pid}/cwd")).ok());

        let name = proc_entry.name().to_string_lossy().into_owned();
        let cmd: Vec<String> = proc_entry
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let exe = proc_entry.exe().map(PathBuf::from);
        let listening_ports = ports_by_pid.get(&pid).cloned().unwrap_or_default();

        out.push(ProcessInfo {
            pid,
            ppid,
            pgid,
            name,
            cmd,
            exe,
            cwd,
            status,
            cpu_percent: proc_entry.cpu_usage(),
            memory_bytes: proc_entry.memory(),
            written_bytes: proc_entry.disk_usage().total_written_bytes,
            start_time_secs: proc_entry.start_time(),
            run_time_secs: proc_entry.run_time(),
            listening_ports,
        });
    }

    Ok(out)
}

/// Returns `true` if `/proc/<pid>` exists and is not a terminated zombie/dead process.
pub fn is_process_alive(pid: u32) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if !proc_dir.exists() {
        return false;
    }
    if let Ok(stat_raw) = fs::read_to_string(proc_dir.join("stat"))
        && let Some(stat) = parse_proc_stat(&stat_raw)
    {
        return !matches!(stat.state, 'Z' | 'X' | 'x');
    }
    true
}

/// Sends a POSIX signal to `pid` via `nix::sys::signal::kill`.
pub fn send_signal(pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
    let raw_pid = i32::try_from(pid).map_err(|_| PlatformError::SignalFailed {
        pid,
        reason: "PID exceeds i32::MAX".to_string(),
    })?;
    let nix_sig = to_nix_signal(signal);
    kill(Pid::from_raw(raw_pid), nix_sig).map_err(|e| PlatformError::SignalFailed {
        pid,
        reason: e.to_string(),
    })
}

/// Sends a POSIX signal to process group `pgid` via `nix::sys::signal::killpg`.
pub fn send_signal_pgid(pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
    let raw_pgid = i32::try_from(pgid).map_err(|_| PlatformError::SignalFailed {
        pid: pgid,
        reason: "PGID exceeds i32::MAX".to_string(),
    })?;
    let nix_sig = to_nix_signal(signal);
    killpg(Pid::from_raw(raw_pgid), nix_sig).map_err(|e| PlatformError::SignalFailed {
        pid: pgid,
        reason: e.to_string(),
    })
}

fn to_nix_signal(signal: SignalKind) -> Signal {
    match signal {
        SignalKind::SigTerm => Signal::SIGTERM,
        SignalKind::SigKill => Signal::SIGKILL,
        SignalKind::SigChld => Signal::SIGCHLD,
    }
}
