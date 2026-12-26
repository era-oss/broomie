#[path = "linux_parsers.rs"]
mod parsers;

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;

use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::error::PlatformError;
use crate::process::{ProcessInfo, SignalKind, map_sysinfo_status};

pub use parsers::{
    ProcStat, collect_listening_ports_by_pid, parse_proc_net_tcp, parse_proc_stat,
    parse_proc_stat_fields, proc_stat_state_to_status,
};

fn read_proc_stat_into(pid: u32, path_buf: &mut String, stat_buf: &mut String) -> bool {
    path_buf.clear();
    if write!(path_buf, "/proc/{pid}/stat").is_err() {
        return false;
    }
    stat_buf.clear();
    fs::File::open(path_buf.as_str())
        .and_then(|mut f| f.read_to_string(stat_buf))
        .is_ok()
}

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

/// Inspects a single process by `pid` on Linux without scanning `/proc/*/fd` or refreshing
/// unrelated processes.
pub fn inspect_process_light(pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
    let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
    inspect_process_light_with_system(&mut sys, pid)
}

/// Inspects a single process by `pid` reusing a persistent `sysinfo::System` without scanning
/// `/proc/*/fd` or refreshing unrelated processes.
pub fn inspect_process_light_with_system(
    sys_slot: &mut Option<System>,
    pid: u32,
) -> Result<Option<ProcessInfo>, PlatformError> {
    if pid == 0 {
        return Ok(None);
    }
    let sys_pid = sysinfo::Pid::from_u32(pid);
    let mut stat_path = String::with_capacity(32);
    let mut stat_raw = String::with_capacity(512);
    if !read_proc_stat_into(pid, &mut stat_path, &mut stat_raw) {
        if let Some(sys) = sys_slot.as_mut()
            && sys.process(sys_pid).is_some()
        {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[sys_pid]),
                true,
                ProcessRefreshKind::nothing(),
            );
        }
        return Ok(None);
    }
    let proc_stat = parse_proc_stat(&stat_raw);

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
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_cwd(UpdateKind::Always);
    let updated =
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    if updated == 0 {
        if let Some(st) = proc_stat
            && matches!(st.state, 'Z' | 'X' | 'x')
        {
            let status = st.process_status();
            return Ok(Some(ProcessInfo {
                pid,
                ppid: Some(st.ppid),
                pgid: Some(st.pgid),
                name: st.comm,
                cmd: Vec::new(),
                exe: None,
                cwd: None,
                status,
                cpu_percent: 0.0,
                memory_bytes: 0,
                written_bytes: 0,
                start_time_secs: 0,
                run_time_secs: 0,
                listening_ports: Vec::new(),
            }));
        }
        return Ok(None);
    }
    let Some(proc_entry) = sys.process(sys_pid) else {
        return Ok(None);
    };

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

    Ok(Some(ProcessInfo {
        pid,
        ppid,
        pgid,
        name: proc_entry.name().to_string_lossy().into_owned(),
        cmd: proc_entry
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        exe: proc_entry.exe().map(PathBuf::from),
        cwd,
        status,
        cpu_percent: proc_entry.cpu_usage(),
        memory_bytes: proc_entry.memory(),
        written_bytes: proc_entry.disk_usage().total_written_bytes,
        start_time_secs: proc_entry.start_time(),
        run_time_secs: proc_entry.run_time(),
        listening_ports: Vec::new(),
    }))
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
        let ppid = proc_entry.parent().map(|p| p.as_u32());
        let pgid = i32::try_from(pid)
            .ok()
            .and_then(|raw| nix::unistd::getpgid(Some(Pid::from_raw(raw))).ok())
            .map(|g| g.as_raw().cast_unsigned());
        let status = map_sysinfo_status(proc_entry.status());

        let cwd = proc_entry.cwd().map(PathBuf::from);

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
    if pid == 0 {
        return false;
    }
    let stat_path = format!("/proc/{pid}/stat");
    match fs::read_to_string(&stat_path) {
        Ok(stat_raw) => {
            parse_proc_stat(&stat_raw).is_none_or(|stat| !matches!(stat.state, 'Z' | 'X' | 'x'))
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                || err.raw_os_error() == Some(libc::ESRCH) =>
        {
            false
        }
        Err(_) => true,
    }
}

/// Sends a POSIX signal to `pid` via `nix::sys::signal::kill`.
pub fn send_signal(pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
    let raw_pid = i32::try_from(pid).map_err(|_| PlatformError::SignalFailed {
        pid,
        reason: "PID exceeds i32::MAX".to_string(),
    })?;
    if raw_pid <= 0 {
        return Err(PlatformError::SignalFailed {
            pid,
            reason: "PID must be positive".to_string(),
        });
    }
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
    if raw_pgid <= 0 {
        return Err(PlatformError::SignalFailed {
            pid: pgid,
            reason: "PGID must be positive".to_string(),
        });
    }
    let nix_sig = to_nix_signal(signal);
    killpg(Pid::from_raw(raw_pgid), nix_sig).map_err(|e| PlatformError::SignalFailed {
        pid: pgid,
        reason: e.to_string(),
    })
}

fn to_nix_signal(signal: SignalKind) -> Signal {
    match signal {
        SignalKind::SigTerm => Signal::SIGTERM,
        SignalKind::SigInt => Signal::SIGINT,
        SignalKind::SigKill => Signal::SIGKILL,
        SignalKind::SigChld => Signal::SIGCHLD,
        SignalKind::SigStop => Signal::SIGSTOP,
        SignalKind::SigCont => Signal::SIGCONT,
    }
}

/// Requests a graceful application-level quit on Linux via D-Bus
/// `org.freedesktop.Application.Quit` when an application ID is detected and verified to be
/// owned by `proc_info.pid` (never killing an inherited terminal/IDE session), falling back to
/// `SIGTERM` on the target PID.
pub fn request_graceful_app_quit(proc_info: &ProcessInfo) -> Result<bool, PlatformError> {
    let procs = list_processes_light()?;
    let protected = crate::process::compute_protected_ancestors(std::process::id(), &procs);
    crate::process::ensure_not_protected(proc_info.pid, &protected)?;

    if let Some(app_id) = detect_freedesktop_app_id(proc_info)
        && verify_dbus_name_owned_by_pid(&app_id, proc_info.pid, &protected)
    {
        let obj_path = format!("/{}", app_id.replace('.', "/").replace('-', "_"));
        let args = [
            std::ffi::OsStr::new("call"),
            std::ffi::OsStr::new("--session"),
            std::ffi::OsStr::new("--dest"),
            std::ffi::OsStr::new(app_id.as_str()),
            std::ffi::OsStr::new("--object-path"),
            std::ffi::OsStr::new(obj_path.as_str()),
            std::ffi::OsStr::new("--method"),
            std::ffi::OsStr::new("org.freedesktop.Application.Quit"),
        ];
        if let Ok(out) = crate::cmd::run_command_bounded_os(
            "gdbus",
            &args,
            &[],
            std::time::Duration::from_secs(1),
            4096,
        ) && out.status.success()
        {
            return Ok(true);
        }
    }

    send_signal(proc_info.pid, SignalKind::SigTerm)?;
    Ok(true)
}

fn verify_dbus_name_owned_by_pid(app_id: &str, target_pid: u32, protected_pids: &[u32]) -> bool {
    let args = [
        std::ffi::OsStr::new("call"),
        std::ffi::OsStr::new("--session"),
        std::ffi::OsStr::new("--dest"),
        std::ffi::OsStr::new("org.freedesktop.DBus"),
        std::ffi::OsStr::new("--object-path"),
        std::ffi::OsStr::new("/org/freedesktop/DBus"),
        std::ffi::OsStr::new("--method"),
        std::ffi::OsStr::new("org.freedesktop.DBus.GetConnectionUnixProcessID"),
        std::ffi::OsStr::new(app_id),
    ];
    let Ok(out) = crate::cmd::run_command_bounded_os(
        "gdbus",
        &args,
        &[],
        std::time::Duration::from_secs(1),
        4096,
    ) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Some(owner_pid) = parse_dbus_connection_unix_pid(&String::from_utf8_lossy(&out.stdout))
    else {
        return false;
    };
    owner_pid == target_pid && !protected_pids.contains(&owner_pid)
}

pub(crate) fn parse_dbus_connection_unix_pid(stdout: &str) -> Option<u32> {
    // `gdbus` emits `(uint32 12345,)`.
    let inner = stdout
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?
        .trim()
        .trim_end_matches(',')
        .trim();
    let pid_str = inner.strip_prefix("uint32")?.trim();
    pid_str.parse::<u32>().ok().filter(|&p| p > 0)
}

pub(crate) fn is_valid_dbus_app_id(candidate: &str) -> bool {
    if candidate.is_empty()
        || candidate.len() > 255
        || candidate.starts_with('-')
        || candidate.starts_with('.')
        || candidate.ends_with('.')
    {
        return false;
    }
    let segments: Vec<&str> = candidate.split('.').collect();
    if segments.len() < 3 {
        return false;
    }
    segments.iter().all(|seg| {
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return false;
        }
        bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

fn detect_freedesktop_app_id(proc_info: &ProcessInfo) -> Option<String> {
    if let Ok(env_bytes) = fs::read(format!("/proc/{}/environ", proc_info.pid)) {
        for entry in env_bytes.split(|&b| b == 0) {
            if let Ok(text) = std::str::from_utf8(entry) {
                if let Some(id) = text.strip_prefix("FLATPAK_ID=") {
                    let trimmed = id.trim();
                    if is_valid_dbus_app_id(trimmed) {
                        return Some(trimmed.to_string());
                    }
                }
                if let Some(desktop_path) = text.strip_prefix("GIO_LAUNCHED_DESKTOP_FILE=")
                    && let Some(file_name) = std::path::Path::new(desktop_path).file_name()
                {
                    let raw = file_name.to_string_lossy();
                    let app_id = raw.strip_suffix(".desktop").unwrap_or(&raw).trim();
                    if is_valid_dbus_app_id(app_id) {
                        return Some(app_id.to_string());
                    }
                }
            }
        }
    }

    if is_valid_dbus_app_id(&proc_info.name) {
        return Some(proc_info.name.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_process_alive_returns_false_for_pid_zero_and_signals_reject_zero() {
        assert!(!is_process_alive(0));
        assert!(is_process_alive(std::process::id()));
        assert!(send_signal(0, SignalKind::SigTerm).is_err());
        assert!(send_signal_pgid(0, SignalKind::SigTerm).is_err());
        assert!(send_signal(u32::MAX, SignalKind::SigTerm).is_err());
        assert!(send_signal_pgid(u32::MAX, SignalKind::SigTerm).is_err());
    }
}
