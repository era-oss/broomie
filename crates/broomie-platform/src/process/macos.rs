use std::collections::HashMap;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::io::Read;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
const LSOF_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(target_os = "macos")]
const OSASCRIPT_QUIT_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(any(target_os = "macos", all(test, unix)))]
const MAX_LSOF_STDOUT_BYTES: u64 = 16 * 1024 * 1024;

/// Builds the argument vector for `/usr/bin/osascript` to ask a GUI `.app` to quit cleanly
/// without interpolating `app_name` into AppleScript source text.
pub fn macos_osascript_quit_args(app_name: &str) -> [&str; 8] {
    [
        "-e",
        "on run argv",
        "-e",
        "tell application (item 1 of argv) to quit",
        "-e",
        "end run",
        "--",
        app_name,
    ]
}

#[cfg(target_os = "macos")]
fn wait_child_status_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    drop(child.kill());
                    drop(child.wait());
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                return None;
            }
        }
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn run_command_stdout_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout.take(MAX_LSOF_STDOUT_BYTES);
        drop(limited.read_to_end(&mut buf));
        buf
    });

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let bytes = reader_handle.join().ok()?;
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    drop(child.kill());
                    drop(child.wait());
                    // Detach reader without blocking in case a descendant inherited stdout.
                    drop(reader_handle);
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                drop(reader_handle);
                return None;
            }
        }
    }
}

/// Parses `lsof -nP -iTCP -sTCP:LISTEN -Fpn` output into `pid -> sorted listening ports`.
pub fn parse_lsof_ports(output: &str) -> HashMap<u32, Vec<u16>> {
    let mut result: HashMap<u32, Vec<u16>> = HashMap::new();
    let mut current_pid: Option<u32> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(pid_str) = trimmed.strip_prefix('p') {
            current_pid = pid_str.parse::<u32>().ok();
        } else if let Some(name_str) = trimmed.strip_prefix('n')
            && let Some(pid) = current_pid
            && let Some((_, port_part)) = name_str.rsplit_once(':')
        {
            let port_clean = port_part.split_whitespace().next().unwrap_or(port_part);
            if let Ok(port) = port_clean.parse::<u16>()
                && port > 0
            {
                let entry = result.entry(pid).or_default();
                if !entry.contains(&port) {
                    entry.push(port);
                }
            }
        }
    }

    for ports in result.values_mut() {
        ports.sort_unstable();
    }
    result
}

#[cfg(target_os = "macos")]
mod native {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::process::Command;

    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    use super::{
        LSOF_TIMEOUT, OSASCRIPT_QUIT_TIMEOUT, macos_osascript_quit_args, parse_lsof_ports,
        run_command_stdout_with_timeout, wait_child_status_with_timeout,
    };
    use crate::error::PlatformError;
    use crate::process::{ProcessInfo, SignalKind, map_sysinfo_status};

    pub fn list_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
        let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
        list_processes_with_system(&mut sys)
    }

    pub fn list_processes_light() -> Result<Vec<ProcessInfo>, PlatformError> {
        let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
        list_processes_light_with_system(&mut sys)
    }

    pub fn list_processes_with_system(
        sys_slot: &mut Option<System>,
    ) -> Result<Vec<ProcessInfo>, PlatformError> {
        list_processes_inner(sys_slot, true)
    }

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
            collect_lsof_ports()
        } else {
            HashMap::new()
        };
        let mut out = Vec::with_capacity(sys.processes().len());

        for (sys_pid, proc_entry) in sys.processes() {
            let pid = sys_pid.as_u32();
            let ppid = proc_entry.parent().map(|p| p.as_u32());
            let pgid = i32::try_from(pid)
                .ok()
                .and_then(|raw| nix::unistd::getpgid(Some(Pid::from_raw(raw))).ok())
                .map(|g| g.as_raw().cast_unsigned());

            out.push(ProcessInfo {
                pid,
                ppid,
                pgid,
                name: proc_entry.name().to_string_lossy().into_owned(),
                cmd: proc_entry
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect(),
                exe: proc_entry.exe().map(PathBuf::from),
                cwd: proc_entry.cwd().map(PathBuf::from),
                status: map_sysinfo_status(proc_entry.status()),
                cpu_percent: proc_entry.cpu_usage(),
                memory_bytes: proc_entry.memory(),
                written_bytes: proc_entry.disk_usage().total_written_bytes,
                start_time_secs: proc_entry.start_time(),
                run_time_secs: proc_entry.run_time(),
                listening_ports: ports_by_pid.get(&pid).cloned().unwrap_or_default(),
            });
        }
        Ok(out)
    }

    pub fn is_process_alive(pid: u32) -> bool {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        // Sending signal 0 checks existence without delivering a signal; EPERM means the process
        // exists and belongs to another user (e.g. root).
        matches!(
            kill(Pid::from_raw(raw_pid), None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
    }

    pub fn send_signal(pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        let raw_pid = i32::try_from(pid).map_err(|_| PlatformError::SignalFailed {
            pid,
            reason: "PID exceeds i32::MAX".to_string(),
        })?;
        kill(Pid::from_raw(raw_pid), to_nix_signal(signal)).map_err(|e| {
            PlatformError::SignalFailed {
                pid,
                reason: e.to_string(),
            }
        })
    }

    pub fn request_graceful_app_quit(app_name: &str) -> Result<bool, PlatformError> {
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args(macos_osascript_quit_args(app_name))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(_) => return Ok(false),
        };
        Ok(
            wait_child_status_with_timeout(&mut child, OSASCRIPT_QUIT_TIMEOUT)
                .is_some_and(|status| status.success()),
        )
    }

    pub fn send_signal_pgid(pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        let raw_pgid = i32::try_from(pgid).map_err(|_| PlatformError::SignalFailed {
            pid: pgid,
            reason: "PGID exceeds i32::MAX".to_string(),
        })?;
        killpg(Pid::from_raw(raw_pgid), to_nix_signal(signal)).map_err(|e| {
            PlatformError::SignalFailed {
                pid: pgid,
                reason: e.to_string(),
            }
        })
    }

    fn to_nix_signal(signal: SignalKind) -> Signal {
        match signal {
            SignalKind::SigTerm => Signal::SIGTERM,
            SignalKind::SigKill => Signal::SIGKILL,
            SignalKind::SigChld => Signal::SIGCHLD,
        }
    }

    fn collect_lsof_ports() -> HashMap<u32, Vec<u16>> {
        let mut cmd = Command::new("lsof");
        cmd.args(["-nP", "-iTCP", "-sTCP:LISTEN", "-Fpn"]);
        let Some(stdout) = run_command_stdout_with_timeout(&mut cmd, LSOF_TIMEOUT) else {
            return HashMap::new();
        };
        parse_lsof_ports(&stdout)
    }
}

#[cfg(target_os = "macos")]
pub use native::{
    is_process_alive, list_processes, list_processes_light, list_processes_light_with_system,
    list_processes_with_system, request_graceful_app_quit, send_signal, send_signal_pgid,
};

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn lsof_timeout_helper_kills_stalled_subprocess() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 10"]);
        let started = Instant::now();
        let out = run_command_stdout_with_timeout(&mut cmd, Duration::from_millis(80));
        assert!(out.is_none(), "stalled subprocess must time out");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout helper must abort promptly"
        );
    }

    #[test]
    fn lsof_timeout_helper_captures_fast_output() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf 'p101\\nn127.0.0.1:3000\\n'"]);
        let out = run_command_stdout_with_timeout(&mut cmd, Duration::from_secs(2))
            .expect("fast command should return stdout");
        let ports = parse_lsof_ports(&out);
        assert_eq!(ports.get(&101), Some(&vec![3000]));
    }

    #[test]
    fn osascript_quit_args_passes_app_name_via_argv_only() {
        let args = macos_osascript_quit_args("Google Chrome\" & do shell script \"id");
        assert_eq!(args[6], "--");
        assert_eq!(args[7], "Google Chrome\" & do shell script \"id");
        assert!(args[3].contains("item 1 of argv"));
    }
}
