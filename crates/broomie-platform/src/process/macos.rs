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
fn kill_child_group(child: &mut std::process::Child) {
    if let Ok(pgid) = i32::try_from(child.id())
        && pgid > 0
    {
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        )
        .ok();
    }
    drop(child.kill());
    drop(child.wait());
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn run_command_stdout_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<String> {
    use std::os::unix::process::CommandExt;

    const POST_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_millis(150);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Place the child in its own process group so timeout/error kills descendants too.
        .process_group(0);
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout.take(MAX_LSOF_STDOUT_BYTES);
        drop(limited.read_to_end(&mut buf));
        drop(tx.send(buf));
    });

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let bytes = rx.recv_timeout(POST_EXIT_DRAIN_TIMEOUT).ok()?;
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    kill_child_group(&mut child);
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                kill_child_group(&mut child);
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

    /// Queries the real owning UID (`pbi_uid`) of `pid` natively via `libproc`'s
    /// `proc_pidinfo(PROC_PIDTBSDINFO)` syscall wrapper without spawning subprocesses.
    #[cfg(target_os = "macos")]
    pub fn macos_pid_uid(pid: u32) -> Option<u32> {
        let raw_pid = libc::c_int::try_from(pid).ok()?;
        if raw_pid <= 0 {
            return None;
        }
        // SAFETY: `libc::proc_bsdinfo` is a C POD struct valid when zero-initialized.
        let mut bsd_info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let bsd_size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: `bsd_info` provides `bsd_size` writable bytes for `PROC_PIDTBSDINFO`.
        let bsd_ret = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::addr_of_mut!(bsd_info).cast::<libc::c_void>(),
                bsd_size,
            )
        };
        if bsd_ret == bsd_size {
            Some(bsd_info.pbi_uid)
        } else {
            None
        }
    }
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

    pub fn inspect_process_light(pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
        let mut sys = Some(System::new().map_err(|e| PlatformError::System(e.to_string()))?);
        inspect_process_light_with_system(&mut sys, pid)
    }

    pub fn inspect_process_light_with_system(
        sys_slot: &mut Option<System>,
        pid: u32,
    ) -> Result<Option<ProcessInfo>, PlatformError> {
        if pid == 0 || !is_process_alive(pid) {
            return Ok(None);
        }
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
        let sys_pid = sysinfo::Pid::from_u32(pid);
        let refresh = ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always);
        let updated =
            sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), false, refresh);
        if updated == 0 {
            return Ok(None);
        }
        let Some(proc_entry) = sys.process(sys_pid) else {
            return Ok(None);
        };
        let ppid = proc_entry.parent().map(|p| p.as_u32());
        let pgid = i32::try_from(pid)
            .ok()
            .and_then(|raw| nix::unistd::getpgid(Some(Pid::from_raw(raw))).ok())
            .map(|g| g.as_raw().cast_unsigned());

        Ok(Some(ProcessInfo {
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
        if raw_pid <= 0 {
            return false;
        }
        let mut short_info: libc::proc_bsdshortinfo =
            // SAFETY: `proc_bsdshortinfo` is a C POD struct valid when zero-initialized.
            unsafe { std::mem::zeroed() };
        let expected_size =
            i32::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>()).unwrap_or(i32::MAX);
        // SAFETY: `short_info` is writable for `expected_size` bytes.
        let ret = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                (&mut short_info as *mut libc::proc_bsdshortinfo).cast(),
                expected_size,
            )
        };
        if ret == expected_size {
            return short_info.pbsi_status != libc::SZOMB;
        }
        // Fallback when `proc_pidinfo` fails due to privilege restrictions (`EPERM`), while still
        // rejecting `ESRCH` / invalid PIDs.
        matches!(
            kill(Pid::from_raw(raw_pid), None),
            Ok(()) | Err(nix::errno::Errno::EPERM)
        )
    }

    pub fn is_realtime_scheduled(pid: u32) -> bool {
        const POLICY_RR: i32 = 2;
        const POLICY_FIFO: i32 = 4;
        const BASEPRI_REALTIME: i32 = 97;
        const PROC_PIDLISTTHREADS: libc::c_int = 6;

        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }

        let mut task_info: libc::proc_taskinfo =
            // SAFETY: `proc_taskinfo` is a C POD struct valid when zero-initialized.
            unsafe { std::mem::zeroed() };
        let task_size =
            i32::try_from(std::mem::size_of::<libc::proc_taskinfo>()).unwrap_or(i32::MAX);
        // SAFETY: `task_info` is writable for `task_size` bytes.
        let ret = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTASKINFO,
                0,
                (&mut task_info as *mut libc::proc_taskinfo).cast(),
                task_size,
            )
        };
        if ret <= 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                return true;
            }
            return false;
        }
        if matches!(task_info.pti_policy, POLICY_RR | POLICY_FIFO) {
            return true;
        }

        // Also check per-thread Mach scheduling policy/priority (catches CoreAudio/realtime threads).
        let mut thread_ids = [0u64; 256];
        let buf_bytes = i32::try_from(std::mem::size_of_val(&thread_ids)).unwrap_or(i32::MAX);
        // SAFETY: `thread_ids` is a writable `u64` array of `buf_bytes` bytes.
        let list_bytes = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                PROC_PIDLISTTHREADS,
                0,
                thread_ids.as_mut_ptr().cast(),
                buf_bytes,
            )
        };
        if list_bytes <= 0 {
            return false;
        }
        let count = (list_bytes as usize / std::mem::size_of::<u64>()).min(thread_ids.len());
        let th_size =
            i32::try_from(std::mem::size_of::<libc::proc_threadinfo>()).unwrap_or(i32::MAX);
        for &tid in &thread_ids[..count] {
            let mut th_info: libc::proc_threadinfo =
                // SAFETY: `proc_threadinfo` is a C POD struct valid when zero-initialized.
                unsafe { std::mem::zeroed() };
            // SAFETY: `th_info` is writable for `th_size` bytes.
            let th_ret = unsafe {
                libc::proc_pidinfo(
                    raw_pid,
                    libc::PROC_PIDTHREADINFO,
                    tid,
                    (&mut th_info as *mut libc::proc_threadinfo).cast(),
                    th_size,
                )
            };
            if th_ret == th_size
                && (matches!(th_info.pth_policy, POLICY_RR | POLICY_FIFO)
                    || th_info.pth_priority >= BASEPRI_REALTIME
                    || th_info.pth_curpri >= BASEPRI_REALTIME)
            {
                return true;
            }
        }
        false
    }

    pub fn matches_live_process_identity(proc_info: &ProcessInfo) -> bool {
        let Ok(raw_pid) = i32::try_from(proc_info.pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }

        let mut bsd_info: libc::proc_bsdinfo =
            // SAFETY: `proc_bsdinfo` is a C POD struct valid when zero-initialized.
            unsafe { std::mem::zeroed() };
        let bsd_size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(i32::MAX);
        // SAFETY: `bsd_info` is writable for `bsd_size` bytes.
        let bsd_ret = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut bsd_info as *mut libc::proc_bsdinfo).cast(),
                bsd_size,
            )
        };
        if bsd_ret == bsd_size {
            if bsd_info.pbi_start_tvsec > 0
                && proc_info.start_time_secs > 0
                && bsd_info.pbi_start_tvsec.abs_diff(proc_info.start_time_secs) > 2
            {
                return false;
            }
            let live_name = c_char_array_to_string(&bsd_info.pbi_name);
            let live_comm = c_char_array_to_string(&bsd_info.pbi_comm);
            let any_name = !live_name.is_empty() || !live_comm.is_empty();
            if any_name
                && !crate::process::live_process_name_matches(&proc_info.name, &live_name)
                && !crate::process::live_process_name_matches(&proc_info.name, &live_comm)
            {
                return false;
            }
            return true;
        }

        let mut name_buf: [libc::c_char; 64] = [0; 64];
        let buf_len = u32::try_from(name_buf.len()).unwrap_or(64);
        // SAFETY: `name_buf` is writable for `buf_len` bytes.
        let name_ret = unsafe { libc::proc_name(raw_pid, name_buf.as_mut_ptr().cast(), buf_len) };
        if name_ret > 0 {
            let live_name = c_char_array_to_string(&name_buf);
            if !live_name.is_empty()
                && !crate::process::live_process_name_matches(&proc_info.name, &live_name)
            {
                return false;
            }
        }

        let max_path = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).unwrap_or(4096);
        let mut path_buf = vec![0u8; max_path];
        let path_len = u32::try_from(path_buf.len()).unwrap_or(4096);
        // SAFETY: `path_buf` is writable for `path_len` bytes.
        let path_ret =
            unsafe { libc::proc_pidpath(raw_pid, path_buf.as_mut_ptr().cast(), path_len) };
        if path_ret > 0
            && let Ok(len) = usize::try_from(path_ret)
            && let Some(slice) = path_buf.get(..len)
        {
            let exe_path = String::from_utf8_lossy(slice);
            if let Some(file_name) = std::path::Path::new(exe_path.as_ref())
                .file_name()
                .and_then(|s| s.to_str())
                && !crate::process::live_process_name_matches(&proc_info.name, file_name)
            {
                return false;
            }
        }
        true
    }

    fn c_char_array_to_string(buf: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .copied()
            .take_while(|&ch| ch != 0)
            .map(|ch| ch.to_ne_bytes()[0])
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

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
        if raw_pgid <= 0 {
            return Err(PlatformError::SignalFailed {
                pid: pgid,
                reason: "PGID must be positive".to_string(),
            });
        }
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
            SignalKind::SigInt => Signal::SIGINT,
            SignalKind::SigKill => Signal::SIGKILL,
            SignalKind::SigChld => Signal::SIGCHLD,
            SignalKind::SigStop => Signal::SIGSTOP,
            SignalKind::SigCont => Signal::SIGCONT,
        }
    }

    pub fn collect_listening_ports_by_pid(pids: &[u32]) -> HashMap<u32, Vec<u16>> {
        if pids.is_empty() {
            return HashMap::new();
        }
        let wanted: std::collections::HashSet<u32> = pids.iter().copied().collect();
        let mut ports = collect_lsof_ports();
        ports.retain(|pid, _| wanted.contains(pid));
        ports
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
    collect_listening_ports_by_pid, inspect_process_light, inspect_process_light_with_system,
    is_process_alive, is_realtime_scheduled, list_processes, list_processes_light,
    list_processes_light_with_system, list_processes_with_system, macos_pid_uid,
    matches_live_process_identity, request_graceful_app_quit, send_signal, send_signal_pgid,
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
            started.elapsed() < Duration::from_secs(5),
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
