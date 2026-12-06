use std::collections::HashMap;

/// Parses `netstat -ano -p TCP` output into `pid -> sorted listening ports` (testable on all OSes).
pub fn parse_netstat_listening_ports(output: &str) -> HashMap<u32, Vec<u16>> {
    let mut result: HashMap<u32, Vec<u16>> = HashMap::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if !fields[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if !fields[3].eq_ignore_ascii_case("LISTENING") {
            continue;
        }
        let Some((_, port_str)) = fields[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let Ok(pid) = fields[4].parse::<u32>() else {
            continue;
        };
        if port > 0 && pid > 0 {
            let entry = result.entry(pid).or_default();
            if !entry.contains(&port) {
                entry.push(port);
            }
        }
    }
    for ports in result.values_mut() {
        ports.sort_unstable();
    }
    result
}

#[cfg(target_os = "windows")]
mod native {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, GetLastError,
        INVALID_HANDLE_VALUE, STILL_ACTIVE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        TerminateProcess,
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

        let ppid_snapshot = snapshot_ppid_map();
        let ports_by_pid = if include_ports {
            collect_listening_ports_tcp()
        } else {
            HashMap::new()
        };
        let mut out = Vec::with_capacity(sys.processes().len());

        for (sys_pid, proc_entry) in sys.processes() {
            let pid = sys_pid.as_u32();
            let ppid = proc_entry
                .parent()
                .map(|p| p.as_u32())
                .or_else(|| ppid_snapshot.get(&pid).copied());

            out.push(ProcessInfo {
                pid,
                ppid,
                pgid: None,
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
        // SAFETY: OpenProcess returns null on failure and a valid handle on success.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            // ERROR_ACCESS_DENIED means the process exists but is protected/elevated.
            // SAFETY: GetLastError reads thread-local error code with no preconditions.
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is valid and `exit_code` points to initialized u32.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        // SAFETY: `handle` must be closed.
        unsafe {
            CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }

    pub fn send_signal(pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        match signal {
            SignalKind::SigChld => Err(PlatformError::Unsupported(
                "SIGCHLD is a POSIX-only signal".to_string(),
            )),
            SignalKind::SigTerm => {
                if request_graceful_close(pid)? {
                    Ok(())
                } else {
                    Err(PlatformError::SignalFailed {
                        pid,
                        reason: "graceful close rejected or timed out; force quit required"
                            .to_string(),
                    })
                }
            }
            SignalKind::SigKill => {
                // SAFETY: OpenProcess returns null on failure and a valid handle on success.
                let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
                if handle.is_null() {
                    return Err(PlatformError::SignalFailed {
                        pid,
                        reason: std::io::Error::last_os_error().to_string(),
                    });
                }
                // SAFETY: `handle` has PROCESS_TERMINATE rights.
                let ok = unsafe { TerminateProcess(handle, 1) };
                let err = std::io::Error::last_os_error();
                // SAFETY: `handle` must be closed.
                unsafe {
                    CloseHandle(handle);
                }
                if ok == 0 {
                    return Err(PlatformError::SignalFailed {
                        pid,
                        reason: err.to_string(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Sends a graceful close request via `taskkill /PID <pid>` (without `/F`) with a 3s timeout.
    pub fn request_graceful_close(pid: u32) -> Result<bool, PlatformError> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let pid_str = pid.to_string();
        let mut child = Command::new("taskkill")
            .args(["/PID", &pid_str])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| PlatformError::SignalFailed {
                pid,
                reason: e.to_string(),
            })?;

        let started = Instant::now();
        let timeout = Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.success()),
                Ok(None) => {
                    if started.elapsed() >= timeout {
                        drop(child.kill());
                        drop(child.wait());
                        return Ok(false);
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(PlatformError::SignalFailed {
                        pid,
                        reason: e.to_string(),
                    });
                }
            }
        }
    }

    pub fn send_signal_pgid(pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(format!(
            "Unix PGID signaling ({pgid}) is not applicable on Windows; use terminate_tree"
        )))
    }

    fn snapshot_ppid_map() -> HashMap<u32, u32> {
        let mut map = HashMap::new();
        // SAFETY: CreateToolhelp32Snapshot takes plain flags and PID=0.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }

        // SAFETY: PROCESSENTRY32W is POD and `dwSize` is initialized before Process32FirstW.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        // SAFETY: `snap` is valid and `entry.dwSize` is set.
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                // SAFETY: `snap` and `entry` remain valid for iteration.
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }

        // SAFETY: `snap` was opened by CreateToolhelp32Snapshot.
        unsafe {
            CloseHandle(snap);
        }
        map
    }

    fn collect_listening_ports_tcp() -> HashMap<u32, Vec<u16>> {
        let mut result: HashMap<u32, Vec<u16>> = HashMap::new();
        collect_tcp_table_ports::<MIB_TCPROW_OWNER_PID, _>(
            AF_INET as u32,
            std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            &mut result,
            |row| {
                (
                    row.dwOwningPid,
                    u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                )
            },
        );
        collect_tcp_table_ports::<MIB_TCP6ROW_OWNER_PID, _>(
            AF_INET6 as u32,
            std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            &mut result,
            |row| {
                (
                    row.dwOwningPid,
                    u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                )
            },
        );
        for ports in result.values_mut() {
            ports.sort_unstable();
        }
        result
    }

    fn collect_tcp_table_ports<Row: Copy, F>(
        af: u32,
        header_size: usize,
        result: &mut HashMap<u32, Vec<u16>>,
        extract: F,
    ) where
        F: Fn(&Row) -> (u32, u16),
    {
        let mut size: u32 = 0;
        // SAFETY: Querying required buffer size with null pointer is explicitly supported.
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
        }
        if size == 0 {
            return;
        }

        let mut buf = Vec::new();
        let mut status = ERROR_INSUFFICIENT_BUFFER;
        for _ in 0..4 {
            buf.resize(size as usize, 0);
            // SAFETY: `buf` has length `size`, and `GetExtendedTcpTable` writes up to `size` bytes.
            status = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    af,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                break;
            }
        }
        if status != 0 || buf.len() < std::mem::size_of::<u32>() {
            return;
        }

        // SAFETY: `buf` starts with `dwNumEntries` (`u32`) followed by `Row` entries.
        let num_entries = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
        let row_size = std::mem::size_of::<Row>();

        for idx in 0..num_entries {
            let Some(offset) = idx
                .checked_mul(row_size)
                .and_then(|n| header_size.checked_add(n))
            else {
                break;
            };
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: Bounds checked (`offset + row_size <= buf.len()`).
            let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<Row>()) };
            let (pid, port) = extract(&row);
            if port > 0 && pid > 0 {
                let entry = result.entry(pid).or_default();
                if !entry.contains(&port) {
                    entry.push(port);
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use native::{
    is_process_alive, list_processes, list_processes_light, list_processes_light_with_system,
    list_processes_with_system, request_graceful_close, send_signal, send_signal_pgid,
};
