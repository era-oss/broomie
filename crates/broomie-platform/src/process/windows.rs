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
    use std::sync::Mutex;

    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, FreeLibrary, GetLastError,
        HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, STILL_ACTIVE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{
        ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, CREATE_NEW_PROCESS_GROUP,
        CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcessId, GetExitCodeProcess,
        GetPriorityClass, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_TERMINATE,
        REALTIME_PRIORITY_CLASS, SetPriorityClass, TerminateProcess,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
    };
    use windows_sys::core::BOOL;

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

        Ok(Some(ProcessInfo {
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

    static CONSOLE_SIGNAL_LOCK: Mutex<()> = Mutex::new(());

    pub fn send_signal(pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        match signal {
            SignalKind::SigChld => Err(PlatformError::Unsupported(
                "SIGCHLD is a POSIX-only signal".to_string(),
            )),
            SignalKind::SigTerm => {
                if request_graceful_close(pid)? {
                    return Ok(());
                }
                if send_console_ctrl_break(pid) {
                    return Ok(());
                }
                Err(PlatformError::SignalFailed {
                    pid,
                    reason: "graceful WM_CLOSE and console CTRL_BREAK_EVENT rejected; force quit required"
                        .to_string(),
                })
            }
            SignalKind::SigInt => {
                if send_console_ctrl_break(pid) || request_graceful_close(pid)? {
                    return Ok(());
                }
                Err(PlatformError::SignalFailed {
                    pid,
                    reason: "console CTRL_BREAK_EVENT and graceful WM_CLOSE rejected".to_string(),
                })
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
            SignalKind::SigStop => nt_suspend_or_resume_process(pid, true),
            SignalKind::SigCont => nt_suspend_or_resume_process(pid, false),
        }
    }

    fn nt_suspend_or_resume_process(pid: u32, suspend: bool) -> Result<(), PlatformError> {
        use std::os::windows::ffi::OsStrExt;

        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

        let dll_name: Vec<u16> = std::ffi::OsStr::new("ntdll.dll\0").encode_wide().collect();
        // SAFETY: `dll_name` is a NUL-terminated UTF-16 DLL name; System32-only prevents DLL planting.
        let ntdll = unsafe {
            LoadLibraryExW(
                dll_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if ntdll.is_null() {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: "failed to load ntdll.dll".to_string(),
            });
        }

        let symbol = if suspend {
            c"NtSuspendProcess"
        } else {
            c"NtResumeProcess"
        };
        // SAFETY: `ntdll` is a valid module handle and `symbol` is a static NUL-terminated ASCII name.
        let proc_addr = unsafe { GetProcAddress(ntdll, symbol.as_ptr().cast()) };
        let Some(raw_fn) = proc_addr else {
            // SAFETY: `ntdll` was opened with `LoadLibraryW`.
            unsafe { FreeLibrary(ntdll) };
            return Err(PlatformError::Unsupported(format!(
                "{} missing from ntdll.dll",
                symbol.to_string_lossy()
            )));
        };

        type FnNtSuspendResume = unsafe extern "system" fn(HANDLE) -> i32;
        // SAFETY: `NtSuspendProcess`/`NtResumeProcess` both take `HANDLE` and return `NTSTATUS` (`i32`).
        let nt_fn: FnNtSuspendResume = unsafe { std::mem::transmute(raw_fn) };

        // SAFETY: `OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid)` opens `pid` solely for suspend/resume.
        let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: `ntdll` must be freed before returning.
            unsafe { FreeLibrary(ntdll) };
            return Err(PlatformError::SignalFailed {
                pid,
                reason: err.to_string(),
            });
        }

        // SAFETY: `handle` is an open process handle with `PROCESS_SUSPEND_RESUME` access.
        let nt_status = unsafe { nt_fn(handle) };
        // SAFETY: Close both the process handle and module handle.
        unsafe {
            CloseHandle(handle);
            FreeLibrary(ntdll);
        }

        if nt_status < 0 {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: format!(
                    "{} failed with NTSTATUS 0x{:08X}",
                    symbol.to_string_lossy(),
                    nt_status as u32
                ),
            });
        }
        Ok(())
    }

    /// Returns `true` when `pid` is running in Windows `REALTIME_PRIORITY_CLASS`.
    pub fn is_realtime_priority(pid: u32) -> Result<bool, PlatformError> {
        // SAFETY: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)` opens `pid` read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: `handle` is a valid process handle.
        let cls = unsafe { GetPriorityClass(handle) };
        let err = std::io::Error::last_os_error();
        // SAFETY: `handle` must be closed after querying priority class.
        unsafe {
            CloseHandle(handle);
        }
        if cls == 0 {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: err.to_string(),
            });
        }
        Ok(cls == REALTIME_PRIORITY_CLASS)
    }

    /// Reads the effective Windows priority class mapped into `nice`-equivalent scale (`0..=15`, or `< 0` for boosted).
    pub fn read_current_nice(pid: u32) -> Result<i8, PlatformError> {
        // SAFETY: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)` opens `pid` read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: `handle` is a valid process handle.
        let cls = unsafe { GetPriorityClass(handle) };
        let err = std::io::Error::last_os_error();
        // SAFETY: `handle` must be closed after querying priority class.
        unsafe {
            CloseHandle(handle);
        }
        if cls == 0 {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: err.to_string(),
            });
        }
        Ok(match cls {
            IDLE_PRIORITY_CLASS => 15,
            BELOW_NORMAL_PRIORITY_CLASS => 5,
            NORMAL_PRIORITY_CLASS => 0,
            ABOVE_NORMAL_PRIORITY_CLASS | HIGH_PRIORITY_CLASS => -10,
            REALTIME_PRIORITY_CLASS => -20,
            _ => -10,
        })
    }

    /// Lowers a Windows process priority class using `SetPriorityClass` (never boosts above `NORMAL_PRIORITY_CLASS`).
    pub fn lower_priority_class(pid: u32, target_nice: i8) -> Result<i8, PlatformError> {
        let target_class = if target_nice >= 15 {
            IDLE_PRIORITY_CLASS
        } else if target_nice > 0 {
            BELOW_NORMAL_PRIORITY_CLASS
        } else {
            NORMAL_PRIORITY_CLASS
        };
        // SAFETY: `OpenProcess(PROCESS_SET_INFORMATION, 0, pid)` opens `pid` to lower priority class.
        let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: std::io::Error::last_os_error().to_string(),
            });
        }
        // SAFETY: `handle` is a valid handle and `target_class` is a non-realtime Windows priority class.
        let ok = unsafe { SetPriorityClass(handle, target_class) };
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
        Ok(target_nice)
    }

    /// Queries the Windows Store / Packaged App `ApplicationUserModelId` for `pid` when available.
    pub fn query_process_aumid(pid: u32) -> Option<String> {
        use std::os::windows::ffi::OsStrExt;

        let dll_name: Vec<u16> = std::ffi::OsStr::new("kernel32.dll\0")
            .encode_wide()
            .collect();
        // SAFETY: `dll_name` is a NUL-terminated UTF-16 DLL name; System32-only search.
        let kernel32 = unsafe {
            LoadLibraryExW(
                dll_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if kernel32.is_null() {
            return None;
        }
        // SAFETY: `kernel32` is a valid module handle and symbol name is NUL-terminated ASCII.
        let proc_addr =
            unsafe { GetProcAddress(kernel32, c"GetApplicationUserModelId".as_ptr().cast()) };
        let Some(raw_fn) = proc_addr else {
            // SAFETY: `kernel32` must be freed.
            unsafe { FreeLibrary(kernel32) };
            return None;
        };
        type FnGetAumid = unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> i32;
        // SAFETY: Signature matches Win32 `GetApplicationUserModelId`.
        let get_aumid: FnGetAumid = unsafe { std::mem::transmute(raw_fn) };

        // SAFETY: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)` opens `pid` read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            // SAFETY: `kernel32` must be freed.
            unsafe { FreeLibrary(kernel32) };
            return None;
        }

        let mut len: u32 = 260;
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `handle` is valid and `buf` has capacity `len` UTF-16 code units.
        let rc = unsafe { get_aumid(handle, &mut len, buf.as_mut_ptr()) };
        // SAFETY: Close both process and module handles.
        unsafe {
            CloseHandle(handle);
            FreeLibrary(kernel32);
        }
        if rc != 0 || len == 0 {
            return None;
        }
        let actual_len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let aumid = String::from_utf16_lossy(&buf[..actual_len])
            .trim()
            .to_string();
        (!aumid.is_empty()).then_some(aumid)
    }

    struct EnumCloseCtx {
        target_pid: u32,
        posted: usize,
    }

    unsafe extern "system" fn enum_windows_close_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut win_pid: u32 = 0;
        // SAFETY: `hwnd` is provided by `EnumWindows` and `win_pid` is a valid stack out pointer.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut win_pid);
        }
        // SAFETY: `lparam` points to `EnumCloseCtx` valid for the synchronous duration of `EnumWindows`.
        let ctx = unsafe { &mut *(lparam as *mut EnumCloseCtx) };
        // SAFETY: `IsWindowVisible` checks visibility of a valid window handle from `EnumWindows`.
        if win_pid == ctx.target_pid && unsafe { IsWindowVisible(hwnd) } != 0 {
            // SAFETY: `PostMessageW` with `WM_CLOSE` asynchronously posts a close message without blocking.
            if unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } != 0 {
                ctx.posted += 1;
            }
        }
        1
    }

    /// Sends a graceful `WM_CLOSE` to visible top-level windows owned by `pid`.
    pub fn request_graceful_close(pid: u32) -> Result<bool, PlatformError> {
        let mut ctx = EnumCloseCtx {
            target_pid: pid,
            posted: 0,
        };
        let lparam = (&mut ctx as *mut EnumCloseCtx) as LPARAM;
        // SAFETY: `enum_windows_close_cb` only mutates `ctx` synchronously on this thread.
        let enum_ok = unsafe { EnumWindows(Some(enum_windows_close_cb), lparam) };
        if enum_ok == 0 && ctx.posted == 0 {
            return Ok(false);
        }
        Ok(ctx.posted > 0)
    }

    unsafe extern "system" fn ignore_ctrl_break_handler(ctrl_type: u32) -> BOOL {
        if ctrl_type == CTRL_BREAK_EVENT { 1 } else { 0 }
    }

    struct CtrlBreakHandlerGuard;

    impl CtrlBreakHandlerGuard {
        fn install() -> Self {
            // SAFETY: `ignore_ctrl_break_handler` is a static `extern "system"` callback matching `PHANDLER_ROUTINE`.
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_break_handler), 1);
            }
            Self
        }
    }

    impl Drop for CtrlBreakHandlerGuard {
        fn drop(&mut self) {
            // SAFETY: Matches `SetConsoleCtrlHandler(Some(ignore_ctrl_break_handler), 1)` in `install()`.
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_break_handler), 0);
            }
        }
    }

    fn windows_powershell_system_path() -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
    }

    fn encode_ps_utf16le_b64(script: &str) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bytes = Vec::with_capacity(script.len() * 2);
        for unit in script.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn send_console_ctrl_break(target_pid: u32) -> bool {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        if target_pid == 0 {
            return false;
        }
        // SAFETY: `GetCurrentProcessId` is always safe and side-effect-free.
        if target_pid == unsafe { GetCurrentProcessId() } {
            return false;
        }

        // Deliver `CTRL_BREAK_EVENT` from a short-lived `DETACHED_PROCESS` helper subprocess with a
        // real `PHANDLER_ROUTINE` so `broomie`'s own CLI/TUI console is never detached or killed (PLAT-05).
        let script = format!(
            "$sig = @'\nusing System;\nusing System.Runtime.InteropServices;\nusing System.Threading;\npublic static class BroomieCtrlBreak {{\n  public delegate bool HandlerRoutine(uint ctrlType);\n  [DllImport(\"kernel32.dll\")] public static extern bool AttachConsole(uint pid);\n  [DllImport(\"kernel32.dll\")] public static extern bool SetConsoleCtrlHandler(HandlerRoutine h, bool add);\n  [DllImport(\"kernel32.dll\")] public static extern bool GenerateConsoleCtrlEvent(uint evt, uint gid);\n  private static readonly HandlerRoutine Handler = t => t == 1;\n  public static int Send(uint pid) {{\n    if (!AttachConsole(pid)) return 1;\n    SetConsoleCtrlHandler(Handler, true);\n    bool ok = GenerateConsoleCtrlEvent(1, pid);\n    Thread.Sleep(25);\n    SetConsoleCtrlHandler(Handler, false);\n    return ok ? 0 : 1;\n  }}\n}}\n'@\nAdd-Type -TypeDefinition $sig -Language CSharp\nexit ([BroomieCtrlBreak]::Send({target_pid}))"
        );
        let encoded = encode_ps_utf16le_b64(&script);
        let ps = windows_powershell_system_path();
        let Ok(mut child) = Command::new(ps)
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()
        else {
            return false;
        };

        let deadline = Instant::now() + Duration::from_millis(2000);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => return false,
            }
        }
    }

    pub fn send_signal_pgid(pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        if pgid == 0 {
            return Err(PlatformError::ProtectedProcess {
                pid: pgid,
                reason: "process group 0 is protected on Windows".to_string(),
            });
        }
        // SAFETY: `GetCurrentProcessId` has no preconditions.
        if pgid == unsafe { GetCurrentProcessId() } {
            return Err(PlatformError::ProtectedProcess {
                pid: pgid,
                reason: "refusing to signal broomie's own process group".to_string(),
            });
        }

        match signal {
            SignalKind::SigChld => Err(PlatformError::Unsupported(
                "SIGCHLD is a POSIX-only signal".to_string(),
            )),
            SignalKind::SigTerm | SignalKind::SigInt => {
                // First try direct console group `CTRL_BREAK_EVENT` under `CONSOLE_SIGNAL_LOCK`
                // with a real `PHANDLER_ROUTINE` returning TRUE for `CTRL_BREAK_EVENT`.
                let direct_ok = {
                    let Ok(_lock) = CONSOLE_SIGNAL_LOCK.lock() else {
                        return Err(PlatformError::SignalFailed {
                            pid: pgid,
                            reason: "console signal lock poisoned".to_string(),
                        });
                    };
                    let _handler_guard = CtrlBreakHandlerGuard::install();
                    // SAFETY: `GenerateConsoleCtrlEvent` targets the specified non-zero PGID.
                    let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pgid) } != 0;
                    if ok {
                        // Wait briefly before removing `CtrlBreakHandlerGuard` so async console
                        // delivery does not race with unregistering the handler.
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    ok
                };
                if direct_ok || send_console_ctrl_break(pgid) {
                    Ok(())
                } else {
                    Err(PlatformError::SignalFailed {
                        pid: pgid,
                        reason:
                            "GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT) failed for process group"
                                .to_string(),
                    })
                }
            }
            SignalKind::SigKill => send_signal(pgid, SignalKind::SigKill),
            SignalKind::SigStop | SignalKind::SigCont => Err(PlatformError::Unsupported(
                "Windows does not support POSIX PGID suspend/resume".to_string(),
            )),
        }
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
    inspect_process_light, inspect_process_light_with_system, is_process_alive,
    is_realtime_priority, list_processes, list_processes_light, list_processes_light_with_system,
    list_processes_with_system, lower_priority_class, query_process_aumid, read_current_nice,
    request_graceful_close, send_signal, send_signal_pgid,
};
