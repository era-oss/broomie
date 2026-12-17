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

/// Windows epoch (`1601-01-01`) to UNIX epoch (`1970-01-01`) offset in 100-nanosecond ticks.
const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Converts a Windows `FILETIME` `(dwLowDateTime, dwHighDateTime)` into UNIX epoch seconds.
pub fn filetime_to_unix_secs(low: u32, high: u32) -> Option<u64> {
    let ticks = ((high as u64) << 32) | (low as u64);
    let unix_ticks = ticks.checked_sub(WINDOWS_TO_UNIX_EPOCH_TICKS)?;
    Some(unix_ticks / 10_000_000)
}

/// Evaluates Windows process liveness from `WaitForSingleObject(..., 0)` first, falling back to
/// `GetExitCodeProcess` only when synchronization wait state is unavailable, avoiding `STILL_ACTIVE`
/// (`259`) ambiguity for exited processes.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn interpret_wait_and_exit_alive(wait_rc: Option<u32>, exit_code: Option<u32>) -> bool {
    const WAIT_OBJ_0: u32 = 0;
    const WAIT_TO: u32 = 258;
    const STILL_ACTIVE_CODE: u32 = 259;

    match wait_rc {
        Some(WAIT_OBJ_0) => false,
        Some(WAIT_TO) => true,
        _ => exit_code == Some(STILL_ACTIVE_CODE),
    }
}

/// Compares live OS start time / executable stem fields against a previously snapshotted [`ProcessInfo`]
/// to detect PID reuse on Windows.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn process_identity_fields_match(
    expected_name: &str,
    expected_start_secs: u64,
    observed_start_secs: Option<u64>,
    observed_exe_name: Option<&str>,
) -> bool {
    if let Some(live_start) = observed_start_secs
        && live_start > 0
        && expected_start_secs > 0
        && live_start.abs_diff(expected_start_secs) > 2
    {
        return false;
    }
    if let Some(exe_name) = observed_exe_name {
        let trimmed = exe_name.trim();
        if !trimmed.is_empty() {
            let exp_stem = expected_name
                .strip_suffix(".exe")
                .or_else(|| expected_name.strip_suffix(".EXE"))
                .unwrap_or(expected_name);
            let obs_stem = trimmed
                .strip_suffix(".exe")
                .or_else(|| trimmed.strip_suffix(".EXE"))
                .unwrap_or(trimmed);
            if !crate::process::live_process_name_matches(expected_name, trimmed)
                && !crate::process::live_process_name_matches(exp_stem, obs_stem)
            {
                return false;
            }
        }
    }
    true
}

#[cfg(target_os = "windows")]
mod native {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, FILETIME, FreeLibrary,
        GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, STILL_ACTIVE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Console::{
        AttachConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleWindow,
        SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{
        ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcessId,
        GetExitCodeProcess, GetPriorityClass, GetProcessTimes, HIGH_PRIORITY_CLASS,
        IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, REALTIME_PRIORITY_CLASS, SetPriorityClass, TerminateProcess,
        WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
    };
    use windows_sys::core::BOOL;

    use crate::error::PlatformError;
    use crate::process::{ProcessInfo, SignalKind, map_sysinfo_status};

    /// RAII Windows Job Object guard configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// Assigning child processes ensures the entire spawned process tree is terminated when the
    /// guard is explicitly terminated or dropped (for example on timeout, cancellation, or panic).
    #[derive(Debug)]
    pub struct WindowsJobGuard {
        handle: HANDLE,
    }

    // SAFETY: Windows Job Object kernel handles are safe to transfer across threads, and Win32
    // Job Object APIs (`AssignProcessToJobObject`, `TerminateJobObject`, `CloseHandle`) are thread-safe.
    unsafe impl Send for WindowsJobGuard {}
    // SAFETY: Sharing `&WindowsJobGuard` across threads only performs kernel-synchronized operations
    // on an immutable `HANDLE` until exclusive `&mut self` drop closes it.
    unsafe impl Sync for WindowsJobGuard {}

    impl WindowsJobGuard {
        /// Creates a new anonymous Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
        pub fn new() -> Result<Self, PlatformError> {
            // SAFETY: Null attributes and null name create an unnamed private job object.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(PlatformError::System(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a C POD struct valid when zeroed.
                unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let info_len =
                u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .unwrap_or(u32::MAX);
            // SAFETY: `handle` is a valid job object and `info` points to `info_len` bytes.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    info_len,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `handle` was returned by `CreateJobObjectW` and must not leak on failure.
                unsafe { CloseHandle(handle) };
                return Err(PlatformError::System(format!(
                    "SetInformationJobObject failed: {err}"
                )));
            }

            Ok(Self { handle })
        }

        /// Returns the underlying Win32 `HANDLE`.
        pub fn as_raw_handle(&self) -> HANDLE {
            self.handle
        }

        /// Assigns an open process handle (`PROCESS_SET_QUOTA | PROCESS_TERMINATE`) to this job.
        ///
        /// # Safety
        /// `process_handle` must be either null (rejected cleanly) or a valid, open Win32 process
        /// handle granting `PROCESS_SET_QUOTA | PROCESS_TERMINATE` rights.
        pub unsafe fn assign_raw_handle(
            &self,
            process_handle: HANDLE,
        ) -> Result<(), PlatformError> {
            if self.handle.is_null() || process_handle.is_null() {
                return Err(PlatformError::System(
                    "cannot assign null job or process handle".to_string(),
                ));
            }
            // SAFETY: Both `self.handle` and `process_handle` are non-null Win32 kernel handles.
            let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
            if ok == 0 {
                return Err(PlatformError::System(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }

        /// Assigns an existing process `pid` to this job.
        pub fn assign_pid(&self, pid: u32) -> Result<(), PlatformError> {
            // SAFETY: Opens `pid` with job-assignment permissions only.
            let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_handle.is_null() {
                return Err(PlatformError::System(format!(
                    "OpenProcess({pid}) for job assignment failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `proc_handle` was opened above with `PROCESS_SET_QUOTA | PROCESS_TERMINATE`.
            let res = unsafe { self.assign_raw_handle(proc_handle) };
            // SAFETY: `proc_handle` was opened in this function and is no longer needed once assigned.
            unsafe { CloseHandle(proc_handle) };
            res
        }

        /// Assigns a spawned `std::process::Child` to this job.
        pub fn assign_child(&self, child: &std::process::Child) -> Result<(), PlatformError> {
            use std::os::windows::io::AsRawHandle;

            // SAFETY: `child` borrows a live process handle owned by `std::process::Child`.
            unsafe { self.assign_raw_handle(child.as_raw_handle() as HANDLE) }
        }

        /// Best-effort assignment of a `Child`, returning `false` on nested-job or permission restrictions.
        pub fn assign_child_best_effort(&self, child: &std::process::Child) -> bool {
            self.assign_child(child).is_ok()
        }

        /// Terminates all processes currently assigned to this job with `exit_code`.
        pub fn terminate(&self, exit_code: u32) -> Result<(), PlatformError> {
            if self.handle.is_null() {
                return Ok(());
            }
            // SAFETY: `self.handle` is a valid Job Object handle.
            let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
            if ok == 0 {
                return Err(PlatformError::System(format!(
                    "TerminateJobObject failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }
    }

    impl Drop for WindowsJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was created by `CreateJobObjectW` and closing it triggers
                // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
                unsafe { CloseHandle(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }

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
        if pid == 0 {
            return false;
        }
        // SAFETY: OpenProcess opens `pid` to synchronize and inspect exit state without mutating it.
        let mut handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        let mut has_sync = !handle.is_null();
        if handle.is_null() {
            // SAFETY: GetLastError reads thread-local error code with no preconditions.
            if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
                // Retry with query-only access in case SYNCHRONIZE is restricted; ERROR_ACCESS_DENIED
                // on query itself confirms the process exists and is protected/elevated.
                // SAFETY: Read-only limited query open.
                handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if handle.is_null() {
                    // SAFETY: GetLastError reads thread-local error code.
                    return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
                }
                has_sync = false;
            } else {
                return false;
            }
        }

        let wait_rc = if has_sync {
            // SAFETY: `handle` has `PROCESS_SYNCHRONIZE` access and `dwMilliseconds = 0` polls without blocking.
            let rc = unsafe { WaitForSingleObject(handle, 0) };
            if rc == WAIT_OBJECT_0 || rc == WAIT_TIMEOUT {
                Some(rc)
            } else {
                None
            }
        } else {
            None
        };

        let exit_code = if wait_rc.is_none() {
            let mut code: u32 = 0;
            // SAFETY: `handle` is valid and `code` points to initialized u32.
            if unsafe { GetExitCodeProcess(handle, &mut code) } != 0 {
                Some(code)
            } else {
                None
            }
        } else {
            None
        };

        // SAFETY: `handle` must be closed.
        unsafe {
            CloseHandle(handle);
        }
        let _ = STILL_ACTIVE;
        super::interpret_wait_and_exit_alive(wait_rc, exit_code)
    }

    fn query_process_start_time_and_name(pid: u32) -> Option<(Option<u64>, Option<String>)> {
        if pid == 0 {
            return None;
        }
        // SAFETY: Read-only limited query open.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }

        // SAFETY: `FILETIME` structs are C POD valid when zeroed.
        let (mut creation_ft, mut exit_ft, mut kernel_ft, mut user_ft): (
            FILETIME,
            FILETIME,
            FILETIME,
            FILETIME,
        ) = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is valid and all four out pointers are valid stack locations.
        let start_secs = if unsafe {
            GetProcessTimes(
                handle,
                &mut creation_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
        } != 0
        {
            super::filetime_to_unix_secs(creation_ft.dwLowDateTime, creation_ft.dwHighDateTime)
        } else {
            None
        };

        let mut buf = vec![0u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(1024);
        // SAFETY: `handle` is valid and `buf` holds `len` UTF-16 units.
        let exe_name =
            if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0
                && len > 0
            {
                let path_str = String::from_utf16_lossy(&buf[..len as usize]);
                std::path::Path::new(&path_str)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
            } else {
                None
            };

        // SAFETY: Close process handle before returning.
        unsafe { CloseHandle(handle) };
        Some((start_secs, exe_name))
    }

    /// Verifies that `proc_info.pid` still matches `proc_info.start_time_secs` and executable name.
    pub fn matches_live_process_identity(proc_info: &ProcessInfo) -> bool {
        if !is_process_alive(proc_info.pid) {
            return false;
        }
        let Some((live_start, live_name)) = query_process_start_time_and_name(proc_info.pid) else {
            // Protected/elevated PIDs may deny `QueryFullProcessImageNameW`/`GetProcessTimes`.
            return true;
        };
        super::process_identity_fields_match(
            &proc_info.name,
            proc_info.start_time_secs,
            live_start,
            live_name.as_deref(),
        )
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

    struct DetachedConsoleGuard {
        attached: bool,
    }

    impl DetachedConsoleGuard {
        fn attach_if_detached(target_pid: u32) -> Self {
            // Only call `AttachConsole` when this process does NOT already own a console, so an
            // interactive CLI/TUI session console is never detached.
            // SAFETY: `GetConsoleWindow` has no preconditions.
            let has_console = !unsafe { GetConsoleWindow() }.is_null();
            if has_console {
                return Self { attached: false };
            }
            // SAFETY: `AttachConsole(target_pid)` attaches this headless process temporarily.
            let attached = unsafe { AttachConsole(target_pid) } != 0;
            Self { attached }
        }
    }

    impl Drop for DetachedConsoleGuard {
        fn drop(&mut self) {
            if self.attached {
                // SAFETY: Matches a successful `AttachConsole` performed on this thread under
                // `CONSOLE_SIGNAL_LOCK`.
                unsafe {
                    let _ = FreeConsole();
                }
            }
        }
    }

    fn send_console_ctrl_break(target_pid: u32) -> bool {
        use std::time::Duration;

        if target_pid == 0 {
            return false;
        }
        // SAFETY: `GetCurrentProcessId` is always safe and side-effect-free.
        if target_pid == unsafe { GetCurrentProcessId() } {
            return false;
        }

        let Ok(_lock) = CONSOLE_SIGNAL_LOCK.lock() else {
            return false;
        };

        // Try direct delivery first for target process groups sharing our own console.
        {
            let _handler_guard = CtrlBreakHandlerGuard::install();
            // SAFETY: `GenerateConsoleCtrlEvent` targets the specified non-zero PGID/PID.
            if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, target_pid) } != 0 {
                std::thread::sleep(Duration::from_millis(25));
                return true;
            }
        }

        // If `broomie` runs detached (GUI/helper/daemon without its own console), temporarily
        // attach directly via Win32 `AttachConsole` without spawning PowerShell or any helper binary.
        let attached = DetachedConsoleGuard::attach_if_detached(target_pid);
        if !attached.attached {
            return false;
        }
        let _handler_guard = CtrlBreakHandlerGuard::install();
        // SAFETY: Temporarily attached to `target_pid`'s console under `CONSOLE_SIGNAL_LOCK` with
        // `CtrlBreakHandlerGuard` active.
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, target_pid) } != 0;
        if ok {
            // Keep handler installed briefly so async console signal dispatch does not race drop.
            std::thread::sleep(Duration::from_millis(25));
        }
        ok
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
                if send_console_ctrl_break(pgid) {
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

    pub fn collect_listening_ports_by_pid(pids: &[u32]) -> HashMap<u32, Vec<u16>> {
        if pids.is_empty() {
            return HashMap::new();
        }
        let wanted: std::collections::HashSet<u32> = pids.iter().copied().collect();
        let mut ports = collect_listening_ports_tcp();
        ports.retain(|pid, _| wanted.contains(pid));
        ports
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
    WindowsJobGuard, collect_listening_ports_by_pid, inspect_process_light,
    inspect_process_light_with_system, is_process_alive, is_realtime_priority, list_processes,
    list_processes_light, list_processes_light_with_system, list_processes_with_system,
    lower_priority_class, matches_live_process_identity, query_process_aumid, read_current_nice,
    request_graceful_close, send_signal, send_signal_pgid,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_to_unix_secs_converts_epoch_and_modern_timestamps() {
        // 1970-01-01T00:00:00Z
        let epoch = WINDOWS_TO_UNIX_EPOCH_TICKS;
        assert_eq!(
            filetime_to_unix_secs(epoch as u32, (epoch >> 32) as u32),
            Some(0)
        );
        // 2024-01-01T00:00:00Z = 1_704_067_200s
        let ts_2024 = WINDOWS_TO_UNIX_EPOCH_TICKS + 1_704_067_200 * 10_000_000;
        assert_eq!(
            filetime_to_unix_secs(ts_2024 as u32, (ts_2024 >> 32) as u32),
            Some(1_704_067_200)
        );
        // Pre-1970 FILETIME returns None instead of underflowing
        assert_eq!(filetime_to_unix_secs(100, 0), None);
    }

    #[test]
    fn interpret_wait_and_exit_alive_avoids_still_active_259_ambiguity() {
        // Process signaled completion (`WAIT_OBJECT_0` = 0) -> dead even if exit code was 259.
        assert!(!interpret_wait_and_exit_alive(Some(0), Some(259)));
        // Process still running (`WAIT_TIMEOUT` = 258) -> alive even without exit code check.
        assert!(interpret_wait_and_exit_alive(Some(258), None));
        // Wait unavailable -> falls back to `STILL_ACTIVE` (259).
        assert!(interpret_wait_and_exit_alive(None, Some(259)));
        assert!(!interpret_wait_and_exit_alive(None, Some(0)));
    }

    #[test]
    fn process_identity_fields_match_detects_pid_reuse_by_start_time_and_name() {
        assert!(process_identity_fields_match(
            "worker.exe",
            1_700_000_000,
            Some(1_700_000_001),
            Some("worker.exe")
        ));
        assert!(process_identity_fields_match(
            "worker",
            1_700_000_000,
            Some(1_700_000_000),
            Some("worker.exe")
        ));
        assert!(!process_identity_fields_match(
            "worker.exe",
            1_700_000_000,
            Some(1_700_000_050),
            Some("worker.exe")
        ));
        assert!(!process_identity_fields_match(
            "worker.exe",
            1_700_000_000,
            Some(1_700_000_000),
            Some("notepad.exe")
        ));
    }
}
