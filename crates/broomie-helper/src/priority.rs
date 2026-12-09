use broomie_platform::{
    ProcessInfo, ProcessInspector, SysProcessBackend, is_critical_session_process,
};

use crate::protocol::{HelperRejectCode, SafeIoPriority};

/// Process names that `AdjustPrioritySafe` strictly refuses to touch (realtime/audio/compositor/init/self).
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "pipewire",
    "pipewire-pulse",
    "pulseaudio",
    "jackd",
    "wireplumber",
    "coreaudiod",
    "audiodg",
    "sway",
    "hyprland",
    "kwin_wayland",
    "kwin_x11",
    "gnome-shell",
    "windowserver",
    "dwm",
    "csrss",
    "dbus-daemon",
    "dbus-broker",
    "systemd",
    "launchd",
    "init",
    "kthreadd",
    "broomie",
    "broomie-helper",
    "broomie-gui",
    "broomie-tui",
];

/// Verified live metadata for a candidate target process evaluated by [`validate_priority_request`].
#[derive(Debug, Clone)]
pub struct PriorityTargetContext {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub start_time_secs: u64,
    pub target_uid: u32,
    pub current_nice: i8,
    pub is_realtime_scheduler: bool,
    pub is_protected_ancestor_or_self: bool,
    pub is_critical_session: bool,
}

/// Returns `true` if `name` (case-insensitive, ignoring `.exe`) or kernel-thread lineage is protected.
pub fn is_protected_process_name(name: &str, ppid: Option<u32>) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    if PROTECTED_PROCESS_NAMES.contains(&base) {
        return true;
    }
    // Linux kernel threads live under kthreadd (PID 2) or use standard kernel thread prefixes.
    if ppid == Some(2)
        || base.starts_with("kworker/")
        || base.starts_with("ksoftirqd/")
        || base.starts_with("migration/")
        || base.starts_with("rcu_")
    {
        return true;
    }
    false
}

/// Pure security validation for `AdjustPrioritySafe` (no priority boosts, no cross-UID, no
/// protected/realtime processes, no PID reuse mismatch).
pub fn validate_priority_request(
    ctx: &PriorityTargetContext,
    req_pid: u32,
    req_start_time_secs: u64,
    cpu_nice: i8,
    peer_uid: u32,
) -> Result<(), (HelperRejectCode, String)> {
    if req_pid <= 1 {
        return Err((
            HelperRejectCode::ProtectedProcess,
            format!("refusing to adjust priority of protected PID {req_pid}"),
        ));
    }
    if !(0..=19).contains(&cpu_nice) {
        return Err((
            HelperRejectCode::InvalidNiceValue,
            format!("cpu_nice {cpu_nice} out of safe non-boost range 0..=19"),
        ));
    }
    if ctx.is_protected_ancestor_or_self
        || ctx.is_critical_session
        || is_protected_process_name(&ctx.name, ctx.ppid)
    {
        return Err((
            HelperRejectCode::ProtectedProcess,
            format!(
                "refusing to adjust priority of protected process '{}' (PID {req_pid})",
                ctx.name
            ),
        ));
    }
    if ctx.is_realtime_scheduler {
        return Err((
            HelperRejectCode::ProtectedProcess,
            format!(
                "refusing to adjust priority of realtime-scheduled process '{}' (PID {req_pid})",
                ctx.name
            ),
        ));
    }
    if peer_uid != 0 && ctx.target_uid != peer_uid {
        return Err((
            HelperRejectCode::CrossUidDenied,
            format!(
                "cross-UID priority adjustment denied: peer UID {peer_uid} cannot alter target UID {}",
                ctx.target_uid
            ),
        ));
    }
    if req_start_time_secs == 0 || ctx.start_time_secs != req_start_time_secs {
        return Err((
            HelperRejectCode::PidReuseMismatch,
            format!(
                "PID {req_pid} start_time_secs mismatch (requested {req_start_time_secs}, live {})",
                ctx.start_time_secs
            ),
        ));
    }
    if cpu_nice < ctx.current_nice {
        return Err((
            HelperRejectCode::InvalidNiceValue,
            format!(
                "priority boost denied for PID {req_pid}: requested nice {cpu_nice} < current nice {}",
                ctx.current_nice
            ),
        ));
    }
    Ok(())
}

/// Verifies that a Windows peer SID matches the target process `TokenUser` SID.
pub fn validate_windows_sid_match(
    peer_sid: &str,
    target_sid: &str,
) -> Result<(), (HelperRejectCode, String)> {
    if peer_sid.is_empty() || target_sid.is_empty() || !peer_sid.eq_ignore_ascii_case(target_sid) {
        return Err((
            HelperRejectCode::CrossUidDenied,
            format!(
                "cross-SID priority adjustment denied: peer SID {peer_sid} cannot alter target SID {target_sid}"
            ),
        ));
    }
    Ok(())
}

/// Maps a Win32 `GetPriorityClass` bitmask into `(synthetic_nice, is_realtime)`.
///
/// `0` indicates a `GetPriorityClass` failure and always returns an error instead of
/// falling back to nice `0`.
pub fn map_windows_priority_class(cls: u32) -> Result<(i8, bool), (HelperRejectCode, String)> {
    const WIN_IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
    const WIN_BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    const WIN_NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const WIN_ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
    const WIN_HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
    const WIN_REALTIME_PRIORITY_CLASS: u32 = 0x0000_0100;

    match cls {
        0 => Err((
            HelperRejectCode::InternalError,
            "GetPriorityClass failed (returned 0)".to_string(),
        )),
        WIN_IDLE_PRIORITY_CLASS => Ok((15, false)),
        WIN_BELOW_NORMAL_PRIORITY_CLASS => Ok((5, false)),
        WIN_NORMAL_PRIORITY_CLASS => Ok((0, false)),
        WIN_ABOVE_NORMAL_PRIORITY_CLASS | WIN_HIGH_PRIORITY_CLASS => Ok((-10, false)),
        WIN_REALTIME_PRIORITY_CLASS => Ok((-20, true)),
        _ => Ok((-10, false)),
    }
}

/// Executes a strictly guarded `AdjustPrioritySafe` request against a live OS process.
pub fn adjust_priority_safe(
    pid: u32,
    start_time_secs: u64,
    cpu_nice: i8,
    io_class: SafeIoPriority,
    peer_uid: u32,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    adjust_priority_safe_for_peer(
        pid,
        start_time_secs,
        cpu_nice,
        io_class,
        &crate::server::PeerIdentity::UnixUid(peer_uid),
    )
}

/// Executes a strictly guarded `AdjustPrioritySafe` request using a verified Unix UID
/// or Windows user SID peer identity.
pub fn adjust_priority_safe_for_peer(
    pid: u32,
    start_time_secs: u64,
    cpu_nice: i8,
    io_class: SafeIoPriority,
    peer: &crate::server::PeerIdentity,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    if pid <= 1 {
        return Err((
            HelperRejectCode::ProtectedProcess,
            format!("refusing to adjust priority of protected PID {pid}"),
        ));
    }
    if !(0..=19).contains(&cpu_nice) {
        return Err((
            HelperRejectCode::InvalidNiceValue,
            format!("cpu_nice {cpu_nice} out of safe non-boost range 0..=19"),
        ));
    }

    let backend = SysProcessBackend::new();
    let protected_ancestors = backend.try_protected_ancestor_pids().map_err(|err| {
        (
            HelperRejectCode::InternalError,
            format!("failed to resolve protected ancestor PIDs: {err}"),
        )
    })?;
    let is_protected_ancestor_or_self =
        pid == std::process::id() || protected_ancestors.contains(&pid);

    let proc_info: ProcessInfo = backend
        .inspect_process_light(pid)
        .map_err(|err| {
            (
                HelperRejectCode::InternalError,
                format!("failed to inspect PID {pid}: {err}"),
            )
        })?
        .ok_or_else(|| {
            (
                HelperRejectCode::PidReuseMismatch,
                format!("target PID {pid} does not exist"),
            )
        })?;

    let is_critical_session = is_critical_session_process(&proc_info);

    #[cfg(target_os = "windows")]
    let (target_uid, peer_uid, current_nice, is_realtime_scheduler) = {
        let expected_peer_sid = match peer {
            crate::server::PeerIdentity::WindowsSid(sid) => sid.clone(),
            crate::server::PeerIdentity::UnixUid(_) => crate::peer_auth::current_user_sid_string()
                .ok_or_else(|| {
                    (
                        HelperRejectCode::CrossUidDenied,
                        "unable to resolve caller Windows user SID".to_string(),
                    )
                })?,
        };
        let target_sid = crate::peer_auth::process_user_sid(pid)?;
        validate_windows_sid_match(&expected_peer_sid, &target_sid)?;
        let (nice, realtime) = read_windows_priority_info(pid)?;
        (1_u32, 1_u32, nice, realtime)
    };

    #[cfg(not(target_os = "windows"))]
    let (target_uid, peer_uid, current_nice, is_realtime_scheduler) = {
        let peer_uid = match peer {
            crate::server::PeerIdentity::UnixUid(uid) => *uid,
            crate::server::PeerIdentity::WindowsSid(_) => {
                return Err((
                    HelperRejectCode::UnsupportedPlatform,
                    "Windows SID peer identity is unsupported on non-Windows hosts".to_string(),
                ));
            }
        };
        let target_uid = read_target_uid(pid)?;
        let current_nice = read_current_nice(pid)?;
        let is_realtime_scheduler = is_realtime_scheduled(pid);
        (target_uid, peer_uid, current_nice, is_realtime_scheduler)
    };

    let ctx = PriorityTargetContext {
        pid,
        ppid: proc_info.ppid,
        name: proc_info.name,
        start_time_secs: proc_info.start_time_secs,
        target_uid,
        current_nice,
        is_realtime_scheduler,
        is_protected_ancestor_or_self,
        is_critical_session,
    };

    validate_priority_request(&ctx, pid, start_time_secs, cpu_nice, peer_uid)?;
    apply_priority_os(pid, cpu_nice, io_class)
}

#[cfg(target_os = "linux")]
fn read_target_uid(pid: u32) -> Result<u32, (HelperRejectCode, String)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|err| {
        (
            HelperRejectCode::PidReuseMismatch,
            format!("failed to read /proc/{pid}/status: {err}"),
        )
    })?;
    parse_proc_status_uid(&status).ok_or_else(|| {
        (
            HelperRejectCode::InternalError,
            format!("missing Uid line in /proc/{pid}/status"),
        )
    })
}

/// Parses the real UID (`Uid: <real> <eff> <saved> <fs>`) from Linux `/proc/<pid>/status`.
pub fn parse_proc_status_uid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn read_target_uid(pid: u32) -> Result<u32, (HelperRejectCode, String)> {
    let raw_pid = i32::try_from(pid).ok().filter(|&p| p > 0).ok_or_else(|| {
        (
            HelperRejectCode::PidReuseMismatch,
            format!("invalid PID {pid} while querying UID"),
        )
    })?;

    // SAFETY: `libc::proc_bsdinfo` is a C POD struct valid when zero-initialized.
    let mut bsd_info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let bsd_size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(i32::MAX);
    // SAFETY: `bsd_info` points to `bsd_size` writable bytes for `PROC_PIDTBSDINFO`.
    let ret = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut bsd_info as *mut libc::proc_bsdinfo).cast(),
            bsd_size,
        )
    };
    if ret == bsd_size {
        return Ok(bsd_info.pbi_uid);
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Err((
            HelperRejectCode::PidReuseMismatch,
            format!("PID {pid} no longer exists while querying UID"),
        )),
        Some(libc::EPERM) | Some(libc::EACCES) => {
            // Confirm liveness with signal 0 so stale PIDs report `PidReuseMismatch`.
            // SAFETY: Signal `0` performs an existence/permission check without sending a signal.
            let alive_rc = unsafe { libc::kill(raw_pid, 0) };
            let kill_err = std::io::Error::last_os_error();
            if alive_rc == -1 && kill_err.raw_os_error() == Some(libc::ESRCH) {
                Err((
                    HelperRejectCode::PidReuseMismatch,
                    format!("PID {pid} no longer exists while querying UID"),
                ))
            } else {
                Err((
                    HelperRejectCode::CrossUidDenied,
                    format!(
                        "permission denied querying process UID for PID {pid} via proc_pidinfo: {err}"
                    ),
                ))
            }
        }
        _ => Err((
            HelperRejectCode::InternalError,
            format!("proc_pidinfo(PROC_PIDTBSDINFO) failed for PID {pid}: {err}"),
        )),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn read_target_uid(_pid: u32) -> Result<u32, (HelperRejectCode, String)> {
    Err((
        HelperRejectCode::UnsupportedPlatform,
        "target UID inspection not supported on this OS".to_string(),
    ))
}

#[cfg(unix)]
fn read_current_nice(pid: u32) -> Result<i8, (HelperRejectCode, String)> {
    let id = pid as libc::id_t;
    // Clear thread-local errno first because `getpriority` legitimately returns `-1`.
    set_errno(0);
    // SAFETY: `PRIO_PROCESS` with valid `id` is a POSIX `getpriority` query.
    let prio = unsafe { libc::getpriority(libc::PRIO_PROCESS, id) };
    let err = std::io::Error::last_os_error();
    if prio == -1 && err.raw_os_error().unwrap_or(0) != 0 {
        return Err((
            HelperRejectCode::InternalError,
            format!("getpriority failed for PID {pid}: {err}"),
        ));
    }
    let clamped = prio.clamp(i8::MIN as i32, i8::MAX as i32) as i8;
    Ok(clamped)
}

#[cfg(unix)]
fn set_errno(val: i32) {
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

#[cfg(target_os = "windows")]
fn read_windows_priority_info(pid: u32) -> Result<(i8, bool), (HelperRejectCode, String)> {
    const ERROR_ACCESS_DENIED: i32 = 5;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetPriorityClass, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` queries priority class.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        let err = std::io::Error::last_os_error();
        let code = if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
            HelperRejectCode::CrossUidDenied
        } else {
            HelperRejectCode::InternalError
        };
        return Err((code, format!("OpenProcess failed for PID {pid}: {err}")));
    }
    // SAFETY: `handle` is an open process handle.
    let cls = unsafe { GetPriorityClass(handle) };
    let last_err = if cls == 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `handle` is closed once after reading priority class.
    unsafe {
        CloseHandle(handle);
    }
    if let Some(err) = last_err {
        let code = if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
            HelperRejectCode::CrossUidDenied
        } else {
            HelperRejectCode::InternalError
        };
        return Err((
            code,
            format!("GetPriorityClass failed for PID {pid}: {err}"),
        ));
    }
    map_windows_priority_class(cls)
}

#[cfg(unix)]
fn is_realtime_scheduled(pid: u32) -> bool {
    broomie_platform::is_process_realtime_scheduled(pid)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn is_realtime_scheduled(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
fn apply_priority_os(
    pid: u32,
    cpu_nice: i8,
    io_class: SafeIoPriority,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    // SAFETY: `setpriority(PRIO_PROCESS, pid, cpu_nice)` sets CPU nice value for `pid`.
    let rc =
        unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, i32::from(cpu_nice)) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let code = if err.kind() == std::io::ErrorKind::PermissionDenied {
            HelperRejectCode::CrossUidDenied
        } else {
            HelperRejectCode::InternalError
        };
        return Err((code, format!("setpriority failed for PID {pid}: {err}")));
    }

    let applied_io = apply_linux_ioprio(pid, io_class);
    Ok((cpu_nice, applied_io))
}

#[cfg(target_os = "linux")]
fn apply_linux_ioprio(pid: u32, io_class: SafeIoPriority) -> SafeIoPriority {
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    const IOPRIO_CLASS_BE: i32 = 2;
    const IOPRIO_CLASS_IDLE: i32 = 3;
    const IOPRIO_CLASS_SHIFT: i32 = 13;

    let ioprio = match io_class {
        SafeIoPriority::Unchanged => return SafeIoPriority::Unchanged,
        SafeIoPriority::BestEffortLow => (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 7,
        SafeIoPriority::Idle => IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
    };
    // SAFETY: `SYS_ioprio_set` takes `(which, who, ioprio)` for a live PID.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            pid as libc::c_int,
            ioprio,
        )
    };
    if rc == 0 {
        io_class
    } else {
        SafeIoPriority::Unchanged
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn apply_linux_ioprio(_pid: u32, _io_class: SafeIoPriority) -> SafeIoPriority {
    SafeIoPriority::Unchanged
}

#[cfg(target_os = "windows")]
fn apply_priority_os(
    pid: u32,
    cpu_nice: i8,
    io_class: SafeIoPriority,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, OpenProcess,
        PROCESS_SET_INFORMATION, SetPriorityClass,
    };
    let target_class = if cpu_nice >= 10 {
        IDLE_PRIORITY_CLASS
    } else if cpu_nice > 0 {
        BELOW_NORMAL_PRIORITY_CLASS
    } else {
        NORMAL_PRIORITY_CLASS
    };
    // SAFETY: `OpenProcess(PROCESS_SET_INFORMATION, ...)` opens `pid` for priority adjustment.
    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err((
            HelperRejectCode::InternalError,
            format!(
                "OpenProcess failed for PID {pid}: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `handle` is a valid process handle and `target_class` is non-realtime.
    let ok = unsafe { SetPriorityClass(handle, target_class) };
    // SAFETY: Close the opened process handle.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err((
            HelperRejectCode::InternalError,
            format!(
                "SetPriorityClass failed for PID {pid}: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let _ = io_class;
    Ok((cpu_nice, SafeIoPriority::Unchanged))
}

#[cfg(not(any(unix, target_os = "windows")))]
fn apply_priority_os(
    _pid: u32,
    _cpu_nice: i8,
    _io_class: SafeIoPriority,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    Err((
        HelperRejectCode::UnsupportedPlatform,
        "priority adjustment not supported on this OS".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_priority_class_and_cross_sid_gates_fail_closed() {
        assert!(matches!(
            map_windows_priority_class(0),
            Err((HelperRejectCode::InternalError, _))
        ));
        assert_eq!(map_windows_priority_class(0x0000_0100), Ok((-20, true)));
        assert_eq!(map_windows_priority_class(0x0000_0020), Ok((0, false)));
        assert_eq!(map_windows_priority_class(0x0000_0040), Ok((15, false)));

        assert!(validate_windows_sid_match("S-1-5-21-100-1001", "S-1-5-21-100-1001").is_ok());
        assert!(matches!(
            validate_windows_sid_match("S-1-5-21-100-1001", "S-1-5-21-100-1002"),
            Err((HelperRejectCode::CrossUidDenied, _))
        ));
        assert!(matches!(
            validate_windows_sid_match("", "S-1-5-21-100-1002"),
            Err((HelperRejectCode::CrossUidDenied, _))
        ));
    }
}
