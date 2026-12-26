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

/// macOS `setiopolicy_np` disk throttle policy (`IOPOL_THROTTLE`).
pub const MACOS_IOPOL_THROTTLE: i32 = 3;
/// macOS `setiopolicy_np` disk utility policy (`IOPOL_UTILITY`).
pub const MACOS_IOPOL_UTILITY: i32 = 4;

/// Maps [`SafeIoPriority`] to a strictly lower-only macOS `setiopolicy_np` policy.
///
/// Never maps to `IOPOL_IMPORTANT` (`1`), `IOPOL_STANDARD` (`5`), or `IOPOL_DEFAULT` (`0`).
#[must_use]
pub const fn map_macos_io_priority(io_class: SafeIoPriority) -> Option<i32> {
    match io_class {
        SafeIoPriority::Unchanged => None,
        SafeIoPriority::BestEffortLow => Some(MACOS_IOPOL_UTILITY),
        SafeIoPriority::Idle => Some(MACOS_IOPOL_THROTTLE),
    }
}

/// Returns relative priority rank for a macOS `IOPOL_*` policy (higher rank = higher priority).
#[must_use]
pub const fn macos_iopol_rank(policy: i32) -> u8 {
    match policy {
        1 => 4,     // IOPOL_IMPORTANT
        0 | 5 => 3, // IOPOL_DEFAULT / IOPOL_STANDARD
        2 => 2,     // IOPOL_PASSIVE
        4 => 1,     // IOPOL_UTILITY
        3 => 0,     // IOPOL_THROTTLE
        _ => 3,
    }
}

/// Verifies that applying `requested_policy` over `current_policy` on macOS is strictly
/// lower-or-equal (never boosting e.g. `IOPOL_THROTTLE` up to `IOPOL_UTILITY`).
#[must_use]
pub const fn macos_iopol_allows_lowering(current_policy: i32, requested_policy: i32) -> bool {
    let is_safe_target =
        requested_policy == MACOS_IOPOL_UTILITY || requested_policy == MACOS_IOPOL_THROTTLE;
    is_safe_target && macos_iopol_rank(requested_policy) <= macos_iopol_rank(current_policy)
}

/// Strictly lower-only OS mechanism selected for soft E-core / QoS / CPU-set restraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftCoreRestraintMode {
    /// No additional CPU-set or QoS restraint applied.
    None,
    /// Linux `sched_setaffinity` restricted to detected efficiency (E) cores.
    LinuxEfficiencyCpuAffinity,
    /// macOS Darwin `PRIO_DARWIN_BG` / background QoS tier (lower-only).
    MacOsBackgroundQos,
    /// Windows `SetProcessDefaultCpuSets` (efficiency class 0) + EcoQoS throttling.
    WindowsEfficiencyCpuSetsEcoQos,
}

/// Pure, cross-platform plan describing soft E-core / QoS restraint for a validated PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftCoreRestraintPlan {
    /// Selected OS restraint mechanism.
    pub mode: SoftCoreRestraintMode,
    /// Efficiency logical CPU IDs targeted when pinning on hybrid CPUs.
    pub target_cpu_ids: Vec<usize>,
    /// Always `true` for any active plan (never elevates priority or targets protected PIDs).
    pub lower_only_verified: bool,
    /// Human-readable summary of the restraint plan.
    pub detail: String,
}

/// Identifies efficiency (E) core logical CPU IDs from `(cpu_id, cpu_capacity)` pairs.
///
/// Returns an empty list on homogeneous CPUs where every core reports the same capacity.
#[must_use]
pub fn parse_linux_efficiency_core_ids(capacities: &[(usize, u32)]) -> Vec<usize> {
    if capacities.len() < 2 {
        return Vec::new();
    }
    let max_cap = capacities.iter().map(|&(_, c)| c).max().unwrap_or(0);
    let min_cap = capacities.iter().map(|&(_, c)| c).min().unwrap_or(0);
    if max_cap == 0 || max_cap == min_cap {
        return Vec::new();
    }
    let mut e_cores: Vec<usize> = capacities
        .iter()
        .filter(|&&(_, cap)| cap > 0 && cap < max_cap)
        .map(|&(id, _)| id)
        .collect();
    e_cores.sort_unstable();
    e_cores.dedup();
    e_cores
}

/// Pure, strictly lower-only planner for soft E-core / QoS / CPU-set restraint.
///
/// Refuses protected processes and any request with `cpu_nice < 5` so interactive foreground
/// workloads are never constrained to efficiency cores.
#[must_use]
pub fn plan_soft_ecore_restraint(
    platform: &str,
    cpu_nice: i8,
    io_class: SafeIoPriority,
    e_core_ids: &[usize],
    is_protected: bool,
) -> SoftCoreRestraintPlan {
    if is_protected || cpu_nice < 5 || matches!(io_class, SafeIoPriority::Unchanged) {
        return SoftCoreRestraintPlan {
            mode: SoftCoreRestraintMode::None,
            target_cpu_ids: Vec::new(),
            lower_only_verified: true,
            detail: "no soft E-core restraint required".to_string(),
        };
    }

    match platform {
        "linux" => {
            if e_core_ids.is_empty() {
                SoftCoreRestraintPlan {
                    mode: SoftCoreRestraintMode::None,
                    target_cpu_ids: Vec::new(),
                    lower_only_verified: true,
                    detail: "homogeneous Linux CPU topology: nice/ioprio restraint only"
                        .to_string(),
                }
            } else {
                SoftCoreRestraintPlan {
                    mode: SoftCoreRestraintMode::LinuxEfficiencyCpuAffinity,
                    target_cpu_ids: e_core_ids.to_vec(),
                    lower_only_verified: true,
                    detail: format!(
                        "Linux sched_setaffinity soft pin to {} E-core(s)",
                        e_core_ids.len()
                    ),
                }
            }
        }
        "macos" => SoftCoreRestraintPlan {
            mode: SoftCoreRestraintMode::MacOsBackgroundQos,
            target_cpu_ids: Vec::new(),
            lower_only_verified: true,
            detail: "macOS PRIO_DARWIN_BG / QoS BACKGROUND lower-only restraint".to_string(),
        },
        "windows" => SoftCoreRestraintPlan {
            mode: SoftCoreRestraintMode::WindowsEfficiencyCpuSetsEcoQos,
            target_cpu_ids: e_core_ids.to_vec(),
            lower_only_verified: true,
            detail: if e_core_ids.is_empty() {
                "Windows EcoQoS lower-only restraint".to_string()
            } else {
                format!(
                    "Windows SetProcessDefaultCpuSets ({} E-core ID(s)) + EcoQoS",
                    e_core_ids.len()
                )
            },
        },
        _ => SoftCoreRestraintPlan {
            mode: SoftCoreRestraintMode::None,
            target_cpu_ids: Vec::new(),
            lower_only_verified: true,
            detail: "soft E-core restraint unsupported on this platform".to_string(),
        },
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_efficiency_core_ids() -> Vec<usize> {
    let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return Vec::new();
    };
    let mut capacities = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        let Some(idx_str) = s.strip_prefix("cpu") else {
            continue;
        };
        let Ok(cpu_id) = idx_str.parse::<usize>() else {
            continue;
        };
        if let Ok(raw) = std::fs::read_to_string(entry.path().join("cpu_capacity"))
            && let Ok(cap) = raw.trim().parse::<u32>()
        {
            capacities.push((cpu_id, cap));
        }
    }
    parse_linux_efficiency_core_ids(&capacities)
}

#[cfg(target_os = "linux")]
fn apply_linux_ecore_affinity(pid: u32, e_core_ids: &[usize]) -> bool {
    if e_core_ids.is_empty() {
        return false;
    }
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    if raw_pid <= 1 {
        return false;
    }
    // SAFETY: `libc::cpu_set_t` is a C POD bitset initialized with `CPU_ZERO`.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: Initializes `set` before adding validated CPU IDs.
    unsafe {
        libc::CPU_ZERO(&mut set);
    }
    let mut added = 0usize;
    for &cpu in e_core_ids {
        if cpu < libc::CPU_SETSIZE as usize {
            // SAFETY: `cpu` is strictly `< CPU_SETSIZE`.
            unsafe {
                libc::CPU_SET(cpu, &mut set);
            }
            added += 1;
        }
    }
    if added == 0 {
        return false;
    }
    // SAFETY: `sched_setaffinity` restricts `raw_pid` to the non-empty E-core bitmask.
    let rc =
        unsafe { libc::sched_setaffinity(raw_pid, std::mem::size_of::<libc::cpu_set_t>(), &set) };
    rc == 0
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
fn apply_windows_default_cpu_sets(
    handle: windows_sys::Win32::Foundation::HANDLE,
    cpu_set_ids: &[u32],
) -> bool {
    if cpu_set_ids.is_empty() {
        return false;
    }
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

    type SetProcessDefaultCpuSetsFn =
        unsafe extern "system" fn(windows_sys::Win32::Foundation::HANDLE, *const u32, u32) -> i32;

    // SAFETY: `kernel32.dll` is always loaded in every Win32 process; symbol name is NUL-terminated.
    let hmod = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr().cast()) };
    if hmod.is_null() {
        return false;
    }
    // SAFETY: Resolves `SetProcessDefaultCpuSets` dynamically (Windows 10+).
    let proc = unsafe { GetProcAddress(hmod, c"SetProcessDefaultCpuSets".as_ptr().cast()) };
    let Some(func) = proc else {
        return false;
    };
    // SAFETY: Function pointer signature matches Win32 `SetProcessDefaultCpuSets`.
    let set_cpu_sets: SetProcessDefaultCpuSetsFn = unsafe { std::mem::transmute(func) };
    let count = u32::try_from(cpu_set_ids.len()).unwrap_or(0);
    if count == 0 {
        return false;
    }
    // SAFETY: `handle` has `PROCESS_SET_INFORMATION` and `cpu_set_ids` has `count` elements.
    unsafe { set_cpu_sets(handle, cpu_set_ids.as_ptr(), count) != 0 }
}

/// Strictly lower-only Windows background I/O & EcoQoS throttling plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsIoThrottlePlan {
    /// Enable EcoQoS (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`) via `SetProcessInformation`.
    pub enable_eco_qos: bool,
    /// Apply `PROCESS_MODE_BACKGROUND_BEGIN` via `SetPriorityClass` (only valid on current PID).
    pub use_background_mode_for_self: bool,
    /// Ensure process priority class is at least `IDLE_PRIORITY_CLASS` (strictly lower-only).
    pub downgrade_to_idle_class: bool,
    /// Expected resulting [`SafeIoPriority`] when throttling succeeds.
    pub applied_class: SafeIoPriority,
}

/// Computes the strictly lower-only Windows I/O throttling plan for `(io_class, cpu_nice, is_self_pid)`.
#[must_use]
pub const fn plan_windows_io_priority(
    io_class: SafeIoPriority,
    cpu_nice: i8,
    is_self_pid: bool,
) -> WindowsIoThrottlePlan {
    match io_class {
        SafeIoPriority::Unchanged => WindowsIoThrottlePlan {
            enable_eco_qos: false,
            use_background_mode_for_self: false,
            downgrade_to_idle_class: false,
            applied_class: SafeIoPriority::Unchanged,
        },
        SafeIoPriority::BestEffortLow => WindowsIoThrottlePlan {
            enable_eco_qos: true,
            use_background_mode_for_self: false,
            downgrade_to_idle_class: false,
            applied_class: SafeIoPriority::BestEffortLow,
        },
        SafeIoPriority::Idle => WindowsIoThrottlePlan {
            enable_eco_qos: true,
            use_background_mode_for_self: is_self_pid,
            downgrade_to_idle_class: cpu_nice < 10,
            applied_class: SafeIoPriority::Idle,
        },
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

    static PROC_BACKEND: std::sync::OnceLock<SysProcessBackend> = std::sync::OnceLock::new();
    let backend = PROC_BACKEND.get_or_init(SysProcessBackend::new);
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

    let applied_io = apply_unix_ioprio(pid, io_class);
    #[cfg(target_os = "linux")]
    if cpu_nice >= 10 && matches!(io_class, SafeIoPriority::Idle) {
        let e_cores = detect_linux_efficiency_core_ids();
        let plan = plan_soft_ecore_restraint("linux", cpu_nice, io_class, &e_cores, false);
        if plan.mode == SoftCoreRestraintMode::LinuxEfficiencyCpuAffinity {
            let _ = apply_linux_ecore_affinity(pid, &plan.target_cpu_ids);
        }
    }
    Ok((cpu_nice, applied_io))
}

#[cfg(target_os = "linux")]
fn apply_unix_ioprio(pid: u32, io_class: SafeIoPriority) -> SafeIoPriority {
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
        tracing::debug!(
            pid,
            ioprio,
            error = %std::io::Error::last_os_error(),
            "SYS_ioprio_set failed; leaving I/O priority unchanged"
        );
        SafeIoPriority::Unchanged
    }
}

#[cfg(target_os = "macos")]
fn apply_unix_ioprio(pid: u32, io_class: SafeIoPriority) -> SafeIoPriority {
    const IOPOL_TYPE_DISK: libc::c_int = 0;
    const IOPOL_SCOPE_PROCESS: libc::c_int = 0;
    const PRIO_DARWIN_PROCESS: libc::c_int = 4;
    const PRIO_DARWIN_BG: libc::c_int = 0x1000;

    unsafe extern "C" {
        fn getiopolicy_np(iotype: libc::c_int, scope: libc::c_int) -> libc::c_int;
        fn setiopolicy_np(
            iotype: libc::c_int,
            scope: libc::c_int,
            policy: libc::c_int,
        ) -> libc::c_int;
    }

    let Some(target_policy) = map_macos_io_priority(io_class) else {
        return SafeIoPriority::Unchanged;
    };

    if pid == std::process::id() {
        // SAFETY: Queries current process disk I/O policy (`IOPOL_TYPE_DISK`, `IOPOL_SCOPE_PROCESS`).
        let current = unsafe { getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS) };
        if current >= 0 && !macos_iopol_allows_lowering(current, target_policy) {
            return SafeIoPriority::Unchanged;
        }
        // SAFETY: Applies strictly lower-only `IOPOL_UTILITY` / `IOPOL_THROTTLE` to current process.
        let rc = unsafe { setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, target_policy) };
        return if rc == 0 {
            io_class
        } else {
            SafeIoPriority::Unchanged
        };
    }

    // For a target PID other than self, `setiopolicy_np` only accepts current process/thread scope.
    // XNU's `setpriority(PRIO_DARWIN_PROCESS, pid, PRIO_DARWIN_BG)` is strictly lower-only and
    // places the target process into Darwin background state: in addition to `IOPOL_THROTTLE` disk
    // I/O, the kernel also throttles CPU scheduling (efficiency cores), timer coalescing, and
    // memory/network activity. Note that `broomie-helper` never clears `PRIO_DARWIN_BG`, so this
    // transition is one-way for the lifetime of the target process (or until the process resets it).
    set_errno(0);
    // SAFETY: Queries whether `pid` is already in Darwin background state.
    let current_bg = unsafe { libc::getpriority(PRIO_DARWIN_PROCESS, pid as libc::id_t) };
    let err = std::io::Error::last_os_error();
    if !(current_bg == -1 && err.raw_os_error().unwrap_or(0) != 0) && current_bg >= PRIO_DARWIN_BG {
        return io_class;
    }
    // SAFETY: Lower-only `PRIO_DARWIN_BG` transition for validated non-protected `pid`.
    let rc = unsafe { libc::setpriority(PRIO_DARWIN_PROCESS, pid as libc::id_t, PRIO_DARWIN_BG) };
    if rc == 0 {
        io_class
    } else {
        tracing::debug!(
            pid,
            error = %std::io::Error::last_os_error(),
            "setpriority(PRIO_DARWIN_BG) failed; leaving I/O priority unchanged"
        );
        SafeIoPriority::Unchanged
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn apply_unix_ioprio(_pid: u32, _io_class: SafeIoPriority) -> SafeIoPriority {
    SafeIoPriority::Unchanged
}

#[cfg(target_os = "windows")]
fn apply_priority_os(
    pid: u32,
    cpu_nice: i8,
    io_class: SafeIoPriority,
) -> Result<(i8, SafeIoPriority), (HelperRejectCode, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, OpenProcess,
        PROCESS_MODE_BACKGROUND_BEGIN, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
        PROCESS_SET_INFORMATION, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened via `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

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
    let _guard = HandleGuard(handle);

    // SAFETY: `handle` is a valid process handle and `target_class` is non-realtime.
    let ok = unsafe { SetPriorityClass(handle, target_class) };
    if ok == 0 {
        return Err((
            HelperRejectCode::InternalError,
            format!(
                "SetPriorityClass failed for PID {pid}: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }

    let plan = plan_windows_io_priority(io_class, cpu_nice, pid == std::process::id());
    if plan.applied_class == SafeIoPriority::Unchanged {
        return Ok((cpu_nice, SafeIoPriority::Unchanged));
    }

    let mut applied_any = false;
    if plan.enable_eco_qos {
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            // Strictly lower-only: enables EcoQoS throttling (`StateMask == ControlMask`).
            StateMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        };
        // SAFETY: `handle` has `PROCESS_SET_INFORMATION` and `state` matches `ProcessPowerThrottling`.
        let qos_ok = unsafe {
            SetProcessInformation(
                handle,
                ProcessPowerThrottling,
                (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
                u32::try_from(std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>()).unwrap_or(0),
            )
        };
        if qos_ok != 0 {
            applied_any = true;
        }
    }
    if plan.use_background_mode_for_self {
        // SAFETY: `PROCESS_MODE_BACKGROUND_BEGIN` is valid on the current process handle.
        if unsafe { SetPriorityClass(handle, PROCESS_MODE_BACKGROUND_BEGIN) } != 0 {
            applied_any = true;
        }
    }
    if plan.downgrade_to_idle_class {
        // SAFETY: Lower-only transition to `IDLE_PRIORITY_CLASS`.
        if unsafe { SetPriorityClass(handle, IDLE_PRIORITY_CLASS) } != 0 {
            applied_any = true;
        }
    }
    let applied_io = if applied_any {
        plan.applied_class
    } else {
        SafeIoPriority::Unchanged
    };
    Ok((cpu_nice, applied_io))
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

    #[test]
    fn macos_and_windows_io_priority_plans_preserve_lower_only_guarantees() {
        // macOS mapping and lower-only policy ordering
        assert_eq!(map_macos_io_priority(SafeIoPriority::Unchanged), None);
        assert_eq!(
            map_macos_io_priority(SafeIoPriority::BestEffortLow),
            Some(MACOS_IOPOL_UTILITY)
        );
        assert_eq!(
            map_macos_io_priority(SafeIoPriority::Idle),
            Some(MACOS_IOPOL_THROTTLE)
        );

        assert!(macos_iopol_allows_lowering(0, MACOS_IOPOL_UTILITY)); // DEFAULT -> UTILITY
        assert!(macos_iopol_allows_lowering(1, MACOS_IOPOL_THROTTLE)); // IMPORTANT -> THROTTLE
        assert!(macos_iopol_allows_lowering(
            MACOS_IOPOL_UTILITY,
            MACOS_IOPOL_THROTTLE
        )); // UTILITY -> THROTTLE
        assert!(
            !macos_iopol_allows_lowering(MACOS_IOPOL_THROTTLE, MACOS_IOPOL_UTILITY),
            "must NEVER boost IOPOL_THROTTLE up to IOPOL_UTILITY"
        );
        assert!(
            !macos_iopol_allows_lowering(0, 1),
            "must NEVER allow IOPOL_IMPORTANT"
        );
        assert!(
            !macos_iopol_allows_lowering(0, 5),
            "must NEVER allow IOPOL_STANDARD"
        );

        // Windows EcoQoS + background mode plans
        let unchanged = plan_windows_io_priority(SafeIoPriority::Unchanged, 5, false);
        assert!(!unchanged.enable_eco_qos);
        assert!(!unchanged.use_background_mode_for_self);
        assert!(!unchanged.downgrade_to_idle_class);
        assert_eq!(unchanged.applied_class, SafeIoPriority::Unchanged);

        let be_low = plan_windows_io_priority(SafeIoPriority::BestEffortLow, 5, false);
        assert!(be_low.enable_eco_qos);
        assert!(!be_low.use_background_mode_for_self);
        assert!(!be_low.downgrade_to_idle_class);
        assert_eq!(be_low.applied_class, SafeIoPriority::BestEffortLow);

        let idle_remote = plan_windows_io_priority(SafeIoPriority::Idle, 5, false);
        assert!(idle_remote.enable_eco_qos);
        assert!(!idle_remote.use_background_mode_for_self);
        assert!(idle_remote.downgrade_to_idle_class);
        assert_eq!(idle_remote.applied_class, SafeIoPriority::Idle);

        let idle_self = plan_windows_io_priority(SafeIoPriority::Idle, 15, true);
        assert!(idle_self.enable_eco_qos);
        assert!(idle_self.use_background_mode_for_self);
        assert!(!idle_self.downgrade_to_idle_class);
        assert_eq!(idle_self.applied_class, SafeIoPriority::Idle);
    }

    #[test]
    fn soft_ecore_restraint_plans_are_strictly_lower_only_across_os() {
        // Homogeneous CPUs yield no E-cores.
        assert!(parse_linux_efficiency_core_ids(&[(0, 1024), (1, 1024)]).is_empty());
        // Hybrid P/E topology extracts only efficiency cores.
        assert_eq!(
            parse_linux_efficiency_core_ids(&[(0, 1024), (1, 1024), (2, 512), (3, 512)]),
            vec![2, 3]
        );

        let linux_plan =
            plan_soft_ecore_restraint("linux", 10, SafeIoPriority::Idle, &[2, 3], false);
        assert_eq!(
            linux_plan.mode,
            SoftCoreRestraintMode::LinuxEfficiencyCpuAffinity
        );
        assert_eq!(linux_plan.target_cpu_ids, vec![2, 3]);
        assert!(linux_plan.lower_only_verified);

        let mac_plan = plan_soft_ecore_restraint("macos", 10, SafeIoPriority::Idle, &[], false);
        assert_eq!(mac_plan.mode, SoftCoreRestraintMode::MacOsBackgroundQos);

        let win_plan =
            plan_soft_ecore_restraint("windows", 10, SafeIoPriority::Idle, &[8, 9], false);
        assert_eq!(
            win_plan.mode,
            SoftCoreRestraintMode::WindowsEfficiencyCpuSetsEcoQos
        );

        // Protected process or low nice (< 5) is strictly refused.
        assert_eq!(
            plan_soft_ecore_restraint("linux", 10, SafeIoPriority::Idle, &[2, 3], true).mode,
            SoftCoreRestraintMode::None
        );
        assert_eq!(
            plan_soft_ecore_restraint("linux", 0, SafeIoPriority::Idle, &[2, 3], false).mode,
            SoftCoreRestraintMode::None
        );
    }
}
