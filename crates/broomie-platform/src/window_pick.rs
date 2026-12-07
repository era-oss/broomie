//! Cross-platform window target picker for Hunter Mode ("Pick Window") and PID window lookup.
//!
//! - **Windows:** `GetCursorPos` + `WindowFromPoint` (`GA_ROOT` / `GetForegroundWindow` fallback) +
//!   `GetWindowThreadProcessId` + `GetWindowTextW`.
//! - **macOS:** bounded `osascript` frontmost application & window query.
//! - **Linux:** Wayland compositor IPC (`hyprctl activewindow -j`, `swaymsg -t get_tree`) and X11
//!   (`xdotool` / `xprop`), gracefully returning `Ok(None)` when the compositor restricts global
//!   pointer/window queries, alongside [`inspect_window_at_pid`].

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;
use crate::process::{ProcessInspector, resolve_process_app_group};

/// Metadata describing an interactively picked or PID-resolved GUI window target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickedWindowTarget {
    /// Owning process ID.
    pub pid: u32,
    /// Short process name.
    pub process_name: String,
    /// Window title, if exposed by the windowing system.
    pub window_title: Option<String>,
    /// Executable path, if inspectable.
    pub exe: Option<PathBuf>,
    /// Application group or bundle/desktop identifier, if resolved.
    pub app_identifier: Option<String>,
    /// Detection source (`"windows-cursor"`, `"macos-frontmost"`, `"wayland-hyprland"`, `"wayland-sway"`, `"x11-xprop"`, `"pid-fallback"`, etc.).
    pub source: String,
}

/// Inspects the current active or pointer-targeted GUI window on the host OS.
///
/// Returns `Ok(None)` gracefully when headless or when the compositor restricts global pointer
/// grabs (e.g., standard Wayland sessions without Hyprland/Sway/X11 IPC).
pub fn pick_window_target(
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        pick_window_windows(inspector)
    }

    #[cfg(target_os = "macos")]
    {
        pick_window_macos(inspector)
    }

    #[cfg(target_os = "linux")]
    {
        pick_window_linux(inspector)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = inspector;
        Ok(None)
    }
}

/// Builds a [`PickedWindowTarget`] directly from a known `pid` (used when global pointer
/// capture is unavailable or when inspecting a specific target process).
pub fn inspect_window_at_pid(
    pid: u32,
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    if pid == 0 {
        return Ok(None);
    }
    let Some(proc_info) = inspector.inspect_process_light(pid)? else {
        return Ok(None);
    };
    let group = resolve_process_app_group(&proc_info);

    #[cfg(target_os = "windows")]
    let window_title = find_windows_title_for_pid(pid);
    #[cfg(not(target_os = "windows"))]
    let window_title = None;

    Ok(Some(PickedWindowTarget {
        pid,
        process_name: proc_info.name,
        window_title,
        exe: proc_info.exe,
        app_identifier: Some(group.group_id),
        source: "pid-fallback".to_string(),
    }))
}

fn build_target_from_pid(
    pid: u32,
    window_title: Option<String>,
    app_identifier_override: Option<String>,
    source: &str,
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    if pid == 0 {
        return Ok(None);
    }
    let proc_info = inspector.inspect_process_light(pid)?;
    match proc_info {
        Some(info) => {
            let app_id = app_identifier_override
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resolve_process_app_group(&info).group_id);
            Ok(Some(PickedWindowTarget {
                pid,
                process_name: info.name,
                window_title,
                exe: info.exe,
                app_identifier: Some(app_id),
                source: source.to_string(),
            }))
        }
        None => Ok(Some(PickedWindowTarget {
            pid,
            process_name: format!("pid-{pid}"),
            window_title,
            exe: None,
            app_identifier: app_identifier_override.filter(|s| !s.is_empty()),
            source: source.to_string(),
        })),
    }
}

/// Parses `hyprctl activewindow -j` JSON output into `(pid, title, class)`.
pub fn parse_hyprland_activewindow_json(
    raw: &str,
) -> Option<(u32, Option<String>, Option<String>)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let pid_u64 = obj.get("pid").and_then(serde_json::Value::as_u64)?;
    let pid = u32::try_from(pid_u64).ok().filter(|&p| p > 0)?;
    let title = obj
        .get("title")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let class = obj
        .get("class")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((pid, title, class))
}

/// Parses `swaymsg -t get_tree` JSON output and returns `(pid, name, app_id)` for the focused node.
pub fn parse_sway_tree_focused_json(raw: &str) -> Option<(u32, Option<String>, Option<String>)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    find_focused_sway_node(&val)
}

fn find_focused_sway_node(
    val: &serde_json::Value,
) -> Option<(u32, Option<String>, Option<String>)> {
    let obj = val.as_object()?;
    if obj.get("focused").and_then(serde_json::Value::as_bool) == Some(true)
        && let Some(pid_u64) = obj.get("pid").and_then(serde_json::Value::as_u64)
        && let Ok(pid) = u32::try_from(pid_u64)
        && pid > 0
    {
        let title = obj
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let app_id = obj
            .get("app_id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        return Some((pid, title, app_id));
    }

    for key in ["nodes", "floating_nodes"] {
        if let Some(children) = obj.get(key).and_then(serde_json::Value::as_array) {
            for child in children {
                if let Some(found) = find_focused_sway_node(child) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Parses `xprop -root _NET_ACTIVE_WINDOW` output into a hexadecimal window ID (e.g. `"0x3a00004"`).
pub fn parse_xprop_net_active_window(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if line.contains("_NET_ACTIVE_WINDOW")
            && let Some((_, rhs)) = line.split_once('#')
        {
            let id = rhs.split_whitespace().next()?.trim().trim_end_matches(',');
            if let Some(hex) = id.strip_prefix("0x")
                && !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && u64::from_str_radix(hex, 16).ok().is_some_and(|v| v != 0)
            {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// Parses `xprop -id <id> _NET_WM_PID _NET_WM_NAME WM_NAME WM_CLASS` output into
/// `(pid, window_title, wm_class)`.
pub fn parse_xprop_window_pid_and_title(
    raw: &str,
) -> (Option<u32>, Option<String>, Option<String>) {
    let mut pid = None;
    let mut net_title = None;
    let mut legacy_title = None;
    let mut wm_class = None;

    for line in raw.lines() {
        if line.starts_with("_NET_WM_PID")
            && let Some((_, rhs)) = line.split_once('=')
        {
            pid = rhs.trim().parse::<u32>().ok().filter(|&p| p > 0);
        } else if line.starts_with("_NET_WM_NAME")
            && let Some((_, rhs)) = line.split_once('=')
        {
            net_title = extract_first_quoted(rhs);
        } else if line.starts_with("WM_NAME")
            && let Some((_, rhs)) = line.split_once('=')
        {
            legacy_title = extract_first_quoted(rhs);
        } else if line.starts_with("WM_CLASS")
            && let Some((_, rhs)) = line.split_once('=')
        {
            wm_class = extract_last_quoted(rhs);
        }
    }

    (pid, net_title.or(legacy_title), wm_class)
}

/// Parses tab-separated `osascript` output (`pid\tbundle_id\tproc_name\twindow_title`).
pub fn parse_macos_frontmost_osascript(raw: &str) -> Option<(u32, Option<String>, Option<String>)> {
    let line = raw.lines().find(|l| !l.trim().is_empty())?;
    let mut cols = line.splitn(4, '\t');
    let pid = cols.next()?.trim().parse::<u32>().ok().filter(|&p| p > 0)?;
    let bundle_id = cols
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "missing value")
        .map(str::to_string);
    let _proc_name = cols.next();
    let title = cols
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "missing value")
        .map(str::to_string);
    Some((pid, title, bundle_id))
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = s[start..].find('"')?;
    let val = s[start..start + end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn extract_last_quoted(s: &str) -> Option<String> {
    let end = s.rfind('"')?;
    let start = s[..end].rfind('"')? + 1;
    let val = s[start..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

#[cfg(target_os = "linux")]
fn pick_window_linux(
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    use std::time::Duration;

    // 1. Hyprland IPC
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
        && let Ok(out) = crate::cmd::run_command_bounded(
            "hyprctl",
            &["activewindow", "-j"],
            &[],
            Duration::from_secs(1),
            64 * 1024,
        )
        && out.status.success()
        && let Some((pid, title, class)) =
            parse_hyprland_activewindow_json(&String::from_utf8_lossy(&out.stdout))
    {
        return build_target_from_pid(pid, title, class, "wayland-hyprland", inspector);
    }

    // 2. Sway IPC
    if std::env::var_os("SWAYSOCK").is_some()
        && let Ok(out) = crate::cmd::run_command_bounded(
            "swaymsg",
            &["-t", "get_tree"],
            &[],
            Duration::from_secs(1),
            512 * 1024,
        )
        && out.status.success()
        && let Some((pid, title, app_id)) =
            parse_sway_tree_focused_json(&String::from_utf8_lossy(&out.stdout))
    {
        return build_target_from_pid(pid, title, app_id, "wayland-sway", inspector);
    }

    // 3. X11 / XWayland (`xdotool` then `xprop`)
    if std::env::var_os("DISPLAY").is_some() {
        if let Ok(pid_out) = crate::cmd::run_command_bounded(
            "xdotool",
            &["getwindowfocus", "getwindowpid"],
            &[],
            Duration::from_secs(1),
            4096,
        ) && pid_out.status.success()
            && let Ok(pid) = String::from_utf8_lossy(&pid_out.stdout)
                .trim()
                .parse::<u32>()
            && pid > 0
        {
            let title = crate::cmd::run_command_bounded(
                "xdotool",
                &["getwindowfocus", "getwindowname"],
                &[],
                Duration::from_secs(1),
                4096,
            )
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
            return build_target_from_pid(pid, title, None, "x11-xdotool", inspector);
        }

        if let Ok(root_out) = crate::cmd::run_command_bounded(
            "xprop",
            &["-root", "_NET_ACTIVE_WINDOW"],
            &[],
            Duration::from_secs(1),
            8192,
        ) && root_out.status.success()
            && let Some(win_id) =
                parse_xprop_net_active_window(&String::from_utf8_lossy(&root_out.stdout))
            && let Ok(win_out) = crate::cmd::run_command_bounded(
                "xprop",
                &[
                    "-id",
                    &win_id,
                    "_NET_WM_PID",
                    "_NET_WM_NAME",
                    "WM_NAME",
                    "WM_CLASS",
                ],
                &[],
                Duration::from_secs(1),
                16 * 1024,
            )
            && win_out.status.success()
        {
            let (pid_opt, title, class) =
                parse_xprop_window_pid_and_title(&String::from_utf8_lossy(&win_out.stdout));
            if let Some(pid) = pid_opt {
                return build_target_from_pid(pid, title, class, "x11-xprop", inspector);
            }
        }
    }

    Ok(None)
}

#[cfg(target_os = "macos")]
fn pick_window_macos(
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    use std::ffi::OsStr;
    use std::time::Duration;

    let script = concat!(
        "tell application \"System Events\"\n",
        "  set fp to first application process whose frontmost is true\n",
        "  set pidVal to unix id of fp\n",
        "  set bidVal to bundle identifier of fp\n",
        "  set pnameVal to name of fp\n",
        "  set wtitle to \"\"\n",
        "  try\n",
        "    set wtitle to name of front window of fp\n",
        "  end try\n",
        "  return (pidVal as text) & \"\t\" & (bidVal as text) & \"\t\" & (pnameVal as text) & \"\t\" & (wtitle as text)\n",
        "end tell"
    );
    let args = [OsStr::new("-e"), OsStr::new(script)];
    let Ok(out) = crate::cmd::run_command_bounded_os(
        "/usr/bin/osascript",
        &args,
        &[],
        Duration::from_secs(2),
        16 * 1024,
    ) else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    let Some((pid, title, bundle_id)) =
        parse_macos_frontmost_osascript(&String::from_utf8_lossy(&out.stdout))
    else {
        return Ok(None);
    };
    build_target_from_pid(pid, title, bundle_id, "macos-frontmost", inspector)
}

#[cfg(target_os = "windows")]
fn pick_window_windows(
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    use windows_sys::Win32::Foundation::{HWND, POINT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GA_ROOT, GetAncestor, GetCursorPos, GetForegroundWindow, GetWindowTextW,
        GetWindowThreadProcessId, WindowFromPoint,
    };

    let self_pid = std::process::id();
    let mut pt = POINT { x: 0, y: 0 };
    let mut source = "windows-cursor";
    let mut target_pid: u32 = 0;
    let mut target_hwnd: HWND = std::ptr::null_mut();

    // SAFETY: `pt` is a stack-allocated `POINT` initialized to zero.
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        // SAFETY: `WindowFromPoint` reads the window at `pt` without taking ownership.
        let child_hwnd = unsafe { WindowFromPoint(pt) };
        if !child_hwnd.is_null() {
            // SAFETY: `GetAncestor(child_hwnd, GA_ROOT)` returns the root window or null.
            let root = unsafe { GetAncestor(child_hwnd, GA_ROOT) };
            let hwnd = if root.is_null() { child_hwnd } else { root };
            let mut pid: u32 = 0;
            // SAFETY: `hwnd` is non-null and `pid` is a valid stack out-pointer.
            unsafe {
                GetWindowThreadProcessId(hwnd, &mut pid);
            }
            if pid != 0 && pid != self_pid {
                target_pid = pid;
                target_hwnd = hwnd;
            }
        }
    }

    if target_pid == 0 {
        // SAFETY: `GetForegroundWindow` returns the current foreground window handle or null.
        let fg = unsafe { GetForegroundWindow() };
        if !fg.is_null() {
            let mut pid: u32 = 0;
            // SAFETY: `fg` is non-null and `pid` is a valid stack out-pointer.
            unsafe {
                GetWindowThreadProcessId(fg, &mut pid);
            }
            if pid != 0 {
                target_pid = pid;
                target_hwnd = fg;
                source = "windows-foreground";
            }
        }
    }

    if target_pid == 0 {
        return Ok(None);
    }

    let title = if !target_hwnd.is_null() {
        let mut buf = [0u16; 512];
        // SAFETY: `buf` is a writable 512-unit UTF-16 buffer.
        let len = unsafe { GetWindowTextW(target_hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 {
            let text = String::from_utf16_lossy(&buf[..len as usize])
                .trim()
                .to_string();
            (!text.is_empty()).then_some(text)
        } else {
            None
        }
    } else {
        None
    };

    build_target_from_pid(target_pid, title, None, source, inspector)
}

#[cfg(target_os = "windows")]
fn find_windows_title_for_pid(target_pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    };
    use windows_sys::core::BOOL;

    struct Ctx {
        target_pid: u32,
        title: Option<String>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut pid: u32 = 0;
        // SAFETY: `hwnd` is supplied by `EnumWindows` and `pid` is a valid stack pointer.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        // SAFETY: `lparam` points to `Ctx` alive for the synchronous `EnumWindows` invocation.
        let ctx = unsafe { &mut *(lparam as *mut Ctx) };
        // SAFETY: `IsWindowVisible` inspects a valid window handle.
        if pid == ctx.target_pid && unsafe { IsWindowVisible(hwnd) } != 0 {
            let mut buf = [0u16; 512];
            // SAFETY: `buf` is a writable 512-unit UTF-16 buffer.
            let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if len > 0 {
                let text = String::from_utf16_lossy(&buf[..len as usize])
                    .trim()
                    .to_string();
                if !text.is_empty() {
                    ctx.title = Some(text);
                    return 0;
                }
            }
        }
        1
    }

    let mut ctx = Ctx {
        target_pid,
        title: None,
    };
    let lparam = (&mut ctx as *mut Ctx) as LPARAM;
    // SAFETY: `enum_cb` only mutates `ctx` synchronously on this thread.
    unsafe {
        EnumWindows(Some(enum_cb), lparam);
    }
    ctx.title
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::mock::MockProcessBackend;
    use crate::process::{ProcessInfo, ProcessStatus};

    fn make_proc(pid: u32, name: &str, exe: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: exe.map(PathBuf::from),
            cwd: None,
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn parse_hyprland_and_sway_ipc_payloads() {
        let hypr = r#"{"address":"0x55","at":[0,0],"size":[1280,720],"class":"firefox","title":"Docs — Mozilla Firefox","pid":4242,"xwayland":false}"#;
        let (pid, title, class) =
            parse_hyprland_activewindow_json(hypr).expect("hyprland activewindow");
        assert_eq!(pid, 4242);
        assert_eq!(title.as_deref(), Some("Docs — Mozilla Firefox"));
        assert_eq!(class.as_deref(), Some("firefox"));

        let sway = r#"{"id":1,"name":"root","focused":false,"nodes":[{"id":2,"name":"1","focused":false,"nodes":[],"floating_nodes":[{"id":9,"name":"Alacritty","app_id":"Alacritty","pid":7777,"focused":true,"nodes":[],"floating_nodes":[]}]}],"floating_nodes":[]}"#;
        let (spid, stitle, sapp) = parse_sway_tree_focused_json(sway).expect("sway focused");
        assert_eq!(spid, 7777);
        assert_eq!(stitle.as_deref(), Some("Alacritty"));
        assert_eq!(sapp.as_deref(), Some("Alacritty"));
    }

    #[test]
    fn parse_xprop_and_macos_osascript_outputs() {
        let root_xprop = "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00004\n";
        assert_eq!(
            parse_xprop_net_active_window(root_xprop).as_deref(),
            Some("0x3a00004")
        );
        assert_eq!(
            parse_xprop_net_active_window(
                "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00004, 0x0\n"
            )
            .as_deref(),
            Some("0x3a00004")
        );
        assert!(
            parse_xprop_net_active_window("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n")
                .is_none()
        );

        // Reject overflowing u64 PID instead of truncating `u64 as u32` (PLAT-18).
        let overflow_hypr = r#"{"pid":4294967296,"title":"overflow"}"#;
        assert!(parse_hyprland_activewindow_json(overflow_hypr).is_none());
        let overflow_sway = r#"{"pid":4294967297,"focused":true,"name":"overflow"}"#;
        assert!(parse_sway_tree_focused_json(overflow_sway).is_none());

        // UTF-16 surrogate pairs in JSON titles (PLAT-18).
        let emoji_hypr = r#"{"pid":123,"title":"Test \uD83D\uDE80 Launch","class":"term"}"#;
        let (_, etitle, _) =
            parse_hyprland_activewindow_json(emoji_hypr).expect("surrogate pair json");
        assert_eq!(etitle.as_deref(), Some("Test 🚀 Launch"));

        let win_xprop = "\
_NET_WM_PID(CARDINAL) = 8812
_NET_WM_NAME(UTF8_STRING) = \"main.rs - Visual Studio Code\"
WM_CLASS(STRING) = \"code\", \"Code\"
";
        let (pid, title, cls) = parse_xprop_window_pid_and_title(win_xprop);
        assert_eq!(pid, Some(8812));
        assert_eq!(title.as_deref(), Some("main.rs - Visual Studio Code"));
        assert_eq!(cls.as_deref(), Some("Code"));

        let mac_out = "312\tcom.apple.Safari\tSafari\tApple\n";
        let (mpid, mtitle, mbid) =
            parse_macos_frontmost_osascript(mac_out).expect("macos osascript");
        assert_eq!(mpid, 312);
        assert_eq!(mtitle.as_deref(), Some("Apple"));
        assert_eq!(mbid.as_deref(), Some("com.apple.Safari"));
    }

    #[test]
    fn inspect_window_at_pid_uses_inspector_and_app_grouping() {
        let mock = MockProcessBackend::new(
            vec![make_proc(5150, "firefox", Some("/usr/lib/firefox/firefox"))],
            9999,
        );
        let picked = inspect_window_at_pid(5150, &mock)
            .expect("inspect")
            .expect("target exists");
        assert_eq!(picked.pid, 5150);
        assert_eq!(picked.process_name, "firefox");
        assert_eq!(picked.source, "pid-fallback");
        assert!(picked.app_identifier.is_some());

        assert!(inspect_window_at_pid(0, &mock).expect("pid 0").is_none());
        assert!(
            inspect_window_at_pid(12345, &mock)
                .expect("missing pid")
                .is_none()
        );
    }
}
