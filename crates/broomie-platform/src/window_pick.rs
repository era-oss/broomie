//! Cross-platform window target picker for Hunter Mode ("Pick Window") and PID window lookup.
//!
//! - **Windows:** `GetCursorPos` + `WindowFromPoint` (`GA_ROOT` / `GetForegroundWindow` fallback) +
//!   `GetWindowThreadProcessId` + `GetWindowTextW`.
//! - **macOS:** Quartz `CGWindowListCopyWindowInfo` cursor window hit-test (with real
//!   `window_title` when exposed) and bounded `osascript` frontmost fallback.
//! - **Linux:** Wayland compositor IPC (`hyprctl activewindow -j`, `swaymsg -t get_tree`,
//!   KDE `kdotool`, GNOME `gdbus` Shell introspection / Window Calls extension, XDG Desktop
//!   Portal check) and X11 (`xdotool` / `xprop`), gracefully returning `Ok(None)` when the
//!   compositor restricts global pointer/window queries, alongside [`inspect_window_at_pid`].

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
    #[cfg(target_os = "macos")]
    let window_title = find_macos_cgwindow_title_for_pid(pid);
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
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

/// Candidate window entry returned from CoreGraphics `CGWindowListCopyWindowInfo` (front-to-back).
#[derive(Debug, Clone, PartialEq)]
pub struct MacosCgWindowCandidate {
    pub pid: u32,
    pub layer: i32,
    pub alpha: f64,
    pub onscreen: bool,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub owner_name: Option<String>,
    pub window_title: Option<String>,
}

/// Selects the front-most visible normal-layer window under `(cursor_x, cursor_y)` from
/// `CGWindowListCopyWindowInfo` candidates sorted front-to-back.
pub fn select_macos_cgwindow_at_point(
    windows_front_to_back: &[MacosCgWindowCandidate],
    cursor_x: f64,
    cursor_y: f64,
    exclude_pid: u32,
) -> Option<(u32, Option<String>)> {
    for win in windows_front_to_back {
        if win.pid == 0 || win.pid == exclude_pid {
            continue;
        }
        if !win.onscreen
            || win.layer != 0
            || win.alpha <= 0.0
            || win.width < 1.0
            || win.height < 1.0
        {
            continue;
        }
        if win
            .owner_name
            .as_deref()
            .is_some_and(|o| matches!(o, "Window Server" | "Wallpaper" | "Dock"))
        {
            continue;
        }
        let within_x = cursor_x >= win.x && cursor_x <= win.x + win.width;
        let within_y = cursor_y >= win.y && cursor_y <= win.y + win.height;
        if within_x && within_y {
            let title = win
                .window_title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return Some((win.pid, title));
        }
    }
    None
}

/// Parses `kdotool` command outputs (`getwindowpid`, `getwindowname`, `getwindowclassname`).
pub fn parse_kdotool_window_fields(
    pid_out: &str,
    name_out: &str,
    class_out: &str,
) -> Option<(u32, Option<String>, Option<String>)> {
    let pid = pid_out.trim().parse::<u32>().ok().filter(|&p| p > 0)?;
    let title = name_out
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_string);
    let class = class_out
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_string);
    Some((pid, title, class))
}

/// Parses `gdbus` GVariant output from GNOME Shell's `org.gnome.Shell.Introspect.GetWindows`.
pub fn parse_gnome_introspect_windows_dbus(
    raw: &str,
) -> Option<(u32, Option<String>, Option<String>)> {
    for entry_body in split_gvariant_dict_entries(raw) {
        let focused = extract_gvariant_bool(entry_body, "has-focus")
            .or_else(|| extract_gvariant_bool(entry_body, "focused"))
            .unwrap_or(false);
        if !focused {
            continue;
        }
        let Some(pid) = extract_gvariant_u32(entry_body, "pid").filter(|&p| p > 0) else {
            continue;
        };
        let title = extract_gvariant_string(entry_body, "title");
        let app_id = extract_gvariant_string(entry_body, "app-id")
            .or_else(|| extract_gvariant_string(entry_body, "wm-class"));
        return Some((pid, title, app_id));
    }
    None
}

/// Parses `gdbus` output from GNOME Shell Window Calls extension (`org.gnome.Shell.Extensions.Windows.List`).
pub fn parse_gnome_window_calls_list_dbus(
    raw: &str,
) -> Option<(u32, Option<String>, Option<String>)> {
    let trimmed = raw.trim();
    let json_text = if let Some(inner) = trimmed
        .strip_prefix("('")
        .and_then(|s| s.strip_suffix("',)").or_else(|| s.strip_suffix("')")))
    {
        unescape_gvariant_single_quoted(inner)
    } else if let Some(inner) = trimmed
        .strip_prefix("(\"")
        .and_then(|s| s.strip_suffix("\",)").or_else(|| s.strip_suffix("\")")))
    {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        trimmed.to_string()
    };

    let val: serde_json::Value = serde_json::from_str(&json_text).ok()?;
    let entries = val.as_array()?;
    for item in entries {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let is_focused = obj
            .get("focus")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !is_focused {
            continue;
        }
        let Some(pid_u64) = obj.get("pid").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid_u64) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let title = obj
            .get("title")
            .or_else(|| obj.get("caption"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let app_id = obj
            .get("wm_class")
            .or_else(|| obj.get("wm_class_instance"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        return Some((pid, title, app_id));
    }
    None
}

/// Checks whether a D-Bus `ListNames` / `NameHasOwner` payload reports `org.freedesktop.portal.Desktop`.
pub fn has_xdg_desktop_portal_from_dbus(raw: &str) -> bool {
    raw.contains("org.freedesktop.portal.Desktop") || raw.trim().starts_with("(true")
}

fn split_gvariant_dict_entries(raw: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let bytes = raw.as_bytes();
    let mut in_sq = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut entry_start: Option<usize> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_sq {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_sq = false;
            }
            continue;
        }
        match b {
            b'\'' => in_sq = true,
            b'{' => {
                depth += 1;
                if depth == 2 {
                    entry_start = Some(idx + 1);
                }
            }
            b'}' => {
                if depth == 2
                    && let Some(start) = entry_start.take()
                {
                    entries.push(&raw[start..idx]);
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    entries
}

fn find_gvariant_field<'a>(entry: &'a str, key: &str) -> Option<&'a str> {
    let needle_sq = format!("'{key}':");
    let pos = entry.find(&needle_sq)?;
    let after_colon = entry[pos + needle_sq.len()..].trim_start();
    Some(after_colon.strip_prefix('<').unwrap_or(after_colon))
}

fn extract_gvariant_bool(entry: &str, key: &str) -> Option<bool> {
    let rest = find_gvariant_field(entry, key)?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_gvariant_u32(entry: &str, key: &str) -> Option<u32> {
    let mut rest = find_gvariant_field(entry, key)?.trim_start();
    for prefix in ["uint32 ", "int32 ", "uint64 ", "int64 "] {
        if let Some(stripped) = rest.strip_prefix(prefix) {
            rest = stripped.trim_start();
            break;
        }
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

fn extract_gvariant_string(entry: &str, key: &str) -> Option<String> {
    let rest = find_gvariant_field(entry, key)?.trim_start();
    let after_quote = rest.strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                let trimmed = out.trim();
                return (!trimmed.is_empty()).then(|| trimmed.to_string());
            }
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => break,
            },
            other => out.push(other),
        }
    }
    None
}

fn unescape_gvariant_single_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\'') => out.push('\''),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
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

    // 3. KDE Wayland (`kdotool`)
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && crate::cmd::find_executable_in_enriched_path("kdotool").is_some()
        && let Ok(id_out) = crate::cmd::run_command_bounded(
            "kdotool",
            &["getactivewindow"],
            &[],
            Duration::from_millis(800),
            4096,
        )
        && id_out.status.success()
        && let Some(win_id) = String::from_utf8_lossy(&id_out.stdout)
            .lines()
            .map(str::trim)
            .find(|s| !s.is_empty())
    {
        let pid_stdout = crate::cmd::run_command_bounded(
            "kdotool",
            &["getwindowpid", win_id],
            &[],
            Duration::from_millis(800),
            4096,
        )
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
        let name_stdout = crate::cmd::run_command_bounded(
            "kdotool",
            &["getwindowname", win_id],
            &[],
            Duration::from_millis(800),
            4096,
        )
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
        let class_stdout = crate::cmd::run_command_bounded(
            "kdotool",
            &["getwindowclassname", win_id],
            &[],
            Duration::from_millis(800),
            4096,
        )
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

        if let Some((pid, title, class)) =
            parse_kdotool_window_fields(&pid_stdout, &name_stdout, &class_stdout)
        {
            return build_target_from_pid(pid, title, class, "wayland-kde-kdotool", inspector);
        }
    }

    // 4. GNOME Wayland (`gdbus` Shell Window Calls extension or `org.gnome.Shell.Introspect`)
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && crate::cmd::find_executable_in_enriched_path("gdbus").is_some()
    {
        if let Ok(wc_out) = crate::cmd::run_command_bounded(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.gnome.Shell",
                "--object-path",
                "/org/gnome/Shell/Extensions/Windows",
                "--method",
                "org.gnome.Shell.Extensions.Windows.List",
            ],
            &[],
            Duration::from_millis(800),
            256 * 1024,
        ) && wc_out.status.success()
            && let Some((pid, title, app_id)) =
                parse_gnome_window_calls_list_dbus(&String::from_utf8_lossy(&wc_out.stdout))
        {
            return build_target_from_pid(
                pid,
                title,
                app_id,
                "wayland-gnome-window-calls",
                inspector,
            );
        }

        if let Ok(intro_out) = crate::cmd::run_command_bounded(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.gnome.Shell",
                "--object-path",
                "/org/gnome/Shell/Introspect",
                "--method",
                "org.gnome.Shell.Introspect.GetWindows",
            ],
            &[],
            Duration::from_millis(800),
            256 * 1024,
        ) && intro_out.status.success()
            && let Some((pid, title, app_id)) =
                parse_gnome_introspect_windows_dbus(&String::from_utf8_lossy(&intro_out.stdout))
        {
            return build_target_from_pid(
                pid,
                title,
                app_id,
                "wayland-gnome-introspect",
                inspector,
            );
        }
    }

    // 5. X11 / XWayland (`xdotool` then `xprop`)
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

    // 6. XDG Desktop Portal availability check when Wayland restricts global window queries.
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && crate::cmd::find_executable_in_enriched_path("gdbus").is_some()
        && let Ok(portal_out) = crate::cmd::run_command_bounded(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.freedesktop.DBus",
                "--object-path",
                "/org/freedesktop/DBus",
                "--method",
                "org.freedesktop.DBus.NameHasOwner",
                "org.freedesktop.portal.Desktop",
            ],
            &[],
            Duration::from_millis(400),
            4096,
        )
        && portal_out.status.success()
    {
        let portal_available =
            has_xdg_desktop_portal_from_dbus(&String::from_utf8_lossy(&portal_out.stdout));
        tracing::debug!(
            portal_available,
            "Wayland compositor restricted direct active-window query; checked XDG Desktop Portal"
        );
    }

    Ok(None)
}

#[cfg(target_os = "macos")]
mod macos_cg {
    use std::ffi::{CStr, c_char, c_void};
    use std::sync::OnceLock;

    use super::MacosCgWindowCandidate;

    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFIndex = isize;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
    const K_CF_NUMBER_FLOAT64_TYPE: i32 = 6;
    const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct CGPoint {
        pub(super) x: f64,
        pub(super) y: f64,
    }

    struct CfOwned(CFTypeRef);

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null()
                && let Some(apis) = load_apis()
            {
                // SAFETY: `self.0` was retained/created by a CoreFoundation/CoreGraphics `Create`/`Copy` call.
                unsafe { (apis.cf_release)(self.0) };
            }
        }
    }

    struct MacosCgApis {
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_array_get_count: unsafe extern "C" fn(CFArrayRef) -> CFIndex,
        cf_array_get_value_at_index: unsafe extern "C" fn(CFArrayRef, CFIndex) -> CFTypeRef,
        cf_dictionary_get_value:
            unsafe extern "C" fn(CFDictionaryRef, *const c_void) -> *const c_void,
        cf_number_get_value: unsafe extern "C" fn(CFNumberRef, i32, *mut c_void) -> u8,
        cf_boolean_get_value: unsafe extern "C" fn(CFBooleanRef) -> u8,
        cf_string_get_length: unsafe extern "C" fn(CFStringRef) -> CFIndex,
        cf_string_get_cstring: unsafe extern "C" fn(CFStringRef, *mut c_char, CFIndex, u32) -> u8,
        cf_string_create_with_cstring:
            unsafe extern "C" fn(CFTypeRef, *const c_char, u32) -> CFStringRef,
        cg_event_create: unsafe extern "C" fn(CFTypeRef) -> CFTypeRef,
        cg_event_get_location: unsafe extern "C" fn(CFTypeRef) -> CGPoint,
        cg_window_list_copy_window_info: unsafe extern "C" fn(u32, u32) -> CFArrayRef,
        key_owner_pid: CFStringRef,
        key_layer: CFStringRef,
        key_alpha: CFStringRef,
        key_bounds: CFStringRef,
        key_name: CFStringRef,
        key_owner_name: CFStringRef,
        key_is_onscreen: CFStringRef,
    }

    // SAFETY: CoreFoundation constant strings and dynamically resolved C function pointers from
    // Apple system frameworks are process-global immutable addresses safe across threads.
    unsafe impl Send for MacosCgApis {}
    // SAFETY: Same as `Send`; read-only function pointers and constant global `CFStringRef`s.
    unsafe impl Sync for MacosCgApis {}

    unsafe fn dlsym_ptr(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: `handle` is an open `dlopen` handle and `name` is NUL-terminated.
        let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
        (!ptr.is_null()).then_some(ptr)
    }

    unsafe fn dlsym_cfstring_const(handle: *mut c_void, name: &CStr) -> Option<CFStringRef> {
        // SAFETY: `dlsym_ptr` checks non-null symbol pointer to `const CFStringRef`.
        let sym = unsafe { dlsym_ptr(handle, name) }?;
        // SAFETY: Symbol in CoreGraphics exports a pointer-sized `CFStringRef`.
        let val = unsafe { *sym.cast::<CFStringRef>() };
        (!val.is_null()).then_some(val)
    }

    fn load_apis() -> Option<&'static MacosCgApis> {
        static APIS: OnceLock<Option<MacosCgApis>> = OnceLock::new();
        APIS.get_or_init(|| {
            // Do not `dlclose` Apple CoreFoundation/CoreGraphics frameworks once loaded.
            // SAFETY: Static NUL-terminated system framework paths loaded read-only.
            let cf = unsafe {
                libc::dlopen(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            // SAFETY: Static NUL-terminated system framework path.
            let cg = unsafe {
                libc::dlopen(
                    c"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if cf.is_null() || cg.is_null() {
                return None;
            }
            // SAFETY: Each symbol signature matches Apple CoreFoundation / CoreGraphics C ABI.
            unsafe {
                Some(MacosCgApis {
                    cf_release: std::mem::transmute::<*mut c_void, unsafe extern "C" fn(CFTypeRef)>(
                        dlsym_ptr(cf, c"CFRelease")?,
                    ),
                    cf_array_get_count: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFArrayRef) -> CFIndex,
                    >(dlsym_ptr(cf, c"CFArrayGetCount")?),
                    cf_array_get_value_at_index: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFArrayRef, CFIndex) -> CFTypeRef,
                    >(dlsym_ptr(
                        cf,
                        c"CFArrayGetValueAtIndex",
                    )?),
                    cf_dictionary_get_value: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFDictionaryRef, *const c_void) -> *const c_void,
                    >(dlsym_ptr(
                        cf,
                        c"CFDictionaryGetValue",
                    )?),
                    cf_number_get_value: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFNumberRef, i32, *mut c_void) -> u8,
                    >(dlsym_ptr(cf, c"CFNumberGetValue")?),
                    cf_boolean_get_value: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFBooleanRef) -> u8,
                    >(dlsym_ptr(
                        cf,
                        c"CFBooleanGetValue",
                    )?),
                    cf_string_get_length: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFStringRef) -> CFIndex,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringGetLength",
                    )?),
                    cf_string_get_cstring: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFStringRef, *mut c_char, CFIndex, u32) -> u8,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringGetCString",
                    )?),
                    cf_string_create_with_cstring: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef, *const c_char, u32) -> CFStringRef,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringCreateWithCString",
                    )?),
                    cg_event_create: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> CFTypeRef,
                    >(dlsym_ptr(cg, c"CGEventCreate")?),
                    cg_event_get_location: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> CGPoint,
                    >(dlsym_ptr(
                        cg,
                        c"CGEventGetLocation",
                    )?),
                    cg_window_list_copy_window_info: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(u32, u32) -> CFArrayRef,
                    >(dlsym_ptr(
                        cg,
                        c"CGWindowListCopyWindowInfo",
                    )?),
                    key_owner_pid: dlsym_cfstring_const(cg, c"kCGWindowOwnerPID")?,
                    key_layer: dlsym_cfstring_const(cg, c"kCGWindowLayer")?,
                    key_alpha: dlsym_cfstring_const(cg, c"kCGWindowAlpha")?,
                    key_bounds: dlsym_cfstring_const(cg, c"kCGWindowBounds")?,
                    key_name: dlsym_cfstring_const(cg, c"kCGWindowName")?,
                    key_owner_name: dlsym_cfstring_const(cg, c"kCGWindowOwnerName")?,
                    key_is_onscreen: dlsym_cfstring_const(cg, c"kCGWindowIsOnscreen")?,
                })
            }
        })
        .as_ref()
    }

    unsafe fn cf_dict_i64(
        apis: &MacosCgApis,
        dict: CFDictionaryRef,
        key: CFStringRef,
    ) -> Option<i64> {
        // SAFETY: `dict` and `key` are valid CoreFoundation references.
        let val = unsafe { (apis.cf_dictionary_get_value)(dict, key) };
        if val.is_null() {
            return None;
        }
        let mut out: i64 = 0;
        // SAFETY: `val` is expected to be a `CFNumberRef` from Quartz window dictionary.
        if unsafe {
            (apis.cf_number_get_value)(val, K_CF_NUMBER_SINT64_TYPE, (&mut out as *mut i64).cast())
        } != 0
        {
            Some(out)
        } else {
            None
        }
    }

    unsafe fn cf_dict_f64(
        apis: &MacosCgApis,
        dict: CFDictionaryRef,
        key: CFStringRef,
    ) -> Option<f64> {
        // SAFETY: `dict` and `key` are valid CoreFoundation references.
        let val = unsafe { (apis.cf_dictionary_get_value)(dict, key) };
        if val.is_null() {
            return None;
        }
        let mut out: f64 = 0.0;
        // SAFETY: `val` is a Quartz numeric dictionary value.
        if unsafe {
            (apis.cf_number_get_value)(val, K_CF_NUMBER_FLOAT64_TYPE, (&mut out as *mut f64).cast())
        } != 0
        {
            Some(out)
        } else {
            None
        }
    }

    unsafe fn cf_dict_string(
        apis: &MacosCgApis,
        dict: CFDictionaryRef,
        key: CFStringRef,
    ) -> Option<String> {
        // SAFETY: `dict` and `key` are valid CoreFoundation references.
        let val = unsafe { (apis.cf_dictionary_get_value)(dict, key) };
        if val.is_null() {
            return None;
        }
        // SAFETY: `val` is a `CFStringRef` dictionary entry from Quartz.
        let utf16_len = unsafe { (apis.cf_string_get_length)(val) };
        if utf16_len <= 0 {
            return None;
        }
        let cap = (utf16_len as usize)
            .saturating_mul(4)
            .saturating_add(2)
            .max(128);
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is writable for `cap` bytes and receives NUL-terminated UTF-8.
        let ok = unsafe {
            (apis.cf_string_get_cstring)(
                val,
                buf.as_mut_ptr().cast::<c_char>(),
                cap as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..nul_pos]).trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    fn copy_onscreen_windows() -> Vec<MacosCgWindowCandidate> {
        let Some(apis) = load_apis() else {
            return Vec::new();
        };
        let opts =
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS;
        // SAFETY: `CGWindowListCopyWindowInfo` returns a retained `CFArrayRef` or null.
        let raw_array = unsafe { (apis.cg_window_list_copy_window_info)(opts, 0) };
        if raw_array.is_null() {
            return Vec::new();
        }
        let _array_guard = CfOwned(raw_array);

        // SAFETY: Static C strings encode into short-lived `CFString` keys freed via `CfOwned`.
        let k_x = unsafe {
            (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"X".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        // SAFETY: Static C string encodes short-lived `CFString` freed via `CfOwned`.
        let k_y = unsafe {
            (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"Y".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        // SAFETY: Static C string encodes short-lived `CFString` freed via `CfOwned`.
        let k_w = unsafe {
            (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"Width".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        // SAFETY: Static C string encodes short-lived `CFString` freed via `CfOwned`.
        let k_h = unsafe {
            (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"Height".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        let _kx_g = CfOwned(k_x);
        let _ky_g = CfOwned(k_y);
        let _kw_g = CfOwned(k_w);
        let _kh_g = CfOwned(k_h);

        // SAFETY: `raw_array` is a valid non-null `CFArrayRef`.
        let count = unsafe { (apis.cf_array_get_count)(raw_array) };
        let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));

        for idx in 0..count {
            // SAFETY: `0 <= idx < count` on valid `CFArrayRef`.
            let dict = unsafe { (apis.cf_array_get_value_at_index)(raw_array, idx) };
            if dict.is_null() {
                continue;
            }
            // SAFETY: `dict` is a CoreGraphics window-info `CFDictionaryRef`.
            unsafe {
                let Some(pid_i64) = cf_dict_i64(apis, dict, apis.key_owner_pid) else {
                    continue;
                };
                let Ok(pid) = u32::try_from(pid_i64) else {
                    continue;
                };
                let layer = cf_dict_i64(apis, dict, apis.key_layer)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0);
                let alpha = cf_dict_f64(apis, dict, apis.key_alpha).unwrap_or(1.0);
                let onscreen_val = (apis.cf_dictionary_get_value)(dict, apis.key_is_onscreen);
                let onscreen = if onscreen_val.is_null() {
                    true
                } else {
                    (apis.cf_boolean_get_value)(onscreen_val) != 0
                };
                let bounds_dict = (apis.cf_dictionary_get_value)(dict, apis.key_bounds);
                if bounds_dict.is_null()
                    || k_x.is_null()
                    || k_y.is_null()
                    || k_w.is_null()
                    || k_h.is_null()
                {
                    continue;
                }
                let (Some(x), Some(y), Some(width), Some(height)) = (
                    cf_dict_f64(apis, bounds_dict, k_x),
                    cf_dict_f64(apis, bounds_dict, k_y),
                    cf_dict_f64(apis, bounds_dict, k_w),
                    cf_dict_f64(apis, bounds_dict, k_h),
                ) else {
                    continue;
                };
                let owner_name = cf_dict_string(apis, dict, apis.key_owner_name);
                let window_title = cf_dict_string(apis, dict, apis.key_name);
                out.push(MacosCgWindowCandidate {
                    pid,
                    layer,
                    alpha,
                    onscreen,
                    x,
                    y,
                    width,
                    height,
                    owner_name,
                    window_title,
                });
            }
        }
        out
    }

    pub(super) fn cursor_position() -> Option<CGPoint> {
        let apis = load_apis()?;
        // SAFETY: Null event source creates a transient quartz event reflecting current mouse location.
        let ev = unsafe { (apis.cg_event_create)(std::ptr::null()) };
        if ev.is_null() {
            return None;
        }
        let _ev_guard = CfOwned(ev);
        // SAFETY: `ev` is non-null `CGEventRef`.
        Some(unsafe { (apis.cg_event_get_location)(ev) })
    }

    pub(super) fn pick_window_under_cursor(exclude_pid: u32) -> Option<(u32, Option<String>)> {
        let pt = cursor_position()?;
        let windows = copy_onscreen_windows();
        super::select_macos_cgwindow_at_point(&windows, pt.x, pt.y, exclude_pid)
    }

    pub(super) fn find_window_title_for_pid(target_pid: u32) -> Option<String> {
        copy_onscreen_windows().into_iter().find_map(|w| {
            (w.pid == target_pid && w.onscreen && w.layer == 0)
                .then_some(w.window_title)
                .flatten()
        })
    }
}

#[cfg(target_os = "macos")]
fn find_macos_cgwindow_title_for_pid(pid: u32) -> Option<String> {
    macos_cg::find_window_title_for_pid(pid)
}

#[cfg(target_os = "macos")]
fn pick_window_macos(
    inspector: &dyn ProcessInspector,
) -> Result<Option<PickedWindowTarget>, PlatformError> {
    use std::ffi::OsStr;
    use std::time::Duration;

    // 1. Prefer native CoreGraphics cursor hit-test (`CGWindowListCopyWindowInfo`) so Hunter Mode
    // picks the actual window beneath the pointer and captures real `kCGWindowName` when exposed.
    if let Some((pid, title)) = macos_cg::pick_window_under_cursor(std::process::id())
        && let Some(target) = build_target_from_pid(pid, title, None, "macos-cursor", inspector)?
    {
        return Ok(Some(target));
    }

    // 2. Fallback to bounded `osascript` frontmost application & front window query.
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

    #[test]
    fn select_macos_cgwindow_at_point_respects_z_order_visibility_and_self_exclusion() {
        let windows = vec![
            MacosCgWindowCandidate {
                pid: 100,
                layer: 0,
                alpha: 1.0,
                onscreen: true,
                x: 10.0,
                y: 10.0,
                width: 500.0,
                height: 400.0,
                owner_name: Some("Broomie".to_string()),
                window_title: Some("Self Overlay".to_string()),
            },
            MacosCgWindowCandidate {
                pid: 200,
                layer: 25,
                alpha: 1.0,
                onscreen: true,
                x: 0.0,
                y: 0.0,
                width: 800.0,
                height: 600.0,
                owner_name: Some("Spotlight".to_string()),
                window_title: Some("Overlay".to_string()),
            },
            MacosCgWindowCandidate {
                pid: 300,
                layer: 0,
                alpha: 1.0,
                onscreen: true,
                x: 50.0,
                y: 50.0,
                width: 400.0,
                height: 300.0,
                owner_name: Some("Safari".to_string()),
                window_title: Some("Apple Docs".to_string()),
            },
            MacosCgWindowCandidate {
                pid: 400,
                layer: 0,
                alpha: 1.0,
                onscreen: true,
                x: 0.0,
                y: 0.0,
                width: 1000.0,
                height: 800.0,
                owner_name: Some("Finder".to_string()),
                window_title: None,
            },
        ];

        // Overlaps Broomie (self), Spotlight (non-zero layer), Safari, and Finder -> picks Safari!
        assert_eq!(
            select_macos_cgwindow_at_point(&windows, 100.0, 100.0, 100),
            Some((300, Some("Apple Docs".to_string())))
        );
        // Outside Safari, inside Finder -> picks Finder with None title (does not fake owner name).
        assert_eq!(
            select_macos_cgwindow_at_point(&windows, 700.0, 700.0, 100),
            Some((400, None))
        );
    }

    #[test]
    fn parse_kde_and_gnome_wayland_outputs_and_portal_check() {
        let (kpid, ktitle, kcls) =
            parse_kdotool_window_fields(" 9123 \n", "Konsole — zsh\n", "org.kde.konsole\n")
                .expect("kdotool parse");
        assert_eq!(kpid, 9123);
        assert_eq!(ktitle.as_deref(), Some("Konsole — zsh"));
        assert_eq!(kcls.as_deref(), Some("org.kde.konsole"));
        assert!(parse_kdotool_window_fields("0", "bad", "cls").is_none());

        let introspect = "({uint64 11: {'title': <'Background, App'>, 'has-focus': <false>, 'pid': <uint32 111>}, uint64 22: {'title': <'main.rs — Code'>, 'app-id': <'code'>, 'pid': <uint32 2222>, 'has-focus': <true>}},)";
        let (gpid, gtitle, gapp) =
            parse_gnome_introspect_windows_dbus(introspect).expect("gnome introspect");
        assert_eq!(gpid, 2222);
        assert_eq!(gtitle.as_deref(), Some("main.rs — Code"));
        assert_eq!(gapp.as_deref(), Some("code"));

        let window_calls = r#"('[{"id":1,"pid":555,"title":"Unfocused","wm_class":"foo","focus":false},{"id":2,"pid":7788,"title":"Firefox \'Private\'","wm_class":"firefox","focus":true}]',)"#;
        let (wcpid, wctitle, wcapp) =
            parse_gnome_window_calls_list_dbus(window_calls).expect("window calls list");
        assert_eq!(wcpid, 7788);
        assert_eq!(wctitle.as_deref(), Some("Firefox 'Private'"));
        assert_eq!(wcapp.as_deref(), Some("firefox"));

        assert!(has_xdg_desktop_portal_from_dbus("(true,)"));
        assert!(has_xdg_desktop_portal_from_dbus(
            "(['org.freedesktop.portal.Desktop'],)"
        ));
        assert!(!has_xdg_desktop_portal_from_dbus("(false,)"));
    }
}
