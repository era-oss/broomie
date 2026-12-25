use std::io::Write;
use std::path::{Path, PathBuf};

use broomie_monitor::{OsTimerCommandRunner, TimerCommandRunner};
use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;

const LINUX_DESKTOP_FILENAME: &str = "broomie.desktop";
const LINUX_SYSTEMD_SERVICE_FILENAME: &str = "broomie.service";
const MACOS_PLIST_LABEL: &str = "com.broomie.autostart";
const MACOS_PLIST_FILENAME: &str = "com.broomie.autostart.plist";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_VALUE_NAME: &str = "Broomie";
const WINDOWS_RUN_LOCATION: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Broomie";

/// Launch target mode for OS login auto-start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AutoStartMode {
    /// Launch the persistent background Broomie daemon (`broomie daemon run --no-idle-exit`).
    #[default]
    Daemon,
    /// Launch the graphical Broomie application at login.
    Gui,
    /// Launch the lightweight read-only `broomie sentinel run` background watcher at login.
    Sentinel,
}

/// OS-native mechanism managing login auto-start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoStartBackend {
    /// Linux XDG Autostart `.desktop` entry (`~/.config/autostart/broomie.desktop`).
    LinuxXdgAutostart,
    /// Linux `systemd --user` service unit (`~/.config/systemd/user/broomie.service`) for headless servers.
    LinuxSystemdUser,
    /// macOS `LaunchAgents` property list (`~/Library/LaunchAgents/com.broomie.autostart.plist`).
    MacOsLaunchAgent,
    /// Windows per-user Registry Run key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
    WindowsRegistryRun,
}

/// Current OS login auto-start configuration and backend status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoStartStatus {
    pub enabled: bool,
    pub mode: AutoStartMode,
    pub backend: AutoStartBackend,
    pub command: Option<String>,
    pub location: String,
    pub detail: String,
}

/// Abstraction over Windows HKCU `Run` registry value persistence for cross-platform unit testing.
pub trait WindowsRunKeyStore: Send + Sync {
    /// Reads the configured command value, returning `Ok(None)` when absent.
    fn read_value(&self) -> Result<Option<String>, BroomieError>;
    /// Creates or updates the `Run` value with `command`.
    fn write_value(&self, command: &str) -> Result<(), BroomieError>;
    /// Deletes the `Run` value idempotently (`Ok(())` when already absent).
    fn delete_value(&self) -> Result<(), BroomieError>;
}

/// Live Windows Registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` store.
#[cfg(target_os = "windows")]
#[derive(Debug, Default)]
pub struct NativeWindowsRunKeyStore;

#[cfg(target_os = "windows")]
mod windows_native {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
        REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    };

    use super::{
        NativeWindowsRunKeyStore, WINDOWS_RUN_SUBKEY, WINDOWS_RUN_VALUE_NAME, WindowsRunKeyStore,
    };
    use crate::error::BroomieError;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid open registry key handle obtained from
                // `RegOpenKeyExW` or `RegCreateKeyExW` and is closed once on drop.
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn encode_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    impl WindowsRunKeyStore for NativeWindowsRunKeyStore {
        fn read_value(&self) -> Result<Option<String>, BroomieError> {
            let subkey = encode_wide_null(WINDOWS_RUN_SUBKEY);
            let value_name = encode_wide_null(WINDOWS_RUN_VALUE_NAME);
            let mut hkey: HKEY = std::ptr::null_mut();

            // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
            let open_rc = unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
            };
            if open_rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if open_rc != ERROR_SUCCESS {
                return Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    open_rc as i32,
                )));
            }
            let _guard = RegKeyGuard(hkey);

            let mut buf_u16 = vec![0u16; 512];
            for _attempt in 0..16 {
                let mut val_type: u32 = 0;
                let mut byte_len =
                    u32::try_from(buf_u16.len() * std::mem::size_of::<u16>()).unwrap_or(u32::MAX);
                // SAFETY: `hkey` is open, `value_name` is null-terminated UTF-16, and `buf_u16`
                // has at least `byte_len` bytes available.
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        value_name.as_ptr(),
                        std::ptr::null_mut(),
                        &mut val_type,
                        buf_u16.as_mut_ptr().cast::<u8>(),
                        &mut byte_len,
                    )
                };
                if rc == ERROR_MORE_DATA {
                    let needed_u16 = (byte_len as usize).div_ceil(std::mem::size_of::<u16>());
                    buf_u16.resize(needed_u16.max(buf_u16.len() * 2), 0);
                    continue;
                }
                if rc == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                if rc != ERROR_SUCCESS {
                    return Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                        rc as i32,
                    )));
                }
                if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                    return Ok(None);
                }
                let u16_len = (byte_len as usize) / std::mem::size_of::<u16>();
                let clamped = u16_len.min(buf_u16.len());
                let trimmed = buf_u16[..clamped]
                    .iter()
                    .take_while(|&&ch| ch != 0)
                    .copied()
                    .collect::<Vec<u16>>();
                return Ok(Some(String::from_utf16_lossy(&trimmed)));
            }
            Err(BroomieError::Other(
                "Windows Registry Run key value exceeded buffer resize retry limit".to_string(),
            ))
        }

        fn write_value(&self, command: &str) -> Result<(), BroomieError> {
            let subkey = encode_wide_null(WINDOWS_RUN_SUBKEY);
            let value_name = encode_wide_null(WINDOWS_RUN_VALUE_NAME);
            let mut hkey: HKEY = std::ptr::null_mut();

            // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the created/opened key.
            let create_rc = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut hkey,
                    std::ptr::null_mut(),
                )
            };
            if create_rc != ERROR_SUCCESS {
                return Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    create_rc as i32,
                )));
            }
            let _guard = RegKeyGuard(hkey);

            let wide_cmd = encode_wide_null(command);
            let byte_len = u32::try_from(wide_cmd.len().saturating_mul(std::mem::size_of::<u16>()))
                .map_err(|_| {
                    BroomieError::Other("command exceeds Windows Registry value size limit".into())
                })?;

            // SAFETY: `hkey` is open with `KEY_SET_VALUE`, `value_name` and `wide_cmd` are
            // null-terminated UTF-16 buffers, and `byte_len` equals `wide_cmd` byte size.
            let set_rc = unsafe {
                RegSetValueExW(
                    hkey,
                    value_name.as_ptr(),
                    0,
                    REG_SZ,
                    wide_cmd.as_ptr().cast::<u8>(),
                    byte_len,
                )
            };
            if set_rc != ERROR_SUCCESS {
                return Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    set_rc as i32,
                )));
            }
            Ok(())
        }

        fn delete_value(&self) -> Result<(), BroomieError> {
            let subkey = encode_wide_null(WINDOWS_RUN_SUBKEY);
            let value_name = encode_wide_null(WINDOWS_RUN_VALUE_NAME);
            let mut hkey: HKEY = std::ptr::null_mut();

            // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
            let open_rc = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
            };
            if open_rc == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            if open_rc != ERROR_SUCCESS {
                return Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    open_rc as i32,
                )));
            }
            let _guard = RegKeyGuard(hkey);

            // SAFETY: `hkey` is open with `KEY_SET_VALUE` and `value_name` is null-terminated UTF-16.
            let del_rc = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
            if del_rc == ERROR_SUCCESS || del_rc == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    del_rc as i32,
                )))
            }
        }
    }
}

fn join_sibling_exe(dir: &Path, sibling_name: &str, raw_exe: &str) -> PathBuf {
    if raw_exe.starts_with('/') && !raw_exe.contains('\\') {
        let base = dir.to_string_lossy();
        let trimmed = base.trim_end_matches('/');
        if trimmed.is_empty() {
            return PathBuf::from(format!("/{sibling_name}"));
        }
        return PathBuf::from(format!("{trimmed}/{sibling_name}"));
    }
    dir.join(sibling_name)
}

/// Resolves the target executable path and arguments for the requested [`AutoStartMode`].
pub fn resolve_autostart_command(
    current_exe: &Path,
    mode: AutoStartMode,
) -> (PathBuf, Vec<String>) {
    let raw_str = current_exe.to_string_lossy();
    let is_exe = raw_str.to_ascii_lowercase().ends_with(".exe");
    let gui_name = if is_exe || cfg!(windows) && raw_str.is_empty() {
        "broomie-gui.exe"
    } else {
        "broomie-gui"
    };
    let cli_name = if is_exe || cfg!(windows) && raw_str.is_empty() {
        "broomie.exe"
    } else {
        "broomie"
    };

    let stem = current_exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let parent = current_exe.parent().filter(|p| !p.as_os_str().is_empty());

    match mode {
        AutoStartMode::Daemon => {
            let exe = resolve_cli_exe(current_exe, &raw_str, stem, parent, cli_name);
            (
                exe,
                vec![
                    "daemon".to_string(),
                    "run".to_string(),
                    "--no-idle-exit".to_string(),
                ],
            )
        }
        AutoStartMode::Gui => {
            let exe = if stem.eq_ignore_ascii_case("broomie-gui") {
                current_exe.to_path_buf()
            } else if let Some(dir) = parent {
                join_sibling_exe(dir, gui_name, &raw_str)
            } else {
                PathBuf::from(gui_name)
            };
            (exe, Vec::new())
        }
        AutoStartMode::Sentinel => {
            let exe = resolve_cli_exe(current_exe, &raw_str, stem, parent, cli_name);
            (exe, vec!["sentinel".to_string(), "run".to_string()])
        }
    }
}

fn resolve_cli_exe(
    current_exe: &Path,
    raw_exe: &str,
    stem: &str,
    parent: Option<&Path>,
    cli_name: &str,
) -> PathBuf {
    if stem.eq_ignore_ascii_case("broomie") {
        current_exe.to_path_buf()
    } else if stem.eq_ignore_ascii_case("broomie-gui") {
        if let Some(dir) = parent {
            join_sibling_exe(dir, cli_name, raw_exe)
        } else {
            PathBuf::from(cli_name)
        }
    } else if let Some(dir) = parent {
        let sibling = join_sibling_exe(dir, cli_name, raw_exe);
        if sibling.is_file() {
            sibling
        } else {
            current_exe.to_path_buf()
        }
    } else if !current_exe.as_os_str().is_empty() {
        current_exe.to_path_buf()
    } else {
        PathBuf::from(cli_name)
    }
}

fn validate_command_parts(exe: &Path, args: &[String]) -> Result<String, BroomieError> {
    let exe_str = exe
        .to_str()
        .ok_or_else(|| BroomieError::Other("executable path is not valid UTF-8".to_string()))?;
    if exe_str.is_empty() {
        return Err(BroomieError::Other(
            "executable path cannot be empty".to_string(),
        ));
    }
    if contains_forbidden_control_chars(exe_str) {
        return Err(BroomieError::Other(
            "executable path contains invalid control characters".to_string(),
        ));
    }
    for arg in args {
        if contains_forbidden_control_chars(arg) {
            return Err(BroomieError::Other(
                "argument contains invalid control characters".to_string(),
            ));
        }
    }
    Ok(exe_str.to_string())
}

fn contains_forbidden_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn escape_xdg_exec_arg(arg: &str) -> String {
    let needs_quoting = arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                        | '='
                )
        });
    if !needs_quoting {
        return arg.replace('%', "%%");
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn tokenize_xdg_exec(exec_value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = exec_value.chars().peekable();
    let mut saw_token = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                '%' if chars.peek() == Some(&'%') => {
                    chars.next();
                    current.push('%');
                }
                '"' => {
                    in_quotes = false;
                }
                _ => current.push(ch),
            }
        } else if ch.is_whitespace() {
            if saw_token {
                tokens.push(std::mem::take(&mut current));
                saw_token = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            saw_token = true;
        } else if ch == '\\' {
            saw_token = true;
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if ch == '%' && chars.peek() == Some(&'%') {
            saw_token = true;
            chars.next();
            current.push('%');
        } else {
            saw_token = true;
            current.push(ch);
        }
    }
    if saw_token {
        tokens.push(current);
    }
    tokens
}

fn detect_mode_from_tokens(tokens: &[String]) -> AutoStartMode {
    if tokens
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("daemon") && w[1].eq_ignore_ascii_case("run"))
    {
        AutoStartMode::Daemon
    } else if tokens
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("sentinel") && w[1].eq_ignore_ascii_case("run"))
    {
        AutoStartMode::Sentinel
    } else {
        AutoStartMode::Gui
    }
}

/// Builds a FreeDesktop `.desktop` entry for Linux XDG autostart.
pub fn build_linux_xdg_desktop_entry(
    exe: &Path,
    args: &[String],
    mode: AutoStartMode,
) -> Result<String, BroomieError> {
    let exe_str = validate_command_parts(exe, args)?;
    let mut exec_parts = Vec::with_capacity(1 + args.len());
    exec_parts.push(escape_xdg_exec_arg(&exe_str));
    for arg in args {
        exec_parts.push(escape_xdg_exec_arg(arg));
    }
    let exec_line = exec_parts.join(" ");
    let (comment, mode_str) = match mode {
        AutoStartMode::Daemon => ("Broomie persistent background daemon", "daemon"),
        AutoStartMode::Gui => (
            "Broomie system cleaner and developer workstation optimizer",
            "gui",
        ),
        AutoStartMode::Sentinel => ("Broomie read-only background sentinel watcher", "sentinel"),
    };

    Ok(format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name=Broomie\n\
Comment={comment}\n\
Exec={exec_line}\n\
Icon=broomie\n\
Terminal=false\n\
Categories=System;Utility;\n\
X-GNOME-Autostart-enabled=true\n\
X-Broomie-Mode={mode_str}\n"
    ))
}

/// Parses an XDG autostart `.desktop` file into `(enabled, mode, command)`.
pub fn parse_linux_xdg_desktop_entry(content: &str) -> (bool, AutoStartMode, Option<String>) {
    let has_sections = content.lines().any(|l| {
        let t = l.trim();
        t.starts_with('[') && t.ends_with(']')
    });

    let mut in_desktop_entry = !has_sections;
    let mut hidden: Option<String> = None;
    let mut gnome_enabled: Option<String> = None;
    let mut exec_val: Option<String> = None;
    let mut mode_hint: Option<String> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.eq_ignore_ascii_case("Hidden") {
            hidden = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("X-GNOME-Autostart-enabled") {
            gnome_enabled = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Exec") {
            exec_val = if val.is_empty() {
                None
            } else {
                Some(val.to_string())
            };
        } else if key.eq_ignore_ascii_case("X-Broomie-Mode") {
            mode_hint = Some(val.to_string());
        }
    }

    let is_hidden = hidden
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let is_gnome_disabled = gnome_enabled
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("false"));
    let enabled = !is_hidden && !is_gnome_disabled;

    let mode = match mode_hint.as_deref().map(str::trim) {
        Some(m) if m.eq_ignore_ascii_case("daemon") => AutoStartMode::Daemon,
        Some(m) if m.eq_ignore_ascii_case("sentinel") => AutoStartMode::Sentinel,
        Some(m) if m.eq_ignore_ascii_case("gui") => AutoStartMode::Gui,
        _ => exec_val
            .as_deref()
            .map(|e| detect_mode_from_tokens(&tokenize_xdg_exec(e)))
            .unwrap_or(AutoStartMode::Gui),
    };

    (enabled, mode, exec_val)
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_exe_inside_macos_app_bundle(exe: &Path) -> bool {
    let comps: Vec<String> = exe
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    comps.windows(2).any(|w| {
        let parent_lower = w[0].to_ascii_lowercase();
        parent_lower.ends_with(".app") && parent_lower != ".app" && w[1] == "Contents"
    })
}

/// Builds a macOS `LaunchAgents` XML `.plist` for `com.broomie.autostart`.
pub fn build_macos_launch_agent_plist(
    exe: &Path,
    args: &[String],
    mode: AutoStartMode,
) -> Result<String, BroomieError> {
    let exe_str = validate_command_parts(exe, args)?;
    let mut program_args = String::new();
    program_args.push_str(&format!(
        "        <string>{}</string>\n",
        escape_xml(&exe_str)
    ));
    for arg in args {
        program_args.push_str(&format!("        <string>{}</string>\n", escape_xml(arg)));
    }

    let (keep_alive, process_type) = match mode {
        AutoStartMode::Gui => ("<false/>", "Interactive"),
        AutoStartMode::Daemon | AutoStartMode::Sentinel => ("<true/>", "Background"),
    };
    let associated_bundle_entry = if is_exe_inside_macos_app_bundle(exe) {
        format!(
            "    <key>AssociatedBundleIdentifiers</key>\n    <string>{}</string>\n",
            escape_xml(crate::update_install::BROOMIE_BUNDLE_ID)
        )
    } else {
        String::new()
    };

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "    <key>Label</key>\n",
            "    <string>{label}</string>\n",
            "{associated_bundle_entry}",
            "    <key>ProgramArguments</key>\n",
            "    <array>\n",
            "{program_args}",
            "    </array>\n",
            "    <key>RunAtLoad</key>\n",
            "    <true/>\n",
            "    <key>KeepAlive</key>\n",
            "    {keep_alive}\n",
            "    <key>ProcessType</key>\n",
            "    <string>{process_type}</string>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        label = MACOS_PLIST_LABEL,
        associated_bundle_entry = associated_bundle_entry,
        program_args = program_args,
        keep_alive = keep_alive,
        process_type = process_type,
    ))
}

/// Parses a macOS LaunchAgent property list (binary `bplist00` or XML) into `(enabled, mode, command)`.
pub fn parse_macos_launch_agent_plist_bytes(
    bytes: &[u8],
) -> Result<(bool, AutoStartMode, Option<String>), broomie_platform::PlistError> {
    let plist = broomie_platform::parse_plist_bytes(bytes)?;
    let disabled = plist.get_bool("Disabled").unwrap_or(false);
    let run_at_load = plist.get_bool("RunAtLoad").unwrap_or(false);
    let enabled = !disabled && run_at_load;

    let program_args = plist
        .get_string_array("ProgramArguments")
        .unwrap_or_default();
    let command = if !program_args.is_empty() {
        Some(program_args.join(" "))
    } else {
        plist
            .get_str("Program")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };

    let mode = if !program_args.is_empty() {
        detect_mode_from_tokens(&program_args)
    } else if plist
        .get_str("ProcessType")
        .is_some_and(|p| p.trim().eq_ignore_ascii_case("Background"))
    {
        AutoStartMode::Sentinel
    } else {
        AutoStartMode::Gui
    };

    Ok((enabled, mode, command))
}

/// Parses a macOS LaunchAgent XML `.plist` into `(enabled, mode, command)`.
pub fn parse_macos_launch_agent_plist(content: &str) -> (bool, AutoStartMode, Option<String>) {
    parse_macos_launch_agent_plist_bytes(content.as_bytes()).unwrap_or((
        false,
        AutoStartMode::Gui,
        None,
    ))
}

fn quote_windows_arg(arg: &str, force_quote: bool) -> String {
    let needs_quote =
        force_quote || arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"');
    if !needs_quote {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut pending_backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => pending_backslashes += 1,
            '"' => {
                for _ in 0..(pending_backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                pending_backslashes = 0;
            }
            _ => {
                for _ in 0..pending_backslashes {
                    out.push('\\');
                }
                pending_backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(pending_backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a quoted command string suitable for a Windows Registry `Run` key `REG_SZ` value.
pub fn build_windows_run_command(exe: &Path, args: &[String]) -> Result<String, BroomieError> {
    let exe_str = validate_command_parts(exe, args)?;
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(&exe_str, true));
    for arg in args {
        parts.push(quote_windows_arg(arg, false));
    }
    Ok(parts.join(" "))
}

fn tokenize_windows_command(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut saw_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let mut backslashes = 1usize;
            while chars.peek() == Some(&'\\') {
                chars.next();
                backslashes += 1;
            }
            if chars.peek() == Some(&'"') {
                for _ in 0..(backslashes / 2) {
                    current.push('\\');
                }
                if backslashes % 2 == 1 {
                    chars.next();
                    current.push('"');
                    saw_token = true;
                } else {
                    saw_token = true;
                }
            } else {
                for _ in 0..backslashes {
                    current.push('\\');
                }
                saw_token = true;
            }
        } else if ch == '"' {
            in_quotes = !in_quotes;
            saw_token = true;
        } else if !in_quotes && ch.is_whitespace() {
            if saw_token {
                tokens.push(std::mem::take(&mut current));
                saw_token = false;
            }
        } else {
            current.push(ch);
            saw_token = true;
        }
    }
    if saw_token {
        tokens.push(current);
    }
    tokens
}

/// Parses a Windows Registry `Run` command string into `(enabled, mode, command)`.
pub fn parse_windows_run_command(value: &str) -> (bool, AutoStartMode, Option<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return (false, AutoStartMode::Gui, None);
    }
    let tokens = tokenize_windows_command(trimmed);
    let mode = detect_mode_from_tokens(&tokens);
    (true, mode, Some(trimmed.to_string()))
}

fn xdg_config_root(paths: &StandardPaths) -> PathBuf {
    if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.config_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.config_dir.clone()
}

fn linux_autostart_desktop_path(paths: &StandardPaths) -> PathBuf {
    xdg_config_root(paths)
        .join("autostart")
        .join(LINUX_DESKTOP_FILENAME)
}

fn macos_launch_agent_plist_path(paths: &StandardPaths) -> PathBuf {
    paths
        .home
        .join("Library")
        .join("LaunchAgents")
        .join(MACOS_PLIST_FILENAME)
}

fn write_file_atomic(path: &Path, content: &str) -> Result<(), BroomieError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn remove_file_idempotent(path: &Path) -> Result<(), BroomieError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BroomieError::Io(err)),
    }
}

fn resolve_win_store(
    win_store: Option<&dyn WindowsRunKeyStore>,
) -> Result<&dyn WindowsRunKeyStore, BroomieError> {
    if let Some(store) = win_store {
        return Ok(store);
    }
    #[cfg(target_os = "windows")]
    {
        static NATIVE: NativeWindowsRunKeyStore = NativeWindowsRunKeyStore;
        Ok(&NATIVE)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(BroomieError::Other(
            "Windows Registry Run key store is unavailable on non-Windows hosts".to_string(),
        ))
    }
}

fn default_win_store() -> Option<&'static dyn WindowsRunKeyStore> {
    #[cfg(target_os = "windows")]
    {
        static NATIVE: NativeWindowsRunKeyStore = NativeWindowsRunKeyStore;
        Some(&NATIVE)
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Inspects OS auto-start status for the given [`OsKind`] without creating files or directories.
fn macos_launchctl_gui_domain() -> String {
    #[cfg(unix)]
    {
        format!("gui/{}", nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        "gui/501".to_string()
    }
}

/// Resolves the per-user systemd unit path (`~/.config/systemd/user/broomie.service`).
pub fn linux_systemd_user_service_path(paths: &StandardPaths) -> PathBuf {
    let config_root = if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie") {
        paths
            .config_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| paths.home.join(".config"))
    } else {
        paths.config_dir.clone()
    };
    config_root
        .join("systemd")
        .join("user")
        .join(LINUX_SYSTEMD_SERVICE_FILENAME)
}

fn escape_systemd_service_arg(raw: &str) -> Result<String, BroomieError> {
    if raw.contains(['\0', '\r', '\n']) {
        return Err(BroomieError::Other(
            "systemd ExecStart argument contains forbidden control character".to_string(),
        ));
    }
    let mut escaped = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '"' => escaped.push_str(r#"\""#),
            '%' => escaped.push_str("%%"),
            '$' => escaped.push_str("$$"),
            other => escaped.push(other),
        }
    }
    if escaped.chars().any(char::is_whitespace) || escaped.is_empty() {
        Ok(format!("\"{escaped}\""))
    } else {
        Ok(escaped)
    }
}

/// Builds a headless Linux `systemd --user` service unit (`broomie.service`).
pub fn build_linux_systemd_user_service(
    exe: &Path,
    args: &[String],
    mode: AutoStartMode,
) -> Result<String, BroomieError> {
    let exe_str = exe.to_string_lossy();
    let mut parts = vec![escape_systemd_service_arg(&exe_str)?];
    for arg in args {
        parts.push(escape_systemd_service_arg(arg)?);
    }
    let exec_start = parts.join(" ");
    let mode_tag = match mode {
        AutoStartMode::Daemon => "daemon",
        AutoStartMode::Gui => "gui",
        AutoStartMode::Sentinel => "sentinel",
    };
    Ok(format!(
        "[Unit]\n\
         Description=Broomie Background Service\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         # X-Broomie-Mode={mode_tag}\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

/// Parses a `systemd --user` unit into `(enabled, mode, exec_command)`.
pub fn parse_linux_systemd_user_service(content: &str) -> (bool, AutoStartMode, Option<String>) {
    let mut exec_start: Option<String> = None;
    let mut mode = AutoStartMode::Daemon;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some(tag) = trimmed.strip_prefix("# X-Broomie-Mode=") {
            mode = match tag.trim() {
                "gui" => AutoStartMode::Gui,
                "sentinel" => AutoStartMode::Sentinel,
                _ => AutoStartMode::Daemon,
            };
        } else if let Some(val) = trimmed.strip_prefix("ExecStart=") {
            let cmd = val.trim().replace("%%", "%").replace("$$", "$");
            if !cmd.is_empty() {
                exec_start = Some(cmd);
            }
        }
    }
    let has_exec = exec_start.is_some();
    (has_exec, mode, exec_start)
}

/// Inspects OS login auto-start status using full [`PlatformProfile`] context
/// (using `systemd --user` on headless Linux servers without a desktop session).
pub fn autostart_status_for_profile(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    win_store: Option<&dyn WindowsRunKeyStore>,
) -> Result<AutoStartStatus, BroomieError> {
    if matches!(profile.os, OsKind::Linux(_)) && profile.desktop_env.is_none() {
        let unit_path = linux_systemd_user_service_path(paths);
        let location = unit_path.display().to_string();
        return match std::fs::read_to_string(&unit_path) {
            Ok(content) => {
                let (enabled, mode, command) = parse_linux_systemd_user_service(&content);
                Ok(AutoStartStatus {
                    enabled,
                    mode,
                    backend: AutoStartBackend::LinuxSystemdUser,
                    command,
                    location,
                    detail: if enabled {
                        format!("systemd --user unit enabled ({mode:?})")
                    } else {
                        "systemd --user unit incomplete".to_string()
                    },
                })
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(AutoStartStatus {
                enabled: false,
                mode: AutoStartMode::Daemon,
                backend: AutoStartBackend::LinuxSystemdUser,
                command: None,
                location,
                detail: "systemd --user autostart disabled (not configured)".to_string(),
            }),
            Err(err) => Err(BroomieError::Io(err)),
        };
    }
    autostart_status_for_os(&profile.os, paths, win_store)
}

/// Inspects OS login auto-start configuration for the given [`OsKind`] without creating files.
pub fn autostart_status_for_os(
    os: &OsKind,
    paths: &StandardPaths,
    win_store: Option<&dyn WindowsRunKeyStore>,
) -> Result<AutoStartStatus, BroomieError> {
    match os {
        OsKind::Linux(_) => {
            let path = linux_autostart_desktop_path(paths);
            let location = path.display().to_string();
            match std::fs::read_to_string(&path) {
                Ok(content) => {
                    let (enabled, mode, command) = parse_linux_xdg_desktop_entry(&content);
                    let detail = if enabled {
                        format!("XDG autostart enabled ({mode:?})")
                    } else {
                        "XDG autostart disabled in desktop entry".to_string()
                    };
                    Ok(AutoStartStatus {
                        enabled,
                        mode,
                        backend: AutoStartBackend::LinuxXdgAutostart,
                        command,
                        location,
                        detail,
                    })
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(AutoStartStatus {
                    enabled: false,
                    mode: AutoStartMode::default(),
                    backend: AutoStartBackend::LinuxXdgAutostart,
                    command: None,
                    location,
                    detail: "XDG autostart disabled (not configured)".to_string(),
                }),
                Err(err) => Err(BroomieError::Io(err)),
            }
        }
        OsKind::MacOs { .. } => {
            let path = macos_launch_agent_plist_path(paths);
            let location = path.display().to_string();
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let (enabled, mode, command) = parse_macos_launch_agent_plist_bytes(&bytes)
                        .unwrap_or((false, AutoStartMode::Gui, None));
                    let detail = if enabled {
                        format!("LaunchAgent enabled ({mode:?})")
                    } else {
                        "LaunchAgent disabled in plist".to_string()
                    };
                    Ok(AutoStartStatus {
                        enabled,
                        mode,
                        backend: AutoStartBackend::MacOsLaunchAgent,
                        command,
                        location,
                        detail,
                    })
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(AutoStartStatus {
                    enabled: false,
                    mode: AutoStartMode::default(),
                    backend: AutoStartBackend::MacOsLaunchAgent,
                    command: None,
                    location,
                    detail: "LaunchAgent disabled (not configured)".to_string(),
                }),
                Err(err) => Err(BroomieError::Io(err)),
            }
        }
        OsKind::Windows { .. } => {
            let store = resolve_win_store(win_store)?;
            let location = WINDOWS_RUN_LOCATION.to_string();
            match store.read_value()? {
                Some(raw) => {
                    let (enabled, mode, command) = parse_windows_run_command(&raw);
                    let detail = if enabled {
                        format!("Windows Registry Run key enabled ({mode:?})")
                    } else {
                        "Windows Registry Run key empty".to_string()
                    };
                    Ok(AutoStartStatus {
                        enabled,
                        mode,
                        backend: AutoStartBackend::WindowsRegistryRun,
                        command,
                        location,
                        detail,
                    })
                }
                None => Ok(AutoStartStatus {
                    enabled: false,
                    mode: AutoStartMode::default(),
                    backend: AutoStartBackend::WindowsRegistryRun,
                    command: None,
                    location,
                    detail: "Windows Registry Run key disabled (not configured)".to_string(),
                }),
            }
        }
    }
}

/// Enables or disables OS auto-start for the given [`OsKind`] with injectable command runner and
/// Windows registry store.
/// Enables or disables OS login auto-start using full [`PlatformProfile`] context
/// (generating a `systemd --user` unit on headless Linux servers when `desktop_env` is `None`).
pub fn set_autostart_for_profile(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    current_exe: &Path,
    enabled: bool,
    mode: AutoStartMode,
    runner: &dyn TimerCommandRunner,
    win_store: Option<&dyn WindowsRunKeyStore>,
) -> Result<AutoStartStatus, BroomieError> {
    if matches!(profile.os, OsKind::Linux(_)) && profile.desktop_env.is_none() {
        let unit_path = linux_systemd_user_service_path(paths);
        let location = unit_path.display().to_string();
        if enabled {
            let effective_mode = match mode {
                AutoStartMode::Gui => AutoStartMode::Daemon,
                other => other,
            };
            let (exe, args) = resolve_autostart_command(current_exe, effective_mode);
            let content = build_linux_systemd_user_service(&exe, &args, effective_mode)?;
            write_file_atomic(&unit_path, &content)?;
            if let Err(err) = runner.run("systemctl", &["--user", "daemon-reload"]) {
                tracing::debug!(%err, "systemctl --user daemon-reload returned error (best-effort)");
            }
            if let Err(err) = runner.run(
                "systemctl",
                &["--user", "enable", "--now", LINUX_SYSTEMD_SERVICE_FILENAME],
            ) {
                tracing::warn!(%err, unit = LINUX_SYSTEMD_SERVICE_FILENAME, "systemctl --user enable --now failed");
                let (_, parsed_mode, command) = parse_linux_systemd_user_service(&content);
                return Ok(AutoStartStatus {
                    enabled: true,
                    mode: parsed_mode,
                    backend: AutoStartBackend::LinuxSystemdUser,
                    command,
                    location,
                    detail: format!(
                        "systemd --user unit written ({parsed_mode:?}); activation warning: {err}"
                    ),
                });
            }
            let (_, parsed_mode, command) = parse_linux_systemd_user_service(&content);
            return Ok(AutoStartStatus {
                enabled: true,
                mode: parsed_mode,
                backend: AutoStartBackend::LinuxSystemdUser,
                command,
                location,
                detail: format!("systemd --user unit enabled ({parsed_mode:?})"),
            });
        } else {
            if let Err(err) = runner.run(
                "systemctl",
                &["--user", "disable", "--now", LINUX_SYSTEMD_SERVICE_FILENAME],
            ) {
                tracing::debug!(%err, "systemctl --user disable --now returned error (best-effort)");
            }
            remove_file_idempotent(&unit_path)?;
            if let Err(err) = runner.run("systemctl", &["--user", "daemon-reload"]) {
                tracing::debug!(%err, "systemctl --user daemon-reload returned error (best-effort)");
            }
            return Ok(AutoStartStatus {
                enabled: false,
                mode,
                backend: AutoStartBackend::LinuxSystemdUser,
                command: None,
                location,
                detail: "systemd --user unit disabled".to_string(),
            });
        }
    }
    set_autostart_for_os(
        &profile.os,
        paths,
        current_exe,
        enabled,
        mode,
        runner,
        win_store,
    )
}

pub fn set_autostart_for_os(
    os: &OsKind,
    paths: &StandardPaths,
    current_exe: &Path,
    enabled: bool,
    mode: AutoStartMode,
    runner: &dyn TimerCommandRunner,
    win_store: Option<&dyn WindowsRunKeyStore>,
) -> Result<AutoStartStatus, BroomieError> {
    match os {
        OsKind::Linux(_) => {
            let path = linux_autostart_desktop_path(paths);
            let location = path.display().to_string();
            if enabled {
                let (exe, args) = resolve_autostart_command(current_exe, mode);
                let content = build_linux_xdg_desktop_entry(&exe, &args, mode)?;
                write_file_atomic(&path, &content)?;
                let (_, parsed_mode, command) = parse_linux_xdg_desktop_entry(&content);
                Ok(AutoStartStatus {
                    enabled: true,
                    mode: parsed_mode,
                    backend: AutoStartBackend::LinuxXdgAutostart,
                    command,
                    location,
                    detail: format!("XDG autostart enabled ({parsed_mode:?})"),
                })
            } else {
                remove_file_idempotent(&path)?;
                Ok(AutoStartStatus {
                    enabled: false,
                    mode,
                    backend: AutoStartBackend::LinuxXdgAutostart,
                    command: None,
                    location,
                    detail: "XDG autostart disabled".to_string(),
                })
            }
        }
        OsKind::MacOs { .. } => {
            let path = macos_launch_agent_plist_path(paths);
            let location = path.display().to_string();
            let domain = macos_launchctl_gui_domain();
            if enabled {
                let (exe, args) = resolve_autostart_command(current_exe, mode);
                let content = build_macos_launch_agent_plist(&exe, &args, mode)?;
                if path.exists()
                    && let Err(err) = runner.run("launchctl", &["bootout", &domain, &location])
                {
                    tracing::debug!(%err, "launchctl bootout before reload returned error (best-effort)");
                }
                write_file_atomic(&path, &content)?;
                if let Err(err) = runner.run("launchctl", &["bootstrap", &domain, &location]) {
                    if let Err(rm_err) = remove_file_idempotent(&path) {
                        tracing::debug!(%rm_err, %location, "failed to remove plist after launchctl bootstrap failure");
                    }
                    tracing::warn!(%err, %domain, %location, "launchctl bootstrap failed");
                    return Err(BroomieError::CommandFailed {
                        program: "launchctl".to_string(),
                        reason: format!("failed to bootstrap LaunchAgent {location}: {err}"),
                    });
                }
                let (_, parsed_mode, command) = parse_macos_launch_agent_plist(&content);
                Ok(AutoStartStatus {
                    enabled: true,
                    mode: parsed_mode,
                    backend: AutoStartBackend::MacOsLaunchAgent,
                    command,
                    location,
                    detail: format!("LaunchAgent enabled ({parsed_mode:?})"),
                })
            } else {
                if let Err(err) = runner.run("launchctl", &["bootout", &domain, &location]) {
                    tracing::debug!(%err, "launchctl bootout returned error (best-effort)");
                }
                remove_file_idempotent(&path)?;
                Ok(AutoStartStatus {
                    enabled: false,
                    mode,
                    backend: AutoStartBackend::MacOsLaunchAgent,
                    command: None,
                    location,
                    detail: "LaunchAgent disabled".to_string(),
                })
            }
        }
        OsKind::Windows { .. } => {
            let store = resolve_win_store(win_store)?;
            let location = WINDOWS_RUN_LOCATION.to_string();
            if enabled {
                let (exe, args) = resolve_autostart_command(current_exe, mode);
                let cmd = build_windows_run_command(&exe, &args)?;
                store.write_value(&cmd)?;
                Ok(AutoStartStatus {
                    enabled: true,
                    mode,
                    backend: AutoStartBackend::WindowsRegistryRun,
                    command: Some(cmd),
                    location,
                    detail: format!("Windows Registry Run key enabled ({mode:?})"),
                })
            } else {
                store.delete_value()?;
                Ok(AutoStartStatus {
                    enabled: false,
                    mode,
                    backend: AutoStartBackend::WindowsRegistryRun,
                    command: None,
                    location,
                    detail: "Windows Registry Run key disabled".to_string(),
                })
            }
        }
    }
}

/// Strictly read-only inspection of the current OS login auto-start status.
///
/// Never creates files or directories.
pub fn autostart_status(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Result<AutoStartStatus, BroomieError> {
    autostart_status_for_profile(profile, paths, default_win_store())
}

/// Enables or disables OS login auto-start for the host platform.
pub fn set_autostart(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    current_exe: &Path,
    enabled: bool,
    mode: AutoStartMode,
) -> Result<AutoStartStatus, BroomieError> {
    set_autostart_for_profile(
        profile,
        paths,
        current_exe,
        enabled,
        mode,
        &OsTimerCommandRunner,
        default_win_store(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use broomie_monitor::MonitorError;
    use broomie_platform::{LinuxDistro, PrivilegeLevel};
    use tempfile::TempDir;

    use super::*;

    struct MockRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        fail: bool,
    }

    impl MockRunner {
        fn new(fail: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail,
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }

    impl TimerCommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push((
                    program.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
            }
            if self.fail {
                Err(MonitorError::TimerCommand("mock error".to_string()))
            } else {
                Ok(String::new())
            }
        }
    }

    #[derive(Default)]
    struct MockWinStore {
        value: Mutex<Option<String>>,
        delete_calls: Mutex<usize>,
    }

    impl WindowsRunKeyStore for MockWinStore {
        fn read_value(&self) -> Result<Option<String>, BroomieError> {
            Ok(self.value.lock().map(|g| g.clone()).unwrap_or(None))
        }

        fn write_value(&self, command: &str) -> Result<(), BroomieError> {
            if let Ok(mut guard) = self.value.lock() {
                *guard = Some(command.to_string());
            }
            Ok(())
        }

        fn delete_value(&self) -> Result<(), BroomieError> {
            if let Ok(mut count) = self.delete_calls.lock() {
                *count += 1;
            }
            if let Ok(mut guard) = self.value.lock() {
                *guard = None;
            }
            Ok(())
        }
    }

    fn linux_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Hyprland".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn resolve_autostart_command_handles_gui_and_sentinel() {
        assert_eq!(
            resolve_autostart_command(Path::new("/usr/bin/broomie-gui"), AutoStartMode::Gui),
            (PathBuf::from("/usr/bin/broomie-gui"), Vec::new())
        );
        assert_eq!(
            resolve_autostart_command(Path::new("/usr/bin/broomie"), AutoStartMode::Gui),
            (PathBuf::from("/usr/bin/broomie-gui"), Vec::new())
        );
        assert_eq!(
            resolve_autostart_command(Path::new("broomie"), AutoStartMode::Gui),
            (PathBuf::from("broomie-gui"), Vec::new())
        );
        assert_eq!(
            resolve_autostart_command(Path::new("/opt/Broomie/broomie.exe"), AutoStartMode::Gui),
            (PathBuf::from("/opt/Broomie/broomie-gui.exe"), Vec::new())
        );

        assert_eq!(
            resolve_autostart_command(Path::new("/usr/bin/broomie"), AutoStartMode::Sentinel),
            (
                PathBuf::from("/usr/bin/broomie"),
                vec!["sentinel".to_string(), "run".to_string()]
            )
        );
        assert_eq!(
            resolve_autostart_command(Path::new("/usr/bin/broomie-gui"), AutoStartMode::Sentinel),
            (
                PathBuf::from("/usr/bin/broomie"),
                vec!["sentinel".to_string(), "run".to_string()]
            )
        );
        assert_eq!(
            resolve_autostart_command(
                Path::new("/opt/Broomie/broomie-gui.exe"),
                AutoStartMode::Sentinel
            ),
            (
                PathBuf::from("/opt/Broomie/broomie.exe"),
                vec!["sentinel".to_string(), "run".to_string()]
            )
        );
    }

    #[test]
    fn linux_xdg_desktop_builder_escaping_and_control_char_rejection() {
        assert!(
            build_linux_xdg_desktop_entry(Path::new("/bad\0/broomie"), &[], AutoStartMode::Gui)
                .is_err()
        );
        assert!(
            build_linux_xdg_desktop_entry(Path::new("/bad\n/broomie"), &[], AutoStartMode::Gui)
                .is_err()
        );
        assert!(
            build_linux_xdg_desktop_entry(
                Path::new("/usr/bin/broomie"),
                &["sentinel\r".to_string()],
                AutoStartMode::Sentinel
            )
            .is_err()
        );

        let entry = build_linux_xdg_desktop_entry(
            Path::new(r#"/opt/My Apps/a$b`c"d\e/broomie"#),
            &["sentinel".to_string(), "run".to_string()],
            AutoStartMode::Sentinel,
        )
        .expect("build desktop entry");
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
        assert!(entry.contains("X-Broomie-Mode=sentinel"));
        assert!(entry.contains(r#"Exec="/opt/My Apps/a\$b\`c\"d\\e/broomie" sentinel run"#));

        let (enabled, mode, cmd) = parse_linux_xdg_desktop_entry(&entry);
        assert!(enabled);
        assert_eq!(mode, AutoStartMode::Sentinel);
        assert!(cmd.is_some());
    }

    #[test]
    fn linux_xdg_enable_status_hidden_and_idempotent_disable() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = linux_profile();

        // Read-only status must not create ~/.config or autostart/
        let initial = autostart_status(&profile, &paths).expect("initial status");
        assert!(!initial.enabled);
        assert_eq!(initial.backend, AutoStartBackend::LinuxXdgAutostart);
        assert_eq!(initial.command, None);
        assert!(!paths.config_dir.exists());

        // Enable Gui
        let enabled_gui = set_autostart(
            &profile,
            &paths,
            Path::new("/usr/bin/broomie"),
            true,
            AutoStartMode::Gui,
        )
        .expect("enable gui");
        assert!(enabled_gui.enabled);
        assert_eq!(enabled_gui.mode, AutoStartMode::Gui);
        assert_eq!(enabled_gui.command.as_deref(), Some("/usr/bin/broomie-gui"));

        let read_gui = autostart_status(&profile, &paths).expect("read gui");
        assert!(read_gui.enabled);
        assert_eq!(read_gui.mode, AutoStartMode::Gui);

        // Enable Sentinel
        let enabled_sentinel = set_autostart(
            &profile,
            &paths,
            Path::new("/usr/bin/broomie-gui"),
            true,
            AutoStartMode::Sentinel,
        )
        .expect("enable sentinel");
        assert!(enabled_sentinel.enabled);
        assert_eq!(enabled_sentinel.mode, AutoStartMode::Sentinel);
        assert_eq!(
            enabled_sentinel.command.as_deref(),
            Some("/usr/bin/broomie sentinel run")
        );

        let read_sentinel = autostart_status(&profile, &paths).expect("read sentinel");
        assert!(read_sentinel.enabled);
        assert_eq!(read_sentinel.mode, AutoStartMode::Sentinel);

        // Hidden=true detection
        let desktop_path = linux_autostart_desktop_path(&paths);
        let content = std::fs::read_to_string(&desktop_path).expect("read desktop");
        std::fs::write(&desktop_path, format!("{content}Hidden = TRUE \n")).expect("write hidden");
        let hidden_status = autostart_status(&profile, &paths).expect("read hidden");
        assert!(!hidden_status.enabled);
        assert_eq!(hidden_status.mode, AutoStartMode::Sentinel);

        // X-GNOME-Autostart-enabled=false detection
        let gnome_off = content.replace(
            "X-GNOME-Autostart-enabled=true",
            "X-GNOME-Autostart-enabled = false",
        );
        std::fs::write(&desktop_path, gnome_off).expect("write gnome off");
        let gnome_status = autostart_status(&profile, &paths).expect("read gnome off");
        assert!(!gnome_status.enabled);

        // Disable + idempotent second disable
        let disabled1 = set_autostart(
            &profile,
            &paths,
            Path::new("/usr/bin/broomie"),
            false,
            AutoStartMode::Gui,
        )
        .expect("disable 1");
        assert!(!disabled1.enabled);
        assert!(!desktop_path.exists());

        let disabled2 = set_autostart(
            &profile,
            &paths,
            Path::new("/usr/bin/broomie"),
            false,
            AutoStartMode::Gui,
        )
        .expect("disable 2");
        assert!(!disabled2.enabled);
    }

    #[test]
    fn macos_plist_generation_parsing_and_launchctl_runner() {
        assert!(
            build_macos_launch_agent_plist(Path::new("/bad\0/app"), &[], AutoStartMode::Gui)
                .is_err()
        );
        assert!(
            build_macos_launch_agent_plist(
                Path::new("/Applications/Broomie.app"),
                &["bad\narg".to_string()],
                AutoStartMode::Sentinel
            )
            .is_err()
        );

        let gui_plist = build_macos_launch_agent_plist(
            Path::new("/Applications/Broomie & Co/\"Broomie\".app/Contents/MacOS/broomie-gui"),
            &[],
            AutoStartMode::Gui,
        )
        .expect("gui plist");
        assert!(gui_plist.contains("<string>com.broomie.autostart</string>"));
        assert!(gui_plist.contains(
            "<key>AssociatedBundleIdentifiers</key>\n    <string>dev.broomie.app</string>"
        ));
        assert!(gui_plist.contains("<key>KeepAlive</key>\n    <false/>"));
        assert!(gui_plist.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));
        assert!(gui_plist.contains("&amp;"));
        assert!(gui_plist.contains("&quot;"));
        let (gui_en, gui_mode, gui_cmd) = parse_macos_launch_agent_plist(&gui_plist);
        assert!(gui_en);
        assert_eq!(gui_mode, AutoStartMode::Gui);
        assert!(gui_cmd.expect("cmd").contains("Broomie & Co"));

        let sentinel_plist = build_macos_launch_agent_plist(
            Path::new("/usr/local/bin/broomie"),
            &["sentinel".to_string(), "run".to_string()],
            AutoStartMode::Sentinel,
        )
        .expect("sentinel plist");
        assert!(!sentinel_plist.contains("AssociatedBundleIdentifiers"));
        assert!(sentinel_plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(sentinel_plist.contains("<key>ProcessType</key>\n    <string>Background</string>"));
        let (sent_en, sent_mode, sent_cmd) = parse_macos_launch_agent_plist(&sentinel_plist);
        assert!(sent_en);
        assert_eq!(sent_mode, AutoStartMode::Sentinel);
        assert_eq!(
            sent_cmd.as_deref(),
            Some("/usr/local/bin/broomie sentinel run")
        );

        // Disabled key in plist
        let disabled_plist = sentinel_plist.replace(
            "<key>RunAtLoad</key>",
            "<key>Disabled</key>\n    <true/>\n    <key>RunAtLoad</key>",
        );
        let (dis_en, _, _) = parse_macos_launch_agent_plist(&disabled_plist);
        assert!(!dis_en);

        // Full cross-OS lifecycle using MockRunner: failure on bootstrap must return Err rather
        // than falsely claiming `enabled: true`, and must not leak an orphan plist.
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let os = OsKind::MacOs {
            version: "15.0".to_string(),
        };
        let runner = MockRunner::new(false);

        let st0 = autostart_status_for_os(&os, &paths, None).expect("status 0");
        assert!(!st0.enabled);
        assert!(!paths.home.join("Library").exists());

        let failing_runner = MockRunner::new(true);
        let err = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            true,
            AutoStartMode::Sentinel,
            &failing_runner,
            None,
        )
        .expect_err("launchctl bootstrap failure must surface as Err");
        assert!(matches!(err, BroomieError::CommandFailed { .. }));
        assert!(!macos_launch_agent_plist_path(&paths).exists());

        let st1 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            true,
            AutoStartMode::Sentinel,
            &runner,
            None,
        )
        .expect("enable macos");
        assert!(st1.enabled);
        assert_eq!(st1.backend, AutoStartBackend::MacOsLaunchAgent);
        assert_eq!(st1.mode, AutoStartMode::Sentinel);
        assert!(macos_launch_agent_plist_path(&paths).is_file());

        let st2 = autostart_status_for_os(&os, &paths, None).expect("status 2");
        assert!(st2.enabled);
        assert_eq!(st2.mode, AutoStartMode::Sentinel);

        let st3 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            false,
            AutoStartMode::Sentinel,
            &runner,
            None,
        )
        .expect("disable macos 1");
        assert!(!st3.enabled);
        assert!(!macos_launch_agent_plist_path(&paths).exists());

        // Idempotent second disable
        let st4 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            false,
            AutoStartMode::Sentinel,
            &runner,
            None,
        )
        .expect("disable macos 2");
        assert!(!st4.enabled);

        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, "launchctl");
        assert_eq!(calls[0].1[0], "bootstrap");
        assert!(calls[0].1[1].starts_with("gui/"));
        assert_eq!(calls[1].0, "launchctl");
        assert_eq!(calls[1].1[0], "bootout");
        assert!(calls[1].1[1].starts_with("gui/"));
    }

    #[test]
    fn linux_systemd_enable_failure_surfaces_activation_warning() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Ubuntu),
            arch: "x86_64".to_string(),
            hostname: "server".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let failing_runner = MockRunner::new(true);
        let status = set_autostart_for_profile(
            &profile,
            &paths,
            Path::new("/usr/bin/broomie"),
            true,
            AutoStartMode::Daemon,
            &failing_runner,
            None,
        )
        .expect("headless systemd unit write succeeds with activation warning");
        assert!(status.enabled);
        assert!(status.detail.contains("activation warning"));
    }

    #[test]
    fn windows_registry_run_formatting_parsing_and_store_lifecycle() {
        assert!(build_windows_run_command(Path::new("/bad\0/broomie.exe"), &[]).is_err());
        assert!(
            build_windows_run_command(Path::new("/Broomie/broomie.exe"), &["bad\narg".to_string()])
                .is_err()
        );

        let cmd_gui =
            build_windows_run_command(Path::new(r"C:\Program Files\Broomie\broomie-gui.exe"), &[])
                .expect("win gui");
        assert_eq!(cmd_gui, r#""C:\Program Files\Broomie\broomie-gui.exe""#);
        let (en, mode, parsed_cmd) = parse_windows_run_command(&cmd_gui);
        assert!(en);
        assert_eq!(mode, AutoStartMode::Gui);
        assert_eq!(parsed_cmd.as_deref(), Some(cmd_gui.as_str()));

        let cmd_sent = build_windows_run_command(
            Path::new(r#"C:\Program "Files"\Broomie\broomie.exe"#),
            &["sentinel".to_string(), "run".to_string()],
        )
        .expect("win sent");
        assert_eq!(
            cmd_sent,
            r#""C:\Program \"Files\"\Broomie\broomie.exe" sentinel run"#
        );
        let (en_s, mode_s, _) = parse_windows_run_command(&cmd_sent);
        assert!(en_s);
        assert_eq!(mode_s, AutoStartMode::Sentinel);

        assert_eq!(
            parse_windows_run_command("   "),
            (false, AutoStartMode::Gui, None)
        );

        // Full mock store lifecycle
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let os = OsKind::Windows {
            build: "22631".to_string(),
        };
        let store = MockWinStore::default();
        let runner = MockRunner::new(false);

        let s0 = autostart_status_for_os(&os, &paths, Some(&store)).expect("win s0");
        assert!(!s0.enabled);
        assert_eq!(s0.backend, AutoStartBackend::WindowsRegistryRun);
        assert_eq!(s0.location, WINDOWS_RUN_LOCATION);

        let s1 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/opt/Broomie/broomie.exe"),
            true,
            AutoStartMode::Sentinel,
            &runner,
            Some(&store),
        )
        .expect("win enable");
        assert!(s1.enabled);
        assert_eq!(s1.mode, AutoStartMode::Sentinel);
        assert_eq!(
            s1.command.as_deref(),
            Some(r#""/opt/Broomie/broomie.exe" sentinel run"#)
        );

        let s2 = autostart_status_for_os(&os, &paths, Some(&store)).expect("win s2");
        assert!(s2.enabled);
        assert_eq!(s2.mode, AutoStartMode::Sentinel);

        let s3 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/opt/Broomie/broomie.exe"),
            false,
            AutoStartMode::Sentinel,
            &runner,
            Some(&store),
        )
        .expect("win disable 1");
        assert!(!s3.enabled);

        let s4 = set_autostart_for_os(
            &os,
            &paths,
            Path::new("/opt/Broomie/broomie.exe"),
            false,
            AutoStartMode::Sentinel,
            &runner,
            Some(&store),
        )
        .expect("win disable 2");
        assert!(!s4.enabled);
        assert_eq!(*store.delete_calls.lock().expect("lock"), 2);
    }

    #[test]
    fn autostart_daemon_mode_is_default_and_roundtrips_all_platforms() {
        assert_eq!(AutoStartMode::default(), AutoStartMode::Daemon);

        assert_eq!(
            resolve_autostart_command(Path::new("/usr/bin/broomie-gui"), AutoStartMode::Daemon),
            (
                PathBuf::from("/usr/bin/broomie"),
                vec![
                    "daemon".to_string(),
                    "run".to_string(),
                    "--no-idle-exit".to_string(),
                ]
            )
        );
        assert_eq!(
            resolve_autostart_command(
                Path::new("/opt/Broomie/broomie-gui.exe"),
                AutoStartMode::Daemon
            ),
            (
                PathBuf::from("/opt/Broomie/broomie.exe"),
                vec![
                    "daemon".to_string(),
                    "run".to_string(),
                    "--no-idle-exit".to_string(),
                ]
            )
        );

        let (exe, args) =
            resolve_autostart_command(Path::new("/usr/local/bin/broomie"), AutoStartMode::Daemon);
        let xdg = build_linux_xdg_desktop_entry(&exe, &args, AutoStartMode::Daemon)
            .expect("xdg daemon entry");
        assert!(xdg.contains("X-Broomie-Mode=daemon"));
        assert!(xdg.contains("Exec=/usr/local/bin/broomie daemon run --no-idle-exit"));
        let (xdg_en, xdg_mode, _) = parse_linux_xdg_desktop_entry(&xdg);
        assert!(xdg_en);
        assert_eq!(xdg_mode, AutoStartMode::Daemon);

        let plist = build_macos_launch_agent_plist(&exe, &args, AutoStartMode::Daemon)
            .expect("macos daemon plist");
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>ProcessType</key>\n    <string>Background</string>"));
        let (mac_en, mac_mode, mac_cmd) = parse_macos_launch_agent_plist(&plist);
        assert!(mac_en);
        assert_eq!(mac_mode, AutoStartMode::Daemon);
        assert_eq!(
            mac_cmd.as_deref(),
            Some("/usr/local/bin/broomie daemon run --no-idle-exit")
        );

        let win_cmd = build_windows_run_command(Path::new(r"C:\Broomie\broomie.exe"), &args)
            .expect("win daemon run");
        assert_eq!(
            win_cmd,
            r#""C:\Broomie\broomie.exe" daemon run --no-idle-exit"#
        );
        let (win_en, win_mode, _) = parse_windows_run_command(&win_cmd);
        assert!(win_en);
        assert_eq!(win_mode, AutoStartMode::Daemon);
    }

    #[test]
    fn xdg_percent_escaping_xml_single_pass_and_macos_reload_unload() {
        let entry = build_linux_xdg_desktop_entry(
            Path::new("/opt/100%App/broomie"),
            &["--tag=a%b".to_string()],
            AutoStartMode::Gui,
        )
        .expect("build xdg with percent");
        assert!(entry.contains("100%%App"));
        assert!(entry.contains("--tag=a%%b"));
        let exec_line = entry
            .lines()
            .find_map(|l| l.strip_prefix("Exec="))
            .expect("Exec line");
        let tokens = tokenize_xdg_exec(exec_line);
        assert_eq!(tokens, vec!["/opt/100%App/broomie", "--tag=a%b"]);

        let plist = build_macos_launch_agent_plist(
            Path::new("/Applications/A&lt;B&C/broomie-gui"),
            &[],
            AutoStartMode::Gui,
        )
        .expect("plist with literal entity");
        let (_, _, cmd) = parse_macos_launch_agent_plist(&plist);
        assert_eq!(cmd.as_deref(), Some("/Applications/A&lt;B&C/broomie-gui"));

        // Re-enabling macOS autostart when plist already exists unloads before loading.
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let os = OsKind::MacOs {
            version: "15.0".to_string(),
        };
        let runner = MockRunner::new(false);
        set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            true,
            AutoStartMode::Gui,
            &runner,
            None,
        )
        .expect("initial enable");
        set_autostart_for_os(
            &os,
            &paths,
            Path::new("/Applications/broomie"),
            true,
            AutoStartMode::Daemon,
            &runner,
            None,
        )
        .expect("reload mode");
        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].1[0], "bootstrap");
        assert_eq!(calls[1].1[0], "bootout");
        assert_eq!(calls[2].1[0], "bootstrap");
    }

    #[test]
    fn headless_linux_server_generates_and_manages_systemd_user_unit() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let mut headless_prof = linux_profile();
        headless_prof.desktop_env = None;

        let runner = MockRunner::new(false);
        let st_enabled = set_autostart_for_profile(
            &headless_prof,
            &paths,
            Path::new("/usr/local/bin/broomie"),
            true,
            AutoStartMode::Daemon,
            &runner,
            None,
        )
        .expect("enable headless systemd --user");
        assert!(st_enabled.enabled);
        assert_eq!(st_enabled.backend, AutoStartBackend::LinuxSystemdUser);
        assert_eq!(st_enabled.mode, AutoStartMode::Daemon);

        let unit_path = linux_systemd_user_service_path(&paths);
        assert!(unit_path.is_file());
        let content = std::fs::read_to_string(&unit_path).expect("read systemd unit");
        assert!(content.contains("ExecStart=/usr/local/bin/broomie daemon run --no-idle-exit"));
        assert!(content.contains("WantedBy=default.target"));

        let st_read = autostart_status_for_profile(&headless_prof, &paths, None).expect("status");
        assert!(st_read.enabled);
        assert_eq!(st_read.backend, AutoStartBackend::LinuxSystemdUser);

        let st_disabled = set_autostart_for_profile(
            &headless_prof,
            &paths,
            Path::new("/usr/local/bin/broomie"),
            false,
            AutoStartMode::Daemon,
            &runner,
            None,
        )
        .expect("disable headless systemd --user");
        assert!(!st_disabled.enabled);
        assert!(!unit_path.exists());
    }
}
