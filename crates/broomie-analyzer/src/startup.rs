use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use serde::{Deserialize, Serialize};

use crate::error::AnalyzerError;
use crate::uninstaller::{extract_plist_string, skip_plist_ws_and_comments};

/// OS startup mechanism backing a [`StartupEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartupBackend {
    /// Linux `systemd --user` service unit.
    SystemdUser,
    /// Linux XDG autostart `.desktop` entry.
    XdgAutostart,
    /// macOS `LaunchAgents` `.plist` entry.
    LaunchAgent,
    /// Windows Registry `Run` key value.
    WindowsRunKey,
    /// Windows Startup folder shortcut or script.
    WindowsStartupFolder,
}

/// An OS login/startup item or background user service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    /// Stable identifier (unit name, desktop stem, plist label, or registry value name).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Executable command or service `ExecStart`.
    pub command: String,
    /// Whether the entry is currently enabled.
    pub enabled: bool,
    /// Startup backend managing this entry.
    pub backend: StartupBackend,
    /// Backing file path if file-based.
    pub source_path: Option<PathBuf>,
}

fn xdg_config_root(paths: &StandardPaths) -> PathBuf {
    if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.config_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.config_dir.clone()
}

fn is_real_home(home: &Path) -> bool {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .is_some_and(|real| real == home)
}

/// Lists startup apps and user background services for the target platform.
pub fn list_startup_entries(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Result<Vec<StartupEntry>, AnalyzerError> {
    let mut entries = Vec::new();

    match &profile.os {
        OsKind::Linux(_) => {
            collect_linux_autostart(paths, &mut entries);
            collect_linux_systemd_user(paths, &mut entries);
        }
        OsKind::MacOs { .. } => {
            collect_macos_launch_agents(paths, &mut entries);
        }
        OsKind::Windows { .. } => {
            collect_windows_startup_folder(paths, &mut entries);
            #[cfg(target_os = "windows")]
            {
                collect_windows_run_keys(&mut entries);
            }
        }
    }

    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(entries)
}

fn collect_linux_autostart(paths: &StandardPaths, out: &mut Vec<StartupEntry>) {
    let user_dir = xdg_config_root(paths).join("autostart");
    let mut seen_ids = HashSet::new();
    let mut hidden_overrides: HashSet<String> = HashSet::new();

    if let Ok(read_dir) = std::fs::read_dir(&user_dir) {
        for item in read_dir.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(entry) = parse_xdg_autostart_desktop(&content, &path) {
                if seen_ids.insert(entry.id.clone()) {
                    out.push(entry);
                }
            } else if is_xdg_hidden_override(&content)
                && let Some(id) = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
            {
                hidden_overrides.insert(id);
            }
        }
    }

    if is_real_home(&paths.home)
        && let Ok(read_dir) = std::fs::read_dir("/etc/xdg/autostart")
    {
        for item in read_dir.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path)
                && let Some(mut entry) = parse_xdg_autostart_desktop(&content, &path)
                && seen_ids.insert(entry.id.clone())
            {
                if hidden_overrides.contains(&entry.id) {
                    entry.enabled = false;
                    entry.source_path = Some(user_dir.join(format!("{}.desktop", entry.id)));
                }
                out.push(entry);
            }
        }
    }
}

fn is_xdg_hidden_override(content: &str) -> bool {
    let mut in_section = false;
    let mut hidden = false;
    let mut gnome_disabled = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "Hidden" && val.eq_ignore_ascii_case("true") {
                hidden = true;
            } else if key == "X-GNOME-Autostart-enabled" && val.eq_ignore_ascii_case("false") {
                gnome_disabled = true;
            }
        }
    }
    hidden || gnome_disabled
}

/// Parses an XDG autostart `.desktop` file into a [`StartupEntry`].
pub fn parse_xdg_autostart_desktop(content: &str, path: &Path) -> Option<StartupEntry> {
    let mut in_section = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut hidden: Option<bool> = None;
    let mut gnome_enabled: Option<bool> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" if name.is_none() => name = Some(val.to_string()),
                "Exec" if exec.is_none() => exec = Some(val.to_string()),
                "Hidden" => hidden = Some(val.eq_ignore_ascii_case("true")),
                "X-GNOME-Autostart-enabled" => {
                    gnome_enabled = Some(val.eq_ignore_ascii_case("true"));
                }
                _ => {}
            }
        }
    }

    let id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())?;
    let command = exec?;
    let enabled = !hidden.unwrap_or(false) && gnome_enabled.unwrap_or(true);

    Some(StartupEntry {
        id: id.clone(),
        name: name.unwrap_or(id),
        command,
        enabled,
        backend: StartupBackend::XdgAutostart,
        source_path: Some(path.to_path_buf()),
    })
}

fn collect_linux_systemd_user(paths: &StandardPaths, out: &mut Vec<StartupEntry>) {
    let systemd_dir = xdg_config_root(paths).join("systemd").join("user");
    let mut enabled_wants = HashSet::new();

    if let Ok(entries) = std::fs::read_dir(&systemd_dir) {
        for item in entries.flatten() {
            let dir_path = item.path();
            if dir_path.is_dir()
                && dir_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".wants"))
                && let Ok(wants_entries) = std::fs::read_dir(&dir_path)
            {
                for want in wants_entries.flatten() {
                    if let Some(name) = want.file_name().to_str() {
                        enabled_wants.insert(name.to_string());
                    }
                }
            }
        }
    }

    let mut seen_units = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(&systemd_dir) {
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("service") {
                continue;
            }
            let Some(unit_name) = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            // Masked systemd units are symlinks to `/dev/null` and should not be listed as user startup units.
            if std::fs::read_link(&path).is_ok_and(|target| target == Path::new("/dev/null")) {
                seen_units.insert(unit_name);
                continue;
            }
            let is_enabled = enabled_wants.contains(&unit_name);
            if let Ok(content) = std::fs::read_to_string(&path)
                && let Some(entry) = parse_systemd_user_unit(&content, &path, is_enabled)
                && seen_units.insert(entry.id.clone())
            {
                out.push(entry);
            }
        }
    }

    if is_real_home(&paths.home)
        && let Ok(output) = Command::new("systemctl")
            .args([
                "--user",
                "list-unit-files",
                "--type=service",
                "--no-pager",
                "--no-legend",
            ])
            .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for entry in parse_systemctl_unit_files(&stdout) {
            if seen_units.insert(entry.id.clone()) {
                out.push(entry);
            }
        }
    }
}

/// Parses a `systemd` `.service` unit file into a [`StartupEntry`].
pub fn parse_systemd_user_unit(content: &str, path: &Path, enabled: bool) -> Option<StartupEntry> {
    let mut section = String::new();
    let mut description: Option<String> = None;
    let mut exec_start: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match (section.as_str(), key) {
                ("[Unit]" | "", "Description") if description.is_none() => {
                    if !val.is_empty() {
                        description = Some(val.to_string());
                    }
                }
                ("[Service]" | "", "ExecStart") => {
                    // In systemd drop-ins/units, an empty `ExecStart=` resets prior values.
                    if val.is_empty() {
                        exec_start = None;
                    } else {
                        exec_start = Some(val.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let unit_id = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())?;
    let command = exec_start.unwrap_or_else(|| unit_id.clone());

    Some(StartupEntry {
        id: unit_id.clone(),
        name: description.unwrap_or(unit_id),
        command,
        enabled,
        backend: StartupBackend::SystemdUser,
        source_path: Some(path.to_path_buf()),
    })
}

/// Parses `systemctl --user list-unit-files --type=service --no-pager --no-legend` output.
pub fn parse_systemctl_unit_files(output: &str) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(unit) = parts.next().filter(|s| s.ends_with(".service")) else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if state == "static" || state == "masked" {
            continue;
        }
        let enabled = state == "enabled" || state == "enabled-runtime";
        let display = unit.strip_suffix(".service").unwrap_or(unit).to_string();
        entries.push(StartupEntry {
            id: unit.to_string(),
            name: display,
            command: format!("systemctl --user start {unit}"),
            enabled,
            backend: StartupBackend::SystemdUser,
            source_path: None,
        });
    }
    entries
}

fn collect_macos_launch_agents(paths: &StandardPaths, out: &mut Vec<StartupEntry>) {
    let mut dirs = vec![paths.home.join("Library").join("LaunchAgents")];
    if is_real_home(&paths.home) {
        dirs.push(PathBuf::from("/Library/LaunchAgents"));
    }

    #[cfg(target_os = "macos")]
    let disabled_overrides = query_macos_disabled_launch_agents();

    let mut seen = HashSet::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            if let Some(content) = read_plist_as_xml_text(&path)
                && let Some(mut entry) = parse_launch_agent_plist(&content, &path)
                && seen.insert(entry.id.clone())
            {
                #[cfg(target_os = "macos")]
                if let Some(&disabled) = disabled_overrides.get(&entry.id) {
                    entry.enabled = !disabled;
                }
                let _ = &mut entry;
                out.push(entry);
            }
        }
    }
}

fn read_plist_as_xml_text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.starts_with(b"bplist") {
        #[cfg(target_os = "macos")]
        {
            let output = Command::new("plutil")
                .args(["-convert", "xml1", "-o", "-"])
                .arg(path)
                .output()
                .ok()?;
            if output.status.success() {
                return String::from_utf8(output.stdout).ok();
            }
        }
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(target_os = "macos")]
fn query_macos_disabled_launch_agents() -> std::collections::HashMap<String, bool> {
    let mut map = std::collections::HashMap::new();
    let uid_out = Command::new("id").arg("-u").output();
    let Ok(uid_res) = uid_out else {
        return map;
    };
    if !uid_res.status.success() {
        return map;
    }
    let uid = String::from_utf8_lossy(&uid_res.stdout).trim().to_string();
    let target = format!("gui/{uid}");
    let Ok(out) = Command::new("launchctl")
        .args(["print-disabled", &target])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once("=>") {
            let label = k.trim().trim_matches('"').to_string();
            let state = v.trim();
            if !label.is_empty() && (state == "disabled" || state == "true") {
                map.insert(label, true);
            } else if !label.is_empty() && (state == "enabled" || state == "false") {
                map.insert(label, false);
            }
        }
    }
    map
}

/// Parses a macOS LaunchAgent `.plist` XML file into a [`StartupEntry`].
pub fn parse_launch_agent_plist(content: &str, path: &Path) -> Option<StartupEntry> {
    let label = extract_plist_string(content, "Label")
        .or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()))?;
    let program_args = extract_plist_array_strings(content, "ProgramArguments");
    let command = if !program_args.is_empty() {
        program_args.join(" ")
    } else {
        extract_plist_string(content, "Program").unwrap_or_else(|| label.clone())
    };
    let disabled = extract_plist_bool(content, "Disabled").unwrap_or(false);

    Some(StartupEntry {
        id: label.clone(),
        name: label,
        command,
        enabled: !disabled,
        backend: StartupBackend::LaunchAgent,
        source_path: Some(path.to_path_buf()),
    })
}

fn extract_plist_array_strings(content: &str, key: &str) -> Vec<String> {
    let key_tag = format!("<key>{key}</key>");
    let Some(start) = content.find(&key_tag) else {
        return Vec::new();
    };
    let rest = skip_plist_ws_and_comments(&content[start + key_tag.len()..]);
    let Some(after_open) = rest.strip_prefix("<array>") else {
        return Vec::new();
    };
    let Some(arr_close) = after_open.find("</array>") else {
        return Vec::new();
    };
    let mut slice = &after_open[..arr_close];
    let mut items = Vec::new();
    while let Some(open) = slice.find("<string>") {
        let after = &slice[open + "<string>".len()..];
        let Some(close) = after.find("</string>") else {
            break;
        };
        let val = after[..close].trim();
        if !val.is_empty() {
            items.push(val.to_string());
        }
        slice = &after[close + "</string>".len()..];
    }
    items
}

fn extract_plist_bool(content: &str, key: &str) -> Option<bool> {
    let key_tag = format!("<key>{key}</key>");
    let start = content.find(&key_tag)? + key_tag.len();
    let rest = skip_plist_ws_and_comments(&content[start..]);
    if rest.starts_with("<true/>") || rest.starts_with("<true />") {
        Some(true)
    } else if rest.starts_with("<false/>") || rest.starts_with("<false />") {
        Some(false)
    } else {
        None
    }
}

fn collect_windows_startup_folder(paths: &StandardPaths, out: &mut Vec<StartupEntry>) {
    let appdata = if cfg!(target_os = "windows") && is_real_home(&paths.home) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.home.join("AppData").join("Roaming"))
    } else {
        paths.home.join("AppData").join("Roaming")
    };
    let mut dirs = vec![
        appdata
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup"),
    ];
    if cfg!(target_os = "windows") && is_real_home(&paths.home) {
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        dirs.push(
            program_data
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }

    for startup_dir in dirs {
        let Ok(entries) = std::fs::read_dir(&startup_dir) else {
            continue;
        };

        for item in entries.flatten() {
            let path = item.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let enabled = !fname.ends_with(".disabled");
            let id = fname.strip_suffix(".disabled").unwrap_or(fname).to_string();
            let name = Path::new(&id)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&id)
                .to_string();

            out.push(StartupEntry {
                id,
                name,
                command: path.to_string_lossy().into_owned(),
                enabled,
                backend: StartupBackend::WindowsStartupFolder,
                source_path: Some(path),
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_run_keys(out: &mut Vec<StartupEntry>) {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegEnumValueW, RegOpenKeyExW,
    };

    let approved_hkcu = read_startup_approved_map(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
    );
    let approved_hklm = read_startup_approved_map(
        HKEY_LOCAL_MACHINE,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
    );
    let approved_hklm32 = read_startup_approved_map(
        HKEY_LOCAL_MACHINE,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32",
    );

    let subkeys: [(HKEY, &str, &HashMap<String, bool>); 3] = [
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            &approved_hkcu,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            &approved_hklm,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            &approved_hklm32,
        ),
    ];

    for (root, subkey, approved) in subkeys {
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `wide_subkey` is null-terminated UTF-16 and `hkey` receives the opened key.
        let status = unsafe { RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != ERROR_SUCCESS || hkey.is_null() {
            continue;
        }

        let mut idx: u32 = 0;
        let mut name_buf = vec![0u16; 256];
        let mut data_buf = vec![0u8; 2048];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut val_type: u32 = 0;
            let mut data_bytes = data_buf.len() as u32;
            // SAFETY: `hkey` is open and buffers match reported capacities.
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_bytes,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_len as usize >= name_buf.len() {
                    name_buf.resize(
                        (name_len as usize)
                            .saturating_add(1)
                            .max(name_buf.len() * 2),
                        0,
                    );
                }
                if data_bytes as usize > data_buf.len() {
                    data_buf.resize(data_bytes as usize, 0);
                }
                continue;
            }
            if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                break;
            }
            idx = idx.saturating_add(1);
            if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_count = (data_bytes as usize) / std::mem::size_of::<u16>();
            let wide_slice: Vec<u16> = data_buf[..u16_count * 2]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&ch| ch != 0)
                .collect();
            let cmd = String::from_utf16_lossy(&wide_slice);
            let enabled = approved
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or(true);
            out.push(StartupEntry {
                id: name.clone(),
                name,
                command: cmd,
                enabled,
                backend: StartupBackend::WindowsRunKey,
                source_path: None,
            });
        }

        // SAFETY: `hkey` was opened via `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(hkey);
        }
    }
}

#[cfg(target_os = "windows")]
fn read_startup_approved_map(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
) -> std::collections::HashMap<String, bool> {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_READ, REG_BINARY, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };

    let mut map = HashMap::new();
    let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: `wide_subkey` is null-terminated UTF-16 and `hkey` receives the opened key.
    let status = unsafe { RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return map;
    }

    let mut idx: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u8; 64];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut val_type: u32 = 0;
        let mut data_bytes = data_buf.len() as u32;
        // SAFETY: `hkey` is open and buffers match reported capacities.
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_bytes,
            )
        };
        if rc == ERROR_MORE_DATA {
            if name_len as usize >= name_buf.len() {
                name_buf.resize(
                    (name_len as usize)
                        .saturating_add(1)
                        .max(name_buf.len() * 2),
                    0,
                );
            }
            if data_bytes as usize > data_buf.len() {
                data_buf.resize(data_bytes as usize, 0);
            }
            continue;
        }
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);
        if val_type == REG_BINARY && data_bytes >= 1 {
            let name =
                String::from_utf16_lossy(&name_buf[..name_len as usize]).to_ascii_lowercase();
            // Even first byte (e.g. 0x02 / 0x06) = enabled; odd (e.g. 0x03) = disabled by Task Manager.
            map.insert(name, data_buf[0] % 2 == 0);
        }
    }

    // SAFETY: `hkey` was opened via `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(hkey);
    }
    map
}

/// Enables or disables a [`StartupEntry`] using its corresponding backend.
pub fn set_startup_enabled(entry: &StartupEntry, enabled: bool) -> Result<(), AnalyzerError> {
    match entry.backend {
        StartupBackend::XdgAutostart => {
            let path = entry.source_path.as_ref().ok_or_else(|| {
                AnalyzerError::ParseError(format!(
                    "missing source_path for XDG autostart entry '{}'",
                    entry.id
                ))
            })?;
            if path.starts_with("/etc/xdg/autostart") {
                let user_dir = default_user_autostart_dir()?;
                set_xdg_autostart_enabled(path, &user_dir, enabled)?;
                return Ok(());
            }
            let content = std::fs::read_to_string(path)?;
            let updated = update_xdg_desktop_enabled(&content, enabled);
            match std::fs::write(path, &updated) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    let user_dir = default_user_autostart_dir()?;
                    set_xdg_autostart_enabled(path, &user_dir, enabled)?;
                    Ok(())
                }
                Err(err) => Err(err.into()),
            }
        }
        StartupBackend::SystemdUser => {
            let action = if enabled { "enable" } else { "disable" };
            let output = Command::new("systemctl")
                .args(["--user", action, "--", &entry.id])
                .output()
                .map_err(|e| AnalyzerError::CommandFailed {
                    program: "systemctl".to_string(),
                    reason: e.to_string(),
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(AnalyzerError::CommandFailed {
                    program: "systemctl".to_string(),
                    reason: if stderr.is_empty() {
                        format!("exit code {:?}", output.status.code())
                    } else {
                        stderr
                    },
                });
            }
            Ok(())
        }
        StartupBackend::LaunchAgent => {
            #[cfg(target_os = "macos")]
            {
                let path = entry.source_path.as_ref().ok_or_else(|| {
                    AnalyzerError::ParseError(format!(
                        "missing source_path for LaunchAgent '{}'",
                        entry.id
                    ))
                })?;
                let subcmd = if enabled { "load" } else { "unload" };
                let output = Command::new("launchctl")
                    .args([subcmd, "-w", &path.to_string_lossy()])
                    .output()
                    .map_err(|e| AnalyzerError::CommandFailed {
                        program: "launchctl".to_string(),
                        reason: e.to_string(),
                    })?;
                if !output.status.success() {
                    return Err(AnalyzerError::CommandFailed {
                        program: "launchctl".to_string(),
                        reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                    });
                }
                Ok(())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = enabled;
                Err(AnalyzerError::Unsupported(
                    "LaunchAgent control requires macOS".to_string(),
                ))
            }
        }
        StartupBackend::WindowsStartupFolder => {
            let path = entry.source_path.as_ref().ok_or_else(|| {
                AnalyzerError::ParseError(format!(
                    "missing source_path for startup folder entry '{}'",
                    entry.id
                ))
            })?;
            let fname = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                AnalyzerError::ParseError("invalid startup file name".to_string())
            })?;
            let target_name = if enabled {
                fname.strip_suffix(".disabled").unwrap_or(fname).to_string()
            } else if fname.ends_with(".disabled") {
                fname.to_string()
            } else {
                format!("{fname}.disabled")
            };
            let target = path.with_file_name(target_name);
            if target != *path {
                std::fs::rename(path, target)?;
            }
            Ok(())
        }
        StartupBackend::WindowsRunKey => Err(AnalyzerError::Unsupported(
            "Windows Run key toggling is not yet supported via CLI".to_string(),
        )),
    }
}

fn default_user_autostart_dir() -> Result<PathBuf, AnalyzerError> {
    let paths = StandardPaths::resolve()?;
    Ok(xdg_config_root(&paths).join("autostart"))
}

/// Toggles an XDG autostart `.desktop` entry, writing a user shadowing override inside
/// `user_autostart_dir` when `source_path` is a system-wide entry outside `user_autostart_dir`.
pub fn set_xdg_autostart_enabled(
    source_path: &Path,
    user_autostart_dir: &Path,
    enabled: bool,
) -> Result<PathBuf, AnalyzerError> {
    let content = std::fs::read_to_string(source_path)?;
    let updated = update_xdg_desktop_enabled(&content, enabled);

    let in_user_dir = source_path.starts_with(user_autostart_dir);
    let is_system_autostart = source_path.starts_with("/etc/xdg/autostart");

    let target_path = if in_user_dir && !is_system_autostart {
        source_path.to_path_buf()
    } else {
        let filename = source_path.file_name().ok_or_else(|| {
            AnalyzerError::ParseError(format!(
                "invalid XDG autostart source path '{}'",
                source_path.display()
            ))
        })?;
        std::fs::create_dir_all(user_autostart_dir)?;
        user_autostart_dir.join(filename)
    };

    std::fs::write(&target_path, updated)?;
    Ok(target_path)
}

/// Updates `Hidden=` (and `X-GNOME-Autostart-enabled=` if present) inside an XDG `.desktop` file.
pub fn update_xdg_desktop_enabled(content: &str, enabled: bool) -> String {
    let hidden_val = if enabled { "false" } else { "true" };
    let gnome_val = if enabled { "true" } else { "false" };

    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let mut in_desktop_entry = false;
    let mut desktop_section_end: Option<usize> = None;
    let mut saw_desktop_section = false;
    let mut updated_hidden = false;

    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_desktop_entry {
                desktop_section_end = Some(idx);
            }
            in_desktop_entry = trimmed == "[Desktop Entry]";
            if in_desktop_entry {
                saw_desktop_section = true;
            }
        } else if in_desktop_entry && let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim();
            if key == "Hidden" {
                lines[idx] = format!("Hidden={hidden_val}");
                updated_hidden = true;
            } else if key == "X-GNOME-Autostart-enabled" {
                lines[idx] = format!("X-GNOME-Autostart-enabled={gnome_val}");
            }
        }
        idx += 1;
    }

    if !updated_hidden {
        if !saw_desktop_section {
            lines.insert(0, "[Desktop Entry]".to_string());
            lines.insert(1, format!("Hidden={hidden_val}"));
        } else if let Some(end_idx) = desktop_section_end {
            lines.insert(end_idx, format!("Hidden={hidden_val}"));
        } else {
            lines.push(format!("Hidden={hidden_val}"));
        }
    }

    let mut out = lines.join("\n");
    if content.ends_with('\n') || !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn xdg_autostart_system_entry_shadows_into_user_dir_without_mutating_source() {
        let tmp = tempdir().unwrap();
        let sys_dir = tmp.path().join("etc/xdg/autostart");
        let user_dir = tmp.path().join(".config/autostart");
        std::fs::create_dir_all(&sys_dir).unwrap();

        let original = "[Desktop Entry]\nType=Application\nName=SysAgent\nExec=/usr/bin/sysagent\n";
        let sys_file = sys_dir.join("sysagent.desktop");
        std::fs::write(&sys_file, original).unwrap();

        let shadow_path = set_xdg_autostart_enabled(&sys_file, &user_dir, false).unwrap();
        assert_eq!(shadow_path, user_dir.join("sysagent.desktop"));
        assert!(shadow_path.exists());

        // Source file must remain completely untouched.
        assert_eq!(std::fs::read_to_string(&sys_file).unwrap(), original);

        // User shadow file must have Hidden=true and parse as disabled.
        let shadow_content = std::fs::read_to_string(&shadow_path).unwrap();
        let parsed_disabled = parse_xdg_autostart_desktop(&shadow_content, &shadow_path).unwrap();
        assert!(!parsed_disabled.enabled);

        // Re-enabling via the user shadow file updates it in place.
        let re_enabled_path = set_xdg_autostart_enabled(&shadow_path, &user_dir, true).unwrap();
        assert_eq!(re_enabled_path, shadow_path);
        let re_enabled_content = std::fs::read_to_string(&shadow_path).unwrap();
        let parsed_enabled =
            parse_xdg_autostart_desktop(&re_enabled_content, &shadow_path).unwrap();
        assert!(parsed_enabled.enabled);
    }

    #[test]
    fn plist_parsers_do_not_steal_values_from_subsequent_keys_and_systemd_handles_reset() {
        let plist = r#"<plist version="1.0"><dict>
            <key>ProgramArguments</key><array/>
            <key>OtherArray</key><array><string>/wrong/cmd</string></array>
            <key>Program</key><string/>
            <key>Label</key><string>com.test.agent</string>
        </dict></plist>"#;
        let parsed = parse_launch_agent_plist(plist, Path::new("/tmp/test.plist")).unwrap();
        assert_eq!(parsed.id, "com.test.agent");
        assert_eq!(parsed.command, "com.test.agent");

        let unit = parse_systemd_user_unit(
            "[Unit]\nDescription=Worker\n[Service]\nExecStart=\nExecStart=/usr/bin/worker --ok\n",
            Path::new("/tmp/worker.service"),
            true,
        )
        .unwrap();
        assert_eq!(unit.command, "/usr/bin/worker --ok");
    }
}
