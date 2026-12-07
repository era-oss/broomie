use std::collections::HashSet;
use std::path::{Path, PathBuf};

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
    broomie_platform::is_real_home_dir(home)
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
            if is_real_home(&paths.home) {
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
            if let Some(content) = read_bounded_startup_text(&path, 256 * 1024, true)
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
        && let Ok(output) = broomie_platform::run_command_bounded(
            "systemctl",
            &[
                "--user",
                "list-unit-files",
                "--type=service",
                "--no-pager",
                "--no-legend",
            ],
            &[],
            std::time::Duration::from_secs(3),
            4 * 1024 * 1024,
        )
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

fn read_bounded_startup_text(path: &Path, max_bytes: u64, reject_symlink: bool) -> Option<String> {
    use std::io::Read;
    let meta = if reject_symlink {
        std::fs::symlink_metadata(path).ok()?
    } else {
        std::fs::metadata(path).ok()?
    };
    if (reject_symlink && meta.file_type().is_symlink())
        || !meta.is_file()
        || meta.len() > max_bytes
    {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len().min(max_bytes)).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_plist_as_xml_text(path: &Path) -> Option<String> {
    use std::io::Read;
    const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PLIST_BYTES {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PLIST_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PLIST_BYTES {
        return None;
    }
    if bytes.starts_with(b"bplist") {
        #[cfg(target_os = "macos")]
        {
            let args = [
                std::ffi::OsStr::new("-convert"),
                std::ffi::OsStr::new("xml1"),
                std::ffi::OsStr::new("-o"),
                std::ffi::OsStr::new("-"),
                std::ffi::OsStr::new("--"),
                path.as_os_str(),
            ];
            let output = broomie_platform::run_command_bounded_os(
                "plutil",
                &args,
                &[],
                std::time::Duration::from_secs(3),
                MAX_PLIST_BYTES as usize,
            )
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
    let uid_out = broomie_platform::run_command_bounded(
        "id",
        &["-u"],
        &[],
        std::time::Duration::from_secs(2),
        1024,
    );
    let Ok(uid_res) = uid_out else {
        return map;
    };
    if !uid_res.status.success() {
        return map;
    }
    let uid = String::from_utf8_lossy(&uid_res.stdout).trim().to_string();
    let target = format!("gui/{uid}");
    let Ok(out) = broomie_platform::run_command_bounded(
        "launchctl",
        &["print-disabled", &target],
        &[],
        std::time::Duration::from_secs(3),
        2 * 1024 * 1024,
    ) else {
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
            if path.is_dir() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.eq_ignore_ascii_case("desktop.ini") || fname.eq_ignore_ascii_case("thumbs.db")
            {
                continue;
            }
            let enabled_by_ext = !fname.ends_with(".disabled");
            let id = fname.strip_suffix(".disabled").unwrap_or(fname).to_string();
            #[cfg(target_os = "windows")]
            let enabled = {
                use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
                let approved_hkcu = read_startup_approved_map(
                    HKEY_CURRENT_USER,
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
                );
                let approved_hklm = read_startup_approved_map(
                    HKEY_LOCAL_MACHINE,
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
                );
                let key_lower = id.to_ascii_lowercase();
                let approved = approved_hkcu
                    .get(&key_lower)
                    .or_else(|| approved_hklm.get(&key_lower))
                    .copied()
                    .unwrap_or(true);
                enabled_by_ext && approved
            };
            #[cfg(not(target_os = "windows"))]
            let enabled = enabled_by_ext;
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
        let mut retries: u32 = 0;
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
                if grow_reg_enum_buffers(
                    &mut name_buf,
                    &mut data_buf,
                    name_len,
                    data_bytes,
                    &mut retries,
                ) {
                    continue;
                }
                idx = idx.saturating_add(1);
                retries = 0;
                continue;
            }
            retries = 0;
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
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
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
    let mut retries: u32 = 0;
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
            if grow_reg_enum_buffers(
                &mut name_buf,
                &mut data_buf,
                name_len,
                data_bytes,
                &mut retries,
            ) {
                continue;
            }
            idx = idx.saturating_add(1);
            retries = 0;
            continue;
        }
        retries = 0;
        if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);
        if val_type == REG_BINARY
            && let Some(is_enabled) =
                parse_startup_approved_enabled(&data_buf[..data_bytes as usize])
        {
            let name =
                String::from_utf16_lossy(&name_buf[..name_len as usize]).to_ascii_lowercase();
            map.insert(name, is_enabled);
        }
    }

    // SAFETY: `hkey` was opened via `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(hkey);
    }
    map
}

fn is_safe_systemd_unit_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !id.chars().any(|c| c.is_whitespace() || c.is_control())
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
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
                return Err(AnalyzerError::ParseError(format!(
                    "refusing non-regular or symlink XDG autostart file '{}'",
                    path.display()
                )));
            }
            if path.starts_with("/etc/xdg/autostart") {
                let user_dir = default_user_autostart_dir()?;
                set_xdg_autostart_enabled(path, &user_dir, enabled)?;
                return Ok(());
            }
            let content = std::fs::read_to_string(path)?;
            if enabled
                && !desktop_has_exec(&content)
                && let Some(sys_path) = path
                    .file_name()
                    .map(|fname| Path::new("/etc/xdg/autostart").join(fname))
                    .filter(|p| {
                        std::fs::symlink_metadata(p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                    })
            {
                let sys_content = read_bounded_startup_text(&sys_path, 256 * 1024, true)
                    .ok_or_else(|| {
                        AnalyzerError::ParseError(format!(
                            "unable to read bounded system desktop file '{}'",
                            sys_path.display()
                        ))
                    })?;
                let updated = update_xdg_desktop_enabled(&sys_content, true);
                std::fs::write(path, &updated)?;
                return Ok(());
            }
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
            if !is_safe_systemd_unit_id(&entry.id) {
                return Err(AnalyzerError::ParseError(format!(
                    "invalid systemd unit identifier '{}'",
                    entry.id
                )));
            }
            let action = if enabled { "enable" } else { "disable" };
            let output = broomie_platform::run_command_bounded(
                "systemctl",
                &["--user", action, "--", &entry.id],
                &[],
                std::time::Duration::from_secs(5),
                256 * 1024,
            )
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
                let meta = std::fs::symlink_metadata(path)?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(AnalyzerError::ParseError(format!(
                        "refusing symlink or non-regular LaunchAgent plist '{}'",
                        path.display()
                    )));
                }
                let subcmd = if enabled { "load" } else { "unload" };
                let args = [
                    std::ffi::OsStr::new(subcmd),
                    std::ffi::OsStr::new("-w"),
                    path.as_os_str(),
                ];
                let output = broomie_platform::run_command_bounded_os(
                    "launchctl",
                    &args,
                    &[],
                    std::time::Duration::from_secs(5),
                    256 * 1024,
                )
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
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AnalyzerError::ParseError(format!(
                    "refusing symlink or non-regular startup folder entry '{}'",
                    path.display()
                )));
            }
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
                if std::fs::symlink_metadata(&target).is_ok() {
                    return Err(AnalyzerError::ParseError(format!(
                        "target startup entry '{}' already exists",
                        target.display()
                    )));
                }
                std::fs::rename(path, &target)?;
            }
            Ok(())
        }
        StartupBackend::WindowsRunKey => {
            if entry.id.is_empty() || entry.id.contains('\0') {
                return Err(AnalyzerError::ParseError(
                    "invalid Windows Run key entry id".to_string(),
                ));
            }
            set_windows_run_key_enabled(&entry.id, enabled)
        }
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
    let content = read_bounded_startup_text(source_path, 256 * 1024, true).ok_or_else(|| {
        AnalyzerError::ParseError(format!(
            "refusing symlink, oversized, or unreadable XDG autostart file '{}'",
            source_path.display()
        ))
    })?;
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

    if std::fs::symlink_metadata(&target_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(AnalyzerError::ParseError(format!(
            "refusing to write through XDG autostart symlink '{}'",
            target_path.display()
        )));
    }
    std::fs::write(&target_path, updated)?;
    Ok(target_path)
}

/// Updates `Hidden=` (and `X-GNOME-Autostart-enabled=` if present) inside an XDG `.desktop` file.
pub fn update_xdg_desktop_enabled(content: &str, enabled: bool) -> String {
    let hidden_val = if enabled { "false" } else { "true" };
    let gnome_val = if enabled { "true" } else { "false" };

    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let mut in_desktop_entry = false;
    let mut desktop_start_idx: Option<usize> = None;
    let mut desktop_section_end: Option<usize> = None;
    let mut updated_hidden = false;

    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_desktop_entry && desktop_section_end.is_none() {
                desktop_section_end = Some(idx);
            }
            in_desktop_entry = trimmed == "[Desktop Entry]";
            if in_desktop_entry && desktop_start_idx.is_none() {
                desktop_start_idx = Some(idx);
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
        if let Some(start_idx) = desktop_start_idx {
            let mut insert_at = desktop_section_end.unwrap_or(lines.len());
            while insert_at > start_idx + 1 && lines[insert_at - 1].trim().is_empty() {
                insert_at -= 1;
            }
            lines.insert(insert_at, format!("Hidden={hidden_val}"));
        } else {
            lines.insert(0, "[Desktop Entry]".to_string());
            lines.insert(1, format!("Hidden={hidden_val}"));
        }
    }

    let mut out = lines.join("\n");
    if content.ends_with('\n') || !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn desktop_has_exec(content: &str) -> bool {
    let mut in_section = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if in_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "Exec"
            && !v.trim().is_empty()
        {
            return true;
        }
    }
    false
}

/// Decodes a Windows `StartupApproved` `REG_BINARY` value (even first byte = enabled, odd = disabled).
pub fn parse_startup_approved_enabled(bytes: &[u8]) -> Option<bool> {
    bytes.first().map(|&b| b % 2 == 0)
}

/// Encodes a 12-byte Windows `StartupApproved` `REG_BINARY` value for `enabled`.
pub fn startup_approved_binary_value(enabled: bool) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[0] = if enabled { 0x02 } else { 0x03 };
    bytes
}

#[cfg(any(target_os = "windows", test))]
const MAX_REG_ENUM_RETRIES: u32 = 8;
#[cfg(any(target_os = "windows", test))]
const MAX_REG_NAME_CHARS: usize = 32_768;
#[cfg(any(target_os = "windows", test))]
const MAX_REG_DATA_BYTES: usize = 1024 * 1024;

#[cfg(any(target_os = "windows", test))]
fn grow_reg_enum_buffers(
    name_buf: &mut Vec<u16>,
    data_buf: &mut Vec<u8>,
    reported_name_len: u32,
    reported_data_bytes: u32,
    retries: &mut u32,
) -> bool {
    *retries = retries.saturating_add(1);
    if *retries > MAX_REG_ENUM_RETRIES {
        return false;
    }

    let prev_name_len = name_buf.len();
    let prev_data_len = data_buf.len();

    let reported_name = reported_name_len as usize;
    if reported_name >= prev_name_len.saturating_sub(1) && prev_name_len < MAX_REG_NAME_CHARS {
        let next_name_len = reported_name
            .saturating_add(2)
            .max(prev_name_len.saturating_mul(2))
            .min(MAX_REG_NAME_CHARS);
        if next_name_len > prev_name_len {
            name_buf.resize(next_name_len, 0);
        }
    }

    let reported_data = reported_data_bytes as usize;
    if reported_data > prev_data_len && prev_data_len < MAX_REG_DATA_BYTES {
        let next_data_len = reported_data
            .max(prev_data_len.saturating_mul(2))
            .min(MAX_REG_DATA_BYTES);
        if next_data_len > prev_data_len {
            data_buf.resize(next_data_len, 0);
        }
    }

    // If `ERROR_MORE_DATA` did not increase either reported length past current buffer capacity,
    // double both buffers up to their caps so we never spin in an unchanged retry loop.
    if name_buf.len() == prev_name_len && data_buf.len() == prev_data_len {
        if prev_name_len < MAX_REG_NAME_CHARS {
            name_buf.resize(prev_name_len.saturating_mul(2).min(MAX_REG_NAME_CHARS), 0);
        }
        if prev_data_len < MAX_REG_DATA_BYTES {
            data_buf.resize(prev_data_len.saturating_mul(2).min(MAX_REG_DATA_BYTES), 0);
        }
    }

    name_buf.len() > prev_name_len || data_buf.len() > prev_data_len
}

fn set_windows_run_key_enabled(id: &str, enabled: bool) -> Result<(), AnalyzerError> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
            REG_OPTION_NON_VOLATILE, RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW,
            RegSetValueExW,
        };

        let candidates: [(HKEY, &str, &str); 3] = [
            (
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32",
            ),
        ];

        let wide_val_name: Vec<u16> = id.encode_utf16().chain(std::iter::once(0)).collect();
        let mut target: Option<(HKEY, &str)> = None;

        for (root, run_subkey, approved_subkey) in candidates {
            let wide_run: Vec<u16> = run_subkey
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut hkey: HKEY = std::ptr::null_mut();
            // SAFETY: `wide_run` is null-terminated UTF-16 and `hkey` receives the opened handle.
            let open_rc = unsafe { RegOpenKeyExW(root, wide_run.as_ptr(), 0, KEY_READ, &mut hkey) };
            if open_rc != ERROR_SUCCESS || hkey.is_null() {
                continue;
            }
            let mut val_type: u32 = 0;
            let mut size: u32 = 0;
            // SAFETY: `hkey` is open and `wide_val_name` is null-terminated UTF-16.
            let query_rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    wide_val_name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            // SAFETY: `hkey` was opened via `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(hkey);
            }
            if query_rc == ERROR_SUCCESS {
                target = Some((root, approved_subkey));
                break;
            }
        }

        let Some((root, approved_subkey)) = target else {
            return Err(AnalyzerError::ParseError(format!(
                "Windows Run key entry '{id}' was not found"
            )));
        };

        let wide_approved: Vec<u16> = approved_subkey
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut approved_hkey: HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;
        // SAFETY: `wide_approved` is null-terminated UTF-16 and `approved_hkey` receives the key handle.
        let create_rc = unsafe {
            RegCreateKeyExW(
                root,
                wide_approved.as_ptr(),
                0,
                std::ptr::null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut approved_hkey,
                &mut disposition,
            )
        };
        if create_rc != ERROR_SUCCESS || approved_hkey.is_null() {
            let kind = if create_rc == ERROR_ACCESS_DENIED {
                std::io::ErrorKind::PermissionDenied
            } else {
                std::io::ErrorKind::Other
            };
            return Err(std::io::Error::new(
                kind,
                format!("RegCreateKeyExW failed for '{approved_subkey}': error {create_rc}"),
            )
            .into());
        }

        let payload = startup_approved_binary_value(enabled);
        // SAFETY: `approved_hkey` is open with `KEY_SET_VALUE`, `wide_val_name` is null-terminated,
        // and `payload` is a 12-byte `REG_BINARY` buffer.
        let set_rc = unsafe {
            RegSetValueExW(
                approved_hkey,
                wide_val_name.as_ptr(),
                0,
                REG_BINARY,
                payload.as_ptr(),
                payload.len() as u32,
            )
        };
        // SAFETY: `approved_hkey` was opened via `RegCreateKeyExW`.
        unsafe {
            RegCloseKey(approved_hkey);
        }
        if set_rc != ERROR_SUCCESS {
            let kind = if set_rc == ERROR_ACCESS_DENIED {
                std::io::ErrorKind::PermissionDenied
            } else {
                std::io::ErrorKind::Other
            };
            return Err(std::io::Error::new(
                kind,
                format!("RegSetValueExW failed for '{id}': error {set_rc}"),
            )
            .into());
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (id, enabled);
        Err(AnalyzerError::Unsupported(
            "Windows Run key toggling requires Windows".to_string(),
        ))
    }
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

    #[test]
    fn reg_enum_buffer_growth_caps_retries_and_never_loops_infinitely() {
        let mut name_buf = vec![0u16; 4];
        let mut data_buf = vec![0u8; 8];
        let mut retries = 0u32;

        // Even if Windows returns ERROR_MORE_DATA without raising reported sizes, buffers grow.
        assert!(grow_reg_enum_buffers(
            &mut name_buf,
            &mut data_buf,
            0,
            0,
            &mut retries
        ));
        assert!(name_buf.len() > 4);
        assert!(data_buf.len() > 8);

        // Retrying past MAX_REG_ENUM_RETRIES must return false so caller advances index.
        let mut exhausted = false;
        for _ in 0..=MAX_REG_ENUM_RETRIES {
            if !grow_reg_enum_buffers(&mut name_buf, &mut data_buf, 0, 0, &mut retries) {
                exhausted = true;
                break;
            }
        }
        assert!(
            exhausted,
            "ERROR_MORE_DATA retry loop must terminate within MAX_REG_ENUM_RETRIES"
        );
    }

    #[test]
    fn startup_rejects_unsafe_systemd_ids_and_symlink_autostart_targets() {
        assert!(!is_safe_systemd_unit_id("../evil.service"));
        assert!(!is_safe_systemd_unit_id("--now"));
        assert!(!is_safe_systemd_unit_id("bad/unit.service"));
        assert!(is_safe_systemd_unit_id("my-worker@1.service"));

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside.desktop");
        std::fs::write(&outside, "[Desktop Entry]\nExec=ok\n").unwrap();
        #[cfg(unix)]
        {
            let link = tmp.path().join("link.desktop");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(set_xdg_autostart_enabled(&link, tmp.path(), false).is_err());
        }
    }
}
