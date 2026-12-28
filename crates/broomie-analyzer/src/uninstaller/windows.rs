use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    AppSource, InstalledApp, OrphanedAppEntry, RemnantConfidence, RemnantKind, WindowsEntryKind,
    WindowsUninstallEntry, entry_size_bytes, is_real_home,
    orphans::{is_orphaned_data_allowlisted, make_orphan_id},
};

#[cfg(target_os = "windows")]
pub(super) fn collect_windows_uninstall_apps(paths: &StandardPaths, out: &mut Vec<InstalledApp>) {
    // Only enumerate host Windows Registry hives when scanning the real user profile; isolated
    // test/sandbox homes (`BROOMIE_HOME` or `StandardPaths::for_home`) must not leak or walk
    // system-wide `Program Files` install locations.
    if !is_real_home(&paths.home) {
        return;
    }

    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let subkeys = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    for (root, subkey) in subkeys {
        read_windows_uninstall_hive(root, subkey, out);
    }

    collect_windows_uwp_apps(out);
}

#[cfg(target_os = "windows")]
fn collect_windows_uwp_apps(out: &mut Vec<InstalledApp>) {
    let script = "Get-AppxPackage | Where-Object { -not $_.IsFramework } | Select-Object Name,PackageFullName,Version,InstallLocation,IsFramework | ConvertTo-Json -Compress";
    let Ok(output) = broomie_platform::run_command_bounded(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[],
        std::time::Duration::from_secs(6),
        4 * 1024 * 1024,
    ) else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let existing_ids: HashSet<String> = out
        .iter()
        .map(|a| a.identifier.to_ascii_lowercase())
        .collect();
    for app in parse_windows_appx_json(&String::from_utf8_lossy(&output.stdout)) {
        if !existing_ids.contains(&app.identifier.to_ascii_lowercase()) {
            out.push(app);
        }
    }
}

/// Parses PowerShell `Get-AppxPackage | ConvertTo-Json` output (either a JSON array or a single
/// JSON object) into [`InstalledApp`] entries for UWP/MSIX packages.
#[allow(dead_code)] // Re-exported in `uninstaller/mod.rs` and `lib.rs` by Wave 2A.
#[must_use]
pub fn parse_windows_appx_json(raw: &str) -> Vec<InstalledApp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };

    let mut seen = HashSet::new();
    let mut apps = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let is_framework = obj
            .get("IsFramework")
            .or_else(|| obj.get("isFramework"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_framework {
            continue;
        }
        let pkg_full = obj
            .get("PackageFullName")
            .or_else(|| obj.get("packageFullName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let name = obj
            .get("Name")
            .or_else(|| obj.get("name"))
            .or_else(|| obj.get("DisplayName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (Some(raw_name), Some(full_name)) = (name.or(pkg_full), pkg_full.or(name)) else {
            continue;
        };
        if !seen.insert(full_name.to_ascii_lowercase()) {
            continue;
        }
        let version = obj
            .get("Version")
            .or_else(|| obj.get("version"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let install_path = obj
            .get("InstallLocation")
            .or_else(|| obj.get("installLocation"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let identifier = if looks_like_msix_package_name(full_name).is_some() {
            full_name.to_string()
        } else {
            format!("msix:{full_name}")
        };
        apps.push(InstalledApp {
            name: raw_name.to_string(),
            identifier,
            version,
            install_path,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::WindowsUninstall,
            icon_path: None,
        });
    }
    apps
}

#[cfg(not(target_os = "windows"))]
pub(super) fn collect_windows_uninstall_apps(_paths: &StandardPaths, _out: &mut Vec<InstalledApp>) {
}

pub(super) fn windows_remnant_candidates_for(
    paths: &StandardPaths,
    app_filtered: bool,
) -> Vec<(PathBuf, RemnantKind, bool, bool)> {
    let mut candidates = vec![
        (
            paths.home.join("AppData").join("Roaming"),
            RemnantKind::Config,
            false,
            false,
        ),
        (
            paths.home.join("AppData").join("Local"),
            RemnantKind::Cache,
            false,
            false,
        ),
        (
            paths.home.join("AppData").join("LocalLow"),
            RemnantKind::Data,
            false,
            false,
        ),
    ];
    if app_filtered && is_real_home(&paths.home) {
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        if program_data.is_dir() {
            candidates.push((program_data, RemnantKind::Data, false, false));
        }
    }
    candidates
}

pub(super) fn windows_orphan_candidates(
    paths: &StandardPaths,
) -> Vec<(PathBuf, RemnantKind, bool)> {
    let mut candidates = Vec::new();
    if is_real_home(&paths.home) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            candidates.push((PathBuf::from(appdata), RemnantKind::Config, false));
        }
        if let Some(localappdata) = std::env::var_os("LOCALAPPDATA") {
            candidates.push((PathBuf::from(localappdata), RemnantKind::Cache, false));
        }
    }
    candidates.push((
        paths.home.join("AppData").join("Roaming"),
        RemnantKind::Config,
        false,
    ));
    candidates.push((
        paths.home.join("AppData").join("Local"),
        RemnantKind::Cache,
        false,
    ));
    candidates
}

pub(super) fn expand_windows_env_vars_with_lookup<F>(input: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    if !input.contains('%') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open_idx) = rest.find('%') {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find('%') else {
            out.push('%');
            out.push_str(after_open);
            return out;
        };

        let var_name = &after_open[..close_idx];
        let valid_var_name = !var_name.is_empty()
            && var_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '(' | ')'));
        if valid_var_name && let Some(val) = lookup(var_name) {
            out.push_str(&val);
            rest = &after_open[close_idx + 1..];
        } else {
            // Emit only the literal leading '%' and resume scanning at the next byte so a
            // stray literal '%' (e.g. `100% %LOCALAPPDATA%`) does not swallow `%VAR%`.
            out.push('%');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

pub(super) fn expand_windows_env_vars_portable(input: &str) -> String {
    expand_windows_env_vars_with_lookup(input, |var_name| {
        std::env::var(var_name).ok().or_else(|| {
            std::env::vars()
                .find(|(k, _)| k.eq_ignore_ascii_case(var_name))
                .map(|(_, v)| v)
        })
    })
}

#[cfg(target_os = "windows")]
fn expand_windows_env_vars_native(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ExpandEnvironmentStringsW(lpsrc: *const u16, lpdst: *mut u16, nsize: u32) -> u32;
    }

    let wide: Vec<u16> = input.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16; passing `null_mut()` with `nsize = 0` queries the
    // required buffer length in `u16` characters without writing through `lpdst`.
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed > 1024 * 1024 {
        return expand_windows_env_vars_portable(input);
    }

    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` has `needed` writable `u16` elements.
    let written = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return expand_windows_env_vars_portable(input);
    }

    let bounded = (written as usize).min(buf.len());
    let len = buf[..bounded]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(bounded);
    String::from_utf16_lossy(&buf[..len])
}

pub(crate) fn expand_windows_env_vars(input: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        expand_windows_env_vars_native(input)
    }
    #[cfg(not(target_os = "windows"))]
    {
        expand_windows_env_vars_portable(input)
    }
}

fn expand_windows_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let expanded = expand_windows_env_vars(&raw);
    PathBuf::from(expanded)
}

#[cfg(target_os = "windows")]
fn query_windows_registry_string(
    app_key: windows_sys::Win32::System::Registry::HKEY,
    val_name: &str,
) -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ, RegQueryValueExW};

    const MAX_REG_U16_LEN: usize = 1024 * 1024;
    let wide_val: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut data_buf = vec![0u16; 512];

    for _ in 0..5 {
        let mut val_type: u32 = 0;
        let mut byte_len = (data_buf.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: `app_key` is an open registry key handle, `wide_val` is NUL-terminated UTF-16,
        // `val_type` and `byte_len` are valid stack storage, and `data_buf` has `byte_len`
        // writable bytes.
        let rc = unsafe {
            RegQueryValueExW(
                app_key,
                wide_val.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if rc == ERROR_MORE_DATA {
            let needed_u16 = (byte_len as usize)
                .div_ceil(std::mem::size_of::<u16>())
                .max(data_buf.len().saturating_mul(2));
            if needed_u16 > MAX_REG_U16_LEN {
                return None;
            }
            data_buf.resize(needed_u16, 0);
            continue;
        }
        if rc != ERROR_SUCCESS || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
            return None;
        }

        let u16_len = (byte_len as usize) / std::mem::size_of::<u16>();
        let bounded_len = u16_len.min(data_buf.len());
        let trimmed_len = data_buf[..bounded_len]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(bounded_len);
        let decoded = String::from_utf16_lossy(&data_buf[..trimmed_len]);
        let expanded = if val_type == REG_EXPAND_SZ {
            expand_windows_env_vars(&decoded)
        } else {
            decoded
        };
        return if expanded.is_empty() {
            None
        } else {
            Some(expanded)
        };
    }

    None
}

#[cfg(target_os = "windows")]
fn query_windows_registry_dword(
    app_key: windows_sys::Win32::System::Registry::HKEY,
    val_name: &str,
) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_DWORD, RegQueryValueExW};

    let wide_val: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut val_type: u32 = 0;
    let mut value: u32 = 0;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `app_key` is an open registry key handle, `wide_val` is NUL-terminated UTF-16,
    // and `value` has `byte_len == 4` writable bytes.
    let rc = unsafe {
        RegQueryValueExW(
            app_key,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&raw mut value).cast::<u8>(),
            &mut byte_len,
        )
    };
    if rc == ERROR_SUCCESS && val_type == REG_DWORD && byte_len == 4 {
        Some(value)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn parse_windows_install_date(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 8 {
        return None;
    }
    let naive_date = chrono::NaiveDate::parse_from_str(&digits, "%Y%m%d").ok()?;
    let naive_dt = naive_date.and_hms_opt(0, 0, 0)?;
    Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
        naive_dt,
        chrono::Utc,
    ))
}

#[cfg(target_os = "windows")]
fn read_windows_uninstall_hive(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    out: &mut Vec<InstalledApp>,
) {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_READ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    };

    let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hive_handle: HKEY = std::ptr::null_mut();
    // SAFETY: `wide_subkey` is null-terminated UTF-16 and `hive_handle` receives the opened key.
    let status =
        unsafe { RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, KEY_READ, &mut hive_handle) };
    if status != ERROR_SUCCESS || hive_handle.is_null() {
        return;
    }

    let mut idx: u32 = 0;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `hive_handle` is valid and `name_buf`/`name_len` are writable buffers.
        let enum_status = unsafe {
            RegEnumKeyExW(
                hive_handle,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if enum_status != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);

        let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let mut child_buf: Vec<u16> = name_buf[..name_len as usize].to_vec();
        child_buf.push(0);

        let mut app_key: HKEY = std::ptr::null_mut();
        // SAFETY: `hive_handle` is open and `child_buf` is null-terminated UTF-16.
        let open_child =
            unsafe { RegOpenKeyExW(hive_handle, child_buf.as_ptr(), 0, KEY_READ, &mut app_key) };
        if open_child != ERROR_SUCCESS || app_key.is_null() {
            continue;
        }

        let is_system_component =
            query_windows_registry_dword(app_key, "SystemComponent") == Some(1);
        let has_parent_key = query_windows_registry_string(app_key, "ParentKeyName").is_some();
        let is_hotfix_update =
            query_windows_registry_string(app_key, "ReleaseType").is_some_and(|rt| {
                matches!(
                    rt.trim().to_ascii_lowercase().as_str(),
                    "hotfix" | "security update" | "update" | "update rollup" | "service pack"
                )
            });

        if !is_system_component
            && !has_parent_key
            && !is_hotfix_update
            && let Some(display_name) = query_windows_registry_string(app_key, "DisplayName")
        {
            let version = query_windows_registry_string(app_key, "DisplayVersion");
            let install_path =
                query_windows_registry_string(app_key, "InstallLocation").map(PathBuf::from);
            let estimated_size_bytes = query_windows_registry_dword(app_key, "EstimatedSize")
                .filter(|&kb| kb > 0)
                .map(|kb| u64::from(kb).saturating_mul(1024));
            let installed_at = query_windows_registry_string(app_key, "InstallDate")
                .and_then(|raw| parse_windows_install_date(&raw));
            let icon_path = query_windows_registry_string(app_key, "DisplayIcon")
                .as_deref()
                .and_then(parse_windows_display_icon_path);
            out.push(InstalledApp {
                name: display_name,
                identifier: key_name,
                version,
                install_path,
                estimated_size_bytes,
                installed_at,
                source: AppSource::WindowsUninstall,
                icon_path,
            });
        }

        // SAFETY: `app_key` was opened via `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(app_key);
        }
    }

    // SAFETY: `hive_handle` was opened via `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(hive_handle);
    }
}

/// Parses a Windows Uninstall Registry `DisplayIcon` string (e.g.
/// `"C:\Program Files\App\icon.ico",0` or `C:\App\app.exe,-101`) into a clean icon/executable
/// [`PathBuf`], expanding `%ENV%` references, unquoting, stripping trailing `,index` suffixes,
/// and ignoring generic Windows system launchers such as `msiexec.exe`.
pub fn parse_windows_display_icon_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = expand_windows_env_vars(trimmed);
    let expanded = expanded.trim();
    if expanded.is_empty() {
        return None;
    }

    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().map(str::trim).unwrap_or_default()
    } else if let Some((head, tail)) = expanded.rsplit_once(',')
        && tail.trim().parse::<i32>().is_ok()
    {
        head.trim().trim_matches('"')
    } else {
        expanded.trim_matches('"')
    };

    if candidate.is_empty() || is_windows_system_launcher(candidate) {
        return None;
    }

    let lower = candidate.to_ascii_lowercase();
    let has_path_sep =
        candidate.contains('\\') || candidate.contains('/') || candidate.contains(':');
    let has_icon_ext = lower.ends_with(".ico")
        || lower.ends_with(".png")
        || lower.ends_with(".bmp")
        || lower.ends_with(".svg")
        || lower.ends_with(".exe")
        || lower.ends_with(".dll");

    if has_path_sep || has_icon_ext {
        Some(PathBuf::from(candidate))
    } else {
        None
    }
}

fn is_windows_system_launcher(candidate: &str) -> bool {
    // Ignore generic Windows system launchers where the launcher path itself exists system-wide.
    let lower = candidate.to_ascii_lowercase();
    let file_name = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
    matches!(
        file_name,
        "msiexec.exe"
            | "msiexec"
            | "rundll32.exe"
            | "rundll32"
            | "cmd.exe"
            | "cmd"
            | "powershell.exe"
            | "pwsh.exe"
            | "regsvr32.exe"
            | "wscript.exe"
            | "cscript.exe"
    )
}

fn strip_unquoted_cli_flags(s: &str) -> &str {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_whitespace()
            && let Some(&next) = bytes.get(i + 1)
            && (next == b'/'
                || (next == b'-' && bytes.get(i + 2).is_some_and(|b| !b.is_ascii_whitespace())))
        {
            return s[..i].trim_end();
        }
    }
    s
}

pub(super) fn extract_windows_executable_from_command(raw: &str) -> Option<PathBuf> {
    const KNOWN_EXTENSIONS: &[&str] = &[".exe", ".dll", ".sys", ".bat", ".cmd", ".ico"];

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().map(str::trim).unwrap_or_default()
    } else {
        let first_token = trimmed.split_whitespace().next().unwrap_or_default();
        if is_windows_system_launcher(first_token) {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let ext_end = KNOWN_EXTENSIONS
            .iter()
            .filter_map(|ext| {
                let mut search_start = 0usize;
                while let Some(rel) = lower[search_start..].find(ext) {
                    let end = search_start + rel + ext.len();
                    let next_byte = lower.as_bytes().get(end).copied();
                    if matches!(next_byte, None | Some(b',') | Some(b'"'))
                        || next_byte.is_some_and(|b| b.is_ascii_whitespace())
                    {
                        return Some(end);
                    }
                    search_start = end;
                }
                None
            })
            .min();

        if let Some(end) = ext_end {
            trimmed[..end].trim()
        } else {
            let comma_trimmed = trimmed.split(',').next().map(str::trim).unwrap_or_default();
            if comma_trimmed.is_empty() {
                ""
            } else {
                let expanded_comma = expand_windows_env_vars(comma_trimmed);
                if std::fs::symlink_metadata(Path::new(&expanded_comma)).is_ok() {
                    comma_trimmed
                } else {
                    strip_unquoted_cli_flags(comma_trimmed)
                }
            }
        }
    };

    if candidate.is_empty() || is_windows_system_launcher(candidate) {
        return None;
    }

    // Only treat as a filesystem path if it looks like a path (drive letter, UNC, or slash).
    if candidate.contains('\\') || candidate.contains('/') || candidate.contains(':') {
        Some(PathBuf::from(candidate))
    } else {
        None
    }
}

fn infer_windows_entry_kind(registry_key: &str, raw_kind: Option<&str>) -> WindowsEntryKind {
    if let Some(k) = raw_kind {
        let kl = k.trim().to_ascii_lowercase();
        if kl.contains("service") {
            return WindowsEntryKind::Service;
        }
        if kl.contains("task") || kl.contains("sched") {
            return WindowsEntryKind::ScheduledTask;
        }
        if kl.contains("uninstall") || kl.contains("registry") {
            return WindowsEntryKind::UninstallKey;
        }
    }

    let key_lower = registry_key.to_ascii_lowercase();
    if key_lower.contains("\\services\\") || key_lower.starts_with("service:") {
        WindowsEntryKind::Service
    } else if key_lower.starts_with("task:")
        || key_lower.contains("\\taskcache\\")
        || key_lower.contains("scheduledtask")
        || key_lower.contains("scheduled task")
    {
        WindowsEntryKind::ScheduledTask
    } else {
        WindowsEntryKind::UninstallKey
    }
}

fn non_empty_opt(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty() && *v != "-")
        .map(str::to_string)
}

/// Parses TSV output representing Windows Uninstall registry keys, Services, or Scheduled Tasks
/// into [`WindowsUninstallEntry`] structs.
///
/// Supports both headered TSV (matching column names like `Key`, `DisplayName`, `InstallLocation`,
/// `ExecutablePath`, `UninstallString`, `Kind`) and headerless 2–6 column TSV rows.
pub fn parse_windows_uninstall_entries(tsv: &str) -> Vec<WindowsUninstallEntry> {
    let mut entries = Vec::new();
    let mut header_cols: Option<Vec<String>> = None;

    for raw_line in tsv.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }

        let cols: Vec<&str> = line.split('\t').collect();
        if header_cols.is_none() && entries.is_empty() {
            let lower_cols: Vec<String> =
                cols.iter().map(|c| c.trim().to_ascii_lowercase()).collect();
            let looks_like_header = lower_cols.iter().any(|c| {
                matches!(
                    c.as_str(),
                    "displayname"
                        | "display_name"
                        | "registrykey"
                        | "registry_key"
                        | "installlocation"
                        | "install_location"
                        | "executablepath"
                        | "executable_path"
                        | "uninstallstring"
                        | "uninstall_string"
                        | "imagepath"
                )
            });
            if looks_like_header {
                header_cols = Some(lower_cols);
                continue;
            }
        }

        let (registry_key, display_name, install_location, executable_path, uninstall_string, kind) =
            if let Some(ref headers) = header_cols {
                let get_col = |names: &[&str]| -> Option<String> {
                    for (idx, h) in headers.iter().enumerate() {
                        if names.contains(&h.as_str()) {
                            return non_empty_opt(cols.get(idx).copied());
                        }
                    }
                    None
                };

                let key = get_col(&["registrykey", "registry_key", "key", "id", "task"])
                    .unwrap_or_default();
                let name = get_col(&["displayname", "display_name", "name"])
                    .unwrap_or_else(|| key.clone());
                if name.is_empty() {
                    continue;
                }
                let key = if key.is_empty() { name.clone() } else { key };
                let install_loc = get_col(&["installlocation", "install_location", "installdir"])
                    .map(PathBuf::from);
                let uninstall_str =
                    get_col(&["uninstallstring", "uninstall_string", "command", "action"]);
                let raw_exe = get_col(&[
                    "executablepath",
                    "executable_path",
                    "exepath",
                    "imagepath",
                    "displayicon",
                    "path",
                ]);
                let exe_path = raw_exe
                    .as_deref()
                    .and_then(extract_windows_executable_from_command)
                    .or_else(|| {
                        uninstall_str
                            .as_deref()
                            .and_then(extract_windows_executable_from_command)
                    });
                let raw_kind = get_col(&["kind", "type", "entrykind"]);
                let kind = infer_windows_entry_kind(&key, raw_kind.as_deref());
                (key, name, install_loc, exe_path, uninstall_str, kind)
            } else {
                match cols.len() {
                    0 | 1 => continue,
                    2 => {
                        let name = cols[0].trim();
                        if name.is_empty() {
                            continue;
                        }
                        let raw_cmd = non_empty_opt(Some(cols[1]));
                        let exe = raw_cmd
                            .as_deref()
                            .and_then(extract_windows_executable_from_command);
                        let kind = infer_windows_entry_kind(name, None);
                        (name.to_string(), name.to_string(), None, exe, raw_cmd, kind)
                    }
                    3 => {
                        let c0 = cols[0].trim();
                        let c1 = cols[1].trim();
                        let c2 = non_empty_opt(Some(cols[2]));
                        let c0_is_key = c0.to_ascii_uppercase().starts_with("HK")
                            || c0.contains('\\')
                            || c0.to_ascii_lowercase().starts_with("service:")
                            || c0.to_ascii_lowercase().starts_with("task:");
                        if c0_is_key {
                            let name = if c1.is_empty() { c0 } else { c1 };
                            let exe = c2
                                .as_deref()
                                .and_then(extract_windows_executable_from_command);
                            let kind = infer_windows_entry_kind(c0, None);
                            (c0.to_string(), name.to_string(), None, exe, c2, kind)
                        } else {
                            if c0.is_empty() {
                                continue;
                            }
                            let install_loc = non_empty_opt(Some(c1)).map(PathBuf::from);
                            let exe = c2
                                .as_deref()
                                .and_then(extract_windows_executable_from_command);
                            let kind = infer_windows_entry_kind(c0, None);
                            (c0.to_string(), c0.to_string(), install_loc, exe, c2, kind)
                        }
                    }
                    4 => {
                        let key = cols[0].trim();
                        let name = non_empty_opt(Some(cols[1])).unwrap_or_else(|| key.to_string());
                        if name.is_empty() {
                            continue;
                        }
                        let install_loc = non_empty_opt(Some(cols[2])).map(PathBuf::from);
                        let raw_cmd = non_empty_opt(Some(cols[3]));
                        let exe = raw_cmd
                            .as_deref()
                            .and_then(extract_windows_executable_from_command);
                        let kind = infer_windows_entry_kind(key, None);
                        (key.to_string(), name, install_loc, exe, raw_cmd, kind)
                    }
                    _ => {
                        let key = cols[0].trim();
                        let name = non_empty_opt(Some(cols[1])).unwrap_or_else(|| key.to_string());
                        if name.is_empty() {
                            continue;
                        }
                        let install_loc = non_empty_opt(Some(cols[2])).map(PathBuf::from);
                        let raw_exe = non_empty_opt(Some(cols[3]));
                        let uninstall_str = non_empty_opt(cols.get(4).copied());
                        let exe = raw_exe
                            .as_deref()
                            .and_then(extract_windows_executable_from_command)
                            .or_else(|| {
                                uninstall_str
                                    .as_deref()
                                    .and_then(extract_windows_executable_from_command)
                            });
                        let raw_kind = non_empty_opt(cols.get(5).copied());
                        let kind = infer_windows_entry_kind(key, raw_kind.as_deref());
                        (key.to_string(), name, install_loc, exe, uninstall_str, kind)
                    }
                }
            };

        entries.push(WindowsUninstallEntry {
            registry_key,
            display_name,
            install_location,
            executable_path,
            uninstall_string,
            kind,
        });
    }

    entries
}

fn is_protected_windows_path(path: &Path) -> bool {
    let expanded = expand_windows_env_vars(&path.to_string_lossy());
    let norm = expanded.trim().replace('/', "\\").to_ascii_lowercase();
    let trimmed = norm
        .strip_prefix(r"\??\")
        .or_else(|| norm.strip_prefix(r"\\?\"))
        .unwrap_or(&norm);

    let has_drive_windows_prefix = trimmed.len() >= 10
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && (trimmed[2..] == *"\\windows" || trimmed[2..].starts_with("\\windows\\"));

    trimmed.contains("\\windows\\system32")
        || trimmed.contains("\\windows\\syswow64")
        || trimmed.contains("\\windows\\winsxs")
        || trimmed == "c:\\windows"
        || trimmed.starts_with("c:\\windows\\")
        || has_drive_windows_prefix
        || trimmed == "%systemroot%"
        || trimmed.starts_with("%systemroot%\\")
        || trimmed == "%windir%"
        || trimmed.starts_with("%windir%\\")
        || trimmed == "\\systemroot"
        || trimmed.starts_with("\\systemroot\\")
        || trimmed == "system32"
        || trimmed.starts_with("system32\\")
        || trimmed == "syswow64"
        || trimmed.starts_with("syswow64\\")
        || trimmed == "winsxs"
        || trimmed.starts_with("winsxs\\")
}

fn has_unexpanded_windows_env_var(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let mut rest = raw.as_ref();
    while let Some(open_idx) = rest.find('%') {
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find('%') else {
            break;
        };
        let var = &after_open[..close_idx];
        if !var.is_empty()
            && var.len() <= 64
            && var
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '(' | ')'))
        {
            return true;
        }
        rest = after_open;
    }
    false
}

/// Inspects parsed Windows Uninstall keys, Services, and Scheduled Tasks and returns entries
/// whose target executable (or install location) no longer exists on disk.
///
/// - `High` (`selected_by_default = true`): target executable is missing on disk and no install
///   directory exists on disk.
/// - `Medium` (`selected_by_default = false`): target executable is missing while the install
///   directory still exists (partial uninstall), or only `install_location` is missing.
pub fn find_orphaned_windows_entries(entries: &[WindowsUninstallEntry]) -> Vec<OrphanedAppEntry> {
    let mut orphaned = Vec::new();

    for entry in entries {
        if is_orphaned_data_allowlisted(&entry.display_name)
            || is_orphaned_data_allowlisted(&entry.registry_key)
        {
            continue;
        }

        let resolved_exe = entry
            .executable_path
            .clone()
            .or_else(|| {
                entry
                    .uninstall_string
                    .as_deref()
                    .and_then(extract_windows_executable_from_command)
            })
            .map(|p| expand_windows_path(&p));
        let install_location = entry.install_location.as_deref().map(expand_windows_path);

        if resolved_exe
            .as_deref()
            .is_some_and(|p| has_unexpanded_windows_env_var(p) || is_protected_windows_path(p))
            || install_location
                .as_deref()
                .is_some_and(|p| has_unexpanded_windows_env_var(p) || is_protected_windows_path(p))
        {
            continue;
        }

        let path_present = |p: &Path| {
            std::fs::symlink_metadata(p)
                .is_ok_and(|meta| !meta.file_type().is_symlink() || p.exists())
        };
        let exe_exists = resolved_exe.as_deref().map(path_present);
        // If the executable exists on disk, the app/service/task is still present.
        if exe_exists == Some(true) {
            continue;
        }

        let install_loc_exists = install_location.as_deref().map(path_present);
        let exe_missing = exe_exists == Some(false);
        let install_exists = install_loc_exists == Some(true);
        let install_missing = install_loc_exists == Some(false);

        // If no executable was resolved and install_location exists (or is absent), skip.
        if resolved_exe.is_none() && !install_missing {
            continue;
        }

        let (confidence, reason) = match (exe_missing, install_exists, install_missing) {
            (true, false, _) => (
                RemnantConfidence::High,
                match entry.kind {
                    WindowsEntryKind::UninstallKey => {
                        "Uninstall registry entry points to a missing executable and no install directory remains"
                    }
                    WindowsEntryKind::Service => {
                        "Windows Service ImagePath points to a missing executable on disk"
                    }
                    WindowsEntryKind::ScheduledTask => {
                        "Windows Scheduled Task action points to a missing executable on disk"
                    }
                }
                .to_string(),
            ),
            (true, true, _) => (
                RemnantConfidence::Medium,
                "Target executable is missing on disk, but install directory still exists"
                    .to_string(),
            ),
            (false, false, true) => (
                RemnantConfidence::Medium,
                "Windows Uninstall entry install location no longer exists on disk".to_string(),
            ),
            _ => continue,
        };

        let remnant_kind = match entry.kind {
            WindowsEntryKind::UninstallKey => RemnantKind::Config,
            WindowsEntryKind::Service | WindowsEntryKind::ScheduledTask => RemnantKind::LaunchAgent,
        };

        let target_path = resolved_exe
            .or_else(|| install_location.clone())
            .unwrap_or_else(|| PathBuf::from(&entry.registry_key));

        let size_bytes = if install_exists {
            install_location
                .as_deref()
                .map(entry_size_bytes)
                .unwrap_or(0)
        } else {
            0
        };

        let id = make_orphan_id(
            remnant_kind,
            &format!("{}:{}", entry.registry_key, target_path.to_string_lossy()),
        );

        orphaned.push(OrphanedAppEntry {
            id,
            app_guess: entry.display_name.clone(),
            path: target_path,
            size_bytes,
            kind: remnant_kind,
            confidence,
            reason,
            selected_by_default: matches!(
                confidence,
                RemnantConfidence::Definite | RemnantConfidence::High
            ),
        });
    }

    orphaned.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    orphaned
}

/// Plan for running a Windows application's native uninstaller silently (or removing a UWP/MSIX
/// package via PowerShell), optionally paired with a registry backup key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilentUninstallPlan {
    /// Executable or shell launcher to invoke (e.g. `msiexec.exe`, `powershell.exe`, `unins000.exe`).
    pub program: String,
    /// Arguments to pass to `program` for silent/unattended uninstall.
    pub args: Vec<String>,
    /// Detected installer framework (`"MSI"`, `"Inno Setup"`, `"NSIS"`, `"InstallShield"`,
    /// `"WiX/Burn"`, `"UWP/MSIX"`, or `"QuietUninstall"`).
    pub framework: String,
    /// `true` when the package is UWP/MSIX and removed via `Remove-AppxPackage`.
    pub is_uwp_msix: bool,
    /// Registry uninstall key suitable for pre-removal backup via [`build_windows_reg_backup_command`].
    pub reg_backup_key: Option<String>,
}

fn is_valid_reg_hive_prefix(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "HKLM\\",
        "HKCU\\",
        "HKCR\\",
        "HKU\\",
        "HKCC\\",
        "HKEY_LOCAL_MACHINE\\",
        "HKEY_CURRENT_USER\\",
        "HKEY_CLASSES_ROOT\\",
        "HKEY_USERS\\",
        "HKEY_CURRENT_CONFIG\\",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix) && key.len() > prefix.len())
}

/// Builds a safe `reg.exe export <key> <out_file> /y` command tuple for backing up a Windows
/// Uninstall registry key prior to uninstallation.
///
/// Returns `None` if `reg_key` does not start with a recognized registry hive prefix or contains
/// control/shell metacharacters, or if `out_file` is empty/invalid.
#[must_use]
pub fn build_windows_reg_backup_command(
    reg_key: &str,
    out_file: &Path,
) -> Option<(String, Vec<String>)> {
    let key = reg_key.trim();
    if key.is_empty()
        || !is_valid_reg_hive_prefix(key)
        || key
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n' | '"' | '&' | '|' | ';' | '<' | '>'))
    {
        return None;
    }
    let out_str = out_file.to_string_lossy();
    let out_trimmed = out_str.trim();
    if out_trimmed.is_empty()
        || out_trimmed
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n' | '"'))
    {
        return None;
    }
    Some((
        "reg.exe".to_string(),
        vec![
            "export".to_string(),
            key.to_string(),
            out_trimmed.to_string(),
            "/y".to_string(),
        ],
    ))
}

/// Inspects parsed Windows Uninstall keys, Services, and Scheduled Tasks with optional
/// [`InstallDiffReport`] traces and curated [`AppBlueprintCatalog`] matching to emit
/// [`RemnantConfidence::Definite`] when zero active references exist.
pub fn find_orphaned_windows_entries_with_traces(
    entries: &[WindowsUninstallEntry],
    home: Option<&Path>,
    install_traces: &[crate::install_trace::InstallDiffReport],
    catalog: Option<&super::blueprints::AppBlueprintCatalog>,
) -> Vec<OrphanedAppEntry> {
    let mut orphaned = find_orphaned_windows_entries(entries);
    if install_traces.is_empty() && catalog.is_none() {
        return orphaned;
    }

    let entry_by_name: std::collections::HashMap<&str, &WindowsUninstallEntry> = entries
        .iter()
        .map(|e| (e.display_name.as_str(), e))
        .collect();

    let mut seen_trace_paths: HashSet<&Path> = HashSet::new();
    let valid_trace_paths: Vec<&Path> = install_traces
        .iter()
        .flat_map(|trace| trace.added_paths.iter().map(|added| added.path.as_path()))
        .filter(|p| {
            seen_trace_paths.insert(p)
                && std::fs::symlink_metadata(p).is_ok_and(|m| {
                    !m.file_type().is_symlink()
                        && !crate::disk_tree::is_windows_reparse_point_metadata(&m)
                })
        })
        .collect();

    for orphan in &mut orphaned {
        let mut tokens = vec![orphan.app_guess.clone()];
        if let Some(raw_entry) = entry_by_name.get(orphan.app_guess.as_str()) {
            tokens.push(raw_entry.registry_key.clone());
            if let Some(guid) = extract_msi_guid(&raw_entry.registry_key) {
                tokens.push(guid);
            }
        }
        let has_active_refs =
            home.is_some_and(|h| !super::scan_config_references(h, &tokens).is_empty());
        if has_active_refs {
            continue;
        }

        let trace_backed = valid_trace_paths
            .iter()
            .any(|added| broomie_platform::path_starts_with(&orphan.path, added));
        if trace_backed {
            orphan.confidence = RemnantConfidence::Definite;
            orphan.selected_by_default = true;
            orphan.reason = format!(
                "{} (verified via Install-Trace diff with zero active references)",
                orphan.reason
            );
            continue;
        }

        if let Some(cat) = catalog {
            let matched_bp = entry_by_name
                .get(orphan.app_guess.as_str())
                .and_then(|raw| cat.match_exact_bundle_id_or_guid(&raw.registry_key))
                .or_else(|| cat.match_exact_bundle_id_or_guid(&orphan.app_guess));
            if let Some(bp) = matched_bp {
                orphan.confidence = RemnantConfidence::Definite;
                orphan.selected_by_default = true;
                orphan.reason = format!(
                    "{} (verified via curated blueprint '{}' exact ID/GUID match with zero active references)",
                    orphan.reason, bp.name
                );
            }
        }
    }

    orphaned.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    orphaned
}

pub(super) fn extract_msi_guid(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'{' {
            // Standard GUID length including braces is 38: `{8-4-4-4-12}`
            if let Some(end_rel) = input[idx..].find('}') {
                let candidate = &input[idx..=idx + end_rel];
                let inner = &candidate[1..candidate.len() - 1];
                let parts: Vec<&str> = inner.split('-').collect();
                if parts.len() == 5
                    && parts[0].len() == 8
                    && parts[1].len() == 4
                    && parts[2].len() == 4
                    && parts[3].len() == 4
                    && parts[4].len() == 12
                    && parts
                        .iter()
                        .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    return Some(candidate.to_ascii_uppercase());
                }
            }
        }
    }
    None
}

fn looks_like_msix_package_name(identifier: &str) -> Option<String> {
    let stripped = identifier
        .trim()
        .strip_prefix("msix:")
        .or_else(|| identifier.trim().strip_prefix("uwp:"))
        .unwrap_or(identifier.trim());
    if stripped.is_empty() {
        return None;
    }
    let is_safe_chars = stripped
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if !is_safe_chars {
        return None;
    }
    // MSIX PackageFullName has `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId13>` (double `__`
    // before the 13-char Crockford base32 publisher hash).
    if let Some((_, pub_id)) = stripped.rsplit_once("__")
        && pub_id.len() == 13
        && pub_id.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some(stripped.to_string());
    }
    if identifier.trim().starts_with("msix:") || identifier.trim().starts_with("uwp:") {
        return Some(stripped.to_string());
    }
    None
}

fn split_windows_command_line(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in raw.trim().chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn extract_program_and_rest(cmd: &str) -> Option<(String, Vec<String>)> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('"') {
        let tokens = split_windows_command_line(trimmed);
        let mut iter = tokens.into_iter();
        let prog = iter.next()?;
        return Some((prog, iter.collect()));
    }
    if let Some(exe) = extract_windows_executable_from_command(trimmed) {
        let exe_str = exe.to_string_lossy().into_owned();
        if trimmed.len() >= exe_str.len() && trimmed[..exe_str.len()].eq_ignore_ascii_case(&exe_str)
        {
            let rest = split_windows_command_line(&trimmed[exe_str.len()..]);
            return Some((exe_str, rest));
        }
    }
    let tokens = split_windows_command_line(trimmed);
    let mut iter = tokens.into_iter();
    let prog = iter.next()?;
    Some((prog, iter.collect()))
}

fn join_windows_subpath(base: &Path, child: &str) -> String {
    let base_str = base.to_string_lossy();
    let sep = if base_str.contains('\\') { '\\' } else { '/' };
    let trimmed = base_str.trim_end_matches(['\\', '/']);
    format!("{trimmed}{sep}{child}")
}

/// Parses Windows uninstall strings, registry metadata, and install paths into a
/// [`SilentUninstallPlan`], detecting MSI (`msiexec`), Inno Setup, NSIS, InstallShield,
/// WiX/Burn, and UWP/MSIX packages.
#[must_use]
pub fn parse_windows_silent_uninstall_plan(
    identifier: &str,
    uninstall_string: Option<&str>,
    quiet_uninstall_string: Option<&str>,
    registry_key: Option<&str>,
    install_path: Option<&Path>,
) -> Option<SilentUninstallPlan> {
    let reg_backup = registry_key
        .map(str::trim)
        .filter(|k| is_valid_reg_hive_prefix(k))
        .map(str::to_string);
    let expanded_install_path = install_path.map(expand_windows_path);
    let install_path = expanded_install_path.as_deref();

    // 1. UWP / MSIX package detection
    if let Some(pkg) = looks_like_msix_package_name(identifier) {
        return Some(SilentUninstallPlan {
            program: "powershell.exe".to_string(),
            args: vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                format!("Remove-AppxPackage -Package '{pkg}'"),
            ],
            framework: "UWP/MSIX".to_string(),
            is_uwp_msix: true,
            reg_backup_key: None,
        });
    }
    if let Some(inst) = install_path {
        let inst_lower = inst.to_string_lossy().to_ascii_lowercase();
        if inst_lower.contains("\\windowsapps\\") || inst_lower.contains("/windowsapps/") {
            let pkg = inst
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| {
                    !s.is_empty()
                        && s.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')
                        })
                })
                .map(str::to_string)?;
            return Some(SilentUninstallPlan {
                program: "powershell.exe".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-Command".to_string(),
                    format!("Remove-AppxPackage -Package '{pkg}'"),
                ],
                framework: "UWP/MSIX".to_string(),
                is_uwp_msix: true,
                reg_backup_key: None,
            });
        }
    }

    // 2. Prefer explicit QuietUninstallString when provided (after expanding %ENV% tokens)
    let expanded_quiet = quiet_uninstall_string
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_windows_env_vars);
    if let Some(ref quiet_cmd) = expanded_quiet
        && let Some((program, args)) = extract_program_and_rest(quiet_cmd)
    {
        let lower = quiet_cmd.to_ascii_lowercase();
        if lower.contains("msiexec")
            && let Some(guid) = extract_msi_guid(quiet_cmd).or_else(|| extract_msi_guid(identifier))
        {
            let mut msi_args = vec![
                format!("/X{guid}"),
                "/qn".to_string(),
                "/norestart".to_string(),
            ];
            for arg in args {
                let al = arg.to_ascii_lowercase();
                if al.starts_with("/x")
                    || al.starts_with("/i")
                    || al.starts_with("/q")
                    || al == "/passive"
                    || al == "/norestart"
                {
                    continue;
                }
                msi_args.push(arg);
            }
            return Some(SilentUninstallPlan {
                program: "msiexec.exe".to_string(),
                args: msi_args,
                framework: "MSI".to_string(),
                is_uwp_msix: false,
                reg_backup_key: reg_backup,
            });
        }
        let framework = if lower.contains("/verysilent") || lower.contains("unins") {
            "Inno Setup"
        } else if lower.contains("/uninstall") && lower.contains("/quiet") {
            "WiX/Burn"
        } else if lower.contains("/s") && args.iter().any(|a| a == "/S") {
            "NSIS"
        } else if lower.contains("/s") {
            "InstallShield"
        } else {
            "QuietUninstall"
        };
        return Some(SilentUninstallPlan {
            program,
            args,
            framework: framework.to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    let expanded_uninst = uninstall_string
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_windows_env_vars);
    let uninst = expanded_uninst.as_deref();
    let uninst_lower = uninst.unwrap_or_default().to_ascii_lowercase();

    // 3. MSI (`msiexec` or GUID) preserving custom properties/transforms (e.g. TRANSFORMS=...)
    if uninst_lower.contains("msiexec")
        || extract_msi_guid(uninst.unwrap_or_default()).is_some()
        || extract_msi_guid(identifier).is_some()
    {
        let guid = extract_msi_guid(uninst.unwrap_or_default())
            .or_else(|| extract_msi_guid(identifier))?;
        let mut msi_args = vec![
            format!("/X{guid}"),
            "/qn".to_string(),
            "/norestart".to_string(),
        ];
        if let Some((_, orig_args)) = uninst.and_then(extract_program_and_rest) {
            for arg in orig_args {
                if arg.contains('=') && !arg.starts_with(['/', '-']) {
                    msi_args.push(arg);
                }
            }
        }
        return Some(SilentUninstallPlan {
            program: "msiexec.exe".to_string(),
            args: msi_args,
            framework: "MSI".to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    // 4. Inno Setup (`unins000.exe` or `*_is1` key or `/VERYSILENT`), preserving non-conflicting args
    if uninst_lower.contains("unins0")
        || uninst_lower.contains("/verysilent")
        || identifier.to_ascii_lowercase().ends_with("_is1")
    {
        let (program, orig_args) = uninst.and_then(extract_program_and_rest).or_else(|| {
            install_path.map(|p| (join_windows_subpath(p, "unins000.exe"), Vec::new()))
        })?;
        let mut args: Vec<String> = orig_args
            .into_iter()
            .filter(|a| {
                !matches!(
                    a.to_ascii_lowercase().as_str(),
                    "/silent" | "/verysilent" | "/suppressmsgboxes" | "/norestart"
                )
            })
            .collect();
        args.extend([
            "/VERYSILENT".to_string(),
            "/SUPPRESSMSGBOXES".to_string(),
            "/NORESTART".to_string(),
        ]);
        return Some(SilentUninstallPlan {
            program,
            args,
            framework: "Inno Setup".to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    // 5. WiX / Burn (`\Package Cache\`, `/uninstall`, or `wix`), avoiding substring `"burn"` false positives
    if uninst_lower.contains("\\package cache\\")
        || uninst_lower.contains("/package cache/")
        || uninst_lower.contains("/uninstall")
        || uninst_lower.contains("\\wix")
    {
        let (program, orig_args) = uninst.and_then(extract_program_and_rest)?;
        let mut args: Vec<String> = orig_args
            .into_iter()
            .filter(|a| {
                !matches!(
                    a.to_ascii_lowercase().as_str(),
                    "/uninstall" | "/quiet" | "/passive" | "/norestart"
                )
            })
            .collect();
        args.extend([
            "/uninstall".to_string(),
            "/quiet".to_string(),
            "/norestart".to_string(),
        ]);
        return Some(SilentUninstallPlan {
            program,
            args,
            framework: "WiX/Burn".to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    // 6. InstallShield (`InstallShield`, `IDriver.exe`, `ISUninst`, `setup.exe` with `-uninst`/`/s`)
    if uninst_lower.contains("installshield")
        || uninst_lower.contains("isuninst")
        || uninst_lower.contains("idriver.exe")
        || (uninst_lower.contains("setup.exe")
            && (uninst_lower.contains("-uninst")
                || uninst_lower.contains("/x")
                || uninst_lower.contains("/s")))
    {
        let (program, orig_args) = uninst.and_then(extract_program_and_rest)?;
        let mut args: Vec<String> = orig_args
            .into_iter()
            .filter(|a| !a.eq_ignore_ascii_case("/s"))
            .collect();
        args.push("/s".to_string());
        return Some(SilentUninstallPlan {
            program,
            args,
            framework: "InstallShield".to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    // 7. NSIS (`Uninstall.exe`, `uninst.exe`, `/S`, or `nsis`), preserving original args like `_?=...`
    if uninst_lower.contains("uninstall.exe")
        || uninst_lower.contains("uninst.exe")
        || uninst_lower.contains("nsis")
        || uninst.is_some_and(|s| s.split_whitespace().any(|t| t == "/S"))
    {
        let (program, orig_args) = uninst.and_then(extract_program_and_rest)?;
        let mut args: Vec<String> = orig_args
            .into_iter()
            .filter(|a| !a.eq_ignore_ascii_case("/s"))
            .collect();
        args.push("/S".to_string());
        return Some(SilentUninstallPlan {
            program,
            args,
            framework: "NSIS".to_string(),
            is_uwp_msix: false,
            reg_backup_key: reg_backup,
        });
    }

    if let Some(inst) = install_path {
        if inst.join("unins000.exe").is_file() {
            return Some(SilentUninstallPlan {
                program: join_windows_subpath(inst, "unins000.exe"),
                args: vec![
                    "/VERYSILENT".to_string(),
                    "/SUPPRESSMSGBOXES".to_string(),
                    "/NORESTART".to_string(),
                ],
                framework: "Inno Setup".to_string(),
                is_uwp_msix: false,
                reg_backup_key: reg_backup,
            });
        }
        if inst.join("Uninstall.exe").is_file() {
            return Some(SilentUninstallPlan {
                program: join_windows_subpath(inst, "Uninstall.exe"),
                args: vec!["/S".to_string()],
                framework: "NSIS".to_string(),
                is_uwp_msix: false,
                reg_backup_key: reg_backup,
            });
        }
    }

    None
}

#[cfg(target_os = "windows")]
fn query_windows_uninstall_strings_for_id(
    identifier: &str,
) -> Option<(String, Option<String>, Option<String>)> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };

    let trimmed_id = identifier.trim();
    if trimmed_id.is_empty() || trimmed_id.contains(['\\', '/', '\0']) || trimmed_id.contains("..")
    {
        return None;
    }

    let hives = [
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    for (root, hive_prefix, base_subkey) in hives {
        let full_subkey = format!("{base_subkey}\\{trimmed_id}");
        let wide: Vec<u16> = full_subkey
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut app_key: HKEY = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `app_key` receives the opened handle.
        let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut app_key) };
        if rc != ERROR_SUCCESS || app_key.is_null() {
            continue;
        }
        let uninst = query_windows_registry_string(app_key, "UninstallString");
        let quiet = query_windows_registry_string(app_key, "QuietUninstallString");
        // SAFETY: `app_key` was opened via `RegOpenKeyExW`.
        unsafe {
            RegCloseKey(app_key);
        }
        if uninst.is_some() || quiet.is_some() {
            return Some((format!("{hive_prefix}\\{full_subkey}"), uninst, quiet));
        }
    }
    None
}

/// Infers a [`SilentUninstallPlan`] for an [`InstalledApp`] on Windows (supporting `msiexec`,
/// Inno Setup, NSIS, InstallShield, WiX/Burn, and UWP/MSIX packages).
#[must_use]
pub fn infer_windows_silent_uninstall_plan(app: &InstalledApp) -> Option<SilentUninstallPlan> {
    #[cfg(target_os = "windows")]
    if app.source == AppSource::WindowsUninstall
        && let Some((reg_key, uninst, quiet)) =
            query_windows_uninstall_strings_for_id(&app.identifier)
    {
        return parse_windows_silent_uninstall_plan(
            &app.identifier,
            uninst.as_deref(),
            quiet.as_deref(),
            Some(&reg_key),
            app.install_path.as_deref(),
        );
    }

    let default_reg_key = if is_valid_reg_hive_prefix(&app.identifier) {
        Some(app.identifier.clone())
    } else if matches!(app.source, super::AppSource::WindowsUninstall)
        && !app.identifier.trim().is_empty()
        && looks_like_msix_package_name(&app.identifier).is_none()
    {
        Some(format!(
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
            app.identifier.trim()
        ))
    } else {
        None
    };

    parse_windows_silent_uninstall_plan(
        &app.identifier,
        None,
        None,
        default_reg_key.as_deref(),
        app.install_path.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_appx_json_array_and_single_object_and_builds_remove_plan() {
        let json = r#"[
            {"Name":"Microsoft.WindowsTerminal","PackageFullName":"Microsoft.WindowsTerminal_1.21.2911.0_x64__8wekyb3d8bbwe","Version":"1.21.2911.0","InstallLocation":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.21.2911.0_x64__8wekyb3d8bbwe","IsFramework":false},
            {"Name":"Microsoft.VCLibs.140.00","PackageFullName":"Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe","Version":"14.0.33519.0","IsFramework":true}
        ]"#;
        let apps = parse_windows_appx_json(json);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "Microsoft.WindowsTerminal");
        let plan = infer_windows_silent_uninstall_plan(&apps[0]).expect("UWP silent plan");
        assert!(plan.is_uwp_msix);
        assert_eq!(plan.framework, "UWP/MSIX");
        assert_eq!(plan.program, "powershell.exe");
        assert!(plan.args.iter().any(|a| a.contains(
            "Remove-AppxPackage -Package 'Microsoft.WindowsTerminal_1.21.2911.0_x64__8wekyb3d8bbwe'"
        )));

        let single = r#"{"Name":"Contoso.App","PackageFullName":"Contoso.App_1.0.0.0_x64__abcdef1234567","Version":"1.0.0.0","InstallLocation":"C:\\Program Files\\WindowsApps\\Contoso.App_1.0.0.0_x64__abcdef1234567"}"#;
        let single_apps = parse_windows_appx_json(single);
        assert_eq!(single_apps.len(), 1);
        assert_eq!(single_apps[0].name, "Contoso.App");
    }
}
