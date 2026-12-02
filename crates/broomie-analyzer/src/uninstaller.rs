use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use broomie_platform::{OsKind, PackageManager, PlatformProfile, StandardPaths};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};

use crate::error::AnalyzerError;

/// Package or bundle source of an installed application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AppSource {
    /// Arch Linux `pacman`.
    Pacman,
    /// Debian/Ubuntu `dpkg`/`apt`.
    Apt,
    /// Fedora/RHEL `dnf`/`rpm`.
    Dnf,
    /// Flatpak application.
    Flatpak,
    /// Homebrew formula or cask.
    Brew,
    /// macOS `.app` bundle.
    MacAppBundle,
    /// Windows Registry Uninstall entry.
    WindowsUninstall,
    /// `.desktop` entry or other source.
    Other,
}

/// Metadata describing an installed application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    /// Human-readable application name.
    pub name: String,
    /// Package name, bundle identifier, or desktop ID.
    pub identifier: String,
    /// Installed version string if known.
    pub version: Option<String>,
    /// Primary installation location if known.
    pub install_path: Option<PathBuf>,
    /// Estimated footprint in bytes if known.
    pub estimated_size_bytes: Option<u64>,
    /// Package/bundle source.
    pub source: AppSource,
}

/// Kind of leftover application remnant directory or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemnantKind {
    /// Configuration files or preferences.
    Config,
    /// Cache files.
    Cache,
    /// Application data files.
    Data,
    /// Log/state files.
    Log,
    /// macOS LaunchAgent plist or background agent artifact.
    LaunchAgent,
}

/// Detected leftover application directory or file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRemnant {
    /// Inferred application name for this remnant.
    pub app_name: String,
    /// Path to the remnant directory or file.
    pub path: PathBuf,
    /// Recursive size in bytes.
    pub size_bytes: u64,
    /// Category of the remnant location.
    pub kind: RemnantKind,
}

/// Lists installed applications on the host platform.
pub fn list_installed_apps(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Result<Vec<InstalledApp>, AnalyzerError> {
    let mut apps = Vec::new();

    match &profile.os {
        OsKind::Linux(_) => {
            collect_linux_desktop_apps(paths, &mut apps);
            if profile.has_pkg_manager(PackageManager::Pacman)
                && let Some(out) = run_command_optional("pacman", &["-Qi"])
            {
                apps.extend(parse_pacman_qi(&out));
            }
            if profile.has_pkg_manager(PackageManager::Apt)
                && let Some(out) = run_command_optional(
                    "dpkg-query",
                    &["-W", "-f=${Package}\t${Version}\t${Installed-Size}\n"],
                )
            {
                apps.extend(parse_dpkg_query(&out));
            }
            if profile.has_pkg_manager(PackageManager::Dnf)
                && let Some(out) = run_command_optional(
                    "rpm",
                    &[
                        "-qa",
                        "--queryformat",
                        "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n",
                    ],
                )
            {
                apps.extend(parse_rpm_qa(&out));
            }
            if profile.has_pkg_manager(PackageManager::Flatpak)
                && let Some(out) = run_command_optional(
                    "flatpak",
                    &["list", "--app", "--columns=name,application,version"],
                )
            {
                apps.extend(parse_flatpak_list(&out));
            }
        }
        OsKind::MacOs { .. } => {
            collect_macos_app_bundles(Path::new("/Applications"), &mut apps);
            collect_macos_app_bundles(&paths.home.join("Applications"), &mut apps);
            if profile.has_pkg_manager(PackageManager::Brew) {
                if let Some(out) = run_command_optional("brew", &["list", "--versions"]) {
                    apps.extend(parse_brew_versions(&out));
                }
                if let Some(out) = run_command_optional("brew", &["list", "--cask", "--versions"]) {
                    apps.extend(parse_brew_versions(&out));
                }
            }
        }
        OsKind::Windows { .. } => {
            #[cfg(target_os = "windows")]
            {
                collect_windows_uninstall_apps(&mut apps);
            }
        }
    }

    let mut seen = HashSet::new();
    apps.retain(|app| {
        let key = (app.source, app.identifier.to_ascii_lowercase());
        seen.insert(key)
    });

    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.identifier.cmp(&b.identifier))
    });

    Ok(apps)
}

fn run_command_optional(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        tracing::debug!(program, status = ?output.status.code(), "app query command exited non-zero");
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn xdg_data_root(paths: &StandardPaths) -> PathBuf {
    if paths.data_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.data_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.home.join(".local").join("share")
}

fn collect_linux_desktop_apps(paths: &StandardPaths, out: &mut Vec<InstalledApp>) {
    let mut dirs = vec![xdg_data_root(paths).join("applications")];
    if is_real_home(&paths.home) {
        dirs.push(PathBuf::from("/usr/share/applications"));
        dirs.push(PathBuf::from("/usr/local/share/applications"));
    }

    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path)
                && let Some(app) = parse_desktop_file(&content, &path)
            {
                out.push(app);
            }
        }
    }
}

fn is_real_home(home: &Path) -> bool {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .is_some_and(|real| real == home)
}

/// Parses an XDG `.desktop` file into an [`InstalledApp`].
pub fn parse_desktop_file(content: &str, path: &Path) -> Option<InstalledApp> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut entry_type: Option<String> = None;
    let mut no_display = false;
    let mut hidden = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" if name.is_none() => name = Some(val.to_string()),
                "Type" => entry_type = Some(val.to_string()),
                "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
                "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
    }

    if no_display || hidden {
        return None;
    }
    if let Some(ref t) = entry_type
        && t != "Application"
    {
        return None;
    }

    let identifier = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())?;
    let app_name = name.unwrap_or_else(|| identifier.clone());

    Some(InstalledApp {
        name: app_name,
        identifier,
        version: None,
        install_path: Some(path.to_path_buf()),
        estimated_size_bytes: None,
        source: AppSource::Other,
    })
}

/// Parses `pacman -Qi` output into [`InstalledApp`] entries.
pub fn parse_pacman_qi(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut size_bytes: Option<u64> = None;

    let flush = |apps: &mut Vec<InstalledApp>,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 size_bytes: &mut Option<u64>| {
        if let Some(pkg) = name.take() {
            apps.push(InstalledApp {
                name: pkg.clone(),
                identifier: pkg,
                version: version.take(),
                install_path: None,
                estimated_size_bytes: size_bytes.take(),
                source: AppSource::Pacman,
            });
        } else {
            *version = None;
            *size_bytes = None;
        }
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut apps, &mut name, &mut version, &mut size_bytes);
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" => name = Some(val.to_string()),
                "Version" => version = Some(val.to_string()),
                "Installed Size" => size_bytes = parse_human_size_to_bytes(val),
                _ => {}
            }
        }
    }
    flush(&mut apps, &mut name, &mut version, &mut size_bytes);
    apps
}

fn parse_human_size_to_bytes(input: &str) -> Option<u64> {
    let mut parts = input.split_whitespace();
    let num: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let mult = match unit.as_str() {
        "b" => 1.0,
        "kib" | "kb" | "k" => 1024.0,
        "mib" | "mb" | "m" => 1024.0 * 1024.0,
        "gib" | "gb" | "g" => 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    Some((num * mult).max(0.0) as u64)
}

/// Parses `dpkg-query -W -f='${Package}\t${Version}\t${Installed-Size}\n'` output.
pub fn parse_dpkg_query(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(pkg) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let size_bytes = cols
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024));
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: size_bytes,
            source: AppSource::Apt,
        });
    }
    apps
}

/// Parses `rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n'` output.
pub fn parse_rpm_qa(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(pkg) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let size_bytes = cols.next().and_then(|s| s.trim().parse::<u64>().ok());
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: size_bytes,
            source: AppSource::Dnf,
        });
    }
    apps
}

/// Parses `flatpak list --app --columns=name,application,version` output.
pub fn parse_flatpak_list(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(name) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let id = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        apps.push(InstalledApp {
            name: name.to_string(),
            identifier: id.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            source: AppSource::Flatpak,
        });
    }
    apps
}

/// Parses `brew list --versions` / `brew list --cask --versions` output.
pub fn parse_brew_versions(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = parts.last().map(str::to_string);
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            source: AppSource::Brew,
        });
    }
    apps
}

fn collect_macos_app_bundles(dir: &Path, out: &mut Vec<InstalledApp>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("app") {
            continue;
        }
        let plist_path = path.join("Contents").join("Info.plist");
        if let Ok(content) = std::fs::read_to_string(&plist_path)
            && let Some(app) = parse_macos_info_plist(&content, &path)
        {
            out.push(app);
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            out.push(InstalledApp {
                name: stem.to_string(),
                identifier: stem.to_string(),
                version: None,
                install_path: Some(path),
                estimated_size_bytes: None,
                source: AppSource::MacAppBundle,
            });
        }
    }
}

/// Parses a macOS XML `Info.plist` into an [`InstalledApp`].
pub fn parse_macos_info_plist(content: &str, bundle_path: &Path) -> Option<InstalledApp> {
    let bundle_name = extract_plist_string(content, "CFBundleDisplayName")
        .or_else(|| extract_plist_string(content, "CFBundleName"))
        .or_else(|| {
            bundle_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
        })?;
    let identifier =
        extract_plist_string(content, "CFBundleIdentifier").unwrap_or_else(|| bundle_name.clone());
    let version = extract_plist_string(content, "CFBundleShortVersionString")
        .or_else(|| extract_plist_string(content, "CFBundleVersion"));

    Some(InstalledApp {
        name: bundle_name,
        identifier,
        version,
        install_path: Some(bundle_path.to_path_buf()),
        estimated_size_bytes: None,
        source: AppSource::MacAppBundle,
    })
}

pub(crate) fn extract_plist_string(content: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let start = content.find(&key_tag)? + key_tag.len();
    let rest = skip_plist_ws_and_comments(&content[start..]);
    let after_open = rest.strip_prefix("<string>")?;
    let str_close = after_open.find("</string>")?;
    let val = after_open[..str_close].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub(crate) fn skip_plist_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_comment) = s.strip_prefix("<!--")
            && let Some(end) = after_comment.find("-->")
        {
            s = &after_comment[end + 3..];
            continue;
        }
        return s;
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_uninstall_apps(out: &mut Vec<InstalledApp>) {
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
}

#[cfg(target_os = "windows")]
fn read_windows_uninstall_hive(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    out: &mut Vec<InstalledApp>,
) {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, KEY_READ, REG_SZ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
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

        let query_str = |val_name: &str| -> Option<String> {
            let wide_val: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut val_type: u32 = 0;
            let mut data_buf = [0u16; 512];
            let mut byte_len = (data_buf.len() * std::mem::size_of::<u16>()) as u32;
            // SAFETY: `app_key` is open and `data_buf` size matches `byte_len`.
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
            if rc != ERROR_SUCCESS || val_type != REG_SZ {
                return None;
            }
            let u16_len = (byte_len as usize) / std::mem::size_of::<u16>();
            let trimmed_len = data_buf[..u16_len.min(data_buf.len())]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_len.min(data_buf.len()));
            let s = String::from_utf16_lossy(&data_buf[..trimmed_len]);
            if s.is_empty() { None } else { Some(s) }
        };

        if let Some(display_name) = query_str("DisplayName") {
            let version = query_str("DisplayVersion");
            let install_path = query_str("InstallLocation").map(PathBuf::from);
            out.push(InstalledApp {
                name: display_name,
                identifier: key_name,
                version,
                install_path,
                estimated_size_bytes: None,
                source: AppSource::WindowsUninstall,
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

fn parent_or_self_for_app_root(dir: &Path) -> PathBuf {
    let fname = dir.file_name().and_then(|n| n.to_str());
    if matches!(fname, Some("broomie" | "io.broomie.broomie"))
        && let Some(parent) = dir.parent()
    {
        return parent.to_path_buf();
    }
    // Windows `ProjectDirs::from("io", "broomie", "broomie")` yields `.../broomie/broomie/{config,data,cache}`.
    if matches!(fname, Some("config" | "data" | "cache" | "state"))
        && let Some(p1) = dir.parent()
        && p1.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(p2) = p1.parent()
        && p2.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(root) = p2.parent()
    {
        return root.to_path_buf();
    }
    dir.to_path_buf()
}

fn normalize_token(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for ext in [".app", ".plist", ".desktop", ".exe"] {
        if let Some(stripped) = s.strip_suffix(ext) {
            s = stripped.to_string();
        }
    }
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

fn extract_app_tokens_with_min_len(raw: &str, min_segment_len: usize) -> Vec<String> {
    let mut tokens = Vec::new();
    let full = normalize_token(raw);
    if !full.is_empty() {
        tokens.push(full);
    }

    let mut trimmed = raw.trim().to_ascii_lowercase();
    for ext in [".app", ".plist", ".desktop", ".exe"] {
        if let Some(stripped) = trimmed.strip_suffix(ext) {
            trimmed = stripped.to_string();
        }
    }

    for part in trimmed.split(['.', '-', '_', ' ']) {
        let norm = part
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>();
        if norm.len() >= min_segment_len
            && !matches!(
                norm.as_str(),
                "com"
                    | "org"
                    | "net"
                    | "app"
                    | "client"
                    | "desktop"
                    | "helper"
                    | "linux"
                    | "bin"
                    | "cli"
                    | "dev"
                    | "lib"
                    | "doc"
                    | "web"
                    | "sdk"
                    | "api"
                    | "pro"
                    | "sys"
                    | "run"
                    | "gui"
                    | "core"
                    | "tool"
                    | "tools"
                    | "data"
                    | "lang"
                    | "base"
                    | "common"
                    | "extra"
                    | "plugin"
                    | "server"
                    | "daemon"
                    | "agent"
            )
            && !tokens.contains(&norm)
        {
            tokens.push(norm);
        }
    }
    tokens
}

fn extract_app_tokens(raw: &str) -> Vec<String> {
    extract_app_tokens_with_min_len(raw, 3)
}

fn matches_app_filter(raw_name: &str, filter_raw: &str, filter_norm: &str) -> bool {
    let raw_lower = raw_name.to_ascii_lowercase();
    let raw_stem = Path::new(&raw_lower)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&raw_lower);
    if raw_lower == filter_raw || raw_stem == filter_raw {
        return true;
    }

    let entry_full = normalize_token(raw_name);
    if entry_full == filter_norm {
        return true;
    }

    let entry_segments = extract_app_tokens_with_min_len(raw_name, 2);
    if entry_segments.iter().any(|tok| tok == filter_norm) {
        return true;
    }

    let filter_segments = extract_app_tokens_with_min_len(filter_raw, 2);
    filter_segments.len() > 1
        && filter_segments
            .iter()
            .all(|ft| entry_segments.iter().any(|et| et == ft))
}

fn build_installed_token_set(installed: &[InstalledApp]) -> HashSet<String> {
    let mut set = HashSet::new();
    for app in installed {
        for tok in extract_app_tokens(&app.name) {
            set.insert(tok);
        }
        for tok in extract_app_tokens(&app.identifier) {
            set.insert(tok);
        }
        if let Some(ref p) = app.install_path
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            for tok in extract_app_tokens(stem) {
                set.insert(tok);
            }
        }
    }
    set
}

fn is_system_or_self_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "broomie"
            | "io.broomie.broomie"
            | "autostart"
            | "systemd"
            | "trash"
            | "fontconfig"
            | "dconf"
            | "pulse"
            | "pipewire"
            | "gtk-3.0"
            | "gtk-4.0"
            | "qt5ct"
            | "qt6ct"
            | "menus"
            | "applications"
            | "icons"
            | "themes"
            | "mime"
            | "mimeapps.list"
            | "user-dirs.dirs"
            | "user-dirs.locale"
            | "microsoft"
            | "apple"
            | "dbus"
            | "dbus-1"
            | "xorg"
            | "wayland"
            | "mesa_shader_cache"
            | "mesa_shader_cache_sf"
            | "keyrings"
            | "gvfs"
            | "wireplumber"
            | "xdg-desktop-portal"
            | "gnupg"
            | "ssh"
            | "git"
    ) || lower.starts_with("com.apple.")
}

fn entry_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total: u64 = 0;
    for entry in WalkDir::new(path).skip_hidden(false).follow_links(false) {
        let Ok(e) = entry else {
            continue;
        };
        if e.file_type().is_file()
            && let Ok(m) = e.metadata()
        {
            total = total.saturating_add(m.len());
        }
    }
    total
}

/// Scans standard XDG, macOS `~/Library/*`, and Windows `AppData/*` locations under `paths` for
/// directories/files matching `app_filter` or unmatched by `installed` apps.
pub fn find_app_remnants(
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app_filter: Option<&str>,
) -> Result<Vec<AppRemnant>, AnalyzerError> {
    let candidates = [
        (
            parent_or_self_for_app_root(&paths.config_dir),
            RemnantKind::Config,
        ),
        (
            parent_or_self_for_app_root(&paths.cache_dir),
            RemnantKind::Cache,
        ),
        (
            parent_or_self_for_app_root(&paths.data_dir),
            RemnantKind::Data,
        ),
        (
            parent_or_self_for_app_root(&paths.state_dir),
            RemnantKind::Log,
        ),
        (
            paths.home.join("Library").join("Application Support"),
            RemnantKind::Data,
        ),
        (
            paths.home.join("Library").join("Caches"),
            RemnantKind::Cache,
        ),
        (paths.home.join("Library").join("Logs"), RemnantKind::Log),
        (
            paths.home.join("Library").join("Preferences"),
            RemnantKind::Config,
        ),
        (
            paths.home.join("Library").join("LaunchAgents"),
            RemnantKind::LaunchAgent,
        ),
        (
            paths.home.join("AppData").join("Roaming"),
            RemnantKind::Config,
        ),
        (paths.home.join("AppData").join("Local"), RemnantKind::Cache),
        (
            paths.home.join("AppData").join("LocalLow"),
            RemnantKind::Data,
        ),
    ];

    let installed_tokens = build_installed_token_set(installed);
    let filter_norm = app_filter.map(normalize_token).filter(|s| !s.is_empty());
    let filter_raw = app_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut visited_roots = HashSet::new();
    let mut visited_paths = HashSet::new();
    let mut remnants = Vec::new();

    for (root, kind) in candidates {
        if !visited_roots.insert(root.clone()) || !root.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !visited_paths.insert(path.clone()) {
                continue;
            }
            let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_system_or_self_entry(raw_name) {
                continue;
            }

            let entry_tokens = extract_app_tokens(raw_name);

            if let (Some(fnorm), Some(fraw)) = (&filter_norm, &filter_raw) {
                if !matches_app_filter(raw_name, fraw.as_str(), fnorm.as_str()) {
                    continue;
                }
            } else {
                let matches_installed = entry_tokens
                    .iter()
                    .any(|tok| installed_tokens.contains(tok));
                if matches_installed {
                    continue;
                }
            }

            let size_bytes = entry_size_bytes(&path);
            let display_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(raw_name)
                .to_string();

            remnants.push(AppRemnant {
                app_name: display_name,
                path,
                size_bytes,
                kind,
            });
        }
    }

    remnants.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(remnants)
}
