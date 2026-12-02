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

impl AppRemnant {
    /// Returns `true` if this remnant resides in a system-scoped location (e.g. `/Library/LaunchDaemons`).
    pub fn is_system_scoped(&self) -> bool {
        is_system_scoped_path(&self.path)
    }
}

impl InstalledApp {
    /// Returns an official-uninstaller warning if this app is vendor-managed security/MDM software.
    pub fn official_uninstaller_warning(&self) -> Option<&'static str> {
        official_uninstaller_warning(&self.name, Some(&self.identifier))
    }
}

/// A reference to an uninstalled application found inside a shell or AI config file.
///
/// Intentionally omits raw line contents so secrets or tokens in config files are never exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigReference {
    /// Path to the config file containing the reference.
    pub file: PathBuf,
    /// 1-based line number where the token matched.
    pub line: usize,
    /// The matched application token (never the raw line content).
    pub matched_token: String,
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
            | ".ds_store"
            | ".localized"
    ) || lower.starts_with("com.apple.")
        || lower.starts_with("group.com.apple.")
        || lower.contains(".com.apple.")
}

/// Returns `true` if `path` resides in a system-scoped location (such as macOS
/// `/Library/LaunchDaemons`, `/Library/PrivilegedHelperTools`, `/Library/LaunchAgents`,
/// or `/private/var/db/receipts`).
pub fn is_system_scoped_path(path: &Path) -> bool {
    const SYSTEM_PREFIXES: &[&str] = &[
        "/Library/LaunchDaemons",
        "/Library/PrivilegedHelperTools",
        "/Library/LaunchAgents",
        "/private/var/db/receipts",
        "/Library/",
    ];
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn strip_bundle_entry_suffix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for suffix in [
        ".savedState",
        ".savedstate",
        ".binarycookies",
        ".plist",
        ".app",
        ".desktop",
        ".exe",
        ".bom",
    ] {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            return prefix;
        }
        // Case-insensitive suffix strip for mixed-case extensions.
        if trimmed.len() > suffix.len() {
            let split_at = trimmed.len() - suffix.len();
            if trimmed.is_char_boundary(split_at)
                && trimmed[split_at..].eq_ignore_ascii_case(suffix)
            {
                return &trimmed[..split_at];
            }
        }
    }
    trimmed
}

/// Strict dot-boundary matcher for macOS bundle IDs and `Group Containers` entries.
///
/// Ensures `com.foo.bar` matches `com.foo.bar`, `group.com.foo.bar`, `TEAMID.com.foo.bar`,
/// and `com.foo.bar.shared`, while NEVER matching `com.foo.barbaz` or `group.com.foo.barbaz`.
pub fn matches_bundle_id_dot_boundary(entry_name: &str, bundle_id: &str) -> bool {
    let entry_clean = strip_bundle_entry_suffix(entry_name).to_ascii_lowercase();
    let bid_clean = strip_bundle_entry_suffix(bundle_id).to_ascii_lowercase();

    let entry_parts: Vec<&str> = entry_clean.split('.').filter(|s| !s.is_empty()).collect();
    let bid_parts: Vec<&str> = bid_clean.split('.').filter(|s| !s.is_empty()).collect();

    if entry_parts.is_empty() || bid_parts.is_empty() {
        return false;
    }
    if bid_parts.len() == 1 && bid_parts[0].len() < 2 {
        return false;
    }

    entry_parts
        .windows(bid_parts.len())
        .any(|win| win == bid_parts.as_slice())
}

const CHANNEL_SUFFIXES: &[&str] = &[
    "nightly",
    "beta",
    "alpha",
    "canary",
    "dev",
    "insiders",
    "insider",
    "preview",
    "rc",
    "esr",
    "next",
    "edge",
    "ptb",
    "staging",
    "unstable",
    "snapshot",
    "techpreview",
];

fn extract_channel_and_base(raw: &str) -> (String, Vec<String>) {
    let cleaned = strip_bundle_entry_suffix(raw).to_ascii_lowercase();
    let mut channels = Vec::new();
    let mut base_parts = Vec::new();

    for part in cleaned.split(['.', '-', '_', ' ']) {
        let norm: String = part.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if norm.is_empty() {
            continue;
        }
        if CHANNEL_SUFFIXES.contains(&norm.as_str()) {
            if !channels.contains(&norm) {
                channels.push(norm);
            }
            continue;
        }

        // Also handle concatenated channel suffixes like `VSCodeInsiders`.
        let mut stripped_part = norm.clone();
        for &ch in CHANNEL_SUFFIXES {
            if stripped_part.len() > ch.len() + 1
                && let Some(prefix) = stripped_part.strip_suffix(ch)
            {
                stripped_part = prefix.to_string();
                let ch_str = ch.to_string();
                if !channels.contains(&ch_str) {
                    channels.push(ch_str);
                }
                break;
            }
        }
        base_parts.push(stripped_part);
    }

    (base_parts.concat(), channels)
}

fn strip_trailing_channel_from_bundle_id(bundle_id: &str) -> String {
    let cleaned = strip_bundle_entry_suffix(bundle_id).to_ascii_lowercase();
    let parts: Vec<&str> = cleaned.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3
        && let Some(&last) = parts.last()
        && CHANNEL_SUFFIXES.contains(&last)
    {
        return parts[..parts.len() - 1].join(".");
    }
    cleaned
}

fn bundle_ids_share_product_prefix(a: &str, b: &str) -> bool {
    let a_clean = strip_trailing_channel_from_bundle_id(a);
    let b_clean = strip_trailing_channel_from_bundle_id(b);
    let a_parts: Vec<&str> = a_clean.split('.').filter(|s| !s.is_empty()).collect();
    let b_parts: Vec<&str> = b_clean.split('.').filter(|s| !s.is_empty()).collect();
    if a_parts.len() < 2 || b_parts.len() < 2 {
        return false;
    }

    if a_clean == b_clean {
        return true;
    }

    let common = a_parts
        .iter()
        .zip(b_parts.iter())
        .take_while(|(x, y)| x == y)
        .count();
    if common >= 3 {
        return true;
    }
    if common >= 2 {
        let a_last = a_parts.last().copied().unwrap_or_default();
        let b_last = b_parts.last().copied().unwrap_or_default();
        let (a_base, _) = extract_channel_and_base(a_last);
        let (b_base, _) = extract_channel_and_base(b_last);
        if a_base == b_base && a_base.len() >= 2 {
            return true;
        }
        // Handle e.g. `org.mozilla.nightly` vs `org.mozilla.firefox` where one segment is a channel.
        if CHANNEL_SUFFIXES.contains(&a_last) || CHANNEL_SUFFIXES.contains(&b_last) {
            return true;
        }
    }
    false
}

fn is_target_installed_app(app: &InstalledApp, filter_raw: &str, filter_norm: &str) -> bool {
    if app.identifier.eq_ignore_ascii_case(filter_raw) || app.name.eq_ignore_ascii_case(filter_raw)
    {
        return true;
    }
    if normalize_token(&app.identifier) == filter_norm || normalize_token(&app.name) == filter_norm
    {
        return true;
    }
    app.install_path
        .as_ref()
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            stem.eq_ignore_ascii_case(filter_raw) || normalize_token(stem) == filter_norm
        })
}

fn entry_matches_installed_dot_boundary(raw_name: &str, app: &InstalledApp) -> bool {
    if matches_bundle_id_dot_boundary(raw_name, &app.identifier) {
        return true;
    }
    if !app.identifier.contains('.') && matches_bundle_id_dot_boundary(raw_name, &app.name) {
        return true;
    }
    false
}

fn is_protected_by_installed_sibling(
    raw_name: &str,
    dot_boundary_only: bool,
    filter_raw: &str,
    filter_norm: &str,
    installed: &[InstalledApp],
) -> bool {
    let mut target_channels: HashSet<String> = HashSet::new();
    let (filter_base, filter_ch) = extract_channel_and_base(filter_raw);
    target_channels.extend(filter_ch);

    let mut target_bundle_ids: Vec<String> = Vec::new();
    if filter_raw.contains('.') {
        target_bundle_ids.push(filter_raw.to_string());
    }

    let mut other_apps: Vec<&InstalledApp> = Vec::new();
    for app in installed {
        if is_target_installed_app(app, filter_raw, filter_norm) {
            let (_, ch) = extract_channel_and_base(&app.name);
            target_channels.extend(ch);
            let (_, ch_id) = extract_channel_and_base(&app.identifier);
            target_channels.extend(ch_id);
            if app.identifier.contains('.') {
                target_bundle_ids.push(app.identifier.clone());
            }
        } else {
            other_apps.push(app);
        }
    }

    let (entry_base, entry_channels) = extract_channel_and_base(raw_name);

    for other in other_apps {
        let (other_name_base, other_name_ch) = extract_channel_and_base(&other.name);
        let (other_id_base, other_id_ch) = extract_channel_and_base(&other.identifier);

        let mut other_channels: HashSet<String> = HashSet::new();
        other_channels.extend(other_name_ch);
        other_channels.extend(other_id_ch);

        let same_base_product = (!filter_base.is_empty() && filter_base == other_name_base)
            || (!filter_base.is_empty() && filter_base == other_id_base);
        let shared_bundle_prefix = target_bundle_ids
            .iter()
            .any(|tbid| bundle_ids_share_product_prefix(tbid, &other.identifier));
        let is_sibling = same_base_product || shared_bundle_prefix;

        if !is_sibling {
            continue;
        }

        let entry_has_target_only_channel = entry_channels
            .iter()
            .any(|ch| target_channels.contains(ch) && !other_channels.contains(ch));
        if entry_has_target_only_channel {
            continue;
        }

        let entry_has_other_only_channel = entry_channels
            .iter()
            .any(|ch| other_channels.contains(ch) && !target_channels.contains(ch));
        if entry_has_other_only_channel {
            return true;
        }

        let matches_other = if dot_boundary_only {
            entry_matches_installed_dot_boundary(raw_name, other)
        } else {
            let other_name_raw = other.name.to_ascii_lowercase();
            let other_name_norm = normalize_token(&other.name);
            let other_id_raw = other.identifier.to_ascii_lowercase();
            let other_id_norm = normalize_token(&other.identifier);
            matches_app_filter(raw_name, &other_name_raw, &other_name_norm)
                || matches_app_filter(raw_name, &other_id_raw, &other_id_norm)
                || (!other_name_base.is_empty() && entry_base == other_name_base)
        };

        if matches_other {
            // If target has a channel qualifier (e.g. `App Beta`) and entry lacks it
            // (e.g. `App`, `com.acme.app`, `group.com.acme.app`), protect the shared/sibling data.
            // Also protect if target and sibling are in different channels or share base data.
            let target_has_exclusive_channel = target_channels
                .iter()
                .any(|ch| !other_channels.contains(ch));
            if target_has_exclusive_channel || other_channels.is_empty() {
                return true;
            }
        }

        // Also protect shared group containers like `group.com.acme.shared` when siblings share prefix.
        if dot_boundary_only
            && target_bundle_ids.iter().any(|tbid| {
                let prefix = strip_trailing_channel_from_bundle_id(tbid);
                let parts: Vec<&str> = prefix.split('.').collect();
                parts.len() >= 2
                    && matches_bundle_id_dot_boundary(raw_name, &parts[..2].join("."))
                    && !target_bundle_ids
                        .iter()
                        .any(|exact| matches_bundle_id_dot_boundary(raw_name, exact))
            })
        {
            return true;
        }
    }

    false
}

/// Returns a warning if the application is vendor-managed security, EDR, or MDM software that
/// should be removed using the vendor's official uninstaller rather than manual file deletion.
pub fn official_uninstaller_warning(
    app_name: &str,
    bundle_id: Option<&str>,
) -> Option<&'static str> {
    let name_lower = app_name.to_ascii_lowercase();
    let bid_lower = bundle_id.unwrap_or_default().to_ascii_lowercase();

    let name_words: Vec<&str> = name_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let has_word = |w: &str| name_words.contains(&w);
    let has_phrase = |p: &str| name_lower.contains(p);
    let has_bid_prefix = |p: &str| bid_lower.starts_with(p) || bid_lower.contains(p);

    if has_phrase("crowdstrike")
        || has_bid_prefix("com.crowdstrike.")
        || (has_word("falcon") && (has_phrase("sensor") || has_bid_prefix("crowdstrike")))
    {
        return Some(
            "CrowdStrike Falcon uses tamper-protected system extensions and MDM profiles; use CrowdStrike's official uninstaller or removal token instead of manual removal.",
        );
    }
    if has_phrase("sentinelone")
        || has_phrase("sentinelagent")
        || has_bid_prefix("com.sentinelone.")
    {
        return Some(
            "SentinelOne Endpoint Protection is tamper-protected; use the SentinelOne management console or official uninstaller instead of manual removal.",
        );
    }
    if has_word("jamf")
        || has_phrase("jamfpro")
        || has_phrase("jamfconnect")
        || has_phrase("jamfprotect")
        || has_bid_prefix("com.jamf.")
    {
        return Some(
            "Jamf MDM/security software is device-managed; use Jamf Pro or the official Jamf uninstaller (`jamf removeFramework`) instead of manual removal.",
        );
    }
    if has_word("eset") || has_bid_prefix("com.eset.") {
        return Some(
            "ESET security software installs system extensions and background daemons; use ESET's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("globalprotect") || has_bid_prefix("com.paloaltonetworks.") {
        return Some(
            "Palo Alto GlobalProtect installs network extensions and launch daemons; use the official GlobalProtect installer/uninstaller instead of manual removal.",
        );
    }
    if has_phrase("cisco secure") || has_phrase("anyconnect") || has_bid_prefix("com.cisco.") {
        return Some(
            "Cisco Secure / AnyConnect installs network and endpoint extensions; use Cisco's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("malwarebytes") || has_bid_prefix("com.malwarebytes.") {
        return Some(
            "Malwarebytes runs privileged protection services; use Malwarebytes' built-in or official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("little snitch")
        || has_phrase("littlesnitch")
        || has_bid_prefix("at.obdev.littlesnitch")
    {
        return Some(
            "Little Snitch uses a macOS Network Extension and system daemon; use the official Little Snitch uninstaller instead of manual removal.",
        );
    }
    if has_word("kandji") || has_bid_prefix("io.kandji.") {
        return Some(
            "Kandji MDM agent is device-managed; remove via Kandji MDM instead of manual removal.",
        );
    }
    if has_word("mosyle") || has_bid_prefix("com.mosyle.") {
        return Some(
            "Mosyle MDM agent is device-managed; remove via Mosyle MDM instead of manual removal.",
        );
    }
    if has_phrase("carbon black")
        || has_phrase("carbonblack")
        || has_bid_prefix("com.vmware.carbonblack")
        || has_bid_prefix("com.carbonblack.")
    {
        return Some(
            "Carbon Black EDR is tamper-protected; use VMware Carbon Black's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("microsoft defender")
        || has_bid_prefix("com.microsoft.wdav")
        || has_bid_prefix("com.microsoft.intune")
    {
        return Some(
            "Microsoft Defender / Intune installs privileged security extensions; use the vendor's official uninstaller or MDM removal instead of manual removal.",
        );
    }
    if has_word("sophos") || has_bid_prefix("com.sophos.") {
        return Some(
            "Sophos security software uses tamper protection and system extensions; use the official Sophos Removal Tool instead of manual removal.",
        );
    }
    if has_word("symantec") || has_bid_prefix("com.symantec.") {
        return Some(
            "Symantec Endpoint Protection installs kernel/system extensions; use Symantec's official uninstaller instead of manual removal.",
        );
    }
    if has_word("mcafee") || has_word("trellix") || has_bid_prefix("com.mcafee.") {
        return Some(
            "Trellix / McAfee security software uses privileged daemons; use the vendor's official uninstaller instead of manual removal.",
        );
    }
    if has_word("bitdefender") || has_bid_prefix("com.bitdefender.") {
        return Some(
            "Bitdefender installs privileged security services; use the official Bitdefender uninstaller instead of manual removal.",
        );
    }
    if has_word("zscaler") || has_bid_prefix("com.zscaler.") {
        return Some(
            "Zscaler Client Connector uses network extensions and enterprise policy locks; use Zscaler's official uninstaller instead of manual removal.",
        );
    }

    None
}

const CONFIG_SCAN_REL_PATHS: &[&str] = &[
    ".zshrc",
    ".bashrc",
    ".profile",
    ".config/fish/config.fish",
    ".claude/settings.json",
    ".codex/config.toml",
    ".cursor/mcp.json",
    ".gemini/settings.json",
];

const MAX_CONFIG_SCAN_BYTES: u64 = 512 * 1024;

fn contains_token_with_boundaries(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(needle_lower) {
        let start = offset + pos;
        let end = start + needle_lower.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

/// Scans common shell and AI config files under `home` for references to uninstalled `app_tokens`.
///
/// Reads at most 512 KiB per file and reports only `(file, line, matched_token)` without
/// exposing raw line contents or secrets.
pub fn scan_config_references(home: &Path, app_tokens: &[String]) -> Vec<ConfigReference> {
    use std::io::Read;

    let mut clean_tokens: Vec<(String, String)> = Vec::new();
    let mut seen_lower = HashSet::new();
    for tok in app_tokens {
        let trimmed = tok.trim();
        if trimmed.len() < 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen_lower.insert(lower.clone()) {
            clean_tokens.push((trimmed.to_string(), lower));
        }
    }
    if clean_tokens.is_empty() {
        return Vec::new();
    }
    // Prefer more specific (longer) tokens if multiple match on the same line.
    clean_tokens.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.1.cmp(&b.1)));

    let mut refs = Vec::new();
    for rel in CONFIG_SCAN_REL_PATHS {
        let file_path = home.join(rel);
        let Ok(file) = std::fs::File::open(&file_path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        let mut buf = Vec::new();
        if file
            .take(MAX_CONFIG_SCAN_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let content = String::from_utf8_lossy(&buf);

        for (idx, line_text) in content.lines().enumerate() {
            let line_lower = line_text.to_ascii_lowercase();
            for (orig_token, lower_token) in &clean_tokens {
                if contains_token_with_boundaries(&line_lower, lower_token) {
                    refs.push(ConfigReference {
                        file: file_path.clone(),
                        line: idx + 1,
                        matched_token: orig_token.clone(),
                    });
                    break;
                }
            }
        }
    }

    refs
}

/// Parses `lsbom -f -s` output into absolute filesystem paths, bounded to `max_entries`.
pub fn parse_lsbom_paths(output: &str, max_entries: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in output.lines() {
        if out.len() >= max_entries {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
            continue;
        }
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        let rel = rel.strip_prefix('/').unwrap_or(rel);
        if rel.is_empty()
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            continue;
        }
        out.push(PathBuf::from("/").join(rel));
    }
    out
}

#[cfg(target_os = "macos")]
fn run_lsbom_bounded(bom_path: &Path) -> Option<String> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const MAX_BOM_BYTES: u64 = 512 * 1024;
    const BOM_TIMEOUT: Duration = Duration::from_secs(2);

    let mut child = Command::new("lsbom")
        .args(["-f", "-s"])
        .arg(bom_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(MAX_BOM_BYTES).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + BOM_TIMEOUT;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    if !exited {
        let _ = reader_handle.join();
        return None;
    }

    let bytes = reader_handle.join().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "macos")]
fn is_safe_bom_remnant_path(path: &Path) -> bool {
    const ALLOWED_PREFIXES: &[&str] = &[
        "/Library/Application Support/",
        "/Library/Caches/",
        "/Library/Logs/",
        "/Library/Preferences/",
        "/Library/LaunchAgents/",
        "/Library/LaunchDaemons/",
        "/Library/PrivilegedHelperTools/",
    ];
    let Some(prefix) = ALLOWED_PREFIXES.iter().find(|p| path.starts_with(p)) else {
        return false;
    };
    let Ok(rel) = path.strip_prefix(prefix) else {
        return false;
    };
    // Only capture immediate child under the allowed directory (depth 1), never nested sub-files
    // or the root container itself.
    rel.components().count() == 1
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn collect_macos_bom_remnants(
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app_filter: Option<&str>,
    filter_norm: Option<&str>,
    filter_raw: Option<&str>,
    installed_tokens: &HashSet<String>,
    visited_paths: &mut HashSet<PathBuf>,
    remnants: &mut Vec<AppRemnant>,
) {
    if !is_real_home(&paths.home) {
        return;
    }
    let receipts_dir = Path::new("/private/var/db/receipts");
    let Ok(entries) = std::fs::read_dir(receipts_dir) else {
        return;
    };

    let mut scanned_boms = 0usize;
    for entry in entries.flatten() {
        if scanned_boms >= 32 {
            break;
        }
        let bom_path = entry.path();
        if bom_path.extension().and_then(|e| e.to_str()) != Some("bom") {
            continue;
        }
        let Some(stem) = bom_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.to_ascii_lowercase().starts_with("com.apple.") || is_system_or_self_entry(stem) {
            continue;
        }

        if let (Some(raw_filter), Some(fnorm), Some(fraw)) = (app_filter, filter_norm, filter_raw) {
            let matches_filter = if raw_filter.contains('.') {
                matches_bundle_id_dot_boundary(stem, raw_filter)
            } else {
                matches_app_filter(stem, fraw, fnorm)
            };
            if !matches_filter {
                continue;
            }
            if is_protected_by_installed_sibling(stem, true, fraw, fnorm, installed) {
                continue;
            }
        } else {
            let matches_installed = installed
                .iter()
                .any(|app| entry_matches_installed_dot_boundary(stem, app))
                || extract_app_tokens(stem)
                    .iter()
                    .any(|tok| installed_tokens.contains(tok));
            if matches_installed {
                continue;
            }
        }

        scanned_boms += 1;
        let Some(lsbom_out) = run_lsbom_bounded(&bom_path) else {
            continue;
        };
        for target_path in parse_lsbom_paths(&lsbom_out, 2000) {
            if !is_safe_bom_remnant_path(&target_path) || !target_path.exists() {
                continue;
            }
            if !visited_paths.insert(target_path.clone()) {
                continue;
            }
            let Some(raw_name) = target_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_system_or_self_entry(raw_name) {
                continue;
            }
            if let (Some(fnorm), Some(fraw)) = (filter_norm, filter_raw)
                && is_protected_by_installed_sibling(raw_name, false, fraw, fnorm, installed)
            {
                continue;
            }
            let kind = if target_path.starts_with("/Library/LaunchAgents")
                || target_path.starts_with("/Library/LaunchDaemons")
            {
                RemnantKind::LaunchAgent
            } else if target_path.starts_with("/Library/Caches") {
                RemnantKind::Cache
            } else if target_path.starts_with("/Library/Logs") {
                RemnantKind::Log
            } else if target_path.starts_with("/Library/Preferences") {
                RemnantKind::Config
            } else {
                RemnantKind::Data
            };
            let size_bytes = entry_size_bytes(&target_path);
            let base_name = strip_bundle_entry_suffix(raw_name);
            let app_name = if is_system_scoped_path(&target_path) {
                format!("[system] {base_name}")
            } else {
                base_name.to_string()
            };
            remnants.push(AppRemnant {
                app_name,
                path: target_path,
                size_bytes,
                kind,
            });
        }
    }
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

/// Scans standard XDG, macOS `~/Library/*` (and system `/Library/LaunchDaemons`,
/// `/Library/PrivilegedHelperTools` when running against real home), and Windows `AppData/*`
/// locations under `paths` for directories/files matching `app_filter` or unmatched by `installed` apps.
pub fn find_app_remnants(
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app_filter: Option<&str>,
) -> Result<Vec<AppRemnant>, AnalyzerError> {
    let library = paths.home.join("Library");
    let mut candidates = vec![
        (
            parent_or_self_for_app_root(&paths.config_dir),
            RemnantKind::Config,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.cache_dir),
            RemnantKind::Cache,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.data_dir),
            RemnantKind::Data,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.state_dir),
            RemnantKind::Log,
            false,
            false,
        ),
        (
            library.join("Application Support"),
            RemnantKind::Data,
            false,
            false,
        ),
        (library.join("Caches"), RemnantKind::Cache, false, false),
        (library.join("Logs"), RemnantKind::Log, false, false),
        (
            library.join("Preferences"),
            RemnantKind::Config,
            false,
            false,
        ),
        (
            library.join("Preferences").join("ByHost"),
            RemnantKind::Config,
            false,
            true,
        ),
        (
            library.join("LaunchAgents"),
            RemnantKind::LaunchAgent,
            false,
            false,
        ),
        (library.join("Containers"), RemnantKind::Data, false, true),
        (
            library.join("Group Containers"),
            RemnantKind::Data,
            false,
            true,
        ),
        (library.join("WebKit"), RemnantKind::Cache, false, true),
        (
            library.join("HTTPStorages"),
            RemnantKind::Cache,
            false,
            true,
        ),
        (
            library.join("Saved Application State"),
            RemnantKind::Log,
            false,
            true,
        ),
        (
            library.join("Application Scripts"),
            RemnantKind::Data,
            false,
            true,
        ),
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

    if is_real_home(&paths.home) {
        candidates.push((
            PathBuf::from("/Library/LaunchDaemons"),
            RemnantKind::LaunchAgent,
            true,
            false,
        ));
        candidates.push((
            PathBuf::from("/Library/PrivilegedHelperTools"),
            RemnantKind::Data,
            true,
            false,
        ));
    }

    let installed_tokens = build_installed_token_set(installed);
    let filter_norm = app_filter.map(normalize_token).filter(|s| !s.is_empty());
    let filter_raw = app_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut visited_roots = HashSet::new();
    let mut visited_paths = HashSet::new();
    let mut remnants = Vec::new();

    for (root, kind, system_scoped, dot_boundary_only) in candidates {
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

            if let (Some(fnorm), Some(fraw)) = (&filter_norm, &filter_raw) {
                let raw_filter = app_filter.map(str::trim).unwrap_or(fraw.as_str());
                let matched = if dot_boundary_only && raw_filter.contains('.') {
                    matches_bundle_id_dot_boundary(raw_name, raw_filter)
                } else if dot_boundary_only {
                    matches_bundle_id_dot_boundary(raw_name, fraw.as_str())
                        || installed.iter().any(|app| {
                            is_target_installed_app(app, fraw.as_str(), fnorm.as_str())
                                && entry_matches_installed_dot_boundary(raw_name, app)
                        })
                } else {
                    matches_app_filter(raw_name, fraw.as_str(), fnorm.as_str())
                };
                if !matched {
                    continue;
                }
                if is_protected_by_installed_sibling(
                    raw_name,
                    dot_boundary_only,
                    fraw.as_str(),
                    fnorm.as_str(),
                    installed,
                ) {
                    continue;
                }
            } else if dot_boundary_only {
                let matches_installed = installed
                    .iter()
                    .any(|app| entry_matches_installed_dot_boundary(raw_name, app));
                if matches_installed {
                    continue;
                }
            } else {
                let entry_tokens = extract_app_tokens(raw_name);
                let matches_installed = entry_tokens
                    .iter()
                    .any(|tok| installed_tokens.contains(tok));
                if matches_installed {
                    continue;
                }
            }

            let size_bytes = entry_size_bytes(&path);
            let stripped = strip_bundle_entry_suffix(raw_name);
            let base_name = if stripped.is_empty() {
                raw_name
            } else {
                stripped
            };
            let display_name = if system_scoped || is_system_scoped_path(&path) {
                format!("[system] {base_name}")
            } else {
                base_name.to_string()
            };

            remnants.push(AppRemnant {
                app_name: display_name,
                path,
                size_bytes,
                kind,
            });
        }
    }

    #[cfg(target_os = "macos")]
    collect_macos_bom_remnants(
        paths,
        installed,
        app_filter,
        filter_norm.as_deref(),
        filter_raw.as_deref(),
        &installed_tokens,
        &mut visited_paths,
        &mut remnants,
    );

    remnants.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(remnants)
}
