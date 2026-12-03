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

/// Confidence level assigned to an orphaned application data entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RemnantConfidence {
    /// Ambiguous, short, or vendor-umbrella folder.
    Low,
    /// Standalone app-named folder with no matching installed app.
    Medium,
    /// Reverse-DNS bundle ID or stale (>30 days) uninstalled app folder with no installed match/sibling.
    High,
}

/// Orphaned application data directory, file, or registry/service leftover with confidence scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanedAppEntry {
    /// Stable deterministic identifier for this orphaned entry.
    pub id: String,
    /// Best-effort inferred application name or identifier.
    pub app_guess: String,
    /// Path (or registry/service target path) of the orphaned entry.
    pub path: PathBuf,
    /// Recursive size in bytes (0 for registry/service metadata entries).
    pub size_bytes: u64,
    /// Category of the remnant location.
    pub kind: RemnantKind,
    /// Confidence that this entry belongs to an uninstalled application.
    pub confidence: RemnantConfidence,
    /// Human-readable explanation for the confidence score.
    pub reason: String,
    /// Whether this entry should be pre-selected (`true` ONLY for `High` confidence).
    pub selected_by_default: bool,
}

/// Kind of Windows installed/service/task entry parsed for orphan detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowsEntryKind {
    /// Registry `Uninstall` key entry.
    UninstallKey,
    /// Windows Service registry entry.
    Service,
    /// Windows Scheduled Task entry.
    ScheduledTask,
}

/// Parsed Windows Uninstall registry key, Service, or Scheduled Task metadata entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsUninstallEntry {
    /// Registry key path or task/service identifier.
    pub registry_key: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional `InstallLocation` directory path.
    pub install_location: Option<PathBuf>,
    /// Primary executable path (from `DisplayIcon`, `ImagePath`, `ExecutablePath`, or `UninstallString`).
    pub executable_path: Option<PathBuf>,
    /// Raw `UninstallString` or command string if present.
    pub uninstall_string: Option<String>,
    /// Entry classification (`UninstallKey`, `Service`, or `ScheduledTask`).
    pub kind: WindowsEntryKind,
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
                && let Some(out) = run_command_optional_c_locale("pacman", &["-Qi"])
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
            collect_macos_app_bundles(Path::new("/System/Applications"), &mut apps);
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
    run_command_optional_with_env(program, args, &[])
}

fn run_command_optional_c_locale(program: &str, args: &[&str]) -> Option<String> {
    run_command_optional_with_env(program, args, &[("LC_ALL", "C")])
}

fn run_command_optional_with_env(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().ok()?;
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
    collect_macos_app_bundles_depth(dir, 1, 2, out);
}

fn collect_macos_app_bundles_depth(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<InstalledApp>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("app") {
            if depth < max_depth
                && std::fs::symlink_metadata(&path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                collect_macos_app_bundles_depth(&path, depth + 1, max_depth, out);
            }
            continue;
        }
        let plist_path = path.join("Contents").join("Info.plist");
        if let Some(content) = read_info_plist_as_xml(&plist_path)
            && let Some(mut app) = parse_macos_info_plist(&content, &path)
        {
            let plist_display = extract_plist_string(&content, "CFBundleDisplayName");
            if (plist_display.is_none()
                || plist_has_localized_display_name(&content, plist_display.as_deref()))
                && let Some(localized) = resolve_macos_localized_bundle_name(&path)
            {
                app.name = localized;
            }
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

fn read_info_plist_as_xml(path: &Path) -> Option<String> {
    if let Ok(text) = std::fs::read_to_string(path) {
        return Some(text);
    }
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
    None
}

fn plist_has_localized_display_name(content: &str, plist_display: Option<&str>) -> bool {
    if let Some(val) = plist_display
        && (val == "CFBundleDisplayName" || (val.starts_with("$(") && val.ends_with(')')))
    {
        return true;
    }
    let key_tag = "<key>LSHasLocalizedDisplayName</key>";
    let Some(start) = content.find(key_tag) else {
        return false;
    };
    let rest = skip_plist_ws_and_comments(&content[start + key_tag.len()..]);
    rest.starts_with("<true/>") || rest.starts_with("<true />")
}

fn resolve_macos_localized_bundle_name(bundle_path: &Path) -> Option<String> {
    let resources_dir = bundle_path.join("Contents").join("Resources");
    if !resources_dir.is_dir() {
        return None;
    }

    const PREFERRED_LPROJ: &[&str] = &["en.lproj", "Base.lproj", "English.lproj"];
    for lproj in PREFERRED_LPROJ {
        let strings_path = resources_dir.join(lproj).join("InfoPlist.strings");
        if let Ok(bytes) = std::fs::read(&strings_path)
            && let Some(name) = parse_info_plist_strings_name(&bytes)
        {
            return Some(name);
        }
    }

    let Ok(entries) = std::fs::read_dir(&resources_dir) else {
        return None;
    };
    let mut other_lprojs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.extension().and_then(|ext| ext.to_str()) == Some("lproj")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !PREFERRED_LPROJ.contains(&n))
        })
        .collect();
    other_lprojs.sort();

    for lproj_dir in other_lprojs {
        let strings_path = lproj_dir.join("InfoPlist.strings");
        if let Ok(bytes) = std::fs::read(&strings_path)
            && let Some(name) = parse_info_plist_strings_name(&bytes)
        {
            return Some(name);
        }
    }

    None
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

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn expand_windows_env_vars(input: &str) -> String {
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
        let resolved = if var_name.is_empty() {
            None
        } else {
            std::env::var(var_name).ok().or_else(|| {
                std::env::vars()
                    .find(|(k, _)| k.eq_ignore_ascii_case(var_name))
                    .map(|(_, v)| v)
            })
        };

        if let Some(val) = resolved {
            out.push_str(&val);
        } else {
            out.push('%');
            out.push_str(var_name);
            out.push('%');
        }
        rest = &after_open[close_idx + 1..];
    }
    out.push_str(rest);
    out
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

        if let Some(display_name) = query_windows_registry_string(app_key, "DisplayName") {
            let version = query_windows_registry_string(app_key, "DisplayVersion");
            let install_path =
                query_windows_registry_string(app_key, "InstallLocation").map(PathBuf::from);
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

const SYSTEM_OR_SELF_ALLOWLIST_EXACT: &[&str] = &[
    // Self & OS/XDG/Windows/macOS infrastructure
    "broomie",
    "io.broomie.broomie",
    "autostart",
    "systemd",
    "dbus",
    "dbus-1",
    "fontconfig",
    "dconf",
    "pulse",
    "pipewire",
    "wireplumber",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "qt5ct",
    "qt6ct",
    "menus",
    "applications",
    "icons",
    "themes",
    "mime",
    "mimeapps.list",
    "user-dirs.dirs",
    "user-dirs.locale",
    "xorg",
    "wayland",
    "mesa_shader_cache",
    "mesa_shader_cache_sf",
    "keyrings",
    "gvfs",
    "gvfs-metadata",
    "xdg-desktop-portal",
    "trash",
    "recently-used.xbel",
    "flatpak",
    "snap",
    "nix",
    "nixpkgs",
    "home-manager",
    ".ds_store",
    ".localized",
    "localized",
    ".globalpreferences",
    "globalpreferences",
    "pbs",
    "loginwindow",
    "byhost",
    "crashreporter",
    "diagnostics",
    "mobilesync",
    "mobilebackups",
    "programs",
    "packages",
    "apple",
    "microsoft",
    "gnupg",
    "ssh",
    "git",
];

fn is_system_or_self_entry(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&lower.as_str())
        || lower.starts_with("com.apple.")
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
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(needle_lower) {
        let start = offset + pos;
        let end = start + needle_lower.len();
        let before_ok = haystack_lower[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        let step = haystack_lower[start..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        offset = start + step;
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

const ORPHAN_ALLOWLIST_EXACT: &[&str] = &[
    // Windows %LOCALAPPDATA% system containers (also covered via SYSTEM_OR_SELF_ALLOWLIST_EXACT)
    "programs",
    "packages",
    "byhost",
    "mobilesync",
    // Desktop environments & compositors
    "gnome",
    "kde",
    "kde.org",
    "plasma",
    "kwin",
    "kdedefaults",
    "xfce4",
    "hypr",
    "hyprland",
    "omarchy",
    "sway",
    "waybar",
    "i3",
    // Shared OS & major umbrella vendors
    "adobe",
    "google",
    "mozilla",
    "canonical",
    "redhat",
    "archlinux",
    "intel",
    "nvidia",
    "amd",
    "vulkan",
    "mesa",
    // Toolchains, runtimes & core CLI tools
    "gpg",
    "cargo",
    "rustup",
    "mise",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "nvm",
    "fnm",
    "node",
    "nodejs",
    "deno",
    "go",
    "golang",
    "python",
    "pip",
    "pipx",
    "uv",
    "poetry",
    "pyenv",
    "conda",
    "ruby",
    "rbenv",
    "rvm",
    "gem",
    "java",
    "jdk",
    "maven",
    "gradle",
    "dotnet",
    "nuget",
    "php",
    "composer",
    "docker",
    "podman",
    "containers",
    "kubectl",
    "helm",
    "terraform",
    "ansible",
    "homebrew",
    "brew",
    "cmake",
    "ccache",
    "sccache",
    "vim",
    "nvim",
    "neovim",
    "emacs",
    "tmux",
    "zsh",
    "bash",
    "fish",
    "starship",
    // AI coding agents & editors
    "claude",
    "claude-code",
    "codex",
    "gemini",
    "opencode",
    "cursor",
    "antigravity",
];

fn is_orphaned_data_allowlisted(raw_name: &str) -> bool {
    if is_system_or_self_entry(raw_name) {
        return true;
    }
    let lower = raw_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    let without_dot = lower.strip_prefix('.').unwrap_or(&lower);
    let stem = strip_bundle_entry_suffix(without_dot).to_ascii_lowercase();

    if SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&lower.as_str())
        || SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&without_dot)
        || SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&stem.as_str())
        || ORPHAN_ALLOWLIST_EXACT.contains(&lower.as_str())
        || ORPHAN_ALLOWLIST_EXACT.contains(&without_dot)
        || ORPHAN_ALLOWLIST_EXACT.contains(&stem.as_str())
    {
        return true;
    }

    let prefix_check = |s: &str| {
        s.starts_with("com.apple.")
            || s.starts_with("group.com.apple.")
            || s.contains(".com.apple.")
            || s.starts_with("org.freedesktop.")
            || s.starts_with("org.gnome.")
            || s.starts_with("gnome-")
            || s.starts_with("org.kde.")
            || s.starts_with("kde-")
            || s.starts_with("hypr")
            || s.starts_with("omarchy")
            || s.starts_with("systemd-")
    };

    prefix_check(&lower) || prefix_check(without_dot) || prefix_check(&stem)
}

fn strip_non_bundle_dot_suffix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for suffix in [
        ".savedState",
        ".savedstate",
        ".binarycookies",
        ".plist",
        ".desktop",
        ".exe",
        ".bom",
    ] {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            return prefix;
        }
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

fn is_reverse_dns_bundle_id(raw_name: &str) -> bool {
    let stripped = strip_non_bundle_dot_suffix(raw_name);
    if stripped.is_empty()
        || stripped.contains(' ')
        || stripped.contains('/')
        || stripped.contains('\\')
    {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return false;
    }

    // Handle macOS `group.com.vendor.app` or `<10-char TEAMID>.com.vendor.app`.
    let is_team_prefix = parts[0].len() == 10
        && parts[0].chars().all(|c| c.is_ascii_alphanumeric())
        && parts.len() >= 4;
    let core_parts = if parts[0] == "group" || is_team_prefix {
        &parts[1..]
    } else {
        &parts[..]
    };

    if core_parts.len() < 3 {
        return false;
    }

    let valid_tld = matches!(
        core_parts[0],
        "com"
            | "org"
            | "net"
            | "io"
            | "app"
            | "dev"
            | "me"
            | "co"
            | "ai"
            | "sh"
            | "so"
            | "gg"
            | "tv"
            | "cc"
            | "uk"
            | "de"
            | "fr"
            | "jp"
            | "cn"
            | "au"
            | "ca"
            | "nl"
            | "se"
            | "ch"
            | "ru"
            | "edu"
            | "gov"
            | "mil"
            | "local"
            | "xyz"
            | "tech"
            | "info"
    );

    valid_tld
        && core_parts.iter().all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn is_low_confidence_folder_name(raw_name: &str) -> bool {
    if is_reverse_dns_bundle_id(raw_name) {
        return false;
    }
    let trimmed = raw_name.trim().trim_start_matches('.');
    let stem = strip_bundle_entry_suffix(trimmed).to_ascii_lowercase();
    if stem.is_empty() {
        return true;
    }

    let alnum_len = stem.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    if alnum_len <= 2 || stem.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }

    // 2-segment domain-like namespace (e.g. `com.vendor` with no app segment).
    let dot_parts: Vec<&str> = stem.split('.').filter(|s| !s.is_empty()).collect();
    if dot_parts.len() == 2
        && matches!(
            dot_parts[0],
            "com" | "org" | "net" | "io" | "app" | "dev" | "co"
        )
    {
        return true;
    }

    // UUID-like directory names (e.g. `550e8400-e29b-41d4-a716-446655440000`).
    if stem.len() >= 32
        && stem.contains('-')
        && stem.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return true;
    }

    const GENERIC_OR_VENDOR_WORDS: &[&str] = &[
        "app",
        "apps",
        "tmp",
        "temp",
        "bin",
        "lib",
        "libs",
        "doc",
        "docs",
        "dev",
        "old",
        "new",
        "log",
        "logs",
        "cfg",
        "conf",
        "config",
        "configs",
        "dat",
        "data",
        "bak",
        "backup",
        "backups",
        "cache",
        "caches",
        "state",
        "misc",
        "other",
        "common",
        "shared",
        "default",
        "profile",
        "profiles",
        "plugin",
        "plugins",
        "extension",
        "extensions",
        "addon",
        "addons",
        "script",
        "scripts",
        "asset",
        "assets",
        "resource",
        "resources",
        "media",
        "store",
        "storage",
        "database",
        "databases",
        "session",
        "sessions",
        "crash",
        "crashes",
        "report",
        "reports",
        "update",
        "updates",
        "updater",
        "installer",
        "installers",
        "helper",
        "helpers",
        "service",
        "services",
        "agent",
        "agents",
        "daemon",
        "daemons",
        "client",
        "clients",
        "server",
        "servers",
        "public",
        "private",
        "test",
        "tests",
        "staging",
        "prod",
        "sys",
        "run",
        "api",
        "sdk",
        "cli",
        "gui",
        "web",
        "etc",
        "var",
        "usr",
        "opt",
        "src",
        "out",
        "files",
        "work",
        "stuff",
        "unknown",
        "untitled",
        // Vendor-like umbrella words
        "vendor",
        "vendors",
        "company",
        "corporate",
        "enterprise",
        "software",
        "studio",
        "studios",
        "labs",
        "technologies",
        "systems",
        "solutions",
        "interactive",
        "digital",
        "creative",
        "electronics",
        "electronicarts",
        "jetbrains",
        "autodesk",
        "corel",
        "oracle",
        "vmware",
        "parallels",
        "citrix",
        "intuit",
        "atlassian",
        "hashicorp",
        "valve",
    ];
    if GENERIC_OR_VENDOR_WORDS.contains(&stem.as_str()) {
        return true;
    }

    let words: Vec<&str> = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if words.len() >= 2
        && let Some(&last) = words.last()
        && matches!(
            last,
            "inc"
                | "llc"
                | "ltd"
                | "corp"
                | "gmbh"
                | "software"
                | "studios"
                | "technologies"
                | "systems"
                | "solutions"
                | "interactive"
                | "labs"
                | "group"
        )
    {
        return true;
    }

    false
}

fn is_entry_stale_over_days(path: &Path, days: u64) -> bool {
    use std::time::{Duration, SystemTime};

    let threshold = Duration::from_secs(days.saturating_mul(86_400));
    let now = SystemTime::now();

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };

    if !meta.is_dir() {
        return meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > threshold);
    }

    // For directories, check the newest file mtime inside (bounded). Fail safe (`false`)
    // whenever `max_depth(3)` or the 512-entry cap is hit, or an entry cannot be read,
    // so active directories with deep or numerous files are never falsely marked stale/High.
    let mut newest_file_mtime: Option<SystemTime> = None;
    let mut visited = 0usize;
    for entry in WalkDir::new(path)
        .max_depth(4)
        .skip_hidden(false)
        .follow_links(false)
    {
        visited += 1;
        if visited > 512 {
            return false;
        }
        let Ok(e) = entry else {
            return false;
        };
        if e.depth() > 3 {
            return false;
        }
        if e.file_type().is_file()
            && let Ok(m) = e.metadata()
            && let Ok(mod_t) = m.modified()
        {
            newest_file_mtime = Some(match newest_file_mtime {
                Some(prev) if prev >= mod_t => prev,
                _ => mod_t,
            });
        }
    }

    let ref_mtime = newest_file_mtime.or_else(|| meta.modified().ok());
    ref_mtime
        .and_then(|m| now.duration_since(m).ok())
        .is_some_and(|age| age > threshold)
}

fn remnant_kind_tag(kind: RemnantKind) -> &'static str {
    match kind {
        RemnantKind::Config => "config",
        RemnantKind::Cache => "cache",
        RemnantKind::Data => "data",
        RemnantKind::Log => "log",
        RemnantKind::LaunchAgent => "launch_agent",
    }
}

fn make_orphan_id(kind: RemnantKind, key_str: &str) -> String {
    let hash = blake3::hash(key_str.as_bytes());
    let hex = hash.to_hex();
    let short = &hex.as_str()[..12];
    format!("orphan:{}:{short}", remnant_kind_tag(kind))
}

fn matches_any_installed_app_or_sibling(
    raw_name: &str,
    dot_boundary_only: bool,
    installed_apps: &[InstalledApp],
    installed_tokens: &HashSet<String>,
) -> bool {
    if installed_apps
        .iter()
        .any(|app| entry_matches_installed_dot_boundary(raw_name, app))
    {
        return true;
    }

    if raw_name.contains('.')
        && installed_apps.iter().any(|app| {
            app.identifier.contains('.')
                && bundle_ids_share_product_prefix(raw_name, &app.identifier)
        })
    {
        return true;
    }

    if dot_boundary_only {
        return false;
    }

    let entry_tokens = extract_app_tokens(raw_name);
    if entry_tokens
        .iter()
        .any(|tok| installed_tokens.contains(tok))
    {
        return true;
    }

    for app in installed_apps {
        let name_lower = app.name.to_ascii_lowercase();
        let name_norm = normalize_token(&app.name);
        if !name_norm.is_empty() && matches_app_filter(raw_name, &name_lower, &name_norm) {
            return true;
        }
        let id_lower = app.identifier.to_ascii_lowercase();
        let id_norm = normalize_token(&app.identifier);
        if !id_norm.is_empty() && matches_app_filter(raw_name, &id_lower, &id_norm) {
            return true;
        }
    }

    false
}

/// Scans platform-appropriate application data roots for orphaned leftovers and scores confidence.
///
/// - `High` (`selected_by_default = true`): reverse-DNS bundle-ID format or stale (`mtime > 30 days`)
///   uninstalled app folder with no matching installed app or sibling.
/// - `Medium` (`selected_by_default = false`): standalone app-named folder with no installed match.
/// - `Low` (`selected_by_default = false`): ambiguous, short, or vendor-like folder.
///
/// Results are sorted by `confidence` descending, then `size_bytes` descending.
pub fn find_orphaned_app_data(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
) -> Vec<OrphanedAppEntry> {
    let mut candidates: Vec<(PathBuf, RemnantKind, bool)> = Vec::new();

    match &profile.os {
        OsKind::MacOs { .. } => {
            let library = paths.home.join("Library");
            candidates.push((
                library.join("Application Support"),
                RemnantKind::Data,
                false,
            ));
            candidates.push((library.join("Caches"), RemnantKind::Cache, false));
            candidates.push((library.join("Preferences"), RemnantKind::Config, false));
            candidates.push((library.join("Containers"), RemnantKind::Data, true));
            candidates.push((
                library.join("LaunchAgents"),
                RemnantKind::LaunchAgent,
                false,
            ));
        }
        OsKind::Linux(_) => {
            candidates.push((
                parent_or_self_for_app_root(&paths.config_dir),
                RemnantKind::Config,
                false,
            ));
            candidates.push((paths.home.join(".config"), RemnantKind::Config, false));
            candidates.push((
                parent_or_self_for_app_root(&paths.data_dir),
                RemnantKind::Data,
                false,
            ));
            candidates.push((
                paths.home.join(".local").join("share"),
                RemnantKind::Data,
                false,
            ));
            candidates.push((
                parent_or_self_for_app_root(&paths.cache_dir),
                RemnantKind::Cache,
                false,
            ));
            candidates.push((paths.home.join(".cache"), RemnantKind::Cache, false));
        }
        OsKind::Windows { .. } => {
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
        }
    }

    let installed_tokens = build_installed_token_set(installed_apps);
    let mut visited_roots = HashSet::new();
    let mut visited_paths = HashSet::new();
    let mut entries = Vec::new();

    for (root, kind, dot_boundary_only) in candidates {
        if !visited_roots.insert(root.clone()) || !root.is_dir() {
            continue;
        }
        let Ok(read_dir) = std::fs::read_dir(&root) else {
            continue;
        };

        for dir_entry in read_dir.flatten() {
            let path = dir_entry.path();
            if !visited_paths.insert(path.clone()) {
                continue;
            }
            let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if is_orphaned_data_allowlisted(raw_name) {
                continue;
            }

            if matches_any_installed_app_or_sibling(
                raw_name,
                dot_boundary_only,
                installed_apps,
                &installed_tokens,
            ) {
                continue;
            }

            let stripped = if is_reverse_dns_bundle_id(raw_name) {
                strip_non_bundle_dot_suffix(raw_name)
            } else {
                strip_bundle_entry_suffix(raw_name)
            };
            let app_guess = if stripped.is_empty() {
                raw_name.to_string()
            } else {
                stripped.to_string()
            };

            let (confidence, reason) = if is_low_confidence_folder_name(raw_name) {
                (
                    RemnantConfidence::Low,
                    "Ambiguous, short, or vendor-like name; manual review recommended".to_string(),
                )
            } else if is_reverse_dns_bundle_id(raw_name) {
                (
                    RemnantConfidence::High,
                    "Reverse-DNS bundle identifier with no matching installed app or sibling"
                        .to_string(),
                )
            } else if is_entry_stale_over_days(&path, 30) {
                (
                    RemnantConfidence::High,
                    "Uninstalled app data with no matching installed app or sibling and mtime > 30 days"
                        .to_string(),
                )
            } else {
                (
                    RemnantConfidence::Medium,
                    "Standalone app-named entry with no matching installed app (modified within 30 days)"
                        .to_string(),
                )
            };

            let selected_by_default = confidence == RemnantConfidence::High;
            let size_bytes = entry_size_bytes(&path);
            let id = make_orphan_id(kind, &path.to_string_lossy());

            entries.push(OrphanedAppEntry {
                id,
                app_guess,
                path,
                size_bytes,
                kind,
                confidence,
                reason,
                selected_by_default,
            });
        }
    }

    entries.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    entries
}

fn is_windows_system_launcher(candidate: &str) -> bool {
    // Ignore generic Windows system launchers where the launcher path itself exists system-wide.
    let lower = candidate.to_ascii_lowercase();
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&lower);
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

fn extract_windows_executable_from_command(raw: &str) -> Option<PathBuf> {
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
            } else if Path::new(comma_trimmed).exists() {
                comma_trimmed
            } else {
                strip_unquoted_cli_flags(comma_trimmed)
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

    let has_drive_windows_prefix = trimmed.len() >= 11
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && trimmed[2..].starts_with("\\windows\\");

    trimmed.contains("\\windows\\system32")
        || trimmed.contains("\\windows\\syswow64")
        || trimmed.contains("\\windows\\winsxs")
        || trimmed.starts_with("c:\\windows\\")
        || has_drive_windows_prefix
        || trimmed.starts_with("%systemroot%\\")
        || trimmed.starts_with("%windir%\\")
        || trimmed.starts_with("\\systemroot\\")
        || trimmed == "system32"
        || trimmed.starts_with("system32\\")
        || trimmed == "syswow64"
        || trimmed.starts_with("syswow64\\")
        || trimmed == "winsxs"
        || trimmed.starts_with("winsxs\\")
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

        let resolved_exe = entry.executable_path.clone().or_else(|| {
            entry
                .uninstall_string
                .as_deref()
                .and_then(extract_windows_executable_from_command)
        });

        if resolved_exe
            .as_deref()
            .is_some_and(is_protected_windows_path)
            || entry
                .install_location
                .as_deref()
                .is_some_and(is_protected_windows_path)
        {
            continue;
        }

        let exe_missing = resolved_exe.as_ref().is_some_and(|p| !p.exists());
        let install_exists = entry.install_location.as_ref().is_some_and(|p| p.exists());
        let install_missing = entry.install_location.as_ref().is_some_and(|p| !p.exists());

        // If the executable exists on disk, the app/service/task is still present.
        if resolved_exe.as_ref().is_some_and(|p| p.exists()) {
            continue;
        }
        // If no executable was resolved and install_location exists, skip.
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
            .or_else(|| entry.install_location.clone())
            .unwrap_or_else(|| PathBuf::from(&entry.registry_key));

        let size_bytes = entry
            .install_location
            .as_deref()
            .filter(|p| p.exists())
            .map(entry_size_bytes)
            .unwrap_or(0);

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
            selected_by_default: confidence == RemnantConfidence::High,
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

fn decode_plist_strings_bytes(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }

    // Heuristic for BOM-less UTF-16 `.strings` files containing alternating NUL bytes.
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let even_zeros = bytes.iter().step_by(2).filter(|&&b| b == 0).count();
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = bytes.len() / 2;
        if odd_zeros > pairs / 3 && even_zeros == 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        if even_zeros > pairs / 3 && odd_zeros == 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }

    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_strings_quoted_or_bare(chars: &[char], idx: &mut usize) -> Option<String> {
    while *idx < chars.len() && chars[*idx].is_whitespace() {
        *idx += 1;
    }
    if *idx >= chars.len() {
        return None;
    }

    if chars[*idx] == '"' {
        *idx += 1;
        let mut out = String::new();
        while *idx < chars.len() {
            let c = chars[*idx];
            *idx += 1;
            if c == '"' {
                return Some(out);
            }
            if c == '\\' && *idx < chars.len() {
                let esc = chars[*idx];
                *idx += 1;
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'u' | 'U' => {
                        let hex: String = chars[*idx..].iter().take(4).collect();
                        if hex.len() == 4
                            && hex.chars().all(|h| h.is_ascii_hexdigit())
                            && let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                            *idx += 4;
                            continue;
                        }
                        out.push(esc);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else {
        let start = *idx;
        while *idx < chars.len()
            && !chars[*idx].is_whitespace()
            && chars[*idx] != '='
            && chars[*idx] != ';'
        {
            *idx += 1;
        }
        let s: String = chars[start..*idx].iter().collect();
        if s.is_empty() { None } else { Some(s) }
    }
}

fn skip_strings_ws_and_comments(chars: &[char], idx: &mut usize) {
    while *idx < chars.len() {
        if chars[*idx].is_whitespace() {
            *idx += 1;
            continue;
        }
        if *idx + 1 < chars.len() && chars[*idx] == '/' && chars[*idx + 1] == '*' {
            *idx += 2;
            while *idx + 1 < chars.len() && !(chars[*idx] == '*' && chars[*idx + 1] == '/') {
                *idx += 1;
            }
            *idx = (*idx + 2).min(chars.len());
            continue;
        }
        if *idx + 1 < chars.len() && chars[*idx] == '/' && chars[*idx + 1] == '/' {
            *idx += 2;
            while *idx < chars.len() && chars[*idx] != '\n' {
                *idx += 1;
            }
            continue;
        }
        break;
    }
}

/// Extracts the localized application name (`CFBundleDisplayName` or `CFBundleName`) from
/// a macOS `InfoPlist.strings` file in UTF-8 or UTF-16LE/BE (with or without BOM).
pub fn parse_info_plist_strings_name(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let text = decode_plist_strings_bytes(bytes);
    let chars: Vec<char> = text.chars().collect();
    let mut idx = 0usize;

    let mut display_name: Option<String> = None;
    let mut bundle_name: Option<String> = None;

    while idx < chars.len() {
        skip_strings_ws_and_comments(&chars, &mut idx);
        if idx >= chars.len() {
            break;
        }
        let Some(key) = parse_strings_quoted_or_bare(&chars, &mut idx) else {
            idx += 1;
            continue;
        };
        skip_strings_ws_and_comments(&chars, &mut idx);
        if idx < chars.len() && chars[idx] == '=' {
            idx += 1;
            skip_strings_ws_and_comments(&chars, &mut idx);
            if let Some(val) = parse_strings_quoted_or_bare(&chars, &mut idx) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    if key == "CFBundleDisplayName" && display_name.is_none() {
                        display_name = Some(trimmed.to_string());
                    } else if key == "CFBundleName" && bundle_name.is_none() {
                        bundle_name = Some(trimmed.to_string());
                    }
                }
            }
        }
        while idx < chars.len() && chars[idx] != ';' && chars[idx] != '\n' {
            idx += 1;
        }
        if idx < chars.len() {
            idx += 1;
        }
    }

    display_name
        .or(bundle_name)
        .or_else(|| extract_plist_string(&text, "CFBundleDisplayName"))
        .or_else(|| extract_plist_string(&text, "CFBundleName"))
}

fn relevant_remnant_tail_segments<'a>(segments: &'a [&'a str]) -> &'a [&'a str] {
    // Anchor after well-known app-data roots so parent temp dirs (e.g. `/tmp/.tmpXYZ/...`)
    // never falsely trigger disposable markers like `tmp`.
    for marker in [
        "application support",
        "group containers",
        "groupcontainers",
        "containers",
        "library",
        "roaming",
        "locallow",
        "local",
        "share",
        ".config",
        ".cache",
    ] {
        if let Some(pos) = segments.iter().rposition(|s| *s == marker)
            && pos + 1 < segments.len()
        {
            return &segments[pos + 1..];
        }
    }
    let start = segments.len().saturating_sub(2);
    &segments[start..]
}

fn path_has_disposable_marker(path_lower: &str, segments: &[&str]) -> bool {
    if path_lower.ends_with(".plist")
        || path_lower.ends_with(".savedstate")
        || path_lower.ends_with(".binarycookies")
        || path_lower.ends_with(".log")
        || path_lower.ends_with(".cache")
    {
        return true;
    }

    let tail = relevant_remnant_tail_segments(segments);
    tail.iter().any(|seg| {
        matches!(
            *seg,
            "caches"
                | "cache"
                | "code cache"
                | "gpucache"
                | "shader_cache"
                | "shadercache"
                | "logs"
                | "log"
                | "preferences"
                | "saved application state"
                | "webkit"
                | "httpstorages"
                | "cookies"
                | "crashreporter"
                | "crashpad"
                | "temp"
                | "tmp"
        ) || seg.ends_with(".savedstate")
    })
}

fn path_has_personal_user_data_marker(path_lower: &str, segments: &[&str]) -> bool {
    if segments
        .iter()
        .any(|seg| *seg == "group containers" || *seg == "groupcontainers")
    {
        return true;
    }

    // SQLite user databases, VM disk images, password/note vaults.
    const PERSONAL_EXTENSIONS: &[&str] = &[
        ".sqlite",
        ".sqlite3",
        ".db",
        ".db3",
        ".realm",
        ".kdbx",
        ".1pux",
        ".vmdk",
        ".vdi",
        ".vhd",
        ".vhdx",
        ".qcow2",
        ".qcow",
        ".qed",
        ".ova",
        ".ovf",
        ".vmwarevm",
        ".pvm",
        ".utm",
        ".parallels",
    ];
    if PERSONAL_EXTENSIONS
        .iter()
        .any(|ext| path_lower.ends_with(ext))
    {
        return true;
    }

    const PERSONAL_SEGMENTS: &[&str] = &[
        // Browser profiles
        "profiles",
        "profile",
        "user data",
        "firefox",
        "mozilla",
        "thunderbird",
        "zen",
        "librewolf",
        "waterfox",
        "google-chrome",
        "chrome",
        "chromium",
        "brave",
        "bravesoftware",
        "vivaldi",
        "arc",
        "opera",
        "safari",
        // VM storage
        "virtualbox vms",
        "vmware",
        "parallels",
        "utm",
        "qemu",
        "libvirt",
        "orbstack",
        // Game saves
        "saves",
        "savegames",
        "save_games",
        "savedgames",
        "saved games",
        "userdata",
        "worlds",
        "minecraft",
        "retroarch",
        "replays",
    ];
    segments.iter().any(|seg| PERSONAL_SEGMENTS.contains(seg))
}

/// Classifies whether an application remnant represents personal user data that should be
/// preserved under `--keep-data` (browser profiles, Group Containers, VM images, game saves,
/// SQLite user databases) vs. disposable caches, logs, preferences, or saved-state.
pub fn is_personal_user_data_remnant(path: &Path, kind: RemnantKind) -> bool {
    let path_lower = path.to_string_lossy().to_ascii_lowercase();
    let segments: Vec<&str> = path_lower
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();

    if matches!(
        kind,
        RemnantKind::Cache | RemnantKind::Log | RemnantKind::LaunchAgent
    ) {
        return false;
    }

    if path_has_disposable_marker(&path_lower, &segments) {
        return false;
    }

    if path_has_personal_user_data_marker(&path_lower, &segments) {
        return true;
    }

    // For Config (e.g. ~/.config or ~/Library/Preferences), only preserve when explicit
    // personal user data markers matched above.
    if kind == RemnantKind::Config {
        return false;
    }

    // For RemnantKind::Data on disk, also check shallow contents for SQLite DBs / VM disks / saves.
    if path.is_dir() {
        for entry in WalkDir::new(path)
            .max_depth(3)
            .skip_hidden(false)
            .follow_links(false)
            .into_iter()
            .take(256)
        {
            let Ok(e) = entry else {
                continue;
            };
            let ep = e.path();
            let ep_lower = ep.to_string_lossy().to_ascii_lowercase();
            let ep_segs: Vec<&str> = ep_lower
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .collect();
            if path_has_personal_user_data_marker(&ep_lower, &ep_segs) {
                return true;
            }
        }
    }

    // General Application Support / ~/.local/share data directories (non-disposable) are
    // preserved under `--keep-data`.
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn collect_macos_app_bundles_resolves_localized_info_plist_strings() {
        let tmp = tempdir().unwrap();

        // 1. Missing CFBundleDisplayName -> falls back to en.lproj/InfoPlist.strings
        let app_en = tmp.path().join("InternalEn.app");
        std::fs::create_dir_all(app_en.join("Contents/Resources/en.lproj")).unwrap();
        std::fs::write(
            app_en.join("Contents/Info.plist"),
            r#"<plist><dict>
                <key>CFBundleName</key><string>InternalEn</string>
                <key>CFBundleIdentifier</key><string>com.example.en</string>
                <key>CFBundleShortVersionString</key><string>1.2.3</string>
            </dict></plist>"#,
        )
        .unwrap();
        std::fs::write(
            app_en.join("Contents/Resources/en.lproj/InfoPlist.strings"),
            r#"/* Localized name */ "CFBundleDisplayName" = "Localized English App";"#,
        )
        .unwrap();

        // 2. Base.lproj UTF-16LE with BOM fallback
        let app_base = tmp.path().join("InternalBase.app");
        std::fs::create_dir_all(app_base.join("Contents/Resources/Base.lproj")).unwrap();
        std::fs::write(
            app_base.join("Contents/Info.plist"),
            r#"<plist><dict>
                <key>CFBundleName</key><string>InternalBase</string>
                <key>CFBundleIdentifier</key><string>com.example.base</string>
            </dict></plist>"#,
        )
        .unwrap();
        let strings_text = "\"CFBundleDisplayName\" = \"Base UTF16 App\";\n";
        let mut utf16le = vec![0xFFu8, 0xFEu8];
        for unit in strings_text.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(
            app_base.join("Contents/Resources/Base.lproj/InfoPlist.strings"),
            utf16le,
        )
        .unwrap();

        // 3. LSHasLocalizedDisplayName = <true/> overrides CFBundleDisplayName via English.lproj
        let app_localized = tmp.path().join("LocalizedFlag.app");
        std::fs::create_dir_all(app_localized.join("Contents/Resources/English.lproj")).unwrap();
        std::fs::write(
            app_localized.join("Contents/Info.plist"),
            r#"<plist><dict>
                <key>CFBundleDisplayName</key><string>PlaceholderName</string>
                <key>CFBundleIdentifier</key><string>com.example.flag</string>
                <key>LSHasLocalizedDisplayName</key><true/>
            </dict></plist>"#,
        )
        .unwrap();
        std::fs::write(
            app_localized.join("Contents/Resources/English.lproj/InfoPlist.strings"),
            r#""CFBundleDisplayName" = "Friendly App Name";"#,
        )
        .unwrap();

        let mut apps = Vec::new();
        collect_macos_app_bundles(tmp.path(), &mut apps);
        apps.sort_by(|a, b| a.identifier.cmp(&b.identifier));

        assert_eq!(apps.len(), 3);
        assert_eq!(apps[0].identifier, "com.example.base");
        assert_eq!(apps[0].name, "Base UTF16 App");
        assert_eq!(apps[1].identifier, "com.example.en");
        assert_eq!(apps[1].name, "Localized English App");
        assert_eq!(apps[2].identifier, "com.example.flag");
        assert_eq!(apps[2].name, "Friendly App Name");
    }

    #[test]
    fn extract_windows_executable_handles_unquoted_spaces_and_extensions() {
        assert_eq!(
            extract_windows_executable_from_command(r#"C:\Program Files\My App\app.ico,0"#),
            Some(PathBuf::from(r#"C:\Program Files\My App\app.ico"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(r#"C:\Program Files\My App\plugin.dll,1"#),
            Some(PathBuf::from(r#"C:\Program Files\My App\plugin.dll"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(r#"C:\Program Files\My App\driver.sys"#),
            Some(PathBuf::from(r#"C:\Program Files\My App\driver.sys"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(
                r#"C:\Program Files\My App\uninstall.bat /quiet"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\uninstall.bat"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(
                r#"C:\Program Files\My App\uninstall.cmd --silent"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\uninstall.cmd"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(r#"C:\Program Files\My App\launcher,0"#),
            Some(PathBuf::from(r#"C:\Program Files\My App\launcher"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(r#"C:\Program Files\My App\launcher /S"#),
            Some(PathBuf::from(r#"C:\Program Files\My App\launcher"#))
        );
        assert_eq!(
            extract_windows_executable_from_command(r#"msiexec /X{1234-5678}"#),
            None
        );
        assert_eq!(
            extract_windows_executable_from_command(
                r#"rundll32 C:\Program Files\My App\helper.dll,Entry"#
            ),
            None
        );
    }

    #[test]
    fn expand_windows_env_vars_expands_case_insensitively_and_preserves_unknown() {
        // `PATH` is always present in process environment on Linux/macOS/Windows.
        let path_val = std::env::var("PATH").unwrap();
        assert_eq!(
            expand_windows_env_vars(r"%path%\bin;%BROOMIE_UNSET_ENV_VAR_XYZ%\sub;%unclosed"),
            format!(r"{path_val}\bin;%BROOMIE_UNSET_ENV_VAR_XYZ%\sub;%unclosed")
        );
        assert_eq!(expand_windows_env_vars("no vars here"), "no vars here");
        assert_eq!(expand_windows_env_vars("%%literal%%"), "%%literal%%");
    }
}
