mod linux;
mod macos;
mod orphans;
mod remnants;
mod windows;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::AnalyzerError;

pub use linux::{
    parse_desktop_file, parse_dpkg_query, parse_flatpak_list, parse_pacman_qi, parse_rpm_qa,
};
pub(crate) use macos::{extract_plist_string, skip_plist_ws_and_comments};
pub use macos::{
    parse_brew_versions, parse_info_plist_strings_name, parse_lsbom_paths, parse_macos_info_plist,
};
pub use orphans::find_orphaned_app_data;
pub use remnants::{
    find_app_factory_reset_remnants, find_app_leftovers, find_app_remnants,
    find_forced_uninstall_remnants, is_personal_user_data_remnant, official_uninstaller_warning,
    scan_config_references,
};
pub use windows::{
    SilentUninstallPlan, build_windows_reg_backup_command, find_orphaned_windows_entries,
    infer_windows_silent_uninstall_plan, parse_windows_silent_uninstall_plan,
    parse_windows_uninstall_entries,
};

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
    /// Best-effort installation timestamp if reported by the OS/package manager or bundle metadata.
    #[serde(default)]
    pub installed_at: Option<DateTime<Utc>>,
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

    /// Returns `true` if this application is an OS-bundled or critical system component.
    pub fn is_system_app(&self) -> bool {
        is_system_app(self)
    }

    /// Returns a human-readable classification reason if this application is a system app.
    pub fn system_app_reason(&self) -> Option<&'static str> {
        system_app_reason(self)
    }
}

/// Returns `true` if `app` is an OS-bundled or critical system application across macOS, Windows, or Linux.
pub fn is_system_app(app: &InstalledApp) -> bool {
    system_app_reason(app).is_some()
}

/// Returns a human-readable reason if `app` is classified as a system application, or `None` for
/// ordinary third-party / user-installed applications.
pub fn system_app_reason(app: &InstalledApp) -> Option<&'static str> {
    let id_lower = app.identifier.trim().to_ascii_lowercase();
    let name_lower = app.name.trim().to_ascii_lowercase();
    let norm_path = app.install_path.as_ref().map(|p| {
        let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let trimmed = s
            .strip_prefix("//?/")
            .or_else(|| s.strip_prefix("/??/"))
            .unwrap_or(&s);
        trimmed.trim_end_matches('/').to_string()
    });

    // 1. macOS system paths & Apple first-party system bundles.
    if let Some(ref p) = norm_path
        && (p == "/system"
            || p.starts_with("/system/applications/")
            || p == "/system/applications"
            || p.starts_with("/system/library/coreservices/")
            || p.starts_with("/system/library/applications/")
            || p.starts_with("/system/cryptexes/")
            || p.starts_with("/system/"))
    {
        return Some("macOS protected system application (/System)");
    }
    if app.source == AppSource::MacAppBundle && id_lower.starts_with("com.apple.") {
        return Some("Apple system bundle (com.apple.*)");
    }

    // 2. Windows system directories, WindowsApps inbox packages, and core OS components.
    if let Some(ref p) = norm_path {
        let is_win_os_dir = p.starts_with("c:/windows/")
            || p == "c:/windows"
            || p.contains(":/windows/")
            || p.ends_with(":/windows")
            || p.starts_with("%systemroot%/")
            || p.starts_with("%windir%/")
            || p.starts_with("/windows/");
        if is_win_os_dir {
            return Some("Windows system directory application (Windows)");
        }

        if let Some(after_wa) = p.split("/windowsapps/").nth(1) {
            let pkg_dir = after_wa.split('/').next().unwrap_or_default();
            if is_windows_inbox_package_token(pkg_dir)
                || is_windows_inbox_package_token(&id_lower)
                || is_windows_inbox_package_token(&name_lower)
            {
                return Some("Windows inbox system package (WindowsApps)");
            }
        }
    }
    if app.source == AppSource::WindowsUninstall
        && (is_windows_inbox_package_token(&id_lower)
            || matches!(
                name_lower.as_str(),
                "microsoft edge"
                    | "microsoft edge webview2 runtime"
                    | "microsoft edge update"
                    | "windows security"
                    | "windows defender"
                    | "cortana"
            )
            || matches!(
                id_lower.as_str(),
                "microsoft edge" | "microsoft edgewebview" | "microsoft edge update"
            ))
    {
        return Some("Windows core system component");
    }

    // 3. Linux critical OS packages and core desktop-environment system components.
    if matches!(
        app.source,
        AppSource::Pacman | AppSource::Apt | AppSource::Dnf
    ) && (is_linux_core_package(&id_lower) || is_linux_core_package(&name_lower))
    {
        return Some("Core Linux OS package");
    }
    if app.source == AppSource::Other {
        let in_sys_desktop_dir = norm_path.as_ref().is_none_or(|p| {
            p.starts_with("/usr/share/applications/")
                || p.starts_with("/usr/local/share/applications/")
        });
        if in_sys_desktop_dir && is_linux_core_desktop_id(&id_lower) {
            return Some("Core Linux desktop/system application");
        }
    }

    None
}

fn is_windows_inbox_package_token(token: &str) -> bool {
    let t = token.trim().to_ascii_lowercase();
    t.starts_with("microsoftwindows.")
        || t.starts_with("microsoft.windows.")
        || t.starts_with("microsoft.windowsstore")
        || t.starts_with("microsoft.desktopappinstaller")
        || t.starts_with("microsoft.storepurchaseapp")
        || t.starts_with("microsoft.sechealth")
        || t.starts_with("microsoft.ui.")
        || t.starts_with("microsoft.vclibs")
        || t.starts_with("microsoft.net.")
        || t.starts_with("microsoft.heifimageextension")
        || t.starts_with("microsoft.webpimageextension")
        || t.starts_with("microsoft.av1videoextension")
        || t.starts_with("microsoft.vp9videoextensions")
        || t.starts_with("windows.")
}

fn is_linux_core_package(pkg: &str) -> bool {
    const EXACT: &[&str] = &[
        "base",
        "base-devel",
        "linux",
        "linux-lts",
        "linux-zen",
        "linux-hardened",
        "glibc",
        "libc6",
        "libc-bin",
        "musl",
        "gcc-libs",
        "libstdc++6",
        "systemd",
        "udev",
        "eudev",
        "dbus",
        "dbus-broker",
        "polkit",
        "pam",
        "shadow",
        "sudo",
        "su",
        "doas",
        "bash",
        "sh",
        "dash",
        "coreutils",
        "util-linux",
        "findutils",
        "grep",
        "sed",
        "gawk",
        "gzip",
        "tar",
        "xz",
        "zstd",
        "pacman",
        "apt",
        "apt-get",
        "dpkg",
        "dnf",
        "rpm",
        "yum",
        "zypper",
        "openssh",
        "openssl",
        "ca-certificates",
        "gnupg",
        "gpg",
        "tzdata",
        "iana-etc",
        "filesystem",
        "grub",
        "efibootmgr",
        "dracut",
        "mkinitcpio",
        "initramfs-tools",
        "cryptsetup",
        "lvm2",
        "btrfs-progs",
        "e2fsprogs",
        "xfsprogs",
        "networkmanager",
        "wpa_supplicant",
        "iwd",
        "iproute2",
        "iptables",
        "nftables",
        "firewalld",
        "pipewire",
        "wireplumber",
        "pulseaudio",
        "alsa-lib",
        "xorg-server",
        "xwayland",
        "wayland",
        "mesa",
        "gnome-shell",
        "gdm",
        "gnome-session",
        "gnome-control-center",
        "mutter",
        "plasma-desktop",
        "plasma-workspace",
        "kwin",
        "sddm",
        "systemsettings",
        "lightdm",
        "hyprland",
        "sway",
    ];
    const PREFIXES: &[&str] = &[
        "systemd-",
        "linux-image-",
        "linux-headers-",
        "linux-modules-",
        "linux-firmware",
        "libsystemd",
        "dbus-",
        "pacman-",
        "apt-",
        "grub-",
    ];
    EXACT.contains(&pkg) || PREFIXES.iter().any(|p| pkg.starts_with(p))
}

fn is_linux_core_desktop_id(id_lower: &str) -> bool {
    matches!(
        id_lower,
        "org.gnome.settings"
            | "gnome-control-center"
            | "org.gnome.shell"
            | "org.gnome.nautilus"
            | "org.gnome.diskutility"
            | "org.gnome.systemmonitor"
            | "org.gnome.software"
            | "systemsettings"
            | "org.kde.systemsettings"
            | "org.kde.plasmashell"
            | "org.kde.dolphin"
            | "org.kde.discover"
            | "xfce-settings-manager"
            | "xfce4-settings-editor"
            | "xfce4-session-settings"
            | "nm-connection-editor"
            | "update-manager"
            | "software-properties-gtk"
    )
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
        OsKind::Linux(_) => linux::collect_linux_installed_apps(profile, paths, &mut apps),
        OsKind::MacOs { .. } => macos::collect_macos_installed_apps(profile, paths, &mut apps),
        OsKind::Windows { .. } => windows::collect_windows_uninstall_apps(paths, &mut apps),
    }

    let mut seen = HashSet::new();
    apps.retain(|app| {
        let key = (app.source, app.identifier.to_ascii_lowercase());
        seen.insert(key)
    });

    // Populate missing bundle/install-directory sizes and install timestamps in parallel.
    // `entry_size_bytes` uses `jwalk::Parallelism::Serial`, so calling it inside `rayon::par_iter_mut`
    // is deadlock-free and fast across macOS `.app` bundles and Windows install directories.
    apps.par_iter_mut().for_each(|app| {
        let Some(ref path) = app.install_path else {
            return;
        };
        if app.installed_at.is_none() {
            app.installed_at = path_install_timestamp(path);
        }
        if app.estimated_size_bytes.is_none()
            && matches!(
                app.source,
                AppSource::MacAppBundle | AppSource::WindowsUninstall
            )
            && !is_broad_install_root(path)
            && std::fs::symlink_metadata(path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            let size = entry_size_bytes(path);
            if size > 0 {
                app.estimated_size_bytes = Some(size);
            }
        }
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
    let output = broomie_platform::run_command_bounded(
        program,
        args,
        envs,
        std::time::Duration::from_secs(5),
        8 * 1024 * 1024,
    )
    .ok()?;
    if !output.status.success() {
        tracing::debug!(program, status = ?output.status.code(), "app query command exited non-zero");
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_real_home(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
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

/// Pre-indexed lookups built once per installed-app list so remnant and orphan matching
/// runs in `O(1)` amortized per directory entry instead of scanning `O(A * E)`.
#[derive(Debug, Default)]
pub(super) struct InstalledAppIndex {
    pub(super) tokens: HashSet<String>,
    dot_boundary_keys: HashSet<String>,
    dot_boundary_firsts: HashSet<String>,
    max_dot_parts: usize,
    exact_raw_names: HashSet<String>,
    exact_norms: HashSet<String>,
    clean_bundle_ids: HashSet<String>,
    bundle_prefix3: HashSet<String>,
    bundle_prefix2_any: HashSet<String>,
    bundle_prefix2_with_channel_last: HashSet<String>,
    bundle_prefix2_last_base: HashSet<String>,
}

impl InstalledAppIndex {
    pub(super) fn new(installed: &[InstalledApp]) -> Self {
        let mut idx = Self::default();
        for app in installed {
            for tok in extract_app_tokens(&app.name) {
                idx.tokens.insert(tok);
            }
            for tok in extract_app_tokens(&app.identifier) {
                idx.tokens.insert(tok);
            }
            if let Some(ref p) = app.install_path
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                for tok in extract_app_tokens(stem) {
                    idx.tokens.insert(tok);
                }
            }

            idx.insert_dot_key(&app.identifier);
            if !app.identifier.contains('.') {
                idx.insert_dot_key(&app.name);
            }

            let name_norm = normalize_token(&app.name);
            if !name_norm.is_empty() {
                idx.exact_raw_names.insert(app.name.to_ascii_lowercase());
                idx.exact_norms.insert(name_norm);
            }
            let id_norm = normalize_token(&app.identifier);
            if !id_norm.is_empty() {
                idx.exact_raw_names
                    .insert(app.identifier.to_ascii_lowercase());
                idx.exact_norms.insert(id_norm);
            }

            if app.identifier.contains('.') {
                let b_clean = strip_trailing_channel_from_bundle_id(&app.identifier);
                let b_parts: Vec<&str> = b_clean.split('.').filter(|s| !s.is_empty()).collect();
                if b_parts.len() >= 2 {
                    idx.clean_bundle_ids.insert(b_clean.clone());
                    if b_parts.len() >= 3 {
                        idx.bundle_prefix3
                            .insert(format!("{}.{}.{}", b_parts[0], b_parts[1], b_parts[2]));
                    }
                    let p2 = format!("{}.{}", b_parts[0], b_parts[1]);
                    idx.bundle_prefix2_any.insert(p2.clone());
                    let b_last = b_parts.last().copied().unwrap_or_default();
                    if CHANNEL_SUFFIXES.contains(&b_last) {
                        idx.bundle_prefix2_with_channel_last.insert(p2.clone());
                    }
                    let (b_base, _) = extract_channel_and_base(b_last);
                    if b_base.len() >= 2 {
                        idx.bundle_prefix2_last_base
                            .insert(format!("{p2}\0{b_base}"));
                    }
                }
            }
        }
        idx
    }

    fn insert_dot_key(&mut self, raw: &str) {
        let clean = strip_bundle_entry_suffix(raw).to_ascii_lowercase();
        let parts: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() || (parts.len() == 1 && parts[0].len() < 2) {
            return;
        }
        self.max_dot_parts = self.max_dot_parts.max(parts.len());
        self.dot_boundary_firsts.insert(parts[0].to_string());
        self.dot_boundary_keys.insert(parts.join("."));
    }

    pub(super) fn matches_dot_boundary(&self, raw_name: &str) -> bool {
        if self.dot_boundary_keys.is_empty() {
            return false;
        }
        let entry_clean = strip_bundle_entry_suffix(raw_name).to_ascii_lowercase();
        let entry_parts: Vec<&str> = entry_clean.split('.').filter(|s| !s.is_empty()).collect();
        if entry_parts.is_empty() {
            return false;
        }
        for start in 0..entry_parts.len() {
            if !self.dot_boundary_firsts.contains(entry_parts[start]) {
                continue;
            }
            let max_len = self.max_dot_parts.min(entry_parts.len() - start);
            if max_len >= 1
                && entry_parts[start].len() >= 2
                && self.dot_boundary_keys.contains(entry_parts[start])
            {
                return true;
            }
            if max_len >= 2 {
                let mut buf = String::from(entry_parts[start]);
                for part in &entry_parts[start + 1..start + max_len] {
                    buf.push('.');
                    buf.push_str(part);
                    if self.dot_boundary_keys.contains(&buf) {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    pub(super) fn matches_dot_boundary_or_token(&self, raw_name: &str) -> bool {
        self.matches_dot_boundary(raw_name)
            || extract_app_tokens(raw_name)
                .iter()
                .any(|tok| self.tokens.contains(tok))
    }

    pub(super) fn shares_bundle_product_prefix(&self, raw_name: &str) -> bool {
        if self.clean_bundle_ids.is_empty() || !raw_name.contains('.') {
            return false;
        }
        let a_clean = strip_trailing_channel_from_bundle_id(raw_name);
        let a_parts: Vec<&str> = a_clean.split('.').filter(|s| !s.is_empty()).collect();
        if a_parts.len() < 2 {
            return false;
        }
        if self.clean_bundle_ids.contains(&a_clean) {
            return true;
        }
        if a_parts.len() >= 3 {
            let p3 = format!("{}.{}.{}", a_parts[0], a_parts[1], a_parts[2]);
            if self.bundle_prefix3.contains(&p3) {
                return true;
            }
        }
        let p2 = format!("{}.{}", a_parts[0], a_parts[1]);
        if !self.bundle_prefix2_any.contains(&p2) {
            return false;
        }
        let a_last = a_parts.last().copied().unwrap_or_default();
        if CHANNEL_SUFFIXES.contains(&a_last) || self.bundle_prefix2_with_channel_last.contains(&p2)
        {
            return true;
        }
        let (a_base, _) = extract_channel_and_base(a_last);
        a_base.len() >= 2
            && self
                .bundle_prefix2_last_base
                .contains(&format!("{p2}\0{a_base}"))
    }

    pub(super) fn matches_name_or_token(&self, raw_name: &str) -> bool {
        if extract_app_tokens(raw_name)
            .iter()
            .any(|tok| self.tokens.contains(tok))
        {
            return true;
        }

        let raw_lower = raw_name.to_ascii_lowercase();
        let raw_stem = Path::new(&raw_lower)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&raw_lower);
        if self.exact_raw_names.contains(&raw_lower) || self.exact_raw_names.contains(raw_stem) {
            return true;
        }

        let entry_full = normalize_token(raw_name);
        if self.exact_norms.contains(&entry_full) {
            return true;
        }

        extract_app_tokens_with_min_len(raw_name, 2)
            .iter()
            .any(|tok| self.exact_norms.contains(tok))
    }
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

pub(crate) fn path_install_timestamp(path: &Path) -> Option<DateTime<Utc>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let st = meta.created().or_else(|_| meta.modified()).ok()?;
    Some(DateTime::<Utc>::from(st))
}

fn is_broad_install_root(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "/applications" | "/system/applications" | "/usr" | "/usr/local" | "/opt" | "/windows"
    ) {
        return true;
    }
    // Windows drive root (`C:`) or shared top-level Windows directories.
    let bytes = lower.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    lower.ends_with(":/program files")
        || lower.ends_with(":/program files (x86)")
        || lower.ends_with(":/programdata")
        || lower.ends_with(":/windows")
        || lower.ends_with(":/users")
}

fn entry_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total: u64 = 0;
    for entry in WalkDir::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .skip_hidden(false)
        .follow_links(false)
    {
        let Ok(e) = entry else {
            continue;
        };
        if e.file_type().is_file()
            && let Ok(m) = e.metadata()
            && !broomie_platform::is_cloud_placeholder_metadata(&m)
        {
            total = total.saturating_add(m.len());
        }
    }
    total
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
        macos::collect_macos_app_bundles(tmp.path(), &mut apps);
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
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\app.ico,0"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\app.ico"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\plugin.dll,1"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\plugin.dll"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\driver.sys"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\driver.sys"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\uninstall.bat /quiet"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\uninstall.bat"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\uninstall.cmd --silent"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\uninstall.cmd"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\launcher,0"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\launcher"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
                r#"C:\Program Files\My App\launcher /S"#
            ),
            Some(PathBuf::from(r#"C:\Program Files\My App\launcher"#))
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(r#"msiexec /X{1234-5678}"#),
            None
        );
        assert_eq!(
            windows::extract_windows_executable_from_command(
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
            windows::expand_windows_env_vars(
                r"%path%\bin;%BROOMIE_UNSET_ENV_VAR_XYZ%\sub;%unclosed"
            ),
            format!(r"{path_val}\bin;%BROOMIE_UNSET_ENV_VAR_XYZ%\sub;%unclosed")
        );
        assert_eq!(
            windows::expand_windows_env_vars("no vars here"),
            "no vars here"
        );
        assert_eq!(
            windows::expand_windows_env_vars("%%literal%%"),
            "%%literal%%"
        );
    }

    #[test]
    fn installed_app_index_matches_linear_semantics_without_quadratic_scan() {
        let installed = vec![
            InstalledApp {
                name: "FooBar".to_string(),
                identifier: "com.foo.bar".to_string(),
                version: None,
                install_path: None,
                estimated_size_bytes: None,
                installed_at: None,
                source: AppSource::MacAppBundle,
            },
            InstalledApp {
                name: "AcmeNote Beta".to_string(),
                identifier: "com.acme.note.beta".to_string(),
                version: None,
                install_path: None,
                estimated_size_bytes: None,
                installed_at: None,
                source: AppSource::MacAppBundle,
            },
            InstalledApp {
                name: "Firefox Nightly".to_string(),
                identifier: "org.mozilla.nightly".to_string(),
                version: None,
                install_path: None,
                estimated_size_bytes: None,
                installed_at: None,
                source: AppSource::MacAppBundle,
            },
        ];

        let idx = InstalledAppIndex::new(&installed);

        // Dot-boundary checks
        assert!(idx.matches_dot_boundary("group.com.foo.bar.shared"));
        assert!(!idx.matches_dot_boundary("group.com.foo.barbaz"));
        assert!(!idx.matches_dot_boundary("mycom.foo.bar"));

        // Product-prefix sibling checks
        assert!(idx.shares_bundle_product_prefix("com.acme.note"));
        assert!(idx.shares_bundle_product_prefix("com.acme.note.nightly"));
        assert!(!idx.shares_bundle_product_prefix("org.mozilla.firefox"));
        assert!(idx.shares_bundle_product_prefix("org.mozilla.beta"));

        // Name & token checks
        assert!(idx.matches_name_or_token("FooBar"));
        assert!(idx.matches_name_or_token("com.foo.bar.savedState"));
        assert!(!idx.matches_name_or_token("com.unrelated.ghostapp"));
    }

    #[test]
    fn broad_install_roots_are_skipped_and_isolated_windows_home_skips_host_registry() {
        assert!(is_broad_install_root(Path::new("/")));
        assert!(is_broad_install_root(Path::new(r"C:\")));
        assert!(is_broad_install_root(Path::new(r"C:\Program Files\")));
        assert!(is_broad_install_root(Path::new(r"C:\Program Files (x86)")));
        assert!(is_broad_install_root(Path::new(r"C:\Windows")));
        assert!(!is_broad_install_root(Path::new(
            r"C:\Program Files\AcmeWidget"
        )));
        assert!(!is_broad_install_root(Path::new("/Applications/Foo.app")));

        let tmp = tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let win_profile = PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let apps = list_installed_apps(&win_profile, &paths).unwrap();
        assert!(
            apps.is_empty(),
            "synthetic test home must not scan host Windows Registry apps"
        );
    }

    fn make_test_app(
        name: &str,
        identifier: &str,
        install_path: Option<&str>,
        source: AppSource,
    ) -> InstalledApp {
        InstalledApp {
            name: name.to_string(),
            identifier: identifier.to_string(),
            version: Some("1.0.0".to_string()),
            install_path: install_path.map(PathBuf::from),
            estimated_size_bytes: None,
            installed_at: None,
            source,
        }
    }

    #[test]
    fn is_system_app_classifies_macos_windows_linux_and_excludes_third_party() {
        // macOS system apps
        let safari_sys = make_test_app(
            "Safari",
            "com.apple.Safari",
            Some("/System/Applications/Safari.app"),
            AppSource::MacAppBundle,
        );
        assert!(safari_sys.is_system_app());
        assert!(safari_sys.system_app_reason().is_some());

        let finder = make_test_app(
            "Finder",
            "com.apple.finder",
            Some("/System/Library/CoreServices/Finder.app"),
            AppSource::MacAppBundle,
        );
        assert!(finder.is_system_app());

        let cryptex_safari = make_test_app(
            "Safari",
            "com.apple.Safari",
            Some("/System/Cryptexes/App/System/Applications/Safari.app"),
            AppSource::MacAppBundle,
        );
        assert!(cryptex_safari.is_system_app());

        let apple_app_in_apps = make_test_app(
            "Music",
            "com.apple.Music",
            Some("/Applications/Music.app"),
            AppSource::MacAppBundle,
        );
        assert!(apple_app_in_apps.is_system_app());

        // Windows system apps
        let win_system_app = make_test_app(
            "Shell Experience Host",
            "Microsoft.Windows.ShellExperienceHost",
            Some(r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy"),
            AppSource::WindowsUninstall,
        );
        assert!(win_system_app.is_system_app());

        let win_control_panel = make_test_app(
            "Settings",
            "windows.immersivecontrolpanel",
            Some(r"C:\Windows\ImmersiveControlPanel"),
            AppSource::WindowsUninstall,
        );
        assert!(win_control_panel.is_system_app());

        let win_store_inbox = make_test_app(
            "Microsoft Store",
            "Microsoft.WindowsStore",
            Some(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22401.1401.0.0_x64__8wekyb3d8bbwe",
            ),
            AppSource::WindowsUninstall,
        );
        assert!(win_store_inbox.is_system_app());

        let win_edge = make_test_app(
            "Microsoft Edge",
            "Microsoft Edge",
            Some(r"C:\Program Files (x86)\Microsoft\Edge\Application"),
            AppSource::WindowsUninstall,
        );
        assert!(win_edge.is_system_app());

        // Linux system packages & core DE apps
        let linux_systemd = make_test_app("systemd", "systemd", None, AppSource::Pacman);
        assert!(linux_systemd.is_system_app());

        let linux_libc = make_test_app("libc6", "libc6", None, AppSource::Apt);
        assert!(linux_libc.is_system_app());

        let linux_settings = make_test_app(
            "Settings",
            "org.gnome.Settings",
            Some("/usr/share/applications/org.gnome.Settings.desktop"),
            AppSource::Other,
        );
        assert!(linux_settings.is_system_app());

        // Normal third-party apps MUST NOT be flagged as system apps
        let brave = make_test_app(
            "Brave Browser",
            "com.brave.Browser",
            Some("/Applications/Brave Browser.app"),
            AppSource::MacAppBundle,
        );
        assert!(!brave.is_system_app());
        assert!(brave.system_app_reason().is_none());

        let vscode = make_test_app(
            "Visual Studio Code",
            "com.microsoft.VSCode",
            Some("/Applications/Visual Studio Code.app"),
            AppSource::MacAppBundle,
        );
        assert!(!vscode.is_system_app());

        let linux_firefox = make_test_app(
            "Firefox",
            "firefox",
            Some("/usr/share/applications/firefox.desktop"),
            AppSource::Other,
        );
        assert!(!linux_firefox.is_system_app());

        let linux_code_pkg = make_test_app(
            "visual-studio-code-bin",
            "visual-studio-code-bin",
            None,
            AppSource::Pacman,
        );
        assert!(!linux_code_pkg.is_system_app());

        let win_third_party_uwp = make_test_app(
            "Spotify",
            "SpotifyAB.SpotifyMusic",
            Some(r"C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.2.3.0_x64__zpdnekdrzrea0"),
            AppSource::WindowsUninstall,
        );
        assert!(!win_third_party_uwp.is_system_app());
    }

    #[test]
    fn find_app_leftovers_discovers_all_app_junk_and_excludes_install_path_and_unrelated() {
        let tmp = tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let app_bundle = tmp.path().join("Applications/GhostNote.app");
        std::fs::create_dir_all(&app_bundle).unwrap();
        std::fs::write(app_bundle.join("Info.plist"), b"plist").unwrap();

        let sup_dir = tmp.path().join("Library/Application Support/GhostNote");
        let cache_dir = tmp.path().join("Library/Caches/com.example.ghostnote");
        let pref_plist = tmp
            .path()
            .join("Library/Preferences/com.example.ghostnote.plist");
        let container_dir = tmp.path().join("Library/Containers/com.example.ghostnote");
        let xdg_cfg = tmp.path().join(".config/GhostNote");
        let appdata_roaming = tmp.path().join("AppData/Roaming/GhostNote");
        let unrelated = tmp.path().join("Library/Application Support/GhostNotePro");

        for d in [
            &sup_dir,
            &cache_dir,
            &container_dir,
            &xdg_cfg,
            &appdata_roaming,
            &unrelated,
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("data.bin"), b"12345").unwrap();
        }
        std::fs::create_dir_all(pref_plist.parent().unwrap()).unwrap();
        std::fs::write(&pref_plist, b"prefs").unwrap();

        let target_app = make_test_app(
            "GhostNote",
            "com.example.ghostnote",
            Some(&app_bundle.to_string_lossy()),
            AppSource::MacAppBundle,
        );
        let sibling_app = make_test_app(
            "GhostNote Pro",
            "com.example.ghostnotepro",
            Some("/Applications/GhostNote Pro.app"),
            AppSource::MacAppBundle,
        );

        let leftovers =
            find_app_leftovers(&paths, &[target_app.clone(), sibling_app], &target_app).unwrap();

        assert!(leftovers.iter().any(|r| r.path == sup_dir));
        assert!(leftovers.iter().any(|r| r.path == cache_dir));
        assert!(leftovers.iter().any(|r| r.path == pref_plist));
        assert!(leftovers.iter().any(|r| r.path == container_dir));
        assert!(leftovers.iter().any(|r| r.path == xdg_cfg));
        assert!(leftovers.iter().any(|r| r.path == appdata_roaming));
        assert!(
            !leftovers.iter().any(|r| r.path == app_bundle),
            "main install bundle must not appear as a leftover"
        );
        assert!(
            !leftovers.iter().any(|r| r.path == unrelated),
            "unrelated sibling app data must not be matched"
        );
    }
}
