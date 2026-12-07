//! Cross-platform application privacy permissions auditor (F15c).
//!
//! Inspects Flatpak overrides on Linux, user TCC database on macOS (best-effort read-only),
//! and Windows `CapabilityAccessManager\ConsentStore` registry permissions.

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::path::Path;

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};

/// Privacy-sensitive OS capability category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionCategory {
    /// Full disk / all files access.
    FullDiskAccess,
    /// Camera / webcam access.
    Camera,
    /// Microphone / audio capture access.
    Microphone,
    /// Screen recording / screen capture access.
    ScreenRecording,
    /// Accessibility / input monitoring / synthetic control.
    Accessibility,
    /// Geolocation access.
    Location,
    /// Broad filesystem, host home, or library folder access.
    FilesAndFolders,
    /// Network socket / internet access.
    Network,
    /// Background execution permission.
    Background,
}

/// Single application privacy permission entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPermissionEntry {
    /// Application identifier (Flatpak app ID, macOS bundle ID/path, or Windows package/exe).
    pub app_id: String,
    /// Human-readable application name.
    pub app_name: String,
    /// Privacy capability category.
    pub category: PermissionCategory,
    /// Whether the permission is currently granted (`true`) or denied/revoked (`false`).
    pub granted: bool,
    /// Provenance label (e.g. `"flatpak-user-override"`, `"macos-tcc-user"`, `"windows-consent-store"`).
    pub source: String,
    /// Human-readable detail (e.g. `"filesystems=host"`, `"auth_value=2"`, `"ConsentStore=Allow"`).
    pub detail: String,
}

/// Aggregated cross-platform privacy permissions report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPermissionsReport {
    /// Discovered permission entries sorted by app name and category.
    pub entries: Vec<AppPermissionEntry>,
    /// Diagnostic / availability notes (e.g. FDA required to read `TCC.db`).
    pub source_notes: Vec<String>,
}

/// Audits application privacy permissions for the current platform using `paths` for
/// user-scoped directories (supporting synthetic test homes via [`StandardPaths::for_home`]).
#[must_use]
pub fn audit_privacy_permissions(paths: &StandardPaths) -> PrivacyPermissionsReport {
    let mut report = PrivacyPermissionsReport::default();

    #[cfg(target_os = "linux")]
    {
        collect_linux_flatpak_permissions(paths, &mut report);
    }
    #[cfg(target_os = "macos")]
    {
        collect_macos_tcc_permissions(paths, &mut report);
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_consent_store_permissions(paths, &mut report);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = paths;
        report
            .source_notes
            .push("Privacy permissions audit is unavailable on this platform.".to_string());
    }

    report.entries.sort_by(|a, b| {
        a.app_name
            .to_ascii_lowercase()
            .cmp(&b.app_name.to_ascii_lowercase())
            .then_with(|| a.app_id.cmp(&b.app_id))
            .then_with(|| a.source.cmp(&b.source))
    });

    report
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn is_real_home(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
}

// ---------------------------------------------------------------------------
// Linux: Flatpak user & system overrides
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn collect_linux_flatpak_permissions(paths: &StandardPaths, report: &mut PrivacyPermissionsReport) {
    let user_overrides = paths
        .home
        .join(".local")
        .join("share")
        .join("flatpak")
        .join("overrides");
    scan_flatpak_override_dir(&user_overrides, "flatpak-user-override", report);

    if is_real_home(&paths.home) {
        scan_flatpak_override_dir(
            Path::new("/var/lib/flatpak/overrides"),
            "flatpak-system-override",
            report,
        );
    }

    if report.entries.is_empty() && report.source_notes.is_empty() {
        report
            .source_notes
            .push("No Flatpak permission overrides found.".to_string());
    }
}

#[cfg(target_os = "linux")]
fn scan_flatpak_override_dir(dir: &Path, source: &str, report: &mut PrivacyPermissionsReport) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for item in entries.flatten() {
        let path = item.path();
        if !path.is_file() {
            continue;
        }
        let Some(app_id) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(content) = std::fs::read_to_string(&path) else {
            report.source_notes.push(format!(
                "Could not read Flatpak override {}",
                path.display()
            ));
            continue;
        };
        report
            .entries
            .extend(parse_flatpak_override(app_id, &content, source));
    }
}

/// Parses a Flatpak override INI file (`~/.local/share/flatpak/overrides/<app_id>`) into
/// [`AppPermissionEntry`] records, flagging broad host filesystem, socket, and device grants.
#[must_use]
pub fn parse_flatpak_override(
    app_id: &str,
    content: &str,
    source: &str,
) -> Vec<AppPermissionEntry> {
    let mut entries = Vec::new();
    let app_name = if app_id == "global" {
        "Flatpak Global Override".to_string()
    } else {
        app_id
            .rsplit('.')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(app_id)
            .to_string()
    };

    let mut section = String::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        if section == "[Context]" {
            for token in val.split(';').map(str::trim).filter(|t| !t.is_empty()) {
                let (granted, item) = if let Some(stripped) = token.strip_prefix('!') {
                    (false, stripped)
                } else {
                    (true, token)
                };

                match key {
                    "filesystems" => {
                        let detail = if is_broad_flatpak_filesystem(item) && granted {
                            format!("BROAD host filesystem grant: filesystems={token}")
                        } else {
                            format!("filesystems={token}")
                        };
                        entries.push(AppPermissionEntry {
                            app_id: app_id.to_string(),
                            app_name: app_name.clone(),
                            category: PermissionCategory::FilesAndFolders,
                            granted,
                            source: source.to_string(),
                            detail,
                        });
                    }
                    "sockets" => {
                        let lower = item.to_ascii_lowercase();
                        let category = match lower.as_str() {
                            "network" => Some(PermissionCategory::Network),
                            "pulseaudio" | "pipewire" => Some(PermissionCategory::Microphone),
                            "wayland" | "x11" | "fallback-x11" => {
                                Some(PermissionCategory::ScreenRecording)
                            }
                            _ => None,
                        };
                        if let Some(cat) = category {
                            entries.push(AppPermissionEntry {
                                app_id: app_id.to_string(),
                                app_name: app_name.clone(),
                                category: cat,
                                granted,
                                source: source.to_string(),
                                detail: format!("sockets={token}"),
                            });
                        }
                    }
                    "devices" => {
                        let lower = item.to_ascii_lowercase();
                        if lower == "all" {
                            entries.push(AppPermissionEntry {
                                app_id: app_id.to_string(),
                                app_name: app_name.clone(),
                                category: PermissionCategory::Camera,
                                granted,
                                source: source.to_string(),
                                detail: if granted {
                                    "BROAD device grant: devices=all (includes camera/input/raw /dev)".to_string()
                                } else {
                                    "devices=!all".to_string()
                                },
                            });
                        } else if lower == "dri" || lower == "kvm" {
                            entries.push(AppPermissionEntry {
                                app_id: app_id.to_string(),
                                app_name: app_name.clone(),
                                category: PermissionCategory::FilesAndFolders,
                                granted,
                                source: source.to_string(),
                                detail: format!("devices={token}"),
                            });
                        }
                    }
                    "shared" if item.eq_ignore_ascii_case("network") => {
                        entries.push(AppPermissionEntry {
                            app_id: app_id.to_string(),
                            app_name: app_name.clone(),
                            category: PermissionCategory::Network,
                            granted,
                            source: source.to_string(),
                            detail: format!("shared={token}"),
                        });
                    }
                    _ => {}
                }
            }
        } else if section == "[Session Bus Policy]" && key == "org.freedesktop.portal.Background" {
            let granted = !val.eq_ignore_ascii_case("none");
            entries.push(AppPermissionEntry {
                app_id: app_id.to_string(),
                app_name: app_name.clone(),
                category: PermissionCategory::Background,
                granted,
                source: source.to_string(),
                detail: format!("Session Bus {key}={val}"),
            });
        }
    }

    entries
}

fn is_broad_flatpak_filesystem(token: &str) -> bool {
    let base = token.split(':').next().unwrap_or(token).trim();
    matches!(base, "host" | "host-os" | "host-etc" | "home" | "/")
}

// ---------------------------------------------------------------------------
// macOS: Best-effort read-only TCC.db inspection & parser
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn collect_macos_tcc_permissions(paths: &StandardPaths, report: &mut PrivacyPermissionsReport) {
    let tcc_db = paths
        .home
        .join("Library")
        .join("Application Support")
        .join("com.apple.TCC")
        .join("TCC.db");

    if std::fs::symlink_metadata(&tcc_db).is_ok_and(|m| m.file_type().is_symlink() || !m.is_file())
    {
        report.source_notes.push(format!(
            "Refusing symlink or non-regular TCC database at {}",
            tcc_db.display()
        ));
        return;
    }

    if !tcc_db.exists() {
        report.source_notes.push(format!(
            "User TCC database not found at {}",
            tcc_db.display()
        ));
        return;
    }

    // Check read permission first without attempting privileged escalation.
    if let Err(err) = std::fs::File::open(&tcc_db) {
        report.source_notes.push(format!(
            "User TCC.db unreadable ({err}); grant Full Disk Access to inspect macOS TCC permissions."
        ));
        return;
    }

    let args = [
        std::ffi::OsStr::new("-readonly"),
        std::ffi::OsStr::new("-separator"),
        std::ffi::OsStr::new("|"),
        tcc_db.as_os_str(),
        std::ffi::OsStr::new("SELECT service, client, auth_value FROM access;"),
    ];
    let output = broomie_platform::run_command_bounded_os(
        "sqlite3",
        &args,
        &[],
        std::time::Duration::from_secs(3),
        4 * 1024 * 1024,
    );

    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            report
                .entries
                .extend(parse_tcc_access_lines(&text, "macos-tcc-user"));
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            report.source_notes.push(if stderr.is_empty() {
                "Unable to query user TCC.db (schema or permission restricted).".to_string()
            } else {
                format!("Unable to query user TCC.db: {stderr}")
            });
        }
        Err(err) => {
            report
                .source_notes
                .push(format!("sqlite3 unavailable for TCC.db inspection: {err}"));
        }
    }
}

/// Maps a macOS TCC `service` identifier to a [`PermissionCategory`] and human label.
#[must_use]
pub fn map_tcc_service_to_category(service: &str) -> Option<(PermissionCategory, &'static str)> {
    match service.trim() {
        "kTCCServiceSystemPolicyAllFiles" => {
            Some((PermissionCategory::FullDiskAccess, "Full Disk Access"))
        }
        "kTCCServiceCamera" => Some((PermissionCategory::Camera, "Camera")),
        "kTCCServiceMicrophone" => Some((PermissionCategory::Microphone, "Microphone")),
        "kTCCServiceScreenCapture" => {
            Some((PermissionCategory::ScreenRecording, "Screen Recording"))
        }
        "kTCCServiceAccessibility" | "kTCCServiceListenEvent" | "kTCCServicePostEvent" => {
            Some((PermissionCategory::Accessibility, "Accessibility"))
        }
        "kTCCServiceLocation" => Some((PermissionCategory::Location, "Location")),
        "kTCCServiceSystemPolicyDesktopFolder"
        | "kTCCServiceSystemPolicyDocumentsFolder"
        | "kTCCServiceSystemPolicyDownloadsFolder"
        | "kTCCServiceSystemPolicyRemovableVolumes"
        | "kTCCServiceSystemPolicyNetworkVolumes" => {
            Some((PermissionCategory::FilesAndFolders, "Files and Folders"))
        }
        _ => None,
    }
}

/// Parses pipe-delimited `service|client|auth_value` lines from macOS `TCC.db` `access` table.
#[must_use]
pub fn parse_tcc_access_lines(output: &str, source: &str) -> Vec<AppPermissionEntry> {
    let mut entries = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('|');
        let (Some(service), Some(client), Some(auth_str)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let service = service.trim();
        let client = client.trim();
        let auth = auth_str.trim();
        if client.is_empty() {
            continue;
        }

        let Some((category, label)) = map_tcc_service_to_category(service) else {
            continue;
        };

        let granted = matches!(
            auth.to_ascii_lowercase().as_str(),
            "2" | "3" | "allowed" | "true"
        );
        let app_name = derive_app_name_from_id(client);

        entries.push(AppPermissionEntry {
            app_id: client.to_string(),
            app_name,
            category,
            granted,
            source: source.to_string(),
            detail: format!("{label} ({service}, auth_value={auth})"),
        });
    }
    entries
}

// ---------------------------------------------------------------------------
// Windows: CapabilityAccessManager ConsentStore
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn collect_windows_consent_store_permissions(
    paths: &StandardPaths,
    report: &mut PrivacyPermissionsReport,
) {
    if !is_real_home(&paths.home) {
        return;
    }
    let root_key =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
    match broomie_platform::run_command_bounded(
        "reg",
        &["query", root_key, "/s"],
        &[],
        std::time::Duration::from_secs(3),
        4 * 1024 * 1024,
    ) {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            report.entries.extend(parse_windows_consent_store(&text));
        }
        Ok(out) => {
            report.source_notes.push(format!(
                "ConsentStore registry query returned status {}",
                out.status
            ));
        }
        Err(err) => {
            report.source_notes.push(format!(
                "Unable to query Windows ConsentStore via reg.exe: {err}"
            ));
        }
    }
}

/// Parses `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore" /s`
/// output into [`AppPermissionEntry`] records.
#[must_use]
pub fn parse_windows_consent_store(output: &str) -> Vec<AppPermissionEntry> {
    let mut entries = Vec::new();
    let mut current_key: Option<String> = None;

    for raw in output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("HKEY_") || trimmed.starts_with("HKCU\\") {
            current_key = Some(trimmed.to_string());
            continue;
        }

        let Some(ref key_path) = current_key else {
            continue;
        };
        if !trimmed.starts_with("Value") {
            continue;
        }
        let Some(after_type) = trimmed
            .find("REG_SZ")
            .map(|idx| trimmed[idx + "REG_SZ".len()..].trim())
        else {
            continue;
        };

        let lower_val = after_type.to_ascii_lowercase();
        let granted = match lower_val.as_str() {
            "allow" => true,
            "deny" => false,
            _ => continue,
        };

        let Some((category, capability, app_id)) = parse_consent_store_key_path(key_path) else {
            continue;
        };
        let app_name = derive_app_name_from_id(&app_id);

        entries.push(AppPermissionEntry {
            app_id,
            app_name,
            category,
            granted,
            source: "windows-consent-store".to_string(),
            detail: format!("Capability `{capability}` = {after_type}"),
        });
    }

    entries
}

fn parse_consent_store_key_path(key_path: &str) -> Option<(PermissionCategory, String, String)> {
    let marker = "ConsentStore\\";
    let pos = key_path.find(marker)?;
    let tail = &key_path[pos + marker.len()..];
    let mut parts = tail.split('\\').filter(|s| !s.is_empty());
    let capability = parts.next()?;
    let second = parts.next()?;
    let raw_app = if second.eq_ignore_ascii_case("NonPackaged") {
        parts.next()?
    } else {
        second
    };

    let category = match capability.to_ascii_lowercase().as_str() {
        "webcam" => PermissionCategory::Camera,
        "microphone" => PermissionCategory::Microphone,
        "location" => PermissionCategory::Location,
        "broadfilesystemaccess" | "documentslibrary" | "pictureslibrary" | "videoslibrary" => {
            PermissionCategory::FilesAndFolders
        }
        _ => return None,
    };

    // Windows ConsentStore encodes NonPackaged executable paths with `#` in place of `\`.
    let decoded_app = if second.eq_ignore_ascii_case("NonPackaged") {
        raw_app.replace('#', "\\")
    } else {
        raw_app.to_string()
    };

    Some((category, capability.to_string(), decoded_app))
}

fn derive_app_name_from_id(id: &str) -> String {
    if id.contains('\\') || id.contains('/') {
        let norm = id.replace('\\', "/");
        if let Some(fname) = norm.rsplit('/').next().filter(|s| !s.is_empty()) {
            return fname.to_string();
        }
    }
    if let Some((pkg, _publisher)) = id.split_once('_')
        && !pkg.is_empty()
    {
        return pkg.rsplit('.').next().unwrap_or(pkg).to_string();
    }
    id.rsplit('.')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcc_access_lines_handles_extra_columns_gracefully() {
        let entries = parse_tcc_access_lines(
            "kTCCServiceCamera|com.example.cam|2|extra_col\nkTCCServiceMicrophone|com.example.mic|0|extra\n",
            "macos-tcc-user",
        );
        assert_eq!(entries.len(), 2);
        assert!(entries[0].granted);
        assert!(!entries[1].granted);
    }
}
