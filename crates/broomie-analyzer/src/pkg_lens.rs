//! QDirStat-inspired package-aware 3-OS disk ownership lens (F22b / Wave 4B).
//!
//! Maps files under an inspected directory tree back to their owning OS packages across:
//! - Linux (`pacman`, `dpkg`, `rpm`/`zypper`, `apk`, `xbps`, `flatpak`, `snap`, `nix`)
//! - macOS (Homebrew `/opt/homebrew` & `/usr/local/Cellar`, `pkgutil`)
//! - Windows (`WinGet`, `Scoop`, `MSIX` / `WindowsApps`)
//!
//! so users can distinguish package-managed payloads from unpackaged caches, builds, manual
//! installs, and remnants.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;

use broomie_platform::is_cloud_placeholder_metadata;
pub use broomie_platform::normalize_usrmerge_path;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::DiskTreeNode;
use crate::error::AnalyzerError;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const PKG_QUERY_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const PKG_QUERY_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_TOP_N: usize = 50;

/// Aggregated disk usage attributed to a single OS package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDiskBucket {
    /// Owning package name.
    pub package_name: String,
    /// Package manager identifier (e.g. `"pacman"`, `"dpkg"`, `"rpm"`).
    pub manager: String,
    /// Number of files under the inspected root owned by this package.
    pub file_count: u64,
    /// Total bytes across those owned files.
    pub total_bytes: u64,
}

/// A file under the inspected root not owned by any tracked OS package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpackagedPathEntry {
    /// File path on disk.
    pub path: PathBuf,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Summary report separating package-owned disk usage from unpackaged files under `root`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageOwnershipReport {
    /// Inspected root directory.
    pub root: PathBuf,
    /// Active Linux package manager used (`"pacman"`, `"dpkg"`, `"rpm"`), if any.
    pub package_manager: Option<String>,
    /// Total regular files inspected under `root`.
    pub total_files: u64,
    /// Number of inspected files owned by an OS package.
    pub pkg_owned_files: u64,
    /// Total bytes across package-owned files.
    pub pkg_owned_bytes: u64,
    /// Number of inspected files not owned by any OS package.
    pub unpackaged_files: u64,
    /// Total bytes across unpackaged files.
    pub unpackaged_bytes: u64,
    /// Top packages ordered by `total_bytes` descending.
    pub top_packages: Vec<PackageDiskBucket>,
    /// Largest unpackaged files ordered by `size_bytes` descending.
    pub top_unpackaged: Vec<UnpackagedPathEntry>,
    /// Informational notes (e.g. non-Linux host, truncation, or unavailable package DB).
    pub notes: Vec<String>,
}

/// Parses `pacman -Ql` output (`<package> <path>`) into a `path -> package` map, skipping
/// directory entries ending with `/`.
#[must_use]
pub fn parse_pacman_qql_map(raw: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pkg, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let pkg = pkg.trim();
        let path_str = rest.trim_start();
        if pkg.is_empty() || !path_str.starts_with('/') {
            continue;
        }
        if path_str.len() > 1 && path_str.ends_with('/') {
            continue;
        }
        map.insert(PathBuf::from(path_str), pkg.to_string());
    }
    map
}

/// Parses `dpkg -S` output (`<pkg>[, <pkg2>]: </abs/path>`) into a `path -> package` map.
///
/// Handles architecture-qualified names (`libc6:amd64: /lib/...`), multi-owner comma lists
/// (selecting the first package), and safely skips `diversion` status lines.
#[must_use]
pub fn parse_dpkg_s_map(raw: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("diversion ")
            || trimmed.starts_with("local diversion ")
        {
            continue;
        }
        let Some(sep_idx) = trimmed.find(": /") else {
            continue;
        };
        let pkg_list = trimmed[..sep_idx].trim();
        let path_str = trimmed[sep_idx + 2..].trim();
        if pkg_list.is_empty() || !path_str.starts_with('/') {
            continue;
        }
        if path_str.len() > 1 && path_str.ends_with('/') {
            continue;
        }
        let pkgs: Vec<&str> = pkg_list.split(',').map(str::trim).collect();
        if pkgs
            .iter()
            .any(|p| p.is_empty() || p.contains(char::is_whitespace))
        {
            continue;
        }
        if let Some(&pkg) = pkgs.first() {
            map.insert(PathBuf::from(path_str), pkg.to_string());
        }
    }
    map
}

/// Parses `rpm` package-to-file output into a `path -> package` map.
///
/// Supports both `<pkg>\t</path>` / `<pkg> </path>` (from `rpm -qa --queryformat '[%{NAME}\t%{FILENAMES}\n]'`)
/// and grouped `<pkg>` header lines followed by `/abs/path` lines.
#[must_use]
pub fn parse_rpm_qal_map(raw: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    let mut current_pkg: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed == "(contains no files)"
            || trimmed == "(none)"
            || trimmed.ends_with("\t(none)")
        {
            continue;
        }

        if let Some(sep_idx) = trimmed.find(": /") {
            let pkg = trimmed[..sep_idx].trim();
            let path_str = trimmed[sep_idx + 2..].trim();
            if !pkg.is_empty() && !(path_str.len() > 1 && path_str.ends_with('/')) {
                map.insert(PathBuf::from(path_str), pkg.to_string());
            }
            continue;
        }

        if let Some((left, right)) = trimmed.split_once('\t').or_else(|| trimmed.split_once(' ')) {
            let pkg = left.trim();
            let path_str = right.trim_start();
            if !pkg.is_empty() && path_str.starts_with('/') {
                if !(path_str.len() > 1 && path_str.ends_with('/')) {
                    map.insert(PathBuf::from(path_str), pkg.to_string());
                }
                continue;
            }
        }

        if trimmed.starts_with('/') {
            if let Some(ref pkg) = current_pkg
                && !(trimmed.len() > 1 && trimmed.ends_with('/'))
            {
                map.insert(PathBuf::from(trimmed), pkg.clone());
            }
        } else if !trimmed.contains(char::is_whitespace) {
            current_pkg = Some(trimmed.to_string());
        }
    }

    map
}

/// Parses Alpine `apk info -L` (multi-line `<pkg> contains:` blocks) or `apk info --who-owns`
/// (`<path> is owned by <pkg>`) output into a `path -> package` map.
#[must_use]
pub fn parse_apk_files_map(raw: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    let mut current_pkg: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_pkg = None;
            continue;
        }
        if let Some((path_part, owner_part)) = trimmed.split_once(" is owned by ") {
            let p = path_part.trim();
            let pkg = owner_part.trim();
            if p.starts_with('/') && !pkg.is_empty() {
                map.insert(PathBuf::from(p), pkg.to_string());
            }
            continue;
        }
        if let Some(pkg_raw) = trimmed.strip_suffix(" contains:") {
            let pkg = pkg_raw.trim();
            current_pkg = (!pkg.is_empty()).then(|| pkg.to_string());
            continue;
        }
        if let Some(ref pkg) = current_pkg {
            let abs = if trimmed.starts_with('/') {
                trimmed.to_string()
            } else {
                format!("/{trimmed}")
            };
            if abs.len() > 1 && !abs.ends_with('/') {
                map.insert(PathBuf::from(abs), pkg.clone());
            }
        }
    }
    map
}

/// Parses Void Linux `xbps-query -o` (`<path>: <pkg>` / `<path> -> <pkg>`) or `xbps-query -f`
/// (`<pkg>\t</path>`) output into a `path -> package` map.
#[must_use]
pub fn parse_xbps_files_map(raw: &str) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((left, right)) = trimmed.split_once('\t') {
            let pkg = left.trim();
            let path_str = right.trim();
            if !pkg.is_empty()
                && path_str.starts_with('/')
                && !(path_str.len() > 1 && path_str.ends_with('/'))
            {
                map.insert(PathBuf::from(path_str), pkg.to_string());
                continue;
            }
        }
        if let Some((path_part, rest)) = trimmed
            .split_once(": ")
            .or_else(|| trimmed.split_once(" -> "))
        {
            let path_str = path_part.trim();
            let pkg = rest.split([' ', '(']).next().map(str::trim).unwrap_or("");
            if path_str.starts_with('/')
                && !pkg.is_empty()
                && !(path_str.len() > 1 && path_str.ends_with('/'))
            {
                map.insert(PathBuf::from(path_str), pkg.to_string());
            }
        }
    }
    map
}

/// Parses openSUSE `zypper` / `rpm` package-to-file output (delegating to [`parse_rpm_qal_map`]).
#[must_use]
pub fn parse_zypper_rpm_map(raw: &str) -> HashMap<PathBuf, String> {
    parse_rpm_qal_map(raw)
}

/// Extracts the owning Flatpak app/runtime ID from a system or user Flatpak installation path.
#[must_use]
pub fn parse_flatpak_owner_from_path(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let norm = raw.replace('\\', "/");
    for marker in [
        "/var/lib/flatpak/app/",
        "/var/lib/flatpak/runtime/",
        "/.local/share/flatpak/app/",
        "/.local/share/flatpak/runtime/",
    ] {
        if let Some(rest) = norm.split(marker).nth(1) {
            let id = rest.split('/').next().map(str::trim).unwrap_or("");
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// Extracts the owning Snap package name from a `/snap/<pkg>/<rev>/...` path.
#[must_use]
pub fn parse_snap_owner_from_path(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let norm = raw.replace('\\', "/");
    let rest = norm.strip_prefix("/snap/")?;
    let pkg = rest.split('/').next().map(str::trim).unwrap_or("");
    if pkg.is_empty() || matches!(pkg, "bin" | "README") {
        None
    } else {
        Some(pkg.to_string())
    }
}

/// Extracts the owning Nix derivation name from a `/nix/store/<32-char-hash>-<name>/...` path.
#[must_use]
pub fn parse_nix_owner_from_path(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let norm = raw.replace('\\', "/");
    let rest = norm.strip_prefix("/nix/store/")?;
    let store_entry = rest.split('/').next().unwrap_or("");
    let (hash, name) = store_entry.split_once('-')?;
    if hash.len() >= 16 && !name.is_empty() {
        Some(name.to_string())
    } else {
        None
    }
}

/// Infers ownership for container/store package paths (`/nix/store`, `/snap`, Flatpak).
#[must_use]
pub fn classify_special_linux_path_owner(path: &Path) -> Option<(&'static str, String)> {
    if let Some(pkg) = parse_flatpak_owner_from_path(path) {
        return Some(("flatpak", pkg));
    }
    if let Some(pkg) = parse_snap_owner_from_path(path) {
        return Some(("snap", pkg));
    }
    if let Some(pkg) = parse_nix_owner_from_path(path) {
        return Some(("nix", pkg));
    }
    None
}

/// Parses `flatpak list --columns=application,version` TSV/whitespace output into app IDs.
#[must_use]
pub fn parse_flatpak_installed_ids(raw: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Application ID") {
            continue;
        }
        if let Some(id) = trimmed.split(['\t', ' ']).next().map(str::trim)
            && !id.is_empty()
            && !id.eq_ignore_ascii_case("application")
            && id.contains('.')
        {
            ids.push(id.to_string());
        }
    }
    ids
}

/// Parses `snap list` output into installed snap package names.
#[must_use]
pub fn parse_snap_installed_names(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Name ") || trimmed.starts_with("Name\t") {
            continue;
        }
        if let Some(name) = trimmed.split_whitespace().next()
            && !name.is_empty()
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Lexically strips Windows verbatim `\\?\` prefix and normalizes slashes to `/` for
/// host-independent cross-OS parsing.
fn lexical_norm_slashes(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else if let Some(unc) = raw.strip_prefix("//?/UNC/") {
        format!("//{unc}")
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
}

/// Lexically normalizes macOS firmlink/symlink prefixes (`/private/var` -> `/var`,
/// `/private/tmp` -> `/tmp`, `/private/etc` -> `/etc`) without filesystem syscalls.
#[must_use]
pub fn normalize_macos_private_prefix(path: &Path) -> PathBuf {
    let norm = lexical_norm_slashes(path);
    for (src, dst) in [
        ("/private/var/", "/var/"),
        ("/private/tmp/", "/tmp/"),
        ("/private/etc/", "/etc/"),
    ] {
        if let Some(rest) = norm.strip_prefix(src) {
            return PathBuf::from(format!("{dst}{rest}"));
        }
    }
    if norm == "/private/var" {
        return PathBuf::from("/var");
    }
    if norm == "/private/tmp" {
        return PathBuf::from("/tmp");
    }
    if norm == "/private/etc" {
        return PathBuf::from("/etc");
    }
    PathBuf::from(norm)
}

/// Extracts the owning Homebrew formula or cask name from `/opt/homebrew/Cellar`,
/// `/usr/local/Cellar`, `/opt/homebrew/Caskroom`, or `/usr/local/Caskroom` paths.
#[must_use]
pub fn parse_homebrew_cellar_owner_from_path(path: &Path) -> Option<String> {
    let norm = lexical_norm_slashes(path);
    let norm_no_priv = norm.strip_prefix("/private").unwrap_or(&norm);
    for marker in [
        "/opt/homebrew/Cellar/",
        "/usr/local/Cellar/",
        "/opt/homebrew/Caskroom/",
        "/usr/local/Caskroom/",
        "/home/linuxbrew/.linuxbrew/Cellar/",
    ] {
        if let Some(rest) = norm_no_priv.split(marker).nth(1) {
            let pkg = rest.split('/').next().map(str::trim).unwrap_or("");
            if !pkg.is_empty() && !pkg.starts_with('.') {
                return Some(pkg.to_string());
            }
        }
    }
    None
}

/// Parses `pkgutil --pkgs` output into installed macOS package receipt IDs.
#[must_use]
pub fn parse_pkgutil_pkgs(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

/// Parses `pkgutil --pkg-info <id>` output (`volume:` and `location:`) into an install prefix.
#[must_use]
pub fn parse_pkgutil_pkg_info_prefix(raw: &str) -> Option<PathBuf> {
    let mut volume: Option<String> = None;
    let mut location: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("volume:") {
            let val = v.trim();
            if !val.is_empty() {
                volume = Some(val.to_string());
            }
        } else if let Some(l) = trimmed.strip_prefix("location:") {
            let val = l.trim();
            if !val.is_empty() {
                location = Some(val.to_string());
            }
        }
    }
    let vol = volume.unwrap_or_else(|| "/".to_string());
    let vol_clean = if vol == "/" {
        String::new()
    } else {
        vol.trim_end_matches('/').to_string()
    };
    let loc = location.unwrap_or_default();
    let loc_clean = loc.trim_matches('/');
    if vol_clean.is_empty() && loc_clean.is_empty() {
        Some(PathBuf::from("/"))
    } else if loc_clean.is_empty() {
        Some(PathBuf::from(vol_clean))
    } else {
        Some(PathBuf::from(format!("{vol_clean}/{loc_clean}")))
    }
}

/// Parses `pkgutil --only-files --files <id>` lines relative to `install_prefix` into a
/// `path -> pkg_id` ownership map.
#[must_use]
pub fn parse_pkgutil_files_map(
    pkg_id: &str,
    install_prefix: &Path,
    raw_files: &str,
) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    let pkg = pkg_id.trim();
    if pkg.is_empty() {
        return map;
    }
    let prefix_norm = lexical_norm_slashes(install_prefix);
    let prefix_trimmed = prefix_norm.trim_end_matches('/');

    for line in raw_files.lines() {
        let rel = line.trim().trim_start_matches("./");
        if rel.is_empty() || rel.ends_with('/') {
            continue;
        }
        let rel_clean = rel.trim_start_matches('/');
        let full = if prefix_trimmed.is_empty() || prefix_trimmed == "/" {
            format!("/{rel_clean}")
        } else {
            format!("{prefix_trimmed}/{rel_clean}")
        };
        map.insert(PathBuf::from(full), pkg.to_string());
    }
    map
}

/// Infers macOS package ownership from Homebrew Cellar/Caskroom paths.
#[must_use]
pub fn classify_special_macos_path_owner(path: &Path) -> Option<(&'static str, String)> {
    parse_homebrew_cellar_owner_from_path(path).map(|pkg| ("homebrew", pkg))
}

/// Extracts the owning Scoop package name from a `.../scoop/apps/<app>/<version>/...` path.
#[must_use]
pub fn parse_scoop_owner_from_path(path: &Path) -> Option<String> {
    let norm = lexical_norm_slashes(path);
    let lower = norm.to_ascii_lowercase();
    let marker = "/scoop/apps/";
    let idx = lower.find(marker)?;
    let rest = &norm[idx + marker.len()..];
    let app = rest.split('/').next().map(str::trim).unwrap_or("");
    if app.is_empty() || app.eq_ignore_ascii_case("scoop") {
        None
    } else {
        Some(app.to_string())
    }
}

/// Extracts the owning WinGet package ID from a
/// `.../AppData/Local/Microsoft/WinGet/Packages/<PackageId>_<Source>/...` path.
#[must_use]
pub fn parse_winget_owner_from_path(path: &Path) -> Option<String> {
    let norm = lexical_norm_slashes(path);
    let lower = norm.to_ascii_lowercase();
    let marker = "/microsoft/winget/packages/";
    let idx = lower.find(marker)?;
    let rest = &norm[idx + marker.len()..];
    let pkg_dir = rest.split('/').next().map(str::trim).unwrap_or("");
    if pkg_dir.is_empty() {
        return None;
    }
    let clean_id = pkg_dir
        .split("_Microsoft.Winget.Source_")
        .next()
        .unwrap_or(pkg_dir)
        .trim();
    if clean_id.is_empty() {
        None
    } else {
        Some(clean_id.to_string())
    }
}

/// Parses `winget list` tabular stdout into installed WinGet package IDs.
#[must_use]
pub fn parse_winget_list_ids(raw: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let mut id_col_byte: Option<usize> = None;
    let mut past_sep = false;

    for raw_line in raw.lines() {
        let untrimmed = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim_end();
        let trimmed = untrimmed.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !past_sep && id_col_byte.is_none() {
            let lower = untrimmed.to_ascii_lowercase();
            if lower.contains("name")
                && let Some(pos) = lower.find(" id ")
            {
                id_col_byte = Some(pos + 1);
                continue;
            }
        }
        if trimmed.len() >= 10 && trimmed.chars().all(|c| c == '-' || c == ' ') {
            past_sep = true;
            continue;
        }
        if !past_sep {
            continue;
        }
        let candidate_id = if let Some(col_idx) = id_col_byte
            && untrimmed.len() > col_idx
        {
            let mut slice = untrimmed.get(col_idx..).unwrap_or("");
            if col_idx > 0
                && untrimmed
                    .as_bytes()
                    .get(col_idx - 1)
                    .is_some_and(|b| !b.is_ascii_whitespace())
            {
                // Name overflowed past the `Id` column start; skip remainder of current token.
                if let Some(ws) = slice.find(char::is_whitespace) {
                    slice = &slice[ws..];
                } else {
                    slice = "";
                }
            }
            slice.split_whitespace().next().unwrap_or("")
        } else {
            let cols: Vec<&str> = trimmed
                .split("  ")
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect();
            cols.get(1).copied().unwrap_or("")
        };
        if !candidate_id.is_empty()
            && !candidate_id.contains(' ')
            && seen.insert(candidate_id.to_ascii_lowercase())
        {
            ids.push(candidate_id.to_string());
        }
    }
    ids
}

/// Extracts the owning MSIX/AppX package name from a
/// `.../Program Files/WindowsApps/<PackageFullName>/...` path.
#[must_use]
pub fn parse_msix_owner_from_path(path: &Path) -> Option<String> {
    let norm = lexical_norm_slashes(path);
    let lower = norm.to_ascii_lowercase();
    let marker = "/windowsapps/";
    let idx = lower.find(marker)?;
    let rest = &norm[idx + marker.len()..];
    let folder = rest.split('/').next().map(str::trim).unwrap_or("");
    if folder.is_empty()
        || folder.eq_ignore_ascii_case("deleted")
        || folder.eq_ignore_ascii_case("mutable")
        || folder.eq_ignore_ascii_case("mutablebackup")
        || folder.eq_ignore_ascii_case("deletedalluserpackages")
    {
        return None;
    }
    let name = folder.split('_').next().map(str::trim).unwrap_or("");
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Parses `Get-AppxPackage | Select-Object Name,PackageFullName,InstallLocation | ConvertTo-Json`
/// output into `(normalized_install_location, package_name)` prefix pairs.
#[must_use]
pub fn parse_msix_appx_install_locations(raw: &str) -> Vec<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let is_framework = obj
            .get("IsFramework")
            .or_else(|| obj.get("isFramework"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if is_framework {
            continue;
        }
        let name = obj
            .get("Name")
            .or_else(|| obj.get("name"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let loc = obj
            .get("InstallLocation")
            .or_else(|| obj.get("installLocation"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if name.is_empty() || loc.is_empty() {
            continue;
        }
        let norm_loc = lexical_norm_slashes(Path::new(loc))
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if !norm_loc.is_empty() {
            out.push((norm_loc, name.to_string()));
        }
    }
    out
}

/// Infers Windows package ownership from Scoop, WinGet Packages, or MSIX `WindowsApps` paths.
#[must_use]
pub fn classify_special_windows_path_owner(path: &Path) -> Option<(&'static str, String)> {
    if let Some(pkg) = parse_scoop_owner_from_path(path) {
        return Some(("scoop", pkg));
    }
    if let Some(pkg) = parse_winget_owner_from_path(path) {
        return Some(("winget", pkg));
    }
    if let Some(pkg) = parse_msix_owner_from_path(path) {
        return Some(("msix", pkg));
    }
    None
}

/// Classifies an arbitrary list of `(path, size_bytes)` entries against a pre-parsed package
/// `owner_map` (with automatic `usrmerge` `/bin` <-> `/usr/bin`, macOS `/private/var` <-> `/var`,
/// and Windows case-insensitive slash normalization), returning top `top_n` package buckets and
/// unpackaged files.
#[must_use]
pub fn classify_tree_package_ownership(
    root: &Path,
    files: &[(PathBuf, u64)],
    owner_map: &HashMap<PathBuf, String>,
    manager_name: Option<&str>,
    top_n: usize,
) -> PackageOwnershipReport {
    let mgr_label = manager_name.unwrap_or("unknown");
    let mut norm_owner_map: HashMap<PathBuf, &str> = HashMap::with_capacity(owner_map.len());
    let mut win_lower_map: HashMap<String, &str> = HashMap::new();
    for (k, v) in owner_map {
        let usr_norm = normalize_usrmerge_path(k);
        let priv_norm = normalize_macos_private_prefix(&usr_norm);
        norm_owner_map.entry(usr_norm).or_insert(v.as_str());
        norm_owner_map.entry(priv_norm).or_insert(v.as_str());
        let win_key = lexical_norm_slashes(k).to_ascii_lowercase();
        win_lower_map.entry(win_key).or_insert(v.as_str());
    }

    let mut pkg_owned_files = 0u64;
    let mut pkg_owned_bytes = 0u64;
    let mut unpackaged_files = 0u64;
    let mut unpackaged_bytes = 0u64;
    let mut pkg_buckets: HashMap<&str, (u64, u64)> = HashMap::new();
    let mut unpackaged = Vec::new();

    for (path, size_bytes) in files {
        let owner = owner_map
            .get(path)
            .map(String::as_str)
            .or_else(|| {
                let norm = normalize_usrmerge_path(path);
                let priv_norm = normalize_macos_private_prefix(&norm);
                owner_map
                    .get(&norm)
                    .map(String::as_str)
                    .or_else(|| owner_map.get(&priv_norm).map(String::as_str))
                    .or_else(|| norm_owner_map.get(&norm).copied())
                    .or_else(|| norm_owner_map.get(&priv_norm).copied())
            })
            .or_else(|| {
                let win_key = lexical_norm_slashes(path).to_ascii_lowercase();
                win_lower_map.get(&win_key).copied()
            });
        if let Some(pkg) = owner {
            pkg_owned_files += 1;
            pkg_owned_bytes = pkg_owned_bytes.saturating_add(*size_bytes);
            let entry = pkg_buckets.entry(pkg).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(*size_bytes);
        } else {
            unpackaged_files += 1;
            unpackaged_bytes = unpackaged_bytes.saturating_add(*size_bytes);
            unpackaged.push(UnpackagedPathEntry {
                path: path.clone(),
                size_bytes: *size_bytes,
            });
        }
    }

    let mut top_packages: Vec<PackageDiskBucket> = pkg_buckets
        .into_iter()
        .map(|(pkg, (file_count, total_bytes))| PackageDiskBucket {
            package_name: pkg.to_string(),
            manager: mgr_label.to_string(),
            file_count,
            total_bytes,
        })
        .collect();
    top_packages.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    top_packages.truncate(top_n);

    unpackaged.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    unpackaged.truncate(top_n);

    PackageOwnershipReport {
        root: root.to_path_buf(),
        package_manager: manager_name.map(str::to_string),
        total_files: files.len() as u64,
        pkg_owned_files,
        pkg_owned_bytes,
        unpackaged_files,
        unpackaged_bytes,
        top_packages,
        top_unpackaged: unpackaged,
        notes: Vec::new(),
    }
}

/// Collects regular `(path, apparent_bytes)` entries from an already-scanned [`DiskTreeNode`]
/// without re-walking the filesystem, capped at `max_files`.
pub fn collect_files_from_disk_tree(
    tree: &DiskTreeNode,
    max_files: usize,
    cancel: &CancellationToken,
) -> Result<(Vec<(PathBuf, u64)>, bool), AnalyzerError> {
    let mut files = Vec::new();
    let mut truncated = false;
    let mut stack = vec![tree];

    while let Some(node) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if node.is_dir {
            for child in node.children.iter().rev() {
                stack.push(child);
            }
        } else {
            if files.len() >= max_files {
                truncated = true;
                break;
            }
            files.push((node.path.clone(), node.apparent_bytes.max(node.size_bytes)));
        }
    }

    Ok((files, truncated))
}

fn build_pkg_lens_parallelism() -> jwalk::Parallelism {
    if rayon::current_thread_index().is_some() {
        return jwalk::Parallelism::Serial;
    }
    match crate::shared_walk_pool() {
        Some(pool) => jwalk::Parallelism::RayonExistingPool {
            pool: std::sync::Arc::clone(pool),
            busy_timeout: None,
        },
        None => jwalk::Parallelism::Serial,
    }
}

/// Walks `root` with parallel `jwalk` (capped at `max_files`) and classifies file ownership
/// against the active OS package database (`pacman`, `dpkg`, `rpm`/`zypper`, `apk`, `xbps`,
/// `flatpak`, `snap`, `nix` on Linux; Homebrew + `pkgutil` on macOS; `WinGet` / `Scoop` / `MSIX`
/// on Windows).
///
/// Strictly preserves `follow_links(false)` and `is_cloud_placeholder_metadata` checks so
/// iCloud/OneDrive dataless placeholders are never hydrated.
pub fn inspect_package_disk_ownership(
    root: &Path,
    max_files: usize,
    cancel: &CancellationToken,
) -> Result<PackageOwnershipReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let meta = std::fs::symlink_metadata(root).map_err(|err| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !meta.is_dir() {
        return Err(AnalyzerError::InvalidRoot {
            path: root.to_path_buf(),
            reason: "target root is not a directory".to_string(),
        });
    }

    let mut files = Vec::new();
    let mut truncated = false;

    for item in WalkDir::new(root)
        .parallelism(build_pkg_lens_parallelism())
        .skip_hidden(false)
        .follow_links(false)
    {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(entry) = item else {
            continue;
        };
        let ft = entry.file_type();
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let Ok(file_meta) = entry.metadata() else {
            continue;
        };
        if file_meta.file_type().is_symlink()
            || !file_meta.is_file()
            || is_cloud_placeholder_metadata(&file_meta)
        {
            continue;
        }
        if files.len() >= max_files {
            truncated = true;
            break;
        }
        files.push((entry.path(), file_meta.len()));
    }

    classify_collected_files_for_host(root, files, max_files, truncated, cancel)
}

/// Fast path reusing an already-scanned [`DiskTreeNode`] to compute [`PackageOwnershipReport`]
/// without re-walking the filesystem.
pub fn inspect_package_disk_ownership_from_tree(
    tree: &DiskTreeNode,
    max_files: usize,
    cancel: &CancellationToken,
) -> Result<PackageOwnershipReport, AnalyzerError> {
    let (files, truncated) = collect_files_from_disk_tree(tree, max_files, cancel)?;
    classify_collected_files_for_host(&tree.path, files, max_files, truncated, cancel)
}

fn classify_collected_files_for_host(
    root: &Path,
    files: Vec<(PathBuf, u64)>,
    max_files: usize,
    truncated: bool,
    cancel: &CancellationToken,
) -> Result<PackageOwnershipReport, AnalyzerError> {
    let PackageOwnerQuery {
        mut manager_name,
        mut owner_map,
        prefix_owners,
        mut notes,
    } = query_os_package_owners(cancel)?;

    if !prefix_owners.is_empty() {
        let prefix_map: HashMap<&str, &str> = prefix_owners
            .iter()
            .map(|(prefix, pkg)| (prefix.as_str(), pkg.as_str()))
            .collect();
        for (path, _) in &files {
            if !owner_map.contains_key(path) {
                let norm_lower = lexical_norm_slashes(path).to_ascii_lowercase();
                let mut cur = norm_lower.as_str();
                loop {
                    if let Some(&pkg) = prefix_map.get(cur) {
                        owner_map.insert(path.clone(), pkg.to_string());
                        break;
                    }
                    let Some((parent, _)) = cur.rsplit_once('/') else {
                        break;
                    };
                    if parent.is_empty() {
                        break;
                    }
                    cur = parent;
                }
            }
        }
    }

    if cfg!(target_os = "linux") {
        let mut store_mgr: Option<&'static str> = None;
        for (path, _) in &files {
            if !owner_map.contains_key(path)
                && let Some((mgr, pkg)) = classify_special_linux_path_owner(path)
            {
                owner_map.insert(path.clone(), pkg);
                if store_mgr.is_none() {
                    store_mgr = Some(mgr);
                }
            }
        }
        if manager_name.is_none()
            && let Some(mgr) = store_mgr
        {
            manager_name = Some(mgr.to_string());
        }
    } else if cfg!(target_os = "macos") {
        let mut mac_mgr: Option<&'static str> = None;
        for (path, _) in &files {
            if !owner_map.contains_key(path)
                && let Some((mgr, pkg)) = classify_special_macos_path_owner(path)
            {
                owner_map.insert(path.clone(), pkg);
                if mac_mgr.is_none() {
                    mac_mgr = Some(mgr);
                }
            }
        }
        if manager_name.is_none()
            && let Some(mgr) = mac_mgr
        {
            manager_name = Some(mgr.to_string());
        }
    } else if cfg!(target_os = "windows") {
        let mut win_mgr: Option<&'static str> = None;
        for (path, _) in &files {
            if !owner_map.contains_key(path)
                && let Some((mgr, pkg)) = classify_special_windows_path_owner(path)
            {
                owner_map.insert(path.clone(), pkg);
                if win_mgr.is_none() {
                    win_mgr = Some(mgr);
                }
            }
        }
        if manager_name.is_none()
            && let Some(mgr) = win_mgr
        {
            manager_name = Some(mgr.to_string());
        }
    }

    if truncated {
        notes.push(format!(
            "Scan truncated at max_files limit ({max_files} files)."
        ));
    }

    let mut report = classify_tree_package_ownership(
        root,
        &files,
        &owner_map,
        manager_name.as_deref(),
        DEFAULT_TOP_N,
    );
    report.notes = notes;
    Ok(report)
}

struct PackageOwnerQuery {
    manager_name: Option<String>,
    owner_map: HashMap<PathBuf, String>,
    prefix_owners: Vec<(String, String)>,
    notes: Vec<String>,
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

#[cfg(target_os = "linux")]
fn query_os_package_owners(cancel: &CancellationToken) -> Result<PackageOwnerQuery, AnalyzerError> {
    struct Probe<'a> {
        name: &'a str,
        bin: &'a str,
        args: &'a [&'a str],
        parser: fn(&str) -> HashMap<PathBuf, String>,
    }

    const PROBES: &[Probe<'_>] = &[
        Probe {
            name: "pacman",
            bin: "pacman",
            args: &["-Ql"],
            parser: parse_pacman_qql_map,
        },
        Probe {
            name: "dpkg",
            bin: "dpkg",
            args: &["-S", "/"],
            parser: parse_dpkg_s_map,
        },
        Probe {
            name: "rpm",
            bin: "rpm",
            args: &["-qa", "--queryformat", "[%{NAME}\t%{FILENAMES}\n]"],
            parser: parse_rpm_qal_map,
        },
        Probe {
            name: "apk",
            bin: "apk",
            args: &["info", "-L"],
            parser: parse_apk_files_map,
        },
        Probe {
            name: "xbps",
            bin: "xbps-query",
            args: &["-o", "/*"],
            parser: parse_xbps_files_map,
        },
    ];

    let mut fallback_empty: Option<PackageOwnerQuery> = None;
    for probe in PROBES {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if !command_exists(probe.bin) {
            continue;
        }
        let effective_name = if probe.name == "rpm" && command_exists("zypper") {
            "zypper"
        } else {
            probe.name
        };
        match broomie_platform::run_command_bounded(
            probe.bin,
            probe.args,
            &[("LC_ALL", "C")],
            PKG_QUERY_TIMEOUT,
            PKG_QUERY_MAX_BYTES,
        ) {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let map = (probe.parser)(&text);
                if !map.is_empty() {
                    let mut notes = Vec::new();
                    if !out.status.success() {
                        notes.push(format!(
                            "{} exited with non-zero status ({:?}); ownership map may be partial.",
                            probe.bin,
                            out.status.code()
                        ));
                    }
                    return Ok(PackageOwnerQuery {
                        manager_name: Some(effective_name.to_string()),
                        owner_map: map,
                        prefix_owners: Vec::new(),
                        notes,
                    });
                }
                if fallback_empty.is_none() {
                    let mut notes = Vec::new();
                    if !out.status.success() {
                        notes.push(format!(
                            "{} exited with non-zero status ({:?}); ownership map may be incomplete.",
                            probe.bin,
                            out.status.code()
                        ));
                    }
                    fallback_empty = Some(PackageOwnerQuery {
                        manager_name: Some(effective_name.to_string()),
                        owner_map: map,
                        prefix_owners: Vec::new(),
                        notes,
                    });
                }
            }
            Err(err) => {
                if fallback_empty.is_none() {
                    fallback_empty = Some(PackageOwnerQuery {
                        manager_name: Some(effective_name.to_string()),
                        owner_map: HashMap::new(),
                        prefix_owners: Vec::new(),
                        notes: vec![format!(
                            "Failed to query {} package database: {err}",
                            probe.bin
                        )],
                    });
                }
            }
        }
    }

    if command_exists("flatpak")
        && let Ok(out) = broomie_platform::run_command_bounded(
            "flatpak",
            &["list", "--columns=application,version"],
            &[("LC_ALL", "C")],
            PKG_QUERY_TIMEOUT,
            PKG_QUERY_MAX_BYTES,
        )
        && out.status.success()
    {
        let ids = parse_flatpak_installed_ids(&String::from_utf8_lossy(&out.stdout));
        return Ok(PackageOwnerQuery {
            manager_name: Some("flatpak".to_string()),
            owner_map: HashMap::new(),
            prefix_owners: Vec::new(),
            notes: vec![format!(
                "Detected {} installed Flatpak app(s)/runtime(s).",
                ids.len()
            )],
        });
    }

    if command_exists("snap")
        && let Ok(out) = broomie_platform::run_command_bounded(
            "snap",
            &["list"],
            &[("LC_ALL", "C")],
            PKG_QUERY_TIMEOUT,
            PKG_QUERY_MAX_BYTES,
        )
        && out.status.success()
    {
        let snaps = parse_snap_installed_names(&String::from_utf8_lossy(&out.stdout));
        return Ok(PackageOwnerQuery {
            manager_name: Some("snap".to_string()),
            owner_map: HashMap::new(),
            prefix_owners: Vec::new(),
            notes: vec![format!(
                "Detected {} installed Snap package(s).",
                snaps.len()
            )],
        });
    }

    if Path::new("/nix/store").is_dir() {
        return Ok(PackageOwnerQuery {
            manager_name: Some("nix".to_string()),
            owner_map: HashMap::new(),
            prefix_owners: Vec::new(),
            notes: vec!["Using /nix/store path attribution.".to_string()],
        });
    }

    if let Some(empty) = fallback_empty {
        return Ok(empty);
    }

    Ok(PackageOwnerQuery {
        manager_name: None,
        owner_map: HashMap::new(),
        prefix_owners: Vec::new(),
        notes: vec![
            "No supported Linux package database (pacman, dpkg, rpm/zypper, apk, xbps, flatpak, snap, nix) found; showing files as unpackaged.".to_string(),
        ],
    })
}

#[cfg(target_os = "macos")]
fn query_os_package_owners(cancel: &CancellationToken) -> Result<PackageOwnerQuery, AnalyzerError> {
    let mut owner_map = HashMap::new();
    let mut notes = Vec::new();
    let mut manager_name =
        if Path::new("/opt/homebrew/Cellar").is_dir() || Path::new("/usr/local/Cellar").is_dir() {
            Some("homebrew".to_string())
        } else {
            None
        };

    if Path::new("/usr/sbin/pkgutil").is_file()
        && let Ok(out) = broomie_platform::run_command_bounded(
            "/usr/sbin/pkgutil",
            &["--pkgs"],
            &[("LC_ALL", "C")],
            PKG_QUERY_TIMEOUT,
            PKG_QUERY_MAX_BYTES,
        )
        && out.status.success()
    {
        let pkgs = parse_pkgutil_pkgs(&String::from_utf8_lossy(&out.stdout));
        let targets: Vec<&str> = pkgs.iter().take(64).map(String::as_str).collect();
        let mut pkgutil_files_loaded = 0usize;
        if !targets.is_empty() {
            const MAX_PKGUTIL_WORKERS: usize = 4;
            let workers = std::thread::available_parallelism()
                .map_or(2, |n| n.get().clamp(1, MAX_PKGUTIL_WORKERS))
                .min(targets.len());
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let tx_w = tx.clone();
                    let targets_ref = &targets;
                    let idx_ref = &next_idx;
                    scope.spawn(move || {
                        loop {
                            if cancel.is_cancelled() {
                                break;
                            }
                            let idx = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(&pkg_id) = targets_ref.get(idx) else {
                                break;
                            };
                            let prefix = broomie_platform::run_command_bounded(
                                "/usr/sbin/pkgutil",
                                &["--pkg-info", pkg_id],
                                &[("LC_ALL", "C")],
                                Duration::from_secs(3),
                                256 * 1024,
                            )
                            .ok()
                            .filter(|o| o.status.success())
                            .and_then(|o| {
                                parse_pkgutil_pkg_info_prefix(&String::from_utf8_lossy(&o.stdout))
                            })
                            .unwrap_or_else(|| PathBuf::from("/"));

                            if let Ok(files_out) = broomie_platform::run_command_bounded(
                                "/usr/sbin/pkgutil",
                                &["--only-files", "--files", pkg_id],
                                &[("LC_ALL", "C")],
                                Duration::from_secs(4),
                                2 * 1024 * 1024,
                            ) && files_out.status.success()
                            {
                                let parsed = parse_pkgutil_files_map(
                                    pkg_id,
                                    &prefix,
                                    &String::from_utf8_lossy(&files_out.stdout),
                                );
                                if tx_w.send((idx, parsed)).is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            drop(tx);
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let mut results: Vec<(usize, HashMap<PathBuf, String>)> = rx.into_iter().collect();
            results.sort_unstable_by_key(|(idx, _)| *idx);
            for (_, parsed) in results {
                pkgutil_files_loaded += parsed.len();
                owner_map.extend(parsed);
            }
        }
        if pkgutil_files_loaded > 0 && manager_name.is_none() {
            manager_name = Some("pkgutil".to_string());
        }
        notes.push(format!(
            "Queried macOS pkgutil receipts ({} packages, {} files).",
            pkgs.len(),
            pkgutil_files_loaded
        ));
    }

    Ok(PackageOwnerQuery {
        manager_name,
        owner_map,
        prefix_owners: Vec::new(),
        notes,
    })
}

#[cfg(target_os = "windows")]
fn query_os_package_owners(cancel: &CancellationToken) -> Result<PackageOwnerQuery, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }
    let mut prefix_owners = Vec::new();
    let mut notes = Vec::new();
    let mut manager_name = None;

    let script = "Get-AppxPackage | Where-Object { -not $_.IsFramework } | Select-Object Name,PackageFullName,InstallLocation,IsFramework | ConvertTo-Json -Compress";
    if let Ok(out) = broomie_platform::run_command_bounded(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[],
        Duration::from_secs(6),
        4 * 1024 * 1024,
    ) && out.status.success()
    {
        let parsed = parse_msix_appx_install_locations(&String::from_utf8_lossy(&out.stdout));
        if !parsed.is_empty() {
            manager_name = Some("msix".to_string());
            notes.push(format!(
                "Loaded {} MSIX/AppX package install locations.",
                parsed.len()
            ));
            prefix_owners = parsed;
        }
    }

    Ok(PackageOwnerQuery {
        manager_name,
        owner_map: HashMap::new(),
        prefix_owners,
        notes,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn query_os_package_owners(
    _cancel: &CancellationToken,
) -> Result<PackageOwnerQuery, AnalyzerError> {
    Ok(PackageOwnerQuery {
        manager_name: None,
        owner_map: HashMap::new(),
        prefix_owners: Vec::new(),
        notes: vec![
            "Package ownership lens is unsupported on this host OS; showing files as unpackaged."
                .to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usrmerge_and_multi_distro_parsers_work() {
        let dpkg = "bash: /bin/bash\ncoreutils: /usr/bin/ls\n";
        let owner_map = parse_dpkg_s_map(dpkg);
        let files = vec![
            (PathBuf::from("/usr/bin/bash"), 1024),
            (PathBuf::from("/bin/ls"), 512),
            (PathBuf::from("/usr/local/bin/custom"), 256),
        ];
        let report =
            classify_tree_package_ownership(Path::new("/"), &files, &owner_map, Some("dpkg"), 10);
        assert_eq!(report.pkg_owned_files, 2);
        assert_eq!(report.pkg_owned_bytes, 1536);
        assert_eq!(report.unpackaged_files, 1);

        let apk_raw = "busybox-1.36.1-r0 contains:\nbin/busybox\nbin/sh\n";
        let apk_map = parse_apk_files_map(apk_raw);
        assert_eq!(
            apk_map.get(Path::new("/bin/busybox")).map(String::as_str),
            Some("busybox-1.36.1-r0")
        );

        let xbps_raw = "/usr/bin/rg: ripgrep-14.1.0_1 (installed)\n";
        let xbps_map = parse_xbps_files_map(xbps_raw);
        assert_eq!(
            xbps_map.get(Path::new("/usr/bin/rg")).map(String::as_str),
            Some("ripgrep-14.1.0_1")
        );

        assert_eq!(
            parse_flatpak_owner_from_path(Path::new(
                "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox"
            ))
            .as_deref(),
            Some("org.mozilla.firefox")
        );
        assert_eq!(
            parse_snap_owner_from_path(Path::new("/snap/firefox/4173/usr/lib/firefox/firefox"))
                .as_deref(),
            Some("firefox")
        );
        assert_eq!(
            parse_nix_owner_from_path(Path::new(
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash-5.2p26/bin/bash"
            ))
            .as_deref(),
            Some("bash-5.2p26")
        );

        // SEC-25 / SEC-36: localized diversion lines with spaces before `: /` do not falsely map,
        // `(none)` RPM entries are skipped, and short `Application\tVersion` Flatpak headers skip cleanly.
        let dpkg_diversion = "lokale Umleitung von /usr/bin/foo zu /usr/bin/foo.distrib: /usr/bin/foo\ncoreutils: /usr/bin/env\n";
        let dp = parse_dpkg_s_map(dpkg_diversion);
        assert_eq!(dp.len(), 1);
        assert_eq!(
            dp.get(Path::new("/usr/bin/env")).map(String::as_str),
            Some("coreutils")
        );

        let rpm_none = "gpg-pubkey\t(none)\nbash\t/usr/bin/bash\n";
        let rm = parse_rpm_qal_map(rpm_none);
        assert_eq!(rm.len(), 1);

        let fp_hdr = "Application\tVersion\norg.gimp.GIMP\t2.10.38\n";
        assert_eq!(parse_flatpak_installed_ids(fp_hdr), vec!["org.gimp.GIMP"]);
    }

    #[test]
    fn macos_homebrew_and_pkgutil_parsers_work_cross_platform() {
        assert_eq!(
            parse_homebrew_cellar_owner_from_path(Path::new(
                "/opt/homebrew/Cellar/ripgrep/14.1.0/bin/rg"
            ))
            .as_deref(),
            Some("ripgrep")
        );
        assert_eq!(
            parse_homebrew_cellar_owner_from_path(Path::new("/usr/local/Cellar/jq/1.7.1/bin/jq"))
                .as_deref(),
            Some("jq")
        );
        assert_eq!(
            parse_homebrew_cellar_owner_from_path(Path::new(
                "/opt/homebrew/Caskroom/raycast/1.78.0/Raycast.app/Contents/MacOS/Raycast"
            ))
            .as_deref(),
            Some("raycast")
        );

        let pkgs = parse_pkgutil_pkgs("com.apple.pkg.CLTools_Executables\norg.mozilla.firefox\n");
        assert_eq!(
            pkgs,
            vec!["com.apple.pkg.CLTools_Executables", "org.mozilla.firefox"]
        );

        let info = "package-id: com.example.app\nversion: 1.0\nvolume: /\nlocation: Applications\n";
        let prefix = parse_pkgutil_pkg_info_prefix(info).unwrap();
        assert_eq!(prefix, PathBuf::from("/Applications"));

        let files_map = parse_pkgutil_files_map(
            "com.example.app",
            &prefix,
            "./Example.app\nExample.app/Contents/MacOS/Example\nExample.app/Contents/\n",
        );
        assert_eq!(
            files_map
                .get(Path::new(
                    "/Applications/Example.app/Contents/MacOS/Example"
                ))
                .map(String::as_str),
            Some("com.example.app")
        );

        // `/private/var/...` normalization works cross-platform on Linux.
        let mut priv_map = HashMap::new();
        priv_map.insert(
            PathBuf::from("/var/folders/xx/abc/T/payload.bin"),
            "com.example.pkg".to_string(),
        );
        let report = classify_tree_package_ownership(
            Path::new("/private/var/folders/xx"),
            &[(
                PathBuf::from("/private/var/folders/xx/abc/T/payload.bin"),
                4096,
            )],
            &priv_map,
            Some("pkgutil"),
            10,
        );
        assert_eq!(report.pkg_owned_files, 1);
        assert_eq!(report.pkg_owned_bytes, 4096);
    }

    #[test]
    fn windows_winget_scoop_msix_parsers_work_cross_platform() {
        assert_eq!(
            parse_scoop_owner_from_path(Path::new(
                r"C:\Users\Alice\scoop\apps\ripgrep\14.1.0\rg.exe"
            ))
            .as_deref(),
            Some("ripgrep")
        );
        assert_eq!(
            parse_winget_owner_from_path(Path::new(
                r"C:\Users\Alice\AppData\Local\Microsoft\WinGet\Packages\Git.Git_Microsoft.Winget.Source_8wekyb3d8bbwe\cmd\git.exe"
            ))
            .as_deref(),
            Some("Git.Git")
        );
        assert_eq!(
            parse_msix_owner_from_path(Path::new(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.19.10573.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe"
            ))
            .as_deref(),
            Some("Microsoft.WindowsTerminal")
        );
        assert!(
            parse_msix_owner_from_path(Path::new(r"C:\Program Files\WindowsApps\Deleted\foo.dll"))
                .is_none()
        );

        let winget_list = "\
Name               Id                  Version   Available  Source\n\
------------------------------------------------------------------\n\
Git                Git.Git             2.44.0    2.45.0     winget\n\
Microsoft.PowerShell Microsoft.PowerShell 7.4.1             winget\n";
        assert_eq!(
            parse_winget_list_ids(winget_list),
            vec!["Git.Git", "Microsoft.PowerShell"]
        );

        let appx_json = serde_json::json!([
            {
                "Name": "Microsoft.WindowsTerminal",
                "PackageFullName": "Microsoft.WindowsTerminal_1.19.0_x64__8wekyb3d8bbwe",
                "InstallLocation": r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.19.0_x64__8wekyb3d8bbwe",
                "IsFramework": false
            },
            {
                "Name": "Microsoft.VCLibs.140.00",
                "InstallLocation": r"C:\Program Files\WindowsApps\Microsoft.VCLibs",
                "IsFramework": true
            }
        ])
        .to_string();
        let locs = parse_msix_appx_install_locations(&appx_json);
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].1, "Microsoft.WindowsTerminal");
    }

    #[test]
    fn fast_path_reuses_disk_tree_node_and_parallel_walk_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let file_a = tmp.path().join("alpha.bin");
        std::fs::write(&file_a, vec![1u8; 512]).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&file_a, tmp.path().join("link.bin")).unwrap();
        }

        let cancel = CancellationToken::new();
        let walk_report = inspect_package_disk_ownership(tmp.path(), 100, &cancel).unwrap();
        assert_eq!(walk_report.total_files, 1);

        let tree = DiskTreeNode {
            name: "root".to_string(),
            path: tmp.path().to_path_buf(),
            size_bytes: 512,
            apparent_bytes: 512,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: vec![DiskTreeNode {
                name: "alpha.bin".to_string(),
                path: file_a,
                size_bytes: 512,
                apparent_bytes: 512,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: None,
                children: Vec::new(),
            }],
        };
        let tree_report = inspect_package_disk_ownership_from_tree(&tree, 100, &cancel).unwrap();
        assert_eq!(tree_report.total_files, 1);
        assert_eq!(tree_report.unpackaged_bytes, 512);
    }
}
