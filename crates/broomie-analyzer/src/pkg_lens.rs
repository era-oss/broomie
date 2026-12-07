//! QDirStat-inspired package-aware Linux disk ownership lens (F22b).
//!
//! Maps files under an inspected directory tree back to their owning OS packages
//! (`pacman`, `dpkg`, `rpm`) so users can distinguish distro-managed payloads from
//! unpackaged caches, builds, manual installs, and remnants.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

use broomie_platform::is_cloud_placeholder_metadata;
pub use broomie_platform::normalize_usrmerge_path;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

#[cfg(target_os = "linux")]
const PKG_QUERY_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(target_os = "linux")]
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

/// Classifies an arbitrary list of `(path, size_bytes)` entries against a pre-parsed package
/// `owner_map` (with automatic `usrmerge` `/bin` <-> `/usr/bin` path normalization), returning
/// top `top_n` package buckets and unpackaged files.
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
    for (k, v) in owner_map {
        norm_owner_map
            .entry(normalize_usrmerge_path(k))
            .or_insert(v.as_str());
    }

    let mut pkg_owned_files = 0u64;
    let mut pkg_owned_bytes = 0u64;
    let mut unpackaged_files = 0u64;
    let mut unpackaged_bytes = 0u64;
    let mut pkg_buckets: HashMap<&str, (u64, u64)> = HashMap::new();
    let mut unpackaged = Vec::new();

    for (path, size_bytes) in files {
        let owner = owner_map.get(path).map(String::as_str).or_else(|| {
            let norm = normalize_usrmerge_path(path);
            owner_map
                .get(&norm)
                .map(String::as_str)
                .or_else(|| norm_owner_map.get(&norm).copied())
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

/// Walks `root` with single-threaded `jwalk` (capped at `max_files`) and classifies file ownership
/// against the active Linux package database (`pacman`, `dpkg`, or `rpm`).
///
/// On macOS and Windows, returns a graceful report with an informative note.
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
        .parallelism(jwalk::Parallelism::Serial)
        .skip_hidden(false)
        .follow_links(false)
    {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(entry) = item else {
            continue;
        };
        if entry.file_type().is_symlink() {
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

    let PackageOwnerQuery {
        mut manager_name,
        mut owner_map,
        mut notes,
    } = query_os_package_owners(cancel)?;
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
                        notes,
                    });
                }
            }
            Err(err) => {
                if fallback_empty.is_none() {
                    fallback_empty = Some(PackageOwnerQuery {
                        manager_name: Some(effective_name.to_string()),
                        owner_map: HashMap::new(),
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
            notes: vec!["Using /nix/store path attribution.".to_string()],
        });
    }

    if let Some(empty) = fallback_empty {
        return Ok(empty);
    }

    Ok(PackageOwnerQuery {
        manager_name: None,
        owner_map: HashMap::new(),
        notes: vec![
            "No supported Linux package database (pacman, dpkg, rpm/zypper, apk, xbps, flatpak, snap, nix) found; showing files as unpackaged.".to_string(),
        ],
    })
}

#[cfg(not(target_os = "linux"))]
fn query_os_package_owners(
    _cancel: &CancellationToken,
) -> Result<PackageOwnerQuery, AnalyzerError> {
    Ok(PackageOwnerQuery {
        manager_name: None,
        owner_map: HashMap::new(),
        notes: vec![
            "Linux package ownership lens is only supported on Linux; showing all files as unpackaged.".to_string(),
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
}
