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
        let primary_pkg = pkg_list
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(pkg) = primary_pkg {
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
        if trimmed.is_empty() || trimmed == "(contains no files)" {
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

/// Classifies an arbitrary list of `(path, size_bytes)` entries against a pre-parsed package
/// `owner_map`, returning top `top_n` package buckets and unpackaged files.
#[must_use]
pub fn classify_tree_package_ownership(
    root: &Path,
    files: &[(PathBuf, u64)],
    owner_map: &HashMap<PathBuf, String>,
    manager_name: Option<&str>,
    top_n: usize,
) -> PackageOwnershipReport {
    let mgr_label = manager_name.unwrap_or("unknown");
    let mut pkg_owned_files = 0u64;
    let mut pkg_owned_bytes = 0u64;
    let mut unpackaged_files = 0u64;
    let mut unpackaged_bytes = 0u64;
    let mut pkg_buckets: HashMap<&str, (u64, u64)> = HashMap::new();
    let mut unpackaged = Vec::new();

    for (path, size_bytes) in files {
        if let Some(pkg) = owner_map.get(path) {
            pkg_owned_files += 1;
            pkg_owned_bytes = pkg_owned_bytes.saturating_add(*size_bytes);
            let entry = pkg_buckets.entry(pkg.as_str()).or_insert((0, 0));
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
        manager_name,
        owner_map,
        mut notes,
    } = query_os_package_owners(cancel)?;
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
    ];

    for probe in PROBES {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if !command_exists(probe.bin) {
            continue;
        }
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
                let mut notes = Vec::new();
                if !out.status.success() && map.is_empty() {
                    notes.push(format!(
                        "{} exited with non-zero status ({:?}); ownership map may be incomplete.",
                        probe.bin,
                        out.status.code()
                    ));
                }
                return Ok(PackageOwnerQuery {
                    manager_name: Some(probe.name.to_string()),
                    owner_map: map,
                    notes,
                });
            }
            Err(err) => {
                return Ok(PackageOwnerQuery {
                    manager_name: Some(probe.name.to_string()),
                    owner_map: HashMap::new(),
                    notes: vec![format!(
                        "Failed to query {} package database: {err}",
                        probe.bin
                    )],
                });
            }
        }
    }

    Ok(PackageOwnerQuery {
        manager_name: None,
        owner_map: HashMap::new(),
        notes: vec![
            "No supported Linux package database (pacman, dpkg, rpm) found in PATH; showing all files as unpackaged.".to_string(),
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
            "Linux package ownership lens is only supported on Linux (pacman/dpkg/rpm); showing all files as unpackaged.".to_string(),
        ],
    })
}
