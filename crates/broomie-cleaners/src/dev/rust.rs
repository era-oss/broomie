use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{
    DevToolchain, PlatformProfile, StandardPaths, SupportStatus, run_command_bounded,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    is_protected_cleaner_target, is_real_dir, jwalk_busy_to_timed_out, make_item_id, measure_path,
    normalize_lexical_path, run_walk_with_serial_fallback,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, ProjectActivityStatus,
    RiskLevel, ScanContext,
};

/// Default age threshold (in days) for incremental `cargo-sweep` pruning.
pub const DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS: u64 = 30;

/// Summary of stale incremental Cargo build artifacts detected inside `<project_root>/target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoSweepCandidate {
    pub project_root: PathBuf,
    pub target_dir: PathBuf,
    pub stale_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub max_age_days: u64,
}

struct StaleSweepEntry {
    path: PathBuf,
    bytes: u64,
    file_count: u64,
    effective_mtime: SystemTime,
}

struct ScannedCargoSweep {
    project_root: PathBuf,
    target_dir: PathBuf,
    entries: Vec<StaleSweepEntry>,
    total_bytes: u64,
    max_age_days: u64,
}

pub(crate) fn is_cargo_lock_actively_locked(lock_path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(lock_path) else {
        return false;
    };
    if crate::fs_util::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return false;
    }
    let Ok(file) = File::open(lock_path) else {
        // Fail closed on Windows sharing violations / permission lockout when Cargo holds the lock.
        return true;
    };
    !matches!(file.try_lock(), Ok(()))
}

fn scan_cargo_sweep_entries(
    project_root: &Path,
    max_age_days: u64,
    cancel: &CancellationToken,
) -> Result<Option<ScannedCargoSweep>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !std::fs::symlink_metadata(project_root.join("Cargo.toml"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return Ok(None);
    }

    let target_dir = project_root.join("target");
    if !is_real_dir(&target_dir)
        || is_protected_cleaner_target(&target_dir)
        || is_cargo_lock_actively_locked(&target_dir.join(".cargo-lock"))
    {
        return Ok(None);
    }

    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_days.saturating_mul(86_400));

    let mut entries_out = Vec::new();
    let mut total_bytes: u64 = 0;

    for profile in ["debug", "release"] {
        if is_cargo_lock_actively_locked(&target_dir.join(profile).join(".cargo-lock")) {
            continue;
        }
        for bucket in ["deps", ".fingerprint", "build", "incremental"] {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let bucket_dir = target_dir.join(profile).join(bucket);
            if !is_real_dir(&bucket_dir) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&bucket_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if entry.file_name() == ".cargo-lock" {
                    continue;
                }
                let (bytes, file_count, effective_mtime_opt) =
                    measure_entry_stats_serial(&path, &meta, cancel)?;
                let Some(effective_mtime) = effective_mtime_opt else {
                    continue;
                };
                let is_stale = now
                    .duration_since(effective_mtime)
                    .is_ok_and(|age| age > max_age);
                if !is_stale || (bytes == 0 && file_count == 0) {
                    continue;
                }

                total_bytes = total_bytes.saturating_add(bytes);
                entries_out.push(StaleSweepEntry {
                    path,
                    bytes,
                    file_count,
                    effective_mtime,
                });
            }
        }
    }

    if entries_out.is_empty() {
        return Ok(None);
    }

    entries_out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Some(ScannedCargoSweep {
        project_root: project_root.to_path_buf(),
        target_dir,
        entries: entries_out,
        total_bytes,
        max_age_days,
    }))
}

/// Scans `<project_root>/target/{debug,release}/{deps,.fingerprint,build,incremental}` for
/// artifact files or crate-hashed directories whose modification time is strictly older than
/// `max_age_days` (default [`DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS`] = 30).
///
/// Verifies `<project_root>/Cargo.toml` exists and skips symlinks / protected targets so recent
/// incremental build outputs stay intact.
pub fn scan_cargo_sweep_candidates(
    project_root: &Path,
    max_age_days: u64,
) -> Option<CargoSweepCandidate> {
    let scanned =
        scan_cargo_sweep_entries(project_root, max_age_days, &CancellationToken::new()).ok()??;
    Some(CargoSweepCandidate {
        project_root: scanned.project_root,
        target_dir: scanned.target_dir,
        stale_paths: scanned.entries.into_iter().map(|e| e.path).collect(),
        total_bytes: scanned.total_bytes,
        max_age_days: scanned.max_age_days,
    })
}

/// Emits granular [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for stale incremental artifacts inside `<project_root>/target`,
/// aborting on `cancel` and computing size/count/mtime in a single serial traversal pass.
pub fn cargo_sweep_items_for_target_with_cancel(
    project_root: &Path,
    max_age_days: u64,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let Some(scanned) = scan_cargo_sweep_entries(project_root, max_age_days, cancel)? else {
        return Ok(Vec::new());
    };

    let project_name = scanned
        .project_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rust-project".to_string());
    let now = SystemTime::now();
    let mut items = Vec::with_capacity(scanned.entries.len());

    for entry in scanned.entries {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let idle_days = now
            .duration_since(entry.effective_mtime)
            .ok()
            .map_or(scanned.max_age_days, |d| d.as_secs() / 86_400);

        let rel = entry
            .path
            .strip_prefix(&scanned.target_dir)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| entry.path.display().to_string());

        items.push(CleanItem {
            id: make_item_id("dev.rust.sweep", &entry.path.to_string_lossy()),
            cleaner_id: "dev.rust.sweep".to_string(),
            label: format!("{project_name}: stale target/{rel}"),
            path: entry.path,
            allowed_root: Some(scanned.target_dir.clone()),
            size_bytes: entry.bytes,
            file_count: entry.file_count,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: Some(ProjectActivityStatus::Stale { idle_days }),
            guard_process_names: Vec::new(),
            guard_app_label: Some(format!("Build process in {project_name}")),
            notes: Some(format!(
                "Cargo incremental artifact older than {} days (preserves recent build outputs)",
                scanned.max_age_days
            )),
        });
    }

    Ok(items)
}

/// Emits granular [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for stale incremental artifacts inside `<project_root>/target`.
pub fn cargo_sweep_items_for_target(project_root: &Path, max_age_days: u64) -> Vec<CleanItem> {
    cargo_sweep_items_for_target_with_cancel(project_root, max_age_days, &CancellationToken::new())
        .unwrap_or_default()
}

/// Descriptor for a currently installed Rust toolchain discovered via `rustup toolchain list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRustToolchain {
    pub name: String,
    pub sysroot: Option<PathBuf>,
    pub is_default: bool,
    pub is_active: bool,
    pub rustc_version: Option<String>,
    pub commit_hash: Option<String>,
    /// Optional Cargo `.rustc_info.json` `rustc_fingerprint` or `.fingerprint/*.json` `"rustc"`
    /// hashes known to belong to this installed toolchain.
    #[serde(default)]
    pub known_fingerprints: Vec<u64>,
}

/// Parsed subset of Cargo's `target/.rustc_info.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustcInfoSnapshot {
    pub rustc_fingerprint: Option<u64>,
    pub sysroot: Option<PathBuf>,
    pub commit_hash: Option<String>,
    pub release: Option<String>,
    pub host: Option<String>,
}

/// Summary of `target/` artifacts built exclusively by uninstalled Rust toolchains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoSweepUninstalledCandidate {
    pub project_root: PathBuf,
    pub target_dir: PathBuf,
    pub stale_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub uninstalled_fingerprints: Vec<u64>,
    pub detected_sysroots: Vec<PathBuf>,
}

/// Parses `rustup toolchain list` or `rustup toolchain list -v` output into [`InstalledRustToolchain`]s.
#[must_use]
pub fn parse_rustup_toolchain_list(
    stdout: &str,
    rustup_home: Option<&Path>,
) -> Vec<InstalledRustToolchain> {
    let mut out = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.eq_ignore_ascii_case("no installed toolchains") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rest = line[name.len()..].trim();

        let mut is_default = false;
        let mut is_active = false;
        let mut remainder = rest;

        loop {
            let trimmed = remainder.trim_start();
            if let Some(after_open) = trimmed.strip_prefix('(')
                && let Some(close_idx) = after_open.find(')')
            {
                let ann = after_open[..close_idx].to_ascii_lowercase();
                if ann.contains("default") {
                    is_default = true;
                }
                if ann.contains("active") || ann.contains("override") {
                    is_active = true;
                }
                remainder = &after_open[close_idx + 1..];
            } else {
                remainder = trimmed;
                break;
            }
        }

        let explicit_sysroot = if !remainder.is_empty() {
            let p = PathBuf::from(remainder);
            if p.is_absolute() { Some(p) } else { None }
        } else {
            None
        };
        let sysroot =
            explicit_sysroot.or_else(|| rustup_home.map(|rh| rh.join("toolchains").join(name)));

        out.push(InstalledRustToolchain {
            name: name.to_string(),
            sysroot,
            is_default,
            is_active,
            rustc_version: None,
            commit_hash: None,
            known_fingerprints: Vec::new(),
        });
    }
    out
}

/// Discovers installed `rustup` toolchains for `paths` (using `rustup toolchain list -v` when
/// operating on the real user home, or `<rustup_home>/toolchains/*` directory inspection).
#[must_use]
pub fn discover_installed_rustup_toolchains(paths: &StandardPaths) -> Vec<InstalledRustToolchain> {
    let mut rustup_homes = resolve_env_override_paths("RUSTUP_HOME", "", &paths.home);
    if let Some(default_rh) = paths.expand_template("~/.rustup")
        && !rustup_homes.contains(&default_rh)
    {
        rustup_homes.push(default_rh);
    }
    let primary_rustup_home = rustup_homes.first().cloned();

    let mut toolchains = if paths.is_real_home() {
        run_command_bounded(
            "rustup",
            &["toolchain", "list", "-v"],
            &[],
            Duration::from_secs(2),
            256 * 1024,
        )
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_rustup_toolchain_list(&stdout, primary_rustup_home.as_deref())
        })
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    if toolchains.is_empty() {
        for rh in &rustup_homes {
            let tc_dir = rh.join("toolchains");
            if !is_real_dir(&tc_dir) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&tc_dir) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for dir in dirs {
                if !is_real_dir(&dir) {
                    continue;
                }
                let Some(name) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                    continue;
                };
                toolchains.push(InstalledRustToolchain {
                    name,
                    sysroot: Some(dir),
                    is_default: false,
                    is_active: false,
                    rustc_version: None,
                    commit_hash: None,
                    known_fingerprints: Vec::new(),
                });
            }
        }
    }

    if paths.is_real_home() {
        let rustc_name = if cfg!(windows) { "rustc.exe" } else { "rustc" };
        let probed: Vec<Option<(Option<String>, Option<String>)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = toolchains
                .iter()
                .map(|tc| {
                    scope.spawn(move || {
                        let sysroot = tc.sysroot.as_ref()?;
                        let rustc_bin = sysroot.join("bin").join(rustc_name);
                        if !rustc_bin.is_file() {
                            return None;
                        }
                        let out = run_command_bounded(
                            &rustc_bin.to_string_lossy(),
                            &["-vV"],
                            &[],
                            Duration::from_secs(2),
                            64 * 1024,
                        )
                        .ok()?;
                        if !out.status.success() {
                            return None;
                        }
                        let text = String::from_utf8_lossy(&out.stdout);
                        let mut ver = None;
                        let mut hash = None;
                        for line in text.lines() {
                            if let Some(rel) = line.strip_prefix("release:") {
                                ver = Some(rel.trim().to_string());
                            } else if let Some(ch) = line.strip_prefix("commit-hash:") {
                                hash = Some(ch.trim().to_string());
                            }
                        }
                        Some((ver, hash))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        });
        for (tc, info) in toolchains.iter_mut().zip(probed) {
            if let Some((ver, hash)) = info {
                if ver.is_some() {
                    tc.rustc_version = ver;
                }
                if hash.is_some() {
                    tc.commit_hash = hash;
                }
            }
        }
    }

    toolchains
}

/// Parses Cargo's `.rustc_info.json` to extract `rustc_fingerprint`, `sysroot`, `commit-hash`,
/// `release`, and `host`.
#[must_use]
pub fn parse_rustc_info_json(raw: &str) -> Option<RustcInfoSnapshot> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let rustc_fingerprint = val
        .get("rustc_fingerprint")
        .and_then(serde_json::Value::as_u64);
    let mut sysroot = val
        .get("sysroot")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut commit_hash = None;
    let mut release = None;
    let mut host = None;

    if let Some(outputs) = val.get("outputs").and_then(serde_json::Value::as_object) {
        for entry in outputs.values() {
            let Some(stdout) = entry.get("stdout").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let mut after_marker = false;
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed == "___" {
                    after_marker = true;
                    continue;
                }
                if let Some(ch) = trimmed.strip_prefix("commit-hash:") {
                    commit_hash = Some(ch.trim().to_string());
                } else if let Some(rel) = trimmed.strip_prefix("release:") {
                    release = Some(rel.trim().to_string());
                } else if let Some(h) = trimmed.strip_prefix("host:") {
                    host = Some(h.trim().to_string());
                } else if after_marker
                    && sysroot.is_none()
                    && !trimmed.is_empty()
                    && !trimmed.starts_with("lib")
                    && !matches!(trimmed, "off" | "packed" | "unpacked")
                    && (trimmed.starts_with('/') || Path::new(trimmed).is_absolute())
                {
                    sysroot = Some(PathBuf::from(trimmed));
                }
            }
        }
    }

    Some(RustcInfoSnapshot {
        rustc_fingerprint,
        sysroot,
        commit_hash,
        release,
        host,
    })
}

fn normalized_sysroot_variants(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![normalize_lexical_path(path)];
    if let Ok(canon) = std::fs::canonicalize(path)
        && !out.contains(&canon)
    {
        out.push(canon);
    }
    out
}

fn sysroot_matches_installed(sysroot: &Path, installed: &[InstalledRustToolchain]) -> bool {
    let candidates = normalized_sysroot_variants(sysroot);
    let sysroot_name = sysroot
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string);

    installed.iter().any(|tc| {
        if let Some(ref tc_sysroot) = tc.sysroot {
            let tc_variants = normalized_sysroot_variants(tc_sysroot);
            if candidates.iter().any(|c| tc_variants.contains(c)) {
                return true;
            }
        }
        sysroot_name.as_deref() == Some(tc.name.as_str())
            && sysroot
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("toolchains")
    })
}

fn rustc_info_matches_installed(
    info: &RustcInfoSnapshot,
    installed: &[InstalledRustToolchain],
) -> bool {
    if let Some(fp) = info.rustc_fingerprint
        && installed
            .iter()
            .any(|tc| tc.known_fingerprints.contains(&fp))
    {
        return true;
    }
    if let Some(ref sysroot) = info.sysroot {
        return sysroot_matches_installed(sysroot, installed);
    }
    if let Some(ref ch) = info.commit_hash
        && installed
            .iter()
            .any(|tc| tc.commit_hash.as_deref() == Some(ch.as_str()))
    {
        return true;
    }
    if let Some(ref rel) = info.release
        && installed
            .iter()
            .any(|tc| tc.rustc_version.as_deref() == Some(rel.as_str()))
    {
        return true;
    }
    false
}

#[derive(Debug, Clone)]
struct ParsedFingerprintDir {
    dir_path: PathBuf,
    hash_suffix: Option<String>,
    rustc_hash: Option<u64>,
    sysroot: Option<PathBuf>,
    mtime: Option<SystemTime>,
}

fn read_fingerprint_dir_info(dir: &Path) -> Option<ParsedFingerprintDir> {
    let meta = std::fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let dir_name = dir.file_name()?.to_string_lossy();
    let hash_suffix = dir_name
        .rsplit_once('-')
        .map(|(_, h)| h.to_string())
        .filter(|h| !h.is_empty());

    let mut rustc_hash = None;
    let mut sysroot = None;
    let mut latest_mtime = meta.modified().ok();

    let Ok(entries) = std::fs::read_dir(dir) else {
        return None;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(emeta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if emeta.file_type().is_symlink() || !emeta.is_file() {
            continue;
        }
        if let Ok(m) = emeta.modified() {
            latest_mtime = Some(match latest_mtime {
                Some(prev) => prev.max(m),
                None => m,
            });
        }
        if p.extension().is_some_and(|e| e == "json")
            && let Ok(raw) = std::fs::read_to_string(&p)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            if rustc_hash.is_none() {
                rustc_hash = val.get("rustc").and_then(serde_json::Value::as_u64);
            }
            if sysroot.is_none() {
                sysroot = val
                    .get("sysroot")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from);
            }
        }
    }

    Some(ParsedFingerprintDir {
        dir_path: dir.to_path_buf(),
        hash_suffix,
        rustc_hash,
        sysroot,
        mtime: latest_mtime,
    })
}

fn collect_matching_hash_artifacts(
    profile_dir: &Path,
    hash_suffix: &str,
    out: &mut HashSet<PathBuf>,
) {
    let needle = format!("-{hash_suffix}");
    for bucket in ["deps", "build", "incremental", "examples"] {
        let bdir = profile_dir.join(bucket);
        if !is_real_dir(&bdir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&bdir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let matches_hash =
                name_str.ends_with(&needle) || name_str.contains(&format!("{needle}."));
            if matches_hash {
                out.insert(p);
            }
        }
    }
}

/// Scans `<project_root>/target` for artifacts built exclusively by uninstalled Rust toolchains
/// (`cargo-sweep --installed-toolchains` semantics).
///
/// Preserves artifacts matching any [`InstalledRustToolchain`] and skips targets/profiles with an
/// active `.cargo-lock`. Fails safe (returns `Ok(None)`) when `installed` is empty.
pub fn scan_cargo_sweep_uninstalled_toolchains(
    project_root: &Path,
    installed: &[InstalledRustToolchain],
    cancel: &CancellationToken,
) -> Result<Option<CargoSweepUninstalledCandidate>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if installed.is_empty() {
        return Ok(None);
    }
    if !std::fs::symlink_metadata(project_root.join("Cargo.toml"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return Ok(None);
    }

    let target_dir = project_root.join("target");
    if !is_real_dir(&target_dir)
        || is_protected_cleaner_target(&target_dir)
        || is_cargo_lock_actively_locked(&target_dir.join(".cargo-lock"))
    {
        return Ok(None);
    }

    let installed_fingerprints: HashSet<u64> = installed
        .iter()
        .flat_map(|tc| tc.known_fingerprints.iter().copied())
        .collect();
    let has_explicit_fingerprints = !installed_fingerprints.is_empty();

    let mut profile_dirs: Vec<(PathBuf, Option<RustcInfoSnapshot>)> = Vec::new();
    let root_rustc_info = std::fs::read_to_string(target_dir.join(".rustc_info.json"))
        .ok()
        .and_then(|s| parse_rustc_info_json(&s));

    for prof in ["debug", "release"] {
        let p = target_dir.join(prof);
        if is_real_dir(&p) {
            profile_dirs.push((p, root_rustc_info.clone()));
        }
    }

    if let Ok(entries) = std::fs::read_dir(&target_dir) {
        for entry in entries.flatten() {
            let sub = entry.path();
            if !is_real_dir(&sub) {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(name_str.as_ref(), "debug" | "release" | "tmp" | "doc") {
                continue;
            }
            let triple_info = std::fs::read_to_string(sub.join(".rustc_info.json"))
                .ok()
                .and_then(|s| parse_rustc_info_json(&s))
                .or_else(|| root_rustc_info.clone());
            for prof in ["debug", "release"] {
                let p = sub.join(prof);
                if is_real_dir(&p) {
                    profile_dirs.push((p, triple_info.clone()));
                }
            }
        }
    }

    let mut stale_set: HashSet<PathBuf> = HashSet::new();
    let mut uninstalled_fps: HashSet<u64> = HashSet::new();
    let mut detected_sysroots: Vec<PathBuf> = Vec::new();

    for (profile_dir, info_opt) in profile_dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if is_cargo_lock_actively_locked(&profile_dir.join(".cargo-lock")) {
            continue;
        }

        let info_is_installed = info_opt
            .as_ref()
            .is_some_and(|info| rustc_info_matches_installed(info, installed));

        if let Some(ref info) = info_opt
            && !info_is_installed
            && let Some(ref sr) = info.sysroot
            && !detected_sysroots.contains(sr)
        {
            detected_sysroots.push(sr.clone());
        }

        // Collect `.fingerprint/<pkg>-<hash>` entries (and Cargo build-dir `build/<pkg>/<hash>/fingerprint`).
        let mut fp_entries = Vec::new();
        let fp_root = profile_dir.join(".fingerprint");
        if is_real_dir(&fp_root)
            && let Ok(entries) = std::fs::read_dir(&fp_root)
        {
            for entry in entries.flatten() {
                if let Some(parsed) = read_fingerprint_dir_info(&entry.path()) {
                    fp_entries.push(parsed);
                }
            }
        }
        let build_root = profile_dir.join("build");
        if is_real_dir(&build_root)
            && let Ok(pkgs) = std::fs::read_dir(&build_root)
        {
            for pkg in pkgs.flatten() {
                let pkg_path = pkg.path();
                if !is_real_dir(&pkg_path) {
                    continue;
                }
                if let Ok(hashes) = std::fs::read_dir(&pkg_path) {
                    for hdir in hashes.flatten() {
                        let inner_fp = hdir.path().join("fingerprint");
                        if is_real_dir(&inner_fp)
                            && let Some(mut parsed) = read_fingerprint_dir_info(&inner_fp)
                        {
                            parsed.dir_path = hdir.path();
                            parsed.hash_suffix = hdir.file_name().to_str().map(str::to_string);
                            fp_entries.push(parsed);
                        }
                    }
                }
            }
        }

        if fp_entries.is_empty() {
            // If `.rustc_info.json` itself proves the whole profile came from an uninstalled toolchain,
            // flag the profile artifact buckets (`deps`, `build`, `incremental`, `.fingerprint`).
            if info_opt.is_some() && !info_is_installed {
                if let Some(fp) = info_opt.as_ref().and_then(|i| i.rustc_fingerprint) {
                    uninstalled_fps.insert(fp);
                }
                for bucket in ["deps", ".fingerprint", "build", "incremental"] {
                    let bdir = profile_dir.join(bucket);
                    if is_real_dir(&bdir) {
                        stale_set.insert(bdir);
                    }
                }
            }
            continue;
        }

        // Group fingerprint entries by their `rustc` hash to identify uninstalled hashes.
        let mut latest_mtime_by_hash: HashMap<u64, SystemTime> = HashMap::new();
        for fp in &fp_entries {
            if let Some(h) = fp.rustc_hash {
                let m = fp.mtime.unwrap_or(SystemTime::UNIX_EPOCH);
                latest_mtime_by_hash
                    .entry(h)
                    .and_modify(|prev| *prev = (*prev).max(m))
                    .or_insert(m);
            }
        }

        let mut inferred_uninstalled_hashes: HashSet<u64> = HashSet::new();
        if info_opt.is_some() && !info_is_installed {
            // Target `.rustc_info.json` explicitly belongs to an uninstalled toolchain:
            // every hash not in `installed_fingerprints` is uninstalled.
            for &h in latest_mtime_by_hash.keys() {
                if !installed_fingerprints.contains(&h) {
                    inferred_uninstalled_hashes.insert(h);
                }
            }
        } else if has_explicit_fingerprints {
            for &h in latest_mtime_by_hash.keys() {
                if !installed_fingerprints.contains(&h) {
                    inferred_uninstalled_hashes.insert(h);
                }
            }
        }

        for fp in fp_entries {
            let sysroot_uninstalled = fp
                .sysroot
                .as_ref()
                .is_some_and(|sr| !sysroot_matches_installed(sr, installed));
            let sysroot_installed = fp
                .sysroot
                .as_ref()
                .is_some_and(|sr| sysroot_matches_installed(sr, installed));
            if sysroot_installed {
                continue;
            }

            let hash_uninstalled = fp
                .rustc_hash
                .is_some_and(|h| inferred_uninstalled_hashes.contains(&h));

            if sysroot_uninstalled || hash_uninstalled {
                if let Some(ref sr) = fp.sysroot
                    && !detected_sysroots.contains(sr)
                {
                    detected_sysroots.push(sr.clone());
                }
                if let Some(h) = fp.rustc_hash {
                    uninstalled_fps.insert(h);
                }
                stale_set.insert(fp.dir_path.clone());
                if let Some(ref suffix) = fp.hash_suffix {
                    collect_matching_hash_artifacts(&profile_dir, suffix, &mut stale_set);
                }
            }
        }
    }

    if stale_set.is_empty() {
        return Ok(None);
    }

    let mut stale_paths: Vec<PathBuf> = stale_set.into_iter().collect();
    stale_paths.sort();
    let mut total_bytes: u64 = 0;
    for path in &stale_paths {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let (bytes, _) = measure_path(path, cancel)?;
        total_bytes = total_bytes.saturating_add(bytes);
    }

    if total_bytes == 0 {
        return Ok(None);
    }

    let mut uninstalled_fingerprints: Vec<u64> = uninstalled_fps.into_iter().collect();
    uninstalled_fingerprints.sort_unstable();

    Ok(Some(CargoSweepUninstalledCandidate {
        project_root: project_root.to_path_buf(),
        target_dir,
        stale_paths,
        total_bytes,
        uninstalled_fingerprints,
        detected_sysroots,
    }))
}

/// Emits [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep_toolchains"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for `<project_root>/target` artifacts built exclusively by
/// uninstalled Rust toolchains.
pub fn cargo_sweep_uninstalled_items_for_target(
    project_root: &Path,
    installed: &[InstalledRustToolchain],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let Some(cand) = scan_cargo_sweep_uninstalled_toolchains(project_root, installed, cancel)?
    else {
        return Ok(Vec::new());
    };

    let project_name = cand
        .project_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rust-project".to_string());
    let mut items = Vec::with_capacity(cand.stale_paths.len());

    for path in cand.stale_paths {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let (size_bytes, file_count) = measure_path(&path, cancel)?;
        if size_bytes == 0 && file_count == 0 {
            continue;
        }
        let rel = path
            .strip_prefix(&cand.target_dir)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| path.display().to_string());

        items.push(CleanItem {
            id: make_item_id("dev.rust.sweep_toolchains", &path.to_string_lossy()),
            cleaner_id: "dev.rust.sweep_toolchains".to_string(),
            label: format!("{project_name}: uninstalled-toolchain target/{rel}"),
            path,
            allowed_root: Some(cand.target_dir.clone()),
            size_bytes,
            file_count,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: Some(format!("Build process in {project_name}")),
            notes: Some(
                "Cargo artifacts built exclusively by uninstalled Rust toolchain(s); preserves installed toolchains and active .cargo-lock targets"
                    .to_string(),
            ),
        });
    }

    Ok(items)
}

/// Single-pass measurement of `<project_root>/target` that optionally collects stale
/// `cargo-sweep` items during the exact same directory traversal so callers do not walk
/// `target/` twice.
pub(crate) fn measure_target_and_sweep_items(
    project_root: &Path,
    target_dir: &Path,
    collect_sweep: bool,
    max_age_days: u64,
    cancel: &CancellationToken,
) -> Result<(u64, u64, Vec<CleanItem>), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Ok(root_meta) = std::fs::symlink_metadata(target_dir) else {
        return Ok((0, 0, Vec::new()));
    };
    if crate::fs_util::is_symlink_or_reparse_point(&root_meta) {
        return Ok((0, 0, Vec::new()));
    }
    if !root_meta.is_dir() {
        if !root_meta.is_file() {
            return Ok((0, 0, Vec::new()));
        }
        return Ok((
            crate::fs_util::allocated_regular_file_bytes(target_dir, &root_meta),
            1,
            Vec::new(),
        ));
    }

    let can_sweep = collect_sweep
        && std::fs::symlink_metadata(project_root.join("Cargo.toml"))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        && !is_protected_cleaner_target(target_dir)
        && !is_cargo_lock_actively_locked(&target_dir.join(".cargo-lock"));

    let mut locked_profiles: HashSet<&'static str> = HashSet::new();
    if can_sweep {
        for prof in ["debug", "release"] {
            if is_cargo_lock_actively_locked(&target_dir.join(prof).join(".cargo-lock")) {
                locked_profiles.insert(prof);
            }
        }
    }

    #[derive(Default)]
    struct BucketEntryAcc {
        bytes: u64,
        file_count: u64,
        root_mtime: Option<SystemTime>,
        latest_file_mtime: Option<SystemTime>,
        is_symlink: bool,
    }

    let (total_bytes, file_count, bucket_entries) =
        run_walk_with_serial_fallback(target_dir, |walker| {
            let mut total_bytes: u64 = 0;
            let mut file_count: u64 = 0;
            let mut bucket_entries: BTreeMap<
                (&'static str, &'static str),
                BTreeMap<std::ffi::OsString, BucketEntryAcc>,
            > = BTreeMap::new();

            for entry_res in walker {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        if err.is_busy() {
                            return Err(jwalk_busy_to_timed_out(
                                target_dir,
                                "cargo-sweep bucket traversal",
                                &err,
                            ));
                        }
                        continue;
                    }
                };
                let ft = entry.file_type();
                let is_regular_hint = !ft.is_symlink() && ft.is_file();
                let need_sweep_root = can_sweep && entry.depth() == 3;
                let meta_opt = if is_regular_hint || need_sweep_root {
                    entry.metadata().ok()
                } else {
                    None
                };

                let is_real_regular = is_regular_hint
                    && meta_opt.as_ref().is_some_and(|m| {
                        !crate::fs_util::is_symlink_or_reparse_point(m) && m.is_file()
                    });
                let mut cached_entry_path: Option<PathBuf> = None;
                let mut entry_bytes = 0u64;
                if is_real_regular && let Some(ref m) = meta_opt {
                    #[cfg(unix)]
                    {
                        entry_bytes =
                            crate::fs_util::allocated_regular_file_bytes(Path::new(""), m);
                    }
                    #[cfg(not(unix))]
                    {
                        let p = cached_entry_path.get_or_insert_with(|| entry.path());
                        entry_bytes = crate::fs_util::allocated_regular_file_bytes(p, m);
                    }
                    file_count += 1;
                    total_bytes = total_bytes.saturating_add(entry_bytes);
                }

                if can_sweep && entry.depth() >= 3 {
                    let entry_path = cached_entry_path.get_or_insert_with(|| entry.path());
                    let Ok(rel) = entry_path.strip_prefix(target_dir) else {
                        continue;
                    };
                    let mut comps = rel.components();
                    let (
                        Some(Component::Normal(prof_os)),
                        Some(Component::Normal(bucket_os)),
                        Some(Component::Normal(item_os)),
                    ) = (comps.next(), comps.next(), comps.next())
                    else {
                        continue;
                    };
                    let Some(prof) = prof_os.to_str() else {
                        continue;
                    };
                    let Some(bucket) = bucket_os.to_str() else {
                        continue;
                    };
                    let prof_static = match prof {
                        "debug" => "debug",
                        "release" => "release",
                        _ => continue,
                    };
                    if locked_profiles.contains(prof_static) || item_os == ".cargo-lock" {
                        continue;
                    }
                    let bucket_static = match bucket {
                        "deps" => "deps",
                        ".fingerprint" => ".fingerprint",
                        "build" => "build",
                        "incremental" => "incremental",
                        _ => continue,
                    };
                    let bucket_map = bucket_entries
                        .entry((prof_static, bucket_static))
                        .or_default();
                    let acc = if let Some(existing) = bucket_map.get_mut(item_os) {
                        existing
                    } else {
                        bucket_map.entry(item_os.to_os_string()).or_default()
                    };
                    if entry.depth() == 3 {
                        let is_sym_or_reparse = ft.is_symlink()
                            || meta_opt
                                .as_ref()
                                .is_some_and(crate::fs_util::is_symlink_or_reparse_point);
                        if is_sym_or_reparse {
                            acc.is_symlink = true;
                            continue;
                        }
                        if let Some(ref m) = meta_opt {
                            acc.root_mtime = m.modified().ok();
                            if is_real_regular {
                                acc.file_count += 1;
                                acc.bytes = acc.bytes.saturating_add(entry_bytes);
                                if let Ok(mtime) = m.modified() {
                                    acc.latest_file_mtime = Some(match acc.latest_file_mtime {
                                        Some(prev) => prev.max(mtime),
                                        None => mtime,
                                    });
                                }
                            }
                        }
                    } else if !acc.is_symlink && is_real_regular {
                        acc.file_count += 1;
                        acc.bytes = acc.bytes.saturating_add(entry_bytes);
                        if let Some(ref m) = meta_opt
                            && let Ok(mtime) = m.modified()
                        {
                            acc.latest_file_mtime = Some(match acc.latest_file_mtime {
                                Some(prev) => prev.max(mtime),
                                None => mtime,
                            });
                        }
                    }
                }
            }

            Ok((total_bytes, file_count, bucket_entries))
        })?;

    if !can_sweep || bucket_entries.is_empty() {
        return Ok((total_bytes, file_count, Vec::new()));
    }

    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_days.saturating_mul(86_400));
    let project_name = project_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rust-project".to_string());
    let mut sweep_items = Vec::new();

    for ((prof, bucket), items_map) in bucket_entries {
        for (item_os, acc) in items_map {
            if acc.is_symlink || (acc.bytes == 0 && acc.file_count == 0) {
                continue;
            }
            let Some(effective_mtime) = acc.latest_file_mtime.or(acc.root_mtime) else {
                continue;
            };
            if !now
                .duration_since(effective_mtime)
                .is_ok_and(|age| age > max_age)
            {
                continue;
            }
            let path = target_dir.join(prof).join(bucket).join(item_os);
            let idle_days = now
                .duration_since(effective_mtime)
                .ok()
                .map_or(max_age_days, |d| d.as_secs() / 86_400);
            let rel = path
                .strip_prefix(target_dir)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());

            sweep_items.push(CleanItem {
                id: make_item_id("dev.rust.sweep", &path.to_string_lossy()),
                cleaner_id: "dev.rust.sweep".to_string(),
                label: format!("{project_name}: stale target/{rel}"),
                path,
                allowed_root: Some(target_dir.to_path_buf()),
                size_bytes: acc.bytes,
                file_count: acc.file_count,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Stale { idle_days }),
                guard_process_names: Vec::new(),
                guard_app_label: Some(format!("Build process in {project_name}")),
                notes: Some(format!(
                    "Cargo incremental artifact older than {max_age_days} days (preserves recent build outputs)"
                )),
            });
        }
    }

    Ok((total_bytes, file_count, sweep_items))
}

fn measure_entry_stats_serial(
    path: &Path,
    meta: &std::fs::Metadata,
    cancel: &CancellationToken,
) -> Result<(u64, u64, Option<SystemTime>), CleanerError> {
    if crate::fs_util::is_symlink_or_reparse_point(meta) {
        return Ok((0, 0, None));
    }
    if !meta.is_dir() {
        if !meta.is_file() {
            return Ok((0, 0, None));
        }
        return Ok((
            crate::fs_util::allocated_regular_file_bytes(path, meta),
            1,
            meta.modified().ok(),
        ));
    }

    run_walk_with_serial_fallback(path, |walker| {
        let mut total_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut latest_file_mtime: Option<SystemTime> = None;

        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            path,
                            "cargo-sweep directory traversal",
                            &err,
                        ));
                    }
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "skipping unreadable cargo-sweep entry"
                    );
                    continue;
                }
            };
            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            if let Ok(m) = entry.metadata()
                && !crate::fs_util::is_symlink_or_reparse_point(&m)
                && m.is_file()
            {
                #[cfg(unix)]
                let bytes = crate::fs_util::allocated_regular_file_bytes(Path::new(""), &m);
                #[cfg(not(unix))]
                let bytes = {
                    let entry_path = entry.path();
                    crate::fs_util::allocated_regular_file_bytes(&entry_path, &m)
                };
                file_count += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                if let Ok(mtime) = m.modified() {
                    latest_file_mtime = Some(match latest_file_mtime {
                        Some(prev) => prev.max(mtime),
                        None => mtime,
                    });
                }
            }
        }

        Ok((
            total_bytes,
            file_count,
            latest_file_mtime.or_else(|| meta.modified().ok()),
        ))
    })
}

/// Global Rust toolchain cache cleaner (`~/.cargo/registry/cache`, `git/db`, `sccache`).
pub struct RustDevCleaner;

#[async_trait]
impl CleanerModule for RustDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.rust".to_string(),
            name: "Rust & Cargo Caches".to_string(),
            description: "Cargo registry crate cache, git db checkouts, and sccache".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if profile.has_toolchain(DevToolchain::Rust) || profile.has_toolchain(DevToolchain::Ccache)
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Rust toolchain not detected in PATH".to_string(),
            }
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let specs = [
            DevTargetSpec {
                label: "Cargo Registry Cache (.crate archives)",
                env_overrides: &[("CARGO_HOME", "registry/cache")],
                templates: &["~/.cargo/registry/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Registry Unpacked Sources",
                env_overrides: &[("CARGO_HOME", "registry/src")],
                templates: &["~/.cargo/registry/src"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Git DB",
                env_overrides: &[("CARGO_HOME", "git/db")],
                templates: &["~/.cargo/git/db"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Git Checkouts",
                env_overrides: &[("CARGO_HOME", "git/checkouts")],
                templates: &["~/.cargo/git/checkouts"],
                risk: RiskLevel::Safe,
                notes: Some("Unpacked Cargo git dependency checkouts (re-fetched on next build)"),
            },
            DevTargetSpec {
                label: "sccache Compiler Cache",
                env_overrides: &[("SCCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sccache",
                    "~/.cache/sccache",
                    "~/Library/Caches/Mozilla.sccache",
                    "%LOCALAPPDATA%/Mozilla/sccache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.rust",
            CleanerCategory::DevGlobal,
            &["cargo", "rustc", "rust-analyzer", "sccache"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
