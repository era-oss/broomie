//! Tier 2 Recovery: Read-only CoW snapshot & Volume Shadow Copy discovery, lazy browsing,
//! and safe no-clobber restore.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration as StdDuration;

use broomie_platform::Sha256;
use broomie_platform::cmd::{BoundedCommandError, run_command_bounded_os};
use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::{
    ConflictPolicy, RecoveryError, RecoveryExportItemResult, RecoveryExportSummary,
    SnapperChangeKind, SnapperDiffEntry, SnapperDiffReport, SnapperRollbackResult, SnapshotEntry,
    SnapshotInfo, SnapshotProvider,
};
use crate::safety::{
    available_space_bytes, canonicalize_safe_restore_prefix, create_dir_all_nofollow,
    lexical_normalize, open_readonly_nofollow, portable_name, validate_relative_subpath,
    validate_safe_restore_target, write_atomic_noclobber, write_state_file_atomic,
};
use crate::vault::{vault_protect_paths_with_quota, vault_prune_root, vault_restore_batch};

#[cfg(any(target_os = "macos", all(test, unix)))]
mod apfs;

/// Discovers read-only snapshots on the current OS without mutating any mounts.
pub fn list_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    #[cfg(target_os = "linux")]
    {
        list_linux_snapshots()
    }
    #[cfg(target_os = "macos")]
    {
        list_macos_snapshots()
    }
    #[cfg(target_os = "windows")]
    {
        list_windows_vss_snapshots()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
}

/// Discovers Snapper, Timeshift, and ZFS snapshots given explicit root directories.
///
/// Designed for both live Linux probing and deterministic cross-platform unit testing.
pub fn discover_snapshots_in_roots(
    snapper_dirs: &[PathBuf],
    timeshift_dirs: &[PathBuf],
    zfs_mount_roots: &[PathBuf],
) -> Vec<SnapshotInfo> {
    let mut out = Vec::new();
    let mut seen_roots = HashSet::new();

    for snapper_root in snapper_dirs {
        if !snapper_root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(snapper_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let base = entry.path();
            let snap_dir = base.join("snapshot");
            if !snap_dir.is_dir() || !seen_roots.insert(snap_dir.clone()) {
                continue;
            }
            let id_str = entry.file_name().to_string_lossy().into_owned();
            let info_xml = base.join("info.xml");
            let (created_at, description) = fs::read_to_string(&info_xml)
                .map(|xml| parse_snapper_info_xml(&xml))
                .unwrap_or((None, None));
            let volume = snapper_root
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/".to_string());

            out.push(SnapshotInfo {
                id: format!("snapper:{id_str}"),
                provider: SnapshotProvider::Snapper,
                name: format!("Snapper #{id_str}"),
                created_at,
                root_path: snap_dir,
                volume,
                description,
                is_read_only: true,
            });
        }
    }

    for ts_root in timeshift_dirs {
        if !ts_root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(ts_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let base = entry.path();
            if !base.is_dir() {
                continue;
            }
            // Timeshift uses either `<snap>/localhost` (rsync) or `<snap>/@` (btrfs) or `<snap>`.
            let root_path = if base.join("@").is_dir() {
                base.join("@")
            } else if base.join("localhost").is_dir() {
                base.join("localhost")
            } else {
                base.clone()
            };
            if !seen_roots.insert(root_path.clone()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let created_at = parse_timeshift_name_date(&name);

            out.push(SnapshotInfo {
                id: format!("timeshift:{name}"),
                provider: SnapshotProvider::Timeshift,
                name,
                created_at,
                root_path,
                volume: ts_root.display().to_string(),
                description: None,
                is_read_only: true,
            });
        }
    }

    for zfs_mount in zfs_mount_roots {
        let zfs_snap_dir = zfs_mount.join(".zfs").join("snapshot");
        if !zfs_snap_dir.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&zfs_snap_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let root_path = entry.path();
            if !root_path.is_dir() || !seen_roots.insert(root_path.clone()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let created_at = fs::metadata(&root_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .map(DateTime::<Utc>::from);
            out.push(SnapshotInfo {
                id: format!("zfs:{}@{name}", zfs_mount.display()),
                provider: SnapshotProvider::Zfs,
                name,
                created_at,
                root_path,
                volume: zfs_mount.display().to_string(),
                description: None,
                is_read_only: true,
            });
        }
    }

    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.name.cmp(&b.name)));
    out
}

#[cfg(target_os = "linux")]
fn list_linux_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let mut snapper_dirs = vec![PathBuf::from("/.snapshots")];
    let timeshift_dirs = vec![
        PathBuf::from("/run/timeshift/backup/timeshift/snapshots"),
        PathBuf::from("/run/timeshift/backup/timeshift-btrfs/snapshots"),
        PathBuf::from("/timeshift/snapshots"),
        PathBuf::from("/timeshift-btrfs/snapshots"),
    ];
    let mut zfs_mounts = Vec::new();

    if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
        for line in mountinfo.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let left_fields: Vec<&str> = left.split_whitespace().collect();
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            let Some(mount_raw) = left_fields.get(4) else {
                continue;
            };
            let Some(fs_type) = right_fields.first() else {
                continue;
            };
            let mount = PathBuf::from(
                mount_raw
                    .replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\134", "\\"),
            );
            if *fs_type == "btrfs" {
                let candidate = mount.join(".snapshots");
                if candidate.is_dir() && !snapper_dirs.contains(&candidate) {
                    snapper_dirs.push(candidate);
                }
            } else if *fs_type == "zfs" {
                zfs_mounts.push(mount);
            }
        }
    }

    Ok(discover_snapshots_in_roots(
        &snapper_dirs,
        &timeshift_dirs,
        &zfs_mounts,
    ))
}

/// Extracts mounted APFS Data/user volume mount points from macOS `mount` output,
/// prioritizing `/System/Volumes/Data` and `/Volumes/*` while skipping `.timemachine`,
/// `Preboot`, `VM`, `Update`, and `Recovery` system helper volumes.
#[must_use]
pub fn parse_macos_apfs_mount_points(mount_stdout: &str) -> Vec<PathBuf> {
    let mut volumes = Vec::new();
    let mut seen = HashSet::new();

    for (source, mount, _) in macos_apfs_mounts(mount_stdout) {
        // Snapshot mounts are not base volumes; notably this excludes our own temporary mounts.
        if source.contains('@') {
            continue;
        }
        if mount.contains(".timemachine")
            || matches!(
                mount,
                "/System/Volumes/Preboot"
                    | "/System/Volumes/VM"
                    | "/System/Volumes/Update"
                    | "/System/Volumes/Recovery"
                    | "/System/Volumes/Hardware"
                    | "/System/Volumes/iSCPreboot"
                    | "/System/Volumes/xarts"
            )
        {
            continue;
        }
        let pb = PathBuf::from(mount);
        if seen.insert(pb.clone()) {
            volumes.push(pb);
        }
    }

    // Prioritize `/System/Volumes/Data` first, then `/Volumes/*`, then `/`.
    volumes.sort_by_key(|p| {
        let s = p.to_string_lossy();
        if s == "/System/Volumes/Data" {
            (0u8, s.into_owned())
        } else if s.starts_with("/Volumes/") {
            (1u8, s.into_owned())
        } else if s == "/" {
            (2u8, s.into_owned())
        } else {
            (3u8, s.into_owned())
        }
    });
    volumes
}

fn macos_apfs_mounts(stdout: &str) -> impl Iterator<Item = (&str, &str, bool)> {
    stdout.lines().filter_map(|line| {
        let line = line.trim_end();
        let (source, rest) = line.split_once(" on ")?;
        let (mount, options) = rest.rsplit_once(" (")?;
        let mut options = options.strip_suffix(')')?.split(',').map(str::trim);
        if !options.next()?.eq_ignore_ascii_case("apfs") || !mount.starts_with('/') {
            return None;
        }
        Some((source, mount, options.any(|opt| opt == "read-only")))
    })
}

#[cfg(target_os = "macos")]
fn list_macos_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let mut mount_targets = apfs::mount_table()
        .map(|stdout| parse_macos_apfs_mount_points(&stdout))
        .unwrap_or_default();

    for fallback in [PathBuf::from("/System/Volumes/Data"), PathBuf::from("/")] {
        if fallback.is_dir() && !mount_targets.contains(&fallback) {
            mount_targets.push(fallback);
        }
    }

    let mut snapshots = Vec::new();
    let mut seen_ids = HashSet::new();

    for vol in mount_targets {
        let vol_str = vol.to_string_lossy().into_owned();
        let Ok(stdout) = apfs::list_local_snapshots(&vol) else {
            continue;
        };
        for snap in parse_tmutil_output_for_volume(&stdout, &vol_str) {
            if seen_ids.insert(snap.id.clone()) {
                snapshots.push(snap);
            }
        }
    }

    prefer_apfs_data_snapshots(&mut snapshots);
    snapshots.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.name.cmp(&b.name)));
    Ok(snapshots)
}

#[cfg(any(target_os = "macos", test))]
fn prefer_apfs_data_snapshots(snapshots: &mut Vec<SnapshotInfo>) {
    // On a split boot volume, tmutil can report the Data snapshot for both queries.
    // Prefer the explicit Data descriptor; the bridge also accepts the previous root ID.
    let data_names: HashSet<_> = snapshots
        .iter()
        .filter(|snap| snap.volume == "/System/Volumes/Data")
        .map(|snap| snap.name.clone())
        .collect();
    snapshots.retain(|snap| snap.volume != "/" || !data_names.contains(&snap.name));
}

#[cfg(target_os = "windows")]
fn list_windows_vss_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let output = broomie_platform::cmd::run_command_bounded(
        "vssadmin",
        &["list", "shadows"],
        &[],
        std::time::Duration::from_secs(10),
        4 * 1024 * 1024,
    )
    .map_err(|err| RecoveryError::Io(std::io::Error::other(err.to_string())))?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_vssadmin_output(&stdout))
}

/// Parses `tmutil listlocalsnapshots /` output into [`SnapshotInfo`] descriptors.
#[must_use]
pub fn parse_tmutil_output(stdout: &str) -> Vec<SnapshotInfo> {
    parse_tmutil_output_for_volume(stdout, "/")
}

/// Parses `tmutil listlocalsnapshots <volume>` output into [`SnapshotInfo`] descriptors.
#[must_use]
pub fn parse_tmutil_output_for_volume(stdout: &str, volume: &str) -> Vec<SnapshotInfo> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if validate_tmutil_snapshot_name(trimmed).is_err() {
            continue;
        }
        let created_at = parse_tmutil_timestamp(trimmed);
        out.push(SnapshotInfo {
            id: if volume == "/" {
                format!("apfs:{trimmed}")
            } else {
                format!("apfs:{volume}:{trimmed}")
            },
            provider: SnapshotProvider::ApfsTimeMachine,
            name: trimmed.to_string(),
            created_at,
            // tmutil lists snapshot names, not mounted directory paths.
            root_path: PathBuf::new(),
            volume: volume.to_string(),
            description: Some("APFS local Time Machine snapshot".to_string()),
            is_read_only: true,
        });
    }
    out
}

/// Parses `vssadmin list shadows` output into [`SnapshotInfo`] descriptors with
/// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` roots.
#[must_use]
pub fn parse_vssadmin_output(stdout: &str) -> Vec<SnapshotInfo> {
    let mut out = Vec::new();
    let mut cur_id: Option<String> = None;
    let mut cur_vol: Option<String> = None;
    let mut cur_device: Option<String> = None;
    let mut cur_created: Option<DateTime<Utc>> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(dev) = cur_device.take() {
                let id = cur_id.take().unwrap_or_else(|| dev.clone());
                let vol = cur_vol.take().unwrap_or_default();
                let normalized_dev = normalize_vss_root(&dev);
                let name = normalized_dev
                    .trim_end_matches('\\')
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&normalized_dev)
                    .to_string();
                out.push(SnapshotInfo {
                    id: format!("vss:{id}"),
                    provider: SnapshotProvider::WindowsVss,
                    name,
                    created_at: cur_created.take(),
                    root_path: PathBuf::from(normalized_dev),
                    volume: vol,
                    description: None,
                    is_read_only: true,
                });
            }
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("Shadow Copy ID:") {
            cur_id = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("Original Volume:") {
            cur_vol = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("Shadow Copy Volume:") {
            cur_device = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("Creation Time:") {
            cur_created = parse_vss_creation_time(val.trim());
        }
    }

    if let Some(dev) = cur_device {
        let id = cur_id.unwrap_or_else(|| dev.clone());
        let vol = cur_vol.unwrap_or_default();
        let normalized_dev = normalize_vss_root(&dev);
        let name = normalized_dev
            .trim_end_matches('\\')
            .rsplit('\\')
            .next()
            .unwrap_or(&normalized_dev)
            .to_string();
        out.push(SnapshotInfo {
            id: format!("vss:{id}"),
            provider: SnapshotProvider::WindowsVss,
            name,
            created_at: cur_created,
            root_path: PathBuf::from(normalized_dev),
            volume: vol,
            description: None,
            is_read_only: true,
        });
    }

    out
}

fn parse_snapper_info_xml(xml: &str) -> (Option<DateTime<Utc>>, Option<String>) {
    let date = extract_xml_tag(xml, "date").and_then(|s| {
        DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|d| d.with_timezone(&Utc))
            .or_else(|| {
                NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S")
                    .ok()
                    .map(|n| Utc.from_utc_datetime(&n))
            })
    });
    let desc = extract_xml_tag(xml, "description").filter(|s| !s.is_empty());
    (date, desc)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn parse_timeshift_name_date(name: &str) -> Option<DateTime<Utc>> {
    // e.g. `2026-12-03_14-00-00`
    let prefix: String = name.chars().take(19).collect();
    NaiveDateTime::parse_from_str(&prefix, "%Y-%m-%d_%H-%M-%S")
        .ok()
        .map(|n| Utc.from_utc_datetime(&n))
}

fn parse_tmutil_timestamp(name: &str) -> Option<DateTime<Utc>> {
    // `com.apple.TimeMachine.2026-12-03-140000.local`
    let rest = name.strip_prefix("com.apple.TimeMachine.")?;
    let date_part = rest.split('.').next()?;
    NaiveDateTime::parse_from_str(date_part, "%Y-%m-%d-%H%M%S")
        .ok()
        .map(|n| Utc.from_utc_datetime(&n))
}

/// Ensures Windows VSS `\\?\GLOBALROOT\...` paths carry a trailing backslash so Win32 directory
/// enumeration opens the filesystem root rather than the raw volume device.
#[must_use]
pub fn normalize_vss_root(raw: &str) -> String {
    let trimmed = raw.trim();
    let unified = trimmed.replace('/', "\\");
    if unified.len() >= 15
        && unified[..15].eq_ignore_ascii_case(r"\\?\GLOBALROOT\")
        && !unified.ends_with('\\')
    {
        format!(r"{unified}\")
    } else {
        unified
    }
}

fn is_vss_globalroot_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let unified = s.replace('/', "\\");
    unified.len() >= 15 && unified[..15].eq_ignore_ascii_case(r"\\?\GLOBALROOT\")
}

fn parse_vss_creation_time(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%d.%m.%Y %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

fn resolve_apfs_snapshot_root(snapshot_name: &str) -> PathBuf {
    resolve_apfs_snapshot_root_in(Path::new("/Volumes"), snapshot_name)
}

/// Resolves mounted macOS APFS Time Machine local snapshot paths beneath `volumes_root`.
#[must_use]
pub fn resolve_apfs_snapshot_root_in(volumes_root: &Path, snapshot_name: &str) -> PathBuf {
    let tm_root = volumes_root.join(".timemachine");
    let direct = tm_root.join(snapshot_name);
    if direct.is_dir() {
        return direct;
    }

    if let Some(date_stem) = snapshot_name
        .strip_prefix("com.apple.TimeMachine.")
        .and_then(|rest| rest.split('.').next())
    {
        let backup_name = format!("{date_stem}.backup");
        if let Ok(uuids) = fs::read_dir(&tm_root) {
            for uuid_ent in uuids.flatten() {
                let uuid_path = uuid_ent.path();
                if !uuid_path.is_dir() {
                    continue;
                }
                let backup_dir = uuid_path.join(&backup_name);
                if backup_dir.is_dir() {
                    return backup_dir;
                }
                let named_dir = uuid_path.join(snapshot_name);
                if named_dir.is_dir() {
                    return named_dir;
                }
            }
        }

        let legacy_db = volumes_root
            .join("com.apple.TimeMachine.localsnapshots")
            .join("Backups.backupdb");
        if let Ok(hosts) = fs::read_dir(&legacy_db) {
            for host_ent in hosts.flatten() {
                let host_dir = host_ent.path();
                if !host_dir.is_dir() {
                    continue;
                }
                let Ok(snaps) = fs::read_dir(&host_dir) else {
                    continue;
                };
                for snap_ent in snaps.flatten() {
                    let sname = snap_ent.file_name().to_string_lossy().into_owned();
                    if sname.starts_with(date_stem) && snap_ent.path().is_dir() {
                        return snap_ent.path();
                    }
                }
            }
        }
    }

    direct
}

fn resolve_snapshot_root(snapshot_root: &Path) -> Result<(PathBuf, bool), RecoveryError> {
    if snapshot_root.as_os_str().is_empty() {
        return Err(RecoveryError::NotFound(
            "snapshot has no filesystem root".to_owned(),
        ));
    }
    if is_vss_globalroot_path(snapshot_root) {
        let normalized = PathBuf::from(normalize_vss_root(&snapshot_root.to_string_lossy()));
        if let Ok(canon) = fs::canonicalize(&normalized)
            && is_vss_globalroot_path(&canon)
        {
            return Ok((canon, true));
        }
        let meta = fs::metadata(&normalized)?;
        if !meta.is_dir() {
            return Err(RecoveryError::NotFound(format!(
                "snapshot directory does not exist: {}",
                normalized.display()
            )));
        }
        return Ok((normalized, true));
    }

    Ok((fs::canonicalize(snapshot_root)?, false))
}

fn resolve_snapshot_subpath(
    canon_root: &Path,
    is_vss_globalroot: bool,
    safe_rel: &Path,
) -> Result<PathBuf, RecoveryError> {
    if safe_rel.as_os_str().is_empty() {
        return Ok(canon_root.to_path_buf());
    }

    // Walk component-by-component first to reject any symlink/junction inside the snapshot tree.
    let mut cur = canon_root.to_path_buf();
    for comp in safe_rel.components() {
        cur.push(comp.as_os_str());
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() {
            return Err(RecoveryError::PathTraversal(format!(
                "symlink escaped snapshot root: {}",
                safe_rel.display()
            )));
        }
    }

    if is_vss_globalroot {
        if let Ok(canon_target) = fs::canonicalize(&cur)
            && crate::safety::path_starts_with(&canon_target, canon_root)
        {
            return Ok(canon_target);
        }
        return Ok(cur);
    }

    let canon_target = fs::canonicalize(&cur)?;
    if !crate::safety::path_starts_with(&canon_target, canon_root) {
        return Err(RecoveryError::PathTraversal(format!(
            "symlink escaped snapshot root: {}",
            safe_rel.display()
        )));
    }
    Ok(canon_target)
}

/// Browses a discovered snapshot, resolving an APFS view only for the duration of the read.
pub fn browse_discovered_snapshot(
    snapshot: &SnapshotInfo,
    rel_path: &Path,
) -> Result<Vec<SnapshotEntry>, RecoveryError> {
    // Reject bad paths before initiating APFS mount work.
    let safe_rel = validate_relative_subpath(rel_path)?;
    let display_root = if snapshot.provider == SnapshotProvider::ApfsTimeMachine {
        Path::new(&snapshot.volume)
    } else {
        snapshot.root_path.as_path()
    };
    with_discovered_snapshot_root(snapshot, |root| {
        browse_snapshot_subdir(root, display_root, &safe_rel)
    })
}

fn with_discovered_snapshot_root<T>(
    snapshot: &SnapshotInfo,
    read: impl FnOnce(&Path) -> Result<T, RecoveryError>,
) -> Result<T, RecoveryError> {
    if snapshot.provider == SnapshotProvider::ApfsTimeMachine {
        #[cfg(target_os = "macos")]
        return apfs::with_snapshot_root(snapshot, read);
        #[cfg(not(target_os = "macos"))]
        return Err(broomie_platform::PlatformError::Unsupported(
            "browsing or restoring APFS Time Machine snapshots requires macOS".to_owned(),
        )
        .into());
    }
    read(&snapshot.root_path)
}

/// Lazily lists immediate children of `snapshot_root / rel_path` while enforcing strict
/// relative-path traversal rejection and symlink confinement within `snapshot_root`.
pub fn browse_snapshot_dir(
    snapshot_root: &Path,
    rel_path: &Path,
) -> Result<Vec<SnapshotEntry>, RecoveryError> {
    let safe_rel = validate_relative_subpath(rel_path)?;
    browse_snapshot_subdir(snapshot_root, snapshot_root, &safe_rel)
}

fn browse_snapshot_subdir(
    snapshot_root: &Path,
    display_root: &Path,
    safe_rel: &Path,
) -> Result<Vec<SnapshotEntry>, RecoveryError> {
    let (canon_root, is_vss) = resolve_snapshot_root(snapshot_root)
        .map_err(|err| snapshot_directory_error(display_root, err))?;
    let display_target = if safe_rel.as_os_str().is_empty() {
        display_root
    } else {
        safe_rel
    };
    let canon_target = resolve_snapshot_subpath(&canon_root, is_vss, safe_rel)
        .map_err(|err| snapshot_directory_error(display_target, err))?;
    let mut entries = Vec::new();
    let dir_entries = fs::read_dir(&canon_target)
        .map_err(|err| snapshot_directory_error(display_target, err.into()))?;
    for entry in dir_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_rel = safe_rel.join(&name);
        let is_dir = meta.is_dir();
        let size_bytes = if is_dir { 0 } else { meta.len() };
        let modified_at = meta.modified().ok().map(DateTime::<Utc>::from);

        entries.push(SnapshotEntry {
            name,
            rel_path: entry_rel,
            is_dir,
            size_bytes,
            modified_at,
        });
    }

    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    Ok(entries)
}

fn snapshot_directory_error(path: &Path, err: RecoveryError) -> RecoveryError {
    match err {
        RecoveryError::Io(err) if err.kind() == ErrorKind::PermissionDenied => {
            RecoveryError::PermissionDenied {
                path: path.to_path_buf(),
                hint: "Check that the Broomie process has permission to read this snapshot directory (including Full Disk Access on macOS).".to_string(),
            }
        }
        RecoveryError::Io(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            RecoveryError::NotFound(format!("snapshot directory {}: {err}", path.display()))
        }
        other => other,
    }
}

/// Restores from a discovered snapshot using the same read-only view as browsing.
pub fn restore_discovered_snapshot_items(
    snapshot: &SnapshotInfo,
    rel_paths: &[PathBuf],
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let safe_dest = validate_safe_restore_target(dest_dir, forbidden_prefixes)?;
    let safe_dest = canonicalize_safe_restore_prefix(&safe_dest)?;
    let safe_dest = validate_safe_restore_target(&safe_dest, forbidden_prefixes)?;
    let display_root = if snapshot.provider == SnapshotProvider::ApfsTimeMachine {
        Path::new(&snapshot.volume)
    } else {
        snapshot.root_path.as_path()
    };
    with_discovered_snapshot_root(snapshot, |root| {
        restore_snapshot_paths(
            root,
            display_root,
            rel_paths,
            &safe_dest,
            conflict_policy,
            dry_run,
        )
    })
}

/// Copies selected relative paths out of a read-only snapshot into `dest_dir` with strict
/// path validation, free-space check, and no-clobber atomic writes.
pub fn restore_snapshot_items(
    snapshot_root: &Path,
    rel_paths: &[PathBuf],
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let safe_dest = validate_safe_restore_target(dest_dir, forbidden_prefixes)?;
    let safe_dest = canonicalize_safe_restore_prefix(&safe_dest)?;
    let safe_dest = validate_safe_restore_target(&safe_dest, forbidden_prefixes)?;
    restore_snapshot_paths(
        snapshot_root,
        snapshot_root,
        rel_paths,
        &safe_dest,
        conflict_policy,
        dry_run,
    )
}

fn restore_snapshot_paths(
    snapshot_root: &Path,
    display_root: &Path,
    rel_paths: &[PathBuf],
    safe_dest: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
) -> Result<RecoveryExportSummary, RecoveryError> {
    let (canon_root, is_vss) = resolve_snapshot_root(snapshot_root)
        .map_err(|err| snapshot_directory_error(display_root, err))?;

    let mut summary = RecoveryExportSummary {
        total_requested: rel_paths.len(),
        succeeded: 0,
        skipped: 0,
        failed: 0,
        bytes_written: 0,
        dry_run,
        items: Vec::with_capacity(rel_paths.len()),
    };

    for rel in rel_paths {
        match restore_single_snapshot_path(
            &canon_root,
            is_vss,
            rel,
            safe_dest,
            conflict_policy,
            dry_run,
        ) {
            Ok(item) => {
                if item.skipped {
                    summary.skipped += 1;
                } else {
                    summary.succeeded += 1;
                    summary.bytes_written =
                        summary.bytes_written.saturating_add(item.bytes_written);
                }
                summary.items.push(item);
            }
            Err(err) => {
                summary.failed += 1;
                summary.items.push(RecoveryExportItemResult {
                    candidate_id: None,
                    label: rel.display().to_string(),
                    source_desc: rel.display().to_string(),
                    destination: None,
                    bytes_written: 0,
                    skipped: false,
                    dry_run,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(summary)
}

fn restore_single_snapshot_path(
    canon_root: &Path,
    is_vss: bool,
    rel: &Path,
    safe_dest: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
) -> Result<RecoveryExportItemResult, RecoveryError> {
    let safe_rel = validate_relative_subpath(rel)?;
    if safe_rel.as_os_str().is_empty() {
        return Err(RecoveryError::PathTraversal(
            "cannot restore empty snapshot relative path".to_string(),
        ));
    }

    let canon_src = resolve_snapshot_subpath(canon_root, is_vss, &safe_rel)
        .map_err(|err| snapshot_directory_error(&safe_rel, err))?;

    let meta = fs::symlink_metadata(&canon_src)
        .map_err(|err| snapshot_directory_error(&safe_rel, err.into()))?;
    let leaf_name = safe_rel
        .file_name()
        .map(|s| portable_name(&s.to_string_lossy()))
        .unwrap_or_else(|| "restored".to_string());

    if meta.is_file() {
        let size = meta.len();
        let planned = safe_dest.join(&leaf_name);
        if matches!(conflict_policy, ConflictPolicy::Skip) && fs::symlink_metadata(&planned).is_ok()
        {
            return Ok(RecoveryExportItemResult {
                candidate_id: None,
                label: leaf_name,
                source_desc: safe_rel.display().to_string(),
                destination: Some(planned),
                bytes_written: 0,
                skipped: true,
                dry_run,
                error: None,
            });
        }

        if dry_run {
            return Ok(RecoveryExportItemResult {
                candidate_id: None,
                label: leaf_name,
                source_desc: safe_rel.display().to_string(),
                destination: Some(planned),
                bytes_written: size,
                skipped: false,
                dry_run: true,
                error: None,
            });
        }

        create_dir_all_nofollow(safe_dest)?;
        if let Ok(avail) = available_space_bytes(safe_dest)
            && avail < size
        {
            return Err(RecoveryError::InsufficientSpace {
                required: size,
                available: avail,
            });
        }

        let written_path = write_atomic_noclobber(safe_dest, &leaf_name, |out| {
            let mut src_file = open_readonly_nofollow(&canon_src)?;
            std::io::copy(&mut src_file, out)?;
            Ok(())
        })?;

        return Ok(RecoveryExportItemResult {
            candidate_id: None,
            label: leaf_name,
            source_desc: safe_rel.display().to_string(),
            destination: Some(written_path),
            bytes_written: size,
            skipped: false,
            dry_run: false,
            error: None,
        });
    }

    if meta.is_dir() {
        let est_bytes = measure_dir_bytes(&canon_src)?;
        let planned_dir = safe_dest.join(&leaf_name);
        if dry_run {
            return Ok(RecoveryExportItemResult {
                candidate_id: None,
                label: leaf_name,
                source_desc: safe_rel.display().to_string(),
                destination: Some(planned_dir),
                bytes_written: est_bytes,
                skipped: false,
                dry_run: true,
                error: None,
            });
        }
        create_dir_all_nofollow(safe_dest)?;
        if let Ok(avail) = available_space_bytes(safe_dest)
            && avail < est_bytes
        {
            return Err(RecoveryError::InsufficientSpace {
                required: est_bytes,
                available: avail,
            });
        }
        let written = copy_snapshot_dir(&canon_src, &planned_dir, conflict_policy)?;
        return Ok(RecoveryExportItemResult {
            candidate_id: None,
            label: leaf_name,
            source_desc: safe_rel.display().to_string(),
            destination: Some(planned_dir),
            bytes_written: written,
            skipped: false,
            dry_run: false,
            error: None,
        });
    }

    Err(RecoveryError::UnsupportedFilesystem(format!(
        "unsupported snapshot entry type: {}",
        rel.display()
    )))
}

fn measure_dir_bytes(dir: &Path) -> Result<u64, RecoveryError> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(measure_dir_bytes(&p)?);
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

fn copy_snapshot_dir(
    src_dir: &Path,
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<u64, RecoveryError> {
    create_dir_all_nofollow(dest_dir)?;
    let mut written = 0u64;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = portable_name(&entry.file_name().to_string_lossy());
        if meta.is_dir() {
            written = written.saturating_add(copy_snapshot_dir(
                &path,
                &dest_dir.join(name),
                conflict_policy,
            )?);
        } else if meta.is_file() {
            if matches!(conflict_policy, ConflictPolicy::Skip)
                && fs::symlink_metadata(dest_dir.join(&name)).is_ok()
            {
                continue;
            }
            let size = meta.len();
            write_atomic_noclobber(dest_dir, &name, |out| {
                let mut f = open_readonly_nofollow(&path)?;
                std::io::copy(&mut f, out)?;
                Ok(())
            })?;
            written = written.saturating_add(size);
        }
    }
    Ok(written)
}

/// Validates a Snapper configuration name strictly against `[A-Za-z0-9_-]+` (1..=64 chars).
fn validate_snapper_config_name(config_name: &str) -> Result<&str, RecoveryError> {
    if config_name.is_empty()
        || config_name.len() > 64
        || !config_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid snapper config name '{config_name}': expected [A-Za-z0-9_-]+"
        )));
    }
    Ok(config_name)
}

/// Parses `snapper status <pre>..<post>` stdout lines into [`SnapperDiffEntry`] records.
#[must_use]
pub fn parse_snapper_status_output(stdout: &str) -> Vec<SnapperDiffEntry> {
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(split_pos) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let status_code = &trimmed[..split_pos];
        let raw_path = trimmed[split_pos..].trim();
        if status_code.is_empty()
            || raw_path.is_empty()
            || !status_code
                .chars()
                .all(|c| matches!(c, '+' | '-' | 'c' | 't' | 'p' | 'u' | 'g' | 'x' | '.'))
        {
            continue;
        }

        let kind = if status_code.starts_with('+') {
            SnapperChangeKind::Created
        } else if status_code.starts_with('-') {
            SnapperChangeKind::Deleted
        } else if status_code.starts_with('t') {
            SnapperChangeKind::TypeChanged
        } else if status_code.starts_with('c') {
            SnapperChangeKind::Modified
        } else if status_code.contains(['p', 'u', 'g', 'x']) {
            SnapperChangeKind::PermissionsChanged
        } else {
            SnapperChangeKind::Modified
        };

        let rel_str = raw_path.trim_start_matches(['/', '\\']);
        let rel_path = if rel_str.is_empty() {
            PathBuf::from(".")
        } else {
            PathBuf::from(rel_str)
        };
        entries.push(SnapperDiffEntry {
            status_code: status_code.to_string(),
            kind,
            rel_path,
        });
    }
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntryMeta {
    is_dir: bool,
    size: u64,
    sha256: Option<[u8; 32]>,
    mode: u32,
}

fn collect_tree_snapshot_entries(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<PathBuf, TreeEntryMeta>,
) -> Result<(), RecoveryError> {
    let mut children: Vec<_> = fs::read_dir(cur)?.filter_map(Result::ok).collect();
    children.sort_by_key(|e| e.file_name());

    for entry in children {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::MetadataExt;
            meta.mode() & 0o7777
        };
        #[cfg(not(unix))]
        let mode = if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        };

        if meta.is_dir() {
            out.insert(
                rel.to_path_buf(),
                TreeEntryMeta {
                    is_dir: true,
                    size: 0,
                    sha256: None,
                    mode,
                },
            );
            collect_tree_snapshot_entries(root, &path, out)?;
        } else if meta.is_file() {
            let mut file = open_readonly_nofollow(&path)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            out.insert(
                rel.to_path_buf(),
                TreeEntryMeta {
                    is_dir: false,
                    size: meta.len(),
                    sha256: Some(hasher.finalize_bytes()),
                    mode,
                },
            );
        }
    }
    Ok(())
}

fn build_snapper_diff_report(
    config_name: &str,
    pre_id: u64,
    post_id: u64,
    entries: Vec<SnapperDiffEntry>,
) -> SnapperDiffReport {
    let mut created_count = 0usize;
    let mut deleted_count = 0usize;
    let mut modified_count = 0usize;
    for entry in &entries {
        match entry.kind {
            SnapperChangeKind::Created => created_count += 1,
            SnapperChangeKind::Deleted => deleted_count += 1,
            SnapperChangeKind::Modified => modified_count += 1,
            SnapperChangeKind::PermissionsChanged | SnapperChangeKind::TypeChanged => {}
        }
    }
    SnapperDiffReport {
        config_name: config_name.to_string(),
        pre_id,
        post_id,
        entries,
        created_count,
        deleted_count,
        modified_count,
    }
}

/// Pure, deterministic directory/metadata/hash tree diff comparing two snapshot roots (`root_a`
/// as `pre_id` vs `root_b` as `post_id`) without requiring a live Snapper daemon.
pub fn diff_snapshot_trees_pure(
    config_name: &str,
    pre_id: u64,
    post_id: u64,
    root_a: &Path,
    root_b: &Path,
) -> Result<SnapperDiffReport, RecoveryError> {
    let valid_cfg = validate_snapper_config_name(config_name)?;
    if !root_a.is_dir() {
        return Err(RecoveryError::NotFound(format!(
            "pre-snapshot root is not a directory: {}",
            root_a.display()
        )));
    }
    if !root_b.is_dir() {
        return Err(RecoveryError::NotFound(format!(
            "post-snapshot root is not a directory: {}",
            root_b.display()
        )));
    }

    let mut tree_a = BTreeMap::new();
    let mut tree_b = BTreeMap::new();
    collect_tree_snapshot_entries(root_a, root_a, &mut tree_a)?;
    collect_tree_snapshot_entries(root_b, root_b, &mut tree_b)?;

    let mut all_paths = BTreeMap::<PathBuf, ()>::new();
    for k in tree_a.keys().chain(tree_b.keys()) {
        all_paths.insert(k.clone(), ());
    }

    let mut entries = Vec::new();
    for rel_path in all_paths.keys() {
        match (tree_a.get(rel_path), tree_b.get(rel_path)) {
            (None, Some(_)) => entries.push(SnapperDiffEntry {
                status_code: "+.....".to_string(),
                kind: SnapperChangeKind::Created,
                rel_path: rel_path.clone(),
            }),
            (Some(_), None) => entries.push(SnapperDiffEntry {
                status_code: "-.....".to_string(),
                kind: SnapperChangeKind::Deleted,
                rel_path: rel_path.clone(),
            }),
            (Some(a), Some(b)) => {
                if a.is_dir != b.is_dir {
                    entries.push(SnapperDiffEntry {
                        status_code: "t.....".to_string(),
                        kind: SnapperChangeKind::TypeChanged,
                        rel_path: rel_path.clone(),
                    });
                } else if !a.is_dir && (a.size != b.size || a.sha256 != b.sha256) {
                    let status_code = if a.mode != b.mode {
                        "c..p..".to_string()
                    } else {
                        "c.....".to_string()
                    };
                    entries.push(SnapperDiffEntry {
                        status_code,
                        kind: SnapperChangeKind::Modified,
                        rel_path: rel_path.clone(),
                    });
                } else if a.mode != b.mode {
                    entries.push(SnapperDiffEntry {
                        status_code: "...p..".to_string(),
                        kind: SnapperChangeKind::PermissionsChanged,
                        rel_path: rel_path.clone(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    Ok(build_snapper_diff_report(
        valid_cfg, pre_id, post_id, entries,
    ))
}

/// Runs read-only `snapper -c <config_name> status <pre_id>.. <post_id>` (zero shell) and parses
/// the diff into [`SnapperDiffReport`].
pub fn diff_snapper_snapshots(
    config_name: &str,
    pre_id: u64,
    post_id: u64,
) -> Result<SnapperDiffReport, RecoveryError> {
    let valid_cfg = validate_snapper_config_name(config_name)?;
    let range_arg = format!("{pre_id}..{post_id}");
    let output = broomie_platform::cmd::run_command_bounded(
        "snapper",
        &["-c", valid_cfg, "status", &range_arg],
        &[],
        std::time::Duration::from_secs(30),
        16 * 1024 * 1024,
    )
    .map_err(|err| match err {
        broomie_platform::cmd::BoundedCommandError::Spawn(io_err)
            if io_err.kind() == std::io::ErrorKind::NotFound =>
        {
            RecoveryError::NotFound(
                "snapper binary not found in PATH for live snapshot diff".to_string(),
            )
        }
        other => RecoveryError::Io(std::io::Error::other(other.to_string())),
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.to_ascii_lowercase().contains("permission denied") {
            return Err(RecoveryError::PermissionDenied {
                path: PathBuf::from(format!("/etc/snapper/configs/{valid_cfg}")),
                hint: format!(
                    "Running `snapper -c {valid_cfg} status {range_arg}` requires elevated privileges."
                ),
            });
        }
        return Err(RecoveryError::Io(std::io::Error::other(
            if stderr.is_empty() {
                format!("snapper status exited with {}", output.status)
            } else {
                stderr
            },
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let entries = parse_snapper_status_output(&stdout);
    Ok(build_snapper_diff_report(
        valid_cfg, pre_id, post_id, entries,
    ))
}

/// Previews (`dry_run = true`) or executes (`dry_run = false`) a Snapper snapshot rollback via
/// `snapper -c <config_name> rollback <snapshot_id>` without using any shell.
///
/// Strictly validates `config_name` against `[A-Za-z0-9_-]+` and rejects `snapshot_id == 0`.
pub fn rollback_snapper_snapshot(
    config_name: &str,
    snapshot_id: u64,
    dry_run: bool,
) -> Result<SnapperRollbackResult, RecoveryError> {
    let valid_cfg = validate_snapper_config_name(config_name)?;
    if snapshot_id == 0 {
        return Err(RecoveryError::InvalidFormat(
            "snapshot_id 0 is the current live subvolume and cannot be rolled back to".to_string(),
        ));
    }

    let id_str = snapshot_id.to_string();
    let command_preview = format!("snapper -c {valid_cfg} rollback {id_str}");

    if dry_run {
        return Ok(SnapperRollbackResult {
            config_name: valid_cfg.to_string(),
            snapshot_id,
            dry_run: true,
            command_preview,
            succeeded: true,
            detail: "Dry-run preview only; no snapper rollback command was executed.".to_string(),
        });
    }

    let output = broomie_platform::cmd::run_command_bounded(
        "snapper",
        &["-c", valid_cfg, "rollback", &id_str],
        &[],
        std::time::Duration::from_secs(60),
        4 * 1024 * 1024,
    )
    .map_err(|err| match err {
        broomie_platform::cmd::BoundedCommandError::Spawn(io_err)
            if io_err.kind() == std::io::ErrorKind::NotFound =>
        {
            RecoveryError::NotFound("snapper binary not found in PATH for rollback".to_string())
        }
        other => RecoveryError::Io(std::io::Error::other(other.to_string())),
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let succeeded = output.status.success();
    let detail = if succeeded {
        if stdout.is_empty() {
            format!("Snapper rollback to snapshot #{snapshot_id} completed.")
        } else {
            stdout
        }
    } else if !stderr.is_empty() {
        stderr
    } else {
        format!("snapper rollback exited with {}", output.status)
    };

    Ok(SnapperRollbackResult {
        config_name: valid_cfg.to_string(),
        snapshot_id,
        dry_run: false,
        command_preview,
        succeeded,
        detail,
    })
}

// ===========================================================================
// Unified 4-Backend Pre-Mutation Snapshot Engine
// ===========================================================================

const PRE_MUTATION_CMD_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const PRE_MUTATION_CMD_MAX_BYTES: usize = 4 * 1024 * 1024;
const PRE_MUTATION_DEFAULT_VAULT_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const PRE_MUTATION_DEFAULT_VAULT_RETENTION_DAYS: u32 = 14;
const BROOMIE_PRE_SNAPSHOT_PREFIX: &str = "broomie-pre-";
const BROOMIE_SNAPPER_DESC_PREFIX: &str = "broomie:";
const BROOMIE_SNAPSHOT_REGISTRY_FILE: &str = "broomie_snapshots.json";

static PRE_MUTATION_SEQ: AtomicU64 = AtomicU64::new(1);

const fn default_pre_mutation_vault_quota() -> u64 {
    PRE_MUTATION_DEFAULT_VAULT_QUOTA_BYTES
}

const fn default_pre_mutation_vault_retention_days() -> u32 {
    PRE_MUTATION_DEFAULT_VAULT_RETENTION_DAYS
}

const fn default_true_bool() -> bool {
    true
}

/// Snapshot backend selected or executed by the unified pre-mutation snapshot engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PreMutationSnapshotProvider {
    /// Linux Btrfs Snapper snapshot (`snapper create --description "broomie:..."`).
    BtrfsSnapper,
    /// Linux Btrfs direct read-only subvolume snapshot (`btrfs subvolume snapshot -r`).
    BtrfsDirect,
    /// Linux / BSD ZFS native snapshot (`zfs snapshot <dataset>@broomie-pre-...`).
    Zfs,
    /// macOS APFS Time Machine local snapshot (`tmutil localsnapshot`).
    ApfsTimeMachine,
    /// Windows VSS shadow copy (WMI/CIM `Win32_ShadowCopy`) or native `SRSetRestorePointW`.
    WindowsVss,
    /// Fallback file-level Auto-CoW-Vault protection via [`crate::vault::vault_protect_file_with_total`].
    CowVault,
}

impl PreMutationSnapshotProvider {
    /// Stable lowercase identifier for diagnostics and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BtrfsSnapper => "btrfs-snapper",
            Self::BtrfsDirect => "btrfs-direct",
            Self::Zfs => "zfs",
            Self::ApfsTimeMachine => "apfs-tmutil",
            Self::WindowsVss => "windows-vss",
            Self::CowVault => "cow-vault",
        }
    }
}

impl fmt::Display for PreMutationSnapshotProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Portable, JSON-serializable reference to a pre-mutation snapshot suitable for persisting in
/// `audit_logs.snapshot_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRef {
    /// Snapshot backend that produced this reference.
    pub provider: PreMutationSnapshotProvider,
    /// Backend-scoped unique snapshot identifier.
    pub id: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Human-readable operation label recorded with the snapshot.
    pub label: String,
    /// Protected target root path.
    pub target_root: PathBuf,
    /// Whether programmatic rollback/restore is supported from this reference.
    pub rollback_supported: bool,
}

impl SnapshotRef {
    /// Serializes this snapshot reference to compact JSON for `audit_logs.snapshot_ref`.
    pub fn to_json(&self) -> Result<String, RecoveryError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parses a [`SnapshotRef`] from its JSON representation.
    pub fn from_json(raw: &str) -> Result<Self, RecoveryError> {
        Ok(serde_json::from_str(raw)?)
    }
}

/// Request parameters for creating a pre-mutation snapshot prior to destructive cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMutationSnapshotRequest {
    /// Root directory or file targeted by the upcoming mutation.
    pub target_root: PathBuf,
    /// Explicit files or directories to protect when using Auto-CoW-Vault fallback (empty = protect
    /// non-symlink regular files beneath `target_root`).
    #[serde(default)]
    pub target_paths: Vec<PathBuf>,
    /// Descriptive operation label (stored with `"broomie:"` prefix where supported).
    pub label: String,
    /// Optional explicit backend override; when `None`, probes the OS/filesystem automatically.
    #[serde(default)]
    pub preferred_provider: Option<PreMutationSnapshotProvider>,
    /// Optional explicit Snapper config name (`[A-Za-z0-9_-]+`).
    #[serde(default)]
    pub snapper_config: Option<String>,
    /// Optional explicit directory for direct `btrfs subvolume snapshot -r` snapshots.
    #[serde(default)]
    pub btrfs_snapshot_dir: Option<PathBuf>,
    /// Optional explicit ZFS dataset name (`tank/home`, etc.).
    #[serde(default)]
    pub zfs_dataset: Option<String>,
    /// Optional override for the Auto-CoW-Vault root directory.
    #[serde(default)]
    pub vault_root: Option<PathBuf>,
    /// Maximum Auto-CoW-Vault byte quota before oldest entries rotate.
    #[serde(default = "default_pre_mutation_vault_quota")]
    pub vault_max_bytes: u64,
    /// Retention window in days for Auto-CoW-Vault entries.
    #[serde(default = "default_pre_mutation_vault_retention_days")]
    pub vault_retention_days: u32,
    /// Whether to fall back automatically to Auto-CoW-Vault when volume snapshots are unavailable.
    #[serde(default = "default_true_bool")]
    pub allow_cow_vault_fallback: bool,
    /// Optional directory holding Broomie's tracked snapshot registry (`broomie_snapshots.json`).
    #[serde(default)]
    pub registry_dir: Option<PathBuf>,
    /// When `true`, avoids creating OS snapshots/files and returns a planned [`SnapshotRef`].
    #[serde(default)]
    pub dry_run: bool,
}

impl PreMutationSnapshotRequest {
    /// Creates a new auto-detecting pre-mutation snapshot request with safe defaults.
    #[must_use]
    pub fn new(target_root: impl Into<PathBuf>, label: impl Into<String>) -> Self {
        Self {
            target_root: target_root.into(),
            target_paths: Vec::new(),
            label: label.into(),
            preferred_provider: None,
            snapper_config: None,
            btrfs_snapshot_dir: None,
            zfs_dataset: None,
            vault_root: None,
            vault_max_bytes: PRE_MUTATION_DEFAULT_VAULT_QUOTA_BYTES,
            vault_retention_days: PRE_MUTATION_DEFAULT_VAULT_RETENTION_DAYS,
            allow_cow_vault_fallback: true,
            registry_dir: None,
            dry_run: false,
        }
    }
}

/// Result returned by [`rollback_pre_mutation_snapshot`] and
/// [`rollback_pre_mutation_snapshot_with_runner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMutationRollbackResult {
    /// Snapshot reference that was rolled back or restored.
    pub snapshot_ref: SnapshotRef,
    /// `true` when executed in dry-run preview mode.
    pub dry_run: bool,
    /// `true` when rollback/restore completed cleanly.
    pub succeeded: bool,
    /// Files restored (populated for file-level restore backends such as `CowVault` or `BtrfsDirect`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restored_paths: Vec<PathBuf>,
    /// Human-readable status detail or command preview.
    pub detail: String,
}

/// Retention rotation policy for Broomie-created pre-mutation snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRetentionPolicy {
    /// Maximum number of Broomie-owned snapshots to retain per backend/dataset (`None` = unlimited).
    pub max_snapshots: Option<usize>,
    /// Maximum snapshot age in seconds (`None` = unlimited).
    pub max_age_secs: Option<u64>,
    /// Maximum total byte quota for Auto-CoW-Vault fallback storage.
    pub vault_max_bytes: u64,
    /// Optional target root used to infer default Btrfs/ZFS/Vault paths when explicit lists are empty.
    #[serde(default)]
    pub target_root: Option<PathBuf>,
    /// Explicit providers to prune; empty prunes all applicable providers for the current OS/config.
    #[serde(default)]
    pub providers: Vec<PreMutationSnapshotProvider>,
    /// Explicit Snapper configuration names to prune.
    #[serde(default)]
    pub snapper_configs: Vec<String>,
    /// Explicit Btrfs direct snapshot directories to prune.
    #[serde(default)]
    pub btrfs_snapshot_dirs: Vec<PathBuf>,
    /// Explicit ZFS dataset names to prune.
    #[serde(default)]
    pub zfs_datasets: Vec<String>,
    /// Explicit Auto-CoW-Vault root directory to prune.
    #[serde(default)]
    pub vault_root: Option<PathBuf>,
    /// Optional directory holding Broomie's tracked snapshot registry (`broomie_snapshots.json`).
    #[serde(default)]
    pub registry_dir: Option<PathBuf>,
    /// When `true`, computes pruning candidates without deleting snapshots.
    #[serde(default)]
    pub dry_run: bool,
}

impl Default for SnapshotRetentionPolicy {
    fn default() -> Self {
        Self {
            max_snapshots: Some(10),
            max_age_secs: Some(14 * 24 * 3600),
            vault_max_bytes: PRE_MUTATION_DEFAULT_VAULT_QUOTA_BYTES,
            target_root: None,
            providers: Vec::new(),
            snapper_configs: Vec::new(),
            btrfs_snapshot_dirs: Vec::new(),
            zfs_datasets: Vec::new(),
            vault_root: None,
            registry_dir: None,
            dry_run: false,
        }
    }
}

/// Summary returned by [`prune_broomie_snapshots`] and [`prune_broomie_snapshots_with_runner`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPruneReport {
    /// Identifiers of Broomie-owned snapshots removed (or scheduled in `dry_run`).
    pub pruned_ids: Vec<String>,
    /// Identifiers of Broomie-owned snapshots retained.
    pub kept_ids: Vec<String>,
    /// Reclaimed payload bytes (populated when CoW Vault entries are pruned).
    pub freed_bytes: u64,
    /// `true` when executed in dry-run preview mode.
    pub dry_run: bool,
    /// Non-fatal per-backend errors encountered during pruning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Filesystem probe metadata returned by [`PreMutationCommandRunner::detect_target_fs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedTargetFs {
    /// Normalized lowercase filesystem type (e.g. `"btrfs"`, `"zfs"`, `"apfs"`, `"ntfs"`, `"ext4"`).
    pub fs_type: String,
    /// Mount point or Windows volume root containing `target_root`.
    pub mount_point: PathBuf,
    /// Backing block device or ZFS dataset name (`tank/home`, `/dev/nvme0n1p2`, etc.).
    pub source: String,
}

/// Captured output from executing an OS snapshot command without a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCommandOutput {
    /// Exit status code if process terminated normally.
    pub status_code: Option<i32>,
    /// `true` when the subprocess exited with status 0.
    pub success: bool,
    /// Decoded UTF-8 standard output.
    pub stdout: String,
    /// Decoded UTF-8 standard error.
    pub stderr: String,
}

/// Injectable OS/subprocess abstraction enabling deterministic cross-OS unit testing of all
/// pre-mutation snapshot backends.
pub trait PreMutationCommandRunner {
    /// Probes the filesystem type, mount point, and backing source/dataset for `target_root`.
    fn detect_target_fs(&self, target_root: &Path) -> Result<DetectedTargetFs, RecoveryError>;

    /// Executes `program` with `args` directly (no shell interpolation).
    fn run_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<SnapshotCommandOutput, RecoveryError>;

    /// Creates a native Windows System Restore point via `SRSetRestorePointW` (`SrClient.dll`).
    fn create_windows_restore_point(&self, description: &str) -> Result<i64, RecoveryError>;

    /// Operating system name (`"linux"`, `"macos"`, `"windows"`, `"freebsd"`, etc.).
    fn target_os(&self) -> &'static str {
        std::env::consts::OS
    }

    /// Current UTC timestamp (injectable for deterministic testing).
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Production [`PreMutationCommandRunner`] executing bounded OS commands and native APIs.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPreMutationRunner;

impl PreMutationCommandRunner for SystemPreMutationRunner {
    fn detect_target_fs(&self, target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
        detect_system_target_fs(target_root)
    }

    fn run_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<SnapshotCommandOutput, RecoveryError> {
        if program.is_empty() || program.contains('\0') {
            return Err(RecoveryError::InvalidFormat(
                "command program name is empty or contains NUL".to_string(),
            ));
        }
        let mut os_args: Vec<&OsStr> = Vec::with_capacity(args.len());
        for arg in args {
            if arg.contains('\0') {
                return Err(RecoveryError::InvalidFormat(
                    "command argument contains NUL byte".to_string(),
                ));
            }
            os_args.push(OsStr::new(arg));
        }
        match run_command_bounded_os(
            program,
            &os_args,
            &[],
            PRE_MUTATION_CMD_TIMEOUT,
            PRE_MUTATION_CMD_MAX_BYTES,
        ) {
            Ok(out) => Ok(SnapshotCommandOutput {
                status_code: out.status.code(),
                success: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }),
            Err(BoundedCommandError::Spawn(err)) if err.kind() == ErrorKind::NotFound => Err(
                RecoveryError::NotFound(format!("snapshot command `{program}` not found in PATH")),
            ),
            Err(BoundedCommandError::Spawn(err)) if err.kind() == ErrorKind::PermissionDenied => {
                Err(RecoveryError::PermissionDenied {
                    path: PathBuf::from(program),
                    hint: format!("Permission denied spawning `{program}`."),
                })
            }
            Err(BoundedCommandError::Spawn(err)) | Err(BoundedCommandError::Wait(err)) => {
                Err(RecoveryError::Io(err))
            }
            Err(BoundedCommandError::TimedOut) => Err(RecoveryError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                format!("snapshot command `{program}` timed out"),
            ))),
            Err(BoundedCommandError::Cancelled) => Err(RecoveryError::Cancelled),
        }
    }

    fn create_windows_restore_point(&self, description: &str) -> Result<i64, RecoveryError> {
        #[cfg(target_os = "windows")]
        {
            create_windows_restore_point_native(description)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = description;
            Err(RecoveryError::UnsupportedFilesystem(
                "SRSetRestorePointW is only available on Windows".to_string(),
            ))
        }
    }
}

/// Creates a pre-mutation snapshot before destructive operations using the default OS runner.
pub fn create_pre_mutation_snapshot(
    request: &PreMutationSnapshotRequest,
) -> Result<SnapshotRef, RecoveryError> {
    create_pre_mutation_snapshot_with_runner(request, &SystemPreMutationRunner)
}

/// Creates a pre-mutation snapshot using an injectable [`PreMutationCommandRunner`].
pub fn create_pre_mutation_snapshot_with_runner(
    request: &PreMutationSnapshotRequest,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let norm_root = lexical_normalize(&request.target_root)?;
    reject_leaf_symlink(&norm_root)?;
    let label = sanitize_pre_mutation_label(&request.label)?;

    if let Some(preferred) = request.preferred_provider {
        return create_with_provider(preferred, &norm_root, &label, request, None, runner);
    }

    let detected = runner.detect_target_fs(&norm_root).ok();
    let fs_lower = detected
        .as_ref()
        .map(|d| d.fs_type.to_ascii_lowercase())
        .unwrap_or_default();
    let os = runner.target_os();

    let primary_provider = match (os, fs_lower.as_str()) {
        ("linux", "btrfs") => Some(PreMutationSnapshotProvider::BtrfsSnapper),
        ("linux" | "freebsd" | "openbsd" | "netbsd" | "dragonfly", "zfs") => {
            Some(PreMutationSnapshotProvider::Zfs)
        }
        ("macos", "apfs") => Some(PreMutationSnapshotProvider::ApfsTimeMachine),
        ("windows", "ntfs" | "refs") => Some(PreMutationSnapshotProvider::WindowsVss),
        _ => None,
    };

    if let Some(provider) = primary_provider {
        let res = create_with_provider(
            provider,
            &norm_root,
            &label,
            request,
            detected.as_ref(),
            runner,
        );
        match res {
            Ok(snap) => return Ok(snap),
            Err(err) if request.allow_cow_vault_fallback => {
                tracing::debug!(
                    provider = %provider,
                    error = %err,
                    "primary volume snapshot unavailable; falling back to Auto-CoW-Vault"
                );
            }
            Err(err) => return Err(err),
        }
    }

    if request.allow_cow_vault_fallback {
        return create_cow_vault_snapshot(&norm_root, &label, request, runner);
    }

    Err(RecoveryError::UnsupportedFilesystem(format!(
        "filesystem `{}` on `{os}` does not support native volume snapshots and CoW Vault fallback is disabled",
        if fs_lower.is_empty() {
            "unknown"
        } else {
            fs_lower.as_str()
        }
    )))
}

/// Rolls back or restores files from a previously created [`SnapshotRef`].
pub fn rollback_pre_mutation_snapshot(
    snapshot_ref: &SnapshotRef,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    rollback_pre_mutation_snapshot_with_runner(snapshot_ref, false, &SystemPreMutationRunner)
}

/// Rolls back or restores files from a [`SnapshotRef`] using an injectable
/// [`PreMutationCommandRunner`].
pub fn rollback_pre_mutation_snapshot_with_runner(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let _norm_root = lexical_normalize(&snapshot_ref.target_root)?;
    match snapshot_ref.provider {
        PreMutationSnapshotProvider::BtrfsSnapper => {
            rollback_btrfs_snapper(snapshot_ref, dry_run, runner)
        }
        PreMutationSnapshotProvider::BtrfsDirect => {
            rollback_btrfs_direct(snapshot_ref, dry_run, runner)
        }
        PreMutationSnapshotProvider::Zfs => rollback_zfs_snapshot(snapshot_ref, dry_run, runner),
        PreMutationSnapshotProvider::ApfsTimeMachine => {
            rollback_apfs_snapshot(snapshot_ref, dry_run)
        }
        PreMutationSnapshotProvider::WindowsVss => {
            rollback_windows_vss_snapshot(snapshot_ref, dry_run, runner)
        }
        PreMutationSnapshotProvider::CowVault => rollback_cow_vault_snapshot(snapshot_ref, dry_run),
    }
}

/// Rotates and prunes Broomie-owned pre-mutation snapshots according to `policy`.
pub fn prune_broomie_snapshots(
    policy: &SnapshotRetentionPolicy,
) -> Result<SnapshotPruneReport, RecoveryError> {
    prune_broomie_snapshots_with_runner(policy, &SystemPreMutationRunner)
}

/// Rotates and prunes Broomie-owned pre-mutation snapshots using an injectable
/// [`PreMutationCommandRunner`].
pub fn prune_broomie_snapshots_with_runner(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotPruneReport, RecoveryError> {
    let mut report = SnapshotPruneReport {
        dry_run: policy.dry_run,
        ..SnapshotPruneReport::default()
    };
    let providers = resolve_prune_providers(policy, runner);

    for provider in providers {
        match provider {
            PreMutationSnapshotProvider::BtrfsSnapper => {
                prune_snapper_broomie_snapshots(policy, runner, &mut report);
            }
            PreMutationSnapshotProvider::BtrfsDirect => {
                prune_btrfs_direct_snapshots(policy, runner, &mut report);
            }
            PreMutationSnapshotProvider::Zfs => {
                prune_zfs_broomie_snapshots(policy, runner, &mut report);
            }
            PreMutationSnapshotProvider::ApfsTimeMachine => {
                prune_apfs_broomie_snapshots(policy, runner, &mut report);
            }
            PreMutationSnapshotProvider::WindowsVss => {
                prune_windows_vss_broomie_snapshots(policy, runner, &mut report);
            }
            PreMutationSnapshotProvider::CowVault => {
                prune_cow_vault_snapshots(policy, runner, &mut report);
            }
        }
    }

    Ok(report)
}

fn create_with_provider(
    provider: PreMutationSnapshotProvider,
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    detected_hint: Option<&DetectedTargetFs>,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    match provider {
        PreMutationSnapshotProvider::BtrfsSnapper => {
            match create_btrfs_snapper_snapshot(target_root, label, request, runner) {
                Ok(snap) => Ok(snap),
                Err(snapper_err) if request.preferred_provider.is_none() => {
                    tracing::debug!(
                        error = %snapper_err,
                        "snapper unavailable for Btrfs target; trying direct read-only btrfs subvolume snapshot"
                    );
                    create_btrfs_direct_snapshot(target_root, label, request, detected_hint, runner)
                }
                Err(err) => Err(err),
            }
        }
        PreMutationSnapshotProvider::BtrfsDirect => {
            create_btrfs_direct_snapshot(target_root, label, request, detected_hint, runner)
        }
        PreMutationSnapshotProvider::Zfs => {
            create_zfs_snapshot(target_root, label, request, detected_hint, runner)
        }
        PreMutationSnapshotProvider::ApfsTimeMachine => {
            create_apfs_snapshot(target_root, label, request, detected_hint, runner)
        }
        PreMutationSnapshotProvider::WindowsVss => {
            create_windows_vss_snapshot(target_root, label, request, detected_hint, runner)
        }
        PreMutationSnapshotProvider::CowVault => {
            create_cow_vault_snapshot(target_root, label, request, runner)
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Linux Btrfs (Snapper & direct `btrfs subvolume snapshot -r`)
// ---------------------------------------------------------------------------

fn create_btrfs_snapper_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let config_name = match request.snapper_config.as_deref() {
        Some(cfg) => validate_snapper_config_name(cfg)?.to_string(),
        None => resolve_snapper_config_for_path(target_root, runner)?,
    };

    let now = runner.now_utc();
    let ts_ms = now.timestamp_millis();
    let description = format!("{BROOMIE_SNAPPER_DESC_PREFIX}{label}");
    if request.dry_run {
        return Ok(SnapshotRef {
            provider: PreMutationSnapshotProvider::BtrfsSnapper,
            id: format!("snapper:{config_name}:dry-run"),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: true,
        });
    }

    let args = vec![
        "-c".to_string(),
        config_name.clone(),
        "create".to_string(),
        "--type".to_string(),
        "single".to_string(),
        "--cleanup-algorithm".to_string(),
        "number".to_string(),
        "--print-number".to_string(),
        "--description".to_string(),
        description,
    ];
    let out = runner.run_command("snapper", &args)?;
    ensure_cmd_success("snapper create", &out, target_root)?;
    let num: u64 = out.stdout.trim().parse().map_err(|_| {
        RecoveryError::InvalidFormat(format!(
            "unexpected `snapper create --print-number` stdout: {}",
            out.stdout.trim()
        ))
    })?;
    if num == 0 {
        return Err(RecoveryError::InvalidFormat(
            "snapper create returned invalid snapshot number 0".to_string(),
        ));
    }

    Ok(SnapshotRef {
        provider: PreMutationSnapshotProvider::BtrfsSnapper,
        id: format!("snapper:{config_name}:{num}"),
        created_at_ms: ts_ms,
        label: label.to_string(),
        target_root: target_root.to_path_buf(),
        rollback_supported: true,
    })
}

fn resolve_snapper_config_for_path(
    target_root: &Path,
    runner: &dyn PreMutationCommandRunner,
) -> Result<String, RecoveryError> {
    let args = vec!["--csvout".to_string(), "list-configs".to_string()];
    let out = runner.run_command("snapper", &args)?;
    ensure_cmd_success("snapper list-configs", &out, target_root)?;
    let configs = parse_snapper_csv_configs(&out.stdout);
    let norm_target = lexical_normalize(target_root)?;
    let canon_target = fs::canonicalize(&norm_target).unwrap_or(norm_target);

    let mut best: Option<(usize, String)> = None;
    for (cfg, subvol) in configs {
        let Ok(norm_subvol) = lexical_normalize(&subvol) else {
            continue;
        };
        if crate::safety::path_starts_with(&canon_target, &norm_subvol) {
            let depth = norm_subvol.components().count();
            if best.as_ref().is_none_or(|(best_d, _)| depth >= *best_d) {
                best = Some((depth, cfg));
            }
        }
    }
    best.map(|(_, cfg)| cfg).ok_or_else(|| {
        RecoveryError::NotFound(format!(
            "no matching Snapper configuration covers {}",
            target_root.display()
        ))
    })
}

fn parse_snapper_ref_id(id: &str) -> Result<(String, u64), RecoveryError> {
    let rest = id.strip_prefix("snapper:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid snapper SnapshotRef id '{id}'"))
    })?;
    let (cfg, num_str) = match rest.rsplit_once(':') {
        Some((c, n)) => (c, n),
        None => ("root", rest),
    };
    let valid_cfg = validate_snapper_config_name(cfg)?.to_string();
    let num: u64 = num_str.parse().map_err(|_| {
        RecoveryError::InvalidFormat(format!("invalid snapper snapshot number '{num_str}'"))
    })?;
    if num == 0 {
        return Err(RecoveryError::InvalidFormat(
            "snapshot_id 0 is the live subvolume and cannot be rolled back".to_string(),
        ));
    }
    Ok((valid_cfg, num))
}

fn rollback_btrfs_snapper(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let (cfg, num) = parse_snapper_ref_id(&snapshot_ref.id)?;
    let preview = format!("snapper -c {cfg} rollback {num}");
    if dry_run {
        return Ok(PreMutationRollbackResult {
            snapshot_ref: snapshot_ref.clone(),
            dry_run: true,
            succeeded: true,
            restored_paths: Vec::new(),
            detail: format!("Dry-run preview: `{preview}`"),
        });
    }
    let args = vec![
        "-c".to_string(),
        cfg.clone(),
        "rollback".to_string(),
        num.to_string(),
    ];
    let out = runner.run_command("snapper", &args)?;
    ensure_cmd_success("snapper rollback", &out, &snapshot_ref.target_root)?;
    let detail = if out.stdout.trim().is_empty() {
        format!("Snapper rolled back config `{cfg}` to snapshot #{num}.")
    } else {
        out.stdout.trim().to_string()
    };
    Ok(PreMutationRollbackResult {
        snapshot_ref: snapshot_ref.clone(),
        dry_run: false,
        succeeded: true,
        restored_paths: Vec::new(),
        detail,
    })
}

fn prune_snapper_broomie_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut configs = Vec::new();
    for cfg in &policy.snapper_configs {
        if let Ok(valid) = validate_snapper_config_name(cfg) {
            configs.push(valid.to_string());
        }
    }
    if configs.is_empty()
        && let Some(ref target) = policy.target_root
        && let Ok(cfg) = resolve_snapper_config_for_path(target, runner)
    {
        configs.push(cfg);
    }
    if configs.is_empty()
        && let Ok(out) = runner.run_command("snapper", &["--csvout".into(), "list-configs".into()])
        && out.success
    {
        for (cfg, _) in parse_snapper_csv_configs(&out.stdout) {
            if !configs.contains(&cfg) {
                configs.push(cfg);
            }
        }
    }

    let now = runner.now_utc();
    for cfg in configs {
        let list_args = vec![
            "-c".to_string(),
            cfg.clone(),
            "--csvout".to_string(),
            "list".to_string(),
            "--columns".to_string(),
            "number,date,description".to_string(),
        ];
        let out = match runner.run_command("snapper", &list_args) {
            Ok(out) if out.success => out,
            Ok(out) => {
                report.errors.push(format!(
                    "snapper list failed for config `{cfg}`: {}",
                    out.stderr.trim()
                ));
                continue;
            }
            Err(RecoveryError::NotFound(_)) => continue,
            Err(err) => {
                report
                    .errors
                    .push(format!("snapper list failed for config `{cfg}`: {err}"));
                continue;
            }
        };

        let mut items: Vec<(String, i64)> = parse_snapper_csv_list(&out.stdout)
            .into_iter()
            .filter(|row| {
                row.number > 0 && row.description.starts_with(BROOMIE_SNAPPER_DESC_PREFIX)
            })
            .map(|row| {
                let ts_ms = row
                    .created_at
                    .map(|dt| dt.timestamp_millis())
                    .unwrap_or_else(|| now.timestamp_millis());
                (row.number.to_string(), ts_ms)
            })
            .collect();

        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        let (to_prune, to_keep) = partition_retention_candidates(&items, now, policy);
        for (num_str, _) in to_keep {
            report.kept_ids.push(format!("snapper:{cfg}:{num_str}"));
        }
        for (num_str, _) in to_prune {
            let full_id = format!("snapper:{cfg}:{num_str}");
            if policy.dry_run {
                report.pruned_ids.push(full_id);
                continue;
            }
            let del_args = vec!["-c".to_string(), cfg.clone(), "delete".to_string(), num_str];
            match runner.run_command("snapper", &del_args) {
                Ok(del_out) if del_out.success => report.pruned_ids.push(full_id),
                Ok(del_out) => report.errors.push(format!(
                    "snapper delete `{full_id}` failed: {}",
                    del_out.stderr.trim()
                )),
                Err(err) => report
                    .errors
                    .push(format!("snapper delete `{full_id}` failed: {err}")),
            }
        }
    }
}

fn create_btrfs_direct_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    detected_hint: Option<&DetectedTargetFs>,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let detected = match detected_hint {
        Some(d) => d.clone(),
        None => runner.detect_target_fs(target_root)?,
    };
    if !detected.fs_type.eq_ignore_ascii_case("btrfs") {
        return Err(RecoveryError::UnsupportedFilesystem(format!(
            "target {} is on `{}`, not btrfs",
            target_root.display(),
            detected.fs_type
        )));
    }

    let snap_dir = match request.btrfs_snapshot_dir.as_ref() {
        Some(dir) => lexical_normalize(dir)?,
        None => detected.mount_point.join(".broomie-snapshots"),
    };
    reject_leaf_symlink(&snap_dir)?;

    let now = runner.now_utc();
    let ts_ms = now.timestamp_millis();
    let seq = PRE_MUTATION_SEQ.fetch_add(1, Ordering::Relaxed);
    let snap_name = format!("{BROOMIE_PRE_SNAPSHOT_PREFIX}{ts_ms}-{seq}");
    let snap_path = snap_dir.join(&snap_name);
    validate_btrfs_snapshot_path(&snap_path)?;

    if request.dry_run {
        return Ok(SnapshotRef {
            provider: PreMutationSnapshotProvider::BtrfsDirect,
            id: format!("btrfs:{}", snap_path.display()),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: true,
        });
    }

    let safe_snap_dir = canonicalize_safe_restore_prefix(&snap_dir)?;
    create_dir_all_nofollow(&safe_snap_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&safe_snap_dir, fs::Permissions::from_mode(0o700))?;
    }

    let args = vec![
        "subvolume".to_string(),
        "snapshot".to_string(),
        "-r".to_string(),
        detected.mount_point.to_string_lossy().into_owned(),
        snap_path.to_string_lossy().into_owned(),
    ];
    let out = runner.run_command("btrfs", &args)?;
    ensure_cmd_success("btrfs subvolume snapshot -r", &out, target_root)?;

    Ok(SnapshotRef {
        provider: PreMutationSnapshotProvider::BtrfsDirect,
        id: format!("btrfs:{}", snap_path.display()),
        created_at_ms: ts_ms,
        label: label.to_string(),
        target_root: target_root.to_path_buf(),
        rollback_supported: true,
    })
}

fn validate_btrfs_snapshot_path(path: &Path) -> Result<PathBuf, RecoveryError> {
    let norm = lexical_normalize(path)?;
    let leaf = norm.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        RecoveryError::InvalidFormat("btrfs snapshot path has no filename".into())
    })?;
    if !leaf.starts_with(BROOMIE_PRE_SNAPSHOT_PREFIX)
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid btrfs snapshot name '{leaf}'"
        )));
    }
    Ok(norm)
}

fn rollback_btrfs_direct(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let raw_snap_path = snapshot_ref.id.strip_prefix("btrfs:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(
            "invalid btrfs SnapshotRef id '{}'",
            snapshot_ref.id
        ))
    })?;
    let snap_path = validate_btrfs_snapshot_path(Path::new(raw_snap_path))?;
    let snap_meta = fs::symlink_metadata(&snap_path)?;
    if snap_meta.file_type().is_symlink() || !snap_meta.is_dir() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: snap_path,
            reason: "btrfs snapshot path must be a non-symlink directory".to_string(),
        });
    }

    let source_tree = if let Ok(detected) = runner.detect_target_fs(&snapshot_ref.target_root)
        && let Ok(rel) = snapshot_ref.target_root.strip_prefix(&detected.mount_point)
        && !rel.as_os_str().is_empty()
        && snap_path.join(rel).exists()
    {
        snap_path.join(rel)
    } else {
        snap_path.clone()
    };

    let mut restored_paths = Vec::new();
    restore_tree_from_readonly_snapshot(
        &source_tree,
        &snapshot_ref.target_root,
        dry_run,
        &mut restored_paths,
    )?;

    Ok(PreMutationRollbackResult {
        snapshot_ref: snapshot_ref.clone(),
        dry_run,
        succeeded: true,
        detail: format!(
            "{} {} entry/entries from read-only Btrfs snapshot {}",
            if dry_run {
                "Planned restore of"
            } else {
                "Restored"
            },
            restored_paths.len(),
            snap_path.display()
        ),
        restored_paths,
    })
}

fn prune_btrfs_direct_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut dirs: Vec<PathBuf> = policy
        .btrfs_snapshot_dirs
        .iter()
        .filter_map(|d| lexical_normalize(d).ok())
        .collect();
    if dirs.is_empty()
        && let Some(ref target) = policy.target_root
        && let Ok(detected) = runner.detect_target_fs(target)
        && detected.fs_type.eq_ignore_ascii_case("btrfs")
    {
        dirs.push(detected.mount_point.join(".broomie-snapshots"));
    }

    let now = runner.now_utc();
    for dir in dirs {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(emeta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if emeta.file_type().is_symlink() || !emeta.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(BROOMIE_PRE_SNAPSHOT_PREFIX) {
                continue;
            }
            let ts_ms = parse_broomie_pre_ts_ms(&name)
                .or_else(|| {
                    emeta
                        .modified()
                        .ok()
                        .map(|t| DateTime::<Utc>::from(t).timestamp_millis())
                })
                .unwrap_or_else(|| now.timestamp_millis());
            items.push((p.to_string_lossy().into_owned(), ts_ms));
        }

        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        let (to_prune, to_keep) = partition_retention_candidates(&items, now, policy);
        for (path_str, _) in to_keep {
            report.kept_ids.push(format!("btrfs:{path_str}"));
        }
        for (path_str, _) in to_prune {
            let full_id = format!("btrfs:{path_str}");
            if policy.dry_run {
                report.pruned_ids.push(full_id);
                continue;
            }
            let del_args = vec!["subvolume".to_string(), "delete".to_string(), path_str];
            match runner.run_command("btrfs", &del_args) {
                Ok(out) if out.success => report.pruned_ids.push(full_id),
                Ok(out) => report.errors.push(format!(
                    "btrfs subvolume delete `{full_id}` failed: {}",
                    out.stderr.trim()
                )),
                Err(err) => report
                    .errors
                    .push(format!("btrfs subvolume delete `{full_id}` failed: {err}")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Linux / BSD ZFS (`zfs snapshot`, `zfs list`, `zfs rollback`, `zfs destroy`)
// ---------------------------------------------------------------------------

/// Strictly validates a ZFS dataset name (`tank/home`, etc.) rejecting shell metacharacters,
/// traversal segments, whitespace, and snapshot/bookmark sigils.
pub fn validate_zfs_dataset_name(dataset: &str) -> Result<&str, RecoveryError> {
    if dataset.is_empty()
        || dataset.len() > 255
        || dataset.starts_with('/')
        || dataset.ends_with('/')
        || dataset.starts_with('-')
        || dataset.contains("//")
        || dataset.contains('@')
        || dataset.contains('#')
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid ZFS dataset name '{dataset}'"
        )));
    }
    for seg in dataset.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid segment '{seg}' in ZFS dataset '{dataset}'"
            )));
        }
    }
    Ok(dataset)
}

/// Strictly validates a Broomie ZFS snapshot tag (`broomie-pre-<ts>-<seq>`).
pub fn validate_zfs_snapshot_name(snap_name: &str) -> Result<&str, RecoveryError> {
    if snap_name.is_empty()
        || snap_name.len() > 128
        || !snap_name.starts_with(BROOMIE_PRE_SNAPSHOT_PREFIX)
        || !snap_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid Broomie ZFS snapshot tag '{snap_name}'"
        )));
    }
    Ok(snap_name)
}

/// Strictly validates `<dataset>@<broomie-pre-...>` ZFS snapshot specification.
pub fn validate_zfs_snapshot_spec(spec: &str) -> Result<(&str, &str), RecoveryError> {
    let (dataset, snap) = spec.split_once('@').ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid ZFS snapshot spec '{spec}': expected '@'"))
    })?;
    if snap.contains('@') {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid ZFS snapshot spec '{spec}': multiple '@'"
        )));
    }
    Ok((
        validate_zfs_dataset_name(dataset)?,
        validate_zfs_snapshot_name(snap)?,
    ))
}

fn create_zfs_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    detected_hint: Option<&DetectedTargetFs>,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let detected = match detected_hint {
        Some(d) => Some(d.clone()),
        None => runner.detect_target_fs(target_root).ok(),
    };
    let dataset = match request.zfs_dataset.as_deref() {
        Some(ds) => validate_zfs_dataset_name(ds)?.to_string(),
        None => match detected
            .as_ref()
            .filter(|d| d.fs_type.eq_ignore_ascii_case("zfs"))
        {
            Some(d) => validate_zfs_dataset_name(&d.source)?.to_string(),
            None => resolve_zfs_dataset_via_list(target_root, runner)?,
        },
    };

    let now = runner.now_utc();
    let ts_ms = now.timestamp_millis();
    let seq = PRE_MUTATION_SEQ.fetch_add(1, Ordering::Relaxed);
    let snap_tag = format!("{BROOMIE_PRE_SNAPSHOT_PREFIX}{ts_ms}-{seq}");
    let full_spec = format!("{dataset}@{snap_tag}");
    let _ = validate_zfs_snapshot_spec(&full_spec)?;

    if request.dry_run {
        return Ok(SnapshotRef {
            provider: PreMutationSnapshotProvider::Zfs,
            id: format!("zfs:{full_spec}"),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: true,
        });
    }

    let args = vec!["snapshot".to_string(), full_spec.clone()];
    let out = runner.run_command("zfs", &args)?;
    ensure_cmd_success("zfs snapshot", &out, target_root)?;

    Ok(SnapshotRef {
        provider: PreMutationSnapshotProvider::Zfs,
        id: format!("zfs:{full_spec}"),
        created_at_ms: ts_ms,
        label: label.to_string(),
        target_root: target_root.to_path_buf(),
        rollback_supported: true,
    })
}

fn resolve_zfs_dataset_via_list(
    target_root: &Path,
    runner: &dyn PreMutationCommandRunner,
) -> Result<String, RecoveryError> {
    let args = vec![
        "list".to_string(),
        "-H".to_string(),
        "-o".to_string(),
        "name,mountpoint".to_string(),
    ];
    let out = runner.run_command("zfs", &args)?;
    ensure_cmd_success("zfs list", &out, target_root)?;

    let norm_target = lexical_normalize(target_root)?;
    let canon_target = fs::canonicalize(&norm_target).unwrap_or(norm_target);
    let mut best: Option<(usize, String)> = None;

    for line in out.stdout.lines() {
        let mut parts = line.split('\t');
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let Some(mp_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.trim();
        let mp = mp_raw.trim();
        if mp == "none" || mp == "legacy" || mp == "-" {
            continue;
        }
        let Ok(valid_name) = validate_zfs_dataset_name(name) else {
            continue;
        };
        let Ok(norm_mp) = lexical_normalize(Path::new(mp)) else {
            continue;
        };
        if crate::safety::path_starts_with(&canon_target, &norm_mp) {
            let depth = norm_mp.components().count();
            if best.as_ref().is_none_or(|(best_d, _)| depth >= *best_d) {
                best = Some((depth, valid_name.to_string()));
            }
        }
    }

    best.map(|(_, ds)| ds).ok_or_else(|| {
        RecoveryError::NotFound(format!(
            "no mounted ZFS dataset covers {}",
            target_root.display()
        ))
    })
}

fn rollback_zfs_snapshot(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let spec = snapshot_ref.id.strip_prefix("zfs:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid ZFS SnapshotRef id '{}'", snapshot_ref.id))
    })?;
    let _ = validate_zfs_snapshot_spec(spec)?;
    let preview = format!("zfs rollback {spec}");
    if dry_run {
        return Ok(PreMutationRollbackResult {
            snapshot_ref: snapshot_ref.clone(),
            dry_run: true,
            succeeded: true,
            restored_paths: Vec::new(),
            detail: format!("Dry-run preview: `{preview}`"),
        });
    }

    let args = vec!["rollback".to_string(), spec.to_string()];
    let out = runner.run_command("zfs", &args)?;
    ensure_cmd_success("zfs rollback", &out, &snapshot_ref.target_root)?;

    Ok(PreMutationRollbackResult {
        snapshot_ref: snapshot_ref.clone(),
        dry_run: false,
        succeeded: true,
        restored_paths: Vec::new(),
        detail: format!("ZFS rolled back to `{spec}`."),
    })
}

/// Parses `zfs list -H -p -t snapshot -o name,creation` output into `(full_spec, created_ms)`.
#[must_use]
pub fn parse_zfs_list_snapshots(stdout: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let Some(creation_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.trim();
        if validate_zfs_snapshot_spec(name).is_err() {
            continue;
        }
        let Ok(secs) = creation_raw.trim().parse::<i64>() else {
            continue;
        };
        out.push((name.to_string(), secs.saturating_mul(1000)));
    }
    out
}

fn prune_zfs_broomie_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut valid_datasets = Vec::new();
    for ds in &policy.zfs_datasets {
        if let Ok(v) = validate_zfs_dataset_name(ds) {
            valid_datasets.push(v.to_string());
        }
    }
    if valid_datasets.is_empty()
        && let Some(ref target) = policy.target_root
        && let Ok(detected) = runner.detect_target_fs(target)
        && detected.fs_type.eq_ignore_ascii_case("zfs")
        && let Ok(v) = validate_zfs_dataset_name(&detected.source)
    {
        valid_datasets.push(v.to_string());
    }

    let list_args = vec![
        "list".to_string(),
        "-H".to_string(),
        "-p".to_string(),
        "-t".to_string(),
        "snapshot".to_string(),
        "-o".to_string(),
        "name,creation".to_string(),
    ];
    let out = match runner.run_command("zfs", &list_args) {
        Ok(out) if out.success => out,
        Ok(out) => {
            report
                .errors
                .push(format!("zfs list failed: {}", out.stderr.trim()));
            return;
        }
        Err(RecoveryError::NotFound(_)) => return,
        Err(err) => {
            report.errors.push(format!("zfs list failed: {err}"));
            return;
        }
    };

    let now = runner.now_utc();
    let mut by_dataset: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
    for (spec, ts_ms) in parse_zfs_list_snapshots(&out.stdout) {
        let Some((ds, _)) = spec.split_once('@') else {
            continue;
        };
        if !valid_datasets.is_empty() && !valid_datasets.iter().any(|d| d == ds) {
            continue;
        }
        by_dataset
            .entry(ds.to_string())
            .or_default()
            .push((spec, ts_ms));
    }

    for (_ds, mut items) in by_dataset {
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        let (to_prune, to_keep) = partition_retention_candidates(&items, now, policy);
        for (spec, _) in to_keep {
            report.kept_ids.push(format!("zfs:{spec}"));
        }
        for (spec, _) in to_prune {
            let full_id = format!("zfs:{spec}");
            if policy.dry_run {
                report.pruned_ids.push(full_id);
                continue;
            }
            let del_args = vec!["destroy".to_string(), spec];
            match runner.run_command("zfs", &del_args) {
                Ok(del_out) if del_out.success => report.pruned_ids.push(full_id),
                Ok(del_out) => report.errors.push(format!(
                    "zfs destroy `{full_id}` failed: {}",
                    del_out.stderr.trim()
                )),
                Err(err) => report
                    .errors
                    .push(format!("zfs destroy `{full_id}` failed: {err}")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. macOS APFS (`tmutil localsnapshot` & `tmutil deletelocalsnapshots`)
// ---------------------------------------------------------------------------

/// Strictly validates a macOS Time Machine local snapshot date stem (`YYYY-MM-DD-HHMMSS`).
pub fn validate_tmutil_date_stem(stem: &str) -> Result<&str, RecoveryError> {
    let b = stem.as_bytes();
    let ok = b.len() == 17
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'-'
        && b[11..17].iter().all(u8::is_ascii_digit);
    if !ok {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid tmutil snapshot date stem '{stem}'"
        )));
    }
    Ok(stem)
}

/// Strictly validates a macOS Time Machine local snapshot identifier.
pub fn validate_tmutil_snapshot_name(name: &str) -> Result<&str, RecoveryError> {
    let rest = name.strip_prefix("com.apple.TimeMachine.").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid APFS tmutil snapshot name '{name}'"))
    })?;
    let stem = rest.split('.').next().unwrap_or("");
    let _ = validate_tmutil_date_stem(stem)?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid character in APFS tmutil snapshot name '{name}'"
        )));
    }
    Ok(name)
}

/// Parses `tmutil localsnapshot` stdout and returns `(snapshot_name, date_stem)` when present.
#[must_use]
pub fn parse_tmutil_localsnapshot_output(stdout: &str) -> Option<(String, String)> {
    for line in stdout.lines() {
        for raw_tok in line.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '\'' | '"'));
            if validate_tmutil_snapshot_name(tok).is_ok() {
                let stem = tok
                    .strip_prefix("com.apple.TimeMachine.")
                    .and_then(|r| r.split('.').next())
                    .unwrap_or("")
                    .to_string();
                return Some((tok.to_string(), stem));
            }
            if validate_tmutil_date_stem(tok).is_ok() {
                return Some((
                    format!("com.apple.TimeMachine.{tok}.local"),
                    tok.to_string(),
                ));
            }
        }
    }
    None
}

fn create_apfs_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    detected_hint: Option<&DetectedTargetFs>,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let detected = match detected_hint {
        Some(d) => Some(d.clone()),
        None => runner.detect_target_fs(target_root).ok(),
    };
    let volume = detected
        .as_ref()
        .map(|d| d.mount_point.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());
    let now = runner.now_utc();
    let ts_ms = now.timestamp_millis();

    if request.dry_run {
        let stem = now.format("%Y-%m-%d-%H%M%S").to_string();
        let snap_name = format!("com.apple.TimeMachine.{stem}.local");
        return Ok(SnapshotRef {
            provider: PreMutationSnapshotProvider::ApfsTimeMachine,
            id: format!("apfs:{volume}:{snap_name}"),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: false,
        });
    }

    let args = vec!["localsnapshot".to_string()];
    let out = runner.run_command("tmutil", &args)?;
    ensure_cmd_success("tmutil localsnapshot", &out, target_root)?;

    let (snap_name, _) = parse_tmutil_localsnapshot_output(&out.stdout).ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(
            "failed parsing created APFS local snapshot ID from `tmutil localsnapshot`: {}",
            out.stdout.trim()
        ))
    })?;

    let created_ms = parse_tmutil_timestamp(&snap_name)
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(ts_ms);
    let snap_ref = SnapshotRef {
        provider: PreMutationSnapshotProvider::ApfsTimeMachine,
        id: format!("apfs:{volume}:{snap_name}"),
        created_at_ms: created_ms,
        label: label.to_string(),
        target_root: target_root.to_path_buf(),
        rollback_supported: false,
    };

    record_tracked_snapshot(request.registry_dir.as_deref(), &snap_ref, &volume)?;
    Ok(snap_ref)
}

fn parse_apfs_ref_id(id: &str) -> Result<(String, String, String), RecoveryError> {
    let rest = id.strip_prefix("apfs:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid APFS SnapshotRef id '{id}'"))
    })?;
    let (volume, snap_name) = match rest.rsplit_once(':') {
        Some((v, s)) if !v.is_empty() => (v.to_string(), s.to_string()),
        _ => ("/".to_string(), rest.to_string()),
    };
    let valid_snap = validate_tmutil_snapshot_name(&snap_name)?;
    let stem = valid_snap
        .strip_prefix("com.apple.TimeMachine.")
        .and_then(|r| r.split('.').next())
        .ok_or_else(|| {
            RecoveryError::InvalidFormat(format!("missing date stem in '{valid_snap}'"))
        })?;
    let valid_stem = validate_tmutil_date_stem(stem)?.to_string();
    Ok((volume, valid_snap.to_string(), valid_stem))
}

fn rollback_apfs_snapshot(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let (_vol, snap_name, _stem) = parse_apfs_ref_id(&snapshot_ref.id)?;
    let mounted = resolve_apfs_snapshot_root(&snap_name);
    if mounted.is_dir() {
        let mut restored_paths = Vec::new();
        restore_tree_from_readonly_snapshot(
            &mounted,
            &snapshot_ref.target_root,
            dry_run,
            &mut restored_paths,
        )?;
        return Ok(PreMutationRollbackResult {
            snapshot_ref: snapshot_ref.clone(),
            dry_run,
            succeeded: true,
            detail: format!(
                "{} {} entry/entries from mounted APFS snapshot {}",
                if dry_run {
                    "Planned restore of"
                } else {
                    "Restored"
                },
                restored_paths.len(),
                mounted.display()
            ),
            restored_paths,
        });
    }
    Err(RecoveryError::UnsupportedFilesystem(format!(
        "APFS local snapshot `{snap_name}` is not mounted for automatic CLI rollback; mount or browse via Time Machine/Disk Utility to restore files"
    )))
}

fn prune_apfs_broomie_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut registry = match load_tracked_snapshots(policy.registry_dir.as_deref()) {
        Ok(reg) => reg,
        Err(err) => {
            report.errors.push(format!("load snapshot registry: {err}"));
            return;
        }
    };

    let now = runner.now_utc();
    let mut apfs_entries: Vec<TrackedBroomieSnapshot> = registry
        .snapshots
        .iter()
        .filter(|s| s.snapshot_ref.provider == PreMutationSnapshotProvider::ApfsTimeMachine)
        .cloned()
        .collect();
    if apfs_entries.is_empty() {
        return;
    }

    // Verify against `tmutil listlocalsnapshots` if available so already-expired snapshots are cleaned.
    let mut live_by_volume: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    let distinct_vols: HashSet<String> = apfs_entries
        .iter()
        .map(|s| s.volume_or_dataset.clone())
        .collect();
    for vol in distinct_vols {
        let args = vec!["listlocalsnapshots".to_string(), vol.clone()];
        if let Ok(out) = runner.run_command("tmutil", &args)
            && out.success
        {
            let names: HashSet<String> = parse_tmutil_output_for_volume(&out.stdout, &vol)
                .into_iter()
                .map(|s| s.name)
                .collect();
            live_by_volume.insert(vol, names);
        }
    }

    apfs_entries.sort_by(|a, b| {
        b.snapshot_ref
            .created_at_ms
            .cmp(&a.snapshot_ref.created_at_ms)
            .then_with(|| b.snapshot_ref.id.cmp(&a.snapshot_ref.id))
    });

    let candidates: Vec<(String, i64)> = apfs_entries
        .iter()
        .map(|s| (s.snapshot_ref.id.clone(), s.snapshot_ref.created_at_ms))
        .collect();
    let (to_prune, to_keep) = partition_retention_candidates(&candidates, now, policy);

    let mut deleted_ids = HashSet::new();
    for (id, _) in to_keep {
        report.kept_ids.push(id);
    }
    for (id, _) in to_prune {
        let Ok((vol, snap_name, date_stem)) = parse_apfs_ref_id(&id) else {
            continue;
        };
        let still_live = live_by_volume
            .get(&vol)
            .is_none_or(|names| names.contains(&snap_name));
        if !still_live {
            deleted_ids.insert(id.clone());
            report.pruned_ids.push(id);
            continue;
        }
        if policy.dry_run {
            report.pruned_ids.push(id);
            continue;
        }
        let args = vec!["deletelocalsnapshots".to_string(), date_stem];
        match runner.run_command("tmutil", &args) {
            Ok(out) if out.success => {
                deleted_ids.insert(id.clone());
                report.pruned_ids.push(id);
            }
            Ok(out) => report.errors.push(format!(
                "tmutil deletelocalsnapshots `{id}` failed: {}",
                out.stderr.trim()
            )),
            Err(err) => report
                .errors
                .push(format!("tmutil deletelocalsnapshots `{id}` failed: {err}")),
        }
    }

    if !policy.dry_run && !deleted_ids.is_empty() {
        registry
            .snapshots
            .retain(|s| !deleted_ids.contains(&s.snapshot_ref.id));
        if let Err(err) = save_tracked_snapshots(policy.registry_dir.as_deref(), &registry) {
            report.errors.push(format!("save snapshot registry: {err}"));
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Windows VSS (Locale-independent WMI/CIM JSON & native `SRSetRestorePointW`)
// ---------------------------------------------------------------------------

/// Validates a Windows drive root strictly as `<DriveLetter>:\` (e.g., `"C:\\"`).
pub fn validate_windows_drive_root(raw: &str) -> Result<String, RecoveryError> {
    let trimmed = raw.trim().trim_start_matches(r"\\?\").replace('/', "\\");
    let bytes = trimmed.as_bytes();
    let valid_two = bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let valid_three =
        bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if !valid_two && !valid_three {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid Windows drive root '{raw}': expected `<Letter>:\\`"
        )));
    }
    let letter = (bytes[0] as char).to_ascii_uppercase();
    Ok(format!("{letter}:\\"))
}

/// Validates a braced Windows GUID `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
#[must_use]
pub fn is_valid_windows_guid(guid: &str) -> bool {
    let b = guid.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (idx, &ch) in b[1..37].iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[derive(Debug, Deserialize)]
struct CimShadowCreateRaw {
    #[serde(rename = "ShadowID", alias = "shadowId")]
    shadow_id: Option<String>,
    #[serde(rename = "ReturnValue", alias = "returnValue")]
    return_value: Option<u32>,
}

/// Parsed `Win32_ShadowCopy` metadata returned by locale-independent WMI/CIM JSON queries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WindowsCimShadowInfo {
    /// Braced shadow copy GUID `{...}`.
    #[serde(rename = "ID", alias = "id")]
    pub id: String,
    /// Raw VSS device path (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`).
    #[serde(rename = "DeviceObject", alias = "deviceObject")]
    pub device_object: String,
    /// Backing Windows volume GUID path if available.
    #[serde(rename = "VolumeName", alias = "volumeName", default)]
    pub volume_name: Option<String>,
}

/// Parses JSON emitted by PowerShell `Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create`.
pub fn parse_windows_cim_shadow_create_json(json_stdout: &str) -> Result<String, RecoveryError> {
    let trimmed = json_stdout.trim();
    if trimmed.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "empty JSON from Win32_ShadowCopy Create".to_string(),
        ));
    }
    let parsed: CimShadowCreateRaw = serde_json::from_str(trimmed)?;
    if parsed.return_value != Some(0) {
        return Err(RecoveryError::Io(std::io::Error::other(format!(
            "Win32_ShadowCopy Create returned non-zero code {:?}",
            parsed.return_value
        ))));
    }
    let shadow_id = parsed
        .shadow_id
        .ok_or_else(|| RecoveryError::InvalidFormat("missing ShadowID in CIM response".into()))?;
    let trimmed_id = shadow_id.trim();
    if !is_valid_windows_guid(trimmed_id) {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid Win32_ShadowCopy GUID '{trimmed_id}'"
        )));
    }
    Ok(trimmed_id.to_string())
}

/// Parses JSON emitted by `Get-CimInstance -ClassName Win32_ShadowCopy | ConvertTo-Json` (handles
/// empty output, single object, or JSON array cleanly across all OS locales).
pub fn parse_windows_cim_shadow_list_json(
    json_stdout: &str,
) -> Result<Vec<WindowsCimShadowInfo>, RecoveryError> {
    let trimmed = json_stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let items: Vec<WindowsCimShadowInfo> = serde_json::from_str(trimmed)?;
        return Ok(items);
    }
    let one: WindowsCimShadowInfo = serde_json::from_str(trimmed)?;
    Ok(vec![one])
}

fn resolve_windows_drive_root_for_request(
    target_root: &Path,
    detected_hint: Option<&DetectedTargetFs>,
) -> Result<String, RecoveryError> {
    if let Some(d) = detected_hint
        && let Ok(root) = validate_windows_drive_root(&d.mount_point.to_string_lossy())
    {
        return Ok(root);
    }
    let raw = target_root.to_string_lossy();
    let stripped = raw.trim().trim_start_matches(r"\\?\");
    let prefix: String = stripped.chars().take(3).collect();
    validate_windows_drive_root(&prefix)
}

fn create_windows_vss_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    detected_hint: Option<&DetectedTargetFs>,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let now = runner.now_utc();
    let ts_ms = now.timestamp_millis();
    let drive_root = resolve_windows_drive_root_for_request(target_root, detected_hint)?;

    if request.dry_run {
        return Ok(SnapshotRef {
            provider: PreMutationSnapshotProvider::WindowsVss,
            id: format!("vss-shadow:{{00000000-0000-0000-0000-{ts_ms:012}}}"),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: true,
        });
    }

    // 1. Prefer locale-independent WMI/CIM `Win32_ShadowCopy` creation (never `vssadmin` English headers!).
    let cim_script = format!(
        "Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{{ Volume = '{drive_root}'; Context = 'ClientAccessible' }} | Select-Object ShadowID,ReturnValue | ConvertTo-Json -Compress"
    );
    let ps_args = vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        cim_script,
    ];
    let cim_attempt = runner.run_command("powershell", &ps_args).and_then(|out| {
        ensure_cmd_success("Win32_ShadowCopy.Create", &out, target_root)?;
        parse_windows_cim_shadow_create_json(&out.stdout)
    });

    let snap_ref = match cim_attempt {
        Ok(guid) => SnapshotRef {
            provider: PreMutationSnapshotProvider::WindowsVss,
            id: format!("vss-shadow:{guid}"),
            created_at_ms: ts_ms,
            label: label.to_string(),
            target_root: target_root.to_path_buf(),
            rollback_supported: true,
        },
        Err(cim_err) => {
            tracing::debug!(
                error = %cim_err,
                "WMI/CIM Win32_ShadowCopy creation failed; trying native SRSetRestorePointW"
            );
            let rp_desc = format!("{BROOMIE_SNAPPER_DESC_PREFIX} {label}");
            let seq = runner.create_windows_restore_point(&rp_desc)?;
            SnapshotRef {
                provider: PreMutationSnapshotProvider::WindowsVss,
                id: format!("vss-rp:{seq}"),
                created_at_ms: ts_ms,
                label: label.to_string(),
                target_root: target_root.to_path_buf(),
                rollback_supported: false,
            }
        }
    };

    record_tracked_snapshot(request.registry_dir.as_deref(), &snap_ref, &drive_root)?;
    Ok(snap_ref)
}

fn rollback_windows_vss_snapshot(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
    runner: &dyn PreMutationCommandRunner,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    if let Some(rp_seq) = snapshot_ref.id.strip_prefix("vss-rp:") {
        return Err(RecoveryError::UnsupportedFilesystem(format!(
            "Windows System Restore point #{rp_seq} cannot be rolled back headless at runtime; use Windows System Restore UI"
        )));
    }
    let guid = snapshot_ref.id.strip_prefix("vss-shadow:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(
            "invalid Windows VSS SnapshotRef id '{}'",
            snapshot_ref.id
        ))
    })?;
    if !is_valid_windows_guid(guid) {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid Windows VSS GUID '{guid}'"
        )));
    }

    let query_script = format!(
        "Get-CimInstance -ClassName Win32_ShadowCopy -Filter \"ID='{guid}'\" | Select-Object ID,DeviceObject,VolumeName | ConvertTo-Json -Compress"
    );
    let ps_args = vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        query_script,
    ];
    let out = runner.run_command("powershell", &ps_args)?;
    ensure_cmd_success("Win32_ShadowCopy query", &out, &snapshot_ref.target_root)?;
    let shadows = parse_windows_cim_shadow_list_json(&out.stdout)?;
    let shadow = shadows
        .into_iter()
        .find(|s| s.id.eq_ignore_ascii_case(guid))
        .ok_or_else(|| {
            RecoveryError::NotFound(format!("Windows VSS shadow copy {guid} no longer exists"))
        })?;

    let vss_root = PathBuf::from(normalize_vss_root(&shadow.device_object));
    let rel_subpath = strip_windows_drive_prefix_rel(&snapshot_ref.target_root);
    let source_tree = if rel_subpath.as_os_str().is_empty() {
        vss_root
    } else {
        vss_root.join(rel_subpath)
    };

    let mut restored_paths = Vec::new();
    restore_tree_from_readonly_snapshot(
        &source_tree,
        &snapshot_ref.target_root,
        dry_run,
        &mut restored_paths,
    )?;

    Ok(PreMutationRollbackResult {
        snapshot_ref: snapshot_ref.clone(),
        dry_run,
        succeeded: true,
        detail: format!(
            "{} {} entry/entries from Windows VSS shadow copy {guid}",
            if dry_run {
                "Planned restore of"
            } else {
                "Restored"
            },
            restored_paths.len()
        ),
        restored_paths,
    })
}

fn strip_windows_drive_prefix_rel(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let unified = raw.trim().trim_start_matches(r"\\?\").replace('/', "\\");
    let after_drive = if unified.len() >= 2
        && unified.as_bytes()[0].is_ascii_alphabetic()
        && unified.as_bytes()[1] == b':'
    {
        &unified[2..]
    } else {
        unified.as_str()
    };
    let trimmed = after_drive.trim_start_matches('\\');
    if trimmed.is_empty() {
        PathBuf::new()
    } else {
        PathBuf::from(trimmed)
    }
}

fn prune_windows_vss_broomie_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut registry = match load_tracked_snapshots(policy.registry_dir.as_deref()) {
        Ok(reg) => reg,
        Err(err) => {
            report.errors.push(format!("load snapshot registry: {err}"));
            return;
        }
    };
    let mut vss_entries: Vec<TrackedBroomieSnapshot> = registry
        .snapshots
        .iter()
        .filter(|s| s.snapshot_ref.provider == PreMutationSnapshotProvider::WindowsVss)
        .cloned()
        .collect();
    if vss_entries.is_empty() {
        return;
    }

    vss_entries.sort_by(|a, b| {
        b.snapshot_ref
            .created_at_ms
            .cmp(&a.snapshot_ref.created_at_ms)
            .then_with(|| b.snapshot_ref.id.cmp(&a.snapshot_ref.id))
    });
    let candidates: Vec<(String, i64)> = vss_entries
        .iter()
        .map(|s| (s.snapshot_ref.id.clone(), s.snapshot_ref.created_at_ms))
        .collect();
    let now = runner.now_utc();
    let (to_prune, to_keep) = partition_retention_candidates(&candidates, now, policy);

    let mut deleted_ids = HashSet::new();
    for (id, _) in to_keep {
        report.kept_ids.push(id);
    }
    for (id, _) in to_prune {
        if let Some(guid) = id.strip_prefix("vss-shadow:") {
            if !is_valid_windows_guid(guid) {
                continue;
            }
            if policy.dry_run {
                report.pruned_ids.push(id);
                continue;
            }
            let del_script = format!(
                "Get-CimInstance -ClassName Win32_ShadowCopy -Filter \"ID='{guid}'\" | Remove-CimInstance"
            );
            let args = vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-Command".to_string(),
                del_script,
            ];
            match runner.run_command("powershell", &args) {
                Ok(out) if out.success => {
                    deleted_ids.insert(id.clone());
                    report.pruned_ids.push(id);
                }
                Ok(out) => report.errors.push(format!(
                    "Remove-CimInstance `{id}` failed: {}",
                    out.stderr.trim()
                )),
                Err(err) => report
                    .errors
                    .push(format!("Remove-CimInstance `{id}` failed: {err}")),
            }
        } else if id.starts_with("vss-rp:") {
            // System Restore points are pruned by Windows VSS shadow storage manager; drop stale metadata.
            if !policy.dry_run {
                deleted_ids.insert(id.clone());
            }
            report.pruned_ids.push(id);
        }
    }

    if !policy.dry_run && !deleted_ids.is_empty() {
        registry
            .snapshots
            .retain(|s| !deleted_ids.contains(&s.snapshot_ref.id));
        if let Err(err) = save_tracked_snapshots(policy.registry_dir.as_deref(), &registry) {
            report.errors.push(format!("save snapshot registry: {err}"));
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Fallback Auto-CoW-Vault
// ---------------------------------------------------------------------------

fn default_cow_vault_root_for(target_root: &Path) -> Result<PathBuf, RecoveryError> {
    let target_dev = broomie_platform::fs_probe::path_device_id(target_root);
    let default_vault = crate::vault::VaultConfig::default().vault_root;
    if let Some(t_dev) = target_dev {
        let probe_default = canonicalize_safe_restore_prefix(&default_vault)
            .ok()
            .and_then(|p| find_existing_ancestor_local(&p));
        if let Some(existing_def) = probe_default
            && broomie_platform::fs_probe::path_device_id(&existing_def) == Some(t_dev)
        {
            return Ok(default_vault);
        }
    }

    if let Some(parent) = target_root.parent()
        && !parent.as_os_str().is_empty()
        && !is_world_writable_sticky_dir(parent)
        && broomie_platform::fs_probe::path_device_id(parent) == target_dev
    {
        return Ok(parent.join(".broomie-vault"));
    }

    let meta = fs::symlink_metadata(target_root)?;
    if meta.is_dir() {
        return Ok(target_root.join(".broomie-vault"));
    }
    Ok(target_root
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".broomie-vault"))
}

fn find_existing_ancestor_local(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if fs::symlink_metadata(p).is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn is_world_writable_sticky_dir(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .map(|m| (m.permissions().mode() & 0o1002) == 0o1002)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn create_cow_vault_snapshot(
    target_root: &Path,
    label: &str,
    request: &PreMutationSnapshotRequest,
    runner: &dyn PreMutationCommandRunner,
) -> Result<SnapshotRef, RecoveryError> {
    let vault_root = match request.vault_root.as_ref() {
        Some(vr) => lexical_normalize(vr)?,
        None => default_cow_vault_root_for(target_root)?,
    };
    let now = runner.now_utc();
    let (manifest, _evicted) = vault_protect_paths_with_quota(
        target_root,
        &request.target_paths,
        &vault_root,
        label,
        request.vault_max_bytes,
        request.vault_retention_days,
        now,
        request.dry_run,
    )?;

    let snap_ref = SnapshotRef {
        provider: PreMutationSnapshotProvider::CowVault,
        id: format!("vault:{}@{}", manifest.batch_id, vault_root.display()),
        created_at_ms: manifest.created_at_ms,
        label: label.to_string(),
        target_root: target_root.to_path_buf(),
        rollback_supported: true,
    };
    if !request.dry_run {
        record_tracked_snapshot(
            request.registry_dir.as_deref(),
            &snap_ref,
            &vault_root.to_string_lossy(),
        )?;
    }
    Ok(snap_ref)
}

fn parse_cow_vault_ref_id(id: &str) -> Result<(&str, PathBuf), RecoveryError> {
    let rest = id.strip_prefix("vault:").ok_or_else(|| {
        RecoveryError::InvalidFormat(format!("invalid CowVault SnapshotRef id '{id}'"))
    })?;
    let (batch_id, vault_root_raw) = rest.split_once('@').ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(
            "invalid CowVault SnapshotRef id '{id}': missing '@'"
        ))
    })?;
    if batch_id.is_empty()
        || !batch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid CowVault batch id '{batch_id}'"
        )));
    }
    let vault_root = lexical_normalize(Path::new(vault_root_raw))?;
    Ok((batch_id, vault_root))
}

fn rollback_cow_vault_snapshot(
    snapshot_ref: &SnapshotRef,
    dry_run: bool,
) -> Result<PreMutationRollbackResult, RecoveryError> {
    let (batch_id, vault_root) = parse_cow_vault_ref_id(&snapshot_ref.id)?;
    let restored_paths =
        vault_restore_batch(&vault_root, batch_id, ConflictPolicy::Rename, dry_run, &[])?;
    Ok(PreMutationRollbackResult {
        snapshot_ref: snapshot_ref.clone(),
        dry_run,
        succeeded: true,
        detail: format!(
            "{} {} protected file(s) from CoW Vault batch `{batch_id}`",
            if dry_run {
                "Planned restore of"
            } else {
                "Restored"
            },
            restored_paths.len()
        ),
        restored_paths,
    })
}

fn prune_cow_vault_snapshots(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
    report: &mut SnapshotPruneReport,
) {
    let mut vault_roots: Vec<PathBuf> = Vec::new();
    let mut seen_vault_roots: HashSet<PathBuf> = HashSet::new();
    let mut push_unique_vault_root = |vr: PathBuf| {
        let dedup_key = fs::canonicalize(&vr).unwrap_or_else(|_| vr.clone());
        if seen_vault_roots.insert(dedup_key) {
            vault_roots.push(vr);
        }
    };
    if let Some(ref vr) = policy.vault_root
        && let Ok(norm) = lexical_normalize(vr)
    {
        push_unique_vault_root(norm);
    } else if let Some(ref target) = policy.target_root
        && let Ok(vr) = default_cow_vault_root_for(target)
    {
        push_unique_vault_root(vr);
    }

    if let Ok(reg) = load_tracked_snapshots(policy.registry_dir.as_deref()) {
        for entry in reg.snapshots {
            if entry.snapshot_ref.provider == PreMutationSnapshotProvider::CowVault
                && let Ok((_, vr)) = parse_cow_vault_ref_id(&entry.snapshot_ref.id)
            {
                push_unique_vault_root(vr);
            }
        }
    }

    let now = runner.now_utc();
    for vr in vault_roots {
        match vault_prune_root(
            &vr,
            now,
            policy.vault_max_bytes,
            policy.max_age_secs,
            policy.max_snapshots,
            policy.dry_run,
        ) {
            Ok((pruned, kept, freed)) => {
                report.pruned_ids.extend(pruned);
                report.kept_ids.extend(kept);
                report.freed_bytes = report.freed_bytes.saturating_add(freed);
            }
            Err(err) => report
                .errors
                .push(format!("vault prune `{}` failed: {err}", vr.display())),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Tracked Snapshot Registry, Parsers & Safe Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackedBroomieSnapshot {
    snapshot_ref: SnapshotRef,
    volume_or_dataset: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct BroomieSnapshotRegistry {
    snapshots: Vec<TrackedBroomieSnapshot>,
}

fn resolve_registry_path(registry_dir_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = registry_dir_override {
        return dir.join(BROOMIE_SNAPSHOT_REGISTRY_FILE);
    }
    directories::BaseDirs::new()
        .map(|base| base.data_local_dir().join("broomie"))
        .unwrap_or_else(|| PathBuf::from(".broomie-snapshots-state"))
        .join(BROOMIE_SNAPSHOT_REGISTRY_FILE)
}

fn load_tracked_snapshots(
    registry_dir_override: Option<&Path>,
) -> Result<BroomieSnapshotRegistry, RecoveryError> {
    let path = resolve_registry_path(registry_dir_override);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RecoveryError::UnsafeTargetPath {
                    path,
                    reason: "snapshot registry must be a regular non-symlink file".to_string(),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(BroomieSnapshotRegistry::default());
        }
        Err(err) => return Err(RecoveryError::Io(err)),
    }
    let mut file = open_readonly_nofollow(&path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Ok(BroomieSnapshotRegistry::default());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn save_tracked_snapshots(
    registry_dir_override: Option<&Path>,
    registry: &BroomieSnapshotRegistry,
) -> Result<(), RecoveryError> {
    let path = resolve_registry_path(registry_dir_override);
    if let Some(parent) = path.parent() {
        let safe_parent = canonicalize_safe_restore_prefix(parent)?;
        create_dir_all_nofollow(&safe_parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&safe_parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    let data = serde_json::to_vec(registry)?;
    write_state_file_atomic(&path, &data)
}

fn record_tracked_snapshot(
    registry_dir_override: Option<&Path>,
    snapshot_ref: &SnapshotRef,
    volume_or_dataset: &str,
) -> Result<(), RecoveryError> {
    let mut reg = load_tracked_snapshots(registry_dir_override)?;
    if !reg
        .snapshots
        .iter()
        .any(|s| s.snapshot_ref.id == snapshot_ref.id)
    {
        reg.snapshots.push(TrackedBroomieSnapshot {
            snapshot_ref: snapshot_ref.clone(),
            volume_or_dataset: volume_or_dataset.to_string(),
        });
        save_tracked_snapshots(registry_dir_override, &reg)?;
    }
    Ok(())
}

fn resolve_prune_providers(
    policy: &SnapshotRetentionPolicy,
    runner: &dyn PreMutationCommandRunner,
) -> Vec<PreMutationSnapshotProvider> {
    if !policy.providers.is_empty() {
        return policy.providers.clone();
    }
    let mut out = match runner.target_os() {
        "linux" => vec![
            PreMutationSnapshotProvider::BtrfsSnapper,
            PreMutationSnapshotProvider::BtrfsDirect,
            PreMutationSnapshotProvider::Zfs,
            PreMutationSnapshotProvider::CowVault,
        ],
        "freebsd" | "openbsd" | "netbsd" | "dragonfly" => vec![
            PreMutationSnapshotProvider::Zfs,
            PreMutationSnapshotProvider::CowVault,
        ],
        "macos" => vec![
            PreMutationSnapshotProvider::ApfsTimeMachine,
            PreMutationSnapshotProvider::CowVault,
        ],
        "windows" => vec![
            PreMutationSnapshotProvider::WindowsVss,
            PreMutationSnapshotProvider::CowVault,
        ],
        _ => vec![PreMutationSnapshotProvider::CowVault],
    };
    if !policy.snapper_configs.is_empty()
        && !out.contains(&PreMutationSnapshotProvider::BtrfsSnapper)
    {
        out.push(PreMutationSnapshotProvider::BtrfsSnapper);
    }
    if !policy.btrfs_snapshot_dirs.is_empty()
        && !out.contains(&PreMutationSnapshotProvider::BtrfsDirect)
    {
        out.push(PreMutationSnapshotProvider::BtrfsDirect);
    }
    if !policy.zfs_datasets.is_empty() && !out.contains(&PreMutationSnapshotProvider::Zfs) {
        out.push(PreMutationSnapshotProvider::Zfs);
    }
    if policy.vault_root.is_some() && !out.contains(&PreMutationSnapshotProvider::CowVault) {
        out.push(PreMutationSnapshotProvider::CowVault);
    }
    out
}

type SnapshotTimestampList = Vec<(String, i64)>;

fn partition_retention_candidates(
    sorted_newest_first: &[(String, i64)],
    now: DateTime<Utc>,
    policy: &SnapshotRetentionPolicy,
) -> (SnapshotTimestampList, SnapshotTimestampList) {
    let max_age_cutoff_ms = policy.max_age_secs.map(|secs| {
        let clamped = i64::try_from(secs).unwrap_or(i64::MAX / 1000);
        (now - Duration::seconds(clamped)).timestamp_millis()
    });

    let mut to_prune = Vec::new();
    let mut to_keep = Vec::new();
    for (idx, (id, ts_ms)) in sorted_newest_first.iter().enumerate() {
        let over_count = policy.max_snapshots.is_some_and(|max_keep| idx >= max_keep);
        let expired = max_age_cutoff_ms.is_some_and(|cutoff| *ts_ms <= cutoff);
        if over_count || expired {
            to_prune.push((id.clone(), *ts_ms));
        } else {
            to_keep.push((id.clone(), *ts_ms));
        }
    }
    (to_prune, to_keep)
}

fn parse_broomie_pre_ts_ms(name: &str) -> Option<i64> {
    let rest = name.strip_prefix(BROOMIE_PRE_SNAPSHOT_PREFIX)?;
    let ts_part = rest.split('-').next()?;
    ts_part.parse::<i64>().ok()
}

fn sanitize_pre_mutation_label(raw: &str) -> Result<String, RecoveryError> {
    if raw.contains('\0') {
        return Err(RecoveryError::InvalidFormat(
            "snapshot label contains NUL byte".to_string(),
        ));
    }
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(128).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        Ok("pre-mutation".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn reject_leaf_symlink(path: &Path) -> Result<(), RecoveryError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "target path must not be a symlink".to_string(),
        });
    }
    Ok(())
}

fn ensure_cmd_success(
    op_label: &str,
    out: &SnapshotCommandOutput,
    target_path: &Path,
) -> Result<(), RecoveryError> {
    if out.success {
        return Ok(());
    }
    let stderr = out.stderr.trim();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("access is denied")
        || lower.contains("failure: access denied")
    {
        return Err(RecoveryError::PermissionDenied {
            path: target_path.to_path_buf(),
            hint: format!("Insufficient privileges executing `{op_label}`: {stderr}"),
        });
    }
    Err(RecoveryError::Io(std::io::Error::other(
        if stderr.is_empty() {
            format!("{op_label} exited with status {:?}", out.status_code)
        } else {
            format!("{op_label} failed: {stderr}")
        },
    )))
}

fn restore_tree_from_readonly_snapshot(
    src_path: &Path,
    dest_path: &Path,
    dry_run: bool,
    restored_paths: &mut Vec<PathBuf>,
) -> Result<(), RecoveryError> {
    let src_meta = fs::symlink_metadata(src_path)?;
    if src_meta.file_type().is_symlink() {
        return Err(RecoveryError::PathTraversal(format!(
            "refusing symlink inside snapshot tree: {}",
            src_path.display()
        )));
    }
    let safe_dest = validate_safe_restore_target(dest_path, &[])?;
    let safe_dest = canonicalize_safe_restore_prefix(&safe_dest)?;
    let safe_dest = validate_safe_restore_target(&safe_dest, &[])?;

    if src_meta.is_file() {
        let parent = safe_dest
            .parent()
            .ok_or_else(|| RecoveryError::UnsafeTargetPath {
                path: safe_dest.clone(),
                reason: "restore target has no parent directory".to_string(),
            })?;
        let leaf = safe_dest
            .file_name()
            .and_then(|s| s.to_str())
            .map(portable_name)
            .ok_or_else(|| RecoveryError::UnsafeTargetPath {
                path: safe_dest.clone(),
                reason: "restore target has no filename".to_string(),
            })?;
        if dry_run {
            restored_paths.push(parent.join(leaf));
            return Ok(());
        }
        create_dir_all_nofollow(parent)?;
        let written = write_atomic_noclobber(parent, &leaf, |out| {
            let mut src_file = open_readonly_nofollow(src_path)?;
            std::io::copy(&mut src_file, out)?;
            Ok(())
        })?;
        restored_paths.push(written);
        return Ok(());
    }

    if src_meta.is_dir() {
        if !dry_run {
            create_dir_all_nofollow(&safe_dest)?;
        }
        let mut children: Vec<_> = fs::read_dir(src_path)?.filter_map(Result::ok).collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let child_src = entry.path();
            let Ok(child_meta) = fs::symlink_metadata(&child_src) else {
                continue;
            };
            if child_meta.file_type().is_symlink() {
                continue;
            }
            let child_name = portable_name(&entry.file_name().to_string_lossy());
            let child_dst = safe_dest.join(child_name);
            restore_tree_from_readonly_snapshot(&child_src, &child_dst, dry_run, restored_paths)?;
        }
    }
    Ok(())
}

/// Parses `snapper --csvout list-configs` output into `(config_name, subvolume_path)` pairs.
#[must_use]
pub fn parse_snapper_csv_configs(stdout: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = split_csv_row(trimmed);
        if cols.len() < 2 {
            continue;
        }
        if idx == 0 && cols[0].eq_ignore_ascii_case("config") {
            continue;
        }
        let Ok(cfg) = validate_snapper_config_name(cols[0].trim()) else {
            continue;
        };
        let subvol = cols[1].trim();
        if subvol.is_empty() {
            continue;
        }
        out.push((cfg.to_string(), PathBuf::from(subvol)));
    }
    out
}

/// Parsed entry from `snapper -c <cfg> --csvout list --columns number,date,description`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapperCsvListRow {
    /// Snapshot numeric ID.
    pub number: u64,
    /// Snapshot creation timestamp if parsed.
    pub created_at: Option<DateTime<Utc>>,
    /// Snapshot description field.
    pub description: String,
}

/// Parses `snapper --csvout list --columns number,date,description` output.
#[must_use]
pub fn parse_snapper_csv_list(stdout: &str) -> Vec<SnapperCsvListRow> {
    let mut out = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = split_csv_row(trimmed);
        if cols.is_empty() {
            continue;
        }
        if idx == 0 && cols[0].eq_ignore_ascii_case("number") {
            continue;
        }
        let Ok(number) = cols[0].trim().parse::<u64>() else {
            continue;
        };
        let created_at = cols.get(1).and_then(|raw| {
            let s = raw.trim();
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
                .or_else(|| {
                    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
                        .ok()
                        .map(|n| Utc.from_utc_datetime(&n))
                })
        });
        let description = cols
            .get(2)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.push(SnapperCsvListRow {
            number,
            created_at,
            description,
        });
    }
    out
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    cols.push(cur);
    cols
}

/// Parses Linux `/proc/self/mountinfo` content to detect the filesystem covering `target_path`.
#[must_use]
pub fn parse_linux_mountinfo_fs_for_path(
    mountinfo: &str,
    target_path: &Path,
) -> Option<DetectedTargetFs> {
    let norm_target = lexical_normalize(target_path).ok()?;
    let mut best: Option<(usize, DetectedTargetFs)> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        let Some(mp_raw) = left_fields.get(4) else {
            continue;
        };
        let Some(fs_type) = right_fields.first() else {
            continue;
        };
        let source_raw = right_fields.get(1).copied().unwrap_or("");
        let mp = unescape_mountinfo_str(mp_raw);
        let source = unescape_mountinfo_str(source_raw);
        let mp_path = PathBuf::from(&mp);
        if crate::safety::path_starts_with(&norm_target, &mp_path) {
            let depth = mp_path.components().count();
            if best.as_ref().is_none_or(|(best_d, _)| depth >= *best_d) {
                best = Some((
                    depth,
                    DetectedTargetFs {
                        fs_type: fs_type.to_ascii_lowercase(),
                        mount_point: mp_path,
                        source,
                    },
                ));
            }
        }
    }

    best.map(|(_, d)| d)
}

/// Parses Unix `mount` stdout (`<source> on <mount_point> (<fstype>, ...)`) to detect the
/// filesystem covering `target_path` on macOS and BSD systems.
#[must_use]
pub fn parse_mount_output_fs_for_path(
    mount_stdout: &str,
    target_path: &Path,
) -> Option<DetectedTargetFs> {
    let norm_target = lexical_normalize(target_path).ok()?;
    let mut best: Option<(usize, DetectedTargetFs)> = None;

    for line in mount_stdout.lines() {
        let trimmed = line.trim();
        let Some((source_raw, rest)) = trimmed.split_once(" on ") else {
            continue;
        };
        let Some((mount_raw, opts_raw)) = rest.rsplit_once(" (") else {
            continue;
        };
        let fs_type = opts_raw
            .trim_end_matches(')')
            .split(',')
            .next()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        if fs_type.is_empty() {
            continue;
        }
        let mp_path = PathBuf::from(mount_raw.trim());
        if crate::safety::path_starts_with(&norm_target, &mp_path) {
            let depth = mp_path.components().count();
            if best.as_ref().is_none_or(|(best_d, _)| depth >= *best_d) {
                best = Some((
                    depth,
                    DetectedTargetFs {
                        fs_type,
                        mount_point: mp_path,
                        source: source_raw.trim().to_string(),
                    },
                ));
            }
        }
    }

    best.map(|(_, d)| d)
}

fn unescape_mountinfo_str(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn detect_system_target_fs(target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
    let probe_path = canonicalize_safe_restore_prefix(&lexical_normalize(target_root)?)?;

    #[cfg(target_os = "linux")]
    {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        parse_linux_mountinfo_fs_for_path(&mountinfo, &probe_path).ok_or_else(|| {
            RecoveryError::NotFound(format!(
                "no Linux mountinfo entry covers {}",
                target_root.display()
            ))
        })
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let output = broomie_platform::cmd::run_command_bounded(
            "mount",
            &[],
            &[],
            std::time::Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .map_err(|err| RecoveryError::Io(std::io::Error::other(err.to_string())))?;
        if !output.status.success() {
            return Err(RecoveryError::Io(std::io::Error::other(format!(
                "`mount` failed with {}",
                output.status
            ))));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_mount_output_fs_for_path(&stdout, &probe_path).ok_or_else(|| {
            RecoveryError::NotFound(format!("no mount entry covers {}", target_root.display()))
        })
    }

    #[cfg(target_os = "windows")]
    {
        detect_windows_target_fs(&probe_path)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "windows"
    )))]
    {
        let _ = probe_path;
        Err(RecoveryError::UnsupportedFilesystem(format!(
            "filesystem probing unsupported on OS `{}`",
            std::env::consts::OS
        )))
    }
}

#[cfg(target_os = "windows")]
fn detect_windows_target_fs(target_path: &Path) -> Result<DetectedTargetFs, RecoveryError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    let probe =
        find_existing_ancestor_local(target_path).unwrap_or_else(|| target_path.to_path_buf());
    let mut wide: Vec<u16> = probe.as_os_str().encode_wide().collect();
    wide.push(0);

    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` holds 260 `u16` elements.
    let ok_vol = unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(260),
        )
    };
    if ok_vol == 0 {
        return Err(RecoveryError::Io(std::io::Error::last_os_error()));
    }
    let vol_nul = vol_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(vol_buf.len());
    let mount_str = String::from_utf16_lossy(&vol_buf[..vol_nul]);

    let mut fs_buf = vec![0u16; 64];
    // SAFETY: `vol_buf` is NUL-terminated UTF-16 and `fs_buf` holds 64 `u16` elements.
    let ok_info = unsafe {
        GetVolumeInformationW(
            vol_buf.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            u32::try_from(fs_buf.len()).unwrap_or(64),
        )
    };
    if ok_info == 0 {
        return Err(RecoveryError::Io(std::io::Error::last_os_error()));
    }
    let fs_nul = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let fs_type = String::from_utf16_lossy(&fs_buf[..fs_nul]).to_ascii_lowercase();

    Ok(DetectedTargetFs {
        fs_type,
        mount_point: PathBuf::from(&mount_str),
        source: mount_str,
    })
}

#[cfg(target_os = "windows")]
fn create_windows_restore_point_native(description: &str) -> Result<i64, RecoveryError> {
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    const BEGIN_SYSTEM_CHANGE: u32 = 100;
    const END_SYSTEM_CHANGE: u32 = 101;
    const MODIFY_SETTINGS: u32 = 12;

    #[repr(C, packed(1))]
    struct RestorePointInfoW {
        dw_event_type: u32,
        dw_restore_pt_type: u32,
        ll_sequence_number: i64,
        sz_description: [u16; 256],
    }

    #[repr(C, packed(1))]
    struct StateMgrStatus {
        n_status: u32,
        ll_sequence_number: i64,
    }

    struct ModuleGuard(HMODULE);
    impl Drop for ModuleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened via `LoadLibraryExW` and is freed once.
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    type FnSrSetRestorePointW =
        unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;

    let dll_name: Vec<u16> = "SrClient.dll\0".encode_utf16().collect();
    // SAFETY: `dll_name` is NUL-terminated UTF-16 and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts search to System32.
    let hmod = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if hmod.is_null() {
        return Err(RecoveryError::Io(std::io::Error::last_os_error()));
    }
    let lib = ModuleGuard(hmod);

    // SAFETY: `lib.0` is a valid loaded module and symbol name is NUL-terminated ASCII.
    let proc = unsafe { GetProcAddress(lib.0, c"SRSetRestorePointW".as_ptr().cast()) }.ok_or_else(
        || {
            RecoveryError::NotFound(
                "SRSetRestorePointW export not found in SrClient.dll".to_string(),
            )
        },
    )?;

    // SAFETY: Exported `SRSetRestorePointW` in `SrClient.dll` matches `FnSrSetRestorePointW`.
    let sr_set_restore_point: FnSrSetRestorePointW = unsafe { std::mem::transmute(proc) };

    let mut desc_buf = [0u16; 256];
    for (idx, unit) in description.encode_utf16().enumerate() {
        if idx >= 255 {
            break;
        }
        // Avoid leaving an unpaired UTF-16 high surrogate at slot 254.
        if idx == 254 && (0xD800..=0xDBFF).contains(&unit) {
            break;
        }
        desc_buf[idx] = unit;
    }

    let begin_info = RestorePointInfoW {
        dw_event_type: BEGIN_SYSTEM_CHANGE,
        dw_restore_pt_type: MODIFY_SETTINGS,
        ll_sequence_number: 0,
        sz_description: desc_buf,
    };
    let mut status = StateMgrStatus {
        n_status: 0,
        ll_sequence_number: 0,
    };

    // SAFETY: Both `begin_info` and `status` point to valid initialized packed C structs.
    let ok = unsafe { sr_set_restore_point(&begin_info, &mut status) };
    let n_status = status.n_status;
    let seq = status.ll_sequence_number;
    if ok == 0 || n_status != 0 {
        return Err(RecoveryError::Io(std::io::Error::from_raw_os_error(
            i32::try_from(n_status).unwrap_or(1),
        )));
    }
    if seq == 0 {
        return Err(RecoveryError::UnsupportedFilesystem(
            "Windows System Restore frequency limit skipped restore point creation".to_string(),
        ));
    }

    let end_info = RestorePointInfoW {
        dw_event_type: END_SYSTEM_CHANGE,
        dw_restore_pt_type: MODIFY_SETTINGS,
        ll_sequence_number: seq,
        sz_description: desc_buf,
    };
    let mut end_status = StateMgrStatus {
        n_status: 0,
        ll_sequence_number: 0,
    };
    // SAFETY: Finalizes the started restore point bracket with the returned sequence number.
    let _end_ok = unsafe { sr_set_restore_point(&end_info, &mut end_status) };
    Ok(seq)
}

const MAX_HISTORY_WALK_ENTRIES_PER_SNAPSHOT: usize = 50_000;
const MAX_HISTORY_HASH_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DIFF_HASH_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIFF_WALK_ENTRIES: usize = 50_000;

/// Query parameters for unified cross-provider snapshot file-history search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHistoryQuery {
    /// Glob pattern (e.g. `*.rs`, `src/**/config.*`) or regular expression when `is_regex == true`.
    pub pattern: String,
    /// When `true`, `pattern` is compiled as a regular expression; otherwise as a path glob.
    pub is_regex: bool,
    /// Optional provider filter (`Snapper`, `Zfs`, `ApfsTimeMachine`, `Vss`, `Timeshift`).
    pub provider_filter: Option<SnapshotProvider>,
    /// Maximum matched versions returned across all snapshots.
    pub max_results: usize,
    /// Maximum directory traversal depth inside each snapshot root.
    pub max_depth: usize,
}

impl Default for SnapshotHistoryQuery {
    fn default() -> Self {
        Self {
            pattern: "*".to_string(),
            is_regex: false,
            provider_filter: None,
            max_results: 200,
            max_depth: 12,
        }
    }
}

/// Single point-in-time version of a file discovered inside a read-only OS/CoW snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileVersion {
    /// Snapshot identifier (`SnapshotInfo::id`).
    pub snapshot_id: String,
    /// Human-readable snapshot name.
    pub snapshot_name: String,
    /// Snapshot provider (`Snapper`, `Zfs`, `ApfsTimeMachine`, `Vss`, `Timeshift`).
    pub provider: SnapshotProvider,
    /// Source volume or dataset label.
    pub volume: String,
    /// Snapshot creation timestamp, if known.
    pub created_at: Option<DateTime<Utc>>,
    /// Relative path of the file inside the snapshot root.
    pub rel_path: PathBuf,
    /// File payload size in bytes.
    pub size_bytes: u64,
    /// File mtime inside the snapshot, if reported.
    pub modified_at: Option<DateTime<Utc>>,
    /// BLAKE3 hex digest (computed read-only for files `<= 16 MiB`).
    pub blake3_hex: Option<String>,
}

/// Aggregated result of a unified snapshot file-history search.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHistoryReport {
    /// Search pattern evaluated.
    pub pattern: String,
    /// Whether regex matching was active.
    pub is_regex: bool,
    /// Number of snapshots scanned.
    pub snapshots_searched: usize,
    /// Discovered file versions ordered newest-snapshot-first.
    pub versions: Vec<SnapshotFileVersion>,
    /// `true` if `max_results` capped the output.
    pub truncated: bool,
}

/// Single difference entry produced by [`diff_unified_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedSnapshotDiffEntry {
    /// Change classification (`Created`, `Deleted`, `Modified`, `PermissionsChanged`, `TypeChanged`).
    pub kind: SnapperChangeKind,
    /// Relative path within the snapshot trees.
    pub rel_path: PathBuf,
    /// Size in base snapshot (if regular file existed).
    pub size_before: Option<u64>,
    /// Size in target snapshot (if regular file exists).
    pub size_after: Option<u64>,
}

/// Cross-provider snapshot comparison summary and bounded entry list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedSnapshotDiffReport {
    /// Base (older) snapshot ID.
    pub base_snapshot_id: String,
    /// Target (newer) snapshot ID.
    pub target_snapshot_id: String,
    /// Base snapshot provider.
    pub base_provider: SnapshotProvider,
    /// Target snapshot provider.
    pub target_provider: SnapshotProvider,
    /// Count of created paths.
    pub created_count: usize,
    /// Count of deleted paths.
    pub deleted_count: usize,
    /// Count of modified files.
    pub modified_count: usize,
    /// `true` when `entries` was capped at `max_entries`.
    pub truncated: bool,
    /// Bounded diff entries.
    pub entries: Vec<UnifiedSnapshotDiffEntry>,
}

fn compile_snapshot_pattern(pattern: &str, is_regex: bool) -> Result<Regex, RecoveryError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "snapshot history pattern must not be empty".to_string(),
        ));
    }
    if trimmed.len() > 512 {
        return Err(RecoveryError::InvalidFormat(
            "snapshot history pattern exceeds 512-byte limit".to_string(),
        ));
    }
    if is_regex {
        return Regex::new(trimmed).map_err(|err| {
            RecoveryError::InvalidFormat(format!("invalid snapshot history regex: {err}"))
        });
    }

    // Convert glob syntax (`**`, `*`, `?`) into an anchored regex matching either the leaf
    // filename (when the pattern has no `/`) or the normalized relative path.
    let has_slash = trimmed.contains('/') || trimmed.contains('\\');
    let mut rx = String::with_capacity(trimmed.len() * 2 + 16);
    if has_slash {
        rx.push('^');
    } else {
        rx.push_str("(?:^|/)");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '*' && chars.get(i + 1) == Some(&'*') {
            if chars.get(i + 2) == Some(&'/') || chars.get(i + 2) == Some(&'\\') {
                rx.push_str("(?:.*/)?");
                i += 3;
            } else {
                rx.push_str(".*");
                i += 2;
            }
            continue;
        }
        match ch {
            '*' => rx.push_str("[^/]*"),
            '?' => rx.push_str("[^/]"),
            '\\' => rx.push('/'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' => {
                rx.push('\\');
                rx.push(ch);
            }
            other => rx.push(other),
        }
        i += 1;
    }
    rx.push('$');
    Regex::new(&rx).map_err(|err| {
        RecoveryError::InvalidFormat(format!("invalid snapshot history glob pattern: {err}"))
    })
}

fn blake3_snapshot_file_opt(path: &Path, size_bytes: u64, max_bytes: u64) -> Option<String> {
    if size_bytes > max_bytes {
        return None;
    }
    let mut file = open_readonly_nofollow(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn collect_matching_snapshot_files(
    root: &Path,
    snap: &SnapshotInfo,
    matcher: &Regex,
    max_depth: usize,
    remaining: usize,
    cancel: &CancellationToken,
    out: &mut Vec<SnapshotFileVersion>,
) -> Result<bool, RecoveryError> {
    if remaining == 0 {
        return Ok(true);
    }
    let (canon_root, _is_vss) = resolve_snapshot_root(root)?;
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(canon_root, PathBuf::new(), 0)];
    let mut visited = 0usize;
    let mut hit_cap = false;

    while let Some((abs_dir, rel_dir, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        if out.len() >= remaining || visited >= MAX_HISTORY_WALK_ENTRIES_PER_SNAPSHOT {
            hit_cap = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            continue;
        };
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            visited += 1;
            if visited > MAX_HISTORY_WALK_ENTRIES_PER_SNAPSHOT {
                hit_cap = true;
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                rel_dir.join(entry.file_name())
            };
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((path, rel, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if matcher.is_match(&rel_posix) {
                let size_bytes = meta.len();
                let modified_at = meta.modified().ok().map(DateTime::<Utc>::from);
                let blake3_hex =
                    blake3_snapshot_file_opt(&path, size_bytes, MAX_HISTORY_HASH_FILE_BYTES);
                out.push(SnapshotFileVersion {
                    snapshot_id: snap.id.clone(),
                    snapshot_name: snap.name.clone(),
                    provider: snap.provider,
                    volume: snap.volume.clone(),
                    created_at: snap.created_at,
                    rel_path: rel,
                    size_bytes,
                    modified_at,
                    blake3_hex,
                });
                if out.len() >= remaining {
                    hit_cap = true;
                    break;
                }
            }
        }
    }

    Ok(hit_cap)
}

/// Searches point-in-time file versions matching `query` across all provided read-only snapshots
/// (`Snapper`, `ZFS`, `APFS`, `VSS`, `Timeshift`).
pub fn search_snapshot_file_history(
    snapshots: &[SnapshotInfo],
    query: &SnapshotHistoryQuery,
    cancel: &CancellationToken,
) -> Result<SnapshotHistoryReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let matcher = compile_snapshot_pattern(&query.pattern, query.is_regex)?;
    let max_results = query.max_results.clamp(1, 5_000);
    let max_depth = query.max_depth.clamp(1, 64);

    let mut versions = Vec::new();
    let mut snapshots_searched = 0usize;
    let mut truncated = false;

    for snap in snapshots {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        if let Some(filter) = query.provider_filter
            && snap.provider != filter
        {
            continue;
        }
        snapshots_searched += 1;
        let remaining = max_results.saturating_sub(versions.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let mut snap_matches = Vec::new();
        let res = with_discovered_snapshot_root(snap, |root| {
            collect_matching_snapshot_files(
                root,
                snap,
                &matcher,
                max_depth,
                remaining,
                cancel,
                &mut snap_matches,
            )
        });
        match res {
            Ok(hit_cap) => {
                versions.extend(snap_matches);
                if hit_cap || versions.len() >= max_results {
                    truncated = true;
                    if versions.len() >= max_results {
                        break;
                    }
                }
            }
            Err(RecoveryError::Cancelled) => return Err(RecoveryError::Cancelled),
            Err(err) => {
                tracing::debug!(
                    snapshot_id = %snap.id,
                    error = %err,
                    "skipping unreadable snapshot during history search"
                );
            }
        }
    }

    versions.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
    });

    Ok(SnapshotHistoryReport {
        pattern: query.pattern.clone(),
        is_regex: query.is_regex,
        snapshots_searched,
        versions,
        truncated,
    })
}

#[derive(Debug, Clone)]
struct UnifiedTreeEntry {
    is_dir: bool,
    size: u64,
    modified_ns: Option<i64>,
    blake3: Option<String>,
}

fn collect_unified_diff_tree(
    root: &Path,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<BTreeMap<PathBuf, UnifiedTreeEntry>, RecoveryError> {
    let (canon_root, _is_vss) = resolve_snapshot_root(root)?;
    let mut out = BTreeMap::new();
    let mut stack = vec![(canon_root, PathBuf::new(), 0usize)];
    let mut visited = 0usize;

    while let Some((abs_dir, rel_dir, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        if visited >= MAX_DIFF_WALK_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            continue;
        };
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            }
            visited += 1;
            if visited > MAX_DIFF_WALK_ENTRIES {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                rel_dir.join(entry.file_name())
            };
            if meta.is_dir() {
                out.insert(
                    rel.clone(),
                    UnifiedTreeEntry {
                        is_dir: true,
                        size: 0,
                        modified_ns: None,
                        blake3: None,
                    },
                );
                if depth < max_depth {
                    stack.push((path, rel, depth + 1));
                }
            } else if meta.is_file() {
                let size = meta.len();
                let modified_ns = meta
                    .modified()
                    .ok()
                    .map(|st| DateTime::<Utc>::from(st).timestamp_nanos_opt().unwrap_or(0));
                let blake3 = blake3_snapshot_file_opt(&path, size, MAX_DIFF_HASH_FILE_BYTES);
                out.insert(
                    rel,
                    UnifiedTreeEntry {
                        is_dir: false,
                        size,
                        modified_ns,
                        blake3,
                    },
                );
            }
        }
    }
    Ok(out)
}

/// Computes a cross-provider read-only diff summary between `base` and `target` snapshots
/// (supporting Snapper, ZFS, APFS, VSS, and Timeshift uniformly).
pub fn diff_unified_snapshots(
    base: &SnapshotInfo,
    target: &SnapshotInfo,
    max_entries: usize,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<UnifiedSnapshotDiffReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let max_depth = max_depth.clamp(1, 64);
    let max_entries = max_entries.clamp(1, 10_000);

    let tree_a = with_discovered_snapshot_root(base, |root| {
        collect_unified_diff_tree(root, max_depth, cancel)
    })?;
    let tree_b = with_discovered_snapshot_root(target, |root| {
        collect_unified_diff_tree(root, max_depth, cancel)
    })?;

    let mut all_paths: BTreeMap<&PathBuf, ()> = BTreeMap::new();
    for k in tree_a.keys().chain(tree_b.keys()) {
        all_paths.insert(k, ());
    }

    let mut created_count = 0usize;
    let mut deleted_count = 0usize;
    let mut modified_count = 0usize;
    let mut entries = Vec::new();
    let mut truncated = false;

    for rel in all_paths.keys() {
        let entry_opt = match (tree_a.get(*rel), tree_b.get(*rel)) {
            (None, Some(b)) => {
                created_count += 1;
                Some(UnifiedSnapshotDiffEntry {
                    kind: SnapperChangeKind::Created,
                    rel_path: (*rel).clone(),
                    size_before: None,
                    size_after: (!b.is_dir).then_some(b.size),
                })
            }
            (Some(a), None) => {
                deleted_count += 1;
                Some(UnifiedSnapshotDiffEntry {
                    kind: SnapperChangeKind::Deleted,
                    rel_path: (*rel).clone(),
                    size_before: (!a.is_dir).then_some(a.size),
                    size_after: None,
                })
            }
            (Some(a), Some(b)) => {
                if a.is_dir != b.is_dir {
                    Some(UnifiedSnapshotDiffEntry {
                        kind: SnapperChangeKind::TypeChanged,
                        rel_path: (*rel).clone(),
                        size_before: (!a.is_dir).then_some(a.size),
                        size_after: (!b.is_dir).then_some(b.size),
                    })
                } else if !a.is_dir
                    && (a.size != b.size
                        || match (&a.blake3, &b.blake3) {
                            (Some(ha), Some(hb)) => ha != hb,
                            _ => a.modified_ns != b.modified_ns,
                        })
                {
                    modified_count += 1;
                    Some(UnifiedSnapshotDiffEntry {
                        kind: SnapperChangeKind::Modified,
                        rel_path: (*rel).clone(),
                        size_before: Some(a.size),
                        size_after: Some(b.size),
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
        };
        if let Some(item) = entry_opt {
            if entries.len() < max_entries {
                entries.push(item);
            } else {
                truncated = true;
            }
        }
    }

    Ok(UnifiedSnapshotDiffReport {
        base_snapshot_id: base.id.clone(),
        target_snapshot_id: target.id.clone(),
        base_provider: base.provider,
        target_provider: target.provider,
        created_count,
        deleted_count,
        modified_count,
        truncated,
        entries,
    })
}

/// 1-click safe single-file restore from any discovered snapshot version.
pub fn restore_snapshot_file_version(
    snapshot: &SnapshotInfo,
    rel_path: &Path,
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    restore_discovered_snapshot_items(
        snapshot,
        &[rel_path.to_path_buf()],
        dest_dir,
        conflict_policy,
        dry_run,
        forbidden_prefixes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_apfs_data_mount_points_and_volume_tmutil_snapshots() {
        let mount_out = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, noatime, nobrowse)
/dev/disk3s2 on /System/Volumes/Preboot (apfs, local, journaled, nobrowse)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect)
/dev/disk5s1 on /Volumes/BackupData (apfs, local, nodev, nosuid, journaled)
com.apple.TimeMachine.2026-12-03-140000.local@/dev/disk3s5 on /private/tmp/broomie-apfs-recovery-Rzu3i/view (apfs, local, read-only)
/dev/disk5s1 on /Volumes/.timemachine/disk5s1/2026-12-03-140000.backup (apfs, local, read-only)
//user@nas/share on /Volumes/NAS (smbfs, nodev, nosuid)
";
        let vols = parse_macos_apfs_mount_points(mount_out);
        assert_eq!(
            vols,
            vec![
                PathBuf::from("/System/Volumes/Data"),
                PathBuf::from("/Volumes/BackupData"),
                PathBuf::from("/"),
            ]
        );

        let tm_out = "\
Snapshots for disk /System/Volumes/Data:
com.apple.TimeMachine.2026-12-03-140000.local
";
        let snaps = parse_tmutil_output_for_volume(tm_out, "/System/Volumes/Data");
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].volume, "/System/Volumes/Data");
        assert_eq!(
            snaps[0].id,
            "apfs:/System/Volumes/Data:com.apple.TimeMachine.2026-12-03-140000.local"
        );
        assert!(snaps[0].created_at.is_some());
        assert!(snaps[0].root_path.as_os_str().is_empty());
    }

    #[test]
    fn apfs_boot_volume_alias_preserves_external_snapshots() {
        let same_name = "com.apple.TimeMachine.2026-12-03-140000.local";
        let root_only = "com.apple.TimeMachine.2026-12-04-140000.local";
        let mut snapshots = parse_tmutil_output(same_name);
        snapshots.extend(parse_tmutil_output(root_only));
        snapshots.extend(parse_tmutil_output_for_volume(
            same_name,
            "/Volumes/Archive",
        ));
        snapshots.extend(parse_tmutil_output_for_volume(
            same_name,
            "/System/Volumes/Data",
        ));

        prefer_apfs_data_snapshots(&mut snapshots);
        assert_eq!(
            snapshots
                .iter()
                .map(|snap| snap.id.as_str())
                .collect::<Vec<_>>(),
            [
                "apfs:com.apple.TimeMachine.2026-12-04-140000.local",
                "apfs:/Volumes/Archive:com.apple.TimeMachine.2026-12-03-140000.local",
                "apfs:/System/Volumes/Data:com.apple.TimeMachine.2026-12-03-140000.local",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn rec09_copy_snapshot_dir_rejects_preexisting_destination_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(src.join("sub"))?;
        fs::create_dir_all(&dst)?;
        fs::create_dir_all(&victim)?;
        fs::write(src.join("sub/pwn.txt"), b"hello")?;
        std::os::unix::fs::symlink(&victim, dst.join("sub"))?;

        let res = copy_snapshot_dir(&src, &dst, ConflictPolicy::Rename);
        assert!(matches!(res, Err(RecoveryError::UnsafeTargetPath { .. })));
        assert!(!victim.join("pwn.txt").exists());
        Ok(())
    }

    #[test]
    fn browse_and_restore_snapshot_missing_paths_return_not_found_instead_of_raw_io()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let missing_root = tmp.path().join("pruned_snapshot");
        let err_root = browse_snapshot_dir(&missing_root, Path::new(""))
            .expect_err("missing snapshot root must fail");
        assert!(
            matches!(err_root, RecoveryError::NotFound(ref msg) if msg.contains("snapshot directory")),
            "expected NotFound for missing snapshot root, got: {err_root:?}"
        );

        let snap_root = tmp.path().join("live_snapshot");
        fs::create_dir_all(&snap_root)?;
        fs::write(snap_root.join("file.txt"), b"hello")?;
        let err_sub = browse_snapshot_dir(&snap_root, Path::new("missing/dir"))
            .expect_err("missing subpath must fail");
        let expected_sub = Path::new("missing").join("dir");
        let expected_sub_str = expected_sub.to_string_lossy();
        assert!(
            matches!(err_sub, RecoveryError::NotFound(ref msg) if msg.contains(expected_sub_str.as_ref())),
            "expected NotFound for missing subpath, got: {err_sub:?}"
        );

        let err_file_as_dir = browse_snapshot_dir(&snap_root, Path::new("file.txt"))
            .expect_err("browsing file as directory must fail");
        assert!(
            matches!(err_file_as_dir, RecoveryError::NotFound(ref msg) if msg.contains("file.txt")),
            "expected NotFound for non-directory subpath, got: {err_file_as_dir:?}"
        );

        let restore_dest = tmp.path().join("restore_dest");
        fs::create_dir_all(&restore_dest)?;
        let restore_missing_root = restore_snapshot_items(
            &missing_root,
            &[PathBuf::from("file.txt")],
            &restore_dest,
            ConflictPolicy::Rename,
            true,
            &[],
        )
        .expect_err("restoring from missing snapshot root must return NotFound");
        assert!(
            matches!(restore_missing_root, RecoveryError::NotFound(_)),
            "expected NotFound for missing restore root, got: {restore_missing_root:?}"
        );

        let restore_missing_sub = restore_snapshot_items(
            &snap_root,
            &[PathBuf::from("missing.txt")],
            &restore_dest,
            ConflictPolicy::Rename,
            true,
            &[],
        )?;
        assert_eq!(restore_missing_sub.failed, 1);
        let item_err = restore_missing_sub.items[0]
            .error
            .as_deref()
            .unwrap_or_default();
        assert!(
            item_err.contains("snapshot directory missing.txt"),
            "expected structured snapshot directory error, got: {item_err}"
        );

        Ok(())
    }

    #[test]
    fn macos_apfs_mounts_handles_crlf_and_trailing_spaces() {
        let mount_out = "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)\r\n\
                         /dev/disk5s1 on /Volumes/Work (SSD) (apfs, local, read-only)   \n";
        let rows: Vec<_> = macos_apfs_mounts(mount_out).collect();
        assert_eq!(
            rows,
            vec![
                ("/dev/disk3s5", "/System/Volumes/Data", false),
                ("/dev/disk5s1", "/Volumes/Work (SSD)", true),
            ]
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn browse_discovered_apfs_snapshot_requires_macos_without_io_not_found() {
        let snap = parse_tmutil_output_for_volume(
            "com.apple.TimeMachine.2026-12-03-140000.local",
            "/System/Volumes/Data",
        )
        .remove(0);
        let err = browse_discovered_snapshot(&snap, Path::new(""))
            .expect_err("APFS browse on non-macOS must fail cleanly");
        assert!(matches!(err, RecoveryError::Platform(_)), "got: {err:?}");
    }

    #[test]
    fn unified_snapshot_history_glob_regex_diff_and_single_file_restore()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let snapper_root = tmp.path().join("snapper/1/snapshot");
        let zfs_root = tmp.path().join("zfs/.zfs/snapshot/daily-2");
        let restore_dir = tmp.path().join("restore");
        fs::create_dir_all(snapper_root.join("src"))?;
        fs::create_dir_all(zfs_root.join("src"))?;
        fs::create_dir_all(&restore_dir)?;

        fs::write(snapper_root.join("src/config.toml"), b"port = 8080\n")?;
        fs::write(snapper_root.join("src/old.rs"), b"fn old() {}\n")?;
        fs::write(zfs_root.join("src/config.toml"), b"port = 9090\n")?;
        fs::write(zfs_root.join("src/new.rs"), b"fn new() {}\n")?;

        let now = Utc::now();
        let snap_a = SnapshotInfo {
            id: "snapper:1".to_string(),
            provider: SnapshotProvider::Snapper,
            name: "Snapper #1".to_string(),
            created_at: Some(now - Duration::hours(6)),
            root_path: snapper_root,
            volume: "/".to_string(),
            description: Some("pre".to_string()),
            is_read_only: true,
        };
        let snap_b = SnapshotInfo {
            id: "zfs:tank@daily-2".to_string(),
            provider: SnapshotProvider::Zfs,
            name: "daily-2".to_string(),
            created_at: Some(now - Duration::hours(1)),
            root_path: zfs_root,
            volume: "tank".to_string(),
            description: None,
            is_read_only: true,
        };

        let cancel = CancellationToken::new();
        let hist_glob = search_snapshot_file_history(
            &[snap_a.clone(), snap_b.clone()],
            &SnapshotHistoryQuery {
                pattern: "*.toml".to_string(),
                is_regex: false,
                ..SnapshotHistoryQuery::default()
            },
            &cancel,
        )?;
        assert_eq!(hist_glob.snapshots_searched, 2);
        assert_eq!(hist_glob.versions.len(), 2);
        assert_eq!(hist_glob.versions[0].snapshot_id, "zfs:tank@daily-2");
        assert_eq!(hist_glob.versions[1].snapshot_id, "snapper:1");
        assert_ne!(
            hist_glob.versions[0].blake3_hex,
            hist_glob.versions[1].blake3_hex
        );

        let hist_regex = search_snapshot_file_history(
            &[snap_a.clone(), snap_b.clone()],
            &SnapshotHistoryQuery {
                pattern: r"^src/.*\.rs$".to_string(),
                is_regex: true,
                provider_filter: Some(SnapshotProvider::Zfs),
                ..SnapshotHistoryQuery::default()
            },
            &cancel,
        )?;
        assert_eq!(hist_regex.snapshots_searched, 1);
        assert_eq!(hist_regex.versions.len(), 1);
        assert_eq!(hist_regex.versions[0].rel_path, PathBuf::from("src/new.rs"));

        let diff = diff_unified_snapshots(&snap_a, &snap_b, 100, 12, &cancel)?;
        assert_eq!(diff.created_count, 1);
        assert_eq!(diff.deleted_count, 1);
        assert_eq!(diff.modified_count, 1);

        let restored = restore_snapshot_file_version(
            &snap_a,
            Path::new("src/config.toml"),
            &restore_dir,
            ConflictPolicy::Rename,
            false,
            &[],
        )?;
        assert_eq!(restored.succeeded, 1);
        assert_eq!(fs::read(restore_dir.join("config.toml"))?, b"port = 8080\n");
        Ok(())
    }
}
