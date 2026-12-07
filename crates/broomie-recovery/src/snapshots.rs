//! Tier 2 Recovery: Read-only CoW snapshot & Volume Shadow Copy discovery, lazy browsing,
//! and safe no-clobber restore.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use broomie_platform::Sha256;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};

use crate::model::{
    ConflictPolicy, RecoveryError, RecoveryExportItemResult, RecoveryExportSummary,
    SnapperChangeKind, SnapperDiffEntry, SnapperDiffReport, SnapperRollbackResult, SnapshotEntry,
    SnapshotInfo, SnapshotProvider,
};
use crate::safety::{
    available_space_bytes, canonicalize_safe_restore_prefix, create_dir_all_nofollow,
    portable_name, validate_relative_subpath, validate_safe_restore_target, write_atomic_noclobber,
};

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

    for line in mount_stdout.lines() {
        let trimmed = line.trim();
        let Some((_, rest)) = trimmed.split_once(" on ") else {
            continue;
        };
        let Some((mount_raw, opts_raw)) = rest.rsplit_once(" (") else {
            continue;
        };
        let opts_lower = opts_raw.trim_end_matches(')').to_ascii_lowercase();
        let first_opt = opts_lower.split(',').next().map(str::trim).unwrap_or("");
        if first_opt != "apfs" {
            continue;
        }
        let mount = mount_raw.trim();
        if mount.is_empty()
            || mount.contains(".timemachine")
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

#[cfg(target_os = "macos")]
fn list_macos_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let mut mount_targets = std::process::Command::new("mount")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_macos_apfs_mount_points(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();

    for fallback in [PathBuf::from("/System/Volumes/Data"), PathBuf::from("/")] {
        if fallback.is_dir() && !mount_targets.contains(&fallback) {
            mount_targets.push(fallback);
        }
    }

    let mut snapshots = Vec::new();
    let mut seen_names = HashSet::new();

    for vol in mount_targets {
        let vol_str = vol.to_string_lossy().into_owned();
        let Ok(output) = std::process::Command::new("tmutil")
            .args(["listlocalsnapshots", &vol_str])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for snap in parse_tmutil_output_for_volume(&stdout, &vol_str) {
            if seen_names.insert((snap.name.clone(), snap.volume.clone())) {
                snapshots.push(snap);
            }
        }
    }

    snapshots.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.name.cmp(&b.name)));
    Ok(snapshots)
}

#[cfg(target_os = "windows")]
fn list_windows_vss_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let output = std::process::Command::new("vssadmin")
        .args(["list", "shadows"])
        .output()?;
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
        if !trimmed.starts_with("com.apple.TimeMachine.") {
            continue;
        }
        let created_at = parse_tmutil_timestamp(trimmed);
        let root_path = resolve_apfs_snapshot_root(trimmed);
        out.push(SnapshotInfo {
            id: if volume == "/" {
                format!("apfs:{trimmed}")
            } else {
                format!("apfs:{volume}:{trimmed}")
            },
            provider: SnapshotProvider::ApfsTimeMachine,
            name: trimmed.to_string(),
            created_at,
            root_path,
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

    if !snapshot_root.exists()
        && let Some(file_name) = snapshot_root.file_name().and_then(|s| s.to_str())
        && file_name.starts_with("com.apple.TimeMachine.")
    {
        let resolved = resolve_apfs_snapshot_root(file_name);
        if resolved.is_dir() {
            return Ok((fs::canonicalize(resolved)?, false));
        }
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
            && canon_target.starts_with(canon_root)
        {
            return Ok(canon_target);
        }
        return Ok(cur);
    }

    let canon_target = fs::canonicalize(&cur)?;
    if !canon_target.starts_with(canon_root) {
        return Err(RecoveryError::PathTraversal(format!(
            "symlink escaped snapshot root: {}",
            safe_rel.display()
        )));
    }
    Ok(canon_target)
}

/// Lazily lists immediate children of `snapshot_root / rel_path` while enforcing strict
/// relative-path traversal rejection and symlink confinement within `snapshot_root`.
pub fn browse_snapshot_dir(
    snapshot_root: &Path,
    rel_path: &Path,
) -> Result<Vec<SnapshotEntry>, RecoveryError> {
    let safe_rel = validate_relative_subpath(rel_path)?;
    let (canon_root, is_vss) = resolve_snapshot_root(snapshot_root)?;
    let canon_target = resolve_snapshot_subpath(&canon_root, is_vss, &safe_rel)?;
    if !canon_target.is_dir() {
        return Err(RecoveryError::NotFound(format!(
            "snapshot directory does not exist: {}",
            canon_target.display()
        )));
    }

    let mut entries = Vec::new();
    let dir_entries = fs::read_dir(&canon_target).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            RecoveryError::PermissionDenied {
                path: canon_target.clone(),
                hint: "Insufficient permissions to browse this snapshot directory. Grant Full Disk Access on macOS or elevated read permissions on Linux/Windows.".to_string(),
            }
        } else {
            RecoveryError::Io(err)
        }
    })?;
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
        let entry_rel = if safe_rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            safe_rel.join(&name)
        };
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
    let (canon_root, is_vss) = resolve_snapshot_root(snapshot_root)?;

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
            &safe_dest,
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

    let canon_src = resolve_snapshot_subpath(canon_root, is_vss, &safe_rel)?;

    let meta = fs::symlink_metadata(&canon_src)?;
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
            let mut src_file = fs::File::open(&canon_src)?;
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
                let mut f = fs::File::open(&path)?;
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
            let mut file = fs::File::open(&path)?;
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
    let output = std::process::Command::new("snapper")
        .args(["-c", valid_cfg, "status", &range_arg])
        .output()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RecoveryError::NotFound(
                    "snapper binary not found in PATH for live snapshot diff".to_string(),
                )
            } else {
                RecoveryError::Io(err)
            }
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

    let output = std::process::Command::new("snapper")
        .args(["-c", valid_cfg, "rollback", &id_str])
        .output()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RecoveryError::NotFound("snapper binary not found in PATH for rollback".to_string())
            } else {
                RecoveryError::Io(err)
            }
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
}
