//! Tier 2 Recovery: Read-only CoW snapshot & Volume Shadow Copy discovery, lazy browsing,
//! and safe no-clobber restore.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};

use crate::model::{
    ConflictPolicy, RecoveryError, RecoveryExportItemResult, RecoveryExportSummary, SnapshotEntry,
    SnapshotInfo, SnapshotProvider,
};
use crate::safety::{
    available_space_bytes, portable_name, validate_relative_subpath, validate_safe_restore_target,
    write_atomic_noclobber,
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

#[cfg(target_os = "macos")]
fn list_macos_snapshots() -> Result<Vec<SnapshotInfo>, RecoveryError> {
    let output = std::process::Command::new("tmutil")
        .args(["listlocalsnapshots", "/"])
        .output()?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_tmutil_output(&stdout))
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
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("com.apple.TimeMachine.") {
            continue;
        }
        let created_at = parse_tmutil_timestamp(trimmed);
        let root_path = resolve_apfs_snapshot_root(trimmed);
        out.push(SnapshotInfo {
            id: format!("apfs:{trimmed}"),
            provider: SnapshotProvider::ApfsTimeMachine,
            name: trimmed.to_string(),
            created_at,
            root_path,
            volume: "/".to_string(),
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
        if matches!(conflict_policy, ConflictPolicy::Skip) && planned.exists() {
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

        fs::create_dir_all(safe_dest)?;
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
        fs::create_dir_all(safe_dest)?;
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
    fs::create_dir_all(dest_dir)?;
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
            if matches!(conflict_policy, ConflictPolicy::Skip) && dest_dir.join(&name).exists() {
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
