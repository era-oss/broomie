//! Linux native drive discovery via `/sys/block`, `/proc/self/mountinfo`, and
//! `Different-Volume Destination Guard` using `sysfs` slave/parent traversal + `st_dev`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::drives::{detect_encryption_from_header, detect_partition_scheme, open_source_readonly};
use crate::model::{
    DestinationCheck, DriveEntry, EncryptionStatus, PartitionScheme, RecoveryError,
};

#[derive(Debug, Clone)]
struct MountInfoEntry {
    mount_point: PathBuf,
    fs_type: String,
    source_dev: String,
}

/// Lists block devices and partitions on Linux from `/sys/block` and `/proc/self/mountinfo`.
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    let mounts = read_mountinfo();
    let mut mounts_by_dev: HashMap<String, Vec<MountInfoEntry>> = HashMap::new();
    for m in &mounts {
        mounts_by_dev
            .entry(m.source_dev.clone())
            .or_default()
            .push(m.clone());
    }

    let sys_block = Path::new("/sys/block");
    if !sys_block.is_dir() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir(sys_block) else {
        return Ok(Vec::new());
    };

    for disk_ent in rd.flatten() {
        let disk_name = disk_ent.file_name().to_string_lossy().into_owned();
        if disk_name.starts_with("loop") || disk_name.starts_with("ram") {
            continue;
        }
        let disk_sys = disk_ent.path();
        let disk_dev = PathBuf::from("/dev").join(&disk_name);
        let disk_entry = build_linux_drive_entry(&disk_name, &disk_sys, &disk_dev, &mounts_by_dev);
        entries.push(disk_entry);

        // Also include child partitions inside `/sys/block/<disk>/<part>`.
        if let Ok(sub) = fs::read_dir(&disk_sys) {
            for child in sub.flatten() {
                let part_sys = child.path();
                if !part_sys.join("partition").is_file() {
                    continue;
                }
                let part_name = child.file_name().to_string_lossy().into_owned();
                let part_dev = PathBuf::from("/dev").join(&part_name);
                let part_entry =
                    build_linux_drive_entry(&part_name, &part_sys, &part_dev, &mounts_by_dev);
                entries.push(part_entry);
            }
        }
    }

    entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(entries)
}

fn build_linux_drive_entry(
    id: &str,
    sys_dir: &Path,
    dev_path: &Path,
    mounts_by_dev: &HashMap<String, Vec<MountInfoEntry>>,
) -> DriveEntry {
    let sector_size = read_u32_sys(sys_dir.join("queue/logical_block_size"))
        .or_else(|| {
            sys_dir
                .parent()
                .and_then(|p| read_u32_sys(p.join("queue/logical_block_size")))
        })
        .unwrap_or(512);
    let sectors_512 = read_u64_sys(sys_dir.join("size")).unwrap_or(0);
    let total_bytes = sectors_512.saturating_mul(512);

    let removable = read_u32_sys(sys_dir.join("removable"))
        .or_else(|| {
            sys_dir
                .parent()
                .and_then(|p| read_u32_sys(p.join("removable")))
        })
        .is_some_and(|v| v != 0);

    let is_ssd = read_u32_sys(sys_dir.join("queue/rotational"))
        .or_else(|| {
            sys_dir
                .parent()
                .and_then(|p| read_u32_sys(p.join("queue/rotational")))
        })
        .map(|rot| rot == 0);

    let model = read_trimmed(sys_dir.join("device/model"))
        .or_else(|| read_trimmed(sys_dir.join("device/name")))
        .unwrap_or_else(|| id.to_string());

    let dev_str = dev_path.to_string_lossy().into_owned();
    let canon_dev = fs::canonicalize(dev_path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| dev_str.clone());

    let mut mount_points = Vec::new();
    let mut filesystem = None;
    for key in [&dev_str, &canon_dev] {
        if let Some(ms) = mounts_by_dev.get(key) {
            for m in ms {
                if !mount_points.contains(&m.mount_point) {
                    mount_points.push(m.mount_point.clone());
                }
                if filesystem.is_none() {
                    filesystem = Some(m.fs_type.clone());
                }
            }
        }
    }

    let is_system_volume = mount_points
        .iter()
        .any(|mp| mp == Path::new("/") || mp == Path::new("/boot") || mp == Path::new("/boot/efi"));

    let mut encryption = if sys_dir.join("dm/uuid").is_file()
        && read_trimmed(sys_dir.join("dm/uuid")).is_some_and(|u| u.starts_with("CRYPT-"))
    {
        EncryptionStatus::DmCrypt
    } else {
        EncryptionStatus::Unencrypted
    };

    let mut scheme = PartitionScheme::Unknown;
    if let Ok(file) = open_source_readonly(dev_path) {
        use std::os::unix::fs::FileExt;
        let mut buf = vec![0u8; 8192];
        if let Ok(n) = file.read_at(&mut buf, 0)
            && n > 0
        {
            let slice = &buf[..n];
            let hdr_enc = detect_encryption_from_header(slice);
            if hdr_enc != EncryptionStatus::Unencrypted {
                encryption = hdr_enc;
            }
            scheme = detect_partition_scheme(slice, sector_size);
        }
    }

    DriveEntry {
        id: id.to_string(),
        name: model,
        device_path: dev_path.to_path_buf(),
        mount_points,
        total_bytes,
        sector_size,
        filesystem,
        removable,
        is_ssd,
        is_system_volume,
        encryption,
        scheme,
    }
}

/// Checks whether `dest_dir` is provably on a separate physical disk / filesystem from `source`.
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
    let dest_probe = match deepest_existing_path(dest_dir) {
        Some(p) => p,
        None => {
            return DestinationCheck::Unknown {
                reason: format!(
                    "destination path {} has no existing ancestor",
                    dest_dir.display()
                ),
            };
        }
    };

    if !source.exists() {
        return DestinationCheck::Unknown {
            reason: format!("source path {} does not exist", source.display()),
        };
    }

    let src_is_regular = fs::metadata(source).is_ok_and(|m| m.is_file());

    // For `.img` regular files, first check direct filesystem `st_dev` equality so exporting
    // onto the same directory/filesystem as the image file is flagged immediately.
    if src_is_regular
        && let (Some(src_fs_dev), Some(dst_fs_dev)) =
            (stat_st_dev(source), stat_st_dev(&dest_probe))
        && src_fs_dev == dst_fs_dev
    {
        return DestinationCheck::SameDrive {
            reason: format!(
                "source image and destination share filesystem device ({}:{})",
                nix::sys::stat::major(src_fs_dev),
                nix::sys::stat::minor(src_fs_dev)
            ),
        };
    }

    let src_disks = match resolve_backing_disks(source) {
        Ok(disks) if !disks.is_empty() => disks,
        Ok(_) => {
            return DestinationCheck::Unknown {
                reason: format!(
                    "could not resolve backing physical disk for {}",
                    source.display()
                ),
            };
        }
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let dst_disks = match resolve_backing_disks(&dest_probe) {
        Ok(disks) if !disks.is_empty() => disks,
        Ok(_) => {
            return DestinationCheck::Unknown {
                reason: format!(
                    "could not resolve backing physical disk for {}",
                    dest_probe.display()
                ),
            };
        }
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let overlap: Vec<String> = src_disks.intersection(&dst_disks).cloned().collect();
    if !overlap.is_empty() {
        return DestinationCheck::SameDrive {
            reason: format!("shared physical backing disk(s): {}", overlap.join(", ")),
        };
    }

    DestinationCheck::Separate
}

pub(crate) fn resolve_backing_disks(path: &Path) -> Result<BTreeSet<String>, String> {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::fs::MetadataExt;

    let meta =
        fs::metadata(path).map_err(|e| format!("stat failed for {}: {e}", path.display()))?;
    let dev = if meta.file_type().is_block_device() {
        meta.rdev()
    } else {
        meta.dev()
    };

    let maj = nix::sys::stat::major(dev);
    let min = nix::sys::stat::minor(dev);
    if maj == 0 {
        return Err(format!(
            "anonymous/virtual filesystem device 0:{min} for {} (cannot prove backing disk)",
            path.display()
        ));
    }

    let sys_dev = PathBuf::from(format!("/sys/dev/block/{maj}:{min}"));
    if !sys_dev.exists() {
        return Err(format!("missing sysfs entry {}", sys_dev.display()));
    }

    let canon = fs::canonicalize(&sys_dev)
        .map_err(|e| format!("canonicalize {} failed: {e}", sys_dev.display()))?;
    let mut out = BTreeSet::new();
    let mut visited = HashSet::new();
    collect_root_disks(&canon, &mut visited, &mut out);
    Ok(out)
}

fn collect_root_disks(
    sys_block_node: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut BTreeSet<String>,
) {
    if !visited.insert(sys_block_node.to_path_buf()) {
        return;
    }

    let slaves_dir = sys_block_node.join("slaves");
    if slaves_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&slaves_dir)
    {
        let mut found_slave = false;
        for entry in rd.flatten() {
            if let Ok(target) = fs::canonicalize(entry.path()) {
                found_slave = true;
                collect_root_disks(&target, visited, out);
            }
        }
        if found_slave {
            return;
        }
    }

    // If this is a partition (has `partition` marker file), walk to parent whole-disk node.
    if sys_block_node.join("partition").is_file()
        && let Some(parent) = sys_block_node.parent()
    {
        collect_root_disks(parent, visited, out);
        return;
    }

    if let Some(name) = sys_block_node.file_name().and_then(|s| s.to_str()) {
        out.insert(name.to_string());
    }
}

fn stat_st_dev(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.dev())
}

fn deepest_existing_path(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn read_mountinfo() -> Vec<MountInfoEntry> {
    let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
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
        let Some(src_dev) = right_fields.get(1) else {
            continue;
        };
        let mount_point = PathBuf::from(
            mp_raw
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\134", "\\"),
        );
        out.push(MountInfoEntry {
            mount_point,
            fs_type: (*fs_type).to_string(),
            source_dev: (*src_dev).to_string(),
        });
    }
    out
}

fn read_u32_sys(path: PathBuf) -> Option<u32> {
    read_trimmed(path)?.parse::<u32>().ok()
}

fn read_u64_sys(path: PathBuf) -> Option<u64> {
    read_trimmed(path)?.parse::<u64>().ok()
}

fn read_trimmed(path: PathBuf) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}
