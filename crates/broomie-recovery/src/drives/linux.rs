//! Linux native drive discovery via `/sys/block`, `/proc/self/mountinfo`, and
//! `Different-Volume Destination Guard` using `sysfs` slave/parent traversal + `st_dev`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::drives::{detect_encryption_from_header, detect_partition_scheme, open_source_readonly};
use crate::model::{
    DestinationCheck, DriveEntry, EncryptionStatus, PartitionScheme, RecoveryError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountInfoEntry {
    dev_id: String,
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
        return resolve_anon_backing_disks(path, min);
    }

    let mut out = BTreeSet::new();
    let mut visited = HashSet::new();
    resolve_sysfs_block_dev(maj, min, &mut visited, &mut out)?;
    Ok(out)
}

fn resolve_sysfs_block_dev(
    maj: u64,
    min: u64,
    visited: &mut HashSet<PathBuf>,
    out: &mut BTreeSet<String>,
) -> Result<PathBuf, String> {
    let sys_dev = PathBuf::from(format!("/sys/dev/block/{maj}:{min}"));
    if !sys_dev.exists() {
        return Err(format!("missing sysfs entry {}", sys_dev.display()));
    }

    let canon = fs::canonicalize(&sys_dev)
        .map_err(|e| format!("canonicalize {} failed: {e}", sys_dev.display()))?;
    collect_root_disks(&canon, visited, out);
    Ok(canon)
}

fn resolve_anon_backing_disks(path: &Path, min: u64) -> Result<BTreeSet<String>, String> {
    let mounts = read_mountinfo();
    let canon_path = fs::canonicalize(path)
        .ok()
        .or_else(|| deepest_existing_path(path).and_then(|p| fs::canonicalize(p).ok()));
    let Some(entry) = find_mount_for_anon_dev(&mounts, min, canon_path.as_deref().or(Some(path)))
    else {
        return Err(format!(
            "anonymous/virtual filesystem device 0:{min} for {} (no matching mountinfo entry)",
            path.display()
        ));
    };

    let mut out = BTreeSet::new();
    let mut visited = HashSet::new();
    let mut resolved_sys_nodes: Vec<PathBuf> = Vec::new();
    let mut resolved_maj_min: Vec<(u64, u64)> = Vec::new();

    if let Some(dev_path) = resolve_source_dev_path(&entry.source_dev)
        && let Some((bmaj, bmin)) = stat_block_rdev(&dev_path)
    {
        resolved_maj_min.push((bmaj, bmin));
        if let Ok(canon_node) = resolve_sysfs_block_dev(bmaj, bmin, &mut visited, &mut out) {
            resolved_sys_nodes.push(canon_node);
        }
    }

    if entry.fs_type == "btrfs" {
        collect_btrfs_sysfs_backing_disks(
            Path::new("/sys/fs/btrfs"),
            &resolved_maj_min,
            &resolved_sys_nodes,
            &mut visited,
            &mut out,
        );
    } else if matches!(entry.fs_type.as_str(), "zfs" | "zfs_member") {
        let pool = entry.source_dev.split('/').next().unwrap_or("").trim();
        if !pool.is_empty()
            && let Some(output) = crate::drives::run_smart_command_bounded(
                "zpool",
                &["status", "-P", pool],
                std::time::Duration::from_millis(500),
                256 * 1024,
            )
        {
            for dev_path in parse_zpool_status_dev_paths(&output) {
                if let Some((bmaj, bmin)) = stat_block_rdev(&dev_path) {
                    drop(resolve_sysfs_block_dev(bmaj, bmin, &mut visited, &mut out));
                }
            }
        }
    }

    if out.is_empty() {
        return Err(format!(
            "anonymous/virtual filesystem device 0:{min} for {} (fs={}, source={}; cannot prove backing disk)",
            path.display(),
            entry.fs_type,
            entry.source_dev
        ));
    }

    Ok(out)
}

fn find_mount_for_anon_dev<'a>(
    mounts: &'a [MountInfoEntry],
    min: u64,
    probe_path: Option<&Path>,
) -> Option<&'a MountInfoEntry> {
    let needle = format!("0:{min}");
    if let Some(exact) = mounts.iter().find(|m| m.dev_id == needle) {
        return Some(exact);
    }

    // Nested Btrfs subvolumes get kernel-allocated anonymous `st_dev = 0:<new_min>` that may not
    // have their own row in `/proc/self/mountinfo`; fall back to the deepest enclosing mount
    // only for pooled/multi-subvolume filesystems whose source can be mapped to block devices.
    let path = probe_path?;
    mounts
        .iter()
        .filter(|m| {
            crate::safety::path_starts_with(path, &m.mount_point)
                && (matches!(
                    m.fs_type.as_str(),
                    "btrfs" | "zfs" | "zfs_member" | "bcachefs"
                ) || resolve_source_dev_path(&m.source_dev).is_some())
        })
        .max_by_key(|m| m.mount_point.as_os_str().len())
}

fn resolve_source_dev_path(source_dev: &str) -> Option<PathBuf> {
    let trimmed = source_dev.trim();
    if trimmed.starts_with('/') {
        return Some(PathBuf::from(trimmed));
    }
    if let Some(uuid) = trimmed.strip_prefix("UUID=") {
        return Some(Path::new("/dev/disk/by-uuid").join(uuid));
    }
    if let Some(label) = trimmed.strip_prefix("LABEL=") {
        return Some(Path::new("/dev/disk/by-label").join(label));
    }
    if let Some(puuid) = trimmed.strip_prefix("PARTUUID=") {
        return Some(Path::new("/dev/disk/by-partuuid").join(puuid));
    }
    if let Some(plabel) = trimmed.strip_prefix("PARTLABEL=") {
        return Some(Path::new("/dev/disk/by-partlabel").join(plabel));
    }
    None
}

fn stat_block_rdev(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = fs::metadata(path).ok()?;
    if !meta.file_type().is_block_device() {
        return None;
    }
    let rdev = meta.rdev();
    Some((nix::sys::stat::major(rdev), nix::sys::stat::minor(rdev)))
}

fn collect_btrfs_sysfs_backing_disks(
    btrfs_root: &Path,
    matched_maj_min: &[(u64, u64)],
    matched_sys_nodes: &[PathBuf],
    visited: &mut HashSet<PathBuf>,
    out: &mut BTreeSet<String>,
) {
    if matched_maj_min.is_empty() && matched_sys_nodes.is_empty() {
        return;
    }
    let Ok(fs_dirs) = fs::read_dir(btrfs_root) else {
        return;
    };
    let maj_min_strs: Vec<String> = matched_maj_min
        .iter()
        .map(|(maj, min)| format!("{maj}:{min}"))
        .collect();

    for fs_dir in fs_dirs.flatten() {
        let devices_dir = fs_dir.path().join("devices");
        let Ok(dev_links) = fs::read_dir(&devices_dir) else {
            continue;
        };
        let mut dev_nodes = Vec::new();
        let mut belongs = false;
        for link in dev_links.flatten() {
            let link_path = link.path();
            if let Ok(canon) = fs::canonicalize(&link_path) {
                if matched_sys_nodes.iter().any(|n| n == &canon) {
                    belongs = true;
                }
                if !belongs
                    && let Some(dev_txt) = read_trimmed(canon.join("dev"))
                    && maj_min_strs.iter().any(|mm| mm == &dev_txt)
                {
                    belongs = true;
                }
                dev_nodes.push(canon);
            }
        }
        if belongs {
            for node in dev_nodes {
                collect_root_disks(&node, visited, out);
            }
            break;
        }
    }
}

fn parse_zpool_status_dev_paths(output: &str) -> Vec<PathBuf> {
    let mut in_config = false;
    let mut devs = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("config:") {
            in_config = true;
            continue;
        }
        if !in_config {
            continue;
        }
        if trimmed.starts_with("errors:") {
            break;
        }
        if let Some(tok) = trimmed.split_whitespace().next()
            && tok.starts_with("/dev/")
        {
            devs.push(PathBuf::from(tok));
        }
    }
    devs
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
    parse_mountinfo(&content)
}

fn unescape_mountinfo_token(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn parse_mountinfo(content: &str) -> Vec<MountInfoEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        let Some(dev_id) = left_fields.get(2) else {
            continue;
        };
        let Some(mp_raw) = left_fields.get(4) else {
            continue;
        };
        let Some(fs_type) = right_fields.first() else {
            continue;
        };
        let Some(src_dev) = right_fields.get(1) else {
            continue;
        };
        let mount_point = PathBuf::from(unescape_mountinfo_token(mp_raw));
        out.push(MountInfoEntry {
            dev_id: (*dev_id).to_string(),
            mount_point,
            fs_type: (*fs_type).to_string(),
            source_dev: unescape_mountinfo_token(src_dev),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rec04_mountinfo_captures_dev_id_and_nested_subvol_fallback() {
        let sample = "\
27 1 0:23 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,ssd,subvol=/@
35 27 0:30 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw
41 27 0:42 /@home /home rw,relatime - btrfs /dev/mapper/crypt_data rw,subvol=/@home
55 27 0:51 /ROOT/default /tank/root rw,relatime - zfs rpool/ROOT/default rw
";
        let mounts = parse_mountinfo(sample);
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[0].dev_id, "0:23");
        assert_eq!(mounts[2].source_dev, "/dev/mapper/crypt_data");

        // Exact `0:42` match resolves `/home` mount.
        let m_exact = find_mount_for_anon_dev(&mounts, 42, Some(Path::new("/home/alice")));
        assert_eq!(m_exact.map(|m| m.fs_type.as_str()), Some("btrfs"));
        assert_eq!(
            m_exact.map(|m| m.source_dev.as_str()),
            Some("/dev/mapper/crypt_data")
        );

        // Nested Btrfs subvolume (`0:99`, not in mountinfo) resolves to enclosing `/home` mount.
        let m_nested = find_mount_for_anon_dev(&mounts, 99, Some(Path::new("/home/alice/subvol")));
        assert_eq!(
            m_nested.map(|m| m.mount_point.as_path()),
            Some(Path::new("/home"))
        );

        // Exact `tmpfs` (`0:30`) resolves to tmpfs (no block device).
        let m_tmpfs = find_mount_for_anon_dev(&mounts, 30, Some(Path::new("/dev/shm")));
        assert_eq!(m_tmpfs.map(|m| m.fs_type.as_str()), Some("tmpfs"));
        assert!(
            m_tmpfs
                .and_then(|m| resolve_source_dev_path(&m.source_dev))
                .is_none()
        );

        // ZFS `rpool/ROOT/default` exact match works.
        let m_zfs = find_mount_for_anon_dev(&mounts, 51, Some(Path::new("/tank/root")));
        assert_eq!(m_zfs.map(|m| m.fs_type.as_str()), Some("zfs"));
    }

    #[test]
    fn rec04_zpool_status_parser_extracts_dev_paths() {
        let sample = "\
  pool: rpool
 state: ONLINE
config:

\tNAME                                          STATE     READ WRITE CKSUM
\trpool                                         ONLINE       0     0     0
\t  mirror-0                                    ONLINE       0     0     0
\t    /dev/nvme0n1p3                            ONLINE       0     0     0
\t    /dev/disk/by-id/ata-SAMSUNG-part3         ONLINE       0     0     0

errors: No known data errors
";
        let devs = parse_zpool_status_dev_paths(sample);
        assert_eq!(
            devs,
            vec![
                PathBuf::from("/dev/nvme0n1p3"),
                PathBuf::from("/dev/disk/by-id/ata-SAMSUNG-part3"),
            ]
        );
    }

    #[test]
    fn rec04_btrfs_sysfs_walker_collects_synthetic_raid1_disks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sys_root = tmp.path().join("sys");
        let btrfs_root = sys_root.join("fs/btrfs/11111111-2222-3333-4444-555555555555/devices");
        let nvme_part = sys_root.join("block/nvme0n1/nvme0n1p2");
        let sda_part = sys_root.join("block/sda/sda1");
        fs::create_dir_all(&btrfs_root)?;
        fs::create_dir_all(&nvme_part)?;
        fs::create_dir_all(&sda_part)?;
        fs::write(nvme_part.join("partition"), b"2\n")?;
        fs::write(nvme_part.join("dev"), b"259:2\n")?;
        fs::write(sda_part.join("partition"), b"1\n")?;
        fs::write(sda_part.join("dev"), b"8:1\n")?;
        std::os::unix::fs::symlink(&nvme_part, btrfs_root.join("nvme0n1p2"))?;
        std::os::unix::fs::symlink(&sda_part, btrfs_root.join("sda1"))?;

        let mut visited = HashSet::new();
        let mut out = BTreeSet::new();
        collect_btrfs_sysfs_backing_disks(
            &sys_root.join("fs/btrfs"),
            &[(259, 2)],
            &[],
            &mut visited,
            &mut out,
        );
        assert_eq!(
            out,
            BTreeSet::from(["nvme0n1".to_string(), "sda".to_string()])
        );
        Ok(())
    }
}
