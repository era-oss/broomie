//! Read-only Btrfs metadata chunk allocation, exclusive-operation status, and Snapper
//! snapshot audit helpers.
//!
//! All live host probes are strictly read-only and require zero `sudo` privileges by reading
//! `/proc/self/mountinfo`, `/sys/fs/btrfs/<uuid>/allocation/*`, `/sys/fs/btrfs/<uuid>/exclusive_operation`,
//! and `/etc/snapper/configs/*`. Privileged subvolume enumeration gracefully degrades when running as
//! an unprivileged user without failing or spamming errors.

use std::collections::{BTreeMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::disk_tree::HiddenSpaceInsight;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Parsed Btrfs mount entry from `/proc/self/mountinfo` (or `/proc/mounts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsMountEntry {
    pub device: String,
    pub mount_point: PathBuf,
    pub subvol: Option<String>,
    pub options: String,
}

impl BtrfsMountEntry {
    /// Returns `true` when mount or superblock options include read-only (`ro`).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.options.split(',').any(|opt| opt.trim() == "ro")
    }
}

/// Byte-level allocation metrics parsed from `btrfs filesystem usage -b <mount>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsUsageMetrics {
    pub device_size_bytes: u64,
    pub allocated_bytes: u64,
    pub unallocated_bytes: u64,
    pub used_bytes: u64,
}

/// Deduplicated primary writable mount point and metadata allocation per mounted Btrfs UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsUuidMount {
    pub uuid: Option<String>,
    pub primary_mount: BtrfsMountEntry,
    pub mount_points: Vec<PathBuf>,
    pub metadata: Option<BtrfsMetadataAllocation>,
}

/// Zero-sudo per-UUID backing block device capacity vs mounted Btrfs device size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsResizeSlack {
    pub uuid: String,
    pub mount_point: PathBuf,
    pub device_names: Vec<String>,
    pub device_count: usize,
    pub block_device_bytes: u64,
    pub fs_device_bytes: Option<u64>,
}

impl BtrfsResizeSlack {
    /// Returns unallocated backing block device slack in bytes (`block_device_bytes - fs_device_bytes`),
    /// or `0` when `fs_device_bytes` is unavailable or already matches the backing device(s).
    #[must_use]
    pub fn slack_bytes(&self) -> u64 {
        self.fs_device_bytes
            .map_or(0, |fs| self.block_device_bytes.saturating_sub(fs))
    }
}

/// Zero-sudo Btrfs chunk allocation metrics read from `/sys/fs/btrfs/<uuid>/allocation/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsMetadataAllocation {
    pub uuid: String,
    pub mount_point: PathBuf,
    pub profile_label: String,
    pub is_dup: bool,
    pub dup_multiplier: u64,
    pub bytes_used: u64,
    pub total_bytes: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub sparse_bytes: u64,
    pub physical_sparse_bytes: u64,
    pub data_bytes_used: Option<u64>,
    pub data_total_bytes: Option<u64>,
    pub exclusive_operation: Option<String>,
}

impl BtrfsMetadataAllocation {
    /// Percentage of allocated logical metadata space currently in use (`0.0..=100.0`).
    #[must_use]
    pub fn usage_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            100.0
        } else {
            (self.bytes_used as f64 / self.total_bytes as f64) * 100.0
        }
    }

    /// Returns `true` when allocated metadata chunks contain significant sparse slack left behind
    /// after large file or snapshot deletions.
    #[must_use]
    pub fn is_bloated(&self) -> bool {
        let pct = self.usage_percent();
        (self.sparse_bytes >= 2 * GIB && pct < 75.0)
            || (self.total_bytes >= 4 * GIB && self.sparse_bytes >= GIB && pct < 70.0)
    }

    /// Returns `true` when `/sys/fs/btrfs/<uuid>/exclusive_operation` reports an active or paused
    /// balance or another exclusive filesystem operation (anything other than `"none"`).
    #[must_use]
    pub fn has_active_exclusive_operation(&self) -> bool {
        self.exclusive_operation
            .as_deref()
            .map(str::trim)
            .is_some_and(|op| !op.is_empty() && !op.eq_ignore_ascii_case("none"))
    }
}

/// Parsed Snapper configuration metadata from `/etc/snapper/configs/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapperConfigSummary {
    pub name: String,
    pub subvolume: PathBuf,
    pub fstype: String,
    pub number_limit: Option<String>,
    pub timeline_create: bool,
}

/// Single snapshot row parsed from `snapper list` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapperSnapshotEntry {
    pub id: u64,
    pub snap_type: String,
    pub date: Option<String>,
    pub user: Option<String>,
    pub cleanup: Option<String>,
    pub description: Option<String>,
}

/// Single subvolume row parsed from `btrfs subvolume list` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsSubvolumeEntry {
    pub id: u64,
    pub generation: u64,
    pub top_level: u64,
    pub path: String,
}

/// Parsed status returned by `btrfs balance status <mount>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BtrfsBalanceStatus {
    Idle,
    Running { detail: String },
    Paused { detail: String },
    PermissionDenied,
    Unknown(String),
}

/// Per-codec breakdown row inside [`BtrfsCompsizeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsCompressionCodecStats {
    pub codec: String,
    pub disk_compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub referenced_bytes: u64,
}

/// Btrfs file/directory compression efficiency report (`compsize` / `BTRFS_IOC_TREE_SEARCH` /
/// `FS_IOC_FIEMAP`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BtrfsCompsizeReport {
    pub target_path: PathBuf,
    pub uncompressed_bytes: u64,
    pub disk_compressed_bytes: u64,
    pub referenced_bytes: u64,
    /// Ratio `disk_compressed_bytes / uncompressed_bytes` (e.g. `0.45` = 45% of original size;
    /// `1.0` when `uncompressed_bytes == 0`).
    pub compression_ratio: f64,
    pub codec_breakdown: Vec<BtrfsCompressionCodecStats>,
    pub source: String,
}

/// Single Btrfs quota group (`qgroup`) accounting entry from `btrfs qgroup show -r --raw` or
/// `BTRFS_IOC_TREE_SEARCH` (`BTRFS_QUOTA_TREE_OBJECTID`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsQgroupEntry {
    pub qgroupid: String,
    pub rfer_bytes: u64,
    pub excl_bytes: u64,
    pub max_rfer_bytes: Option<u64>,
    pub max_excl_bytes: Option<u64>,
    pub subvolume_path: Option<String>,
}

/// Parsed binary `btrfs_file_extent_item` payload from `BTRFS_IOC_TREE_SEARCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsParsedFileExtent {
    pub codec: String,
    pub extent_type: u8,
    pub uncompressed_bytes: u64,
    pub disk_compressed_bytes: u64,
    pub referenced_bytes: u64,
}

/// Combined read-only Btrfs metadata allocation and Snapper/subvolume audit attached to
/// [`crate::VolumeSpaceBreakdown`] and Hidden Space Insights on Linux Btrfs volumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsVolumeAudit {
    pub mounts: Vec<BtrfsMountEntry>,
    pub metadata: Option<BtrfsMetadataAllocation>,
    pub snapper_configs: Vec<SnapperConfigSummary>,
    pub snapper_snapshots: Vec<SnapperSnapshotEntry>,
    pub btrfs_subvolumes: Vec<BtrfsSubvolumeEntry>,
    pub accessible_snapshot_count: Option<usize>,
    pub root_required_for_snapshots: bool,
    pub cli_hints: Vec<String>,
    #[serde(default)]
    pub qgroups: Vec<BtrfsQgroupEntry>,
}

fn unescape_octal_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn extract_subvol_from_options(options: &str) -> Option<String> {
    options
        .split(',')
        .find_map(|seg| seg.strip_prefix("subvol="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(unescape_octal_mount_field)
}

struct AnyMountEntry {
    mount_point: PathBuf,
    fstype: String,
}

fn parse_all_mountinfo_mounts(raw: &str) -> Vec<AnyMountEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((left, right)) = trimmed.split_once(" - ") {
            let left_fields: Vec<&str> = left.split_whitespace().collect();
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            if left_fields.len() < 5 || right_fields.is_empty() {
                continue;
            }
            entries.push(AnyMountEntry {
                mount_point: PathBuf::from(unescape_octal_mount_field(left_fields[4])),
                fstype: right_fields[0].to_string(),
            });
        } else {
            let mut fields = trimmed.split_whitespace();
            let (Some(_dev), Some(mp), Some(fstype)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            entries.push(AnyMountEntry {
                mount_point: PathBuf::from(unescape_octal_mount_field(mp)),
                fstype: fstype.to_string(),
            });
        }
    }
    entries
}

/// Parses `/proc/self/mountinfo` (with fallback support for `/proc/mounts` lines) and returns all
/// mounted `btrfs` entries.
#[must_use]
pub fn parse_mountinfo_btrfs_mounts(raw: &str) -> Vec<BtrfsMountEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some((left, right)) = trimmed.split_once(" - ") {
            let left_fields: Vec<&str> = left.split_whitespace().collect();
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            if left_fields.len() < 5 || right_fields.len() < 2 {
                continue;
            }
            let fstype = right_fields[0];
            if fstype != "btrfs" {
                continue;
            }
            let mount_point = PathBuf::from(unescape_octal_mount_field(left_fields[4]));
            let device = unescape_octal_mount_field(right_fields[1]);
            let vfs_ro = left_fields
                .get(5)
                .is_some_and(|opts| opts.split(',').any(|o| o.trim() == "ro"));
            let super_options = right_fields.get(2).copied().unwrap_or_default();
            let options = if vfs_ro && !super_options.split(',').any(|o| o.trim() == "ro") {
                if super_options.is_empty() {
                    "ro".to_string()
                } else {
                    format!("ro,{super_options}")
                }
            } else {
                super_options.to_string()
            };
            let subvol = extract_subvol_from_options(&options).or_else(|| {
                let root_sub = unescape_octal_mount_field(left_fields[3]);
                (!root_sub.is_empty()).then_some(root_sub)
            });
            entries.push(BtrfsMountEntry {
                device,
                mount_point,
                subvol,
                options,
            });
        } else {
            // Fallback `/proc/mounts` format: `<device> <mount> <fstype> <options> ...`
            let mut fields = trimmed.split_whitespace();
            let (Some(dev), Some(mp), Some(fstype), Some(options)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if fstype != "btrfs" {
                continue;
            }
            let options = options.to_string();
            let subvol = extract_subvol_from_options(&options);
            entries.push(BtrfsMountEntry {
                device: unescape_octal_mount_field(dev),
                mount_point: PathBuf::from(unescape_octal_mount_field(mp)),
                subvol,
                options,
            });
        }
    }
    entries
}

/// Resolves the `/sys/fs/btrfs/<uuid>` directory name matching `device` (or its canonicalized block
/// device path, e.g. `/dev/mapper/root` -> `/dev/dm-0`).
#[must_use]
pub fn resolve_btrfs_sysfs_uuid_in(
    sys_fs_btrfs: &Path,
    device: &str,
    canonical_device: Option<&Path>,
) -> Option<String> {
    let Ok(entries) = std::fs::read_dir(sys_fs_btrfs) else {
        return None;
    };

    let mut uuid_dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name == "features" {
                return None;
            }
            let path = entry.path();
            if !path.is_dir()
                || (!path.join("allocation").join("metadata").is_dir()
                    && !path.join("devices").is_dir())
            {
                return None;
            }
            Some((name, path))
        })
        .collect();
    uuid_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    if uuid_dirs.is_empty() {
        return None;
    }

    if let Some(uuid_from_dev) = device.strip_prefix("UUID=")
        && let Some((uuid, _)) = uuid_dirs
            .iter()
            .find(|(u, _)| u.eq_ignore_ascii_case(uuid_from_dev.trim()))
    {
        return Some(uuid.clone());
    }

    let canon_name = canonical_device
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str());
    let raw_name = Path::new(device).file_name().and_then(|s| s.to_str());

    for (uuid, dir) in &uuid_dirs {
        let dev_dir = dir.join("devices");
        if let Some(cn) = canon_name
            && std::fs::symlink_metadata(dev_dir.join(cn)).is_ok()
        {
            return Some(uuid.clone());
        }
        if let Some(rn) = raw_name
            && std::fs::symlink_metadata(dev_dir.join(rn)).is_ok()
        {
            return Some(uuid.clone());
        }
    }

    if uuid_dirs.len() == 1 {
        return Some(uuid_dirs[0].0.clone());
    }

    None
}

fn read_u64_sysfs(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn detect_metadata_profile(
    meta_dir: &Path,
    total_bytes: u64,
    disk_total: Option<u64>,
) -> (String, bool, u64) {
    const PROFILES: &[(&str, &str, bool, u64)] = &[
        ("dup", "DUP", true, 2),
        ("raid1c4", "RAID1C4", true, 4),
        ("raid1c3", "RAID1C3", true, 3),
        ("raid10", "RAID10", true, 2),
        ("raid1", "RAID1", true, 2),
        ("raid5", "RAID5", false, 1),
        ("raid6", "RAID6", false, 1),
        ("raid0", "RAID0", false, 1),
        ("single", "single", false, 1),
    ];

    for (subdir, label, is_mirrored, mult) in PROFILES {
        if meta_dir.join(subdir).is_dir() {
            return ((*label).to_string(), *is_mirrored, *mult);
        }
    }

    if total_bytes > 0
        && let Some(dt) = disk_total
    {
        let ratio = dt / total_bytes;
        if ratio >= 2 {
            return ("DUP".to_string(), true, ratio);
        }
    }

    ("single".to_string(), false, 1)
}

/// Reads world-readable Btrfs chunk allocation metrics from `<uuid_dir>/allocation/metadata/`.
#[must_use]
pub fn read_btrfs_metadata_allocation_at(
    uuid_dir: &Path,
    mount_point: &Path,
    uuid: &str,
) -> Option<BtrfsMetadataAllocation> {
    let meta_dir = uuid_dir.join("allocation").join("metadata");
    let bytes_used = read_u64_sysfs(&meta_dir.join("bytes_used"))?;
    let total_bytes = read_u64_sysfs(&meta_dir.join("total_bytes"))?;

    let disk_total_opt = read_u64_sysfs(&meta_dir.join("disk_total"));
    let disk_used_opt = read_u64_sysfs(&meta_dir.join("disk_used"));
    let (profile_label, is_dup, dup_multiplier) =
        detect_metadata_profile(&meta_dir, total_bytes, disk_total_opt);

    let disk_total = disk_total_opt.unwrap_or_else(|| total_bytes.saturating_mul(dup_multiplier));
    let disk_used = disk_used_opt.unwrap_or_else(|| bytes_used.saturating_mul(dup_multiplier));
    let sparse_bytes = total_bytes.saturating_sub(bytes_used);
    let physical_sparse_bytes = disk_total.saturating_sub(disk_used);

    let data_dir = uuid_dir.join("allocation").join("data");
    let data_bytes_used = read_u64_sysfs(&data_dir.join("bytes_used"));
    let data_total_bytes = read_u64_sysfs(&data_dir.join("total_bytes"));

    let exclusive_operation = std::fs::read_to_string(uuid_dir.join("exclusive_operation"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Some(BtrfsMetadataAllocation {
        uuid: uuid.to_string(),
        mount_point: mount_point.to_path_buf(),
        profile_label,
        is_dup,
        dup_multiplier,
        bytes_used,
        total_bytes,
        disk_used,
        disk_total,
        sparse_bytes,
        physical_sparse_bytes,
        data_bytes_used,
        data_total_bytes,
        exclusive_operation,
    })
}

fn unquote_snapper_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses a single Snapper config file (e.g. `/etc/snapper/configs/root`).
#[must_use]
pub fn parse_snapper_config(name: &str, content: &str) -> Option<SnapperConfigSummary> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return None;
    }
    let mut subvolume: Option<String> = None;
    let mut fstype = String::new();
    let mut number_limit = None;
    let mut timeline_create = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = unquote_snapper_value(val);
        match key {
            "SUBVOLUME" if !val.is_empty() => subvolume = Some(val),
            "FSTYPE" => fstype = val,
            "NUMBER_LIMIT" if !val.is_empty() => number_limit = Some(val),
            "TIMELINE_CREATE" => timeline_create = val.eq_ignore_ascii_case("yes"),
            _ => {}
        }
    }

    let subvolume = PathBuf::from(subvolume?);
    Some(SnapperConfigSummary {
        name: clean_name.to_string(),
        subvolume,
        fstype,
        number_limit,
        timeline_create,
    })
}

/// Reads all valid Snapper config files inside `configs_dir` (e.g. `/etc/snapper/configs`).
#[must_use]
pub fn read_snapper_configs_in(configs_dir: &Path) -> Vec<SnapperConfigSummary> {
    let Ok(entries) = std::fs::read_dir(configs_dir) else {
        return Vec::new();
    };
    let mut configs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.')
            || name.ends_with(".pacnew")
            || name.ends_with(".pacsave")
            || name.contains(".dpkg-")
        {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(&path)
            && let Some(cfg) = parse_snapper_config(&name, &content)
        {
            configs.push(cfg);
        }
    }
    configs.sort_by(|a, b| a.name.cmp(&b.name));
    configs
}

/// Parses `snapper list` tabular stdout into [`SnapperSnapshotEntry`] records.
#[must_use]
pub fn parse_snapper_list_output(output: &str) -> Vec<SnapperSnapshotEntry> {
    let mut snapshots = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || !line.contains('|')
        {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 2 {
            continue;
        }
        let id_token = cols[0].trim_end_matches(['*', '+', '-']).trim();
        let Ok(id) = id_token.parse::<u64>() else {
            continue;
        };
        if id == 0 {
            // Snapshot #0 represents the live current subvolume in Snapper.
            continue;
        }
        let snap_type = cols[1].to_string();
        let opt_col = |idx: usize| -> Option<String> {
            cols.get(idx)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        // Standard `snapper list`: `# | Type | Pre # | Date | User | Used Space | Cleanup | Description | Userdata`
        // or without Used Space: `# | Type | Pre # | Date | User | Cleanup | Description | Userdata`
        let date = opt_col(3);
        let user = opt_col(4);
        let (cleanup, description) = if cols.len() >= 9 {
            (opt_col(6), opt_col(7))
        } else {
            (opt_col(5), opt_col(6))
        };
        snapshots.push(SnapperSnapshotEntry {
            id,
            snap_type,
            date,
            user,
            cleanup,
            description,
        });
    }
    snapshots
}

/// Parses `btrfs subvolume list <mount>` output into [`BtrfsSubvolumeEntry`] records.
#[must_use]
pub fn parse_btrfs_subvolume_list_output(output: &str) -> Vec<BtrfsSubvolumeEntry> {
    let mut subvols = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if !line.starts_with("ID ") {
            continue;
        }
        let Some((left, path_part)) = line.split_once(" path ") else {
            continue;
        };
        let tokens: Vec<&str> = left.split_whitespace().collect();
        // Expected: `ID <id> gen <gen> [cgen <cgen>] ... top level <tl>`
        let id = tokens
            .windows(2)
            .find(|w| w[0] == "ID")
            .and_then(|w| w[1].parse::<u64>().ok());
        let generation = tokens
            .windows(2)
            .find(|w| w[0] == "gen")
            .and_then(|w| w[1].parse::<u64>().ok())
            .unwrap_or(0);
        let top_level = tokens
            .windows(3)
            .find(|w| w[0] == "top" && w[1] == "level")
            .and_then(|w| w[2].parse::<u64>().ok())
            .unwrap_or(5);
        let path = path_part.trim();
        if let Some(id) = id
            && !path.is_empty()
        {
            subvols.push(BtrfsSubvolumeEntry {
                id,
                generation,
                top_level,
                path: path.to_string(),
            });
        }
    }
    subvols
}

/// Parses `btrfs balance status <mount>` output and exit status.
#[must_use]
pub fn parse_btrfs_balance_status(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> BtrfsBalanceStatus {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();

    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        return BtrfsBalanceStatus::PermissionDenied;
    }
    if lower.contains("no balance found") {
        return BtrfsBalanceStatus::Idle;
    }
    if lower.contains("is paused") {
        return BtrfsBalanceStatus::Paused {
            detail: combined.trim().to_string(),
        };
    }
    if lower.contains("is running") {
        return BtrfsBalanceStatus::Running {
            detail: combined.trim().to_string(),
        };
    }

    match exit_code {
        Some(0) => BtrfsBalanceStatus::Idle,
        Some(1) if lower.contains("balance") => BtrfsBalanceStatus::Running {
            detail: combined.trim().to_string(),
        },
        _ => BtrfsBalanceStatus::Unknown(combined.trim().to_string()),
    }
}

fn count_snapshots_dir_entries(snap_dir: &Path) -> Result<Option<usize>, ErrorKind> {
    match std::fs::read_dir(snap_dir) {
        Ok(entries) => {
            let count = entries
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                })
                .count();
            Ok(Some(count))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.kind()),
    }
}

fn build_snapshot_cli_hints(configs: &[SnapperConfigSummary], mount_point: &Path) -> Vec<String> {
    let mut hints = Vec::new();
    if configs.is_empty() {
        hints.push("sudo snapper -c root list".to_string());
    } else {
        for cfg in configs.iter().take(3) {
            hints.push(format!("sudo snapper -c {} list", cfg.name));
        }
    }
    let mp = mount_point.display();
    hints.push(format!("sudo btrfs subvolume list {mp}"));
    hints.push(format!("sudo btrfs filesystem usage -h {mp}"));
    hints
}

fn select_target_btrfs_mount<'a>(
    mounts: &'a [BtrfsMountEntry],
    all_mounts: &[AnyMountEntry],
    mount_filter: Option<&Path>,
) -> Option<&'a BtrfsMountEntry> {
    if let Some(target) = mount_filter {
        // First find the deepest mount across ALL filesystems covering `target` so nested
        // non-Btrfs mounts (e.g. `/tmp` tmpfs or `/boot` vfat) never inherit parent `/` Btrfs.
        let mut deepest_any: Option<(&AnyMountEntry, usize)> = None;
        for entry in all_mounts {
            if target == entry.mount_point || target.starts_with(&entry.mount_point) {
                let score = entry.mount_point.as_os_str().len();
                if deepest_any.is_none_or(|(_, best)| score > best) {
                    deepest_any = Some((entry, score));
                }
            }
        }
        if let Some((winning, _)) = deepest_any {
            if winning.fstype != "btrfs" {
                return None;
            }
            if let Some(exact) = mounts.iter().find(|m| m.mount_point == winning.mount_point) {
                return Some(exact);
            }
        }

        let mut best: Option<(&BtrfsMountEntry, usize)> = None;
        for entry in mounts {
            if target == entry.mount_point || target.starts_with(&entry.mount_point) {
                let score = entry.mount_point.as_os_str().len();
                if best.is_none_or(|(_, best_score)| score > best_score) {
                    best = Some((entry, score));
                }
            }
        }
        return best.map(|(matched, _)| matched);
    }

    mounts
        .iter()
        .find(|m| m.mount_point == Path::new("/"))
        .or_else(|| mounts.first())
}

/// Deterministic, fixture-friendly Btrfs & Snapper volume audit builder.
///
/// Used by both live Linux inspection and cross-platform unit tests.
#[must_use]
pub fn probe_btrfs_volume_audit_from_roots(
    mountinfo_raw: &str,
    sys_fs_btrfs: &Path,
    snapper_configs_dir: &Path,
    extra_snapshot_dirs: &[PathBuf],
    mount_filter: Option<&Path>,
    canonical_resolver: &dyn Fn(&Path) -> Option<PathBuf>,
) -> Option<BtrfsVolumeAudit> {
    let mounts = parse_mountinfo_btrfs_mounts(mountinfo_raw);
    if mounts.is_empty() {
        return None;
    }
    let all_mounts = parse_all_mountinfo_mounts(mountinfo_raw);

    let primary = select_target_btrfs_mount(&mounts, &all_mounts, mount_filter)?;
    let canonical_dev = canonical_resolver(Path::new(&primary.device));
    let metadata =
        resolve_btrfs_sysfs_uuid_in(sys_fs_btrfs, &primary.device, canonical_dev.as_deref())
            .and_then(|uuid| {
                read_btrfs_metadata_allocation_at(
                    &sys_fs_btrfs.join(&uuid),
                    &primary.mount_point,
                    &uuid,
                )
            });

    let snapper_configs = read_snapper_configs_in(snapper_configs_dir);

    let mut snapshot_dirs_to_check: Vec<PathBuf> = Vec::new();
    let mut seen_snap_dirs = HashSet::new();
    for cfg in &snapper_configs {
        let dir = cfg.subvolume.join(".snapshots");
        if seen_snap_dirs.insert(dir.clone()) {
            snapshot_dirs_to_check.push(dir);
        }
    }
    let primary_snap = primary.mount_point.join(".snapshots");
    if seen_snap_dirs.insert(primary_snap.clone()) {
        snapshot_dirs_to_check.push(primary_snap);
    }
    for extra in extra_snapshot_dirs {
        if seen_snap_dirs.insert(extra.clone()) {
            snapshot_dirs_to_check.push(extra.clone());
        }
    }

    let mut total_accessible: Option<usize> = None;
    let mut root_required_for_snapshots = false;

    for snap_dir in &snapshot_dirs_to_check {
        match count_snapshots_dir_entries(snap_dir) {
            Ok(Some(count)) => {
                total_accessible = Some(total_accessible.unwrap_or(0).saturating_add(count));
            }
            Ok(None) => {}
            Err(ErrorKind::PermissionDenied) => {
                root_required_for_snapshots = true;
            }
            Err(_) => {}
        }
    }

    let cli_hints = build_snapshot_cli_hints(&snapper_configs, &primary.mount_point);

    Some(BtrfsVolumeAudit {
        mounts,
        metadata,
        snapper_configs,
        snapper_snapshots: Vec::new(),
        btrfs_subvolumes: Vec::new(),
        accessible_snapshot_count: total_accessible,
        root_required_for_snapshots,
        cli_hints,
        qgroups: Vec::new(),
    })
}

fn parse_leading_u64(raw: &str) -> Option<u64> {
    let token = raw.split_whitespace().next()?;
    let digits = token.trim_end_matches(['B', 'b']);
    digits.parse::<u64>().ok()
}

/// Parses byte counts from the `Overall:` section of `btrfs filesystem usage -b <mount>`.
#[must_use]
pub fn parse_btrfs_usage_bytes(output: &str) -> Option<BtrfsUsageMetrics> {
    let mut in_overall = false;
    let mut device_size_bytes = None;
    let mut allocated_bytes = None;
    let mut unallocated_bytes = None;
    let mut used_bytes = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if in_overall && device_size_bytes.is_some() {
                break;
            }
            continue;
        }
        if trimmed == "Overall:" {
            in_overall = true;
            continue;
        }
        if !in_overall {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            break;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let parsed = parse_leading_u64(val);
            match key.trim() {
                "Device size" => device_size_bytes = parsed,
                "Device allocated" => allocated_bytes = parsed,
                "Device unallocated" => unallocated_bytes = parsed,
                "Used" => used_bytes = parsed,
                _ => {}
            }
        }
    }

    let device_size_bytes = device_size_bytes?;
    let allocated_bytes = allocated_bytes?;
    let used_bytes = used_bytes?;
    let unallocated_bytes =
        unallocated_bytes.unwrap_or_else(|| device_size_bytes.saturating_sub(allocated_bytes));

    Some(BtrfsUsageMetrics {
        device_size_bytes,
        allocated_bytes,
        unallocated_bytes,
        used_bytes,
    })
}

fn btrfs_mount_sort_key(path: &Path) -> (usize, usize, String) {
    let root_rank = usize::from(path != Path::new("/"));
    (
        root_rank,
        path.as_os_str().len(),
        path.to_string_lossy().into_owned(),
    )
}

/// Deduplicates writable Btrfs mounts from `mountinfo_raw` by resolved `/sys/fs/btrfs/<uuid>`,
/// choosing `/` first or else the shortest mount path per UUID.
#[must_use]
pub fn collect_writable_btrfs_uuid_mounts_from_roots(
    mountinfo_raw: &str,
    sys_fs_btrfs: &Path,
    canonical_resolver: &dyn Fn(&Path) -> Option<PathBuf>,
) -> Vec<BtrfsUuidMount> {
    let writable_mounts: Vec<BtrfsMountEntry> = parse_mountinfo_btrfs_mounts(mountinfo_raw)
        .into_iter()
        .filter(|m| !m.is_read_only())
        .collect();
    if writable_mounts.is_empty() {
        return Vec::new();
    }

    let mut groups: BTreeMap<String, (Option<String>, Vec<BtrfsMountEntry>)> = BTreeMap::new();
    for mount in writable_mounts {
        let canonical_dev = canonical_resolver(Path::new(&mount.device));
        let uuid =
            resolve_btrfs_sysfs_uuid_in(sys_fs_btrfs, &mount.device, canonical_dev.as_deref());
        let key = match &uuid {
            Some(u) => format!("uuid:{u}"),
            None => canonical_dev
                .as_ref()
                .map(|p| format!("dev:{}", p.to_string_lossy()))
                .unwrap_or_else(|| format!("dev:{}", mount.device)),
        };
        groups
            .entry(key)
            .or_insert_with(|| (uuid.clone(), Vec::new()))
            .1
            .push(mount);
    }

    let mut results = Vec::with_capacity(groups.len());
    for (_, (uuid, mut group_mounts)) in groups {
        group_mounts.sort_by(|a, b| {
            btrfs_mount_sort_key(&a.mount_point).cmp(&btrfs_mount_sort_key(&b.mount_point))
        });
        let primary_mount = group_mounts[0].clone();
        let mut seen_mps = HashSet::new();
        let mut mount_points = Vec::with_capacity(group_mounts.len());
        for m in group_mounts {
            if seen_mps.insert(m.mount_point.clone()) {
                mount_points.push(m.mount_point);
            }
        }
        let metadata = uuid.as_deref().and_then(|u| {
            let uuid_dir = sys_fs_btrfs.join(u);
            if uuid_dir.join("allocation").join("metadata").is_dir() {
                read_btrfs_metadata_allocation_at(&uuid_dir, &primary_mount.mount_point, u)
            } else {
                None
            }
        });
        results.push(BtrfsUuidMount {
            uuid,
            primary_mount,
            mount_points,
            metadata,
        });
    }

    results.sort_by(|a, b| {
        btrfs_mount_sort_key(&a.primary_mount.mount_point)
            .cmp(&btrfs_mount_sort_key(&b.primary_mount.mount_point))
    });
    results
}

/// Enumerates `/sys/fs/btrfs/<uuid>/devices/*` and reads `/sys/class/block/<dev>/size * 512` to
/// compute physical block-device capacity vs mounted Btrfs device size.
#[must_use]
pub fn probe_btrfs_resize_slack_from_roots(
    sys_fs_btrfs: &Path,
    sys_class_block: &Path,
    uuid: &str,
    mount_point: &Path,
    fs_device_bytes: Option<u64>,
) -> Option<BtrfsResizeSlack> {
    let devices_dir = sys_fs_btrfs.join(uuid).join("devices");
    let entries = std::fs::read_dir(&devices_dir).ok()?;

    let mut device_names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.is_empty() {
            continue;
        }
        device_names.push(name);
    }
    device_names.sort();
    device_names.dedup();
    if device_names.is_empty() {
        return None;
    }

    let mut block_device_bytes = 0_u64;
    for dev in &device_names {
        let sectors = read_u64_sysfs(&sys_class_block.join(dev).join("size"))
            .or_else(|| read_u64_sysfs(&devices_dir.join(dev).join("size")))?;
        block_device_bytes = block_device_bytes.saturating_add(sectors.saturating_mul(512));
    }
    if block_device_bytes == 0 {
        return None;
    }

    Some(BtrfsResizeSlack {
        uuid: uuid.to_string(),
        mount_point: mount_point.to_path_buf(),
        device_count: device_names.len(),
        device_names,
        block_device_bytes,
        fs_device_bytes,
    })
}

/// Formats a byte value in binary GiB/MiB units cleanly for Btrfs diagnostics.
#[must_use]
pub fn format_btrfs_binary_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Converts a [`BtrfsVolumeAudit`] into zero-sudo [`HiddenSpaceInsight`] entries when significant
/// sparse metadata chunk bloat is present.
#[must_use]
pub fn collect_btrfs_hidden_space_insights_from_audit(
    audit: &BtrfsVolumeAudit,
) -> Vec<HiddenSpaceInsight> {
    let Some(meta) = &audit.metadata else {
        return Vec::new();
    };
    if !meta.is_bloated() {
        return Vec::new();
    }
    let size_bytes = if meta.is_dup {
        meta.physical_sparse_bytes
    } else {
        meta.sparse_bytes
    };
    if size_bytes == 0 {
        return Vec::new();
    }

    let label = if meta.is_dup {
        format!("Btrfs Metadata Chunk Bloat ({})", meta.profile_label)
    } else {
        "Btrfs Metadata Chunk Bloat".to_string()
    };

    let dup_note = if meta.is_dup {
        format!(
            "; {} {} physical footprint ({} sparse physical)",
            meta.profile_label,
            format_btrfs_binary_bytes(meta.disk_total),
            format_btrfs_binary_bytes(meta.physical_sparse_bytes),
        )
    } else {
        String::new()
    };

    let snapper_note = if !audit.snapper_configs.is_empty() {
        let cfg_names: Vec<&str> = audit
            .snapper_configs
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        if audit.root_required_for_snapshots {
            format!(
                " Snapper configs [{}] detected (run `sudo snapper -c {} list` to inspect snapshots).",
                cfg_names.join(", "),
                cfg_names[0]
            )
        } else if let Some(cnt) = audit.accessible_snapshot_count {
            format!(
                " Snapper configs [{}]: {cnt} snapshot(s).",
                cfg_names.join(", ")
            )
        } else {
            format!(" Snapper configs [{}].", cfg_names.join(", "))
        }
    } else {
        String::new()
    };

    let hint = format!(
        "{} used / {} allocated ({:.1}%){dup_note}. Reclaim sparse metadata chunks in Optimize (`btrfs balance start -musage=50 {}`).{snapper_note}",
        format_btrfs_binary_bytes(meta.bytes_used),
        format_btrfs_binary_bytes(meta.total_bytes),
        meta.usage_percent(),
        meta.mount_point.display(),
    );

    vec![HiddenSpaceInsight {
        id: "btrfs_metadata_bloat".to_string(),
        label,
        path: meta.mount_point.clone(),
        size_bytes,
        hint,
    }]
}

#[cfg(target_os = "linux")]
fn effective_uid_is_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: `Uid:\treal\teffective\tsaved\tfs`
            if let Some(eff) = rest.split_whitespace().nth(1) {
                return eff == "0";
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn run_bounded_linux_probe(program: &str, args: &[&str]) -> Option<(Option<i32>, String, String)> {
    let out = broomie_platform::run_command_bounded(
        program,
        args,
        &[("LC_ALL", "C")],
        std::time::Duration::from_secs(3),
        512 * 1024,
    )
    .ok()?;
    Some((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Probes Btrfs metadata chunk allocation and Snapper snapshot configuration on Linux without
/// requiring `sudo`. Returns `None` on non-Linux hosts or non-Btrfs mounts.
#[must_use]
pub fn probe_btrfs_volume_audit(mount_filter: Option<&Path>) -> Option<BtrfsVolumeAudit> {
    #[cfg(target_os = "linux")]
    {
        let mountinfo_raw = std::fs::read_to_string("/proc/self/mountinfo")
            .or_else(|_| std::fs::read_to_string("/proc/mounts"))
            .ok()?;

        let mut audit = probe_btrfs_volume_audit_from_roots(
            &mountinfo_raw,
            Path::new("/sys/fs/btrfs"),
            Path::new("/etc/snapper/configs"),
            &[PathBuf::from("/.snapshots")],
            mount_filter,
            &|dev| std::fs::canonicalize(dev).ok(),
        )?;

        if effective_uid_is_root() {
            if let Some(target_mount) = audit
                .metadata
                .as_ref()
                .map(|m| m.mount_point.as_path())
                .or_else(|| audit.mounts.first().map(|m| m.mount_point.as_path()))
            {
                if let Some(mp_str) = target_mount.to_str()
                    && let Some((Some(0), stdout, _)) =
                        run_bounded_linux_probe("btrfs", &["subvolume", "list", "--", mp_str])
                {
                    audit.btrfs_subvolumes = parse_btrfs_subvolume_list_output(&stdout);
                }
                audit.qgroups = probe_btrfs_qgroups(target_mount);
            }

            if !audit.snapper_configs.is_empty()
                && broomie_platform::find_executable_in_enriched_path("snapper").is_some()
            {
                let mut all_snaps = Vec::new();
                for cfg in audit.snapper_configs.iter().take(4) {
                    if let Some((Some(0), stdout, _)) =
                        run_bounded_linux_probe("snapper", &["--no-dbus", "-c", &cfg.name, "list"])
                    {
                        all_snaps.extend(parse_snapper_list_output(&stdout));
                    }
                }
                if !all_snaps.is_empty() {
                    audit.accessible_snapshot_count = Some(all_snaps.len());
                    audit.snapper_snapshots = all_snaps;
                }
            }
            audit.root_required_for_snapshots = false;
        } else if !audit.snapper_configs.is_empty() && audit.accessible_snapshot_count.is_none() {
            audit.root_required_for_snapshots = true;
        }

        Some(audit)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount_filter;
        None
    }
}

/// Decodes a kernel `btrfs_file_extent_item.compression` code into a canonical codec label.
#[must_use]
pub fn decode_btrfs_compression_codec(code: u8) -> &'static str {
    match code {
        0 => "none",
        1 => "zlib",
        2 => "lzo",
        3 => "zstd",
        _ => "unknown",
    }
}

/// Formats a packed 64-bit Btrfs `qgroupid` (`(level << 48) | subvol_id`) as `"<level>/<id>"`.
#[must_use]
pub fn format_btrfs_qgroupid(qgroupid: u64) -> String {
    let level = qgroupid >> 48;
    let id = qgroupid & ((1u64 << 48) - 1);
    format!("{level}/{id}")
}

/// Parses a binary `btrfs_file_extent_item` payload returned by `BTRFS_IOC_TREE_SEARCH`,
/// also returning the physical `disk_bytenr` (`Some(bytenr)`) for non-inline, non-hole extents
/// so callers can deduplicate shared/reflinked extents.
#[must_use]
fn parse_btrfs_file_extent_with_bytenr(
    bytes: &[u8],
) -> Option<(Option<u64>, BtrfsParsedFileExtent)> {
    if bytes.len() < 21 {
        return None;
    }
    let ram_bytes = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let compression = bytes[16];
    let extent_type = bytes[20];
    let codec = decode_btrfs_compression_codec(compression).to_string();

    if extent_type == 0 {
        // Inline extent: data starts at byte 21.
        let disk_len = (bytes.len() - 21) as u64;
        return Some((
            None,
            BtrfsParsedFileExtent {
                codec,
                extent_type,
                uncompressed_bytes: ram_bytes,
                disk_compressed_bytes: disk_len,
                referenced_bytes: ram_bytes,
            },
        ));
    }

    if bytes.len() < 53 {
        return None;
    }
    let disk_bytenr = u64::from_le_bytes(bytes[21..29].try_into().ok()?);
    let disk_num_bytes = u64::from_le_bytes(bytes[29..37].try_into().ok()?);
    let num_bytes = u64::from_le_bytes(bytes[45..53].try_into().ok()?);

    if disk_bytenr == 0 {
        // Sparse hole extent consumes zero physical bytes on disk.
        return Some((
            None,
            BtrfsParsedFileExtent {
                codec,
                extent_type,
                uncompressed_bytes: num_bytes,
                disk_compressed_bytes: 0,
                referenced_bytes: 0,
            },
        ));
    }

    if compression == 0 {
        // Uncompressed regular/prealloc extent: physical and logical contribution per extent
        // slice is `num_bytes` (preserving 1.0 ratio even on partially-overwritten extents).
        return Some((
            Some(disk_bytenr),
            BtrfsParsedFileExtent {
                codec,
                extent_type,
                uncompressed_bytes: num_bytes,
                disk_compressed_bytes: num_bytes,
                referenced_bytes: num_bytes,
            },
        ));
    }

    Some((
        Some(disk_bytenr),
        BtrfsParsedFileExtent {
            codec,
            extent_type,
            uncompressed_bytes: ram_bytes,
            disk_compressed_bytes: disk_num_bytes,
            referenced_bytes: num_bytes,
        },
    ))
}

/// Parses a binary `btrfs_file_extent_item` payload returned by `BTRFS_IOC_TREE_SEARCH`.
#[must_use]
pub fn parse_btrfs_file_extent_item(bytes: &[u8]) -> Option<BtrfsParsedFileExtent> {
    parse_btrfs_file_extent_with_bytenr(bytes).map(|(_, parsed)| parsed)
}

#[cfg(test)]
fn aggregate_btrfs_file_extents<'a, I>(
    target_path: &Path,
    items: I,
    source: &str,
) -> BtrfsCompsizeReport
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut by_codec: BTreeMap<String, BtrfsCompressionCodecStats> = BTreeMap::new();
    let mut seen_bytenr: HashSet<u64> = HashSet::new();
    let mut total_uncompressed = 0u64;
    let mut total_disk = 0u64;
    let mut total_referenced = 0u64;

    for raw in items {
        let Some((bytenr_opt, parsed)) = parse_btrfs_file_extent_with_bytenr(raw) else {
            continue;
        };
        let count_physical = bytenr_opt.is_none_or(|b| seen_bytenr.insert(b));
        total_referenced = total_referenced.saturating_add(parsed.referenced_bytes);
        let entry = by_codec
            .entry(parsed.codec.clone())
            .or_insert(BtrfsCompressionCodecStats {
                codec: parsed.codec,
                disk_compressed_bytes: 0,
                uncompressed_bytes: 0,
                referenced_bytes: 0,
            });
        entry.referenced_bytes = entry
            .referenced_bytes
            .saturating_add(parsed.referenced_bytes);
        if count_physical {
            total_uncompressed = total_uncompressed.saturating_add(parsed.uncompressed_bytes);
            total_disk = total_disk.saturating_add(parsed.disk_compressed_bytes);
            entry.disk_compressed_bytes = entry
                .disk_compressed_bytes
                .saturating_add(parsed.disk_compressed_bytes);
            entry.uncompressed_bytes = entry
                .uncompressed_bytes
                .saturating_add(parsed.uncompressed_bytes);
        }
    }

    let compression_ratio = if total_uncompressed == 0 {
        1.0
    } else {
        total_disk as f64 / total_uncompressed as f64
    };
    BtrfsCompsizeReport {
        target_path: target_path.to_path_buf(),
        uncompressed_bytes: total_uncompressed,
        disk_compressed_bytes: total_disk,
        referenced_bytes: total_referenced,
        compression_ratio,
        codec_breakdown: by_codec.into_values().collect(),
        source: source.to_string(),
    }
}

/// Parses a packed 40-byte `btrfs_qgroup_info_item` into `(rfer_bytes, excl_bytes)`.
#[must_use]
pub fn parse_btrfs_qgroup_info_item(bytes: &[u8]) -> Option<(u64, u64)> {
    if bytes.len() < 40 {
        return None;
    }
    let rfer = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let excl = u64::from_le_bytes(bytes[24..32].try_into().ok()?);
    Some((rfer, excl))
}

/// Parses a packed 40-byte `btrfs_qgroup_limit_item` into `(max_rfer_bytes, max_excl_bytes)`.
#[must_use]
pub fn parse_btrfs_qgroup_limit_item(bytes: &[u8]) -> Option<(Option<u64>, Option<u64>)> {
    if bytes.len() < 40 {
        return None;
    }
    let flags = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let max_rfer = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let max_excl = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
    Some((
        ((flags & 1) != 0).then_some(max_rfer),
        ((flags & 2) != 0).then_some(max_excl),
    ))
}

fn parse_compsize_byte_token(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(exact) = trimmed.parse::<u64>() {
        return Some(exact);
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num: f64 = trimmed[..split_idx].parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let unit = trimmed[split_idx..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "p" | "pb" | "pib" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

/// Parses `compsize` CLI stdout into a [`BtrfsCompsizeReport`].
#[must_use]
pub fn parse_compsize_output(target_path: &Path, output: &str) -> Option<BtrfsCompsizeReport> {
    let mut seen_header = false;
    let mut total_row: Option<(u64, u64, u64)> = None;
    let mut codec_breakdown = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Processed ") {
            continue;
        }
        if line.starts_with("Type") && line.contains("Disk Usage") {
            seen_header = true;
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let kind = cols[0];
        if !seen_header && !kind.eq_ignore_ascii_case("TOTAL") {
            continue;
        }
        let Some(disk) = parse_compsize_byte_token(cols[2]) else {
            continue;
        };
        let Some(uncompressed) = parse_compsize_byte_token(cols[3]) else {
            continue;
        };
        let Some(referenced) = parse_compsize_byte_token(cols[4]) else {
            continue;
        };

        if kind.eq_ignore_ascii_case("TOTAL") {
            total_row = Some((disk, uncompressed, referenced));
        } else {
            codec_breakdown.push(BtrfsCompressionCodecStats {
                codec: kind.to_ascii_lowercase(),
                disk_compressed_bytes: disk,
                uncompressed_bytes: uncompressed,
                referenced_bytes: referenced,
            });
        }
    }

    let (disk_compressed_bytes, uncompressed_bytes, referenced_bytes) = if let Some(t) = total_row {
        t
    } else if !codec_breakdown.is_empty() {
        let disk = codec_breakdown
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.disk_compressed_bytes));
        let uncomp = codec_breakdown
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.uncompressed_bytes));
        let refr = codec_breakdown
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.referenced_bytes));
        (disk, uncomp, refr)
    } else {
        return None;
    };

    let compression_ratio = if uncompressed_bytes == 0 {
        1.0
    } else {
        disk_compressed_bytes as f64 / uncompressed_bytes as f64
    };

    Some(BtrfsCompsizeReport {
        target_path: target_path.to_path_buf(),
        uncompressed_bytes,
        disk_compressed_bytes,
        referenced_bytes,
        compression_ratio,
        codec_breakdown,
        source: "cli:compsize".to_string(),
    })
}

fn parse_qgroup_limit_token(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed == "-"
        || trimmed == "---"
    {
        return None;
    }
    parse_compsize_byte_token(trimmed)
}

/// Parses `btrfs qgroup show -r --raw <mount>` (and `-p`/`-e` variants) output into
/// [`BtrfsQgroupEntry`] records.
#[must_use]
pub fn parse_btrfs_qgroup_show_output(output: &str) -> Vec<BtrfsQgroupEntry> {
    let mut entries = Vec::new();
    let mut has_parent_col = false;
    let mut has_max_cols = true;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("qgroupid") {
            has_parent_col = lower.contains("parent");
            has_max_cols = lower.contains("max");
            continue;
        }

        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 || !cols[0].contains('/') {
            continue;
        }
        let qgroupid = cols[0].to_string();
        let Some(rfer_bytes) = parse_compsize_byte_token(cols[1]) else {
            continue;
        };
        let Some(excl_bytes) = parse_compsize_byte_token(cols[2]) else {
            continue;
        };

        let (max_rfer_bytes, max_excl_bytes, next_idx) = if has_max_cols && cols.len() >= 5 {
            (
                parse_qgroup_limit_token(cols[3]),
                parse_qgroup_limit_token(cols[4]),
                5usize,
            )
        } else {
            (None, None, 3usize)
        };

        let path_idx = if has_parent_col {
            next_idx + 1
        } else {
            next_idx
        };
        let subvolume_path = if path_idx < cols.len() {
            let joined = cols[path_idx..].join(" ");
            let trimmed = joined.trim();
            if trimmed.is_empty() || trimmed == "---" || trimmed == "-" {
                None
            } else {
                Some(trimmed.to_string())
            }
        } else {
            None
        };

        entries.push(BtrfsQgroupEntry {
            qgroupid,
            rfer_bytes,
            excl_bytes,
            max_rfer_bytes,
            max_excl_bytes,
            subvolume_path,
        });
    }
    entries
}

#[cfg(target_os = "linux")]
mod linux_btrfs_ioctl {
    use std::collections::{BTreeMap, HashSet};
    use std::ffi::{c_int, c_ulong};
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{
        BtrfsCompressionCodecStats, BtrfsCompsizeReport, BtrfsQgroupEntry, format_btrfs_qgroupid,
        parse_btrfs_file_extent_with_bytenr, parse_btrfs_qgroup_info_item,
        parse_btrfs_qgroup_limit_item,
    };

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = c_ulong;

    #[cfg(target_env = "musl")]
    pub(super) const BTRFS_IOC_TREE_SEARCH: IoctlRequest = 0xD000_9411u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    pub(super) const BTRFS_IOC_TREE_SEARCH: IoctlRequest = 0xD000_9411 as c_ulong;

    #[cfg(target_env = "musl")]
    pub(super) const BTRFS_IOC_INO_LOOKUP: IoctlRequest = 0xD000_9412u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    pub(super) const BTRFS_IOC_INO_LOOKUP: IoctlRequest = 0xD000_9412 as c_ulong;

    #[cfg(target_env = "musl")]
    const FS_IOC_FIEMAP: IoctlRequest = 0xC020_660Bu32 as c_int;
    #[cfg(not(target_env = "musl"))]
    const FS_IOC_FIEMAP: IoctlRequest = 0xC020_660B as c_ulong;

    const BTRFS_QUOTA_TREE_OBJECTID: u64 = 8;
    const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
    const BTRFS_EXTENT_DATA_KEY: u32 = 108;
    const BTRFS_QGROUP_INFO_KEY: u32 = 242;
    const BTRFS_QGROUP_LIMIT_KEY: u32 = 244;
    const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;
    const BTRFS_SEARCH_ARGS_BUFSIZE: usize = 4096 - 104;
    const BTRFS_INO_LOOKUP_PATH_MAX: usize = 4080;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct BtrfsIoctlSearchKey {
        tree_id: u64,
        min_objectid: u64,
        max_objectid: u64,
        min_offset: u64,
        max_offset: u64,
        min_transid: u64,
        max_transid: u64,
        min_type: u32,
        max_type: u32,
        nr_items: u32,
        unused: u32,
        unused1: u64,
        unused2: u64,
        unused3: u64,
        unused4: u64,
    }

    #[repr(C)]
    pub(super) struct BtrfsIoctlSearchArgs {
        key: BtrfsIoctlSearchKey,
        buf: [u8; BTRFS_SEARCH_ARGS_BUFSIZE],
    }

    #[repr(C)]
    pub(super) struct BtrfsIoctlInoLookupArgs {
        treeid: u64,
        objectid: u64,
        name: [u8; BTRFS_INO_LOOKUP_PATH_MAX],
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FiemapExtent {
        fe_logical: u64,
        fe_physical: u64,
        fe_length: u64,
        fe_reserved64: [u64; 2],
        fe_flags: u32,
        fe_reserved: [u32; 3],
    }

    #[repr(C)]
    struct FiemapBatch {
        fm_start: u64,
        fm_length: u64,
        fm_flags: u32,
        fm_mapped_extents: u32,
        fm_extent_count: u32,
        fm_reserved: u32,
        extents: [FiemapExtent; 64],
    }

    fn is_btrfs_filesystem(path: &Path) -> bool {
        nix::sys::statfs::statfs(path)
            .is_ok_and(|st| st.filesystem_type() == nix::sys::statfs::BTRFS_SUPER_MAGIC)
    }

    fn resolve_subvol_tree_id(file: &File) -> Option<u64> {
        let mut args = BtrfsIoctlInoLookupArgs {
            treeid: 0,
            objectid: BTRFS_FIRST_FREE_OBJECTID,
            name: [0u8; BTRFS_INO_LOOKUP_PATH_MAX],
        };
        // SAFETY: `file` is a valid open fd and `args` matches `struct btrfs_ioctl_ino_lookup_args` (4096 bytes).
        let rc = unsafe { ioctl(file.as_raw_fd(), BTRFS_IOC_INO_LOOKUP, &mut args) };
        if rc == 0 && args.treeid > 0 {
            Some(args.treeid)
        } else {
            None
        }
    }

    fn read_search_header(buf: &[u8], off: usize) -> Option<(u64, u64, u32, usize)> {
        let hdr = buf.get(off..off + 32)?;
        let objectid = u64::from_le_bytes(hdr[8..16].try_into().ok()?);
        let offset = u64::from_le_bytes(hdr[16..24].try_into().ok()?);
        let item_type = u32::from_le_bytes(hdr[24..28].try_into().ok()?);
        let len = u32::from_le_bytes(hdr[28..32].try_into().ok()?) as usize;
        Some((objectid, offset, item_type, len))
    }

    pub(super) fn tree_search_file_extents(path: &Path) -> Option<BtrfsCompsizeReport> {
        if !is_btrfs_filesystem(path) {
            return None;
        }
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let file = File::open(path).ok()?;
        let tree_id = resolve_subvol_tree_id(&file)?;

        let mut min_offset = 0u64;
        let mut by_codec: BTreeMap<String, BtrfsCompressionCodecStats> = BTreeMap::new();
        let mut seen_bytenr: HashSet<u64> = HashSet::new();
        let mut total_uncompressed = 0u64;
        let mut total_disk = 0u64;
        let mut total_referenced = 0u64;

        for _ in 0..512 {
            let mut args = BtrfsIoctlSearchArgs {
                key: BtrfsIoctlSearchKey {
                    tree_id,
                    min_objectid: meta.ino(),
                    max_objectid: meta.ino(),
                    min_offset,
                    max_offset: u64::MAX,
                    min_transid: 0,
                    max_transid: u64::MAX,
                    min_type: BTRFS_EXTENT_DATA_KEY,
                    max_type: BTRFS_EXTENT_DATA_KEY,
                    nr_items: 256,
                    unused: 0,
                    unused1: 0,
                    unused2: 0,
                    unused3: 0,
                    unused4: 0,
                },
                buf: [0u8; BTRFS_SEARCH_ARGS_BUFSIZE],
            };
            // SAFETY: `file` is an open fd and `args` matches `struct btrfs_ioctl_search_args` (4096 bytes).
            let rc = unsafe { ioctl(file.as_raw_fd(), BTRFS_IOC_TREE_SEARCH, &mut args) };
            if rc != 0 {
                return None;
            }
            let count = args.key.nr_items as usize;
            if count == 0 {
                break;
            }
            let mut pos = 0usize;
            let mut last_offset = min_offset;
            for _ in 0..count {
                let Some((_obj, off, item_type, len)) = read_search_header(&args.buf, pos) else {
                    break;
                };
                let item_start = pos + 32;
                let Some(item_end) = item_start.checked_add(len) else {
                    break;
                };
                if item_end > args.buf.len() {
                    break;
                }
                if item_type == BTRFS_EXTENT_DATA_KEY
                    && let Some((bytenr_opt, parsed)) =
                        parse_btrfs_file_extent_with_bytenr(&args.buf[item_start..item_end])
                {
                    let count_physical = bytenr_opt.is_none_or(|b| seen_bytenr.insert(b));
                    total_referenced = total_referenced.saturating_add(parsed.referenced_bytes);
                    let entry = by_codec.entry(parsed.codec.clone()).or_insert(
                        BtrfsCompressionCodecStats {
                            codec: parsed.codec,
                            disk_compressed_bytes: 0,
                            uncompressed_bytes: 0,
                            referenced_bytes: 0,
                        },
                    );
                    entry.referenced_bytes = entry
                        .referenced_bytes
                        .saturating_add(parsed.referenced_bytes);
                    if count_physical {
                        total_uncompressed =
                            total_uncompressed.saturating_add(parsed.uncompressed_bytes);
                        total_disk = total_disk.saturating_add(parsed.disk_compressed_bytes);
                        entry.disk_compressed_bytes = entry
                            .disk_compressed_bytes
                            .saturating_add(parsed.disk_compressed_bytes);
                        entry.uncompressed_bytes = entry
                            .uncompressed_bytes
                            .saturating_add(parsed.uncompressed_bytes);
                    }
                }
                last_offset = off;
                pos = item_end;
            }
            if last_offset == u64::MAX {
                break;
            }
            min_offset = last_offset.saturating_add(1);
        }

        let compression_ratio = if total_uncompressed == 0 {
            1.0
        } else {
            total_disk as f64 / total_uncompressed as f64
        };
        Some(BtrfsCompsizeReport {
            target_path: path.to_path_buf(),
            uncompressed_bytes: total_uncompressed,
            disk_compressed_bytes: total_disk,
            referenced_bytes: total_referenced,
            compression_ratio,
            codec_breakdown: by_codec.into_values().collect(),
            source: "ioctl:btrfs-tree-search+fiemap".to_string(),
        })
    }

    pub(super) fn fiemap_fallback_report(path: &Path) -> Option<BtrfsCompsizeReport> {
        if !is_btrfs_filesystem(path) {
            return None;
        }
        let mut files = Vec::new();
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.is_file() {
            files.push(path.to_path_buf());
        } else if meta.is_dir() {
            for entry in jwalk::WalkDir::new(path)
                .parallelism(jwalk::Parallelism::Serial)
                .max_depth(8)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file() {
                    files.push(entry.path());
                    if files.len() >= 4096 {
                        break;
                    }
                }
            }
        } else {
            return None;
        }

        let mut uncompressed_bytes = 0u64;
        let mut encoded_uncompressed = 0u64;
        let mut plain_uncompressed = 0u64;

        for file_path in files {
            let Ok(f) = File::open(&file_path) else {
                continue;
            };
            let Ok(m) = f.metadata() else {
                continue;
            };
            let file_len = m.len();
            uncompressed_bytes = uncompressed_bytes.saturating_add(file_len);

            let mut fiemap = FiemapBatch {
                fm_start: 0,
                fm_length: u64::MAX,
                fm_flags: 0,
                fm_mapped_extents: 0,
                fm_extent_count: 64,
                fm_reserved: 0,
                extents: [FiemapExtent::default(); 64],
            };
            // SAFETY: `f` is an open file descriptor and `fiemap` matches `struct fiemap` with `fm_extent_count = 64`.
            let rc = unsafe { ioctl(f.as_raw_fd(), FS_IOC_FIEMAP, &mut fiemap) };
            let mut has_encoded = false;
            if rc == 0 {
                let count = (fiemap.fm_mapped_extents as usize).min(64);
                for ext in &fiemap.extents[..count] {
                    if (ext.fe_flags & FIEMAP_EXTENT_ENCODED) != 0 {
                        has_encoded = true;
                        break;
                    }
                }
            }
            if has_encoded {
                encoded_uncompressed = encoded_uncompressed.saturating_add(file_len);
            } else {
                plain_uncompressed = plain_uncompressed.saturating_add(file_len);
            }
        }

        let mut codec_breakdown = Vec::new();
        if plain_uncompressed > 0 {
            codec_breakdown.push(BtrfsCompressionCodecStats {
                codec: "none".to_string(),
                disk_compressed_bytes: 0,
                uncompressed_bytes: plain_uncompressed,
                referenced_bytes: plain_uncompressed,
            });
        }
        if encoded_uncompressed > 0 {
            codec_breakdown.push(BtrfsCompressionCodecStats {
                codec: "compressed".to_string(),
                disk_compressed_bytes: 0,
                uncompressed_bytes: encoded_uncompressed,
                referenced_bytes: encoded_uncompressed,
            });
        }

        Some(BtrfsCompsizeReport {
            target_path: path.to_path_buf(),
            uncompressed_bytes,
            disk_compressed_bytes: 0,
            referenced_bytes: uncompressed_bytes,
            compression_ratio: 0.0,
            codec_breakdown,
            source: "ioctl:fiemap:disk_compressed_bytes_unavailable".to_string(),
        })
    }

    fn tree_search_qgroup_key_type(
        dir: &File,
        key_type: u32,
        map: &mut BTreeMap<u64, BtrfsQgroupEntry>,
    ) -> Option<()> {
        let mut min_offset = 0u64;
        for _ in 0..128 {
            let mut args = BtrfsIoctlSearchArgs {
                key: BtrfsIoctlSearchKey {
                    tree_id: BTRFS_QUOTA_TREE_OBJECTID,
                    min_objectid: 0,
                    max_objectid: 0,
                    min_offset,
                    max_offset: u64::MAX,
                    min_transid: 0,
                    max_transid: u64::MAX,
                    min_type: key_type,
                    max_type: key_type,
                    nr_items: 256,
                    unused: 0,
                    unused1: 0,
                    unused2: 0,
                    unused3: 0,
                    unused4: 0,
                },
                buf: [0u8; BTRFS_SEARCH_ARGS_BUFSIZE],
            };
            // SAFETY: `dir` is an open fd and `args` matches `struct btrfs_ioctl_search_args`.
            let rc = unsafe { ioctl(dir.as_raw_fd(), BTRFS_IOC_TREE_SEARCH, &mut args) };
            if rc != 0 {
                return None;
            }
            let count = args.key.nr_items as usize;
            if count == 0 {
                break;
            }
            let mut pos = 0usize;
            let mut last_offset = min_offset;
            for _ in 0..count {
                let Some((_obj, off, item_type, len)) = read_search_header(&args.buf, pos) else {
                    break;
                };
                let item_start = pos + 32;
                let Some(item_end) = item_start.checked_add(len) else {
                    break;
                };
                if item_end > args.buf.len() {
                    break;
                }
                let payload = &args.buf[item_start..item_end];
                if item_type == BTRFS_QGROUP_INFO_KEY
                    && let Some((rfer, excl)) = parse_btrfs_qgroup_info_item(payload)
                {
                    let entry = map.entry(off).or_insert_with(|| BtrfsQgroupEntry {
                        qgroupid: format_btrfs_qgroupid(off),
                        rfer_bytes: 0,
                        excl_bytes: 0,
                        max_rfer_bytes: None,
                        max_excl_bytes: None,
                        subvolume_path: None,
                    });
                    entry.rfer_bytes = rfer;
                    entry.excl_bytes = excl;
                } else if item_type == BTRFS_QGROUP_LIMIT_KEY
                    && let Some((max_rfer, max_excl)) = parse_btrfs_qgroup_limit_item(payload)
                {
                    let entry = map.entry(off).or_insert_with(|| BtrfsQgroupEntry {
                        qgroupid: format_btrfs_qgroupid(off),
                        rfer_bytes: 0,
                        excl_bytes: 0,
                        max_rfer_bytes: None,
                        max_excl_bytes: None,
                        subvolume_path: None,
                    });
                    entry.max_rfer_bytes = max_rfer;
                    entry.max_excl_bytes = max_excl;
                }
                last_offset = off;
                pos = item_end;
            }
            if last_offset == u64::MAX {
                break;
            }
            min_offset = last_offset.saturating_add(1);
        }
        Some(())
    }

    pub(super) fn tree_search_qgroups(mount_point: &Path) -> Option<Vec<BtrfsQgroupEntry>> {
        let dir = File::open(mount_point).ok()?;
        let mut map: BTreeMap<u64, BtrfsQgroupEntry> = BTreeMap::new();
        tree_search_qgroup_key_type(&dir, BTRFS_QGROUP_INFO_KEY, &mut map)?;
        tree_search_qgroup_key_type(&dir, BTRFS_QGROUP_LIMIT_KEY, &mut map)?;
        Some(map.into_values().collect())
    }
}

/// Probes Btrfs compression efficiency (`compsize`) for `path` via `BTRFS_IOC_TREE_SEARCH`,
/// `compsize` CLI fallback, and unprivileged `FS_IOC_FIEMAP` fallback.
#[must_use]
pub fn probe_btrfs_compsize(path: &Path) -> Option<BtrfsCompsizeReport> {
    #[cfg(target_os = "linux")]
    {
        if !path.exists() {
            return None;
        }
        if effective_uid_is_root()
            && let Some(report) = linux_btrfs_ioctl::tree_search_file_extents(path)
        {
            return Some(report);
        }
        if broomie_platform::find_executable_in_enriched_path("compsize").is_some()
            && let Some(p_str) = path.to_str()
            && let Some((Some(0), stdout, _)) = run_bounded_linux_probe("compsize", &["--", p_str])
            && let Some(parsed) = parse_compsize_output(path, &stdout)
        {
            return Some(parsed);
        }
        linux_btrfs_ioctl::fiemap_fallback_report(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// Probes Btrfs quota groups (`qgroup`) on `mount_point` via `btrfs qgroup show -r --raw` or
/// `BTRFS_IOC_TREE_SEARCH` with graceful unprivileged fallback (returns `Vec::new()`).
#[must_use]
pub fn probe_btrfs_qgroups(mount_point: &Path) -> Vec<BtrfsQgroupEntry> {
    #[cfg(target_os = "linux")]
    {
        if let Some(mp_str) = mount_point.to_str()
            && let Some((Some(0), stdout, _)) =
                run_bounded_linux_probe("btrfs", &["qgroup", "show", "-r", "--raw", "--", mp_str])
        {
            let parsed = parse_btrfs_qgroup_show_output(&stdout);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if effective_uid_is_root()
            && let Some(entries) = linux_btrfs_ioctl::tree_search_qgroups(mount_point)
        {
            return entries;
        }
        Vec::new()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount_point;
        Vec::new()
    }
}

/// Live Linux helper returning deduplicated writable Btrfs mounts grouped by UUID.
#[must_use]
pub fn collect_writable_btrfs_uuid_mounts() -> Vec<BtrfsUuidMount> {
    #[cfg(target_os = "linux")]
    {
        let Ok(mountinfo_raw) = std::fs::read_to_string("/proc/self/mountinfo")
            .or_else(|_| std::fs::read_to_string("/proc/mounts"))
        else {
            return Vec::new();
        };
        collect_writable_btrfs_uuid_mounts_from_roots(
            &mountinfo_raw,
            Path::new("/sys/fs/btrfs"),
            &|dev| std::fs::canonicalize(dev).ok(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Live Linux wrapper probing `/sys/fs/btrfs/<uuid>/devices/*` and `/sys/class/block/<dev>/size * 512`,
/// resolving `fs_device_bytes` from `btrfs filesystem usage -b <mount>` when `None`.
#[must_use]
pub fn probe_btrfs_resize_slack(
    uuid: &str,
    mount_point: &Path,
    fs_device_bytes: Option<u64>,
) -> Option<BtrfsResizeSlack> {
    #[cfg(target_os = "linux")]
    {
        let resolved_fs_bytes = fs_device_bytes.or_else(|| {
            let mp_str = mount_point.to_str()?;
            let (code, stdout, _) =
                run_bounded_linux_probe("btrfs", &["filesystem", "usage", "-b", "--", mp_str])?;
            if code != Some(0) {
                return None;
            }
            parse_btrfs_usage_bytes(&stdout).map(|m| m.device_size_bytes)
        });
        probe_btrfs_resize_slack_from_roots(
            Path::new("/sys/fs/btrfs"),
            Path::new("/sys/class/block"),
            uuid,
            mount_point,
            resolved_fs_bytes,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (uuid, mount_point, fs_device_bytes);
        None
    }
}

/// Live Linux wrapper collecting Btrfs metadata bloat [`HiddenSpaceInsight`] entries without `sudo`.
#[must_use]
pub fn collect_live_btrfs_hidden_space_insights() -> Vec<HiddenSpaceInsight> {
    probe_btrfs_volume_audit(Some(Path::new("/")))
        .as_ref()
        .map(collect_btrfs_hidden_space_insights_from_audit)
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_compsize_output_parses_total_and_codecs() {
        let sample = "\
Processed 123 files, 456 regular extents (789 refs), 12 inline.
Type       Perc     Disk Usage   Uncompressed Referenced  
TOTAL       45%       900M         2.0G         2.5G       
none       100%       100M         100M         120M       
zstd        40%       800M         1.9G         2.3G       
";
        let report = parse_compsize_output(Path::new("/mnt/btrfs"), sample).unwrap();
        assert_eq!(report.source, "cli:compsize");
        assert_eq!(report.disk_compressed_bytes, 900 * MIB);
        assert_eq!(report.uncompressed_bytes, 2 * GIB);
        assert_eq!(report.referenced_bytes, (2.5 * GIB as f64).round() as u64);
        assert!(
            (report.compression_ratio - (900.0 * MIB as f64 / (2.0 * GIB as f64))).abs() < 1e-6
        );
        assert_eq!(report.codec_breakdown.len(), 2);
        assert_eq!(report.codec_breakdown[0].codec, "none");
        assert_eq!(report.codec_breakdown[1].codec, "zstd");
    }

    #[test]
    fn parse_btrfs_qgroup_show_output_parses_limits_and_subvol_paths() {
        let sample = "\
Qgroupid    Referenced    Exclusive   Max referenced  Max exclusive Path 
--------    ----------    ---------   --------------  ------------- ---- 
0/5              16384        16384             none           none <toplevel>
0/256       1073741824    536870912       2147483648           none @
0/257       2147483648    134217728             none     1073741824 @home
1/0         3221225472    671088640             none           none ---
";
        let entries = parse_btrfs_qgroup_show_output(sample);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].qgroupid, "0/5");
        assert_eq!(entries[0].rfer_bytes, 16384);
        assert_eq!(entries[0].max_rfer_bytes, None);
        assert_eq!(entries[0].subvolume_path.as_deref(), Some("<toplevel>"));

        assert_eq!(entries[1].qgroupid, "0/256");
        assert_eq!(entries[1].max_rfer_bytes, Some(2_147_483_648));
        assert_eq!(entries[1].max_excl_bytes, None);
        assert_eq!(entries[1].subvolume_path.as_deref(), Some("@"));

        assert_eq!(entries[2].qgroupid, "0/257");
        assert_eq!(entries[2].max_excl_bytes, Some(1_073_741_824));
        assert_eq!(entries[2].subvolume_path.as_deref(), Some("@home"));

        assert_eq!(entries[3].qgroupid, "1/0");
        assert_eq!(entries[3].subvolume_path, None);
    }

    #[test]
    fn binary_btrfs_extent_and_qgroup_item_parsers() {
        // Synthetic 53-byte regular zstd extent: ram=131072, compression=3 (zstd), type=1 (REG),
        // disk_bytenr=1048576, disk_num_bytes=32768, offset=0, num_bytes=131072.
        let mut ext = vec![0u8; 53];
        ext[8..16].copy_from_slice(&131_072u64.to_le_bytes());
        ext[16] = 3; // zstd
        ext[20] = 1; // REG
        ext[21..29].copy_from_slice(&1_048_576u64.to_le_bytes());
        ext[29..37].copy_from_slice(&32_768u64.to_le_bytes());
        ext[45..53].copy_from_slice(&131_072u64.to_le_bytes());

        let parsed = parse_btrfs_file_extent_item(&ext).unwrap();
        assert_eq!(parsed.codec, "zstd");
        assert_eq!(parsed.uncompressed_bytes, 131_072);
        assert_eq!(parsed.disk_compressed_bytes, 32_768);
        assert_eq!(parsed.referenced_bytes, 131_072);

        // Synthetic 40-byte qgroup info + limit items.
        assert_eq!(format_btrfs_qgroupid((1u64 << 48) | 256), "1/256");
        let mut info = vec![0u8; 40];
        info[8..16].copy_from_slice(&4096u64.to_le_bytes());
        info[24..32].copy_from_slice(&2048u64.to_le_bytes());
        assert_eq!(parse_btrfs_qgroup_info_item(&info), Some((4096, 2048)));

        let mut limit = vec![0u8; 40];
        limit[0..8].copy_from_slice(&1u64.to_le_bytes()); // MAX_RFER set
        limit[8..16].copy_from_slice(&8192u64.to_le_bytes());
        assert_eq!(
            parse_btrfs_qgroup_limit_item(&limit),
            Some((Some(8192), None))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ioctl_constants_and_unprivileged_qgroup_fallback() {
        assert_eq!(linux_btrfs_ioctl::BTRFS_IOC_TREE_SEARCH, 0xD000_9411);
        assert_eq!(linux_btrfs_ioctl::BTRFS_IOC_INO_LOOKUP, 0xD000_9412);
        assert_eq!(
            std::mem::size_of::<linux_btrfs_ioctl::BtrfsIoctlSearchArgs>(),
            4096
        );
        assert_eq!(
            std::mem::size_of::<linux_btrfs_ioctl::BtrfsIoctlInoLookupArgs>(),
            4096
        );
        // Must never panic or fail on non-btrfs / unprivileged paths.
        let q = probe_btrfs_qgroups(Path::new("/nonexistent_btrfs_mount"));
        assert!(q.is_empty());
    }

    #[test]
    fn btrfs_extent_aggregation_dedups_shared_bytenr_and_fixes_uncompressed_ratio() {
        // Two extents referencing the same physical disk_bytenr=0x20_0000 (shared clone),
        // uncompressed (compression=0) with ram_bytes=131072, num_bytes=32768 (partially overwritten).
        let mk_ext = |ram: u64, comp: u8, bytenr: u64, disk_num: u64, num: u64| {
            let mut ext = vec![0u8; 53];
            ext[8..16].copy_from_slice(&ram.to_le_bytes());
            ext[16] = comp;
            ext[20] = 1; // REG
            ext[21..29].copy_from_slice(&bytenr.to_le_bytes());
            ext[29..37].copy_from_slice(&disk_num.to_le_bytes());
            ext[45..53].copy_from_slice(&num.to_le_bytes());
            ext
        };
        let e1 = mk_ext(131_072, 0, 0x20_0000, 131_072, 32_768);
        let e2 = mk_ext(131_072, 0, 0x20_0000, 131_072, 32_768);
        let rep = aggregate_btrfs_file_extents(
            Path::new("/tmp/clone"),
            [e1.as_slice(), e2.as_slice()],
            "test",
        );
        // Physical disk_compressed_bytes must be counted once; uncompressed == 1.0x ratio for none codec.
        assert_eq!(rep.disk_compressed_bytes, 32_768);
        assert_eq!(rep.uncompressed_bytes, 32_768);
        assert_eq!(rep.referenced_bytes, 65_536);
        assert!((rep.compression_ratio - 1.0).abs() < 1e-6);
    }
}
