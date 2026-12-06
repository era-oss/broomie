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
                && let Some(mp_str) = target_mount.to_str()
                && let Some((Some(0), stdout, _)) =
                    run_bounded_linux_probe("btrfs", &["subvolume", "list", mp_str])
            {
                audit.btrfs_subvolumes = parse_btrfs_subvolume_list_output(&stdout);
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
                run_bounded_linux_probe("btrfs", &["filesystem", "usage", "-b", mp_str])?;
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
