//! Strictly read-only ZFS and Btrfs storage pool health inspection (`M4`).
//!
//! Probes local ZFS pools (`zpool list`, `zpool status`, `zfs list`, `/proc/spl/kstat/zfs/arcstats`)
//! and Btrfs filesystems (`/proc/mounts`, `btrfs device stats`, `btrfs scrub status`,
//! `btrfs filesystem usage`) via an injectable [`PoolCommandRunner`] trait so all parsing,
//! scrub-age checks, error counters, unallocated-space warnings, and Sanoid-style snapshot
//! retention advisories are deterministically unit-tested without root or mutating commands.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cmd::run_command_bounded;

const POOL_CMD_TIMEOUT: Duration = Duration::from_millis(1500);
const POOL_CMD_MAX_BYTES: u64 = 512 * 1024;
const MAX_SYSFS_READ_BYTES: u64 = 512 * 1024;
const SECONDS_PER_DAY: f64 = 86_400.0;
const STALE_SCRUB_WARN_DAYS: f64 = 35.0;
const BTRFS_UNALLOCATED_WARN_PERCENT: f64 = 5.0;
const BTRFS_UNALLOCATED_WARN_MIN_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const EXCESS_SNAPSHOT_THRESHOLD: usize = 120;
const OLD_SNAPSHOT_WARN_DAYS: f64 = 90.0;
const STALE_SNAPSHOT_WARN_HOURS: f64 = 48.0;

/// Storage pool / volume manager kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolKind {
    Zfs,
    Btrfs,
}

impl PoolKind {
    /// Canonical lowercase identifier (`"zfs"` or `"btrfs"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zfs => "zfs",
            Self::Btrfs => "btrfs",
        }
    }
}

/// Normalized health state for a storage pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStatus {
    Online,
    Degraded,
    Faulted,
    Offline,
    Unavailable,
    Unknown,
}

impl PoolStatus {
    /// Parses ZFS/Btrfs status strings into [`PoolStatus`].
    #[must_use]
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ONLINE" => Self::Online,
            "DEGRADED" => Self::Degraded,
            "FAULTED" => Self::Faulted,
            "OFFLINE" => Self::Offline,
            "UNAVAIL" | "UNAVAILABLE" | "REMOVED" | "SUSPENDED" => Self::Unavailable,
            _ => Self::Unknown,
        }
    }

    /// Canonical uppercase status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "ONLINE",
            Self::Degraded => "DEGRADED",
            Self::Faulted => "FAULTED",
            Self::Offline => "OFFLINE",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Numeric severity rank for metrics (`0 = Online`, `1 = Degraded/Unknown`, `2 = Faulted/Offline/Unavailable`).
    #[must_use]
    pub const fn severity_code(self) -> u8 {
        match self {
            Self::Online => 0,
            Self::Degraded | Self::Unknown => 1,
            Self::Faulted | Self::Offline | Self::Unavailable => 2,
        }
    }
}

/// Sanoid-style snapshot retention advisory for a ZFS pool or dataset tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotRetentionAdvisory {
    /// Pool name (or dataset/mount label).
    pub pool_name: String,
    /// Total snapshot count observed on the pool.
    pub snapshot_count: usize,
    /// Age in days of the oldest snapshot, if timestamps were available.
    pub oldest_snapshot_age_days: Option<f64>,
    /// Age in days of the newest snapshot, if timestamps were available.
    pub newest_snapshot_age_days: Option<f64>,
    /// Cumulative referenced/used bytes across snapshots, if reported.
    pub total_snapshot_bytes: Option<u64>,
    /// Number of snapshots exceeding the advisory ceiling (`120`), if any.
    pub excess_snapshot_count: usize,
    /// Recommended Sanoid policy template string.
    pub recommended_policy: String,
    /// Concise human-readable retention recommendation.
    pub summary: String,
}

/// ZFS Adaptive Replacement Cache (ARC) telemetry parsed from `/proc/spl/kstat/zfs/arcstats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZfsArcStats {
    /// Cumulative ARC cache hits.
    pub hits: u64,
    /// Cumulative ARC cache misses.
    pub misses: u64,
    /// ARC hit ratio percentage (`0.0..=100.0`).
    pub hit_ratio_percent: f64,
    /// Current ARC size in bytes.
    pub size_bytes: u64,
    /// Configured maximum ARC size (`c_max`) in bytes, if present.
    pub max_bytes: Option<u64>,
}

/// Health, error, scrub, capacity, and retention telemetry for one ZFS or Btrfs pool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoragePoolInfo {
    /// Pool name (ZFS) or mount point / label (Btrfs).
    pub name: String,
    /// Pool filesystem kind (`Zfs` or `Btrfs`).
    pub kind: PoolKind,
    /// Normalized pool health state.
    pub status: PoolStatus,
    /// Raw status string reported by `zpool` or inferred for Btrfs.
    pub raw_status: String,
    /// Primary mount point, when applicable (populated for Btrfs).
    pub mount_point: Option<String>,
    /// Total pool/device capacity in bytes.
    pub total_bytes: u64,
    /// Allocated/used bytes.
    pub used_bytes: u64,
    /// Estimated free bytes.
    pub free_bytes: u64,
    /// Btrfs unallocated device bytes (`None` for ZFS).
    pub unallocated_bytes: Option<u64>,
    /// Btrfs unallocated percentage (`0.0..=100.0`), if known.
    pub unallocated_percent: Option<f64>,
    /// `true` when Btrfs unallocated space falls below safe metadata allocation margins.
    pub unallocated_space_warning: bool,
    /// ZFS fragmentation percentage, if reported.
    pub fragmentation_percent: Option<f64>,
    /// ZFS deduplication ratio, if reported.
    pub dedup_ratio: Option<f64>,
    /// Btrfs data replication ratio (e.g. `1.00`, `2.00`), if reported.
    pub data_ratio: Option<f64>,
    /// Btrfs metadata replication ratio (e.g. `2.00`), if reported.
    pub metadata_ratio: Option<f64>,
    /// Btrfs ratio of allocated metadata to allocated data bytes (or `metadata_ratio / data_ratio`).
    pub metadata_data_ratio: Option<f64>,
    /// Cumulative device read errors.
    pub read_errors: u64,
    /// Cumulative device write errors.
    pub write_errors: u64,
    /// Cumulative checksum/corruption errors.
    pub checksum_errors: u64,
    /// Cumulative Btrfs flush I/O errors.
    pub flush_errors: u64,
    /// Cumulative Btrfs generation errors.
    pub generation_errors: u64,
    /// Age in days of the most recent completed/started scrub, if known.
    pub scrub_age_days: Option<f64>,
    /// Whether a scrub is currently active.
    pub scrub_in_progress: bool,
    /// Errors reported by the last scrub, if known.
    pub scrub_errors: Option<u64>,
    /// Snapshot count observed for this pool, if queried.
    pub snapshot_count: Option<usize>,
    /// Actionable health warnings for this pool.
    pub warnings: Vec<String>,
}

impl StoragePoolInfo {
    /// Sum of all read, write, checksum, flush, and generation error counters.
    #[must_use]
    pub const fn total_errors(&self) -> u64 {
        self.read_errors
            .saturating_add(self.write_errors)
            .saturating_add(self.checksum_errors)
            .saturating_add(self.flush_errors)
            .saturating_add(self.generation_errors)
    }
}

/// Combined read-only storage pool health report across ZFS and Btrfs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolHealthReport {
    /// UTC timestamp when inspection completed.
    pub generated_at: DateTime<Utc>,
    /// Detected ZFS and Btrfs pools.
    pub pools: Vec<StoragePoolInfo>,
    /// Host ZFS ARC cache statistics, if `/proc/spl/kstat/zfs/arcstats` was readable.
    pub zfs_arc: Option<ZfsArcStats>,
    /// Sanoid-style snapshot retention advisories for ZFS pools.
    pub retention_advisories: Vec<SnapshotRetentionAdvisory>,
    /// Diagnostic notes about unavailable tools or skipped probes.
    pub notes: Vec<String>,
}

/// Injectable read-only command and sysfs/procfs reader for deterministic pool inspection tests.
pub trait PoolCommandRunner {
    /// Executes a strictly read-only inspection command and returns bounded stdout if available.
    fn run_command(&self, program: &str, args: &[&str]) -> Option<String>;

    /// Reads a small local procfs/sysfs file read-only.
    fn read_file(&self, path: &Path) -> Option<String>;
}

/// Production read-only runner backed by bounded process execution and capped file reads.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPoolCommandRunner;

impl PoolCommandRunner for SystemPoolCommandRunner {
    fn run_command(&self, program: &str, args: &[&str]) -> Option<String> {
        run_command_bounded(program, args, POOL_CMD_TIMEOUT, POOL_CMD_MAX_BYTES)
    }

    fn read_file(&self, path: &Path) -> Option<String> {
        let file = File::open(path).ok()?;
        let mut buf = Vec::new();
        file.take(MAX_SYSFS_READ_BYTES).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Inspects local ZFS and Btrfs storage pools strictly read-only using the host OS runner.
#[must_use]
pub fn inspect_storage_pools() -> PoolHealthReport {
    inspect_storage_pools_with(&SystemPoolCommandRunner)
}

/// Inspects ZFS and Btrfs storage pools using an injected [`PoolCommandRunner`].
#[must_use]
pub fn inspect_storage_pools_with<R: PoolCommandRunner + ?Sized>(runner: &R) -> PoolHealthReport {
    inspect_storage_pools_with_at(runner, Utc::now())
}

/// Deterministic inspection entry point accepting an explicit `now` timestamp.
#[must_use]
pub fn inspect_storage_pools_with_at<R: PoolCommandRunner + ?Sized>(
    runner: &R,
    now: DateTime<Utc>,
) -> PoolHealthReport {
    let mut pools = Vec::new();
    let mut retention_advisories = Vec::new();
    let mut notes = Vec::new();

    // 1. ZFS pools + status + snapshots + ARC stats.
    let zfs_list = runner
        .run_command(
            "zpool",
            &[
                "list",
                "-Hp",
                "-o",
                "name,size,alloc,free,cap,frag,dedup,health",
            ],
        )
        .or_else(|| runner.run_command("zpool", &["list", "-Hp"]));
    let zfs_entries = zfs_list
        .as_deref()
        .map(parse_zpool_list_hp)
        .unwrap_or_default();

    let zpool_status_raw = runner.run_command("zpool", &["status"]);
    let zfs_statuses = zpool_status_raw
        .as_deref()
        .map(|raw| parse_zpool_status(raw, now))
        .unwrap_or_default();

    let zfs_snaps_raw = runner.run_command(
        "zfs",
        &["list", "-Hp", "-t", "snapshot", "-o", "name,creation,used"],
    );
    let zfs_snaps = zfs_snaps_raw
        .as_deref()
        .map(parse_zfs_list_hp)
        .unwrap_or_default();

    let mut snap_by_pool: BTreeMap<String, Vec<ZfsSnapshotRow>> = BTreeMap::new();
    for snap in zfs_snaps {
        let pool_name = snap
            .name
            .split('@')
            .next()
            .and_then(|ds| ds.split('/').next())
            .unwrap_or("")
            .trim()
            .to_string();
        if !pool_name.is_empty() {
            snap_by_pool.entry(pool_name).or_default().push(snap);
        }
    }

    let mut zfs_pool_names = BTreeSet::new();
    for entry in &zfs_entries {
        zfs_pool_names.insert(entry.name.clone());
    }
    for name in zfs_statuses.keys() {
        zfs_pool_names.insert(name.clone());
    }

    for pool_name in zfs_pool_names {
        let list_row = zfs_entries.iter().find(|r| r.name == pool_name);
        let status_row = zfs_statuses.get(&pool_name);
        let snaps = snap_by_pool
            .get(&pool_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let raw_status = status_row
            .map(|s| s.state.clone())
            .or_else(|| list_row.map(|l| l.health.clone()))
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let mut status = PoolStatus::from_raw(&raw_status);

        let read_errors = status_row.map_or(0, |s| s.read_errors);
        let write_errors = status_row.map_or(0, |s| s.write_errors);
        let checksum_errors = status_row.map_or(0, |s| s.checksum_errors);
        let scrub_age_days = status_row.and_then(|s| s.scrub_age_days);
        let scrub_in_progress = status_row.is_some_and(|s| s.scrub_in_progress);
        let scrub_errors = status_row.and_then(|s| s.scrub_errors);

        let mut warnings = Vec::new();
        if status != PoolStatus::Online {
            warnings.push(format!("ZFS pool '{pool_name}' state is {raw_status}"));
        }
        if read_errors + write_errors + checksum_errors > 0 {
            warnings.push(format!(
                "ZFS pool '{pool_name}' has device errors (read={read_errors}, write={write_errors}, cksum={checksum_errors})"
            ));
            if status == PoolStatus::Online {
                status = PoolStatus::Degraded;
            }
        }
        if let Some(age) = scrub_age_days
            && age > STALE_SCRUB_WARN_DAYS
            && !scrub_in_progress
        {
            warnings.push(format!(
                "ZFS pool '{pool_name}' last scrub was {age:.1} days ago (> {STALE_SCRUB_WARN_DAYS:.0}d)"
            ));
        } else if scrub_age_days.is_none() && !scrub_in_progress && status_row.is_some() {
            warnings.push(format!(
                "ZFS pool '{pool_name}' has no recorded scrub timestamp"
            ));
        }

        let advisory = build_sanoid_advisory(&pool_name, snaps, now);
        let snapshot_count = if zfs_snaps_raw.is_some() {
            Some(snaps.len())
        } else {
            None
        };
        retention_advisories.push(advisory);

        pools.push(StoragePoolInfo {
            name: pool_name,
            kind: PoolKind::Zfs,
            status,
            raw_status,
            mount_point: None,
            total_bytes: list_row.map_or(0, |l| l.size_bytes),
            used_bytes: list_row.map_or(0, |l| l.alloc_bytes),
            free_bytes: list_row.map_or(0, |l| l.free_bytes),
            unallocated_bytes: None,
            unallocated_percent: None,
            unallocated_space_warning: false,
            fragmentation_percent: list_row.and_then(|l| l.frag_percent),
            dedup_ratio: list_row.and_then(|l| l.dedup_ratio),
            data_ratio: None,
            metadata_ratio: None,
            metadata_data_ratio: None,
            read_errors,
            write_errors,
            checksum_errors,
            flush_errors: 0,
            generation_errors: 0,
            scrub_age_days,
            scrub_in_progress,
            scrub_errors,
            snapshot_count,
            warnings,
        });
    }

    let zfs_arc = runner
        .read_file(Path::new("/proc/spl/kstat/zfs/arcstats"))
        .as_deref()
        .and_then(parse_zfs_arcstats);

    // 2. Btrfs filesystems discovered via /proc/mounts.
    if let Some(mounts_raw) = runner.read_file(Path::new("/proc/mounts")) {
        let btrfs_mounts = parse_btrfs_mounts(&mounts_raw);
        for (device, mount_point) in btrfs_mounts {
            let stats_raw = runner.run_command("btrfs", &["device", "stats", &mount_point]);
            let scrub_raw = runner.run_command("btrfs", &["scrub", "status", &mount_point]);
            let usage_raw =
                runner.run_command("btrfs", &["filesystem", "usage", "-b", &mount_point]);

            if stats_raw.is_none() && scrub_raw.is_none() && usage_raw.is_none() {
                notes.push(format!(
                    "btrfs CLI probes returned no output for mount '{mount_point}' ({device})"
                ));
                continue;
            }

            let dev_stats = stats_raw
                .as_deref()
                .map(parse_btrfs_device_stats)
                .unwrap_or_default();
            let scrub = scrub_raw
                .as_deref()
                .map(|raw| parse_btrfs_scrub_status(raw, now))
                .unwrap_or_default();
            let usage = usage_raw
                .as_deref()
                .map(parse_btrfs_filesystem_usage_b)
                .unwrap_or_default();

            let mut warnings = Vec::new();
            let total_errs = dev_stats.total_errors();
            let mut status = if total_errs > 0 || scrub.scrub_errors.is_some_and(|e| e > 0) {
                warnings.push(format!(
                    "Btrfs '{mount_point}' device/scrub errors detected (read={}, write={}, corruption={}, flush={}, gen={})",
                    dev_stats.read_io_errs,
                    dev_stats.write_io_errs,
                    dev_stats.corruption_errs,
                    dev_stats.flush_io_errs,
                    dev_stats.generation_errs,
                ));
                PoolStatus::Degraded
            } else {
                PoolStatus::Online
            };

            let unalloc_pct = match (usage.unallocated_bytes, usage.device_size_bytes) {
                (Some(unalloc), Some(total)) if total > 0 => {
                    Some((unalloc as f64 / total as f64) * 100.0)
                }
                _ => None,
            };
            let unallocated_space_warning = match (usage.unallocated_bytes, unalloc_pct) {
                (Some(unalloc), Some(pct)) => {
                    pct < BTRFS_UNALLOCATED_WARN_PERCENT
                        || unalloc < BTRFS_UNALLOCATED_WARN_MIN_BYTES
                }
                _ => false,
            };
            if unallocated_space_warning {
                warnings.push(format!(
                    "Btrfs '{mount_point}' has low unallocated space ({:.1}%, {} B) — risk of metadata ENOSPC",
                    unalloc_pct.unwrap_or(0.0),
                    usage.unallocated_bytes.unwrap_or(0),
                ));
                if status == PoolStatus::Online {
                    status = PoolStatus::Degraded;
                }
            }

            if let Some(age) = scrub.scrub_age_days
                && age > STALE_SCRUB_WARN_DAYS
                && !scrub.scrub_in_progress
            {
                warnings.push(format!(
                    "Btrfs '{mount_point}' last scrub was {age:.1} days ago (> {STALE_SCRUB_WARN_DAYS:.0}d)"
                ));
            }

            pools.push(StoragePoolInfo {
                name: mount_point.clone(),
                kind: PoolKind::Btrfs,
                status,
                raw_status: status.as_str().to_string(),
                mount_point: Some(mount_point),
                total_bytes: usage.device_size_bytes.unwrap_or(0),
                used_bytes: usage.used_bytes.unwrap_or(0),
                free_bytes: usage.free_estimated_bytes.unwrap_or(0),
                unallocated_bytes: usage.unallocated_bytes,
                unallocated_percent: unalloc_pct,
                unallocated_space_warning,
                fragmentation_percent: None,
                dedup_ratio: None,
                data_ratio: usage.data_ratio,
                metadata_ratio: usage.metadata_ratio,
                metadata_data_ratio: usage.metadata_data_ratio,
                read_errors: dev_stats.read_io_errs,
                write_errors: dev_stats.write_io_errs,
                checksum_errors: dev_stats.corruption_errs,
                flush_errors: dev_stats.flush_io_errs,
                generation_errors: dev_stats.generation_errs,
                scrub_age_days: scrub.scrub_age_days,
                scrub_in_progress: scrub.scrub_in_progress,
                scrub_errors: scrub.scrub_errors,
                snapshot_count: None,
                warnings,
            });
        }
    }

    PoolHealthReport {
        generated_at: now,
        pools,
        zfs_arc,
        retention_advisories,
        notes,
    }
}

/// Parsed row from `zpool list -Hp`.
#[derive(Debug, Clone, PartialEq)]
pub struct ZpoolListEntry {
    pub name: String,
    pub size_bytes: u64,
    pub alloc_bytes: u64,
    pub free_bytes: u64,
    pub cap_percent: Option<f64>,
    pub frag_percent: Option<f64>,
    pub dedup_ratio: Option<f64>,
    pub health: String,
}

/// Parses `zpool list -Hp` output (either explicit 8-column `-o name,size,alloc,free,cap,frag,dedup,health`
/// or standard 10/11-column OpenZFS output).
#[must_use]
pub fn parse_zpool_list_hp(raw: &str) -> Vec<ZpoolListEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let name = cols[0].trim();
        if name.eq_ignore_ascii_case("NAME") || name.is_empty() {
            continue;
        }

        let size_bytes = parse_u64_clean(cols[1]).unwrap_or(0);
        let alloc_bytes = parse_u64_clean(cols[2]).unwrap_or(0);
        let free_bytes = parse_u64_clean(cols[3]).unwrap_or(0);

        if cols.len() == 8 {
            // Explicit `-o name,size,alloc,free,cap,frag,dedup,health`
            out.push(ZpoolListEntry {
                name: name.to_string(),
                size_bytes,
                alloc_bytes,
                free_bytes,
                cap_percent: parse_percent_f64(cols[4]),
                frag_percent: parse_percent_f64(cols[5]),
                dedup_ratio: parse_ratio_f64(cols[6]),
                health: cols[7].trim().to_string(),
            });
        } else if cols.len() >= 10 {
            // Standard OpenZFS `zpool list -Hp`:
            // 10-col: NAME SIZE ALLOC FREE EXPANDSZ FRAG CAP DEDUP HEALTH ALTROOT
            // 11-col: NAME SIZE ALLOC FREE CKPOINT EXPANDSZ FRAG CAP DEDUP HEALTH ALTROOT
            let offset = cols.len() - 10;
            out.push(ZpoolListEntry {
                name: name.to_string(),
                size_bytes,
                alloc_bytes,
                free_bytes,
                frag_percent: parse_percent_f64(cols[5 + offset]),
                cap_percent: parse_percent_f64(cols[6 + offset]),
                dedup_ratio: parse_ratio_f64(cols[7 + offset]),
                health: cols[8 + offset].trim().to_string(),
            });
        } else {
            let health = cols
                .iter()
                .rev()
                .find(|c| {
                    matches!(
                        c.trim().to_ascii_uppercase().as_str(),
                        "ONLINE" | "DEGRADED" | "FAULTED" | "OFFLINE" | "UNAVAIL" | "SUSPENDED"
                    )
                })
                .copied()
                .unwrap_or("UNKNOWN");
            out.push(ZpoolListEntry {
                name: name.to_string(),
                size_bytes,
                alloc_bytes,
                free_bytes,
                cap_percent: None,
                frag_percent: None,
                dedup_ratio: None,
                health: health.trim().to_string(),
            });
        }
    }
    out
}

/// Parsed per-pool details from `zpool status`.
#[derive(Debug, Clone, PartialEq)]
pub struct ZpoolStatusEntry {
    pub name: String,
    pub state: String,
    pub read_errors: u64,
    pub write_errors: u64,
    pub checksum_errors: u64,
    pub scrub_age_days: Option<f64>,
    pub scrub_in_progress: bool,
    pub scrub_errors: Option<u64>,
}

/// Parses `zpool status` output across one or more pools using `now` to compute `scrub_age_days`.
#[must_use]
pub fn parse_zpool_status(raw: &str, now: DateTime<Utc>) -> BTreeMap<String, ZpoolStatusEntry> {
    let mut pools: BTreeMap<String, ZpoolStatusEntry> = BTreeMap::new();
    let mut current: Option<ZpoolStatusEntry> = None;
    let mut in_config = false;
    let mut root_errors_found = false;
    let mut leaf_read = 0_u64;
    let mut leaf_write = 0_u64;
    let mut leaf_cksum = 0_u64;

    let flush_current = |cur: Option<ZpoolStatusEntry>,
                         root_found: bool,
                         lr: u64,
                         lw: u64,
                         lc: u64,
                         map: &mut BTreeMap<String, ZpoolStatusEntry>| {
        if let Some(mut entry) = cur {
            if !root_found {
                entry.read_errors = lr;
                entry.write_errors = lw;
                entry.checksum_errors = lc;
            }
            map.insert(entry.name.clone(), entry);
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(pool_name) = trimmed.strip_prefix("pool:") {
            flush_current(
                current.take(),
                root_errors_found,
                leaf_read,
                leaf_write,
                leaf_cksum,
                &mut pools,
            );
            in_config = false;
            root_errors_found = false;
            leaf_read = 0;
            leaf_write = 0;
            leaf_cksum = 0;
            current = Some(ZpoolStatusEntry {
                name: pool_name.trim().to_string(),
                state: "UNKNOWN".to_string(),
                read_errors: 0,
                write_errors: 0,
                checksum_errors: 0,
                scrub_age_days: None,
                scrub_in_progress: false,
                scrub_errors: None,
            });
            continue;
        }

        let Some(entry) = current.as_mut() else {
            continue;
        };

        if let Some(state_val) = trimmed.strip_prefix("state:") {
            entry.state = state_val.trim().to_string();
            in_config = false;
        } else if let Some(scan_val) = trimmed.strip_prefix("scan:") {
            in_config = false;
            let scan_trimmed = scan_val.trim();
            if scan_trimmed.contains("in progress") {
                entry.scrub_in_progress = true;
            }
            if let Some(err_count) = extract_zpool_scan_errors(scan_trimmed) {
                entry.scrub_errors = Some(err_count);
            }
            if let Some(ts) = extract_timestamp_after_keyword(scan_trimmed, &[" on ", " since "]) {
                let age_days =
                    (now.signed_duration_since(ts).num_seconds() as f64) / SECONDS_PER_DAY;
                entry.scrub_age_days = Some(age_days.max(0.0));
            }
        } else if trimmed.starts_with("config:") {
            in_config = true;
        } else if trimmed.starts_with("errors:") {
            in_config = false;
        } else if in_config && !trimmed.is_empty() {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 5
                && let (Some(r), Some(w), Some(c)) = (
                    parse_u64_clean(parts[parts.len() - 3]),
                    parse_u64_clean(parts[parts.len() - 2]),
                    parse_u64_clean(parts[parts.len() - 1]),
                )
            {
                let dev_name = parts[0];
                if dev_name == entry.name {
                    entry.read_errors = r;
                    entry.write_errors = w;
                    entry.checksum_errors = c;
                    root_errors_found = true;
                } else if !is_virtual_vdev_name(dev_name) {
                    leaf_read = leaf_read.saturating_add(r);
                    leaf_write = leaf_write.saturating_add(w);
                    leaf_cksum = leaf_cksum.saturating_add(c);
                }
            }
        }
    }

    flush_current(
        current.take(),
        root_errors_found,
        leaf_read,
        leaf_write,
        leaf_cksum,
        &mut pools,
    );
    pools
}

fn is_virtual_vdev_name(name: &str) -> bool {
    let base = name.split('-').next().unwrap_or("");
    matches!(
        base,
        "mirror"
            | "raidz"
            | "raidz1"
            | "raidz2"
            | "raidz3"
            | "draid"
            | "draid1"
            | "draid2"
            | "draid3"
            | "logs"
            | "cache"
            | "spares"
            | "special"
            | "dedup"
    )
}

fn extract_zpool_scan_errors(scan_line: &str) -> Option<u64> {
    // Pattern: "... with <N> errors on ..."
    let idx = scan_line.find(" with ")?;
    let rest = &scan_line[idx + " with ".len()..];
    let num_str = rest.split_whitespace().next()?;
    parse_u64_clean(num_str)
}

/// Parsed snapshot row from `zfs list -Hp -t snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsSnapshotRow {
    pub name: String,
    pub creation_epoch_secs: Option<i64>,
    pub used_bytes: Option<u64>,
}

/// Parses `zfs list -Hp -t snapshot -o name,creation,used` output.
#[must_use]
pub fn parse_zfs_list_hp(raw: &str) -> Vec<ZfsSnapshotRow> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.is_empty() {
            continue;
        }
        let name = cols[0].trim();
        if !name.contains('@') || name.eq_ignore_ascii_case("NAME") {
            continue;
        }
        let creation_epoch_secs = cols.get(1).and_then(|s| s.trim().parse::<i64>().ok());
        let used_bytes = cols.get(2).and_then(|s| parse_u64_clean(s));
        out.push(ZfsSnapshotRow {
            name: name.to_string(),
            creation_epoch_secs,
            used_bytes,
        });
    }
    out
}

fn build_sanoid_advisory(
    pool_name: &str,
    snaps: &[ZfsSnapshotRow],
    now: DateTime<Utc>,
) -> SnapshotRetentionAdvisory {
    let snapshot_count = snaps.len();
    let now_secs = now.timestamp();

    let mut oldest_age_days: Option<f64> = None;
    let mut newest_age_days: Option<f64> = None;
    let mut total_bytes = 0_u64;
    let mut has_bytes = false;

    for s in snaps {
        if let Some(ts) = s.creation_epoch_secs {
            let age_days = ((now_secs - ts) as f64 / SECONDS_PER_DAY).max(0.0);
            oldest_age_days = Some(oldest_age_days.map_or(age_days, |cur| cur.max(age_days)));
            newest_age_days = Some(newest_age_days.map_or(age_days, |cur| cur.min(age_days)));
        }
        if let Some(b) = s.used_bytes {
            total_bytes = total_bytes.saturating_add(b);
            has_bytes = true;
        }
    }

    let excess_snapshot_count = snapshot_count.saturating_sub(EXCESS_SNAPSHOT_THRESHOLD);
    let recommended_policy =
        "Sanoid template: frequently=0, hourly=24, daily=30, monthly=3, yearly=0, autosnap=yes, autoprune=yes"
            .to_string();

    let summary = if snapshot_count == 0 {
        format!(
            "Pool '{pool_name}' has 0 ZFS snapshots; consider enabling Sanoid periodic snapshots for instant rollback."
        )
    } else if excess_snapshot_count > 0
        && oldest_age_days.is_some_and(|d| d > OLD_SNAPSHOT_WARN_DAYS)
    {
        format!(
            "Pool '{pool_name}' has {snapshot_count} snapshots (oldest {:.0}d > {OLD_SNAPSHOT_WARN_DAYS:.0}d); prune ~{excess_snapshot_count} stale snapshots with Sanoid autoprune.",
            oldest_age_days.unwrap_or(0.0)
        )
    } else if newest_age_days.is_some_and(|d| d * 24.0 > STALE_SNAPSHOT_WARN_HOURS) {
        format!(
            "Pool '{pool_name}' newest snapshot is {:.1}h old (> {STALE_SNAPSHOT_WARN_HOURS:.0}h); check Sanoid/zfs-auto-snapshot timer.",
            newest_age_days.unwrap_or(0.0) * 24.0
        )
    } else {
        format!(
            "Pool '{pool_name}' snapshot cadence healthy ({snapshot_count} snapshots retained)."
        )
    };

    SnapshotRetentionAdvisory {
        pool_name: pool_name.to_string(),
        snapshot_count,
        oldest_snapshot_age_days: oldest_age_days,
        newest_snapshot_age_days: newest_age_days,
        total_snapshot_bytes: has_bytes.then_some(total_bytes),
        excess_snapshot_count,
        recommended_policy,
        summary,
    }
}

/// Parses `/proc/spl/kstat/zfs/arcstats` to extract ARC hits, misses, hit ratio, and size.
#[must_use]
pub fn parse_zfs_arcstats(raw: &str) -> Option<ZfsArcStats> {
    let mut hits: Option<u64> = None;
    let mut misses: Option<u64> = None;
    let mut size_bytes: Option<u64> = None;
    let mut max_bytes: Option<u64> = None;

    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 {
            continue;
        }
        let Ok(val) = parts[2].parse::<u64>() else {
            continue;
        };
        match parts[0] {
            "hits" => hits = Some(val),
            "misses" => misses = Some(val),
            "size" => size_bytes = Some(val),
            "c_max" => max_bytes = Some(val),
            _ => {}
        }
    }

    let h = hits?;
    let m = misses?;
    let total = h.saturating_add(m);
    let hit_ratio_percent = if total > 0 {
        (h as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    Some(ZfsArcStats {
        hits: h,
        misses: m,
        hit_ratio_percent,
        size_bytes: size_bytes.unwrap_or(0),
        max_bytes,
    })
}

/// Extracts unique `(device, mount_point)` pairs with fstype `"btrfs"` from `/proc/mounts`.
#[must_use]
pub fn parse_btrfs_mounts(raw: &str) -> Vec<(String, String)> {
    let mut seen_devices = BTreeSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || parts[2] != "btrfs" {
            continue;
        }
        let device = parts[0].to_string();
        let mount = unescape_proc_mount_path(parts[1]);
        if seen_devices.insert(device.clone()) {
            out.push((device, mount));
        }
    }
    out
}

fn unescape_proc_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Aggregated counters parsed from `btrfs device stats`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BtrfsDeviceStats {
    pub write_io_errs: u64,
    pub read_io_errs: u64,
    pub flush_io_errs: u64,
    pub corruption_errs: u64,
    pub generation_errs: u64,
}

impl BtrfsDeviceStats {
    /// Total errors across all Btrfs device stat counters.
    #[must_use]
    pub const fn total_errors(&self) -> u64 {
        self.write_io_errs
            .saturating_add(self.read_io_errs)
            .saturating_add(self.flush_io_errs)
            .saturating_add(self.corruption_errs)
            .saturating_add(self.generation_errs)
    }
}

/// Parses `btrfs device stats <mount>` output, summing error counters across all devices.
#[must_use]
pub fn parse_btrfs_device_stats(raw: &str) -> BtrfsDeviceStats {
    let mut stats = BtrfsDeviceStats::default();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let Some(val) = parts.last().and_then(|s| parse_u64_clean(s)) else {
            continue;
        };
        let key = parts[0];
        if key.ends_with(".write_io_errs") || key == "write_io_errs" {
            stats.write_io_errs = stats.write_io_errs.saturating_add(val);
        } else if key.ends_with(".read_io_errs") || key == "read_io_errs" {
            stats.read_io_errs = stats.read_io_errs.saturating_add(val);
        } else if key.ends_with(".flush_io_errs") || key == "flush_io_errs" {
            stats.flush_io_errs = stats.flush_io_errs.saturating_add(val);
        } else if key.ends_with(".corruption_errs") || key == "corruption_errs" {
            stats.corruption_errs = stats.corruption_errs.saturating_add(val);
        } else if key.ends_with(".generation_errs") || key == "generation_errs" {
            stats.generation_errs = stats.generation_errs.saturating_add(val);
        }
    }
    stats
}

/// Parsed fields from `btrfs scrub status`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BtrfsScrubStatus {
    pub scrub_age_days: Option<f64>,
    pub scrub_in_progress: bool,
    pub scrub_errors: Option<u64>,
}

/// Parses `btrfs scrub status <mount>` output using `now` to compute scrub age in days.
#[must_use]
pub fn parse_btrfs_scrub_status(raw: &str, now: DateTime<Utc>) -> BtrfsScrubStatus {
    let mut out = BtrfsScrubStatus::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Scrub started:") {
            if let Some(ts) = parse_common_timestamp(rest.trim()) {
                let age = (now.signed_duration_since(ts).num_seconds() as f64) / SECONDS_PER_DAY;
                out.scrub_age_days = Some(age.max(0.0));
            }
        } else if let Some(rest) = trimmed.strip_prefix("Status:") {
            if rest.trim().eq_ignore_ascii_case("running") {
                out.scrub_in_progress = true;
            }
        } else if let Some(rest) = trimmed.strip_prefix("Error summary:") {
            let summary = rest.trim();
            if summary.eq_ignore_ascii_case("no errors found") {
                out.scrub_errors = Some(0);
            } else {
                let mut total = 0_u64;
                let mut saw_kv = false;
                for tok in summary.split_whitespace() {
                    if let Some((_, val)) = tok.split_once('=')
                        && let Some(n) = parse_u64_clean(val)
                    {
                        total = total.saturating_add(n);
                        saw_kv = true;
                    }
                }
                if saw_kv {
                    out.scrub_errors = Some(total);
                }
            }
        }
    }
    out
}

/// Parsed capacity, unallocated space, and data/metadata ratio fields from `btrfs filesystem usage -b`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BtrfsFilesystemUsage {
    pub device_size_bytes: Option<u64>,
    pub device_allocated_bytes: Option<u64>,
    pub unallocated_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_estimated_bytes: Option<u64>,
    pub data_ratio: Option<f64>,
    pub metadata_ratio: Option<f64>,
    pub metadata_data_ratio: Option<f64>,
}

/// Parses `btrfs filesystem usage -b <mount>` output.
#[must_use]
pub fn parse_btrfs_filesystem_usage_b(raw: &str) -> BtrfsFilesystemUsage {
    let mut out = BtrfsFilesystemUsage::default();
    let mut data_size_bytes = 0_u64;
    let mut metadata_size_bytes = 0_u64;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Device size:") {
            out.device_size_bytes = first_u64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Device allocated:") {
            out.device_allocated_bytes = first_u64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Device unallocated:") {
            out.unallocated_bytes = first_u64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Used:") {
            out.used_bytes = first_u64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Free (estimated):") {
            out.free_estimated_bytes = first_u64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Data ratio:") {
            out.data_ratio = first_f64_token(rest);
        } else if let Some(rest) = trimmed.strip_prefix("Metadata ratio:") {
            out.metadata_ratio = first_f64_token(rest);
        } else if trimmed.starts_with("Data,")
            && let Some(sz) = extract_btrfs_group_size(trimmed)
        {
            data_size_bytes = data_size_bytes.saturating_add(sz);
        } else if trimmed.starts_with("Metadata,")
            && let Some(sz) = extract_btrfs_group_size(trimmed)
        {
            metadata_size_bytes = metadata_size_bytes.saturating_add(sz);
        }
    }

    out.metadata_data_ratio = if data_size_bytes > 0 && metadata_size_bytes > 0 {
        Some(metadata_size_bytes as f64 / data_size_bytes as f64)
    } else if let (Some(m), Some(d)) = (out.metadata_ratio, out.data_ratio)
        && d > 0.0
    {
        Some(m / d)
    } else {
        None
    };

    out
}

fn extract_btrfs_group_size(line: &str) -> Option<u64> {
    let idx = line.find("Size:")?;
    let rest = &line[idx + "Size:".len()..];
    let token = rest.split([',', ' ']).next()?;
    parse_u64_clean(token)
}

fn first_u64_token(raw: &str) -> Option<u64> {
    raw.split_whitespace().next().and_then(parse_u64_clean)
}

fn first_f64_token(raw: &str) -> Option<f64> {
    raw.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

fn parse_u64_clean(raw: &str) -> Option<u64> {
    let cleaned = raw.trim().trim_end_matches('%');
    if cleaned == "-" || cleaned.is_empty() {
        return None;
    }
    cleaned.parse::<u64>().ok()
}

fn parse_percent_f64(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches('%');
    if cleaned == "-" || cleaned.is_empty() {
        return None;
    }
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn parse_ratio_f64(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches('x');
    if cleaned == "-" || cleaned.is_empty() {
        return None;
    }
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn extract_timestamp_after_keyword(line: &str, keywords: &[&str]) -> Option<DateTime<Utc>> {
    for kw in keywords {
        if let Some(idx) = line.rfind(kw) {
            let candidate = line[idx + kw.len()..].trim();
            if let Some(dt) = parse_common_timestamp(candidate) {
                return Some(dt);
            }
        }
    }
    None
}

fn parse_common_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }

    let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let formats = [
        "%a %b %e %H:%M:%S %Y",
        "%a %b %d %H:%M:%S %Y",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ];
    for candidate in [trimmed, collapsed.as_str()] {
        for fmt in formats {
            if let Ok(naive) = NaiveDateTime::parse_from_str(candidate, fmt) {
                return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    struct MockPoolRunner {
        commands: BTreeMap<String, String>,
        files: BTreeMap<String, String>,
    }

    impl MockPoolRunner {
        fn new() -> Self {
            Self {
                commands: BTreeMap::new(),
                files: BTreeMap::new(),
            }
        }

        fn with_cmd(mut self, program: &str, args: &[&str], stdout: &str) -> Self {
            let key = format!("{program} {}", args.join(" "));
            self.commands.insert(key, stdout.to_string());
            self
        }

        fn with_file(mut self, path: &str, content: &str) -> Self {
            self.files.insert(path.to_string(), content.to_string());
            self
        }
    }

    impl PoolCommandRunner for MockPoolRunner {
        fn run_command(&self, program: &str, args: &[&str]) -> Option<String> {
            let key = format!("{program} {}", args.join(" "));
            self.commands.get(&key).cloned()
        }

        fn read_file(&self, path: &Path) -> Option<String> {
            self.files
                .get(&path.to_string_lossy().into_owned())
                .cloned()
        }
    }

    #[test]
    fn zfs_pool_status_list_arcstats_and_sanoid_advisory() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).single();
        assert!(now.is_some());
        let Some(now) = now else {
            return;
        };

        let old_snap_ts = now.timestamp() - 100 * 86_400;
        let mut zfs_snaps = String::new();
        for i in 0..125 {
            let ts = old_snap_ts + i * 3600;
            zfs_snaps.push_str(&format!("tank/data@auto-{i}\t{ts}\t1048576\n"));
        }

        let runner = MockPoolRunner::new()
            .with_cmd(
                "zpool",
                &[
                    "list",
                    "-Hp",
                    "-o",
                    "name,size,alloc,free,cap,frag,dedup,health",
                ],
                "tank\t4000000000000\t1200000000000\t2800000000000\t30\t12\t1.00\tDEGRADED\n",
            )
            .with_cmd(
                "zpool",
                &["status"],
                "  pool: tank\n state: DEGRADED\n  scan: scrub repaired 0B in 01:12:00 with 2 errors on Sun Nov  1 03:00:00 2026\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        DEGRADED     1     0     2\n\t  mirror-0  DEGRADED     1     0     2\n\t    sda     ONLINE       0     0     0\n\t    sdb     DEGRADED     1     0     2\n\nerrors: Permanent errors have been detected\n",
            )
            .with_cmd(
                "zfs",
                &["list", "-Hp", "-t", "snapshot", "-o", "name,creation,used"],
                &zfs_snaps,
            )
            .with_file(
                "/proc/spl/kstat/zfs/arcstats",
                "12 1 0x01 100 40000 0 0\nname type data\nhits 4 9000\nmisses 4 1000\nsize 4 8589934592\nc_max 4 17179869184\n",
            );

        let report = inspect_storage_pools_with_at(&runner, now);
        assert_eq!(report.pools.len(), 1);
        let pool = &report.pools[0];
        assert_eq!(pool.name, "tank");
        assert_eq!(pool.kind, PoolKind::Zfs);
        assert_eq!(pool.status, PoolStatus::Degraded);
        assert_eq!(pool.read_errors, 1);
        assert_eq!(pool.write_errors, 0);
        assert_eq!(pool.checksum_errors, 2);
        assert_eq!(pool.scrub_errors, Some(2));
        assert_eq!(pool.snapshot_count, Some(125));
        assert!(
            pool.scrub_age_days
                .is_some_and(|d| (d - 38.375).abs() < 0.1)
        );
        assert!(pool.warnings.iter().any(|w| w.contains("last scrub")));

        let arc = report.zfs_arc.as_ref();
        assert!(arc.is_some());
        if let Some(arc) = arc {
            assert!((arc.hit_ratio_percent - 90.0).abs() < 1e-6);
            assert_eq!(arc.size_bytes, 8_589_934_592);
            assert_eq!(arc.max_bytes, Some(17_179_869_184));
        }

        assert_eq!(report.retention_advisories.len(), 1);
        let adv = &report.retention_advisories[0];
        assert_eq!(adv.snapshot_count, 125);
        assert_eq!(adv.excess_snapshot_count, 5);
        assert!(adv.summary.contains("prune ~5"));
    }

    #[test]
    fn btrfs_device_stats_scrub_and_unallocated_warning() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).single();
        assert!(now.is_some());
        let Some(now) = now else {
            return;
        };

        let runner = MockPoolRunner::new()
            .with_file(
                "/proc/mounts",
                "/dev/nvme0n1p2 / btrfs rw,relatime,ssd 0 0\n/dev/nvme0n1p2 /home btrfs rw,relatime,subvol=/@home 0 0\n",
            )
            .with_cmd(
                "btrfs",
                &["device", "stats", "/"],
                "[/dev/nvme0n1p2].write_io_errs    0\n[/dev/nvme0n1p2].read_io_errs     1\n[/dev/nvme0n1p2].flush_io_errs    0\n[/dev/nvme0n1p2].corruption_errs  3\n[/dev/nvme0n1p2].generation_errs  0\n",
            )
            .with_cmd(
                "btrfs",
                &["scrub", "status", "/"],
                "UUID:             1111-2222\nScrub started:    Sun Dec  6 12:00:00 2026\nStatus:           finished\nDuration:         0:05:12\nError summary:    csum=3 read=1\n",
            )
            .with_cmd(
                "btrfs",
                &["filesystem", "usage", "-b", "/"],
                "Overall:\n    Device size:                  1000000000000\n    Device allocated:              970000000000\n    Device unallocated:             30000000000\n    Used:                          800000000000\n    Free (estimated):              190000000000      (min: 100000000000)\n    Data ratio:                            1.00\n    Metadata ratio:                        2.00\nData,single: Size:900000000000, Used:760000000000\nMetadata,DUP: Size:45000000000, Used:20000000000\n",
            );

        let report = inspect_storage_pools_with_at(&runner, now);
        // Deduplicated by device: only 1 Btrfs pool probed despite 2 subvolume mounts.
        assert_eq!(report.pools.len(), 1);
        let pool = &report.pools[0];
        assert_eq!(pool.kind, PoolKind::Btrfs);
        assert_eq!(pool.status, PoolStatus::Degraded);
        assert_eq!(pool.read_errors, 1);
        assert_eq!(pool.checksum_errors, 3);
        assert_eq!(pool.scrub_errors, Some(4));
        assert!(pool.scrub_age_days.is_some_and(|d| (d - 3.0).abs() < 0.01));
        assert_eq!(pool.unallocated_bytes, Some(30_000_000_000));
        assert!(pool.unallocated_space_warning); // 3.0% < 5.0%
        assert_eq!(pool.data_ratio, Some(1.0));
        assert_eq!(pool.metadata_ratio, Some(2.0));
        assert!(
            pool.metadata_data_ratio
                .is_some_and(|r| (r - 0.05).abs() < 1e-6)
        );
        assert!(
            pool.warnings
                .iter()
                .any(|w| w.contains("unallocated space"))
        );
    }

    #[test]
    fn zfs_standard_11_column_list_parses_cleanly() {
        let raw =
            "rpool\t1099511627776\t549755813888\t549755813888\t-\t-\t8\t50\t1.00\tONLINE\t-\n";
        let entries = parse_zpool_list_hp(raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "rpool");
        assert_eq!(entries[0].size_bytes, 1_099_511_627_776);
        assert_eq!(entries[0].frag_percent, Some(8.0));
        assert_eq!(entries[0].cap_percent, Some(50.0));
        assert_eq!(entries[0].dedup_ratio, Some(1.0));
        assert_eq!(entries[0].health, "ONLINE");
    }
}
