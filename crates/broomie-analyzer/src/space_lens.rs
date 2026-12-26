//! Space-lens visualization classification, OS/APFS volume space breakdown, and collector basket.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};

use crate::disk_tree::{DiskTreeNode, DiskTreeScanExtras, NodeProvenanceFlags};
use crate::reflink::{WORKTREE_DEPENDENCY_DIR_NAMES, resolve_git_common_dir};

const VOLUME_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const VOLUME_PROBE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Coloring mode used by disk space treemap/sunburst views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiskColorMode {
    /// Color entries by file category ([`FileVisualCategory`]).
    ByType,
    /// Color entries by modification age ([`FileAgeBucket`]).
    ByAge,
    /// Color entries by relative size gradient.
    BySize,
}

/// Byte accounting basis used by Space Lens 3.0 views (`Treemap`, `Sunburst`, `FlatFiles`,
/// `AgeMatrix`, `MimeHistogram`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DiskSizeBasis {
    /// Physical blocks allocated on disk (`size_bytes`).
    #[default]
    Allocated,
    /// Logical/apparent byte length (`apparent_bytes`).
    Apparent,
}

impl DiskSizeBasis {
    /// Returns the byte count for `node` under this sizing basis.
    #[must_use]
    pub const fn node_bytes(self, node: &DiskTreeNode) -> u64 {
        match self {
            Self::Allocated => node.size_bytes,
            Self::Apparent => node.apparent_bytes,
        }
    }
}

/// Visual file type category for space-lens treemap and collector basket items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileVisualCategory {
    /// Video, audio, and image assets.
    Media,
    /// Compressed archives and disk images (`.zip`, `.tar`, `.dmg`, `.iso`).
    Archive,
    /// Source code, scripts, and structured config/markup files.
    Code,
    /// Documents, spreadsheets, presentations, and PDFs.
    Document,
    /// Application bundles, executables, and native libraries.
    AppOrBinary,
    /// Logs, caches, temporary files, and swap artifacts.
    SystemOrCache,
    /// Any other file or directory.
    Other,
}

/// Age bucket relative to an inspection reference timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileAgeBucket {
    /// Modified less than 30 days ago.
    FreshLt30d,
    /// Modified 30 to 179 days ago.
    Recent30To180d,
    /// Modified 180 to 364 days ago.
    Aging180To365d,
    /// Modified 365+ days ago.
    StaleGt1y,
    /// Modification timestamp unavailable.
    Unknown,
}

fn ext_matches_ascii_lower(ext: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|c| ext.eq_ignore_ascii_case(c))
}

fn ends_with_ignore_ascii_case(s: &str, suffix_lower: &str) -> bool {
    let sb = s.as_bytes();
    let nb = suffix_lower.as_bytes();
    sb.len() >= nb.len() && sb[sb.len() - nb.len()..].eq_ignore_ascii_case(nb)
}

fn is_cache_or_temp_dir_name(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("caches")
        || seg.eq_ignore_ascii_case(".cache")
        || seg.eq_ignore_ascii_case("tmp")
        || seg.eq_ignore_ascii_case("temp")
}

fn has_cache_or_temp_parent_segment(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut saw_prefix_or_sep = false;
    for comp in parent.components() {
        match comp {
            std::path::Component::RootDir
            | std::path::Component::Prefix(_)
            | std::path::Component::CurDir
            | std::path::Component::ParentDir => {
                saw_prefix_or_sep = true;
            }
            std::path::Component::Normal(seg) => {
                if let Some(s) = seg.to_str() {
                    if !cfg!(windows) && s.contains('\\') {
                        for part in s.split('\\').filter(|p| !p.is_empty()) {
                            if saw_prefix_or_sep && is_cache_or_temp_dir_name(part) {
                                return true;
                            }
                            saw_prefix_or_sep = true;
                        }
                        continue;
                    }
                    if saw_prefix_or_sep && is_cache_or_temp_dir_name(s) {
                        return true;
                    }
                }
                saw_prefix_or_sep = true;
            }
        }
    }
    false
}

/// Classifies `path` into a [`FileVisualCategory`] using extension and path heuristics.
#[must_use]
pub fn classify_file_visual_category(path: &Path) -> FileVisualCategory {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext_matches_ascii_lower(
            ext,
            &[
                "mp4", "mov", "mkv", "avi", "webm", "m4v", "flv", "wmv", "mp3", "wav", "flac",
                "aac", "ogg", "m4a", "opus", "aiff", "jpg", "jpeg", "png", "gif", "webp", "heic",
                "heif", "tiff", "tif", "bmp", "raw", "cr2", "nef", "arw", "svg", "psd",
            ],
        ) {
            return FileVisualCategory::Media;
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "zip", "tar", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "dmg", "iso", "img",
                "pkg", "cab", "lz4", "qcow2", "vhdx", "vmdk", "vdi", "whl", "crate",
            ],
        ) {
            return FileVisualCategory::Archive;
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "rs", "py", "js", "jsx", "mjs", "cjs", "ts", "tsx", "go", "c", "h", "cc", "cpp",
                "cxx", "hpp", "java", "kt", "kts", "swift", "rb", "php", "sh", "bash", "zsh",
                "fish", "ps1", "sql", "html", "htm", "css", "scss", "sass", "less", "json", "yaml",
                "yml", "toml", "xml", "ini", "lock", "vue", "svelte", "lua", "zig", "ex", "exs",
                "erl", "hs", "ml", "r", "dart",
            ],
        ) {
            return FileVisualCategory::Code;
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md", "markdown", "rtf",
                "csv", "tsv", "odt", "ods", "odp", "pages", "numbers", "key", "epub", "tex",
            ],
        ) {
            return FileVisualCategory::Document;
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "app",
                "exe",
                "msi",
                "msix",
                "appx",
                "dll",
                "so",
                "dylib",
                "deb",
                "rpm",
                "appimage",
                "apk",
                "ipa",
                "wasm",
                "bin",
                "elf",
                "sys",
                "kext",
                "gguf",
                "safetensors",
                "onnx",
                "pt",
                "ckpt",
            ],
        ) {
            return FileVisualCategory::AppOrBinary;
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "log",
                "tmp",
                "temp",
                "bak",
                "old",
                "cache",
                "swp",
                "swo",
                "part",
                "crdownload",
                "dmp",
                "etl",
                "ds_store",
            ],
        ) {
            return FileVisualCategory::SystemOrCache;
        }
    }

    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|fname| ends_with_ignore_ascii_case(fname, ".ds_store"))
        || has_cache_or_temp_parent_segment(path)
    {
        return FileVisualCategory::SystemOrCache;
    }

    FileVisualCategory::Other
}

/// Classifies `modified_at` into a [`FileAgeBucket`] relative to `now`.
#[must_use]
pub fn classify_file_age_bucket(
    modified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> FileAgeBucket {
    let Some(ts) = modified_at else {
        return FileAgeBucket::Unknown;
    };
    let age_days = now.signed_duration_since(ts).num_days();
    if age_days < 30 {
        FileAgeBucket::FreshLt30d
    } else if age_days < 180 {
        FileAgeBucket::Recent30To180d
    } else if age_days < 365 {
        FileAgeBucket::Aging180To365d
    } else {
        FileAgeBucket::StaleGt1y
    }
}

/// A single APFS local Time Machine / OS update snapshot entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsLocalSnapshotEntry {
    /// Snapshot name (e.g. `com.apple.TimeMachine.2025-11-10-120304.local`).
    pub name: String,
    /// Extracted timestamp token if present in the snapshot name.
    pub timestamp: Option<String>,
    /// Optional estimated size in bytes if reported by OS tooling.
    pub estimated_bytes: Option<u64>,
}

/// APFS container-level storage accounting parsed from `diskutil apfs list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsContainerAccounting {
    /// Total container capacity ceiling in bytes.
    pub container_capacity_bytes: u64,
    /// Unallocated free space in the APFS container in bytes.
    pub container_free_bytes: u64,
    /// Bytes consumed by the target APFS volume.
    pub target_volume_used_bytes: u64,
    /// Bytes consumed by sibling APFS volumes sharing the same container.
    pub other_volumes_bytes: u64,
    /// Purgeable space reported for the volume/container in bytes.
    pub purgeable_bytes: u64,
    /// Total snapshot space reported inside the container in bytes.
    pub local_snapshots_bytes: u64,
}

/// Full accounting reconciliation explaining the gap between OS volume used bytes and
/// scanned filesystem tree totals.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HiddenSpaceReconciliation {
    /// OS-reported used bytes on the volume.
    pub volume_used_bytes: u64,
    /// Total physical allocated bytes in the scanned tree.
    pub scanned_allocated_bytes: u64,
    /// Total logical/apparent bytes in the scanned tree.
    pub scanned_apparent_bytes: u64,
    /// Bytes pinned by OS/filesystem snapshots (APFS local snapshots, Btrfs/Snapper, VSS).
    pub os_snapshots_bytes: u64,
    /// OS purgeable space in bytes (e.g., macOS APFS purgeable).
    pub purgeable_bytes: u64,
    /// Bytes consumed by sibling volumes in the same container/pool.
    pub other_volumes_bytes: u64,
    /// Number of directories that failed with `EACCES`/`EPERM`.
    pub permission_denied_count: u64,
    /// Estimated or attributed bytes inside permission-denied directories.
    pub permission_denied_estimated_bytes: u64,
    /// Signed delta between apparent and allocated bytes (`apparent - allocated`) driven by
    /// sparse files, APFS clones, hardlinks, and cloud placeholders.
    #[serde(with = "crate::serde_i128_compat")]
    pub sparse_clone_hardlink_delta_bytes: i128,
    /// Apparent size of cloud-only placeholders occupying 0 local physical bytes.
    pub cloud_placeholder_apparent_bytes: u64,
    /// Remaining `volume_used_bytes` not explained by scanned tree or accounted buckets.
    pub unexplained_residual_bytes: u64,
    /// Percentage of `volume_used_bytes` accounted for (`0.0..=100.0`).
    pub reconciled_percent: f32,
    /// `true` when `|scanned_allocated - volume_used| > volume_used / 10 && > 1 GiB`.
    pub has_significant_discrepancy: bool,
}

/// Computes a [`HiddenSpaceReconciliation`] from OS volume usage and scanned tree metrics.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn reconcile_volume_space(
    volume_used_bytes: u64,
    scanned_allocated_bytes: u64,
    scanned_apparent_bytes: u64,
    os_snapshots_bytes: u64,
    purgeable_bytes: u64,
    other_volumes_bytes: u64,
    permission_denied_count: u64,
    permission_denied_estimated_bytes: u64,
    cloud_placeholder_apparent_bytes: u64,
) -> HiddenSpaceReconciliation {
    const ONE_GIB: u64 = 1024 * 1024 * 1024;

    let accounted_bytes = scanned_allocated_bytes
        .saturating_add(os_snapshots_bytes)
        .saturating_add(purgeable_bytes)
        .saturating_add(other_volumes_bytes)
        .saturating_add(permission_denied_estimated_bytes);
    let unexplained_residual_bytes = volume_used_bytes.saturating_sub(accounted_bytes);
    let reconciled_percent = if volume_used_bytes == 0 {
        100.0
    } else {
        let explained = accounted_bytes.min(volume_used_bytes);
        ((explained as f64 / volume_used_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
    };
    let diff = scanned_allocated_bytes.abs_diff(volume_used_bytes);
    let has_significant_discrepancy = diff > (volume_used_bytes / 10) && diff > ONE_GIB;
    let sparse_clone_hardlink_delta_bytes =
        i128::from(scanned_apparent_bytes) - i128::from(scanned_allocated_bytes);

    HiddenSpaceReconciliation {
        volume_used_bytes,
        scanned_allocated_bytes,
        scanned_apparent_bytes,
        os_snapshots_bytes,
        purgeable_bytes,
        other_volumes_bytes,
        permission_denied_count,
        permission_denied_estimated_bytes,
        sparse_clone_hardlink_delta_bytes,
        cloud_placeholder_apparent_bytes,
        unexplained_residual_bytes,
        reconciled_percent,
        has_significant_discrepancy,
    }
}

/// Output captured from a read-only OS volume inspection command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeProbeCommandOutput {
    /// Whether the command exited with status 0.
    pub success: bool,
    /// Captured UTF-8 stdout.
    pub stdout: String,
    /// Captured UTF-8 stderr.
    pub stderr: String,
}

/// Injectable runner for read-only OS volume probes (`zfs`, `zpool`, `lvs`, `vssadmin`, procfs/sysfs).
pub trait VolumeProbeRunner {
    /// Runs a bounded, non-shell read-only probe command.
    fn run_command(&self, program: &str, args: &[&str]) -> Option<VolumeProbeCommandOutput>;

    /// Reads a small procfs/sysfs/config file as UTF-8.
    fn read_to_string(&self, path: &Path) -> Option<String>;

    /// Returns allocated disk bytes (or file length fallback) for a single system file if accessible.
    fn file_allocated_or_size_bytes(&self, path: &Path) -> Option<u64>;
}

/// Production [`VolumeProbeRunner`] backed by `broomie_platform::run_command_bounded` and `std::fs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemVolumeProbeRunner;

impl VolumeProbeRunner for SystemVolumeProbeRunner {
    fn run_command(&self, program: &str, args: &[&str]) -> Option<VolumeProbeCommandOutput> {
        let out = broomie_platform::run_command_bounded(
            program,
            args,
            &[],
            VOLUME_PROBE_TIMEOUT,
            VOLUME_PROBE_MAX_BYTES,
        )
        .ok()?;
        Some(VolumeProbeCommandOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn read_to_string(&self, path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn file_allocated_or_size_bytes(&self, path: &Path) -> Option<u64> {
        let meta = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let blocks_bytes = meta.blocks().saturating_mul(512);
            if blocks_bytes > 0 {
                return Some(blocks_bytes);
            }
        }
        Some(meta.len())
    }
}

/// Dataset-level ZFS accounting parsed from `zfs list -Hp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZfsDatasetAccounting {
    /// Full ZFS dataset name (e.g. `tank/home`).
    pub name: String,
    /// Pool name (first path component before `/`).
    pub pool: String,
    /// Mounted path if mounted (`None` for `none`/`legacy`/`-`).
    pub mountpoint: Option<PathBuf>,
    /// Total space consumed by this dataset and all descendants (`used`).
    pub used_bytes: u64,
    /// Space accessible by this dataset (`referenced`).
    pub referenced_bytes: u64,
    /// Space consumed exclusively by snapshots of this dataset (`usedbysnapshots`).
    pub used_by_snapshots_bytes: u64,
    /// Space consumed directly by this dataset (`usedbydataset`).
    pub used_by_dataset_bytes: u64,
    /// Space consumed by child datasets (`usedbychildren`).
    pub used_by_children_bytes: u64,
    /// Space reserved by `refreservation` (`usedbyrefreservation`).
    pub used_by_refreservation_bytes: u64,
    /// Space available to this dataset (`available`).
    pub available_bytes: u64,
    /// Compression ratio if reported (`compressratio`).
    pub compressratio: Option<f64>,
    /// Origin snapshot if this dataset is a ZFS clone.
    pub origin: Option<String>,
    /// `true` when `origin` is present (dataset is a clone).
    pub is_clone: bool,
}

/// Pool-level ZFS accounting parsed from `zpool list -Hp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZfsPoolAccounting {
    /// Pool name.
    pub name: String,
    /// Total pool capacity in bytes (`size`).
    pub size_bytes: u64,
    /// Allocated pool bytes (`alloc`).
    pub alloc_bytes: u64,
    /// Free pool bytes (`free`).
    pub free_bytes: u64,
    /// Pool fragmentation percentage (`frag`) if reported.
    pub fragmentation_percent: Option<u64>,
    /// Pool deduplication ratio (`dedup`) if reported.
    pub dedup_ratio: Option<f64>,
    /// Pool health state (`ONLINE`, `DEGRADED`, `FAULTED`, etc.).
    pub health: String,
}

/// ZFS Adaptive Replacement Cache (ARC) accounting parsed from `/proc/spl/kstat/zfs/arcstats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZfsArcStats {
    /// Current ARC memory footprint in bytes.
    pub size_bytes: u64,
    /// Minimum ARC target size in bytes (`c_min`).
    pub c_min_bytes: u64,
    /// Maximum ARC target size in bytes (`c_max`).
    pub c_max_bytes: u64,
    /// Cumulative ARC cache hits.
    pub hits: u64,
    /// Cumulative ARC cache misses.
    pub misses: u64,
    /// Hit ratio percentage (`0.0..=100.0`).
    pub hit_ratio_percent: f64,
}

/// Read-only ZFS dataset, pool, snapshot, clone, and ARC audit for a ZFS volume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZfsVolumeAudit {
    /// Dataset matching the inspected mount point.
    pub dataset: ZfsDatasetAccounting,
    /// Parent pool accounting if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<ZfsPoolAccounting>,
    /// Host ZFS ARC cache statistics if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arc: Option<ZfsArcStats>,
    /// Allocated pool bytes outside this dataset (`pool.alloc_bytes - dataset.used_bytes`).
    pub sibling_datasets_used_bytes: u64,
    /// Bytes shared with origin snapshot when `dataset.is_clone` is `true`
    /// (`referenced_bytes - used_by_dataset_bytes`).
    pub clone_shared_bytes: u64,
    /// Snapshot names belonging to this dataset (bounded).
    #[serde(default)]
    pub snapshot_names: Vec<String>,
}

/// Single Logical Volume entry parsed from `lvs --reportformat json --units b`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LvmThinLvEntry {
    /// Logical volume name.
    pub lv_name: String,
    /// Volume group name.
    pub vg_name: String,
    /// LVM attribute flags (e.g. `twi-aotz--` for thin pool, `Vwi-aotz--` for thin volume).
    pub lv_attr: String,
    /// Logical volume virtual or pool physical size in bytes.
    pub lv_size_bytes: u64,
    /// Parent thin pool LV name if this is a thin volume.
    pub pool_lv: Option<String>,
    /// Data allocation percentage (`0.0..=100.0`) if reported.
    pub data_percent: Option<f64>,
    /// Metadata allocation percentage (`0.0..=100.0`) if reported.
    pub metadata_percent: Option<f64>,
    /// Metadata LV size in bytes if reported (`lv_metadata_size`).
    pub metadata_size_bytes: Option<u64>,
    /// Device path (`/dev/<vg>/<lv>`), if present in report.
    pub lv_path: Option<String>,
    /// Device-mapper path (`/dev/mapper/<vg>-<lv>`), if present in report.
    pub lv_dm_path: Option<String>,
}

impl LvmThinLvEntry {
    /// Returns `true` when `lv_attr` identifies a thin pool (`'t'`).
    #[must_use]
    pub fn is_thin_pool(&self) -> bool {
        self.lv_attr.starts_with('t')
    }

    /// Returns `true` when `lv_attr` identifies a thin volume (`'V'`).
    #[must_use]
    pub fn is_thin_volume(&self) -> bool {
        self.lv_attr.starts_with('V')
    }

    /// Estimated physical allocated data bytes (`lv_size_bytes * data_percent / 100`).
    #[must_use]
    pub fn allocated_data_bytes(&self) -> u64 {
        let Some(pct) = self.data_percent else {
            return 0;
        };
        if !pct.is_finite() || pct <= 0.0 {
            return 0;
        }
        ((self.lv_size_bytes as f64) * (pct.clamp(0.0, 100.0) / 100.0)).round() as u64
    }

    /// Estimated physical allocated metadata bytes (`metadata_size_bytes * metadata_percent / 100`).
    #[must_use]
    pub fn allocated_metadata_bytes(&self) -> Option<u64> {
        let total = self.metadata_size_bytes?;
        let pct = self.metadata_percent?;
        if !pct.is_finite() || pct < 0.0 {
            return None;
        }
        Some(((total as f64) * (pct.clamp(0.0, 100.0) / 100.0)).round() as u64)
    }
}

/// LVM thin-pool data/metadata allocation and virtual-vs-physical accounting for a mounted thin LV.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LvmThinVolumeAudit {
    /// Volume group name.
    pub vg_name: String,
    /// Mounted thin logical volume name.
    pub lv_name: String,
    /// Backing thin pool LV name.
    pub pool_name: String,
    /// Virtual provisioned size of the mounted thin LV in bytes.
    pub lv_virtual_bytes: u64,
    /// Data allocation percentage of the mounted thin LV (`0.0..=100.0`).
    pub lv_data_percent: Option<f64>,
    /// Physical pool bytes allocated by this thin LV.
    pub lv_physical_allocated_bytes: u64,
    /// Total physical data capacity of the backing thin pool in bytes.
    pub pool_physical_bytes: u64,
    /// Percentage of the thin pool's data space currently allocated (`0.0..=100.0`).
    pub pool_data_percent: Option<f64>,
    /// Total physical data bytes allocated across the entire thin pool.
    pub pool_data_allocated_bytes: u64,
    /// Total metadata capacity of the thin pool in bytes if reported.
    pub pool_metadata_bytes: Option<u64>,
    /// Percentage of the thin pool's metadata space currently allocated (`0.0..=100.0`).
    pub pool_metadata_percent: Option<f64>,
    /// Physical metadata bytes allocated in the thin pool if computable.
    pub pool_metadata_allocated_bytes: Option<u64>,
    /// Sum of virtual sizes across all thin LVs sharing this pool.
    pub pool_total_virtual_bytes: u64,
    /// Thin pool virtual overcommit ratio (`pool_total_virtual_bytes / pool_physical_bytes`).
    pub overcommit_ratio: f64,
    /// `true` when total virtual thin LV sizes exceed the pool's physical data capacity.
    pub is_overcommitted: bool,
    /// Number of other thin LVs sharing the same thin pool.
    pub sibling_thin_volumes_count: usize,
    /// Physical pool allocation minus scanned filesystem bytes (snapshot/untrimmed block slack).
    pub unmapped_or_snapshot_delta_bytes: u64,
}

/// Windows volume filesystem, VSS shadow copy, and kernel system-file accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsVolumeAccounting {
    /// Detected Windows volume filesystem (`NTFS`, `ReFS`, `exFAT`, `FAT32`, etc.).
    pub filesystem: String,
    /// Used Volume Shadow Copy (VSS) diff-area storage bytes reported by `vssadmin`.
    pub vss_used_bytes: u64,
    /// Allocated Volume Shadow Copy (VSS) diff-area storage bytes reported by `vssadmin`.
    pub vss_allocated_bytes: u64,
    /// Maximum Volume Shadow Copy storage limit in bytes, if bounded.
    pub vss_max_bytes: Option<u64>,
    /// Size of `<drive>\pagefile.sys` in bytes (`0` if absent).
    pub pagefile_bytes: u64,
    /// Size of `<drive>\hiberfil.sys` in bytes (`0` if absent).
    pub hiberfil_bytes: u64,
    /// Size of `<drive>\swapfile.sys` in bytes (`0` if absent).
    pub swapfile_bytes: u64,
    /// Combined bytes of `pagefile.sys`, `hiberfil.sys`, and `swapfile.sys`.
    pub system_paging_total_bytes: u64,
    /// Subset of `system_paging_total_bytes` not already included in the scanned tree.
    pub system_paging_unaccounted_bytes: u64,
}

/// Reconciled disk usage breakdown explaining gaps between scanned files and OS volume usage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VolumeSpaceBreakdown {
    /// Volume mount point or root drive path.
    pub mount_point: PathBuf,
    /// Filesystem device or identifier string.
    pub filesystem: String,
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// OS-reported used bytes on the volume.
    pub used_bytes: u64,
    /// OS-reported available bytes on the volume.
    pub available_bytes: u64,
    /// Bytes directly accounted for by the filesystem scan.
    pub scanned_bytes: u64,
    /// macOS purgeable space in bytes.
    pub purgeable_bytes: u64,
    /// Bytes pinned by APFS local snapshots.
    pub apfs_local_snapshots_bytes: u64,
    /// Individual APFS local snapshot entries discovered via `tmutil`.
    pub apfs_snapshots: Vec<ApfsLocalSnapshotEntry>,
    /// Bytes consumed by sibling volumes in the same APFS container.
    pub container_other_volumes_bytes: u64,
    /// Remaining `used_bytes` not explained by scanned files, purgeable, snapshots, or siblings.
    pub unreadable_or_hidden_bytes: u64,
    /// Apparent size of cloud-only placeholders (`SF_DATALESS` / Cloud Filter) occupying 0 local bytes.
    pub cloud_placeholder_apparent_bytes: u64,
    /// Human-readable explanatory notes for UI/CLI display.
    pub notes: Vec<String>,
    /// Read-only Linux Btrfs metadata chunk & Snapper audit when the inspected mount is Btrfs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs_audit: Option<crate::btrfs::BtrfsVolumeAudit>,
    /// Read-only ZFS dataset, pool, snapshot, clone, and ARC audit when the inspected mount is ZFS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zfs_audit: Option<ZfsVolumeAudit>,
    /// Read-only LVM thin-pool data/metadata & virtual-vs-physical audit when mounted on a thin LV.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lvm_thin_audit: Option<LvmThinVolumeAudit>,
    /// Windows filesystem, VSS shadow copy, and pagefile/hiberfil/swapfile accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_accounting: Option<WindowsVolumeAccounting>,
    /// Detailed hidden-space reconciliation breakdown.
    #[serde(default)]
    pub reconciliation: Option<HiddenSpaceReconciliation>,
}

fn extract_tm_timestamp(name: &str) -> Option<String> {
    // Pattern: `com.apple.TimeMachine.2025-11-10-120304.local`
    let after = name.strip_prefix("com.apple.TimeMachine.")?;
    let ts_part = after.split('.').next()?.trim();
    if ts_part.len() >= 10 && ts_part.chars().take(4).all(|c| c.is_ascii_digit()) {
        Some(ts_part.to_string())
    } else {
        None
    }
}

/// Parses `tmutil listlocalsnapshots <mount>` output into [`ApfsLocalSnapshotEntry`] records.
#[must_use]
pub fn parse_tmutil_local_snapshots(raw: &str) -> Vec<ApfsLocalSnapshotEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Snapshots for ")
            || trimmed.starts_with("No local snapshots")
        {
            continue;
        }
        let name = trimmed.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() || !name.contains('.') {
            continue;
        }
        let timestamp = extract_tm_timestamp(name);
        entries.push(ApfsLocalSnapshotEntry {
            name: name.to_string(),
            timestamp,
            estimated_bytes: None,
        });
    }
    entries
}

fn parse_bytes_after_colon(line: &str) -> Option<u64> {
    let (_, rhs) = line.split_once(':')?;
    let trimmed = rhs.trim();
    // Common `diskutil apfs list` format: `494384795648 B (494.4 GB)`
    let first_tok = trimmed.split_whitespace().next()?;
    if let Ok(val) = first_tok.replace(',', "").parse::<u64>()
        && trimmed.contains(" B")
    {
        return Some(val);
    }
    // Fallback: parse `(123.4 GB)` or `123456`
    if let Ok(val) = first_tok.parse::<u64>() {
        return Some(val);
    }
    None
}

#[derive(Default)]
struct ParsedVolume {
    mount_point: Option<String>,
    consumed_bytes: u64,
    snapshot_bytes: u64,
    purgeable_bytes: u64,
}

#[derive(Default)]
struct ParsedContainer {
    capacity_bytes: u64,
    free_bytes: u64,
    in_use_by_volumes: u64,
    volumes: Vec<ParsedVolume>,
}

fn match_mount_score(vol_mount: &str, target_mount: &str) -> Option<usize> {
    let norm_vol = vol_mount.trim_end_matches('/');
    let norm_vol = if norm_vol.is_empty() { "/" } else { norm_vol };
    let norm_target = target_mount.trim_end_matches('/');
    let norm_target = if norm_target.is_empty() {
        "/"
    } else {
        norm_target
    };
    if norm_vol == norm_target {
        Some(norm_vol.len() + 10_000)
    } else if norm_vol == "/" {
        Some(1)
    } else if norm_target.starts_with(norm_vol)
        && norm_target.as_bytes().get(norm_vol.len()) == Some(&b'/')
    {
        Some(norm_vol.len())
    } else {
        None
    }
}

/// Parses `diskutil apfs list` text output into [`ApfsContainerAccounting`].
///
/// When `target_mount` is `Some`, selects the APFS container and volume best matching that mount
/// point (e.g. `"/System/Volumes/Data"` or `"/"`).
#[must_use]
pub fn parse_diskutil_apfs_list(
    raw: &str,
    target_mount: Option<&str>,
) -> Option<ApfsContainerAccounting> {
    let mut containers: Vec<ParsedContainer> = Vec::new();
    let mut cur_container: Option<ParsedContainer> = None;
    let mut cur_volume: Option<ParsedVolume> = None;

    for raw_line in raw.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches(['|', '+', '-', '>', '<'])
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Container ") {
            if let Some(mut c) = cur_container.take() {
                if let Some(v) = cur_volume.take() {
                    c.volumes.push(v);
                }
                containers.push(c);
            }
            cur_container = Some(ParsedContainer::default());
            continue;
        }
        if line.starts_with("Volume ") {
            if let Some(c) = cur_container.as_mut()
                && let Some(v) = cur_volume.take()
            {
                c.volumes.push(v);
            }
            cur_volume = Some(ParsedVolume::default());
            continue;
        }

        let Some(c) = cur_container.as_mut() else {
            continue;
        };

        if let Some(v) = cur_volume.as_mut() {
            if let Some(rhs) = line
                .strip_prefix("Mount Point:")
                .or_else(|| line.strip_prefix("Snapshot Mount Point:"))
            {
                let mp = rhs.trim();
                if !mp.is_empty() && mp != "Not Mounted" {
                    v.mount_point = Some(mp.to_string());
                }
            } else if line.starts_with("Capacity Consumed:")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.consumed_bytes = bytes;
            } else if line.starts_with("Snapshot Size:")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.snapshot_bytes = v.snapshot_bytes.saturating_add(bytes);
            } else if line.contains("Purgeable")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.purgeable_bytes = v.purgeable_bytes.saturating_add(bytes);
            }
        } else if line.starts_with("Size (Capacity Ceiling):")
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.capacity_bytes = bytes;
        } else if line.starts_with("Capacity In Use By Volumes:")
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.in_use_by_volumes = bytes;
        } else if (line.starts_with("Capacity Not Allocated:")
            || line.starts_with("Capacity Free:"))
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.free_bytes = bytes;
        }
    }

    if let Some(mut c) = cur_container.take() {
        if let Some(v) = cur_volume.take() {
            c.volumes.push(v);
        }
        containers.push(c);
    }

    if containers.is_empty() {
        return None;
    }

    let mut chosen_c_idx = 0usize;
    let mut chosen_v_idx: Option<usize> = None;
    let mut best_score = 0usize;

    if let Some(target) = target_mount {
        for (ci, c) in containers.iter().enumerate() {
            for (vi, v) in c.volumes.iter().enumerate() {
                if let Some(mp) = v.mount_point.as_deref()
                    && let Some(score) = match_mount_score(mp, target)
                    && score > best_score
                {
                    best_score = score;
                    chosen_c_idx = ci;
                    chosen_v_idx = Some(vi);
                }
            }
        }
    }

    let container = &containers[chosen_c_idx];
    if container.capacity_bytes == 0 && container.volumes.is_empty() {
        return None;
    }

    let target_idx = chosen_v_idx.or_else(|| (!container.volumes.is_empty()).then_some(0));
    let target_volume_used_bytes = target_idx
        .map(|vi| container.volumes[vi].consumed_bytes)
        .unwrap_or(container.in_use_by_volumes);

    let sum_other_vols: u64 = container
        .volumes
        .iter()
        .enumerate()
        .filter(|(vi, _)| Some(*vi) != target_idx)
        .map(|(_, v)| v.consumed_bytes)
        .fold(0u64, u64::saturating_add);

    let other_volumes_bytes = if sum_other_vols > 0 {
        sum_other_vols
    } else {
        container
            .in_use_by_volumes
            .saturating_sub(target_volume_used_bytes)
    };

    let purgeable_bytes: u64 = container
        .volumes
        .iter()
        .map(|v| v.purgeable_bytes)
        .fold(0u64, u64::saturating_add);
    let local_snapshots_bytes: u64 = container
        .volumes
        .iter()
        .map(|v| v.snapshot_bytes)
        .fold(0u64, u64::saturating_add);

    let container_free_bytes = if container.free_bytes > 0 {
        container.free_bytes
    } else {
        container
            .capacity_bytes
            .saturating_sub(container.in_use_by_volumes)
    };

    Some(ApfsContainerAccounting {
        container_capacity_bytes: container.capacity_bytes,
        container_free_bytes,
        target_volume_used_bytes,
        other_volumes_bytes,
        purgeable_bytes,
        local_snapshots_bytes,
    })
}

/// Parses a `df -Pk` line (or `df -Pk` stdout containing a header and data row) into
/// `(filesystem, total_bytes, used_bytes, available_bytes, mount_point)`.
#[must_use]
pub fn parse_df_pk_line(raw: &str) -> Option<(String, u64, u64, u64, PathBuf)> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Filesystem ") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 6 {
            continue;
        }
        // Locate the `<N>%` Capacity column so spaces in filesystem or mount point still parse.
        let Some(pct_idx) = tokens.iter().rposition(|tok| {
            tok.ends_with('%')
                && tok.len() >= 2
                && tok[..tok.len() - 1].chars().all(|c| c.is_ascii_digit())
        }) else {
            continue;
        };
        if pct_idx < 4 || pct_idx + 1 >= tokens.len() {
            continue;
        }
        let Ok(total_kb) = tokens[pct_idx - 3].parse::<u64>() else {
            continue;
        };
        let Ok(used_kb) = tokens[pct_idx - 2].parse::<u64>() else {
            continue;
        };
        let Ok(avail_kb) = tokens[pct_idx - 1].parse::<u64>() else {
            continue;
        };
        let filesystem = tokens[..pct_idx - 3].join(" ");
        let mount_point = PathBuf::from(tokens[pct_idx + 1..].join(" "));
        return Some((
            filesystem,
            total_kb.saturating_mul(1024),
            used_kb.saturating_mul(1024),
            avail_kb.saturating_mul(1024),
            mount_point,
        ));
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unescape_mountinfo_field(raw: &str) -> String {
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

#[cfg(target_os = "linux")]
fn resolve_linux_mount_info(root: &Path) -> Option<(String, PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let target_dev = std::fs::metadata(&canonical).ok().map(|m| {
        let dev = m.dev();
        format!("{}:{}", libc::major(dev), libc::minor(dev))
    });
    let raw = std::fs::read_to_string("/proc/self/mountinfo").ok()?;

    let mut best: Option<(usize, bool, String, PathBuf)> = None;
    for line in raw.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_cols: Vec<&str> = pre.split(' ').collect();
        if pre_cols.len() < 5 {
            continue;
        }
        let dev_maj_min = pre_cols[2];
        let mp_str = unescape_mountinfo_field(pre_cols[4]);
        let mp = PathBuf::from(&mp_str);
        if !canonical.starts_with(&mp) {
            continue;
        }
        let mut post_cols = post.split(' ');
        let fstype = post_cols.next().unwrap_or_default();
        let source = post_cols.next().unwrap_or_default();
        let fs_label = if !source.is_empty() && source != "none" {
            unescape_mountinfo_field(source)
        } else if !fstype.is_empty() {
            fstype.to_string()
        } else {
            "linux".to_string()
        };
        let dev_matches = target_dev.as_deref() == Some(dev_maj_min);
        let len = mp_str.len();
        let replace = match &best {
            None => true,
            Some((best_len, best_dev, _, _)) => {
                (dev_matches && !*best_dev) || (dev_matches == *best_dev && len > *best_len)
            }
        };
        if replace {
            best = Some((len, dev_matches, fs_label, mp));
        }
    }

    best.map(|(_, _, fs, mp)| (fs, mp))
}

#[cfg(target_os = "macos")]
fn resolve_macos_mount_info(root: &Path) -> Option<(String, PathBuf)> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let bytes = root.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    let mut c_path = Vec::with_capacity(bytes.len() + 1);
    c_path.extend_from_slice(bytes);
    c_path.push(0);

    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c_path` is a NUL-terminated path and `sfs` points to valid `libc::statfs` storage.
    let rc = unsafe { libc::statfs(c_path.as_ptr().cast(), sfs.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `statfs` returned 0, so `sfs` is initialized.
    let sfs = unsafe { sfs.assume_init() };
    // SAFETY: `f_mntonname` and `f_mntfromname`/`f_fstypename` are NUL-terminated C strings in `statfs`.
    let (mp, fs) = unsafe {
        let on = CStr::from_ptr(sfs.f_mntonname.as_ptr())
            .to_string_lossy()
            .into_owned();
        let from = CStr::from_ptr(sfs.f_mntfromname.as_ptr())
            .to_string_lossy()
            .into_owned();
        let fstype = CStr::from_ptr(sfs.f_fstypename.as_ptr())
            .to_string_lossy()
            .into_owned();
        let label = if !from.is_empty() { from } else { fstype };
        (PathBuf::from(on), label)
    };
    Some((fs, mp))
}

#[cfg_attr(not(unix), allow(dead_code))]
const fn statvfs_block_unit(fragment_size: u64, block_size: u64) -> u64 {
    if fragment_size > 0 {
        fragment_size
    } else if block_size > 0 {
        block_size
    } else {
        1
    }
}

#[cfg(unix)]
fn probe_unix_statvfs(root: &Path) -> Option<(String, u64, u64, u64, PathBuf)> {
    let st = nix::sys::statvfs::statvfs(root).ok()?;
    #[allow(clippy::unnecessary_cast)]
    let unit = statvfs_block_unit(st.fragment_size() as u64, st.block_size() as u64);
    #[allow(clippy::unnecessary_cast)]
    let total_bytes = (st.blocks() as u64).saturating_mul(unit);
    #[allow(clippy::unnecessary_cast)]
    let free_bytes = (st.blocks_free() as u64).saturating_mul(unit);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    #[allow(clippy::unnecessary_cast)]
    let available_bytes = (st.blocks_available() as u64).saturating_mul(unit);

    #[cfg(target_os = "linux")]
    let (filesystem, mount_point) =
        resolve_linux_mount_info(root).unwrap_or_else(|| ("unix".to_string(), root.to_path_buf()));
    #[cfg(target_os = "macos")]
    let (filesystem, mount_point) =
        resolve_macos_mount_info(root).unwrap_or_else(|| ("apfs".to_string(), root.to_path_buf()));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (filesystem, mount_point) = ("unix".to_string(), root.to_path_buf());

    Some((
        filesystem,
        total_bytes,
        used_bytes,
        available_bytes,
        mount_point,
    ))
}

/// Normalizes a Windows volume filesystem name returned by `GetVolumeInformationW`
/// (`NTFS`, `ReFS`, `exFAT`, `FAT32`, `FAT`, `UDF`, etc.).
#[must_use]
pub fn normalize_windows_filesystem_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\0');
    if trimmed.eq_ignore_ascii_case("ntfs") {
        "NTFS".to_string()
    } else if trimmed.eq_ignore_ascii_case("refs") {
        "ReFS".to_string()
    } else if trimmed.eq_ignore_ascii_case("exfat") {
        "exFAT".to_string()
    } else if trimmed.eq_ignore_ascii_case("fat32") {
        "FAT32".to_string()
    } else if trimmed.eq_ignore_ascii_case("fat") {
        "FAT".to_string()
    } else if trimmed.is_empty() {
        "NTFS".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(target_os = "windows")]
fn probe_windows_volume_root_and_fs(root: &Path) -> (PathBuf, String) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut vol = vec![0u16; 512];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol` has capacity for `vol.len()` code units.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) };
    let fallback_mount = || {
        let mp = root.components().take(2).collect::<PathBuf>();
        if mp.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            mp
        }
    };
    if ok == 0 {
        return (fallback_mount(), "NTFS".to_string());
    }
    let vol_nul = vol.iter().position(|&c| c == 0).unwrap_or(vol.len());
    let vol_path = String::from_utf16_lossy(&vol[..vol_nul]);
    let mount_point = if vol_path.is_empty() {
        fallback_mount()
    } else {
        PathBuf::from(&vol_path)
    };

    let mut fs_name = [0u16; 64];
    // SAFETY: `vol` is NUL-terminated by `GetVolumePathNameW` and `fs_name` is a valid UTF-16 buffer.
    let ok_info = unsafe {
        GetVolumeInformationW(
            vol.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok_info == 0 {
        return (mount_point, "NTFS".to_string());
    }
    let fs_nul = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    let raw_fs = String::from_utf16_lossy(&fs_name[..fs_nul]);
    (mount_point, normalize_windows_filesystem_name(&raw_fs))
}

#[cfg(target_os = "windows")]
fn probe_windows_volume_space(root: &Path) -> Option<(String, u64, u64, u64, PathBuf)> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = root.as_os_str().to_string_lossy().encode_utf16().collect();
    wide.push(0);
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and the three output pointers point to valid
    // stack storage for `GetDiskFreeSpaceExW`.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut free_avail,
            &raw mut total_bytes,
            &raw mut total_free,
        )
    };
    if ok == 0 || total_bytes == 0 {
        return None;
    }
    let used_bytes = total_bytes.saturating_sub(total_free);
    let (mount_point, filesystem) = probe_windows_volume_root_and_fs(root);
    Some((filesystem, total_bytes, used_bytes, free_avail, mount_point))
}

// ---------------------------------------------------------------------------
// ZFS, LVM Thin Pool, and Windows VSS / System Paging Parsers & Probes
// ---------------------------------------------------------------------------

fn parse_optional_f64_suffix(raw: &str, suffix: char) -> Option<f64> {
    let trimmed = raw.trim().trim_end_matches(suffix);
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    trimmed.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Parses `zfs list -Hp -o name,used,referenced,usedbysnapshots,usedbydataset,usedbychildren,usedbyrefreservation,available,mountpoint,origin`
/// output into [`ZfsDatasetAccounting`] records.
#[must_use]
pub fn parse_zfs_list_datasets(raw: &str) -> Vec<ZfsDatasetAccounting> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 9 {
            continue;
        }
        let name = cols[0].trim();
        if name.is_empty() || name == "NAME" {
            continue;
        }
        let Ok(used_bytes) = cols[1].trim().parse::<u64>() else {
            continue;
        };
        let Ok(referenced_bytes) = cols[2].trim().parse::<u64>() else {
            continue;
        };
        let used_by_snapshots_bytes = cols[3].trim().parse::<u64>().unwrap_or(0);
        let used_by_dataset_bytes = cols[4].trim().parse::<u64>().unwrap_or(0);
        let used_by_children_bytes = cols[5].trim().parse::<u64>().unwrap_or(0);
        let used_by_refreservation_bytes = cols[6].trim().parse::<u64>().unwrap_or(0);
        let available_bytes = cols[7].trim().parse::<u64>().unwrap_or(0);
        let mp_raw = cols[8].trim();
        let mountpoint = if mp_raw.is_empty() || matches!(mp_raw, "-" | "none" | "legacy") {
            None
        } else {
            Some(PathBuf::from(mp_raw))
        };
        let origin = cols.get(9).and_then(|s| {
            let t = s.trim();
            if t.is_empty() || t == "-" {
                None
            } else {
                Some(t.to_string())
            }
        });
        let compressratio = cols.get(10).and_then(|s| parse_optional_f64_suffix(s, 'x'));
        let pool = name.split('/').next().unwrap_or(name).to_string();
        let is_clone = origin.is_some();
        out.push(ZfsDatasetAccounting {
            name: name.to_string(),
            pool,
            mountpoint,
            used_bytes,
            referenced_bytes,
            used_by_snapshots_bytes,
            used_by_dataset_bytes,
            used_by_children_bytes,
            used_by_refreservation_bytes,
            available_bytes,
            compressratio,
            origin,
            is_clone,
        });
    }
    out
}

/// Parses `zfs list -Hp -t snapshot -o name` output into snapshot names (capped at 1024 entries).
#[must_use]
pub fn parse_zfs_snapshots(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.split('\t').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty() && *s != "NAME" && s.contains('@'))
        .take(1024)
        .map(str::to_string)
        .collect()
}

/// Parses `zpool list -Hp -o name,size,alloc,free,frag,dedup,health` output.
#[must_use]
pub fn parse_zpool_list(raw: &str) -> Vec<ZfsPoolAccounting> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let name = cols[0].trim();
        if name.is_empty() || name == "NAME" {
            continue;
        }
        let Ok(size_bytes) = cols[1].trim().parse::<u64>() else {
            continue;
        };
        let Ok(alloc_bytes) = cols[2].trim().parse::<u64>() else {
            continue;
        };
        let free_bytes = cols[3].trim().parse::<u64>().unwrap_or(0);
        let fragmentation_percent = cols[4].trim().trim_end_matches('%').parse::<u64>().ok();
        let dedup_ratio = parse_optional_f64_suffix(cols[5], 'x');
        let health = cols[6].trim().to_string();
        out.push(ZfsPoolAccounting {
            name: name.to_string(),
            size_bytes,
            alloc_bytes,
            free_bytes,
            fragmentation_percent,
            dedup_ratio,
            health,
        });
    }
    out
}

/// Parses `/proc/spl/kstat/zfs/arcstats` into [`ZfsArcStats`].
#[must_use]
pub fn parse_zfs_arcstats(raw: &str) -> Option<ZfsArcStats> {
    let mut size_bytes = None;
    let mut c_min_bytes = 0u64;
    let mut c_max_bytes = 0u64;
    let mut hits = 0u64;
    let mut misses = 0u64;

    for line in raw.lines() {
        let mut toks = line.split_whitespace();
        let Some(key) = toks.next() else {
            continue;
        };
        let Some(_type_col) = toks.next() else {
            continue;
        };
        let Some(val_str) = toks.next() else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "size" => size_bytes = Some(val),
            "c_min" => c_min_bytes = val,
            "c_max" => c_max_bytes = val,
            "hits" => hits = val,
            "misses" => misses = val,
            _ => {}
        }
    }

    let size_bytes = size_bytes?;
    let total = hits.saturating_add(misses);
    let hit_ratio_percent = if total == 0 {
        0.0
    } else {
        ((hits as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    };
    Some(ZfsArcStats {
        size_bytes,
        c_min_bytes,
        c_max_bytes,
        hits,
        misses,
        hit_ratio_percent,
    })
}

/// Probes ZFS dataset, pool, snapshot, clone, and ARC accounting via an injectable [`VolumeProbeRunner`].
pub fn probe_zfs_volume_audit_with(
    runner: &dyn VolumeProbeRunner,
    mount_point: &Path,
    filesystem_source: &str,
) -> Option<ZfsVolumeAudit> {
    let ds_out = runner.run_command(
        "zfs",
        &[
            "list",
            "-Hp",
            "-o",
            "name,used,referenced,usedbysnapshots,usedbydataset,usedbychildren,usedbyrefreservation,available,mountpoint,origin,compressratio",
        ],
    );
    let ds_out = match ds_out {
        Some(o) if o.success => o,
        _ => runner.run_command(
            "zfs",
            &[
                "list",
                "-Hp",
                "-o",
                "name,used,referenced,usedbysnapshots,usedbydataset,usedbychildren,usedbyrefreservation,available,mountpoint,origin",
            ],
        )?,
    };
    if !ds_out.success {
        return None;
    }

    let datasets = parse_zfs_list_datasets(&ds_out.stdout);
    let dataset = datasets
        .iter()
        .filter(|ds| {
            ds.name == filesystem_source
                || ds
                    .mountpoint
                    .as_ref()
                    .is_some_and(|mp| mp == mount_point || mount_point.starts_with(mp))
        })
        .max_by_key(|ds| {
            let exact_name = usize::from(ds.name == filesystem_source) * 10_000;
            let mp_len = ds.mountpoint.as_ref().map_or(0, |mp| mp.as_os_str().len());
            exact_name + mp_len
        })?
        .clone();

    let pool = runner
        .run_command(
            "zpool",
            &[
                "list",
                "-Hp",
                "-o",
                "name,size,alloc,free,frag,dedup,health",
            ],
        )
        .filter(|o| o.success)
        .and_then(|o| {
            parse_zpool_list(&o.stdout)
                .into_iter()
                .find(|p| p.name == dataset.pool)
        });

    let arc = runner
        .read_to_string(Path::new("/proc/spl/kstat/zfs/arcstats"))
        .and_then(|raw| parse_zfs_arcstats(&raw));

    let snapshot_names = runner
        .run_command(
            "zfs",
            &[
                "list",
                "-Hp",
                "-t",
                "snapshot",
                "-d",
                "1",
                "-o",
                "name",
                &dataset.name,
            ],
        )
        .filter(|o| o.success)
        .map(|o| parse_zfs_snapshots(&o.stdout))
        .unwrap_or_default();

    let sibling_datasets_used_bytes = pool
        .as_ref()
        .map_or(0, |p| p.alloc_bytes.saturating_sub(dataset.used_bytes));
    let clone_shared_bytes = if dataset.is_clone {
        dataset
            .referenced_bytes
            .saturating_sub(dataset.used_by_dataset_bytes)
    } else {
        0
    };

    Some(ZfsVolumeAudit {
        dataset,
        pool,
        arc,
        sibling_datasets_used_bytes,
        clone_shared_bytes,
        snapshot_names,
    })
}

fn parse_lvm_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim().trim_end_matches(['B', 'b']);
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = trimmed.parse::<u64>() {
        return Some(v);
    }
    trimmed
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.round() as u64)
}

fn parse_lvm_percent(raw: &str) -> Option<f64> {
    let trimmed = raw.trim().trim_end_matches('%');
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    trimmed
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn json_str_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    obj.get(key).and_then(serde_json::Value::as_str)
}

/// Parses `lvs --reportformat json --units b` output into [`LvmThinLvEntry`] rows.
#[must_use]
pub fn parse_lvs_json(raw: &str) -> Vec<LvmThinLvEntry> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(reports) = val.get("report").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for report in reports {
        let Some(lvs) = report.get("lv").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for lv_val in lvs {
            let Some(obj) = lv_val.as_object() else {
                continue;
            };
            let Some(lv_name) = json_str_field(obj, "lv_name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(vg_name) = json_str_field(obj, "vg_name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let lv_attr = json_str_field(obj, "lv_attr")
                .unwrap_or("")
                .trim()
                .to_string();
            let Some(lv_size_bytes) = json_str_field(obj, "lv_size").and_then(parse_lvm_bytes)
            else {
                continue;
            };
            let pool_lv = json_str_field(obj, "pool_lv")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let data_percent = json_str_field(obj, "data_percent").and_then(parse_lvm_percent);
            let metadata_percent =
                json_str_field(obj, "metadata_percent").and_then(parse_lvm_percent);
            let metadata_size_bytes =
                json_str_field(obj, "lv_metadata_size").and_then(parse_lvm_bytes);
            let lv_path = json_str_field(obj, "lv_path")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let lv_dm_path = json_str_field(obj, "lv_dm_path")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            out.push(LvmThinLvEntry {
                lv_name: lv_name.to_string(),
                vg_name: vg_name.to_string(),
                lv_attr,
                lv_size_bytes,
                pool_lv,
                data_percent,
                metadata_percent,
                metadata_size_bytes,
                lv_path,
                lv_dm_path,
            });
        }
    }
    out
}

fn lvm_device_matches(entry: &LvmThinLvEntry, source_dev: &str) -> bool {
    if entry.lv_path.as_deref() == Some(source_dev)
        || entry.lv_dm_path.as_deref() == Some(source_dev)
    {
        return true;
    }
    let expected_dev = format!("/dev/{}/{}", entry.vg_name, entry.lv_name);
    if source_dev == expected_dev {
        return true;
    }
    let escaped_vg = entry.vg_name.replace('-', "--");
    let escaped_lv = entry.lv_name.replace('-', "--");
    let expected_mapper = format!("/dev/mapper/{escaped_vg}-{escaped_lv}");
    source_dev == expected_mapper
}

/// Probes LVM thin-pool data/metadata allocation and virtual-vs-physical accounting for `source_dev`.
pub fn probe_lvm_thin_volume_audit_with(
    runner: &dyn VolumeProbeRunner,
    source_dev: &str,
    scanned_bytes: u64,
) -> Option<LvmThinVolumeAudit> {
    if !source_dev.starts_with("/dev/") {
        return None;
    }
    let out = runner.run_command(
        "lvs",
        &[
            "--reportformat",
            "json",
            "--units",
            "b",
            "-o",
            "lv_name,vg_name,lv_attr,lv_size,pool_lv,data_percent,metadata_percent,lv_metadata_size,lv_path,lv_dm_path",
        ],
    )?;
    if !out.success {
        return None;
    }
    let entries = parse_lvs_json(&out.stdout);
    let target_lv = entries
        .iter()
        .find(|e| e.is_thin_volume() && lvm_device_matches(e, source_dev))?;
    let pool_name = target_lv.pool_lv.as_deref()?;
    let pool = entries
        .iter()
        .find(|e| e.is_thin_pool() && e.vg_name == target_lv.vg_name && e.lv_name == pool_name)?;

    let mut pool_total_virtual_bytes = 0u64;
    let mut sibling_thin_volumes_count = 0usize;
    for entry in &entries {
        if entry.is_thin_volume()
            && entry.vg_name == pool.vg_name
            && entry.pool_lv.as_deref() == Some(pool_name)
        {
            pool_total_virtual_bytes = pool_total_virtual_bytes.saturating_add(entry.lv_size_bytes);
            if entry.lv_name != target_lv.lv_name {
                sibling_thin_volumes_count += 1;
            }
        }
    }

    let lv_physical_allocated_bytes = target_lv.allocated_data_bytes();
    let pool_data_allocated_bytes = pool.allocated_data_bytes();
    let pool_metadata_allocated_bytes = pool.allocated_metadata_bytes();
    let overcommit_ratio = if pool.lv_size_bytes == 0 {
        0.0
    } else {
        pool_total_virtual_bytes as f64 / pool.lv_size_bytes as f64
    };
    let is_overcommitted = pool_total_virtual_bytes > pool.lv_size_bytes;
    let unmapped_or_snapshot_delta_bytes =
        lv_physical_allocated_bytes.saturating_sub(scanned_bytes);

    Some(LvmThinVolumeAudit {
        vg_name: target_lv.vg_name.clone(),
        lv_name: target_lv.lv_name.clone(),
        pool_name: pool.lv_name.clone(),
        lv_virtual_bytes: target_lv.lv_size_bytes,
        lv_data_percent: target_lv.data_percent,
        lv_physical_allocated_bytes,
        pool_physical_bytes: pool.lv_size_bytes,
        pool_data_percent: pool.data_percent,
        pool_data_allocated_bytes,
        pool_metadata_bytes: pool.metadata_size_bytes,
        pool_metadata_percent: pool.metadata_percent,
        pool_metadata_allocated_bytes,
        pool_total_virtual_bytes,
        overcommit_ratio,
        is_overcommitted,
        sibling_thin_volumes_count,
        unmapped_or_snapshot_delta_bytes,
    })
}

fn parse_vss_size_expr(rhs: &str) -> Option<u64> {
    // Prefer exact parenthesized byte count: `14.32 GB (15375982592 bytes)`
    if let Some(open) = rhs.rfind('(')
        && let Some(close) = rhs[open + 1..].find(')')
    {
        let inner = rhs[open + 1..open + 1 + close].trim();
        let num_str: String = inner
            .split_whitespace()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if !num_str.is_empty()
            && let Ok(bytes) = num_str.parse::<u64>()
        {
            return Some(bytes);
        }
    }

    let before_paren = rhs.split('(').next().unwrap_or(rhs).trim();
    let mut parts = before_paren.split_whitespace();
    let num_raw = parts.next()?.replace(',', "");
    let Ok(val) = num_raw.parse::<f64>() else {
        return None;
    };
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "b" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult).round() as u64)
}

fn extract_windows_drive_letter(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let trimmed = s.trim().trim_start_matches(r"\\?\");
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Parses `vssadmin list shadowstorage` output into `(used_bytes, allocated_bytes, max_bytes)`
/// for `target_mount` (filtering by drive letter when present).
#[must_use]
pub fn parse_vssadmin_shadowstorage(
    raw: &str,
    target_mount: &Path,
) -> Option<(u64, u64, Option<u64>)> {
    let target_drive = extract_windows_drive_letter(target_mount);
    let mut current_matches = target_drive.is_none();
    let mut used = 0u64;
    let mut allocated = 0u64;
    let mut max_bytes = None;
    let mut saw_any = false;

    let mut total_used = 0u64;
    let mut total_allocated = 0u64;
    let mut total_max: Option<u64> = None;

    let flush_block = |matches: bool,
                       u: &mut u64,
                       a: &mut u64,
                       m: &mut Option<u64>,
                       tu: &mut u64,
                       ta: &mut u64,
                       tm: &mut Option<u64>,
                       saw: &mut bool| {
        if matches && (*u > 0 || *a > 0 || m.is_some()) {
            *tu = tu.saturating_add(*u);
            *ta = ta.saturating_add(*a);
            if let Some(mv) = *m {
                *tm = Some(tm.unwrap_or(0).saturating_add(mv));
            }
            *saw = true;
        }
        *u = 0;
        *a = 0;
        *m = None;
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Shadow Copy Storage association") {
            flush_block(
                current_matches,
                &mut used,
                &mut allocated,
                &mut max_bytes,
                &mut total_used,
                &mut total_allocated,
                &mut total_max,
                &mut saw_any,
            );
            current_matches = target_drive.is_none();
            continue;
        }

        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let lhs_lower = lhs.trim().to_ascii_lowercase();
            let rhs_trim = rhs.trim();
            if lhs_lower.starts_with("for volume") {
                if let Some(drv) = target_drive {
                    let needle = format!("({drv}:)");
                    current_matches = rhs_trim.to_ascii_uppercase().contains(&needle)
                        || extract_windows_drive_letter(Path::new(rhs_trim)) == Some(drv);
                } else {
                    current_matches = true;
                }
            } else if lhs_lower.starts_with("used shadow copy storage space") {
                used = parse_vss_size_expr(rhs_trim).unwrap_or(0);
            } else if lhs_lower.starts_with("allocated shadow copy storage space") {
                allocated = parse_vss_size_expr(rhs_trim).unwrap_or(0);
            } else if lhs_lower.starts_with("maximum shadow copy storage space") {
                max_bytes = if rhs_trim.eq_ignore_ascii_case("unbounded") {
                    None
                } else {
                    parse_vss_size_expr(rhs_trim)
                };
            }
        }
    }

    flush_block(
        current_matches,
        &mut used,
        &mut allocated,
        &mut max_bytes,
        &mut total_used,
        &mut total_allocated,
        &mut total_max,
        &mut saw_any,
    );

    if saw_any {
        Some((total_used, total_allocated, total_max))
    } else {
        None
    }
}

/// Probes Windows VSS Shadow Copies and root kernel paging/hibernation files (`pagefile.sys`,
/// `hiberfil.sys`, `swapfile.sys`) via an injectable [`VolumeProbeRunner`].
pub fn probe_windows_volume_accounting_with(
    runner: &dyn VolumeProbeRunner,
    mount_point: &Path,
    filesystem: &str,
    scanned_root_filenames: Option<&HashSet<String>>,
) -> WindowsVolumeAccounting {
    let vss = runner
        .run_command("vssadmin", &["list", "shadowstorage"])
        .filter(|o| o.success)
        .and_then(|o| parse_vssadmin_shadowstorage(&o.stdout, mount_point));
    let (vss_used_bytes, vss_allocated_bytes, vss_max_bytes) = vss.unwrap_or((0, 0, None));

    let probe_sys_file = |name: &str| -> (u64, u64) {
        let size = runner
            .file_allocated_or_size_bytes(&mount_point.join(name))
            .unwrap_or(0);
        let already_scanned =
            scanned_root_filenames.is_some_and(|set| set.contains(&name.to_ascii_lowercase()));
        let unaccounted = if already_scanned { 0 } else { size };
        (size, unaccounted)
    };

    let (pagefile_bytes, pagefile_unacc) = probe_sys_file("pagefile.sys");
    let (hiberfil_bytes, hiberfil_unacc) = probe_sys_file("hiberfil.sys");
    let (swapfile_bytes, swapfile_unacc) = probe_sys_file("swapfile.sys");

    let system_paging_total_bytes = pagefile_bytes
        .saturating_add(hiberfil_bytes)
        .saturating_add(swapfile_bytes);
    let system_paging_unaccounted_bytes = pagefile_unacc
        .saturating_add(hiberfil_unacc)
        .saturating_add(swapfile_unacc);

    WindowsVolumeAccounting {
        filesystem: normalize_windows_filesystem_name(filesystem),
        vss_used_bytes,
        vss_allocated_bytes,
        vss_max_bytes,
        pagefile_bytes,
        hiberfil_bytes,
        swapfile_bytes,
        system_paging_total_bytes,
        system_paging_unaccounted_bytes,
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_linux_mount_fstype_and_source_from_raw(
    root: &Path,
    mountinfo_raw: &str,
    target_dev: Option<&str>,
) -> Option<(String, String, PathBuf)> {
    let mut best: Option<(usize, bool, String, String, PathBuf)> = None;
    for line in mountinfo_raw.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_cols: Vec<&str> = pre.split(' ').collect();
        if pre_cols.len() < 5 {
            continue;
        }
        let dev_maj_min = pre_cols[2];
        let mp_str = unescape_mountinfo_field(pre_cols[4]);
        let mp = PathBuf::from(&mp_str);
        if !root.starts_with(&mp) {
            continue;
        }
        let mut post_cols = post.split(' ');
        let fstype = post_cols.next().unwrap_or_default().to_string();
        let source = unescape_mountinfo_field(post_cols.next().unwrap_or_default());
        let dev_matches = target_dev == Some(dev_maj_min);
        let len = mp_str.len();
        let replace = match &best {
            None => true,
            Some((best_len, best_dev, _, _, _)) => {
                (dev_matches && !*best_dev) || (dev_matches == *best_dev && len > *best_len)
            }
        };
        if replace {
            best = Some((len, dev_matches, fstype, source, mp));
        }
    }
    best.map(|(_, _, fstype, source, mp)| (fstype, source, mp))
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn estimate_btrfs_snapshots_bytes(audit: &crate::btrfs::BtrfsVolumeAudit) -> u64 {
    let is_snapshot_path = |p: &str| {
        let lower = p.to_ascii_lowercase();
        lower.contains(".snapshots") || lower.contains("snapshot")
    };
    let snap_ids_from_subvols: HashSet<String> = audit
        .btrfs_subvolumes
        .iter()
        .filter(|s| is_snapshot_path(&s.path))
        .map(|s| format!("0/{}", s.id))
        .collect();

    audit
        .qgroups
        .iter()
        .filter(|qg| qg.qgroupid.starts_with("0/"))
        .filter(|qg| {
            qg.subvolume_path.as_deref().is_some_and(is_snapshot_path)
                || snap_ids_from_subvols.contains(&qg.qgroupid)
        })
        .map(|qg| qg.excl_bytes)
        .fold(0u64, u64::saturating_add)
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn collect_apfs_snapshot_probe_mounts(
    root_mount: &Path,
    diskutil_stdout: Option<&str>,
) -> Vec<PathBuf> {
    let mut mounts = Vec::new();
    let mut seen = HashSet::new();
    let push_unique = |mounts: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, p: PathBuf| {
        if seen.insert(p.clone()) {
            mounts.push(p);
        }
    };

    push_unique(&mut mounts, &mut seen, root_mount.to_path_buf());
    if root_mount == Path::new("/") {
        let data_vol = PathBuf::from("/System/Volumes/Data");
        if data_vol.exists() {
            push_unique(&mut mounts, &mut seen, data_vol);
        }
    }

    if let Some(raw) = diskutil_stdout {
        for raw_line in raw.lines() {
            let line = raw_line
                .trim()
                .trim_start_matches(['|', '+', '-', '>', '<'])
                .trim();
            if let Some(rhs) = line
                .strip_prefix("Mount Point:")
                .or_else(|| line.strip_prefix("Snapshot Mount Point:"))
            {
                let mp = rhs.trim();
                if !mp.is_empty() && mp != "Not Mounted" {
                    let p = PathBuf::from(mp);
                    if root_mount == Path::new("/") || p == root_mount || p.starts_with(root_mount)
                    {
                        push_unique(&mut mounts, &mut seen, p);
                    }
                }
            }
            if mounts.len() >= 8 {
                break;
            }
        }
    }
    mounts
}

/// Inspects volume-level storage accounting for `root` using bounded OS probes and reconciles it
/// against `scanned_bytes` and `cloud_apparent_bytes`.
#[must_use]
pub fn inspect_volume_space_breakdown(
    root: &Path,
    scanned_bytes: u64,
    cloud_apparent_bytes: u64,
) -> VolumeSpaceBreakdown {
    inspect_volume_space_breakdown_with_runner(
        &SystemVolumeProbeRunner,
        root,
        scanned_bytes,
        scanned_bytes.saturating_add(cloud_apparent_bytes),
        cloud_apparent_bytes,
        0,
        0,
        None,
        None,
    )
}

/// Inspects volume-level storage accounting for `root` using the scanned [`DiskTreeNode`] and
/// [`DiskTreeScanExtras`] so apparent sizes, cloud placeholders, and `EACCES`/`EPERM` counts are
/// faithfully wired into [`VolumeSpaceBreakdown::reconciliation`].
#[must_use]
pub fn inspect_volume_space_breakdown_from_scan(
    root: &Path,
    tree: &DiskTreeNode,
    extras: &DiskTreeScanExtras,
) -> VolumeSpaceBreakdown {
    let root_filenames: HashSet<String> = tree
        .children
        .iter()
        .filter(|c| !c.is_dir && c.size_bytes > 0)
        .map(|c| c.name.to_ascii_lowercase())
        .collect();
    inspect_volume_space_breakdown_with_runner(
        &SystemVolumeProbeRunner,
        root,
        tree.size_bytes,
        tree.apparent_bytes,
        extras.cloud_stats.placeholder_apparent_bytes,
        extras.permission_denied_count,
        0,
        Some(&root_filenames),
        None,
    )
}

/// Optional pre-seeded OS volume geometry `(filesystem, total_bytes, used_bytes, available_bytes, mount_point)`
/// used by [`inspect_volume_space_breakdown_with_runner`] for deterministic cross-OS tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeGeometryOverride {
    /// Filesystem identifier or device source (e.g. `"tank/data"`, `"NTFS"`, `"ReFS"`, `"/dev/mapper/vg0-root"`).
    pub filesystem: String,
    /// Optional explicit filesystem type (e.g. `"zfs"`, `"btrfs"`, `"ext4"`, `"NTFS"`, `"ReFS"`).
    pub fstype: Option<String>,
    /// Total volume bytes.
    pub total_bytes: u64,
    /// Used volume bytes.
    pub used_bytes: u64,
    /// Available volume bytes.
    pub available_bytes: u64,
    /// Volume mount point.
    pub mount_point: PathBuf,
}

/// Inspects volume-level storage accounting using an injectable [`VolumeProbeRunner`] and optional
/// [`VolumeGeometryOverride`] (supporting deterministic cross-OS unit tests for ZFS, LVM thin pools,
/// and Windows VSS/paging accounting).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn inspect_volume_space_breakdown_with_runner(
    runner: &dyn VolumeProbeRunner,
    root: &Path,
    scanned_bytes: u64,
    scanned_apparent_bytes: u64,
    cloud_apparent_bytes: u64,
    permission_denied_count: u64,
    permission_denied_estimated_bytes: u64,
    scanned_root_filenames: Option<&HashSet<String>>,
    geometry_override: Option<&VolumeGeometryOverride>,
) -> VolumeSpaceBreakdown {
    let mut mount_point = root.to_path_buf();
    let mut filesystem = String::new();
    let mut detected_fstype: Option<String> = None;
    let mut total_bytes = 0u64;
    let mut used_bytes = 0u64;
    let mut available_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut purgeable_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut apfs_local_snapshots_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut apfs_snapshots = Vec::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut container_other_volumes_bytes = 0u64;
    let mut notes = Vec::new();

    if let Some(ov) = geometry_override {
        filesystem = ov.filesystem.clone();
        detected_fstype = ov.fstype.clone();
        total_bytes = ov.total_bytes;
        used_bytes = ov.used_bytes;
        available_bytes = ov.available_bytes;
        mount_point = ov.mount_point.clone();
    } else {
        #[cfg(unix)]
        if let Some((fs, total, used, avail, mp)) = probe_unix_statvfs(root) {
            filesystem = fs;
            total_bytes = total;
            used_bytes = used;
            available_bytes = avail;
            mount_point = mp;
        }

        #[cfg(target_os = "windows")]
        if let Some((fs, total, used, avail, mp)) = probe_windows_volume_space(root) {
            detected_fstype = Some(fs.clone());
            filesystem = fs;
            total_bytes = total;
            used_bytes = used;
            available_bytes = avail;
            mount_point = mp;
        }
    }

    #[cfg(target_os = "linux")]
    if detected_fstype.is_none()
        && let Some(mountinfo_raw) = runner.read_to_string(Path::new("/proc/self/mountinfo"))
    {
        let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if let Some((fstype, source, mp)) =
            resolve_linux_mount_fstype_and_source_from_raw(&canonical, &mountinfo_raw, None)
        {
            detected_fstype = Some(fstype);
            if filesystem.is_empty() && !source.is_empty() {
                filesystem = source;
            }
            if mount_point == root {
                mount_point = mp;
            }
        }
    }

    #[cfg(target_os = "macos")]
    if geometry_override.is_none() {
        use std::ffi::OsStr;
        let apfs_out = broomie_platform::run_command_bounded(
            "diskutil",
            &["apfs", "list"],
            &[],
            VOLUME_PROBE_TIMEOUT,
            VOLUME_PROBE_MAX_BYTES,
        )
        .ok();
        let apfs_stdout = apfs_out
            .as_ref()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

        let probe_mounts = collect_apfs_snapshot_probe_mounts(&mount_point, apfs_stdout.as_deref());
        let mut seen_snap_names = HashSet::new();
        for probe_mp in &probe_mounts {
            if let Ok(out) = broomie_platform::run_command_bounded_os(
                "tmutil",
                &[OsStr::new("listlocalsnapshots"), probe_mp.as_os_str()],
                &[],
                VOLUME_PROBE_TIMEOUT,
                VOLUME_PROBE_MAX_BYTES,
            ) && out.status.success()
            {
                for snap in parse_tmutil_local_snapshots(&String::from_utf8_lossy(&out.stdout)) {
                    if seen_snap_names.insert(snap.name.clone()) {
                        apfs_snapshots.push(snap);
                    }
                }
            }
        }

        if let Some(ref raw_apfs) = apfs_stdout
            && let Some(acct) = parse_diskutil_apfs_list(raw_apfs, mount_point.to_str())
        {
            purgeable_bytes = acct.purgeable_bytes;
            apfs_local_snapshots_bytes = acct.local_snapshots_bytes;
            container_other_volumes_bytes = acct.other_volumes_bytes;
            if total_bytes == 0 {
                total_bytes = acct.container_capacity_bytes;
                available_bytes = acct.container_free_bytes;
                used_bytes = acct.target_volume_used_bytes;
            }
        }

        if !apfs_snapshots.is_empty() && apfs_local_snapshots_bytes == 0 {
            notes.push(format!(
                "{} APFS local snapshot(s) present; snapshot byte usage is reclaimed dynamically by macOS.",
                apfs_snapshots.len()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    let btrfs_audit = if geometry_override.is_none()
        && detected_fstype
            .as_deref()
            .is_none_or(|ft| ft.eq_ignore_ascii_case("btrfs"))
    {
        let audit = crate::btrfs::probe_btrfs_volume_audit(Some(&mount_point));
        if let Some(ref a) = audit {
            if let Some(ref meta) = a.metadata {
                let dup_info = if meta.is_dup {
                    format!(
                        " ({} physical: {} used / {} total)",
                        meta.profile_label,
                        crate::btrfs::format_btrfs_binary_bytes(meta.disk_used),
                        crate::btrfs::format_btrfs_binary_bytes(meta.disk_total),
                    )
                } else {
                    String::new()
                };
                notes.push(format!(
                    "Btrfs metadata: {} used / {} allocated ({:.1}%){dup_info}.",
                    crate::btrfs::format_btrfs_binary_bytes(meta.bytes_used),
                    crate::btrfs::format_btrfs_binary_bytes(meta.total_bytes),
                    meta.usage_percent(),
                ));
                if meta.is_bloated() {
                    notes.push(format!(
                        "Sparse Btrfs metadata chunks detected ({} logical / {} physical slack); run `sudo btrfs balance start -musage=50 {}` from Optimize to reclaim.",
                        crate::btrfs::format_btrfs_binary_bytes(meta.sparse_bytes),
                        crate::btrfs::format_btrfs_binary_bytes(meta.physical_sparse_bytes),
                        meta.mount_point.display(),
                    ));
                }
            }
            if !a.snapper_configs.is_empty() {
                let names: Vec<&str> = a.snapper_configs.iter().map(|c| c.name.as_str()).collect();
                if a.root_required_for_snapshots {
                    notes.push(format!(
                        "Snapper config(s) [{}] found; root elevation required to enumerate snapshots (`sudo snapper -c {} list`).",
                        names.join(", "),
                        names[0]
                    ));
                } else if let Some(cnt) = a.accessible_snapshot_count {
                    notes.push(format!(
                        "Snapper config(s) [{}]: {cnt} snapshot(s) detected.",
                        names.join(", ")
                    ));
                }
            }
        }
        audit
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let btrfs_audit: Option<crate::btrfs::BtrfsVolumeAudit> = None;

    let looks_zfs = detected_fstype
        .as_deref()
        .is_some_and(|ft| ft.eq_ignore_ascii_case("zfs"))
        || (!filesystem.starts_with('/') && !filesystem.is_empty() && filesystem.contains('/'));
    let zfs_audit = if looks_zfs {
        probe_zfs_volume_audit_with(runner, &mount_point, &filesystem)
    } else {
        None
    };
    if let Some(ref zfs) = zfs_audit {
        notes.push(format!(
            "ZFS dataset '{}': {} used ({} dataset, {} snapshots, {} children).",
            zfs.dataset.name,
            crate::btrfs::format_btrfs_binary_bytes(zfs.dataset.used_bytes),
            crate::btrfs::format_btrfs_binary_bytes(zfs.dataset.used_by_dataset_bytes),
            crate::btrfs::format_btrfs_binary_bytes(zfs.dataset.used_by_snapshots_bytes),
            crate::btrfs::format_btrfs_binary_bytes(zfs.dataset.used_by_children_bytes),
        ));
        if let Some(ref origin) = zfs.dataset.origin {
            notes.push(format!(
                "ZFS clone of '{origin}': {} referenced ({} shared with origin).",
                crate::btrfs::format_btrfs_binary_bytes(zfs.dataset.referenced_bytes),
                crate::btrfs::format_btrfs_binary_bytes(zfs.clone_shared_bytes),
            ));
        }
        if let Some(ref arc) = zfs.arc {
            notes.push(format!(
                "ZFS ARC cache: {} / {} max ({:.1}% hit ratio).",
                crate::btrfs::format_btrfs_binary_bytes(arc.size_bytes),
                crate::btrfs::format_btrfs_binary_bytes(arc.c_max_bytes),
                arc.hit_ratio_percent,
            ));
        }
    }

    let lvm_thin_audit = if filesystem.starts_with("/dev/") {
        probe_lvm_thin_volume_audit_with(runner, &filesystem, scanned_bytes)
    } else {
        None
    };
    if let Some(ref lvm) = lvm_thin_audit {
        notes.push(format!(
            "LVM thin LV '{}/{}' in pool '{}': {} physical allocated / {} virtual ({:.2}x pool overcommit).",
            lvm.vg_name,
            lvm.lv_name,
            lvm.pool_name,
            crate::btrfs::format_btrfs_binary_bytes(lvm.lv_physical_allocated_bytes),
            crate::btrfs::format_btrfs_binary_bytes(lvm.lv_virtual_bytes),
            lvm.overcommit_ratio,
        ));
        if lvm.is_overcommitted {
            notes.push(format!(
                "LVM thin pool '{}' is overcommitted ({} virtual across {} LVs on {} physical capacity).",
                lvm.pool_name,
                crate::btrfs::format_btrfs_binary_bytes(lvm.pool_total_virtual_bytes),
                lvm.sibling_thin_volumes_count + 1,
                crate::btrfs::format_btrfs_binary_bytes(lvm.pool_physical_bytes),
            ));
        }
    }

    let is_windows_fs = cfg!(target_os = "windows")
        || detected_fstype.as_deref().is_some_and(|ft| {
            matches!(
                ft.to_ascii_lowercase().as_str(),
                "ntfs" | "refs" | "exfat" | "fat32" | "fat"
            )
        });
    let windows_accounting = if is_windows_fs {
        let fs_label = detected_fstype
            .as_deref()
            .unwrap_or(if filesystem.is_empty() {
                "NTFS"
            } else {
                &filesystem
            });
        let win = probe_windows_volume_accounting_with(
            runner,
            &mount_point,
            fs_label,
            scanned_root_filenames,
        );
        if win.vss_allocated_bytes > 0 || win.vss_used_bytes > 0 {
            notes.push(format!(
                "Windows VSS Shadow Copies ({}): {} used / {} allocated.",
                win.filesystem,
                crate::btrfs::format_btrfs_binary_bytes(win.vss_used_bytes),
                crate::btrfs::format_btrfs_binary_bytes(win.vss_allocated_bytes),
            ));
        }
        if win.system_paging_total_bytes > 0 {
            notes.push(format!(
                "Windows system files: pagefile.sys {}, hiberfil.sys {}, swapfile.sys {}.",
                crate::btrfs::format_btrfs_binary_bytes(win.pagefile_bytes),
                crate::btrfs::format_btrfs_binary_bytes(win.hiberfil_bytes),
                crate::btrfs::format_btrfs_binary_bytes(win.swapfile_bytes),
            ));
        }
        Some(win)
    } else {
        None
    };

    let btrfs_snapshots_bytes = btrfs_audit
        .as_ref()
        .map_or(0, estimate_btrfs_snapshots_bytes);
    let zfs_snapshots_bytes = zfs_audit
        .as_ref()
        .map_or(0, |z| z.dataset.used_by_snapshots_bytes);
    let vss_snapshots_bytes = windows_accounting.as_ref().map_or(0, |w| {
        if w.vss_allocated_bytes > 0 {
            w.vss_allocated_bytes
        } else {
            w.vss_used_bytes
        }
    });
    let os_snapshots_bytes = apfs_local_snapshots_bytes
        .saturating_add(btrfs_snapshots_bytes)
        .saturating_add(zfs_snapshots_bytes)
        .saturating_add(vss_snapshots_bytes);

    let effective_permission_denied_estimated_bytes = permission_denied_estimated_bytes
        .saturating_add(
            windows_accounting
                .as_ref()
                .map_or(0, |w| w.system_paging_unaccounted_bytes),
        );

    if cloud_apparent_bytes > 0 {
        notes.push(format!(
            "Cloud-only placeholders represent {cloud_apparent_bytes} apparent bytes with 0 local disk allocation."
        ));
    }

    let accounted = scanned_bytes
        .saturating_add(purgeable_bytes)
        .saturating_add(os_snapshots_bytes)
        .saturating_add(container_other_volumes_bytes)
        .saturating_add(effective_permission_denied_estimated_bytes);
    let unreadable_or_hidden_bytes = used_bytes.saturating_sub(accounted);

    if unreadable_or_hidden_bytes > 0 {
        notes.push(
            "Remaining used space includes system-protected directories, APFS/filesystem metadata, or volumes outside the scanned root."
                .to_string(),
        );
    }

    let reconciliation = reconcile_volume_space(
        used_bytes,
        scanned_bytes,
        scanned_apparent_bytes,
        os_snapshots_bytes,
        purgeable_bytes,
        container_other_volumes_bytes,
        permission_denied_count,
        effective_permission_denied_estimated_bytes,
        cloud_apparent_bytes,
    );

    VolumeSpaceBreakdown {
        mount_point,
        filesystem,
        total_bytes,
        used_bytes,
        available_bytes,
        scanned_bytes,
        purgeable_bytes,
        apfs_local_snapshots_bytes,
        apfs_snapshots,
        container_other_volumes_bytes,
        unreadable_or_hidden_bytes,
        cloud_placeholder_apparent_bytes: cloud_apparent_bytes,
        notes,
        btrfs_audit,
        zfs_audit,
        lvm_thin_audit,
        windows_accounting,
        reconciliation: Some(reconciliation),
    }
}

/// An item staged in the space-lens [`CollectorBasket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasketItem {
    /// Path to the staged file or directory.
    pub path: PathBuf,
    /// Estimated size in bytes.
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Visual category derived from the path.
    pub category: FileVisualCategory,
}

/// Result of attempting to add a path to a [`CollectorBasket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BasketAddOutcome {
    /// Entry was added with no ancestor/descendant overlap.
    Added,
    /// Exact same path is already in the basket.
    AlreadyPresent,
    /// An ancestor directory is already in the basket, so the child is redundant.
    AlreadyCoveredByAncestor,
    /// Directory entry was added and replaced `usize` redundant descendant entries.
    ReplacedChildren(usize),
}

/// Deduplicating staging basket for files and directories selected during space-lens exploration.
///
/// Guarantees no ancestor/descendant overlap: adding a child of a staged directory is a no-op
/// (`AlreadyCoveredByAncestor`), while adding a parent directory evicts any staged descendants
/// (`ReplacedChildren(count)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorBasket {
    items: Vec<BasketItem>,
}

impl CollectorBasket {
    /// Creates an empty [`CollectorBasket`].
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Stages `path` in the basket while enforcing ancestor/descendant deduplication.
    pub fn add(
        &mut self,
        path: impl AsRef<Path>,
        size_bytes: u64,
        is_dir: bool,
    ) -> BasketAddOutcome {
        let path = path.as_ref().to_path_buf();

        if self.items.iter().any(|item| item.path == path) {
            return BasketAddOutcome::AlreadyPresent;
        }

        if self.items.iter().any(|item| {
            item.is_dir
                && path != item.path
                && broomie_platform::path_starts_with(&path, &item.path)
        }) {
            return BasketAddOutcome::AlreadyCoveredByAncestor;
        }

        let mut replaced = 0usize;
        if is_dir {
            let before = self.items.len();
            self.items.retain(|item| {
                !(item.path != path && broomie_platform::path_starts_with(&item.path, &path))
            });
            replaced = before.saturating_sub(self.items.len());
        }

        let category = classify_file_visual_category(&path);
        self.items.push(BasketItem {
            path,
            size_bytes,
            is_dir,
            category,
        });

        if replaced > 0 {
            BasketAddOutcome::ReplacedChildren(replaced)
        } else {
            BasketAddOutcome::Added
        }
    }

    /// Removes `path` from the basket, returning `true` if it was present.
    pub fn remove(&mut self, path: impl AsRef<Path>) -> bool {
        let target = path.as_ref();
        let before = self.items.len();
        self.items.retain(|item| item.path != target);
        self.items.len() != before
    }

    /// Removes all staged items from the basket.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Returns a slice of all staged [`BasketItem`] entries.
    #[must_use]
    pub fn items(&self) -> &[BasketItem] {
        &self.items
    }

    /// Returns the number of staged items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if the basket contains no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns the sum of `size_bytes` across all staged items.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .map(|item| item.size_bytes)
            .fold(0u64, u64::saturating_add)
    }
}

/// A single radial wedge in a Space Lens 3.0 Sunburst visualization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunburstArc {
    /// Entry display name (or `"Other (<N> items)"` for folded micro-slices).
    pub name: String,
    /// Full path to the underlying entry (or parent directory for folded bucket).
    pub path: PathBuf,
    /// Byte size under the selected [`DiskSizeBasis`].
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Whether this slice aggregates micro-slices below `min_angle_deg`.
    pub is_other: bool,
    /// Ring depth (`1..=max_rings`).
    pub depth: usize,
    /// Starting angle in radians (`0.0..2π`).
    pub start_angle_rad: f32,
    /// Angular width in radians (`> 0.0`).
    pub sweep_angle_rad: f32,
    /// Fraction of the root total (`0.0..=1.0`).
    pub ratio: f32,
    /// Path of the parent node owning this slice.
    pub parent_path: PathBuf,
}

/// Computes multi-ring sunburst geometry (`3–5` rings recommended, capped at 5) from `node`,
/// folding slices narrower than `min_angle_deg` per parent into `"Other (<N> items)"`.
#[must_use]
pub fn compute_sunburst_arcs(
    node: &DiskTreeNode,
    basis: DiskSizeBasis,
    max_rings: usize,
    min_angle_deg: f32,
) -> Vec<SunburstArc> {
    let rings = max_rings.min(5);
    if rings == 0 || node.children.is_empty() {
        return Vec::new();
    }

    let min_angle_rad = if min_angle_deg.is_finite() && min_angle_deg > 0.0 {
        f64::from(min_angle_deg).to_radians()
    } else {
        0.0
    };

    let root_bytes = basis.node_bytes(node).max(
        node.children
            .iter()
            .map(|c| basis.node_bytes(c))
            .fold(0u64, u64::saturating_add),
    );
    if root_bytes == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    collect_sunburst_ring(
        node,
        basis,
        1,
        rings,
        0.0,
        std::f64::consts::TAU,
        root_bytes,
        min_angle_rad,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn collect_sunburst_ring(
    parent: &DiskTreeNode,
    basis: DiskSizeBasis,
    depth: usize,
    max_rings: usize,
    parent_start: f64,
    parent_sweep: f64,
    root_bytes: u64,
    min_angle_rad: f64,
    out: &mut Vec<SunburstArc>,
) {
    if depth > max_rings || parent_sweep <= 0.0 || parent.children.is_empty() {
        return;
    }

    let mut children: Vec<(&DiskTreeNode, u64)> = parent
        .children
        .iter()
        .filter_map(|c| {
            let sz = basis.node_bytes(c);
            (sz > 0).then_some((c, sz))
        })
        .collect();
    if children.is_empty() {
        return;
    }

    children.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.name.cmp(&b.0.name)));

    let children_sum: u128 = children.iter().map(|(_, sz)| u128::from(*sz)).sum();
    if children_sum == 0 {
        return;
    }
    let children_sum_f64 = children_sum as f64;
    let parent_end = parent_start + parent_sweep;

    let mut kept: Vec<(&DiskTreeNode, u64, f64)> = Vec::new();
    let mut other_count: usize = 0;
    let mut other_bytes: u64 = 0;

    for (child, sz) in children {
        let sweep = parent_sweep * (sz as f64 / children_sum_f64);
        if sweep < min_angle_rad {
            other_count += 1;
            other_bytes = other_bytes.saturating_add(sz);
        } else {
            kept.push((child, sz, sweep));
        }
    }

    let has_other = other_count > 0 && other_bytes > 0;
    let other_sweep = if has_other {
        parent_sweep * (other_bytes as f64 / children_sum_f64)
    } else {
        0.0
    };

    let mut cursor = parent_start;
    let kept_len = kept.len();
    for (idx, (child, sz, raw_sweep)) in kept.into_iter().enumerate() {
        let is_very_last = !has_other && idx + 1 == kept_len;
        let sweep = if is_very_last {
            (parent_end - cursor).max(0.0)
        } else {
            raw_sweep.min((parent_end - cursor).max(0.0))
        };
        if sweep <= 0.0 {
            continue;
        }
        let start_f32 = cursor as f32;
        let sweep_f32 = sweep as f32;
        if sweep_f32 <= 0.0 {
            cursor += sweep;
            continue;
        }

        out.push(SunburstArc {
            name: child.name.clone(),
            path: child.path.clone(),
            size_bytes: sz,
            is_dir: child.is_dir,
            is_other: false,
            depth,
            start_angle_rad: start_f32,
            sweep_angle_rad: sweep_f32,
            ratio: (sz as f64 / root_bytes as f64) as f32,
            parent_path: parent.path.clone(),
        });

        if depth < max_rings && child.is_dir && !child.children.is_empty() {
            collect_sunburst_ring(
                child,
                basis,
                depth + 1,
                max_rings,
                cursor,
                sweep,
                root_bytes,
                min_angle_rad,
                out,
            );
        }

        cursor += sweep;
    }

    if has_other {
        let sweep = (parent_end - cursor)
            .max(0.0)
            .max(other_sweep.min(parent_end - cursor));
        let sweep_f32 = sweep as f32;
        if sweep_f32 > 0.0 {
            out.push(SunburstArc {
                name: format!("Other ({other_count} items)"),
                path: parent.path.clone(),
                size_bytes: other_bytes,
                is_dir: false,
                is_other: true,
                depth,
                start_angle_rad: cursor as f32,
                sweep_angle_rad: sweep_f32,
                ratio: (other_bytes as f64 / root_bytes as f64) as f32,
                parent_path: parent.path.clone(),
            });
        }
    }
}

/// Entry in the global Space Lens 3.0 Flat File View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatFileEntry {
    /// File basename.
    pub name: String,
    /// Full path to the file.
    pub path: PathBuf,
    /// Physical allocated bytes on disk.
    pub size_bytes: u64,
    /// Apparent file size in bytes.
    pub apparent_bytes: u64,
    /// Lowercase extension (or `"(none)"` when missing).
    pub extension: String,
    /// Visual file category.
    pub category: FileVisualCategory,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
}

/// Aggregated file extension summary across an entire scanned tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionBreakdownEntry {
    /// Lowercase extension without leading dot (or `"(none)"`).
    pub extension: String,
    /// Visual category of this extension.
    pub category: FileVisualCategory,
    /// Number of files with this extension.
    pub file_count: u64,
    /// Total bytes across files with this extension under the active [`DiskSizeBasis`].
    pub total_bytes: u64,
    /// Fraction of total tree file bytes (`0.0..=1.0`).
    pub ratio: f32,
}

#[derive(Debug, Clone)]
struct BoundedFlatEntry {
    basis_bytes: u64,
    entry: FlatFileEntry,
}

impl PartialEq for BoundedFlatEntry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for BoundedFlatEntry {}

impl PartialOrd for BoundedFlatEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BoundedFlatEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap ordered as "worst-at-top" so `peek()` is the smallest retained candidate:
        // smaller `basis_bytes` is "greater" in Rust's max-heap so it gets evicted first.
        other
            .basis_bytes
            .cmp(&self.basis_bytes)
            .then_with(|| other.entry.apparent_bytes.cmp(&self.entry.apparent_bytes))
            .then_with(|| self.entry.path.cmp(&other.entry.path))
    }
}

fn with_normalized_extension_label<R>(path: &Path, f: impl FnOnce(&str) -> R) -> R {
    const COMPOUND_TAR_EXTS: &[&str] = &["tar.gz", "tar.zst", "tar.xz", "tar.bz2", "tar.lz4"];
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()).map(str::trim) {
        for &compound in COMPOUND_TAR_EXTS {
            let suffix_len = compound.len() + 1;
            if fname.len() > suffix_len
                && fname.as_bytes()[fname.len() - suffix_len] == b'.'
                && ends_with_ignore_ascii_case(fname, compound)
            {
                return f(compound);
            }
        }
    }
    let Some(ext) = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return f("(none)");
    };
    let mut buf = [0u8; 64];
    if ext.is_ascii() && ext.len() <= buf.len() {
        for (dst, &src) in buf.iter_mut().zip(ext.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(&buf[..ext.len()]) {
            return f(lower);
        }
    }
    let owned = ext.to_ascii_lowercase();
    f(&owned)
}

fn flat_entry_qualifies(
    heap: &BinaryHeap<BoundedFlatEntry>,
    top_n: usize,
    basis_bytes: u64,
    apparent_bytes: u64,
    path: &Path,
) -> bool {
    if top_n == 0 {
        return false;
    }
    if heap.len() < top_n {
        return true;
    }
    let Some(worst) = heap.peek() else {
        return false;
    };
    match basis_bytes.cmp(&worst.basis_bytes) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match apparent_bytes.cmp(&worst.entry.apparent_bytes) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => path < worst.entry.path.as_path(),
        },
    }
}

fn push_bounded_flat_entry(
    heap: &mut BinaryHeap<BoundedFlatEntry>,
    top_n: usize,
    node: &DiskTreeNode,
    basis_bytes: u64,
    ext: &str,
    category: FileVisualCategory,
) {
    if !flat_entry_qualifies(heap, top_n, basis_bytes, node.apparent_bytes, &node.path) {
        return;
    }
    let cand = BoundedFlatEntry {
        basis_bytes,
        entry: FlatFileEntry {
            name: node.name.clone(),
            path: node.path.clone(),
            size_bytes: node.size_bytes,
            apparent_bytes: node.apparent_bytes,
            extension: ext.to_owned(),
            category,
            modified_at: node.modified_at,
        },
    };
    if heap.len() < top_n {
        heap.push(cand);
    } else if let Some(mut worst) = heap.peek_mut() {
        *worst = cand;
    }
}

fn finalize_flat_files(
    heap: BinaryHeap<BoundedFlatEntry>,
    basis: DiskSizeBasis,
) -> Vec<FlatFileEntry> {
    let mut flat_files: Vec<FlatFileEntry> = heap.into_iter().map(|b| b.entry).collect();
    flat_files.sort_by(|a, b| {
        let a_sz = match basis {
            DiskSizeBasis::Allocated => a.size_bytes,
            DiskSizeBasis::Apparent => a.apparent_bytes,
        };
        let b_sz = match basis {
            DiskSizeBasis::Allocated => b.size_bytes,
            DiskSizeBasis::Apparent => b.apparent_bytes,
        };
        b_sz.cmp(&a_sz)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    flat_files
}

fn finalize_extension_breakdown(
    ext_map: HashMap<String, (FileVisualCategory, u64, u64)>,
    total_bytes_all: u128,
) -> Vec<ExtensionBreakdownEntry> {
    let total_f64 = total_bytes_all as f64;
    let mut extensions: Vec<ExtensionBreakdownEntry> = ext_map
        .into_iter()
        .map(|(extension, (category, file_count, total_bytes))| {
            let ratio = if total_f64 > 0.0 {
                (total_bytes as f64 / total_f64) as f32
            } else {
                0.0
            };
            ExtensionBreakdownEntry {
                extension,
                category,
                file_count,
                total_bytes,
                ratio,
            }
        })
        .collect();
    extensions.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.extension.cmp(&b.extension))
    });
    extensions
}

/// Iteratively walks `root` to build the top `top_n` global [`FlatFileEntry`] list and full-tree
/// [`ExtensionBreakdownEntry`] histogram under `basis`.
#[must_use]
pub fn build_flat_file_index(
    root: &DiskTreeNode,
    basis: DiskSizeBasis,
    top_n: usize,
) -> (Vec<FlatFileEntry>, Vec<ExtensionBreakdownEntry>) {
    let mut heap: BinaryHeap<BoundedFlatEntry> = BinaryHeap::with_capacity(top_n.min(4096));
    let mut ext_map: HashMap<String, (FileVisualCategory, u64, u64)> = HashMap::new();
    let mut total_bytes_all: u128 = 0;

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_dir {
            for child in &node.children {
                stack.push(child);
            }
            continue;
        }

        let basis_bytes = basis.node_bytes(node);
        let category = classify_file_visual_category(&node.path);
        total_bytes_all = total_bytes_all.saturating_add(u128::from(basis_bytes));

        with_normalized_extension_label(&node.path, |ext| {
            if let Some(agg) = ext_map.get_mut(ext) {
                agg.1 = agg.1.saturating_add(1);
                agg.2 = agg.2.saturating_add(basis_bytes);
            } else {
                ext_map.insert(ext.to_owned(), (category, 1, basis_bytes));
            }
            push_bounded_flat_entry(&mut heap, top_n, node, basis_bytes, ext, category);
        });
    }

    (
        finalize_flat_files(heap, basis),
        finalize_extension_breakdown(ext_map, total_bytes_all),
    )
}

pub(crate) struct PrecompactedIndices {
    pub allocated_flat: Vec<FlatFileEntry>,
    pub apparent_flat: Vec<FlatFileEntry>,
    pub allocated_extensions: Vec<ExtensionBreakdownEntry>,
    pub apparent_extensions: Vec<ExtensionBreakdownEntry>,
    pub age_matrix: Vec<AgeMatrixCell>,
    pub apparent_age_matrix: Vec<AgeMatrixCell>,
    pub mime_histogram: Vec<MimeHistogramEntry>,
    pub apparent_mime_histogram: Vec<MimeHistogramEntry>,
}

fn finalize_age_matrix(age_map: HashMap<(i32, u8), (u64, u64)>) -> Vec<AgeMatrixCell> {
    let mut age_matrix: Vec<AgeMatrixCell> = age_map
        .into_iter()
        .map(|((year, month), (file_count, bytes))| AgeMatrixCell {
            year,
            month,
            file_count,
            bytes,
        })
        .collect();
    age_matrix.sort_by(|a, b| a.year.cmp(&b.year).then_with(|| a.month.cmp(&b.month)));
    age_matrix
}

fn finalize_mime_histogram(
    mime_map: HashMap<(FileVisualCategory, &'static str), (u64, u64)>,
    total_bytes_all: u128,
) -> Vec<MimeHistogramEntry> {
    let total_f64 = total_bytes_all as f64;
    let mut mime_histogram: Vec<MimeHistogramEntry> = mime_map
        .into_iter()
        .map(|((category, mime_group), (file_count, bytes))| {
            let ratio = if total_f64 > 0.0 {
                (bytes as f64 / total_f64) as f32
            } else {
                0.0
            };
            MimeHistogramEntry {
                category,
                mime_group: mime_group.to_string(),
                file_count,
                bytes,
                ratio,
            }
        })
        .collect();
    mime_histogram.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.mime_group.cmp(&b.mime_group))
    });
    mime_histogram
}

/// Single-traversal builder for all `DiskTreeScanExtras::precompacted_*` Space Lens indices.
pub(crate) fn build_precompacted_indices(root: &DiskTreeNode, top_n: usize) -> PrecompactedIndices {
    let heap_cap = top_n.min(4096);
    let mut alloc_heap: BinaryHeap<BoundedFlatEntry> = BinaryHeap::with_capacity(heap_cap);
    let mut app_heap: BinaryHeap<BoundedFlatEntry> = BinaryHeap::with_capacity(heap_cap);
    let mut alloc_ext_map: HashMap<String, (FileVisualCategory, u64, u64)> = HashMap::new();
    let mut app_ext_map: HashMap<String, (FileVisualCategory, u64, u64)> = HashMap::new();
    let mut alloc_age_map: HashMap<(i32, u8), (u64, u64)> = HashMap::new();
    let mut app_age_map: HashMap<(i32, u8), (u64, u64)> = HashMap::new();
    let mut alloc_mime_map: HashMap<(FileVisualCategory, &'static str), (u64, u64)> =
        HashMap::new();
    let mut app_mime_map: HashMap<(FileVisualCategory, &'static str), (u64, u64)> = HashMap::new();
    let mut total_alloc_all: u128 = 0;
    let mut total_app_all: u128 = 0;

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_dir {
            for child in &node.children {
                stack.push(child);
            }
            continue;
        }

        let alloc_bytes = node.size_bytes;
        let app_bytes = node.apparent_bytes;
        total_alloc_all = total_alloc_all.saturating_add(u128::from(alloc_bytes));
        total_app_all = total_app_all.saturating_add(u128::from(app_bytes));

        let category = classify_file_visual_category(&node.path);
        let mime_group = classify_mime_group(&node.path, category);

        with_normalized_extension_label(&node.path, |ext| {
            if let Some(agg) = alloc_ext_map.get_mut(ext) {
                agg.1 = agg.1.saturating_add(1);
                agg.2 = agg.2.saturating_add(alloc_bytes);
            } else {
                alloc_ext_map.insert(ext.to_owned(), (category, 1, alloc_bytes));
            }
            if let Some(agg) = app_ext_map.get_mut(ext) {
                agg.1 = agg.1.saturating_add(1);
                agg.2 = agg.2.saturating_add(app_bytes);
            } else {
                app_ext_map.insert(ext.to_owned(), (category, 1, app_bytes));
            }
            push_bounded_flat_entry(&mut alloc_heap, top_n, node, alloc_bytes, ext, category);
            push_bounded_flat_entry(&mut app_heap, top_n, node, app_bytes, ext, category);
        });

        if let Some(ts) = node.modified_at {
            let key = (ts.year(), ts.month() as u8);
            let alloc_cell = alloc_age_map.entry(key).or_insert((0, 0));
            alloc_cell.0 = alloc_cell.0.saturating_add(1);
            alloc_cell.1 = alloc_cell.1.saturating_add(alloc_bytes);

            let app_cell = app_age_map.entry(key).or_insert((0, 0));
            app_cell.0 = app_cell.0.saturating_add(1);
            app_cell.1 = app_cell.1.saturating_add(app_bytes);
        }

        let alloc_bucket = alloc_mime_map
            .entry((category, mime_group))
            .or_insert((0, 0));
        alloc_bucket.0 = alloc_bucket.0.saturating_add(1);
        alloc_bucket.1 = alloc_bucket.1.saturating_add(alloc_bytes);

        let app_bucket = app_mime_map.entry((category, mime_group)).or_insert((0, 0));
        app_bucket.0 = app_bucket.0.saturating_add(1);
        app_bucket.1 = app_bucket.1.saturating_add(app_bytes);
    }

    PrecompactedIndices {
        allocated_flat: finalize_flat_files(alloc_heap, DiskSizeBasis::Allocated),
        apparent_flat: finalize_flat_files(app_heap, DiskSizeBasis::Apparent),
        allocated_extensions: finalize_extension_breakdown(alloc_ext_map, total_alloc_all),
        apparent_extensions: finalize_extension_breakdown(app_ext_map, total_app_all),
        age_matrix: finalize_age_matrix(alloc_age_map),
        apparent_age_matrix: finalize_age_matrix(app_age_map),
        mime_histogram: finalize_mime_histogram(alloc_mime_map, total_alloc_all),
        apparent_mime_histogram: finalize_mime_histogram(app_mime_map, total_app_all),
    }
}

/// Single `(year, month)` cell in the full-tree file modification age matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgeMatrixCell {
    /// Calendar year (UTC).
    pub year: i32,
    /// Calendar month (`1..=12`).
    pub month: u8,
    /// Number of files modified in this `(year, month)`.
    pub file_count: u64,
    /// Total bytes across those files under the selected [`DiskSizeBasis`].
    pub bytes: u64,
}

/// MIME/category histogram bucket across the entire scanned tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MimeHistogramEntry {
    /// High-level visual category.
    pub category: FileVisualCategory,
    /// Refined MIME group label (e.g. `"video"`, `"audio"`, `"image"`, `"archive"`, `"code"`).
    pub mime_group: String,
    /// Number of files in this group.
    pub file_count: u64,
    /// Total bytes across those files under the selected [`DiskSizeBasis`].
    pub bytes: u64,
    /// Fraction of total tree file bytes (`0.0..=1.0`).
    pub ratio: f32,
}

fn classify_mime_group(path: &Path, category: FileVisualCategory) -> &'static str {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext_matches_ascii_lower(
            ext,
            &["mp4", "mov", "mkv", "avi", "webm", "m4v", "flv", "wmv"],
        ) {
            return "video";
        }
        if ext_matches_ascii_lower(
            ext,
            &["mp3", "wav", "flac", "aac", "ogg", "m4a", "opus", "aiff"],
        ) {
            return "audio";
        }
        if ext_matches_ascii_lower(
            ext,
            &[
                "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "tiff", "tif", "bmp", "raw",
                "cr2", "nef", "arw", "svg", "psd",
            ],
        ) {
            return "image";
        }
    }
    match category {
        FileVisualCategory::Media => "media",
        FileVisualCategory::Archive => "archive",
        FileVisualCategory::Code => "code",
        FileVisualCategory::Document => "document",
        FileVisualCategory::AppOrBinary => "binary",
        FileVisualCategory::SystemOrCache => "cache_log",
        FileVisualCategory::Other => "other",
    }
}

/// Iteratively walks `root` to build the `(year, month)` age matrix and MIME/category histogram
/// under `basis`.
#[must_use]
pub fn build_age_matrix_and_mime_histogram(
    root: &DiskTreeNode,
    basis: DiskSizeBasis,
) -> (Vec<AgeMatrixCell>, Vec<MimeHistogramEntry>) {
    let mut age_map: HashMap<(i32, u8), (u64, u64)> = HashMap::new();
    let mut mime_map: HashMap<(FileVisualCategory, &'static str), (u64, u64)> = HashMap::new();
    let mut total_bytes_all: u128 = 0;

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_dir {
            for child in &node.children {
                stack.push(child);
            }
            continue;
        }

        let bytes = basis.node_bytes(node);
        total_bytes_all = total_bytes_all.saturating_add(u128::from(bytes));

        if let Some(ts) = node.modified_at {
            let key = (ts.year(), ts.month() as u8);
            let cell = age_map.entry(key).or_insert((0, 0));
            cell.0 = cell.0.saturating_add(1);
            cell.1 = cell.1.saturating_add(bytes);
        }

        let category = classify_file_visual_category(&node.path);
        let mime_group = classify_mime_group(&node.path, category);
        let bucket = mime_map.entry((category, mime_group)).or_insert((0, 0));
        bucket.0 = bucket.0.saturating_add(1);
        bucket.1 = bucket.1.saturating_add(bytes);
    }

    let mut age_matrix: Vec<AgeMatrixCell> = age_map
        .into_iter()
        .map(|((year, month), (file_count, bytes))| AgeMatrixCell {
            year,
            month,
            file_count,
            bytes,
        })
        .collect();
    age_matrix.sort_by(|a, b| a.year.cmp(&b.year).then_with(|| a.month.cmp(&b.month)));

    let total_f64 = total_bytes_all as f64;
    let mut mime_histogram: Vec<MimeHistogramEntry> = mime_map
        .into_iter()
        .map(|((category, mime_group), (file_count, bytes))| {
            let ratio = if total_f64 > 0.0 {
                (bytes as f64 / total_f64) as f32
            } else {
                0.0
            };
            MimeHistogramEntry {
                category,
                mime_group: mime_group.to_string(),
                file_count,
                bytes,
                ratio,
            }
        })
        .collect();
    mime_histogram.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.mime_group.cmp(&b.mime_group))
    });

    (age_matrix, mime_histogram)
}

/// Summary of a worktree dependency cache directory flagged with
/// [`NodeProvenanceFlags::REFLINK_RECLAIMABLE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeReflinkDirSummary {
    pub path: PathBuf,
    pub dep_kind: String,
    pub repo_common_dir: PathBuf,
    pub size_bytes: u64,
}

/// Space Lens 3.0 overlay reporting worktree dependency caches eligible for Copy-on-Write
/// reflink deduplication without spawning `git` subprocesses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeReflinkOverlay {
    pub total_reclaimable_bytes: u64,
    pub worktree_clusters: usize,
    pub reclaimable_dirs: Vec<WorktreeReflinkDirSummary>,
}

/// Returns `true` when `XFS_FSOP_GEOM_FLAGS_REFLINK` (`1 << 20`) is set in `flags`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const fn xfs_geom_flags_support_reflink(flags: u32) -> bool {
    const XFS_FSOP_GEOM_FLAGS_REFLINK: u32 = 1 << 20;
    (flags & XFS_FSOP_GEOM_FLAGS_REFLINK) != 0
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Default)]
struct XfsFsopGeomV1 {
    blocksize: u32,
    rtextsize: u32,
    agblocks: u32,
    agcount: u32,
    logblocks: u32,
    sectsize: u32,
    inodesize: u32,
    imaxpct: u32,
    datablocks: u64,
    rtblocks: u64,
    rtextents: u64,
    logstart: u64,
    uuid: [u8; 16],
    sunit: u32,
    swidth: u32,
    version: i32,
    flags: u32,
    logsectsize: u32,
    rtsectsize: u32,
    dirblocksize: u32,
}

#[cfg(target_os = "linux")]
fn linux_xfs_supports_reflinks(path: &Path) -> bool {
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86",
        target_arch = "arm"
    ))]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        // Linux generic `_IOR('X', 100, struct xfs_fsop_geom_v1)` where `_IOC_READ == 2`.
        const XFS_IOC_FSGEOMETRY_V1: libc::c_ulong = ((2u64 << 30)
            | ((std::mem::size_of::<XfsFsopGeomV1>() as u64) << 16)
            | ((b'X' as u64) << 8)
            | 100) as libc::c_ulong;
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
        else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if !meta.is_file() && !meta.is_dir() {
            return false;
        }
        let mut geom = XfsFsopGeomV1::default();
        // SAFETY: `file` is a valid open descriptor on an XFS filesystem, `geom` is a properly
        // aligned writable `XfsFsopGeomV1` matching the Linux UAPI `xfs_fsop_geom_v1` layout.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), XFS_IOC_FSGEOMETRY_V1, &raw mut geom) };
        if rc != 0 {
            return false;
        }
        xfs_geom_flags_support_reflink(geom.flags)
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86",
        target_arch = "arm"
    )))]
    {
        let _ = path;
        false
    }
}

/// Returns `true` when `path` resides on a local filesystem supporting zero-copy Copy-on-Write
/// file cloning (`APFS` on macOS, `Btrfs`/`XFS` with `reflink=1`/`bcachefs` on Linux, `ReFS` on Windows).
#[must_use]
pub fn path_supports_cow_reflinks(path: &Path) -> bool {
    if std::fs::symlink_metadata(path).is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
        const BCACHEFS_SUPER_MAGIC: i64 = 0xca45_1a4e_u32 as i64;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `c_path` is NUL-terminated and `sfs` points to writable `libc::statfs`.
        if unsafe { libc::statfs(c_path.as_ptr(), sfs.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `libc::statfs` returned 0, so `sfs` is initialized.
        let sfs = unsafe { sfs.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        let ftype = sfs.f_type as i64;
        #[allow(clippy::unnecessary_cast)]
        let btrfs_magic = libc::BTRFS_SUPER_MAGIC as i64;
        if ftype == btrfs_magic || ftype == BCACHEFS_SUPER_MAGIC {
            true
        } else if ftype == XFS_SUPER_MAGIC {
            linux_xfs_supports_reflinks(path)
        } else {
            false
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `c_path` is NUL-terminated and `sfs` points to writable `libc::statfs`.
        if unsafe { libc::statfs(c_path.as_ptr(), sfs.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `libc::statfs` returned 0, and `f_fstypename` is a NUL-terminated C string.
        let fstype = unsafe {
            let sfs = sfs.assume_init();
            CStr::from_ptr(sfs.f_fstypename.as_ptr())
                .to_string_lossy()
                .into_owned()
        };
        fstype.eq_ignore_ascii_case("apfs")
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
        const FILE_SUPPORTS_BLOCK_REFCOUNTING: u32 = 0x0800_0000;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut vol = vec![0u16; 512];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `vol` has capacity for `vol.len()` code units.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) };
        if ok == 0 {
            return false;
        }
        let mut fs_name = [0u16; 64];
        let mut fs_flags: u32 = 0;
        // SAFETY: `vol` is NUL-terminated by `GetVolumePathNameW` and output buffers are valid.
        let ok_info = unsafe {
            GetVolumeInformationW(
                vol.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut fs_flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok_info == 0 {
            return false;
        }
        if (fs_flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0 {
            return true;
        }
        let nul_pos = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        let name = String::from_utf16_lossy(&fs_name[..nul_pos]);
        name.eq_ignore_ascii_case("ReFS")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Computes the lightweight worktree reflink overlay over an already-scanned [`DiskTreeNode`]
/// tree and annotates `extras.provenance_by_path` with [`NodeProvenanceFlags::REFLINK_RECLAIMABLE`]
/// plus `extras.reflink_reclaimable_bytes` when the scanned filesystem supports CoW reflinks.
///
/// Never spawns `git` subprocesses and avoids per-file syscalls in `ScanDisk`'s 100k hot path:
/// it inspects only directory nodes containing `.git` (or depth-pruned directories) using
/// [`resolve_git_common_dir`].
pub fn estimate_worktree_reflink_overlay(
    tree: &DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
) -> WorktreeReflinkOverlay {
    let supported = path_supports_cow_reflinks(&tree.path);
    estimate_worktree_reflink_overlay_with_support(tree, extras, supported)
}

pub(crate) fn estimate_worktree_reflink_overlay_with_support(
    tree: &DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
    reflink_supported: bool,
) -> WorktreeReflinkOverlay {
    if !reflink_supported {
        extras.reflink_reclaimable_bytes = 0;
        return WorktreeReflinkOverlay::default();
    }
    let mut by_repo_and_dep: BTreeMap<(PathBuf, &'static str), Vec<(PathBuf, u64)>> =
        BTreeMap::new();
    let mut worktree_repos: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();

    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        if !node.is_dir {
            continue;
        }
        if matches!(
            node.name.as_str(),
            ".git" | "node_modules" | ".venv" | "target"
        ) {
            continue;
        }

        let has_dot_git_child = node.children.iter().any(|c| c.name == ".git");

        if has_dot_git_child
            && let Some((common_git_dir, _wt_gitdir)) = resolve_git_common_dir(&node.path)
        {
            worktree_repos
                .entry(common_git_dir.clone())
                .or_default()
                .push(node.path.clone());

            for &dep_name in WORKTREE_DEPENDENCY_DIR_NAMES {
                if let Some(dep_child) = node
                    .children
                    .iter()
                    .find(|c| c.is_dir && c.name == dep_name)
                {
                    let bytes = dep_child.size_bytes;
                    if bytes > 0 {
                        by_repo_and_dep
                            .entry((common_git_dir.clone(), dep_name))
                            .or_default()
                            .push((dep_child.path.clone(), bytes));
                    }
                }
            }
            continue;
        }

        for child in &node.children {
            if child.is_dir {
                stack.push(child);
            }
        }
    }

    let mut overlay = WorktreeReflinkOverlay::default();
    let mut active_clusters = std::collections::BTreeSet::new();

    for ((common_git_dir, dep_name), dirs) in by_repo_and_dep {
        if dirs.len() < 2 {
            continue;
        }
        active_clusters.insert(common_git_dir.clone());
        let mut total = 0u64;
        let mut max_bytes = 0u64;
        for &(ref dir_path, bytes) in &dirs {
            total = total.saturating_add(bytes);
            max_bytes = max_bytes.max(bytes);
            extras.record_provenance(dir_path.clone(), NodeProvenanceFlags::REFLINK_RECLAIMABLE);
            overlay.reclaimable_dirs.push(WorktreeReflinkDirSummary {
                path: dir_path.clone(),
                dep_kind: dep_name.to_string(),
                repo_common_dir: common_git_dir.clone(),
                size_bytes: bytes,
            });
        }
        let reclaimable = total.saturating_sub(max_bytes);
        overlay.total_reclaimable_bytes =
            overlay.total_reclaimable_bytes.saturating_add(reclaimable);
    }

    overlay.worktree_clusters = active_clusters.len();
    extras.reflink_reclaimable_bytes = overlay.total_reclaimable_bytes;
    overlay
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn file_node(
        name: &str,
        path: &str,
        size_bytes: u64,
        apparent_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
    ) -> DiskTreeNode {
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(path),
            size_bytes,
            apparent_bytes,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at,
            children: Vec::new(),
        }
    }

    fn dir_node(name: &str, path: &str, children: Vec<DiskTreeNode>) -> DiskTreeNode {
        let size_bytes = children.iter().map(|c| c.size_bytes).sum();
        let apparent_bytes = children.iter().map(|c| c.apparent_bytes).sum();
        let file_count = children.iter().map(|c| c.file_count).sum();
        let dir_count = children
            .iter()
            .map(|c| c.dir_count + u64::from(c.is_dir))
            .sum();
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(path),
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at: None,
            children,
        }
    }

    #[test]
    fn reconcile_volume_space_reaches_100_percent_on_synthetic_apfs_ntfs_btrfs() {
        let gib = 1024 * 1024 * 1024u64;
        // APFS: 500 GiB used = 300 GiB scanned + 80 GiB snapshots + 50 GiB purgeable + 70 GiB other vols
        let apfs = reconcile_volume_space(
            500 * gib,
            300 * gib,
            320 * gib,
            80 * gib,
            50 * gib,
            70 * gib,
            0,
            0,
            20 * gib,
        );
        assert_eq!(apfs.unexplained_residual_bytes, 0);
        assert!((apfs.reconciled_percent - 100.0).abs() < 1e-4);
        assert!(apfs.has_significant_discrepancy);
        assert_eq!(apfs.sparse_clone_hardlink_delta_bytes, i128::from(20 * gib));

        // NTFS: 200 GiB used = 160 GiB scanned + 40 GiB VSS snapshots
        let ntfs = reconcile_volume_space(
            200 * gib,
            160 * gib,
            210 * gib,
            40 * gib,
            0,
            0,
            0,
            0,
            50 * gib,
        );
        assert_eq!(ntfs.unexplained_residual_bytes, 0);
        assert!((ntfs.reconciled_percent - 100.0).abs() < 1e-4);
        assert!(ntfs.has_significant_discrepancy);

        // Btrfs: 100 GiB used = 65 GiB scanned + 35 GiB Snapper snapshots
        let btrfs = reconcile_volume_space(100 * gib, 65 * gib, 65 * gib, 35 * gib, 0, 0, 0, 0, 0);
        assert_eq!(btrfs.unexplained_residual_bytes, 0);
        assert!((btrfs.reconciled_percent - 100.0).abs() < 1e-4);
    }

    #[test]
    fn sunburst_arcs_respect_ring_limits_and_fold_micro_slices() {
        let mut children = vec![
            dir_node(
                "big",
                "/root/big",
                vec![file_node(
                    "movie.mkv",
                    "/root/big/movie.mkv",
                    90_000,
                    90_000,
                    None,
                )],
            ),
            file_node("medium.bin", "/root/medium.bin", 9_800, 9_800, None),
        ];
        // Three tiny 50-byte slices: each is ~0.18° (< 1.5°), folded into "Other (3 items)".
        for i in 0..3 {
            children.push(file_node(
                &format!("tiny_{i}.txt"),
                &format!("/root/tiny_{i}.txt"),
                66,
                66,
                None,
            ));
        }
        let root = dir_node("root", "/root", children);
        let arcs = compute_sunburst_arcs(&root, DiskSizeBasis::Allocated, 4, 1.5);
        assert!(arcs.iter().any(|a| a.depth == 1));
        assert!(arcs.iter().any(|a| a.depth == 2 && a.name == "movie.mkv"));
        let other = arcs.iter().find(|a| a.is_other).expect("Other slice");
        assert_eq!(other.name, "Other (3 items)");
        assert_eq!(other.size_bytes, 198);

        let depth1_sweep: f32 = arcs
            .iter()
            .filter(|a| a.depth == 1)
            .map(|a| a.sweep_angle_rad)
            .sum();
        assert!((depth1_sweep - std::f32::consts::TAU).abs() < 1e-3);
    }

    #[test]
    fn flat_file_index_age_matrix_and_mime_histogram_aggregate_correctly() {
        let d1 = Utc.with_ymd_and_hms(2024, 3, 15, 10, 0, 0).unwrap();
        let d2 = Utc.with_ymd_and_hms(2025, 11, 2, 12, 0, 0).unwrap();
        let root = dir_node(
            "root",
            "/root",
            vec![
                file_node("clip.mp4", "/root/clip.mp4", 100, 1000, Some(d1)),
                file_node("lib.rs", "/root/lib.rs", 300, 300, Some(d2)),
                file_node("main.rs", "/root/main.rs", 200, 200, Some(d2)),
            ],
        );

        let (flat_alloc, ext_alloc) = build_flat_file_index(&root, DiskSizeBasis::Allocated, 2);
        assert_eq!(flat_alloc.len(), 2);
        assert_eq!(flat_alloc[0].name, "lib.rs");
        assert_eq!(flat_alloc[1].name, "main.rs");
        assert_eq!(ext_alloc[0].extension, "rs");
        assert_eq!(ext_alloc[0].file_count, 2);
        assert_eq!(ext_alloc[0].total_bytes, 500);

        let (flat_app, _) = build_flat_file_index(&root, DiskSizeBasis::Apparent, 1);
        assert_eq!(flat_app[0].name, "clip.mp4");
        assert_eq!(flat_app[0].apparent_bytes, 1000);

        let (age, mime) = build_age_matrix_and_mime_histogram(&root, DiskSizeBasis::Allocated);
        assert_eq!(age.len(), 2);
        assert_eq!(
            age[0],
            AgeMatrixCell {
                year: 2024,
                month: 3,
                file_count: 1,
                bytes: 100
            }
        );
        assert_eq!(
            age[1],
            AgeMatrixCell {
                year: 2025,
                month: 11,
                file_count: 2,
                bytes: 500
            }
        );
        assert_eq!(mime[0].mime_group, "code");
        assert_eq!(mime[0].bytes, 500);
        assert_eq!(mime[1].mime_group, "video");
        assert_eq!(mime[1].bytes, 100);

        let (flat_app_2, ext_app_2) = build_flat_file_index(&root, DiskSizeBasis::Apparent, 2);
        let (age_app, mime_app) =
            build_age_matrix_and_mime_histogram(&root, DiskSizeBasis::Apparent);
        let fused = build_precompacted_indices(&root, 2);
        assert_eq!(fused.allocated_flat, flat_alloc);
        assert_eq!(fused.allocated_extensions, ext_alloc);
        assert_eq!(fused.apparent_flat, flat_app_2);
        assert_eq!(fused.apparent_extensions, ext_app_2);
        assert_eq!(fused.age_matrix, age);
        assert_eq!(fused.apparent_age_matrix, age_app);
        assert_eq!(fused.mime_histogram, mime);
        assert_eq!(fused.apparent_mime_histogram, mime_app);
        // Apparent basis must reflect clip.mp4's 1000-byte logical length, not its 100-byte allocated size.
        assert_eq!(fused.apparent_age_matrix[0].bytes, 1000);
        assert_eq!(fused.apparent_mime_histogram[0].mime_group, "video");
        assert_eq!(fused.apparent_mime_histogram[0].bytes, 1000);

        // ANA-10: verify APFS snapshot probe mounts include Data volume and Snapshot Mount Point.
        let diskutil_sample = "\
+-- Volume disk3s1s1 ...
|   Mount Point:        /
+-- Volume disk3s5 ...
|   Mount Point:        /System/Volumes/Data
+-- Volume disk3s6 ...
|   Snapshot Mount Point: /\n";
        let probe_mounts =
            collect_apfs_snapshot_probe_mounts(Path::new("/"), Some(diskutil_sample));
        assert!(probe_mounts.contains(&PathBuf::from("/")));
        assert!(probe_mounts.contains(&PathBuf::from("/System/Volumes/Data")));
    }

    #[test]
    fn reflink_overlay_respects_cloned_zero_size_bytes_and_gates_by_fs_support() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let main_wt = root.join("main");
        let cloned_wt = root.join("wt-cloned");
        let uncloned_wt = root.join("wt-uncloned");
        std::fs::create_dir_all(main_wt.join(".git")).expect("mkdir main git");
        std::fs::create_dir_all(main_wt.join(".git/worktrees/wt-cloned")).expect("mkdir adm1");
        std::fs::create_dir_all(main_wt.join(".git/worktrees/wt-uncloned")).expect("mkdir adm2");
        for (wt, adm_name) in [(&cloned_wt, "wt-cloned"), (&uncloned_wt, "wt-uncloned")] {
            std::fs::create_dir_all(wt).expect("mkdir wt");
            std::fs::write(
                wt.join(".git"),
                format!(
                    "gitdir: {}\n",
                    main_wt.join(".git/worktrees").join(adm_name).display()
                ),
            )
            .expect("write .git");
        }

        let make_wt_node = |wt_path: &Path, dep_alloc: u64, dep_apparent: u64| {
            let nm_path = wt_path.join("node_modules");
            DiskTreeNode {
                name: wt_path
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned(),
                path: wt_path.to_path_buf(),
                size_bytes: dep_alloc,
                apparent_bytes: dep_apparent,
                file_count: 1,
                dir_count: 2,
                is_dir: true,
                modified_at: None,
                children: vec![
                    DiskTreeNode {
                        name: ".git".to_string(),
                        path: wt_path.join(".git"),
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                    DiskTreeNode {
                        name: "node_modules".to_string(),
                        path: nm_path,
                        size_bytes: dep_alloc,
                        apparent_bytes: dep_apparent,
                        file_count: 1,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                ],
            }
        };

        // Case 1: main has 50 MiB, wt-cloned is already APFS-cloned (size_bytes == 0, apparent == 50 MiB).
        // Must NOT override `size_bytes == 0` with `apparent_bytes`, so reclaimable == 0!
        let tree_cloned = DiskTreeNode {
            name: "ws".to_string(),
            path: root.to_path_buf(),
            size_bytes: 50_000_000,
            apparent_bytes: 100_000_000,
            file_count: 2,
            dir_count: 6,
            is_dir: true,
            modified_at: None,
            children: vec![
                make_wt_node(&main_wt, 50_000_000, 50_000_000),
                make_wt_node(&cloned_wt, 0, 50_000_000),
            ],
        };
        let mut extras_cloned = DiskTreeScanExtras::default();
        let overlay_cloned =
            estimate_worktree_reflink_overlay_with_support(&tree_cloned, &mut extras_cloned, true);
        assert_eq!(overlay_cloned.total_reclaimable_bytes, 0);
        assert_eq!(extras_cloned.reflink_reclaimable_bytes, 0);
        assert!(
            !extras_cloned
                .provenance_by_path
                .values()
                .any(|f| f.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE))
        );

        // Case 2: uncloned worktrees with reflink_supported = true vs false.
        let tree_uncloned = DiskTreeNode {
            name: "ws".to_string(),
            path: root.to_path_buf(),
            size_bytes: 100_000_000,
            apparent_bytes: 100_000_000,
            file_count: 2,
            dir_count: 6,
            is_dir: true,
            modified_at: None,
            children: vec![
                make_wt_node(&main_wt, 50_000_000, 50_000_000),
                make_wt_node(&uncloned_wt, 50_000_000, 50_000_000),
            ],
        };
        let mut extras_unsupported = DiskTreeScanExtras::default();
        let overlay_unsupported = estimate_worktree_reflink_overlay_with_support(
            &tree_uncloned,
            &mut extras_unsupported,
            false,
        );
        assert_eq!(overlay_unsupported.total_reclaimable_bytes, 0);
        assert_eq!(extras_unsupported.reflink_reclaimable_bytes, 0);
        assert!(extras_unsupported.provenance_by_path.is_empty());

        let mut extras_supported = DiskTreeScanExtras::default();
        let overlay_supported = estimate_worktree_reflink_overlay_with_support(
            &tree_uncloned,
            &mut extras_supported,
            true,
        );
        assert_eq!(overlay_supported.total_reclaimable_bytes, 50_000_000);
        assert_eq!(extras_supported.reflink_reclaimable_bytes, 50_000_000);
        assert!(
            extras_supported
                .provenance_by_path
                .get(&uncloned_wt.join("node_modules"))
                .is_some_and(|f| f.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE))
        );
    }

    struct MockVolumeProbeRunner {
        commands: HashMap<String, VolumeProbeCommandOutput>,
        files: HashMap<PathBuf, String>,
        file_sizes: HashMap<PathBuf, u64>,
    }

    impl MockVolumeProbeRunner {
        fn new() -> Self {
            Self {
                commands: HashMap::new(),
                files: HashMap::new(),
                file_sizes: HashMap::new(),
            }
        }
    }

    impl VolumeProbeRunner for MockVolumeProbeRunner {
        fn run_command(&self, program: &str, args: &[&str]) -> Option<VolumeProbeCommandOutput> {
            let key = format!("{program} {}", args.join(" "));
            if let Some(v) = self.commands.get(&key) {
                return Some(v.clone());
            }
            self.commands.get(program).cloned()
        }

        fn read_to_string(&self, path: &Path) -> Option<String> {
            self.files.get(path).cloned()
        }

        fn file_allocated_or_size_bytes(&self, path: &Path) -> Option<u64> {
            self.file_sizes.get(path).copied()
        }
    }

    #[test]
    fn zfs_volume_reconciler_parses_datasets_clones_snapshots_and_arc() {
        let gib = 1024 * 1024 * 1024u64;
        let mut runner = MockVolumeProbeRunner::new();
        runner.commands.insert(
            "zfs".to_string(),
            VolumeProbeCommandOutput {
                success: true,
                stdout: format!(
                    "tank/root\t{}\t{}\t{}\t{}\t0\t0\t{}\t/tank/root\t-\t1.35x\n\
                     tank/vm-clone\t{}\t{}\t{}\t{}\t0\t0\t{}\t/tank/vm-clone\ttank/base@snap1\t1.10x\n",
                    100 * gib,
                    70 * gib,
                    30 * gib,
                    70 * gib,
                    400 * gib,
                    50 * gib,
                    80 * gib,
                    10 * gib,
                    40 * gib,
                    400 * gib,
                ),
                stderr: String::new(),
            },
        );
        runner.commands.insert(
            "zfs list -Hp -t snapshot -d 1 -o name tank/vm-clone".to_string(),
            VolumeProbeCommandOutput {
                success: true,
                stdout: "tank/vm-clone@daily-1\n".to_string(),
                stderr: String::new(),
            },
        );
        runner.commands.insert(
            "zpool".to_string(),
            VolumeProbeCommandOutput {
                success: true,
                stdout: format!(
                    "tank\t{}\t{}\t{}\t18%\t1.00x\tONLINE\n",
                    1000 * gib,
                    350 * gib,
                    650 * gib
                ),
                stderr: String::new(),
            },
        );
        runner.files.insert(
            PathBuf::from("/proc/spl/kstat/zfs/arcstats"),
            "\
10 1 0x01 106 39600 123456 987654
name                            type data
hits                            4    9000
misses                          4    1000
c_min                           4    67108864
c_max                           4    8589934592
size                            4    4294967296
"
            .to_string(),
        );

        let geom = VolumeGeometryOverride {
            filesystem: "tank/vm-clone".to_string(),
            fstype: Some("zfs".to_string()),
            total_bytes: 450 * gib,
            used_bytes: 50 * gib,
            available_bytes: 400 * gib,
            mount_point: PathBuf::from("/tank/vm-clone"),
        };

        let bd = inspect_volume_space_breakdown_with_runner(
            &runner,
            Path::new("/tank/vm-clone"),
            40 * gib,
            40 * gib,
            0,
            0,
            0,
            None,
            Some(&geom),
        );

        let zfs = bd.zfs_audit.expect("zfs_audit");
        assert_eq!(zfs.dataset.name, "tank/vm-clone");
        assert!(zfs.dataset.is_clone);
        assert_eq!(zfs.dataset.origin.as_deref(), Some("tank/base@snap1"));
        assert_eq!(zfs.clone_shared_bytes, 40 * gib);
        assert_eq!(zfs.dataset.used_by_snapshots_bytes, 10 * gib);
        assert_eq!(zfs.sibling_datasets_used_bytes, 300 * gib);
        assert_eq!(zfs.snapshot_names, vec!["tank/vm-clone@daily-1"]);
        let arc = zfs.arc.expect("arc");
        assert_eq!(arc.size_bytes, 4 * gib);
        assert!((arc.hit_ratio_percent - 90.0).abs() < 1e-6);
        let pool = zfs.pool.expect("pool");
        assert_eq!(pool.health, "ONLINE");
        assert_eq!(pool.fragmentation_percent, Some(18));

        let rec = bd.reconciliation.expect("reconciliation");
        assert_eq!(rec.os_snapshots_bytes, 10 * gib);
        assert_eq!(rec.unexplained_residual_bytes, 0);
        assert!((rec.reconciled_percent - 100.0).abs() < 1e-4);
    }

    #[test]
    fn lvm_thin_pool_reconciler_parses_json_and_tracks_overcommit() {
        let gib = 1024 * 1024 * 1024u64;
        let mut runner = MockVolumeProbeRunner::new();
        runner.commands.insert(
            "lvs".to_string(),
            VolumeProbeCommandOutput {
                success: true,
                stdout: format!(
                    r#"{{
  "report": [
    {{
      "lv": [
        {{
          "lv_name": "thinpool",
          "vg_name": "vg_fast",
          "lv_attr": "twi-aotz--",
          "lv_size": "{}B",
          "pool_lv": "",
          "data_percent": "60.00",
          "metadata_percent": "25.00",
          "lv_metadata_size": "{}B",
          "lv_path": "",
          "lv_dm_path": ""
        }},
        {{
          "lv_name": "root-vol",
          "vg_name": "vg_fast",
          "lv_attr": "Vwi-aotz--",
          "lv_size": "{}B",
          "pool_lv": "thinpool",
          "data_percent": "50.00",
          "metadata_percent": "",
          "lv_path": "/dev/vg_fast/root-vol",
          "lv_dm_path": "/dev/mapper/vg_fast-root--vol"
        }},
        {{
          "lv_name": "data-vol",
          "vg_name": "vg_fast",
          "lv_attr": "Vwi-aotz--",
          "lv_size": "{}B",
          "pool_lv": "thinpool",
          "data_percent": "20.00",
          "metadata_percent": "",
          "lv_path": "/dev/vg_fast/data-vol",
          "lv_dm_path": "/dev/mapper/vg_fast-data--vol"
        }}
      ]
    }}
  ]
}}"#,
                    100 * gib,
                    gib,
                    120 * gib,
                    100 * gib,
                ),
                stderr: String::new(),
            },
        );

        let geom = VolumeGeometryOverride {
            filesystem: "/dev/mapper/vg_fast-root--vol".to_string(),
            fstype: Some("ext4".to_string()),
            total_bytes: 120 * gib,
            used_bytes: 55 * gib,
            available_bytes: 65 * gib,
            mount_point: PathBuf::from("/"),
        };

        let bd = inspect_volume_space_breakdown_with_runner(
            &runner,
            Path::new("/"),
            55 * gib,
            55 * gib,
            0,
            0,
            0,
            None,
            Some(&geom),
        );

        let lvm = bd.lvm_thin_audit.expect("lvm_thin_audit");
        assert_eq!(lvm.vg_name, "vg_fast");
        assert_eq!(lvm.lv_name, "root-vol");
        assert_eq!(lvm.pool_name, "thinpool");
        assert_eq!(lvm.lv_virtual_bytes, 120 * gib);
        assert_eq!(lvm.lv_physical_allocated_bytes, 60 * gib);
        assert_eq!(lvm.pool_physical_bytes, 100 * gib);
        assert_eq!(lvm.pool_data_allocated_bytes, 60 * gib);
        assert_eq!(lvm.pool_metadata_allocated_bytes, Some(gib / 4));
        assert_eq!(lvm.pool_total_virtual_bytes, 220 * gib);
        assert!(lvm.is_overcommitted);
        assert!((lvm.overcommit_ratio - 2.2).abs() < 1e-6);
        assert_eq!(lvm.sibling_thin_volumes_count, 1);
        assert_eq!(lvm.unmapped_or_snapshot_delta_bytes, 5 * gib);
        assert!(bd.notes.iter().any(|n| n.contains("overcommitted")));
    }

    #[test]
    fn windows_volume_reconciler_detects_filesystems_vss_and_kernel_paging_files() {
        assert_eq!(normalize_windows_filesystem_name("ntfs"), "NTFS");
        assert_eq!(normalize_windows_filesystem_name("ReFS"), "ReFS");
        assert_eq!(normalize_windows_filesystem_name("exfat"), "exFAT");
        assert_eq!(normalize_windows_filesystem_name("FAT32"), "FAT32");

        let gib = 1024 * 1024 * 1024u64;
        let mut runner = MockVolumeProbeRunner::new();
        runner.commands.insert(
            "vssadmin".to_string(),
            VolumeProbeCommandOutput {
                success: true,
                stdout: format!(
                    "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{{11111111-1111-1111-1111-111111111111}}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-1111-1111-1111-111111111111}}\\
   Used Shadow Copy Storage space: 18.00 GB ({} bytes)
   Allocated Shadow Copy Storage space: 20.00 GB ({} bytes)
   Maximum Shadow Copy Storage space: 30.00 GB ({} bytes)

Shadow Copy Storage association
   For volume: (D:)\\\\?\\Volume{{22222222-2222-2222-2222-222222222222}}\\
   Shadow Copy Storage volume: (D:)\\\\?\\Volume{{22222222-2222-2222-2222-222222222222}}\\
   Used Shadow Copy Storage space: 5.00 GB ({} bytes)
   Allocated Shadow Copy Storage space: 5.00 GB ({} bytes)
   Maximum Shadow Copy Storage space: UNBOUNDED
",
                    18 * gib,
                    20 * gib,
                    30 * gib,
                    5 * gib,
                    5 * gib,
                ),
                stderr: String::new(),
            },
        );
        let mount = PathBuf::from("C:\\");
        runner
            .file_sizes
            .insert(mount.join("pagefile.sys"), 16 * gib);
        runner
            .file_sizes
            .insert(mount.join("hiberfil.sys"), 12 * gib);
        runner
            .file_sizes
            .insert(mount.join("swapfile.sys"), 2 * gib);

        let geom = VolumeGeometryOverride {
            filesystem: "ReFS".to_string(),
            fstype: Some("ReFS".to_string()),
            total_bytes: 500 * gib,
            used_bytes: 200 * gib,
            available_bytes: 300 * gib,
            mount_point: mount.clone(),
        };

        // Case 1: locked pagefile/hiberfil/swapfile omitted from scanned tree (150 GiB scanned).
        let bd = inspect_volume_space_breakdown_with_runner(
            &runner,
            &mount,
            150 * gib,
            150 * gib,
            0,
            3,
            0,
            None,
            Some(&geom),
        );
        let win = bd.windows_accounting.expect("windows_accounting");
        assert_eq!(win.filesystem, "ReFS");
        assert_eq!(win.vss_used_bytes, 18 * gib);
        assert_eq!(win.vss_allocated_bytes, 20 * gib);
        assert_eq!(win.vss_max_bytes, Some(30 * gib));
        assert_eq!(win.pagefile_bytes, 16 * gib);
        assert_eq!(win.hiberfil_bytes, 12 * gib);
        assert_eq!(win.swapfile_bytes, 2 * gib);
        assert_eq!(win.system_paging_total_bytes, 30 * gib);
        assert_eq!(win.system_paging_unaccounted_bytes, 30 * gib);

        let rec = bd.reconciliation.expect("reconciliation");
        assert_eq!(rec.os_snapshots_bytes, 20 * gib);
        assert_eq!(rec.permission_denied_estimated_bytes, 30 * gib);
        assert_eq!(rec.unexplained_residual_bytes, 0);
        assert!((rec.reconciled_percent - 100.0).abs() < 1e-4);

        // Case 2: pagefile.sys already present in scanned tree -> must NOT double-count!
        let already_scanned = HashSet::from(["pagefile.sys".to_string()]);
        let bd2 = inspect_volume_space_breakdown_with_runner(
            &runner,
            &mount,
            166 * gib,
            166 * gib,
            0,
            2,
            0,
            Some(&already_scanned),
            Some(&geom),
        );
        let win2 = bd2.windows_accounting.expect("windows_accounting");
        assert_eq!(win2.system_paging_unaccounted_bytes, 14 * gib);
        assert_eq!(
            bd2.reconciliation.expect("rec2").unexplained_residual_bytes,
            0
        );
    }

    #[test]
    fn classifies_dev_vm_ml_and_compound_tar_extensions_accurately() {
        for ml_ext in [
            "model.gguf",
            "weights.safetensors",
            "net.onnx",
            "ckpt.pt",
            "epoch.ckpt",
            "MODEL.GGUF",
        ] {
            assert_eq!(
                classify_file_visual_category(Path::new(ml_ext)),
                FileVisualCategory::AppOrBinary,
                "expected AppOrBinary for {ml_ext}"
            );
        }
        for archive_ext in [
            "vm.qcow2",
            "ext4.vhdx",
            "disk.vmdk",
            "box.vdi",
            "pkg-1.0.whl",
            "broomie-1.0.crate",
            r"C:\WSL\ext4.VHDX",
        ] {
            assert_eq!(
                classify_file_visual_category(Path::new(archive_ext)),
                FileVisualCategory::Archive,
                "expected Archive for {archive_ext}"
            );
        }
        with_normalized_extension_label(Path::new("/tmp/archive.tar.gz"), |ext| {
            assert_eq!(ext, "tar.gz")
        });
        with_normalized_extension_label(Path::new("/tmp/backup.TAR.ZST"), |ext| {
            assert_eq!(ext, "tar.zst")
        });
        with_normalized_extension_label(Path::new("/tmp/src.tar.xz"), |ext| {
            assert_eq!(ext, "tar.xz")
        });
        with_normalized_extension_label(Path::new("/tmp/plain.gz"), |ext| assert_eq!(ext, "gz"));
    }

    #[test]
    fn xfs_reflink_geometry_flag_and_abi_layout() {
        assert!(!xfs_geom_flags_support_reflink(0));
        assert!(!xfs_geom_flags_support_reflink(1 << 19)); // RMAPBT alone is not reflink
        assert!(xfs_geom_flags_support_reflink(1 << 20)); // XFS_FSOP_GEOM_FLAGS_REFLINK
        assert!(xfs_geom_flags_support_reflink((1 << 20) | (1 << 19) | 1));
        assert_eq!(std::mem::offset_of!(XfsFsopGeomV1, flags), 92);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<XfsFsopGeomV1>(), 112);
    }
}
