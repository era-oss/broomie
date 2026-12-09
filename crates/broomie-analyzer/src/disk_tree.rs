use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fs::Metadata;
use std::ops::{BitOr, BitOrAssign};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering as AtomicOrdering};
use std::time::Instant;

use broomie_platform::StandardPaths;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
use crate::space_lens::{
    AgeMatrixCell, DiskSizeBasis, ExtensionBreakdownEntry, FlatFileEntry, MimeHistogramEntry,
    build_age_matrix_and_mime_histogram, build_flat_file_index,
};

/// Throttled progress update emitted during long disk tree scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskScanProgress {
    /// Total non-directory entries inspected so far.
    pub scanned_files: u64,
    /// Total allocated bytes accumulated so far.
    pub found_bytes: u64,
}

/// Recursive `ncdu`-style disk usage tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTreeNode {
    /// File or directory basename.
    pub name: String,
    /// Full path to this entry.
    pub path: PathBuf,
    /// Allocated physical size in bytes (`blocks() * 512` on Unix, `len()` elsewhere).
    pub size_bytes: u64,
    /// Apparent file size in bytes (`metadata.len()`), summed recursively for directories.
    pub apparent_bytes: u64,
    /// Total regular/non-directory files contained recursively.
    pub file_count: u64,
    /// Total subdirectories contained recursively.
    pub dir_count: u64,
    /// Whether this node is a directory.
    pub is_dir: bool,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
    /// Child nodes sorted by `size_bytes` descending.
    pub children: Vec<DiskTreeNode>,
}

/// Filter parameters for finding large and/or old files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LargeOldFilter {
    /// Minimum apparent file size in bytes.
    pub min_size_bytes: u64,
    /// Optional minimum age in days since last modification.
    pub min_age_days: Option<u64>,
    /// Maximum number of entries to return.
    pub top: usize,
    /// Whether to include `0 B local` cloud-only dataless placeholders (OneDrive/iCloud).
    #[serde(default)]
    pub include_cloud_placeholders: bool,
}

/// A file matching [`LargeOldFilter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    /// Full path to the file.
    pub path: PathBuf,
    /// Apparent file size in bytes.
    pub size_bytes: u64,
    /// Actual allocated local SSD bytes (`0` for cloud-only placeholders).
    #[serde(default)]
    pub allocated_bytes: u64,
    /// Whether this entry is a cloud-only dataless placeholder (`0` local bytes).
    #[serde(default)]
    pub is_cloud_placeholder: bool,
    /// Detected cloud provider name when `is_cloud_placeholder` is `true` (e.g. `"OneDrive"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
    /// Age in whole days since `modified_at`.
    pub age_days: u64,
    /// Last modification timestamp.
    pub modified_at: DateTime<Utc>,
}

impl LargeFileEntry {
    /// Returns actual local SSD bytes occupied by this file (`0` for cloud-only placeholders).
    #[must_use]
    pub const fn local_bytes(&self) -> u64 {
        if self.is_cloud_placeholder {
            0
        } else if self.allocated_bytes > 0 {
            self.allocated_bytes
        } else {
            self.size_bytes
        }
    }
}

/// Summary of cloud-only placeholder files (`SF_DATALESS` / Cloud Filter) encountered during
/// a disk scan without triggering cloud downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskTreeCloudStats {
    /// Number of cloud-only placeholder files encountered (counted as `0` allocated bytes).
    pub placeholder_files: u64,
    /// Total logical/apparent size of those cloud-only placeholder files in bytes.
    pub placeholder_apparent_bytes: u64,
}

/// Maximum number of unreadable (`EACCES`/`EPERM`) directory paths captured per scan.
pub const MAX_UNREADABLE_PATHS: usize = 200;
const PRECOMPACT_FLAT_TOP_N: usize = 1000;

/// Bitflags describing special filesystem provenance on a [`DiskTreeNode`] path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeProvenanceFlags(pub u16);

impl NodeProvenanceFlags {
    /// Normal filesystem node with no special accounting caveats.
    pub const NONE: Self = Self(0);
    /// Directory is a different mount point skipped to stay on the root filesystem.
    pub const SKIPPED_MOUNT: Self = Self(1 << 0);
    /// Directory is a macOS APFS firmlink twin under `/System/Volumes/Data` skipped to avoid double counting.
    pub const FIRMLINK_TWIN: Self = Self(1 << 1);
    /// File is an additional hardlink to an already-counted inode.
    pub const HARDLINK_DUPLICATE: Self = Self(1 << 2);
    /// File is an APFS copy-on-write clone sharing all blocks with an already-counted file.
    pub const APFS_CLONE: Self = Self(1 << 3);
    /// File is sparse (`apparent_bytes > size_bytes * 1.5`).
    pub const SPARSE_FILE: Self = Self(1 << 4);
    /// Directory could not be traversed due to `EACCES` / `EPERM` permissions.
    pub const PERMISSION_DENIED: Self = Self(1 << 5);
    /// Directory or file resides in a sibling Git worktree dependency cache eligible for CoW reflink dedup.
    pub const REFLINK_RECLAIMABLE: Self = Self(1 << 6);
    /// File is a cloud-only dataless placeholder (`SF_DATALESS` / Cloud Filter) occupying `0 B` locally.
    pub const CLOUD_PLACEHOLDER: Self = Self(1 << 7);

    /// Returns the raw bitmask value.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when no flags are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets all bits from `other` into `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Returns the union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for NodeProvenanceFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NodeProvenanceFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Companion metadata and pre-compacted Space Lens 3.0 indices returned by [`scan_disk_tree_full`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskTreeScanExtras {
    /// Cloud-only placeholder counts and apparent bytes.
    pub cloud_stats: DiskTreeCloudStats,
    /// Total count of directories skipped due to `EACCES` / `EPERM`.
    pub permission_denied_count: u64,
    /// Sample of unreadable directory paths (capped at [`MAX_UNREADABLE_PATHS`]).
    pub unreadable_paths: Vec<PathBuf>,
    /// Special provenance flags keyed by path (`SKIPPED_MOUNT`, `FIRMLINK_TWIN`, `SPARSE_FILE`, `CLOUD_PLACEHOLDER`, etc.).
    pub provenance_by_path: BTreeMap<PathBuf, NodeProvenanceFlags>,
    /// Pre-compacted top files ordered by allocated bytes (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_allocated_flat: Vec<FlatFileEntry>,
    /// Pre-compacted top files ordered by apparent bytes (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_flat: Vec<FlatFileEntry>,
    /// Pre-compacted full-tree extension breakdown under `Allocated` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_extensions: Vec<ExtensionBreakdownEntry>,
    /// Pre-compacted full-tree extension breakdown under `Apparent` basis (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_apparent_extensions: Vec<ExtensionBreakdownEntry>,
    /// Pre-compacted full-tree year × month age matrix (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_age_matrix: Vec<AgeMatrixCell>,
    /// Pre-compacted full-tree MIME/category histogram (computed before IPC tree compaction).
    #[serde(default)]
    pub precompacted_mime_histogram: Vec<MimeHistogramEntry>,
    /// Estimated bytes reclaimable via Copy-on-Write worktree dependency reflinking (`node_modules`, `.venv`, `target`).
    #[serde(default)]
    pub reflink_reclaimable_bytes: u64,
}

impl DiskTreeScanExtras {
    /// Populates all `precompacted_*` Space Lens 3.0 indices from the full uncompacted `tree`.
    pub fn populate_precompacted_indices(&mut self, tree: &DiskTreeNode, top_n: usize) {
        let (alloc_flat, extensions) = build_flat_file_index(tree, DiskSizeBasis::Allocated, top_n);
        let (apparent_flat, apparent_extensions) =
            build_flat_file_index(tree, DiskSizeBasis::Apparent, top_n);
        let (age_matrix, mime_histogram) =
            build_age_matrix_and_mime_histogram(tree, DiskSizeBasis::Allocated);

        self.precompacted_allocated_flat = alloc_flat;
        self.precompacted_apparent_flat = apparent_flat;
        self.precompacted_extensions = extensions;
        self.precompacted_apparent_extensions = apparent_extensions;
        self.precompacted_age_matrix = age_matrix;
        self.precompacted_mime_histogram = mime_histogram;
        let _ = crate::space_lens::estimate_worktree_reflink_overlay(tree, self);
    }

    pub(crate) fn record_provenance(&mut self, path: PathBuf, flag: NodeProvenanceFlags) {
        if flag.is_empty() {
            return;
        }
        *self.provenance_by_path.entry(path).or_default() |= flag;
    }

    pub(crate) fn record_permission_denied(&mut self, path: PathBuf) {
        self.permission_denied_count = self.permission_denied_count.saturating_add(1);
        if self.unreadable_paths.len() < MAX_UNREADABLE_PATHS
            && !self.unreadable_paths.contains(&path)
        {
            self.unreadable_paths.push(path.clone());
        }
        self.record_provenance(path, NodeProvenanceFlags::PERMISSION_DENIED);
    }
}

/// Returns `true` if `name` ends with a sparse VM/container disk image extension.
#[must_use]
pub fn is_sparse_container_ext(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        ".vhdx",
        ".vhd",
        ".qcow2",
        ".vmdk",
        ".vdi",
        ".raw",
        ".img",
        ".sparseimage",
        ".sparsebundle",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Returns `true` when a regular non-placeholder file is sparse (`apparent > physical * 1.5`)
/// and either has positive allocated blocks or uses a sparse container extension (e.g. `.vhdx`, `data.img`).
#[must_use]
pub fn is_sparse_file_entry(
    name: &str,
    is_dir: bool,
    is_placeholder: bool,
    size_bytes: u64,
    apparent_bytes: u64,
) -> bool {
    !is_dir
        && !is_placeholder
        && apparent_bytes > size_bytes.saturating_mul(3) / 2
        && (size_bytes > 0 || is_sparse_container_ext(name))
}

/// Computes the set of APFS firmlink twin paths to skip under `root` from raw `/usr/share/firmlinks` content.
#[must_use]
pub fn compute_firmlink_twin_set(root: &Path, firmlinks_raw: &str) -> HashSet<PathBuf> {
    let parsed = broomie_platform::parse_apfs_firmlinks(firmlinks_raw);
    broomie_platform::firmlink_twin_exclusions(root, &parsed)
        .into_iter()
        .collect()
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn normalize_lexical_root(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR_STR),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(std::path::MAIN_SEPARATOR_STR)
    } else {
        out
    }
}

/// Traversal policy for macOS APFS firmlinks, `/System/Volumes/Data` twins, and Linux Btrfs
/// same-filesystem subvolumes.
#[derive(Debug, Clone, Default)]
pub(crate) struct FirmlinkWalkPolicy {
    pub twin_exclusions: HashSet<PathBuf>,
    pub firmlink_mounts: HashSet<PathBuf>,
    pub companion_data_dev: Option<u64>,
    #[cfg(target_os = "linux")]
    pub btrfs: LinuxBtrfsSubvolPolicy,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxMountPointEntry {
    pub fstype: String,
    pub super_key: String,
    pub mount_root: String,
    pub source: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default)]
pub(crate) struct LinuxBtrfsSubvolPolicy {
    /// `f_fsid` bytes of `walk_root` when it sits on a Btrfs filesystem (`BTRFS_SUPER_MAGIC`).
    pub root_fsid: Option<[u8; 8]>,
    /// Anonymous superblock `major:minor` key from `/proc/self/mountinfo` for `walk_root` (`e.g. "0:30"`).
    pub walk_super_key: Option<String>,
    /// Btrfs subvolume mount root of `walk_root` (`e.g. "/@"`).
    pub walk_mount_root: Option<String>,
    /// Backing block device / source of `walk_root` (`e.g. "/dev/mapper/root"`).
    pub walk_source: Option<String>,
    /// All active mount points strictly under `walk_root` (topmost overmounts kept).
    pub mount_points: HashMap<PathBuf, LinuxMountPointEntry>,
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_octal_field(raw: &str) -> String {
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
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn btrfs_fsid_from_libc_statfs(sfs: &libc::statfs) -> Option<[u8; 8]> {
    #[allow(clippy::unnecessary_cast)]
    if (sfs.f_type as i64) != (libc::BTRFS_SUPER_MAGIC as i64) {
        return None;
    }
    if std::mem::size_of::<libc::fsid_t>() < 8 {
        return None;
    }
    let mut raw = [0u8; 8];
    // SAFETY: `sfs.f_fsid` is an initialized `libc::fsid_t` whose representation is >= 8 bytes,
    // and `raw` is a writable 8-byte stack buffer.
    unsafe {
        std::ptr::copy_nonoverlapping((&raw const sfs.f_fsid).cast::<u8>(), raw.as_mut_ptr(), 8);
    }
    Some(raw)
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_btrfs_fsid_fd(fd: std::os::fd::RawFd) -> Option<[u8; 8]> {
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `fd` is an open directory descriptor and `sfs` points to writable `libc::statfs`.
    if unsafe { libc::fstatfs(fd, sfs.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `libc::fstatfs` returned 0, so `sfs` is initialized.
    let sfs = unsafe { sfs.assume_init() };
    btrfs_fsid_from_libc_statfs(&sfs)
}

#[cfg(target_os = "linux")]
fn probe_btrfs_fsid_nofollow(path: &Path) -> Option<[u8; 8]> {
    use nix::fcntl::{AT_FDCWD, OFlag, openat};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;

    let fd = openat(
        AT_FDCWD,
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    probe_btrfs_fsid_fd(fd.as_raw_fd())
}

#[cfg(target_os = "linux")]
fn is_duplicate_or_ancestor_btrfs_mount_root(
    walk_mount_root: &str,
    child_mount_root: &str,
) -> bool {
    fn norm(s: &str) -> &str {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    }
    let w = norm(walk_mount_root);
    let c = norm(child_mount_root);
    c == w || c == "/" || w.starts_with(&format!("{c}/"))
}

#[cfg(target_os = "linux")]
impl LinuxBtrfsSubvolPolicy {
    pub(crate) fn from_mountinfo_raw(
        walk_root: &Path,
        root_fsid: Option<[u8; 8]>,
        mountinfo_raw: &str,
    ) -> Self {
        let norm_walk = normalize_lexical_root(walk_root);
        let mut all_mounts: HashMap<PathBuf, LinuxMountPointEntry> = HashMap::new();
        for line in mountinfo_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((left, right)) = trimmed.split_once(" - ") else {
                continue;
            };
            let left_fields: Vec<&str> = left.split_whitespace().collect();
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            if left_fields.len() < 5 || right_fields.len() < 2 {
                continue;
            }
            let super_key = left_fields[2].to_string();
            let mount_root = unescape_mountinfo_octal_field(left_fields[3]);
            let mp =
                normalize_lexical_root(Path::new(&unescape_mountinfo_octal_field(left_fields[4])));
            let fstype = right_fields[0].to_string();
            let source = unescape_mountinfo_octal_field(right_fields[1]);
            all_mounts.insert(
                mp,
                LinuxMountPointEntry {
                    fstype,
                    super_key,
                    mount_root,
                    source,
                },
            );
        }

        // Deepest active mount containing `norm_walk`.
        let mut enclosing: Option<(usize, &LinuxMountPointEntry)> = None;
        for (mp, info) in &all_mounts {
            if norm_walk == *mp || norm_walk.starts_with(mp) {
                let score = mp.as_os_str().len();
                if enclosing.is_none_or(|(best, _)| score > best) {
                    enclosing = Some((score, info));
                }
            }
        }

        let (walk_super_key, walk_mount_root, walk_source) = match enclosing {
            Some((_, info)) if info.fstype == "btrfs" => (
                Some(info.super_key.clone()),
                Some(info.mount_root.clone()),
                Some(info.source.clone()),
            ),
            _ => (None, None, None),
        };

        let mount_points = all_mounts
            .into_iter()
            .filter(|(mp, _)| *mp != norm_walk && mp.starts_with(&norm_walk))
            .collect();

        Self {
            root_fsid,
            walk_super_key,
            walk_mount_root,
            walk_source,
            mount_points,
        }
    }

    pub(crate) fn allows_subvol_with_probe(
        &self,
        child_path: &Path,
        entry_dev: u64,
        child_fsid: Option<[u8; 8]>,
        require_live_fsid_for_mounted: bool,
    ) -> bool {
        let Some(expected_fsid) = self.root_fsid else {
            return false;
        };
        let norm_child = normalize_lexical_root(child_path);

        if let Some(mp) = self.mount_points.get(&norm_child) {
            if mp.fstype != "btrfs" {
                return false;
            }
            let same_super = self
                .walk_super_key
                .as_deref()
                .is_some_and(|wk| wk == mp.super_key)
                || self
                    .walk_source
                    .as_deref()
                    .is_some_and(|ws| ws == mp.source);
            if !same_super {
                return false;
            }
            if let Some(ref w_root) = self.walk_mount_root
                && is_duplicate_or_ancestor_btrfs_mount_root(w_root, &mp.mount_root)
            {
                return false;
            }
            return if require_live_fsid_for_mounted {
                child_fsid == Some(expected_fsid)
            } else {
                child_fsid.is_none_or(|id| id == expected_fsid)
            };
        }

        // Unmounted embedded Btrfs subvolume: kernel assigns an anonymous `major == 0` device
        // sharing the exact Btrfs superblock `f_fsid`.
        #[allow(clippy::unnecessary_cast)]
        let major = libc::major(entry_dev as _) as u64;
        major == 0 && child_fsid == Some(expected_fsid)
    }
}

impl FirmlinkWalkPolicy {
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn from_firmlinks_raw(
        root: &Path,
        walk_root: &Path,
        companion_data_dev: Option<u64>,
        raw: &str,
    ) -> Self {
        let mut twin_exclusions = compute_firmlink_twin_set(root, raw);
        if walk_root != root {
            twin_exclusions.extend(compute_firmlink_twin_set(walk_root, raw));
        }

        let norm_root = normalize_lexical_root(root);
        let norm_walk = normalize_lexical_root(walk_root);
        let data_vol = Path::new("/System/Volumes/Data");
        let mut firmlink_mounts = HashSet::new();
        for entry in broomie_platform::parse_apfs_firmlinks(raw) {
            let mount_path = Path::new("/").join(&entry.mount_relative);
            if mount_path == data_vol || mount_path.starts_with(data_vol) {
                continue;
            }
            if mount_path.starts_with(&norm_root) || mount_path.starts_with(&norm_walk) {
                firmlink_mounts.insert(mount_path);
            }
        }

        Self {
            twin_exclusions,
            firmlink_mounts,
            companion_data_dev,
            #[cfg(target_os = "linux")]
            btrfs: LinuxBtrfsSubvolPolicy::default(),
        }
    }

    pub(crate) fn is_twin(&self, path: &Path) -> bool {
        self.twin_exclusions.contains(path)
    }

    /// Returns `Some(next_expected_dev)` if directory traversal may descend into `child_path`,
    /// allowing APFS firmlinks into `/System/Volumes/Data` on macOS and same-UUID Linux Btrfs
    /// subvolumes while skipping unrelated mounts.
    #[cfg_attr(not(any(unix, test)), allow(dead_code))]
    pub(crate) fn next_dev_if_allowed(
        &self,
        child_path: &Path,
        expected_dev: u64,
        entry_dev: Option<u64>,
        is_mount_point: bool,
    ) -> Option<u64> {
        let actual_dev = entry_dev.unwrap_or(expected_dev);
        if !is_mount_point && actual_dev == expected_dev {
            return Some(expected_dev);
        }
        if let Some(data_dev) = self.companion_data_dev
            && self.firmlink_mounts.contains(child_path)
            && entry_dev.is_none_or(|d| d == data_dev)
        {
            return Some(data_dev);
        }
        #[cfg(target_os = "linux")]
        if let Some(actual) = entry_dev
            && self.btrfs.allows_subvol_with_probe(
                child_path,
                actual,
                probe_btrfs_fsid_nofollow(child_path),
                true,
            )
        {
            return Some(actual);
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn next_dev_for_linux_statx(
        &self,
        parent_raw_fd: std::os::fd::RawFd,
        c_name: &std::ffi::CStr,
        child_path: &Path,
        expected_dev: u64,
        actual_dev: u64,
    ) -> Option<u64> {
        if actual_dev == expected_dev {
            return Some(expected_dev);
        }
        self.btrfs.root_fsid?;
        // SAFETY: `parent_raw_fd` is a valid, open directory descriptor from the enclosing `Dir`
        // for the synchronous duration of this `openat` call.
        let parent_fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(parent_raw_fd) };
        let child_fsid = nix::fcntl::openat(
            parent_fd,
            c_name,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .ok()
        .and_then(|fd| {
            use std::os::fd::AsRawFd;
            probe_btrfs_fsid_fd(fd.as_raw_fd())
        });
        if self
            .btrfs
            .allows_subvol_with_probe(child_path, actual_dev, child_fsid, true)
        {
            Some(actual_dev)
        } else {
            None
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn allows_jwalk_entry(&self, entry_path: &Path, actual_dev: u64) -> bool {
        if self.companion_data_dev.is_some_and(|data_dev| {
            actual_dev == data_dev
                && self
                    .firmlink_mounts
                    .iter()
                    .any(|mount| entry_path == mount || entry_path.starts_with(mount))
        }) {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if self.btrfs.allows_subvol_with_probe(
                entry_path,
                actual_dev,
                probe_btrfs_fsid_nofollow(entry_path),
                true,
            ) {
                return true;
            }
        }
        false
    }
}

fn collect_live_firmlink_policy(root: &Path, walk_root: &Path) -> FirmlinkWalkPolicy {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(raw) = std::fs::read_to_string("/usr/share/firmlinks") else {
            return FirmlinkWalkPolicy::default();
        };
        let companion_data_dev = std::fs::symlink_metadata("/System/Volumes/Data")
            .ok()
            .map(|m| m.dev());
        FirmlinkWalkPolicy::from_firmlinks_raw(root, walk_root, companion_data_dev, &raw)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = root;
        let root_fsid = probe_btrfs_fsid_nofollow(walk_root);
        let btrfs = if root_fsid.is_some() {
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            LinuxBtrfsSubvolPolicy::from_mountinfo_raw(walk_root, root_fsid, &mountinfo)
        } else {
            LinuxBtrfsSubvolPolicy::default()
        };
        FirmlinkWalkPolicy {
            btrfs,
            ..FirmlinkWalkPolicy::default()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (root, walk_root);
        FirmlinkWalkPolicy::default()
    }
}

/// High-value heavy directory or storage bucket surfaced for user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenSpaceInsight {
    /// Stable identifier for this insight category.
    pub id: String,
    /// Human-readable display label.
    pub label: String,
    /// Directory path on disk.
    pub path: PathBuf,
    /// Physical disk usage in bytes.
    pub size_bytes: u64,
    /// Actionable guidance for reviewing or reclaiming space safely.
    pub hint: String,
}

/// APFS clone metadata returned for copy-on-write files on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsCloneInfo {
    /// APFS clone/data-stream identifier (`ATTR_CMNEXT_CLONEID`).
    pub clone_id: u64,
    /// Whether `EF_SHARES_ALL_BLOCKS` is set (file shares all data blocks with a clone).
    pub shares_all_blocks: bool,
}

/// Tracks seen APFS full-block clones `(dev, clone_id)` so subsequent unmutated clones
/// do not inflate physical or apparent disk usage.
#[derive(Debug, Default)]
pub struct ApfsCloneTracker {
    seen_clones: HashSet<(u64, u64)>,
}

impl ApfsCloneTracker {
    /// Creates an empty clone tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `info` represents a clone sharing all blocks with a previously seen
    /// file on the same device (`dev`).
    pub fn is_duplicate_full_clone(&mut self, dev: u64, info: ApfsCloneInfo) -> bool {
        info.shares_all_blocks
            && info.clone_id != 0
            && !self.seen_clones.insert((dev, info.clone_id))
    }
}

#[cfg(target_os = "macos")]
mod macos_apfs {
    use std::ffi::{c_char, c_int, c_ulong, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::ApfsCloneInfo;

    pub(super) const ATTR_BIT_MAP_COUNT: u16 = 5;
    pub(super) const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    pub(super) const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
    pub(super) const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
    pub(super) const FSOPT_NOFOLLOW: c_ulong = 0x0000_0001;
    pub(super) const FSOPT_ATTR_CMN_EXTENDED: c_ulong = 0x0000_0020;
    pub(super) const EF_SHARES_ALL_BLOCKS: u64 = 0x0000_0040;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct CloneAttrBuf {
        length: u32,
        returned: AttributeSet,
        clone_id: u64,
        ext_flags: u64,
    }

    unsafe extern "C" {
        fn getattrlist(
            path: *const c_char,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: c_ulong,
        ) -> c_int;
    }

    /// Queries APFS `ATTR_CMNEXT_CLONEID` and `ATTR_CMNEXT_EXT_FLAGS` via `getattrlist`.
    /// Returns `None` on non-APFS volumes or when the filesystem does not support clone IDs.
    pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return None;
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf: Vec<u8> = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
        };
        let mut buf = CloneAttrBuf::default();

        // SAFETY: `c_ptr` points to a NUL-terminated buffer (`stack_buf` or `heap_buf`) valid
        // for the duration of this call; `attr_list` is initialized with `ATTR_BIT_MAP_COUNT`;
        // `buf` is zero-initialized `CloneAttrBuf` whose exact byte size is passed as `attr_buf_size`.
        let rc = unsafe {
            getattrlist(
                c_ptr,
                (&raw mut attr_list).cast::<c_void>(),
                (&raw mut buf).cast::<c_void>(),
                std::mem::size_of::<CloneAttrBuf>(),
                FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
            )
        };

        if rc != 0 || (buf.length as usize) < std::mem::size_of::<CloneAttrBuf>() {
            return None;
        }
        let required_bits = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
        if (buf.returned.forkattr & required_bits) != required_bits || buf.clone_id == 0 {
            return None;
        }

        Some(ApfsCloneInfo {
            clone_id: buf.clone_id,
            shares_all_blocks: (buf.ext_flags & EF_SHARES_ALL_BLOCKS) != 0,
        })
    }
}

/// Queries APFS clone metadata (`ATTR_CMNEXT_CLONEID` / `EF_SHARES_ALL_BLOCKS`) for `path` on macOS.
#[cfg(target_os = "macos")]
pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
    macos_apfs::query_apfs_clone_info(path)
}

fn physical_size<F>(meta: &Metadata, get_path: F) -> u64
where
    F: FnOnce() -> PathBuf,
{
    if broomie_platform::is_cloud_placeholder_metadata(meta) {
        return 0;
    }
    #[cfg(unix)]
    {
        let _ = get_path;
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
        };
        if (meta.file_attributes() & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0
            && let Some(actual) = query_windows_compressed_file_size(&get_path())
        {
            return actual;
        }
        meta.len()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = get_path;
        meta.len()
    }
}

#[cfg(windows)]
fn query_windows_compressed_file_size(path: &Path) -> Option<u64> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_COMPRESSION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileCompressionInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
    };

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CreateFileW` and has not yet been closed.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16 and security/template pointers are null per `CreateFileW`.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(raw_handle);

    let mut comp_info = FILE_COMPRESSION_INFO::default();
    // SAFETY: `raw_handle` is a valid open file handle and `comp_info` holds `FILE_COMPRESSION_INFO`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw_handle,
            FileCompressionInfo,
            (&raw mut comp_info).cast::<c_void>(),
            std::mem::size_of::<FILE_COMPRESSION_INFO>() as u32,
        )
    };
    (ok != 0 && comp_info.CompressedFileSize >= 0).then_some(comp_info.CompressedFileSize as u64)
}

fn modified_utc(meta: &Metadata) -> Option<DateTime<Utc>> {
    meta.modified().ok().map(DateTime::<Utc>::from)
}

pub(crate) fn node_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            path.to_str(),
            Some(
                "/dev"
                    | "/net"
                    | "/System/Volumes/Preboot"
                    | "/System/Volumes/VM"
                    | "/System/Volumes/Recovery"
                    | "/System/Volumes/Update"
                    | "/System/Volumes/iSCPreboot"
                    | "/System/Volumes/Hardware"
            )
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        false
    }
}

/// Returns `true` on Windows for NTFS reparse points (junctions, symlinks, mount points)
/// so directory walkers never recurse through junctions such as `AppData\Local\Application Data`.
pub(crate) fn is_windows_reparse_point_metadata(meta: &Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = meta;
        false
    }
}

struct ScanProgressTracker<'a> {
    started: Instant,
    last_emit_ms: AtomicU64,
    scanned_files: AtomicU64,
    found_bytes: AtomicU64,
    callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>,
}

impl<'a> ScanProgressTracker<'a> {
    fn new(callback: Option<&'a (dyn Fn(DiskScanProgress) + Sync + Send)>) -> Self {
        Self {
            started: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
            scanned_files: AtomicU64::new(0),
            found_bytes: AtomicU64::new(0),
            callback,
        }
    }

    fn record_batch(&self, files: u64, bytes: u64) {
        let Some(cb) = self.callback else {
            return;
        };
        if files == 0 && bytes == 0 {
            return;
        }
        let total_files = self
            .scanned_files
            .fetch_add(files, AtomicOrdering::Relaxed)
            .saturating_add(files);
        let total_bytes = self
            .found_bytes
            .fetch_add(bytes, AtomicOrdering::Relaxed)
            .saturating_add(bytes);
        if total_files < 4096 {
            return;
        }
        let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms < 250 {
            return;
        }
        let prev = self.last_emit_ms.load(AtomicOrdering::Relaxed);
        if elapsed_ms >= prev.saturating_add(120)
            && self
                .last_emit_ms
                .compare_exchange(
                    prev,
                    elapsed_ms,
                    AtomicOrdering::Relaxed,
                    AtomicOrdering::Relaxed,
                )
                .is_ok()
        {
            cb(DiskScanProgress {
                scanned_files: total_files,
                found_bytes: total_bytes,
            });
        }
    }
}

#[derive(Debug)]
struct SharedFileCandidate {
    full_path: PathBuf,
    parent_kept_path: PathBuf,
    name: String,
    modified_at: Option<DateTime<Utc>>,
    dev: u64,
    ino: u64,
    clone_id: Option<u64>,
    is_placeholder: bool,
    raw_phys: u64,
    raw_apparent: u64,
    within_keep_limit: bool,
    is_hardlink: bool,
}

#[derive(Debug, Default)]
struct SubtreeAccumulator {
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    extras: DiskTreeScanExtras,
    shared_candidates: Vec<SharedFileCandidate>,
}

fn merge_scan_extras(dst: &mut DiskTreeScanExtras, src: DiskTreeScanExtras) {
    dst.cloud_stats.placeholder_files = dst
        .cloud_stats
        .placeholder_files
        .saturating_add(src.cloud_stats.placeholder_files);
    dst.cloud_stats.placeholder_apparent_bytes = dst
        .cloud_stats
        .placeholder_apparent_bytes
        .saturating_add(src.cloud_stats.placeholder_apparent_bytes);
    dst.permission_denied_count = dst
        .permission_denied_count
        .saturating_add(src.permission_denied_count);
    for p in src.unreadable_paths {
        if dst.unreadable_paths.len() >= MAX_UNREADABLE_PATHS {
            break;
        }
        if !dst.unreadable_paths.contains(&p) {
            dst.unreadable_paths.push(p);
        }
    }
    for (p, flags) in src.provenance_by_path {
        dst.record_provenance(p, flags);
    }
}

impl SubtreeAccumulator {
    fn merge(&mut self, other: Self) {
        self.size_bytes = self.size_bytes.saturating_add(other.size_bytes);
        self.apparent_bytes = self.apparent_bytes.saturating_add(other.apparent_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        merge_scan_extras(&mut self.extras, other.extras);
        self.shared_candidates.extend(other.shared_candidates);
    }
}

#[derive(Default)]
struct ParentSharedDelta {
    extra_size: u64,
    extra_apparent: u64,
    extra_files: u64,
    extra_nodes: Vec<DiskTreeNode>,
}

fn sort_disk_children(children: &mut [DiskTreeNode]) {
    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn sort_tree_recursive(node: &mut DiskTreeNode) {
    if node.children.is_empty() {
        return;
    }
    for child in &mut node.children {
        if child.is_dir {
            sort_tree_recursive(child);
        }
    }
    sort_disk_children(&mut node.children);
}

fn merge_shared_deltas_recursive(
    node: &mut DiskTreeNode,
    per_parent: &mut HashMap<PathBuf, ParentSharedDelta>,
) -> (u64, u64, u64) {
    let mut added_size = 0u64;
    let mut added_apparent = 0u64;
    let mut added_files = 0u64;

    if let Some(delta) = per_parent.remove(&node.path) {
        added_size = added_size.saturating_add(delta.extra_size);
        added_apparent = added_apparent.saturating_add(delta.extra_apparent);
        added_files = added_files.saturating_add(delta.extra_files);
        for leaf in delta.extra_nodes {
            added_size = added_size.saturating_add(leaf.size_bytes);
            added_apparent = added_apparent.saturating_add(leaf.apparent_bytes);
            added_files = added_files.saturating_add(leaf.file_count);
            node.children.push(leaf);
        }
    }

    for child in &mut node.children {
        if child.is_dir {
            let (cs, ca, cf) = merge_shared_deltas_recursive(child, per_parent);
            added_size = added_size.saturating_add(cs);
            added_apparent = added_apparent.saturating_add(ca);
            added_files = added_files.saturating_add(cf);
        }
    }

    node.size_bytes = node.size_bytes.saturating_add(added_size);
    node.apparent_bytes = node.apparent_bytes.saturating_add(added_apparent);
    node.file_count = node.file_count.saturating_add(added_files);
    if !node.children.is_empty() {
        sort_disk_children(&mut node.children);
    }
    (added_size, added_apparent, added_files)
}

fn finalize_shared_candidates_into_tree(
    tree: &mut DiskTreeNode,
    extras: &mut DiskTreeScanExtras,
    mut shared_candidates: Vec<SharedFileCandidate>,
) {
    if shared_candidates.is_empty() {
        sort_tree_recursive(tree);
        return;
    }

    shared_candidates.sort_by(|a, b| a.full_path.cmp(&b.full_path));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, unused_mut))]
    let mut clone_tracker = ApfsCloneTracker::new();
    let mut per_parent: HashMap<PathBuf, ParentSharedDelta> = HashMap::new();

    for cand in shared_candidates {
        if cand.is_hardlink && !seen_hardlinks.insert((cand.dev, cand.ino)) {
            extras.record_provenance(cand.full_path, NodeProvenanceFlags::HARDLINK_DUPLICATE);
            continue;
        }
        if cand.is_placeholder {
            extras.record_provenance(
                cand.full_path.clone(),
                NodeProvenanceFlags::CLOUD_PLACEHOLDER,
            );
            extras.cloud_stats.placeholder_files =
                extras.cloud_stats.placeholder_files.saturating_add(1);
            extras.cloud_stats.placeholder_apparent_bytes = extras
                .cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(cand.raw_apparent);
        }
        let mut is_dup_clone = false;
        let (phys, apparent) = if cand.is_placeholder {
            (0, cand.raw_apparent)
        } else if let Some(clone_id) = cand.clone_id
            && clone_tracker.is_duplicate_full_clone(
                cand.dev,
                ApfsCloneInfo {
                    clone_id,
                    shares_all_blocks: true,
                },
            )
        {
            is_dup_clone = true;
            (0, cand.raw_apparent)
        } else {
            (cand.raw_phys, cand.raw_apparent)
        };

        if is_dup_clone {
            extras.record_provenance(cand.full_path.clone(), NodeProvenanceFlags::APFS_CLONE);
        } else if is_sparse_file_entry(&cand.name, false, cand.is_placeholder, phys, apparent) {
            extras.record_provenance(cand.full_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
        }

        let delta = per_parent.entry(cand.parent_kept_path).or_default();
        if cand.within_keep_limit {
            delta.extra_nodes.push(DiskTreeNode {
                name: cand.name,
                path: cand.full_path,
                size_bytes: phys,
                apparent_bytes: apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: cand.modified_at,
                children: Vec::new(),
            });
        } else {
            delta.extra_size = delta.extra_size.saturating_add(phys);
            delta.extra_apparent = delta.extra_apparent.saturating_add(apparent);
            delta.extra_files = delta.extra_files.saturating_add(1);
        }
    }

    let _ = merge_shared_deltas_recursive(tree, &mut per_parent);
}

pub(crate) fn prepare_safe_walk(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(PathBuf, Metadata, jwalk::WalkDir), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };
    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);
    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        &firmlink_policy,
        cancel,
    );
    Ok((walk_root, root_meta, walker))
}

pub(crate) fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    firmlink_policy: &FirmlinkWalkPolicy,
    cancel: &CancellationToken,
) -> jwalk::WalkDir {
    let cancel_walk = cancel.clone();
    let firmlink_policy = firmlink_policy.clone();
    #[cfg(not(unix))]
    let _ = &firmlink_policy;
    let parallelism = if rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
        match rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("broomie-diskwalk-{idx}"))
            .build()
        {
            Ok(pool) => jwalk::Parallelism::RayonExistingPool {
                pool: std::sync::Arc::new(pool),
                busy_timeout: None,
            },
            Err(_) => jwalk::Parallelism::Serial,
        }
    };
    WalkDir::new(root)
        .parallelism(parallelism)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            if cancel_walk.is_cancelled() {
                children.clear();
                return;
            }
            children.retain_mut(|res| {
                let Ok(entry) = res else {
                    return true;
                };
                if entry.file_type.is_symlink() {
                    entry.read_children = None;
                    return false;
                }
                if !entry.file_type.is_dir() {
                    return true;
                }
                let entry_path = entry.path();
                #[cfg(unix)]
                {
                    if firmlink_policy.is_twin(&entry_path)
                        || is_virtual_pseudo_fs_root(&entry_path)
                    {
                        entry.read_children = None;
                        return false;
                    }
                    if let Ok(meta) = entry.metadata() {
                        if meta.file_type().is_symlink()
                            || broomie_platform::is_cloud_placeholder_metadata(&meta)
                        {
                            entry.read_children = None;
                            return false;
                        }
                        if let Some(expected_dev) = root_dev {
                            use std::os::unix::fs::MetadataExt;
                            if meta.dev() != expected_dev
                                && !firmlink_policy.allows_jwalk_entry(&entry_path, meta.dev())
                            {
                                entry.read_children = None;
                                return false;
                            }
                        }
                    }
                    true
                }
                #[cfg(not(unix))]
                {
                    if is_virtual_pseudo_fs_root(&entry_path) {
                        entry.read_children = None;
                        return false;
                    }
                    if let Ok(meta) = entry.metadata()
                        && (meta.file_type().is_symlink()
                            || is_windows_reparse_point_metadata(&meta)
                            || broomie_platform::is_cloud_placeholder_metadata(&meta))
                    {
                        entry.read_children = None;
                        return false;
                    }
                    true
                }
            });
        })
}

/// Flat NTFS Master File Table / USN journal entry used to build a [`DiskTreeNode`] tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftRecordEntry {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Logical size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`.
///
/// Uses a `HashSet<u64>` guard to prevent infinite loops on cyclic parent links or duplicate
/// hardlink FRNs, aggregates `size_bytes`, `apparent_bytes`, `file_count`, and `dir_count`,
/// and sorts every directory's `children` descending by `size_bytes`. Returns `None` if
/// `root_frn` is missing from `records`.
pub fn build_disk_tree_from_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
) -> Option<DiskTreeNode> {
    build_disk_tree_from_mft_records_with_max_depth(root_path, root_frn, records, None)
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`,
/// enforcing an optional `max_depth` iteratively during tree construction while still rolling up
/// deeper subtree totals into kept ancestor nodes.
pub fn build_disk_tree_from_mft_records_with_max_depth(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
    max_depth: Option<usize>,
) -> Option<DiskTreeNode> {
    let mut by_frn: HashMap<u64, &MftRecordEntry> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }

    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
            depth: usize,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_size: u64,
            child_count: usize,
            extra_size: u64,
            extra_apparent: u64,
            extra_files: u64,
            extra_dirs: u64,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();
    let keep_limit = max_depth.unwrap_or(usize::MAX);

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter {
                frn,
                path,
                is_root,
                depth,
            } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && rec.name.is_empty() {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                if rec.is_dir && depth >= keep_limit {
                    let mut extra_size = 0u64;
                    let mut extra_apparent = 0u64;
                    let mut extra_files = 0u64;
                    let mut extra_dirs = 0u64;
                    let mut rollup_stack = Vec::new();
                    if let Some(raw_children) = children_by_parent.get(&frn) {
                        for &child_frn in raw_children {
                            if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                                rollup_stack.push(child_frn);
                            }
                        }
                    }
                    while let Some(desc_frn) = rollup_stack.pop() {
                        let Some(desc_rec) = by_frn.get(&desc_frn) else {
                            continue;
                        };
                        if desc_rec.is_dir {
                            extra_dirs = extra_dirs.saturating_add(1);
                            if let Some(raw_children) = children_by_parent.get(&desc_frn) {
                                for &child_frn in raw_children {
                                    if by_frn.contains_key(&child_frn) && visited.insert(child_frn)
                                    {
                                        rollup_stack.push(child_frn);
                                    }
                                }
                            }
                        } else {
                            extra_size = extra_size.saturating_add(desc_rec.size_bytes);
                            extra_apparent = extra_apparent.saturating_add(desc_rec.size_bytes);
                            extra_files = extra_files.saturating_add(1);
                        }
                    }
                    stack.push(Frame::Exit {
                        path,
                        name,
                        is_dir: true,
                        own_size: rec.size_bytes,
                        child_count: 0,
                        extra_size,
                        extra_apparent,
                        extra_files,
                        extra_dirs,
                    });
                    continue;
                }

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_size: rec.size_bytes,
                    child_count,
                    extra_size: 0,
                    extra_apparent: 0,
                    extra_files: 0,
                    extra_dirs: 0,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_size,
                child_count,
                extra_size,
                extra_apparent,
                extra_files,
                extra_dirs,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = extra_size;
                    let mut app = extra_apparent;
                    let mut fc = extra_files;
                    let mut dc = extra_dirs;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    children.sort_by(|a, b| {
                        b.size_bytes
                            .cmp(&a.size_bytes)
                            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                    (sz, app, fc, dc)
                } else {
                    (own_size, own_size, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at: None,
                    children,
                });
            }
        }
    }

    built.pop()
}

/// Parsed NTFS Volume Boot Record (BPB) geometry needed for direct `$MFT` reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBootSector {
    /// Bytes per hardware sector (typically 512 or 4096).
    pub bytes_per_sector: u16,
    /// Sectors per NTFS cluster.
    pub sectors_per_cluster: u8,
    /// Bytes per NTFS cluster (`bytes_per_sector * sectors_per_cluster`).
    pub cluster_size: u64,
    /// Total number of sectors on the volume.
    pub total_sectors: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFT`.
    pub mft_lcn: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFTMirr`.
    pub mft_mirr_lcn: u64,
    /// Size of a single MFT file record in bytes (typically 1024).
    pub mft_record_size: usize,
    /// Size of an NTFS index allocation block in bytes (typically 4096).
    pub index_block_size: usize,
}

/// Decoded non-resident NTFS attribute data run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsDataRun {
    /// Starting Logical Cluster Number on disk (`-1` when the run is sparse).
    pub lcn: i64,
    /// Number of clusters spanned by this run.
    pub cluster_count: u64,
    /// Starting byte offset on the volume (`-1` when the run is sparse).
    pub byte_offset: i64,
    /// Byte length of this run (`cluster_count * cluster_size`).
    pub byte_len: u64,
}

impl NtfsDataRun {
    /// Returns `true` when this run represents a sparse (unallocated zero-filled) extent.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.lcn < 0
    }
}

fn decode_ntfs_record_size(raw: i8, cluster_size: u64) -> Option<usize> {
    if raw > 0 {
        usize::try_from(u64::from(raw as u8).checked_mul(cluster_size)?).ok()
    } else if raw < 0 {
        let shift = u32::try_from(-i16::from(raw)).ok()?;
        if shift > 20 {
            return None;
        }
        1usize.checked_shl(shift)
    } else {
        None
    }
}

/// Parses a 512-byte (or larger) NTFS Volume Boot Sector into [`NtfsBootSector`].
///
/// Validates the `"NTFS    "` OEM identifier, `0x55AA` boot signature, power-of-two sector
/// and cluster sizes, non-negative `$MFT` LCN, and MFT record size.
pub fn parse_ntfs_boot_sector(boot_sector: &[u8]) -> Option<NtfsBootSector> {
    if boot_sector.len() < 512 {
        return None;
    }
    if &boot_sector[0x03..0x0B] != b"NTFS    " {
        return None;
    }
    if boot_sector[0x1FE] != 0x55 || boot_sector[0x1FF] != 0xAA {
        return None;
    }

    let bytes_per_sector = u16::from_le_bytes(boot_sector[0x0B..0x0D].try_into().ok()?);
    if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
        return None;
    }

    let sectors_per_cluster = boot_sector[0x0D];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return None;
    }

    let cluster_size = u64::from(bytes_per_sector).checked_mul(u64::from(sectors_per_cluster))?;
    let total_sectors = u64::from_le_bytes(boot_sector[0x28..0x30].try_into().ok()?);
    let mft_lcn_raw = i64::from_le_bytes(boot_sector[0x30..0x38].try_into().ok()?);
    let mft_mirr_lcn_raw = i64::from_le_bytes(boot_sector[0x38..0x40].try_into().ok()?);
    if mft_lcn_raw < 0 {
        return None;
    }

    let mft_record_size = decode_ntfs_record_size(boot_sector[0x40] as i8, cluster_size)?;
    if !(256..=65536).contains(&mft_record_size) {
        return None;
    }
    let index_block_size =
        decode_ntfs_record_size(boot_sector[0x44] as i8, cluster_size).unwrap_or(4096);

    Some(NtfsBootSector {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        mft_lcn: mft_lcn_raw as u64,
        mft_mirr_lcn: u64::try_from(mft_mirr_lcn_raw).unwrap_or(0),
        mft_record_size,
        index_block_size,
    })
}

/// Decodes an NTFS non-resident attribute runlist (`Mapping Pairs`) into [`NtfsDataRun`] entries.
pub fn parse_mft_data_runs(runlist: &[u8], cluster_size: u64) -> Vec<NtfsDataRun> {
    if cluster_size == 0 {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let mut idx = 0usize;
    let mut prev_lcn = 0i64;

    while idx < runlist.len() {
        let header = runlist[idx];
        idx += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            break;
        }
        let Some(next_idx) = idx
            .checked_add(len_size)
            .and_then(|v| v.checked_add(off_size))
        else {
            break;
        };
        if next_idx > runlist.len() {
            break;
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&runlist[idx..idx + len_size]);
        let cluster_count = u64::from_le_bytes(len_buf);
        idx += len_size;

        let (lcn, byte_offset) = if off_size == 0 {
            (-1i64, -1i64)
        } else {
            let sign_byte = if (runlist[idx + off_size - 1] & 0x80) != 0 {
                0xFF
            } else {
                0x00
            };
            let mut off_buf = [sign_byte; 8];
            off_buf[..off_size].copy_from_slice(&runlist[idx..idx + off_size]);
            idx += off_size;
            let delta = i64::from_le_bytes(off_buf);
            let Some(next_lcn) = prev_lcn.checked_add(delta) else {
                break;
            };
            if next_lcn < 0 {
                break;
            }
            prev_lcn = next_lcn;
            let Some(offset_bytes) = i64::try_from(cluster_size)
                .ok()
                .and_then(|cs| next_lcn.checked_mul(cs))
            else {
                break;
            };
            (next_lcn, offset_bytes)
        };

        let Some(byte_len) = cluster_count.checked_mul(cluster_size) else {
            break;
        };
        runs.push(NtfsDataRun {
            lcn,
            cluster_count,
            byte_offset,
            byte_len,
        });
    }

    runs
}

const NTFS_FILE_RECORD_IN_USE: u16 = 0x0001;
const NTFS_FILE_RECORD_IS_DIR: u16 = 0x0002;
const NTFS_ATTR_STANDARD_INFORMATION: u32 = 0x10;
const NTFS_ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const NTFS_ATTR_FILE_NAME: u32 = 0x30;
const NTFS_ATTR_DATA: u32 = 0x80;
const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;
const NTFS_FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const NTFS_ROOT_FRN: u64 = 5;

const WIN_FILE_ATTR_OFFLINE: u32 = 0x0000_1000;
const WIN_FILE_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
const WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const WIN_CLOUD_PLACEHOLDER_MASK: u32 =
    WIN_FILE_ATTR_OFFLINE | WIN_FILE_ATTR_RECALL_ON_OPEN | WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS;

/// Extended NTFS `$MFT` record capturing `$ATTRIBUTE_LIST`, physical allocated `$DATA` runs,
/// sparse/apparent delta, timestamps, and Cloud Filter attributes while keeping [`MftRecordEntry`]
/// unchanged for backwards compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftExtendedRecord {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Physical allocated size in bytes from `$DATA` (`0` for dirs, sparse holes, and cloud placeholders).
    pub allocated_bytes: u64,
    /// Apparent/logical size in bytes from `$DATA`.
    pub apparent_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Whether Windows Cloud Filter / Offline placeholder attributes are set.
    pub is_cloud_placeholder: bool,
    /// Last modification timestamp decoded from `$STANDARD_INFORMATION` or `$FILE_NAME`.
    pub modified_at: Option<DateTime<Utc>>,
    base_frn: u64,
    best_name_rank: u8,
    file_attributes: u32,
    extension_frns: Vec<u64>,
}

fn windows_filetime_to_utc(filetime: u64) -> Option<DateTime<Utc>> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    if filetime < WINDOWS_TO_UNIX_EPOCH_100NS {
        return None;
    }
    let rel_100ns = filetime - WINDOWS_TO_UNIX_EPOCH_100NS;
    let secs = i64::try_from(rel_100ns / 10_000_000).ok()?;
    let nanos = u32::try_from((rel_100ns % 10_000_000) * 100).unwrap_or(0);
    DateTime::<Utc>::from_timestamp(secs, nanos)
}

fn apply_ntfs_usa_fixup(rec: &mut [u8]) -> bool {
    if rec.len() < 48 || !rec.len().is_multiple_of(512) {
        return false;
    }
    if &rec[0..4] != b"FILE" {
        return false;
    }
    let usa_offset = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    let expected_sectors = rec.len() / 512;
    if usa_offset < 0x2A
        || usa_count != expected_sectors + 1
        || usa_offset
            .checked_add(usa_count.saturating_mul(2))
            .is_none_or(|end| end > rec.len())
    {
        return false;
    }

    let usn0 = rec[usa_offset];
    let usn1 = rec[usa_offset + 1];
    for sector in 0..expected_sectors {
        let sector_end = (sector + 1) * 512 - 2;
        if rec[sector_end] != usn0 || rec[sector_end + 1] != usn1 {
            return false;
        }
        let fix_idx = usa_offset + 2 + sector * 2;
        rec[sector_end] = rec[fix_idx];
        rec[sector_end + 1] = rec[fix_idx + 1];
    }
    true
}

fn ntfs_namespace_rank(namespace: u8) -> u8 {
    match namespace {
        3 => 4, // Win32 & DOS combined
        1 => 3, // Win32
        0 => 2, // POSIX
        2 => 1, // DOS 8.3
        _ => 0,
    }
}

fn parse_single_mft_record(rec: &mut [u8], fallback_frn: u64) -> Option<MftRecordEntry> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    if (flags & NTFS_FILE_RECORD_IN_USE) == 0 {
        return None;
    }
    let base_frn = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?) & NTFS_FRN_MASK;
    if base_frn != 0 {
        return None;
    }
    if !apply_ntfs_usa_fixup(rec) {
        return None;
    }

    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let frn = if first_attr_offset >= 0x30 {
        let raw_num = u32::from_le_bytes(rec[0x2C..0x30].try_into().ok()?);
        if raw_num != 0 {
            u64::from(raw_num)
        } else {
            fallback_frn
        }
    } else {
        fallback_frn
    };
    let is_dir = (flags & NTFS_FILE_RECORD_IS_DIR) != 0;

    let mut best_rank = 0u8;
    let mut best_parent = 0u64;
    let mut best_name: Option<String> = None;
    let mut file_size = 0u64;
    let mut saw_primary_data = false;

    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }

        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9] as usize;

        if attr_type == NTFS_ATTR_FILE_NAME && non_resident == 0 && offset + 24 <= attr_end {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(fn_start) = offset.checked_add(content_off)
                && let Some(fn_end) = fn_start.checked_add(content_len)
                && content_len >= 66
                && fn_end <= attr_end
            {
                let parent_frn = u64::from_le_bytes(rec[fn_start..fn_start + 8].try_into().ok()?)
                    & NTFS_FRN_MASK;
                let chars = rec[fn_start + 64] as usize;
                let namespace = rec[fn_start + 65];
                let name_bytes_len = chars.saturating_mul(2);
                if 66usize
                    .checked_add(name_bytes_len)
                    .is_some_and(|n| n <= content_len)
                {
                    let name_slice = &rec[fn_start + 66..fn_start + 66 + name_bytes_len];
                    let rank = ntfs_namespace_rank(namespace);
                    if best_name.is_none() || rank > best_rank {
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&pair| u16::from_le_bytes(pair))
                            .collect();
                        best_rank = rank;
                        best_parent = parent_frn;
                        best_name = Some(String::from_utf16_lossy(&utf16));
                    }
                }
            }
        } else if attr_type == NTFS_ATTR_DATA && name_len == 0 && !is_dir && !saw_primary_data {
            if non_resident == 0 && offset + 24 <= attr_end {
                let real_size = u64::from(u32::from_le_bytes(
                    rec[offset + 16..offset + 20].try_into().ok()?,
                ));
                file_size = real_size;
                saw_primary_data = true;
            } else if non_resident == 1 && offset + 0x38 <= attr_end {
                let starting_vcn =
                    u64::from_le_bytes(rec[offset + 0x10..offset + 0x18].try_into().ok()?);
                if starting_vcn == 0 {
                    let real_size =
                        u64::from_le_bytes(rec[offset + 0x30..offset + 0x38].try_into().ok()?);
                    let alloc_size =
                        u64::from_le_bytes(rec[offset + 0x28..offset + 0x30].try_into().ok()?);
                    file_size = if real_size > 0 { real_size } else { alloc_size };
                    saw_primary_data = true;
                }
            }
        }

        offset = attr_end;
    }

    let name = best_name?;
    Some(MftRecordEntry {
        file_ref_number: frn,
        parent_file_ref_number: best_parent,
        name,
        size_bytes: if is_dir { 0 } else { file_size },
        is_dir,
    })
}

fn parse_mft_records_into(
    raw_mft: &[u8],
    record_size: usize,
    base_frn_index: u64,
    out: &mut Vec<MftRecordEntry>,
) {
    if record_size < 48 || raw_mft.len() < record_size {
        return;
    }
    let mut scratch = vec![0u8; record_size];
    for (idx, chunk) in raw_mft.chunks_exact(record_size).enumerate() {
        scratch.copy_from_slice(chunk);
        if let Some(entry) =
            parse_single_mft_record(&mut scratch, base_frn_index.saturating_add(idx as u64))
        {
            out.push(entry);
        }
    }
}

/// Parses raw `$MFT` record bytes into [`MftRecordEntry`] values.
///
/// Handles `"FILE"` magic validation, Update Sequence Array (USA) fixup verification and
/// restoration, `$FILE_NAME` namespace preference (Win32/POSIX over DOS 8.3), unnamed `$DATA`
/// resident and non-resident sizes, directory flags, and skips unused/deleted records.
pub fn parse_mft_records_from_slice(raw_mft: &[u8], record_size: usize) -> Vec<MftRecordEntry> {
    if record_size < 48 || raw_mft.len() < record_size {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw_mft.len() / record_size);
    parse_mft_records_into(raw_mft, record_size, 0, &mut out);
    out
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn extract_mft_record_data_runs(raw_record: &[u8], cluster_size: u64) -> Option<Vec<NtfsDataRun>> {
    let mut rec = raw_record.to_vec();
    if !apply_ntfs_usa_fixup(&mut rec) {
        return None;
    }
    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let mut runs = Vec::new();
    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }
        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9];
        if attr_type == NTFS_ATTR_DATA
            && non_resident == 1
            && name_len == 0
            && offset + 0x22 <= attr_end
        {
            let run_off =
                u16::from_le_bytes(rec[offset + 0x20..offset + 0x22].try_into().ok()?) as usize;
            if let Some(run_start) = offset.checked_add(run_off)
                && run_start < attr_end
            {
                runs.extend(parse_mft_data_runs(&rec[run_start..attr_end], cluster_size));
            }
        }
        offset = attr_end;
    }
    if runs.is_empty() { None } else { Some(runs) }
}

fn parse_single_extended_mft_record(
    rec: &mut [u8],
    fallback_frn: u64,
    cluster_size: u64,
) -> Option<MftExtendedRecord> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    if (flags & NTFS_FILE_RECORD_IN_USE) == 0 {
        return None;
    }
    let base_frn = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?) & NTFS_FRN_MASK;
    if !apply_ntfs_usa_fixup(rec) {
        return None;
    }

    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let frn = if first_attr_offset >= 0x30 {
        let raw_num = u32::from_le_bytes(rec[0x2C..0x30].try_into().ok()?);
        if raw_num != 0 {
            u64::from(raw_num)
        } else {
            fallback_frn
        }
    } else {
        fallback_frn
    };
    let is_dir = (flags & NTFS_FILE_RECORD_IS_DIR) != 0;

    let mut best_rank = 0u8;
    let mut best_parent = 0u64;
    let mut best_name: Option<String> = None;
    let mut allocated_bytes = 0u64;
    let mut apparent_bytes = 0u64;
    let mut saw_resident_data = false;
    let mut saw_nonres_data = false;
    let mut file_attributes = 0u32;
    let mut modified_at: Option<DateTime<Utc>> = None;
    let mut extension_frns = Vec::new();

    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }

        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9] as usize;

        if attr_type == NTFS_ATTR_STANDARD_INFORMATION
            && non_resident == 0
            && offset + 24 <= attr_end
        {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(si_start) = offset.checked_add(content_off)
                && let Some(si_end) = si_start.checked_add(content_len)
                && si_end <= attr_end
            {
                if content_len >= 0x10 && modified_at.is_none() {
                    let mtime_raw =
                        u64::from_le_bytes(rec[si_start + 0x08..si_start + 0x10].try_into().ok()?);
                    modified_at = windows_filetime_to_utc(mtime_raw);
                }
                if content_len >= 0x24 {
                    let attrs =
                        u32::from_le_bytes(rec[si_start + 0x20..si_start + 0x24].try_into().ok()?);
                    file_attributes |= attrs;
                }
            }
        } else if attr_type == NTFS_ATTR_ATTRIBUTE_LIST
            && non_resident == 0
            && offset + 24 <= attr_end
        {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(al_start) = offset.checked_add(content_off)
                && let Some(al_end) = al_start.checked_add(content_len)
                && al_end <= attr_end
            {
                let mut pos = al_start;
                while pos.checked_add(26).is_some_and(|e| e <= al_end) {
                    let entry_len = u16::from_le_bytes([rec[pos + 4], rec[pos + 5]]) as usize;
                    if entry_len < 26 {
                        break;
                    }
                    let Some(next_pos) = pos.checked_add(entry_len) else {
                        break;
                    };
                    if next_pos > al_end {
                        break;
                    }
                    let target_frn = u64::from_le_bytes(rec[pos + 16..pos + 24].try_into().ok()?)
                        & NTFS_FRN_MASK;
                    if target_frn != 0 && target_frn != frn && !extension_frns.contains(&target_frn)
                    {
                        extension_frns.push(target_frn);
                    }
                    pos = next_pos;
                }
            }
        } else if attr_type == NTFS_ATTR_FILE_NAME && non_resident == 0 && offset + 24 <= attr_end {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(fn_start) = offset.checked_add(content_off)
                && let Some(fn_end) = fn_start.checked_add(content_len)
                && content_len >= 66
                && fn_end <= attr_end
            {
                let parent_frn = u64::from_le_bytes(rec[fn_start..fn_start + 8].try_into().ok()?)
                    & NTFS_FRN_MASK;
                if modified_at.is_none() {
                    let mtime_raw =
                        u64::from_le_bytes(rec[fn_start + 0x10..fn_start + 0x18].try_into().ok()?);
                    modified_at = windows_filetime_to_utc(mtime_raw);
                }
                let fn_flags =
                    u32::from_le_bytes(rec[fn_start + 0x38..fn_start + 0x3C].try_into().ok()?);
                file_attributes |= fn_flags;

                let chars = rec[fn_start + 64] as usize;
                let namespace = rec[fn_start + 65];
                let name_bytes_len = chars.saturating_mul(2);
                if 66usize
                    .checked_add(name_bytes_len)
                    .is_some_and(|n| n <= content_len)
                {
                    let name_slice = &rec[fn_start + 66..fn_start + 66 + name_bytes_len];
                    let rank = ntfs_namespace_rank(namespace);
                    if best_name.is_none() || rank > best_rank {
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&pair| u16::from_le_bytes(pair))
                            .collect();
                        best_rank = rank;
                        best_parent = parent_frn;
                        best_name = Some(String::from_utf16_lossy(&utf16));
                    }
                }
            }
        } else if attr_type == NTFS_ATTR_DATA && name_len == 0 && !is_dir {
            if non_resident == 0 && offset + 24 <= attr_end && !saw_resident_data {
                let real_size = u64::from(u32::from_le_bytes(
                    rec[offset + 16..offset + 20].try_into().ok()?,
                ));
                apparent_bytes = real_size;
                allocated_bytes = real_size;
                saw_resident_data = true;
            } else if non_resident == 1 && offset + 0x38 <= attr_end {
                let starting_vcn =
                    u64::from_le_bytes(rec[offset + 0x10..offset + 0x18].try_into().ok()?);
                let alloc_hdr =
                    u64::from_le_bytes(rec[offset + 0x28..offset + 0x30].try_into().ok()?);
                let real_size =
                    u64::from_le_bytes(rec[offset + 0x30..offset + 0x38].try_into().ok()?);
                if starting_vcn == 0 && !saw_nonres_data {
                    apparent_bytes = real_size;
                    saw_nonres_data = true;
                }
                let run_off =
                    u16::from_le_bytes(rec[offset + 0x20..offset + 0x22].try_into().ok()?) as usize;
                if run_off >= 0x40
                    && let Some(run_start) = offset.checked_add(run_off)
                    && run_start < attr_end
                    && cluster_size > 0
                {
                    let runs = parse_mft_data_runs(&rec[run_start..attr_end], cluster_size);
                    let run_phys: u64 = runs
                        .iter()
                        .filter(|r| !r.is_sparse())
                        .map(|r| r.byte_len)
                        .fold(0u64, u64::saturating_add);
                    allocated_bytes = allocated_bytes.saturating_add(run_phys);
                } else if run_off == 0 && starting_vcn == 0 {
                    allocated_bytes = allocated_bytes.saturating_add(alloc_hdr);
                }
            }
        }

        offset = attr_end;
    }

    // Retain `base_frn == 0` base records even when `$FILE_NAME` spilled into an
    // `$ATTRIBUTE_LIST` extension record; unnamed orphan records are filtered after merging.
    Some(MftExtendedRecord {
        file_ref_number: frn,
        parent_file_ref_number: best_parent,
        name: best_name.unwrap_or_default(),
        allocated_bytes: if is_dir { 0 } else { allocated_bytes },
        apparent_bytes: if is_dir { 0 } else { apparent_bytes },
        is_dir,
        is_cloud_placeholder: false,
        modified_at,
        base_frn,
        best_name_rank: best_rank,
        file_attributes,
        extension_frns,
    })
}

fn parse_extended_mft_records_into(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
    base_frn_index: u64,
    out: &mut Vec<MftExtendedRecord>,
) {
    if record_size < 48 || raw_mft.len() < record_size {
        return;
    }
    let mut scratch = vec![0u8; record_size];
    for (idx, chunk) in raw_mft.chunks_exact(record_size).enumerate() {
        scratch.copy_from_slice(chunk);
        if let Some(entry) = parse_single_extended_mft_record(
            &mut scratch,
            base_frn_index.saturating_add(idx as u64),
            cluster_size,
        ) {
            out.push(entry);
        }
    }
}

/// Merges `$ATTRIBUTE_LIST` extension records (`base_frn != 0`) onto base FRN records and
/// normalizes Cloud Filter placeholder attributes (`size_bytes = 0`).
#[must_use]
pub fn merge_extended_mft_records(raw_records: Vec<MftExtendedRecord>) -> Vec<MftExtendedRecord> {
    let mut base_map: HashMap<u64, MftExtendedRecord> = HashMap::with_capacity(raw_records.len());
    let mut extensions: Vec<MftExtendedRecord> = Vec::new();

    for rec in raw_records {
        if rec.base_frn == 0 {
            base_map.entry(rec.file_ref_number).or_insert(rec);
        } else {
            extensions.push(rec);
        }
    }

    for ext in extensions {
        let Some(base) = base_map.get_mut(&ext.base_frn) else {
            continue;
        };
        base.file_attributes |= ext.file_attributes;
        if !base.is_dir {
            base.allocated_bytes = base.allocated_bytes.saturating_add(ext.allocated_bytes);
            if base.apparent_bytes == 0 && ext.apparent_bytes > 0 {
                base.apparent_bytes = ext.apparent_bytes;
            }
        }
        if base.modified_at.is_none() {
            base.modified_at = ext.modified_at;
        }
        if !ext.name.is_empty() && ext.best_name_rank > base.best_name_rank {
            base.name = ext.name;
            base.parent_file_ref_number = ext.parent_file_ref_number;
            base.best_name_rank = ext.best_name_rank;
        }
    }

    let mut merged: Vec<MftExtendedRecord> = base_map.into_values().collect();
    merged.retain(|rec| rec.file_ref_number == 5 || !rec.name.is_empty());
    for rec in &mut merged {
        let is_cloud = !rec.is_dir && (rec.file_attributes & WIN_CLOUD_PLACEHOLDER_MASK) != 0;
        if is_cloud {
            rec.is_cloud_placeholder = true;
            rec.allocated_bytes = 0;
        }
    }
    merged.sort_by_key(|r| r.file_ref_number);
    merged
}

/// Parses raw `$MFT` record bytes into merged [`MftExtendedRecord`] values, resolving
/// `$ATTRIBUTE_LIST` extension records, non-resident `$DATA` physical runs (treating sparse
/// runs as 0 physical bytes), and Windows Cloud Filter placeholder attributes.
#[must_use]
pub fn parse_extended_mft_records_from_slice(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
) -> Vec<MftExtendedRecord> {
    if record_size < 48 || raw_mft.len() < record_size {
        return Vec::new();
    }
    let mut raw_records = Vec::with_capacity(raw_mft.len() / record_size);
    parse_extended_mft_records_into(raw_mft, record_size, cluster_size, 0, &mut raw_records);
    merge_extended_mft_records(raw_records)
}

fn ntfs_subpath_components(root_path: &Path) -> Vec<String> {
    let raw = root_path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\??\"))
        .unwrap_or(&raw);
    let after_drive = if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        &trimmed[2..]
    } else {
        trimmed
    };
    after_drive
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect()
}

/// Resolves the NTFS FRN for `root_path` (supporting both drive roots like `C:\` -> FRN 5 and
/// subdirectories like `C:\Users\Alice\Projects`) by walking the parent-FRN chain.
#[must_use]
pub fn resolve_mft_root_frn(root_path: &Path, records: &[MftExtendedRecord]) -> Option<u64> {
    let by_frn: HashMap<u64, &MftExtendedRecord> =
        records.iter().map(|r| (r.file_ref_number, r)).collect();
    if !by_frn.contains_key(&NTFS_ROOT_FRN) {
        return None;
    }
    let components = ntfs_subpath_components(root_path);
    if components.is_empty() {
        return Some(NTFS_ROOT_FRN);
    }

    let mut children_by_parent: HashMap<u64, Vec<&MftExtendedRecord>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number || !rec.is_dir {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec);
    }

    let mut current_frn = NTFS_ROOT_FRN;
    for comp in components {
        let candidates = children_by_parent.get(&current_frn)?;
        let found = candidates.iter().find(|r| r.name == comp).or_else(|| {
            candidates
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&comp))
        })?;
        current_frn = found.file_ref_number;
    }
    Some(current_frn)
}

/// Builds a [`DiskTreeNode`] and [`DiskTreeScanExtras`] from merged [`MftExtendedRecord`] values
/// rooted at `root_frn`, tracking cloud placeholders (`DiskTreeCloudStats`) and `[Sparse]` files.
#[must_use]
pub fn build_disk_tree_from_extended_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftExtendedRecord],
    max_depth: Option<usize>,
) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
    let mut by_frn: HashMap<u64, &MftExtendedRecord> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }
    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
            depth: usize,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_alloc: u64,
            own_apparent: u64,
            modified_at: Option<DateTime<Utc>>,
            child_count: usize,
            extra_size: u64,
            extra_apparent: u64,
            extra_files: u64,
            extra_dirs: u64,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut extras = DiskTreeScanExtras::default();
    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();
    let keep_limit = max_depth.unwrap_or(usize::MAX);

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter {
                frn,
                path,
                is_root,
                depth,
            } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && (rec.name.is_empty() || rec.name == ".") {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                if !rec.is_dir {
                    if rec.is_cloud_placeholder {
                        extras.record_provenance(
                            path.clone(),
                            NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                        );
                        extras.cloud_stats.placeholder_files =
                            extras.cloud_stats.placeholder_files.saturating_add(1);
                        extras.cloud_stats.placeholder_apparent_bytes = extras
                            .cloud_stats
                            .placeholder_apparent_bytes
                            .saturating_add(rec.apparent_bytes);
                    } else if is_sparse_file_entry(
                        &name,
                        false,
                        false,
                        rec.allocated_bytes,
                        rec.apparent_bytes,
                    ) {
                        extras.record_provenance(path.clone(), NodeProvenanceFlags::SPARSE_FILE);
                    }
                }

                if rec.is_dir && depth >= keep_limit {
                    let mut extra_size = 0u64;
                    let mut extra_apparent = 0u64;
                    let mut extra_files = 0u64;
                    let mut extra_dirs = 0u64;
                    let mut rollup_stack = Vec::new();
                    if let Some(raw_children) = children_by_parent.get(&frn) {
                        for &child_frn in raw_children {
                            if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                                rollup_stack.push((child_frn, path.clone()));
                            }
                        }
                    }
                    while let Some((desc_frn, parent_p)) = rollup_stack.pop() {
                        let Some(desc_rec) = by_frn.get(&desc_frn) else {
                            continue;
                        };
                        let desc_path = parent_p.join(&desc_rec.name);
                        if desc_rec.is_dir {
                            extra_dirs = extra_dirs.saturating_add(1);
                            if let Some(raw_children) = children_by_parent.get(&desc_frn) {
                                for &child_frn in raw_children {
                                    if by_frn.contains_key(&child_frn) && visited.insert(child_frn)
                                    {
                                        rollup_stack.push((child_frn, desc_path.clone()));
                                    }
                                }
                            }
                        } else {
                            if desc_rec.is_cloud_placeholder {
                                extras.record_provenance(
                                    desc_path,
                                    NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                                );
                                extras.cloud_stats.placeholder_files =
                                    extras.cloud_stats.placeholder_files.saturating_add(1);
                                extras.cloud_stats.placeholder_apparent_bytes = extras
                                    .cloud_stats
                                    .placeholder_apparent_bytes
                                    .saturating_add(desc_rec.apparent_bytes);
                            } else if is_sparse_file_entry(
                                &desc_rec.name,
                                false,
                                false,
                                desc_rec.allocated_bytes,
                                desc_rec.apparent_bytes,
                            ) {
                                extras
                                    .record_provenance(desc_path, NodeProvenanceFlags::SPARSE_FILE);
                            }
                            extra_size = extra_size.saturating_add(desc_rec.allocated_bytes);
                            extra_apparent = extra_apparent.saturating_add(desc_rec.apparent_bytes);
                            extra_files = extra_files.saturating_add(1);
                        }
                    }
                    stack.push(Frame::Exit {
                        path,
                        name,
                        is_dir: true,
                        own_alloc: 0,
                        own_apparent: 0,
                        modified_at: rec.modified_at,
                        child_count: 0,
                        extra_size,
                        extra_apparent,
                        extra_files,
                        extra_dirs,
                    });
                    continue;
                }

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_alloc: rec.allocated_bytes,
                    own_apparent: rec.apparent_bytes,
                    modified_at: rec.modified_at,
                    child_count,
                    extra_size: 0,
                    extra_apparent: 0,
                    extra_files: 0,
                    extra_dirs: 0,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_alloc,
                own_apparent,
                modified_at,
                child_count,
                extra_size,
                extra_apparent,
                extra_files,
                extra_dirs,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = extra_size;
                    let mut app = extra_apparent;
                    let mut fc = extra_files;
                    let mut dc = extra_dirs;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    sort_disk_children(&mut children);
                    (sz, app, fc, dc)
                } else {
                    (own_alloc, own_apparent, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at,
                    children,
                });
            }
        }
    }

    built.pop().map(|tree| (tree, extras))
}

/// Pure-Rust synthetic `$MFT` slice-to-tree builder supporting subdirectory roots,
/// `$ATTRIBUTE_LIST` extension merging, physical allocated runs (sparse -> 0), and Cloud Filter
/// placeholders.
#[must_use]
pub fn build_disk_tree_from_extended_mft_slice(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
    root_path: &Path,
    max_depth: Option<usize>,
) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
    let records = parse_extended_mft_records_from_slice(raw_mft, record_size, cluster_size);
    let root_frn = resolve_mft_root_frn(root_path, &records)?;
    build_disk_tree_from_extended_mft_records(root_path, root_frn, &records, max_depth)
}

#[cfg(target_os = "macos")]
mod macos_bulk {
    use std::cell::RefCell;
    use std::collections::BinaryHeap;
    use std::ffi::{CStr, OsString, c_char, c_int, c_void};
    use std::fs::Metadata;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

    use chrono::{DateTime, Utc};
    use rayon::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::{
        BoundedLargeFile, DiskTreeNode, DiskTreeScanExtras, FirmlinkWalkPolicy, LargeFileEntry,
        LargeOldFilter, NodeProvenanceFlags, ScanProgressTracker, SharedFileCandidate,
        SubtreeAccumulator, finalize_shared_candidates_into_tree, is_sparse_file_entry,
        is_virtual_pseudo_fs_root, macos_apfs, merge_scan_extras, modified_utc, node_name,
        sort_disk_children,
    };

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

    const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
    const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;

    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
    const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;

    const O_RDONLY: c_int = 0;
    const O_NOFOLLOW: c_int = 0x0100;
    const O_DIRECTORY: c_int = 0x0010_0000;

    const DOT_CSTR: &CStr = c".";

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrReference {
        data_offset: i32,
        length: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec64 {
        tv_sec: i64,
        tv_nsec: i64,
    }

    unsafe extern "C" {
        fn getattrlistbulk(
            dirfd: c_int,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: u64,
        ) -> c_int;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    struct FdGuard(c_int);

    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open file descriptor owned by this guard.
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    thread_local! {
        static BULK_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 128 * 1024]);
    }

    fn open_dir_nofollow_res(path: &Path) -> Result<FdGuard, std::io::Error> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        // SAFETY: `c_ptr` points to a NUL-terminated path buffer valid for the duration of this
        // `open` call, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { open(c_ptr, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(FdGuard(fd))
        }
    }

    fn open_dir_nofollow(path: &Path) -> Option<FdGuard> {
        open_dir_nofollow_res(path).ok()
    }

    fn is_perm_denied(err: &std::io::Error) -> bool {
        matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }

    fn reopen_dir_same(dirfd: c_int) -> Option<FdGuard> {
        // SAFETY: `dirfd` is an open directory fd, `DOT_CSTR` is a static NUL-terminated `"."`
        // string, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { openat(dirfd, DOT_CSTR.as_ptr(), O_RDONLY | O_DIRECTORY) };
        if fd < 0 { None } else { Some(FdGuard(fd)) }
    }

    unsafe fn read_unaligned_at<T: Copy>(buf: &[u8], pos: &mut usize, end: usize) -> Option<T> {
        let size = std::mem::size_of::<T>();
        let next = pos.checked_add(size)?;
        if next > end {
            return None;
        }
        // SAFETY: `pos + size <= end <= buf.len()` has been verified immediately above, and
        // `read_unaligned` handles arbitrary alignment inside packed attribute buffers.
        let val = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(*pos).cast::<T>()) };
        *pos = next;
        Some(val)
    }

    struct BulkEntry {
        name: OsString,
        is_dir: bool,
        is_reg: bool,
        is_mount_point: bool,
        dev: Option<u64>,
        file_id: u64,
        flags: u32,
        link_count: u32,
        alloc_size: u64,
        data_length: u64,
        clone_id: Option<u64>,
        modified_at: Option<DateTime<Utc>>,
    }

    fn parse_bulk_entry(
        buf: &[u8],
        entry_off: usize,
        entry_end: usize,
        apfs_state: Option<&AtomicU8>,
    ) -> Option<BulkEntry> {
        let mut pos = entry_off.checked_add(4)?;
        // SAFETY: `pos` advances strictly within `[entry_off, entry_end]` bounds inside `buf`.
        let returned: AttributeSet = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };

        let mut name = OsString::new();
        let mut dev: Option<u64> = None;
        let mut obj_type: u32 = 0;
        let mut modified_at: Option<DateTime<Utc>> = None;
        let mut flags: u32 = 0;
        let mut file_id: u64 = 0;
        let mut mount_status: u32 = 0;
        let mut link_count: u32 = 1;
        let mut alloc_size: u64 = 0;
        let mut data_length: u64 = 0;
        let mut raw_clone_id: u64 = 0;
        let mut ext_flags: u64 = 0;

        if (returned.commonattr & ATTR_CMN_NAME) != 0 {
            let ref_pos = pos;
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let attr_ref: AttrReference = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let name_start_signed =
                (ref_pos as isize).checked_add(attr_ref.data_offset as isize)?;
            let name_start = usize::try_from(name_start_signed).ok()?;
            let name_end = name_start.checked_add(attr_ref.length as usize)?;
            if name_start < entry_off || name_end > entry_end {
                return None;
            }
            let raw_name = &buf[name_start..name_end];
            let trimmed = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
            name = OsString::from_vec(trimmed.to_vec());
        }
        if (returned.commonattr & ATTR_CMN_DEVID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_dev: i32 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            dev = Some(u64::from(raw_dev as u32));
        }
        if (returned.commonattr & ATTR_CMN_OBJTYPE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            obj_type = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_MODTIME) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let ts: Timespec64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let nanos = u32::try_from(ts.tv_nsec.clamp(0, 999_999_999)).unwrap_or(0);
            modified_at = DateTime::from_timestamp(ts.tv_sec, nanos);
        }
        if (returned.commonattr & ATTR_CMN_FLAGS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            flags = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_FILEID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            file_id = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.dirattr & ATTR_DIR_MOUNTSTATUS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            mount_status = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.fileattr & ATTR_FILE_LINKCOUNT) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            link_count = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.fileattr & ATTR_FILE_ALLOCSIZE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_alloc: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            alloc_size = u64::try_from(raw_alloc).unwrap_or(0);
        }
        if (returned.fileattr & ATTR_FILE_DATALENGTH) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_len: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            data_length = u64::try_from(raw_len).unwrap_or(0);
        }

        if (returned.forkattr & macos_apfs::ATTR_CMNEXT_CLONEID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            raw_clone_id = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.forkattr & macos_apfs::ATTR_CMNEXT_EXT_FLAGS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            ext_flags = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        let required_fork = macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS;
        if let Some(state) = apfs_state {
            if (returned.forkattr & required_fork) == required_fork {
                state
                    .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            } else if obj_type == VREG
                && alloc_size > 0
                && !broomie_platform::cloud::is_macos_dataless_flags(flags)
                && returned.forkattr == 0
            {
                state
                    .compare_exchange(0, 2, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            }
        }

        let clone_id = if (returned.forkattr & required_fork) == required_fork
            && raw_clone_id != 0
            && (ext_flags & macos_apfs::EF_SHARES_ALL_BLOCKS) != 0
        {
            Some(raw_clone_id)
        } else {
            None
        };

        Some(BulkEntry {
            name,
            is_dir: obj_type == VDIR,
            is_reg: obj_type == VREG,
            is_mount_point: (mount_status & DIR_MNTSTATUS_MNTPOINT) != 0,
            dev,
            file_id,
            flags,
            link_count,
            alloc_size,
            data_length,
            clone_id,
            modified_at,
        })
    }

    fn read_bulk_entries_with_options(
        dirfd: c_int,
        attr_list: &mut AttrList,
        options: u64,
        apfs_state: Option<&AtomicU8>,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        let mut entries = Vec::new();
        BULK_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            loop {
                if cancel.is_cancelled() {
                    return Err(());
                }
                // SAFETY: `dirfd` is an open directory fd, `attr_list` uses `ATTR_BIT_MAP_COUNT`,
                // and `buf` is writable for `buf.len()` bytes.
                let count = unsafe {
                    getattrlistbulk(
                        dirfd,
                        (attr_list as *mut AttrList).cast::<c_void>(),
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len(),
                        options,
                    )
                };
                if count < 0 {
                    return Err(());
                }
                if count == 0 {
                    return Ok(());
                }

                let mut entry_off = 0usize;
                for _ in 0..count {
                    if entry_off.checked_add(24).is_none_or(|e| e > buf.len()) {
                        break;
                    }
                    // SAFETY: `entry_off + 4 <= buf.len()` is verified immediately above.
                    let entry_len = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(entry_off).cast::<u32>())
                    } as usize;
                    let Some(entry_end) = entry_off.checked_add(entry_len) else {
                        break;
                    };
                    if entry_len < 24 || entry_end > buf.len() {
                        break;
                    }
                    if let Some(item) = parse_bulk_entry(&buf, entry_off, entry_end, apfs_state) {
                        let name_bytes = item.name.as_bytes();
                        if !name_bytes.is_empty() && name_bytes != b"." && name_bytes != b".." {
                            entries.push(item);
                        }
                    }
                    entry_off = entry_end;
                }
            }
        })?;
        Ok(entries)
    }

    fn read_bulk_entries(
        dirfd: c_int,
        attr_list: &mut AttrList,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        read_bulk_entries_with_options(dirfd, attr_list, FSOPT_NOFOLLOW, None, cancel)
    }

    fn read_bulk_entries_single_pass(
        dirfd: c_int,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        let try_extended = apfs_state.load(AtomicOrdering::Relaxed) != 2;
        let mut attr_list = scan_attr_list(try_extended);
        let options = if try_extended {
            FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED
        } else {
            FSOPT_NOFOLLOW
        };
        match read_bulk_entries_with_options(
            dirfd,
            &mut attr_list,
            options,
            try_extended.then_some(apfs_state),
            cancel,
        ) {
            Ok(entries) => Ok(entries),
            Err(()) if try_extended && !cancel.is_cancelled() => {
                apfs_state.store(2, AtomicOrdering::Relaxed);
                let fallback_fd = reopen_dir_same(dirfd).ok_or(())?;
                let mut fallback_attrs = scan_attr_list(false);
                read_bulk_entries_with_options(
                    fallback_fd.0,
                    &mut fallback_attrs,
                    FSOPT_NOFOLLOW,
                    None,
                    cancel,
                )
            }
            Err(()) => Err(()),
        }
    }

    fn scan_attr_list(include_clones: bool) -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS
                | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: if include_clones {
                macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS
            } else {
                0
            },
        }
    }

    fn is_bulk_file_cloud_placeholder(item: &BulkEntry, dir_path: &Path) -> bool {
        broomie_platform::cloud::is_macos_dataless_flags(item.flags)
            || (item.is_reg
                && item.alloc_size == 0
                && item.data_length > 0
                && broomie_platform::is_macos_cloud_placeholder_raw(
                    &dir_path.join(&item.name),
                    item.flags,
                    item.alloc_size,
                    item.data_length,
                ))
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_rollup_bulk(
        start_dir: PathBuf,
        kept_ancestor_path: &Path,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> SubtreeAccumulator {
        let mut acc = SubtreeAccumulator::default();
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let fd_guard = match open_dir_nofollow_res(&dir_path) {
                Ok(fd) => fd,
                Err(err) => {
                    if is_perm_denied(&err) {
                        acc.extras.record_permission_denied(dir_path);
                    }
                    continue;
                }
            };
            let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(dir_expected_dev);
                if item.is_dir {
                    let child_path = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&child_path) {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                        continue;
                    }
                    if is_virtual_pseudo_fs_root(&child_path)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((child_path, next_dev));
                    continue;
                }
                if !item.is_reg {
                    continue;
                }

                let is_placeholder = is_bulk_file_cloud_placeholder(&item, &dir_path);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                    item.clone_id
                } else {
                    None
                };
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: dir_path.join(&item.name),
                        parent_kept_path: kept_ancestor_path.to_path_buf(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                let child_name = item.name.to_string_lossy();
                if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent)
                {
                    acc.extras.record_provenance(
                        dir_path.join(&item.name),
                        NodeProvenanceFlags::SPARSE_FILE,
                    );
                }

                if is_placeholder {
                    acc.extras.record_provenance(
                        dir_path.join(&item.name),
                        NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                    );
                    acc.extras.cloud_stats.placeholder_files =
                        acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                    acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                        .extras
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if pending_subdirs.len() >= 2
                && rayon::current_num_threads() > 1
                && !cancel.is_cancelled()
            {
                let sub_acc = pending_subdirs
                    .into_par_iter()
                    .map(|(sub, sub_dev)| {
                        scan_dir_rollup_bulk(
                            sub,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                    })
                    .reduce(SubtreeAccumulator::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub_acc);
            } else {
                stack.extend(pending_subdirs);
            }
        }

        acc
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_kept_bulk(
        fs_dir: PathBuf,
        node_path: PathBuf,
        node_name_str: String,
        modified_at: Option<DateTime<Utc>>,
        pre_fd: Option<FdGuard>,
        depth: usize,
        keep_limit: usize,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), ()> {
        if cancel.is_cancelled() {
            return Err(());
        }

        let is_root = pre_fd.is_some();
        let fd_guard = match pre_fd {
            Some(fd) => fd,
            None => match open_dir_nofollow_res(&fs_dir) {
                Ok(fd) => fd,
                Err(err) => {
                    if !is_root && !cancel.is_cancelled() {
                        let mut extras = DiskTreeScanExtras::default();
                        if is_perm_denied(&err) {
                            extras.record_permission_denied(node_path.clone());
                        }
                        return Ok((
                            DiskTreeNode {
                                name: node_name_str,
                                path: node_path,
                                size_bytes: 0,
                                apparent_bytes: 0,
                                file_count: 0,
                                dir_count: 0,
                                is_dir: true,
                                modified_at,
                                children: Vec::new(),
                            },
                            extras,
                            Vec::new(),
                        ));
                    }
                    return Err(());
                }
            },
        };
        let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
            return if !is_root && !cancel.is_cancelled() {
                Ok((
                    DiskTreeNode {
                        name: node_name_str,
                        path: node_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at,
                        children: Vec::new(),
                    },
                    DiskTreeScanExtras::default(),
                    Vec::new(),
                ))
            } else {
                Err(())
            };
        };

        if depth >= keep_limit {
            let mut acc = SubtreeAccumulator::default();
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(expected_dev);
                if item.is_dir {
                    let child_path = fs_dir.join(&item.name);
                    if firmlink_policy.is_twin(&child_path) {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                        continue;
                    }
                    if is_virtual_pseudo_fs_root(&child_path)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((child_path, next_dev));
                    continue;
                }
                if !item.is_reg {
                    continue;
                }

                let is_placeholder = is_bulk_file_cloud_placeholder(&item, &fs_dir);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                    item.clone_id
                } else {
                    None
                };
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: fs_dir.join(&item.name),
                        parent_kept_path: node_path.clone(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                let child_name = item.name.to_string_lossy();
                if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent)
                {
                    acc.extras.record_provenance(
                        fs_dir.join(&item.name),
                        NodeProvenanceFlags::SPARSE_FILE,
                    );
                }

                if is_placeholder {
                    acc.extras.record_provenance(
                        fs_dir.join(&item.name),
                        NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                    );
                    acc.extras.cloud_stats.placeholder_files =
                        acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                    acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                        .extras
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if !pending_subdirs.is_empty() && !cancel.is_cancelled() {
                let sub_acc = if pending_subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .map(|(sub, sub_dev)| {
                            scan_dir_rollup_bulk(
                                sub,
                                &node_path,
                                sub_dev,
                                firmlink_policy,
                                apfs_state,
                                progress,
                                cancel,
                            )
                        })
                        .reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            a
                        })
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub, sub_dev) in pending_subdirs {
                        merged.merge(scan_dir_rollup_bulk(
                            sub,
                            &node_path,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        ));
                    }
                    merged
                };
                acc.merge(sub_acc);
            }

            return Ok((
                DiskTreeNode {
                    name: node_name_str,
                    path: node_path,
                    size_bytes: acc.size_bytes,
                    apparent_bytes: acc.apparent_bytes,
                    file_count: acc.file_count,
                    dir_count: acc.dir_count,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                acc.extras,
                acc.shared_candidates,
            ));
        }

        drop(fd_guard);

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut extras = DiskTreeScanExtras::default();
        let mut shared_candidates = Vec::new();
        let mut children: Vec<DiskTreeNode> = Vec::with_capacity(entries.len());
        let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>, u64)> = Vec::new();
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;

        for item in entries {
            let entry_dev = item.dev.unwrap_or(expected_dev);
            let child_path = fs_dir.join(&item.name);
            let child_name = item.name.to_string_lossy().into_owned();
            if item.is_dir {
                if firmlink_policy.is_twin(&child_path) {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::FIRMLINK_TWIN);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: item.modified_at,
                        children: Vec::new(),
                    });
                    continue;
                }
                if is_virtual_pseudo_fs_root(&child_path)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &child_path,
                    expected_dev,
                    item.dev,
                    item.is_mount_point,
                ) else {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: item.modified_at,
                        children: Vec::new(),
                    });
                    continue;
                };
                subdirs.push((child_path, child_name, item.modified_at, next_dev));
                continue;
            }
            if !item.is_reg {
                continue;
            }

            let is_placeholder = broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                || (item.is_reg
                    && broomie_platform::is_macos_cloud_placeholder_raw(
                        &child_path,
                        item.flags,
                        item.alloc_size,
                        item.data_length,
                    ));
            let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
            let raw_apparent = item.data_length;
            let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                item.clone_id
            } else {
                None
            };
            let is_hardlink = item.link_count > 1;

            if is_hardlink || clone_id.is_some() {
                dir_files = dir_files.saturating_add(1);
                shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: node_path.clone(),
                    name: child_name,
                    modified_at: item.modified_at,
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    is_placeholder,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: true,
                    is_hardlink,
                });
                continue;
            }

            if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            if is_placeholder {
                extras
                    .record_provenance(child_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
                extras.cloud_stats.placeholder_files =
                    extras.cloud_stats.placeholder_files.saturating_add(1);
                extras.cloud_stats.placeholder_apparent_bytes = extras
                    .cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(raw_apparent);
            }
            size_bytes = size_bytes.saturating_add(raw_phys);
            apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
            file_count = file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);

            children.push(DiskTreeNode {
                name: child_name,
                path: child_path,
                size_bytes: raw_phys,
                apparent_bytes: raw_apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: item.modified_at,
                children: Vec::new(),
            });
        }

        progress.record_batch(dir_files, dir_bytes);

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_results: Vec<_> = if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                subdirs
                    .into_par_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
            } else {
                subdirs
                    .into_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
            };

            for (child_node, sub_extras, sub_shared) in sub_results {
                size_bytes = size_bytes.saturating_add(child_node.size_bytes);
                apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
                file_count = file_count.saturating_add(child_node.file_count);
                dir_count = dir_count
                    .saturating_add(child_node.dir_count)
                    .saturating_add(1);
                merge_scan_extras(&mut extras, sub_extras);
                shared_candidates.extend(sub_shared);
                children.push(child_node);
            }
        }

        sort_disk_children(&mut children);

        Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                is_dir: true,
                modified_at,
                children,
            },
            extras,
            shared_candidates,
        ))
    }

    pub(super) fn try_scan_disk_tree_getattrlistbulk(
        root: &Path,
        walk_root: &Path,
        root_meta: &Metadata,
        max_depth: Option<usize>,
        firmlink_policy: &FirmlinkWalkPolicy,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_dev = root_meta.dev();
        let root_fd = open_dir_nofollow(walk_root)?;
        let keep_limit = max_depth.unwrap_or(usize::MAX);
        let apfs_state = AtomicU8::new(0);

        let (mut tree, mut extras, shared_candidates) = scan_dir_kept_bulk(
            walk_root.to_path_buf(),
            root.to_path_buf(),
            node_name(root),
            modified_utc(root_meta),
            Some(root_fd),
            0,
            keep_limit,
            root_dev,
            firmlink_policy,
            &apfs_state,
            progress,
            cancel,
        )
        .ok()?;

        if cancel.is_cancelled() {
            return None;
        }

        finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
        Some((tree, extras))
    }

    fn large_old_attr_list() -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: 0,
        }
    }

    fn push_large_candidate(
        heap: &mut BinaryHeap<BoundedLargeFile>,
        top: usize,
        cand: BoundedLargeFile,
    ) {
        if heap.len() < top {
            heap.push(cand);
        } else if let Some(mut worst) = heap.peek_mut()
            && cand < *worst
        {
            *worst = cand;
        }
    }

    fn scan_large_old_dir_bulk(
        start_dir: PathBuf,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> BinaryHeap<BoundedLargeFile> {
        let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let mut attr_list = large_old_attr_list();
            let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
            for item in entries {
                if item.is_dir {
                    let sub = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&sub)
                        || is_virtual_pseudo_fs_root(&sub)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &sub,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) {
                        subdirs.push((sub, next_dev));
                    }
                    continue;
                }
                if !item.is_reg {
                    continue;
                }
                let is_cloud_placeholder = is_bulk_file_cloud_placeholder(&item, &dir_path);
                if is_cloud_placeholder && !filter.include_cloud_placeholders {
                    continue;
                }
                let size_bytes = item.data_length;
                if size_bytes < filter.min_size_bytes {
                    continue;
                }
                if heap.len() == filter.top
                    && let Some(worst) = heap.peek()
                    && size_bytes < worst.0.size_bytes
                {
                    continue;
                }
                let Some(modified_at) = item.modified_at else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(modified_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if let Some(min_age) = filter.min_age_days
                    && age_days < min_age
                {
                    continue;
                }
                let entry_path = dir_path.join(&item.name);
                let allocated_bytes = if is_cloud_placeholder {
                    0
                } else {
                    item.alloc_size
                };
                let cloud_provider = if is_cloud_placeholder {
                    broomie_platform::detect_cloud_provider_for_path(&entry_path)
                        .map(|p| p.display_name().to_string())
                } else {
                    None
                };
                let cand = BoundedLargeFile(LargeFileEntry {
                    path: entry_path,
                    size_bytes,
                    allocated_bytes,
                    is_cloud_placeholder,
                    cloud_provider,
                    age_days,
                    modified_at,
                });
                push_large_candidate(&mut heap, filter.top, cand);
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let merged = subdirs
                    .into_par_iter()
                    .map(|(sub, sub_dev)| {
                        scan_large_old_dir_bulk(sub, sub_dev, firmlink_policy, filter, now, cancel)
                    })
                    .reduce(
                        || BinaryHeap::with_capacity(filter.top),
                        |mut a, b| {
                            for item in b {
                                push_large_candidate(&mut a, filter.top, item);
                            }
                            a
                        },
                    );
                for item in merged {
                    push_large_candidate(&mut heap, filter.top, item);
                }
            } else {
                stack.extend(subdirs);
            }
        }

        heap
    }

    pub(super) fn try_find_large_old_files_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        firmlink_policy: &FirmlinkWalkPolicy,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<Vec<LargeFileEntry>> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_fd = open_dir_nofollow(walk_root)?;
        let mut attr_list = large_old_attr_list();
        let root_entries = read_bulk_entries(root_fd.0, &mut attr_list, cancel).ok()?;
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for item in root_entries {
            if item.is_dir {
                let sub = walk_root.join(&item.name);
                if firmlink_policy.is_twin(&sub)
                    || is_virtual_pseudo_fs_root(&sub)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &sub,
                    root_dev,
                    item.dev,
                    item.is_mount_point,
                ) {
                    subdirs.push((sub, next_dev));
                }
                continue;
            }
            if !item.is_reg {
                continue;
            }
            let is_cloud_placeholder = is_bulk_file_cloud_placeholder(&item, walk_root);
            if is_cloud_placeholder && !filter.include_cloud_placeholders {
                continue;
            }
            let size_bytes = item.data_length;
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            let Some(modified_at) = item.modified_at else {
                continue;
            };
            let age_days = now
                .signed_duration_since(modified_at)
                .num_days()
                .max(0)
                .cast_unsigned();
            if let Some(min_age) = filter.min_age_days
                && age_days < min_age
            {
                continue;
            }
            let entry_path = walk_root.join(&item.name);
            let allocated_bytes = if is_cloud_placeholder {
                0
            } else {
                item.alloc_size
            };
            let cloud_provider = if is_cloud_placeholder {
                broomie_platform::detect_cloud_provider_for_path(&entry_path)
                    .map(|p| p.display_name().to_string())
            } else {
                None
            };
            push_large_candidate(
                &mut heap,
                filter.top,
                BoundedLargeFile(LargeFileEntry {
                    path: entry_path,
                    size_bytes,
                    allocated_bytes,
                    is_cloud_placeholder,
                    cloud_provider,
                    age_days,
                    modified_at,
                }),
            );
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_heap = subdirs
                .into_par_iter()
                .map(|(sub, sub_dev)| {
                    scan_large_old_dir_bulk(sub, sub_dev, firmlink_policy, filter, now, cancel)
                })
                .reduce(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut a, b| {
                        for item in b {
                            push_large_candidate(&mut a, filter.top, item);
                        }
                        a
                    },
                );
            for item in sub_heap {
                push_large_candidate(&mut heap, filter.top, item);
            }
        }

        if cancel.is_cancelled() {
            return None;
        }
        let mut matches: Vec<LargeFileEntry> = heap.into_iter().map(|e| e.0).collect();
        matches.sort_by(super::compare_large_file_best_first);
        Some(matches)
    }

    #[derive(Default)]
    struct MeasureAcc {
        total: u64,
        shared: Vec<super::MeasureSharedCandidate>,
    }

    impl MeasureAcc {
        fn merge(&mut self, other: Self) {
            self.total = self.total.saturating_add(other.total);
            self.shared.extend(other.shared);
        }
    }

    fn measure_dir_bulk_inner(
        start_dir: PathBuf,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> MeasureAcc {
        let mut acc = MeasureAcc::default();
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
            for item in entries {
                let entry_dev = item.dev.unwrap_or(dir_expected_dev);
                if item.is_dir {
                    let sub = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&sub)
                        || is_virtual_pseudo_fs_root(&sub)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &sub,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) {
                        subdirs.push((sub, next_dev));
                    }
                    continue;
                }
                if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                    continue;
                }
                if let Some(min_days) = min_age_days {
                    let Some(mod_at) = item.modified_at else {
                        continue;
                    };
                    let age_days = now
                        .signed_duration_since(mod_at)
                        .num_days()
                        .max(0)
                        .cast_unsigned();
                    if age_days < min_days {
                        continue;
                    }
                }
                let phys = item.alloc_size;
                if phys == 0 {
                    continue;
                }
                let clone_id = if item.is_reg { item.clone_id } else { None };
                let is_hardlink = item.link_count > 1;
                if is_hardlink || clone_id.is_some() {
                    acc.shared.push(super::MeasureSharedCandidate {
                        path: dir_path.join(&item.name),
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        phys,
                        is_hardlink,
                    });
                } else {
                    acc.total = acc.total.saturating_add(phys);
                }
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let sub = subdirs
                    .into_par_iter()
                    .map(|(s, sub_dev)| {
                        measure_dir_bulk_inner(
                            s,
                            sub_dev,
                            firmlink_policy,
                            min_age_days,
                            now,
                            apfs_state,
                            cancel,
                        )
                    })
                    .reduce(MeasureAcc::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub);
            } else {
                stack.extend(subdirs);
            }
        }

        acc
    }

    pub(super) fn try_measure_dir_physical_bytes_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        firmlink_policy: &FirmlinkWalkPolicy,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let root_fd = open_dir_nofollow(walk_root)?;
        let apfs_state = AtomicU8::new(0);
        let root_entries = read_bulk_entries_single_pass(root_fd.0, &apfs_state, cancel).ok()?;
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut acc = MeasureAcc::default();
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for item in root_entries {
            let entry_dev = item.dev.unwrap_or(root_dev);
            if item.is_dir {
                let sub = walk_root.join(&item.name);
                if firmlink_policy.is_twin(&sub)
                    || is_virtual_pseudo_fs_root(&sub)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &sub,
                    root_dev,
                    item.dev,
                    item.is_mount_point,
                ) {
                    subdirs.push((sub, next_dev));
                }
                continue;
            }
            if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = item.modified_at else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let phys = item.alloc_size;
            if phys == 0 {
                continue;
            }
            let clone_id = if item.is_reg { item.clone_id } else { None };
            let is_hardlink = item.link_count > 1;
            if is_hardlink || clone_id.is_some() {
                acc.shared.push(super::MeasureSharedCandidate {
                    path: walk_root.join(&item.name),
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|(s, sub_dev)| {
                    measure_dir_bulk_inner(
                        s,
                        sub_dev,
                        firmlink_policy,
                        min_age_days,
                        now,
                        &apfs_state,
                        cancel,
                    )
                })
                .reduce(MeasureAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        }

        if cancel.is_cancelled() {
            return Some(0);
        }

        Some(super::finalize_measured_shared(acc.total, acc.shared))
    }
}

#[cfg(target_os = "windows")]
mod windows_mft {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::path::Path;

    use chrono::{DateTime, Utc};
    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_SPARSE_FILE, FILE_BASIC_INFO, FILE_BEGIN, FILE_COMPRESSION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
        FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileBasicInfo, FileCompressionInfo, FileIdType,
        FileStandardInfo, GetFileInformationByHandleEx, OPEN_EXISTING, OpenFileById, ReadFile,
        SetFilePointerEx,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ENUM_USN_DATA, FSCTL_GET_NTFS_VOLUME_DATA, MFT_ENUM_DATA_V0, NTFS_VOLUME_DATA_BUFFER,
        USN_RECORD_V2,
    };

    use super::{
        DiskTreeNode, DiskTreeScanExtras, MftExtendedRecord, WIN_CLOUD_PLACEHOLDER_MASK,
        build_disk_tree_from_extended_mft_records, extract_mft_record_data_runs,
        merge_extended_mft_records, node_name, parse_extended_mft_records_into,
        parse_ntfs_boot_sector, resolve_mft_root_frn, windows_filetime_to_utc,
    };

    const NTFS_ROOT_FRN: u64 = 5;
    const FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 volume handle obtained from `CreateFileW`
                // and has not yet been closed.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn parse_volume_drive_letter(root: &Path) -> Option<char> {
        let raw = root.to_str()?;
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some((bytes[0] as char).to_ascii_uppercase());
        }
        None
    }

    struct UsnFileInfo {
        allocated_bytes: u64,
        apparent_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
    }

    fn query_file_info_by_id(
        volume_handle: HANDLE,
        raw_frn: u64,
        file_attributes: u32,
        is_cloud: bool,
    ) -> Option<UsnFileInfo> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: raw_frn as i64,
            },
        };
        // SAFETY: `volume_handle` is a valid open NTFS volume handle, `desc` is a fully
        // initialized `FILE_ID_DESCRIPTOR` with `dwSize` matching its byte size and
        // `Type == FileIdType`, and `lpSecurityAttributes` is null as allowed by `OpenFileById`.
        let file_handle = unsafe {
            OpenFileById(
                volume_handle,
                &desc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if file_handle == INVALID_HANDLE_VALUE || file_handle.is_null() {
            return None;
        }
        let _file_guard = HandleGuard(file_handle);

        let mut std_info = FILE_STANDARD_INFO::default();
        // SAFETY: `file_handle` is valid and `std_info` is writable for `FILE_STANDARD_INFO` bytes.
        let std_ok = unsafe {
            GetFileInformationByHandleEx(
                file_handle,
                FileStandardInfo,
                (&raw mut std_info).cast::<c_void>(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if std_ok == 0 || std_info.EndOfFile < 0 {
            return None;
        }

        let apparent_bytes = std_info.EndOfFile as u64;
        let allocated_bytes = if is_cloud {
            0
        } else if (file_attributes & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0
        {
            let mut comp_info = FILE_COMPRESSION_INFO::default();
            // SAFETY: `file_handle` is valid and `comp_info` is writable for `FILE_COMPRESSION_INFO` bytes.
            let comp_ok = unsafe {
                GetFileInformationByHandleEx(
                    file_handle,
                    FileCompressionInfo,
                    (&raw mut comp_info).cast::<c_void>(),
                    std::mem::size_of::<FILE_COMPRESSION_INFO>() as u32,
                )
            };
            if comp_ok != 0 && comp_info.CompressedFileSize >= 0 {
                comp_info.CompressedFileSize as u64
            } else {
                u64::try_from(std_info.AllocationSize).unwrap_or(apparent_bytes)
            }
        } else {
            u64::try_from(std_info.AllocationSize).unwrap_or(apparent_bytes)
        };

        let mut basic_info = FILE_BASIC_INFO::default();
        // SAFETY: `file_handle` is valid and `basic_info` is writable for `FILE_BASIC_INFO` bytes.
        let basic_ok = unsafe {
            GetFileInformationByHandleEx(
                file_handle,
                FileBasicInfo,
                (&raw mut basic_info).cast::<c_void>(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        let modified_at = if basic_ok != 0 {
            u64::try_from(basic_info.LastWriteTime)
                .ok()
                .and_then(windows_filetime_to_utc)
        } else {
            None
        };

        Some(UsnFileInfo {
            allocated_bytes,
            apparent_bytes,
            modified_at,
        })
    }

    fn read_volume_at(handle: HANDLE, offset: i64, buf: &mut [u8]) -> bool {
        let mut new_pos: i64 = 0;
        // SAFETY: `handle` is an open Win32 volume handle and `new_pos` is valid writable
        // stack storage for `SetFilePointerEx`.
        let seek_ok = unsafe { SetFilePointerEx(handle, offset, &mut new_pos, FILE_BEGIN) };
        if seek_ok == 0 || new_pos != offset {
            return false;
        }
        let mut total_read = 0usize;
        while total_read < buf.len() {
            let remaining = (buf.len() - total_read).min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            // SAFETY: `handle` is open for `GENERIC_READ`, the slice starting at
            // `buf[total_read..]` has at least `remaining` writable bytes, and `bytes_read`
            // is valid stack storage.
            let ok = unsafe {
                ReadFile(
                    handle,
                    buf.as_mut_ptr().add(total_read),
                    remaining,
                    &raw mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                return false;
            }
            total_read += bytes_read as usize;
        }
        true
    }

    fn try_scan_ntfs_mft_direct_with_handle(
        handle: HANDLE,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        // Read 4096 bytes so raw unbuffered reads succeed on 4Kn NVMe physical sectors; the BPB sits in the first 512 bytes.
        let mut boot_buf = [0u8; 4096];
        if !read_volume_at(handle, 0, &mut boot_buf) {
            return None;
        }
        let boot = parse_ntfs_boot_sector(&boot_buf[..512])?;
        let sector_size = usize::from(boot.bytes_per_sector);
        let rec0_offset = i64::try_from(boot.mft_lcn.checked_mul(boot.cluster_size)?).ok()?;
        let rec0_read_len = boot.mft_record_size.max(sector_size);
        let mut rec0_buf = vec![0u8; rec0_read_len];
        if !read_volume_at(handle, rec0_offset, &mut rec0_buf) {
            return None;
        }
        let runs =
            extract_mft_record_data_runs(&rec0_buf[..boot.mft_record_size], boot.cluster_size)?;

        const MAX_MFT_READ_BYTES: u64 = 2 * 1024 * 1024 * 1024;
        let chunk_target = (1024 * 1024usize)
            .max(boot.mft_record_size)
            .max(sector_size);
        let align_unit = boot.mft_record_size.max(sector_size);
        let chunk_cap = (chunk_target / align_unit).max(1) * align_unit;
        let mut chunk_buf = vec![0u8; chunk_cap];

        let mut raw_records: Vec<MftExtendedRecord> = Vec::new();
        let mut total_mft_bytes = 0u64;
        let mut frn_cursor = 0u64;

        for run in runs {
            if cancel.is_cancelled() {
                return None;
            }
            if run.is_sparse() || run.byte_len == 0 {
                frn_cursor = frn_cursor.saturating_add(run.byte_len / boot.mft_record_size as u64);
                continue;
            }
            let mut run_pos = 0u64;
            while run_pos < run.byte_len {
                if cancel.is_cancelled() {
                    return None;
                }
                if total_mft_bytes >= MAX_MFT_READ_BYTES {
                    return None;
                }
                let remaining = (run.byte_len - run_pos).min(chunk_cap as u64) as usize;
                let read_len = (remaining / align_unit) * align_unit;
                if read_len == 0 {
                    break;
                }
                let disk_offset = run.byte_offset.checked_add(i64::try_from(run_pos).ok()?)?;
                if !read_volume_at(handle, disk_offset, &mut chunk_buf[..read_len]) {
                    return None;
                }
                parse_extended_mft_records_into(
                    &chunk_buf[..read_len],
                    boot.mft_record_size,
                    boot.cluster_size,
                    frn_cursor,
                    &mut raw_records,
                );
                let recs_in_chunk = (read_len / boot.mft_record_size) as u64;
                frn_cursor = frn_cursor.saturating_add(recs_in_chunk);
                run_pos = run_pos.saturating_add(read_len as u64);
                total_mft_bytes = total_mft_bytes.saturating_add(read_len as u64);
            }
        }

        if raw_records.is_empty() {
            return None;
        }
        let mut records = merge_extended_mft_records(raw_records);
        if !records.iter().any(|r| r.file_ref_number == NTFS_ROOT_FRN) {
            records.push(MftExtendedRecord {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                allocated_bytes: 0,
                apparent_bytes: 0,
                is_dir: true,
                is_cloud_placeholder: false,
                modified_at: None,
                base_frn: 0,
                best_name_rank: 4,
                file_attributes: 0,
                extension_frns: Vec::new(),
            });
        }
        let target_frn = resolve_mft_root_frn(root, &records)?;
        build_disk_tree_from_extended_mft_records(root, target_frn, &records, max_depth)
    }

    #[allow(dead_code)]
    pub(super) fn try_scan_ntfs_mft_direct(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and security attributes and template handle
        // pointers are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            return None;
        }
        let handle = HandleGuard(raw_handle);
        try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
    }

    pub(super) fn try_scan_ntfs_volume(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and all pointer arguments for security
        // attributes and template handle are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            tracing::debug!(
                path = %root.display(),
                "CreateFileW failed for NTFS volume (likely insufficient privileges); falling back"
            );
            return None;
        }
        let handle = HandleGuard(raw_handle);

        let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
        let mut bytes_returned: u32 = 0;
        // SAFETY: `handle.0` is a valid volume handle; `vol_data` is sized for
        // `NTFS_VOLUME_DATA_BUFFER` and `bytes_returned` is valid stack storage.
        let is_ntfs = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                (&raw mut vol_data).cast::<c_void>(),
                std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &raw mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if is_ntfs == 0 {
            tracing::debug!(path = %root.display(), "FSCTL_GET_NTFS_VOLUME_DATA failed; not NTFS");
            return None;
        }

        if let Some((tree, extras)) =
            try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
        {
            return Some((tree, extras));
        }
        if cancel.is_cancelled() {
            return None;
        }

        let mut enum_data = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: 0,
            LowUsn: 0,
            HighUsn: i64::MAX,
        };
        // 64 KiB buffer aligned to 8 bytes (`u64`) for `USN_RECORD_V2` reads.
        let mut aligned_buf = vec![0u64; 8192];
        let buf_bytes_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut records: Vec<MftExtendedRecord> = Vec::new();
        let mut file_targets: Vec<(usize, u64, u64, u32, bool)> = Vec::new();
        let mut saw_root = false;

        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let mut returned: u32 = 0;
            // SAFETY: `enum_data` is initialized `MFT_ENUM_DATA_V0`, `aligned_buf` is
            // writable for `buf_bytes_len` bytes, and `returned` is valid stack storage.
            let ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    FSCTL_ENUM_USN_DATA,
                    (&raw const enum_data).cast::<c_void>(),
                    std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                    aligned_buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes_len,
                    &raw mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after `DeviceIoControl` returns 0
                // reads the calling thread's last-error slot and has no pointer preconditions.
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                tracing::debug!(
                    path = %root.display(),
                    win32_error = err,
                    "FSCTL_ENUM_USN_DATA failed; falling back to jwalk"
                );
                return None;
            }
            if returned <= 8 {
                break;
            }

            let byte_len = (returned as usize).min(buf_bytes_len as usize);
            // SAFETY: `aligned_buf` has `byte_len <= aligned_buf.len() * 8` initialized bytes
            // written by `DeviceIoControl`.
            let buf: &[u8] =
                unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), byte_len) };

            let next_frn = u64::from_le_bytes(buf[..8].try_into().ok()?);
            let mut offset = 8usize;

            while offset
                .checked_add(std::mem::size_of::<USN_RECORD_V2>())
                .is_some_and(|end| end <= byte_len)
            {
                // SAFETY: `offset + size_of::<USN_RECORD_V2>() <= byte_len`, so reading an
                // unaligned `USN_RECORD_V2` header is within `buf` bounds.
                let usn_rec = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<USN_RECORD_V2>())
                };
                let rec_len = usn_rec.RecordLength as usize;
                let Some(next_offset) = offset.checked_add(rec_len) else {
                    break;
                };
                if rec_len < std::mem::size_of::<USN_RECORD_V2>() || next_offset > byte_len {
                    break;
                }

                if usn_rec.MajorVersion == 2 {
                    let name_offset = usn_rec.FileNameOffset as usize;
                    let name_bytes = usn_rec.FileNameLength as usize;
                    if let Some(name_end) = name_offset.checked_add(name_bytes)
                        && name_end <= rec_len
                        && name_bytes.is_multiple_of(2)
                    {
                        let name_slice = &buf[offset + name_offset..offset + name_end];
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_le_bytes(c))
                            .collect();
                        let name = String::from_utf16_lossy(&utf16);
                        let frn = usn_rec.FileReferenceNumber & FRN_MASK;
                        let parent_frn = usn_rec.ParentFileReferenceNumber & FRN_MASK;
                        if frn == NTFS_ROOT_FRN {
                            saw_root = true;
                        }
                        let is_dir = (usn_rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let is_cloud =
                            !is_dir && (usn_rec.FileAttributes & WIN_CLOUD_PLACEHOLDER_MASK) != 0;
                        let rec_idx = records.len();
                        records.push(MftExtendedRecord {
                            file_ref_number: frn,
                            parent_file_ref_number: parent_frn,
                            name,
                            allocated_bytes: 0,
                            apparent_bytes: 0,
                            is_dir,
                            is_cloud_placeholder: is_cloud,
                            modified_at: None,
                            base_frn: 0,
                            best_name_rank: 3,
                            file_attributes: usn_rec.FileAttributes,
                            extension_frns: Vec::new(),
                        });
                        if !is_dir {
                            file_targets.push((
                                rec_idx,
                                usn_rec.FileReferenceNumber,
                                parent_frn,
                                usn_rec.FileAttributes,
                                is_cloud,
                            ));
                        }
                    }
                }

                offset = next_offset;
            }

            if next_frn == enum_data.StartFileReferenceNumber {
                break;
            }
            enum_data.StartFileReferenceNumber = next_frn;
        }

        if records.is_empty() {
            tracing::debug!(path = %root.display(), "FSCTL_ENUM_USN_DATA returned empty records; falling back");
            return None;
        }

        if !saw_root {
            records.push(MftExtendedRecord {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                allocated_bytes: 0,
                apparent_bytes: 0,
                is_dir: true,
                is_cloud_placeholder: false,
                modified_at: None,
                base_frn: 0,
                best_name_rank: 4,
                file_attributes: 0,
                extension_frns: Vec::new(),
            });
        }

        let target_frn = resolve_mft_root_frn(root, &records)?;

        // Scope `OpenFileById` metadata queries to files actually inside `target_frn`'s subtree
        // so scanning a small subdirectory does not stat the entire volume.
        let mut dir_children: HashMap<u64, Vec<u64>> = HashMap::new();
        for rec in &records {
            if rec.is_dir && rec.file_ref_number != rec.parent_file_ref_number {
                dir_children
                    .entry(rec.parent_file_ref_number)
                    .or_default()
                    .push(rec.file_ref_number);
            }
        }
        let mut subtree_dirs = HashSet::new();
        let mut dir_stack = vec![target_frn];
        while let Some(dir_frn) = dir_stack.pop() {
            if !subtree_dirs.insert(dir_frn) {
                continue;
            }
            if let Some(children) = dir_children.get(&dir_frn) {
                dir_stack.extend(children.iter().copied());
            }
        }
        file_targets.retain(|&(_, _, parent_frn, _, _)| subtree_dirs.contains(&parent_frn));

        let worker_count = std::thread::available_parallelism()
            .map_or(4, |n| n.get().clamp(2, 8))
            .min(file_targets.len().max(1));
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let file_count = std::sync::atomic::AtomicU64::new(0);
        let resolved_ok_count = std::sync::atomic::AtomicU64::new(0);
        let vol_handle_addr = handle.0 as usize;

        let chunk_results: Vec<Vec<(usize, UsnFileInfo)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(s.spawn(|| {
                    let mut local_updates = Vec::new();
                    let mut local_count = 0u64;
                    let mut local_ok = 0u64;
                    let vol_handle = vol_handle_addr as HANDLE;
                    const CHUNK: usize = 256;
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let start = next_idx.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                        if start >= file_targets.len() {
                            break;
                        }
                        let end = (start + CHUNK).min(file_targets.len());
                        for &(rec_idx, raw_frn, _, attrs, is_cloud) in &file_targets[start..end] {
                            local_count = local_count.saturating_add(1);
                            if let Some(info) =
                                query_file_info_by_id(vol_handle, raw_frn, attrs, is_cloud)
                            {
                                local_updates.push((rec_idx, info));
                                local_ok = local_ok.saturating_add(1);
                            }
                        }
                    }
                    file_count.fetch_add(local_count, std::sync::atomic::Ordering::Relaxed);
                    resolved_ok_count.fetch_add(local_ok, std::sync::atomic::Ordering::Relaxed);
                    local_updates
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        if cancel.is_cancelled() {
            return None;
        }
        for updates in chunk_results {
            for (rec_idx, info) in updates {
                records[rec_idx].apparent_bytes = info.apparent_bytes;
                records[rec_idx].allocated_bytes = info.allocated_bytes;
                records[rec_idx].modified_at = info.modified_at;
            }
        }
        let file_count = file_count.load(std::sync::atomic::Ordering::Relaxed);
        let resolved_ok_count = resolved_ok_count.load(std::sync::atomic::Ordering::Relaxed);
        if file_count > 0 && resolved_ok_count == 0 {
            tracing::debug!(
                path = %root.display(),
                file_count,
                "MFT file info resolution failed for all subtree files; falling back to jwalk"
            );
            return None;
        }

        build_disk_tree_from_extended_mft_records(root, target_frn, &records, max_depth)
    }
}

#[cfg(target_os = "linux")]
mod linux_statx {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::Metadata;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use chrono::{DateTime, Utc};
    use nix::dir::Dir;
    use nix::fcntl::{AT_FDCWD, OFlag, openat};
    use nix::sys::stat::Mode;
    use rayon::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::{
        DiskTreeNode, DiskTreeScanExtras, FirmlinkWalkPolicy, NodeProvenanceFlags,
        ScanProgressTracker, SharedFileCandidate, SubtreeAccumulator,
        finalize_shared_candidates_into_tree, is_sparse_file_entry, merge_scan_extras,
        modified_utc, node_name, sort_disk_children,
    };

    const STATX_MASK: libc::c_uint = libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_NLINK
        | libc::STATX_SIZE
        | libc::STATX_BLOCKS
        | libc::STATX_INO
        | libc::STATX_MTIME;
    const STATX_FLAGS: libc::c_int = libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_DONT_SYNC;
    const MAX_LIVE_PARENT_FD_DEPTH: usize = 64;

    fn dir_open_flags() -> OFlag {
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum StatxScanError {
        Unsupported,
        Cancelled,
    }

    enum StatxEntryError {
        Unsupported,
        Skip,
    }

    enum PathChain<'a> {
        Root(&'a Path),
        Child {
            parent: &'a PathChain<'a>,
            name: &'a CStr,
        },
        Tail {
            parent: &'a PathChain<'a>,
            segments: &'a [CString],
        },
    }

    impl PathChain<'_> {
        fn build_path(&self, extra: &[CString], leaf: Option<&CStr>) -> PathBuf {
            enum Seg<'a> {
                One(&'a CStr),
                Slice(&'a [CString]),
            }
            let mut chain_segs: Vec<Seg<'_>> = Vec::new();
            let mut cur = self;
            let root = loop {
                match cur {
                    PathChain::Root(p) => break *p,
                    PathChain::Child { parent, name } => {
                        chain_segs.push(Seg::One(name));
                        cur = parent;
                    }
                    PathChain::Tail { parent, segments } => {
                        if !segments.is_empty() {
                            chain_segs.push(Seg::Slice(segments));
                        }
                        cur = parent;
                    }
                }
            };
            let mut out = root.to_path_buf();
            for seg in chain_segs.into_iter().rev() {
                match seg {
                    Seg::One(c) => out.push(OsStr::from_bytes(c.to_bytes())),
                    Seg::Slice(slice) => {
                        for c in slice {
                            out.push(OsStr::from_bytes(c.to_bytes()));
                        }
                    }
                }
            }
            for c in extra {
                out.push(OsStr::from_bytes(c.to_bytes()));
            }
            if let Some(leaf_c) = leaf {
                out.push(OsStr::from_bytes(leaf_c.to_bytes()));
            }
            out
        }
    }

    #[inline]
    fn statx_entry(dir_fd: libc::c_int, c_name: &CStr) -> Result<libc::statx, StatxEntryError> {
        let mut stx = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: `dir_fd` is an open directory descriptor, `c_name` is a valid NUL-terminated C
        // string, and `stx` points to writable `libc::statx` storage.
        let rc = unsafe {
            libc::statx(
                dir_fd,
                c_name.as_ptr(),
                STATX_FLAGS,
                STATX_MASK,
                stx.as_mut_ptr(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::ENOSYS) {
                Err(StatxEntryError::Unsupported)
            } else {
                Err(StatxEntryError::Skip)
            };
        }
        // SAFETY: `libc::statx` returned 0, so `stx` is initialized by the kernel.
        Ok(unsafe { stx.assume_init() })
    }

    #[inline]
    fn statx_dev(stx: &libc::statx) -> u64 {
        #[allow(clippy::unnecessary_cast)]
        {
            libc::makedev(stx.stx_dev_major, stx.stx_dev_minor) as u64
        }
    }

    #[inline]
    fn statx_mtime_utc(stx: &libc::statx) -> Option<DateTime<Utc>> {
        if (stx.stx_mask & libc::STATX_MTIME) == 0 {
            return None;
        }
        let nanos = stx.stx_mtime.tv_nsec.min(999_999_999);
        DateTime::from_timestamp(stx.stx_mtime.tv_sec, nanos)
    }

    #[inline]
    fn is_linux_pseudo_fs_entry(at_fs_root: bool, name_bytes: &[u8]) -> bool {
        at_fs_root && matches!(name_bytes, b"proc" | b"sys" | b"dev")
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_rollup_statx(
        mut current_dir: Dir,
        chain: &PathChain<'_>,
        kept_ancestor_path: &Path,
        mut expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        at_fs_root: bool,
        fd_depth: usize,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<SubtreeAccumulator, StatxScanError> {
        let mut acc = SubtreeAccumulator::default();
        let mut tail_names: Vec<CString> = Vec::new();
        let mut cur_at_fs_root = at_fs_root;

        loop {
            if cancel.is_cancelled() {
                return Err(StatxScanError::Cancelled);
            }
            let dir_raw_fd = current_dir.as_raw_fd();
            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(CString, u64)> = Vec::new();

            for entry_res in current_dir.iter() {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let c_name = entry.file_name();
                let name_bytes = c_name.to_bytes();
                if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let stx = match statx_entry(dir_raw_fd, c_name) {
                    Ok(s) => s,
                    Err(StatxEntryError::Unsupported) => return Err(StatxScanError::Unsupported),
                    Err(StatxEntryError::Skip) => continue,
                };
                let mode_type = libc::mode_t::from(stx.stx_mode) & libc::S_IFMT;
                if mode_type == libc::S_IFDIR {
                    if is_linux_pseudo_fs_entry(cur_at_fs_root, name_bytes) {
                        continue;
                    }
                    let child_dev = statx_dev(&stx);
                    let next_dev = if child_dev == expected_dev {
                        expected_dev
                    } else {
                        let candidate_path = chain.build_path(&tail_names, Some(c_name));
                        let Some(allowed_dev) = firmlink_policy.next_dev_for_linux_statx(
                            dir_raw_fd,
                            c_name,
                            &candidate_path,
                            expected_dev,
                            child_dev,
                        ) else {
                            acc.extras.record_provenance(
                                candidate_path,
                                NodeProvenanceFlags::SKIPPED_MOUNT,
                            );
                            continue;
                        };
                        allowed_dev
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((c_name.to_owned(), next_dev));
                    continue;
                }
                if mode_type != libc::S_IFREG {
                    continue;
                }

                let raw_phys = stx.stx_blocks.saturating_mul(512);
                let raw_apparent = stx.stx_size;
                let is_hardlink = stx.stx_nlink > 1;
                if is_hardlink {
                    dir_files = dir_files.saturating_add(1);
                    let full_path = chain.build_path(&tail_names, Some(c_name));
                    let name = OsStr::from_bytes(name_bytes).to_string_lossy().into_owned();
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path,
                        parent_kept_path: kept_ancestor_path.to_path_buf(),
                        name,
                        modified_at: statx_mtime_utc(&stx),
                        dev: statx_dev(&stx),
                        ino: stx.stx_ino,
                        clone_id: None,
                        is_placeholder: false,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink: true,
                    });
                    continue;
                }

                let name_lossy = OsStr::from_bytes(name_bytes).to_string_lossy();
                if is_sparse_file_entry(&name_lossy, false, false, raw_phys, raw_apparent) {
                    let full_path = chain.build_path(&tail_names, Some(c_name));
                    acc.extras
                        .record_provenance(full_path, NodeProvenanceFlags::SPARSE_FILE);
                }

                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if pending_subdirs.is_empty() {
                break;
            }

            if pending_subdirs.len() == 1 {
                let Some((sub_cstr, next_dev)) = pending_subdirs.pop() else {
                    break;
                };
                let next_fd = openat(
                    current_dir.as_fd(),
                    sub_cstr.as_c_str(),
                    dir_open_flags(),
                    Mode::empty(),
                );
                drop(current_dir);
                let fd = match next_fd {
                    Ok(fd) => fd,
                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                        let denied_path = chain.build_path(&tail_names, Some(sub_cstr.as_c_str()));
                        acc.extras.record_permission_denied(denied_path);
                        break;
                    }
                    Err(_) => break,
                };
                let Ok(next_dir) = Dir::from_fd(fd) else {
                    break;
                };
                current_dir = next_dir;
                expected_dev = next_dev;
                tail_names.push(sub_cstr);
                cur_at_fs_root = false;
                continue;
            }

            let tail_chain = PathChain::Tail {
                parent: chain,
                segments: &tail_names,
            };

            if fd_depth < MAX_LIVE_PARENT_FD_DEPTH {
                let parent_fd = current_dir.as_fd();
                let sub_acc = if rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .try_fold(
                            SubtreeAccumulator::default,
                            |mut fold, (sub_cstr, sub_dev)| {
                                if cancel.is_cancelled() {
                                    return Err(StatxScanError::Cancelled);
                                }
                                let fd = match openat(
                                    parent_fd,
                                    sub_cstr.as_c_str(),
                                    dir_open_flags(),
                                    Mode::empty(),
                                ) {
                                    Ok(fd) => fd,
                                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                        let denied_path =
                                            tail_chain.build_path(&[], Some(sub_cstr.as_c_str()));
                                        fold.extras.record_permission_denied(denied_path);
                                        return Ok(fold);
                                    }
                                    Err(_) => return Ok(fold),
                                };
                                let Ok(sub_dir) = Dir::from_fd(fd) else {
                                    return Ok(fold);
                                };
                                let child_chain = PathChain::Child {
                                    parent: &tail_chain,
                                    name: sub_cstr.as_c_str(),
                                };
                                let part = scan_dir_rollup_statx(
                                    sub_dir,
                                    &child_chain,
                                    kept_ancestor_path,
                                    sub_dev,
                                    firmlink_policy,
                                    false,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )?;
                                fold.merge(part);
                                Ok(fold)
                            },
                        )
                        .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            Ok(a)
                        })?
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub_cstr, sub_dev) in pending_subdirs {
                        if cancel.is_cancelled() {
                            return Err(StatxScanError::Cancelled);
                        }
                        let fd = match openat(
                            parent_fd,
                            sub_cstr.as_c_str(),
                            dir_open_flags(),
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                let denied_path =
                                    tail_chain.build_path(&[], Some(sub_cstr.as_c_str()));
                                merged.extras.record_permission_denied(denied_path);
                                continue;
                            }
                            Err(_) => continue,
                        };
                        let Ok(sub_dir) = Dir::from_fd(fd) else {
                            continue;
                        };
                        let child_chain = PathChain::Child {
                            parent: &tail_chain,
                            name: sub_cstr.as_c_str(),
                        };
                        let part = scan_dir_rollup_statx(
                            sub_dir,
                            &child_chain,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            false,
                            fd_depth + 1,
                            progress,
                            cancel,
                        )?;
                        merged.merge(part);
                    }
                    merged
                };
                acc.merge(sub_acc);
            } else {
                let base_dir_path = tail_chain.build_path(&[], None);
                drop(current_dir);
                let sub_acc = if rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .try_fold(
                            SubtreeAccumulator::default,
                            |mut fold, (sub_cstr, sub_dev)| {
                                if cancel.is_cancelled() {
                                    return Err(StatxScanError::Cancelled);
                                }
                                let sub_path =
                                    base_dir_path.join(OsStr::from_bytes(sub_cstr.as_bytes()));
                                let fd = match openat(
                                    AT_FDCWD,
                                    &sub_path,
                                    dir_open_flags(),
                                    Mode::empty(),
                                ) {
                                    Ok(fd) => fd,
                                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                        fold.extras.record_permission_denied(sub_path);
                                        return Ok(fold);
                                    }
                                    Err(_) => return Ok(fold),
                                };
                                let Ok(sub_dir) = Dir::from_fd(fd) else {
                                    return Ok(fold);
                                };
                                let sub_chain = PathChain::Root(&sub_path);
                                let part = scan_dir_rollup_statx(
                                    sub_dir,
                                    &sub_chain,
                                    kept_ancestor_path,
                                    sub_dev,
                                    firmlink_policy,
                                    false,
                                    0,
                                    progress,
                                    cancel,
                                )?;
                                fold.merge(part);
                                Ok(fold)
                            },
                        )
                        .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            Ok(a)
                        })?
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub_cstr, sub_dev) in pending_subdirs {
                        if cancel.is_cancelled() {
                            return Err(StatxScanError::Cancelled);
                        }
                        let sub_path = base_dir_path.join(OsStr::from_bytes(sub_cstr.as_bytes()));
                        let fd = match openat(AT_FDCWD, &sub_path, dir_open_flags(), Mode::empty())
                        {
                            Ok(fd) => fd,
                            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                merged.extras.record_permission_denied(sub_path);
                                continue;
                            }
                            Err(_) => continue,
                        };
                        let Ok(sub_dir) = Dir::from_fd(fd) else {
                            continue;
                        };
                        let sub_chain = PathChain::Root(&sub_path);
                        let part = scan_dir_rollup_statx(
                            sub_dir,
                            &sub_chain,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            false,
                            0,
                            progress,
                            cancel,
                        )?;
                        merged.merge(part);
                    }
                    merged
                };
                acc.merge(sub_acc);
            }
            break;
        }

        Ok(acc)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_kept_statx(
        mut dir: Dir,
        fs_dir: PathBuf,
        node_path: PathBuf,
        node_name_str: String,
        modified_at: Option<DateTime<Utc>>,
        depth: usize,
        keep_limit: usize,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        fd_depth: usize,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), StatxScanError> {
        if cancel.is_cancelled() {
            return Err(StatxScanError::Cancelled);
        }

        if depth >= keep_limit {
            let chain = PathChain::Root(&fs_dir);
            let acc = scan_dir_rollup_statx(
                dir,
                &chain,
                &node_path,
                expected_dev,
                firmlink_policy,
                depth == 0 && fs_dir == Path::new("/"),
                fd_depth,
                progress,
                cancel,
            )?;
            return Ok((
                DiskTreeNode {
                    name: node_name_str,
                    path: node_path,
                    size_bytes: acc.size_bytes,
                    apparent_bytes: acc.apparent_bytes,
                    file_count: acc.file_count,
                    dir_count: acc.dir_count,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                acc.extras,
                acc.shared_candidates,
            ));
        }

        let at_fs_root = depth == 0 && fs_dir == Path::new("/");
        let dir_raw_fd = dir.as_raw_fd();

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut extras = DiskTreeScanExtras::default();
        let mut shared_candidates = Vec::new();
        let mut children: Vec<DiskTreeNode> = Vec::new();
        type StatxKeptSubdir = (CString, PathBuf, String, Option<DateTime<Utc>>, u64);
        let mut subdirs: Vec<StatxKeptSubdir> = Vec::new();
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;

        for entry_res in dir.iter() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let c_name = entry.file_name();
            let name_bytes = c_name.to_bytes();
            if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let stx = match statx_entry(dir_raw_fd, c_name) {
                Ok(s) => s,
                Err(StatxEntryError::Unsupported) => return Err(StatxScanError::Unsupported),
                Err(StatxEntryError::Skip) => continue,
            };

            let os_name = OsStr::from_bytes(name_bytes);
            let child_name = os_name.to_string_lossy().into_owned();
            let child_path = node_path.join(os_name);
            let mode_type = libc::mode_t::from(stx.stx_mode) & libc::S_IFMT;

            if mode_type == libc::S_IFDIR {
                if is_linux_pseudo_fs_entry(at_fs_root, name_bytes) {
                    continue;
                }
                let child_dev = statx_dev(&stx);
                let next_dev = if child_dev == expected_dev {
                    expected_dev
                } else {
                    let Some(allowed_dev) = firmlink_policy.next_dev_for_linux_statx(
                        dir_raw_fd,
                        c_name,
                        &child_path,
                        expected_dev,
                        child_dev,
                    ) else {
                        extras.record_provenance(
                            child_path.clone(),
                            NodeProvenanceFlags::SKIPPED_MOUNT,
                        );
                        children.push(DiskTreeNode {
                            name: child_name,
                            path: child_path,
                            size_bytes: 0,
                            apparent_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                            is_dir: true,
                            modified_at: statx_mtime_utc(&stx),
                            children: Vec::new(),
                        });
                        continue;
                    };
                    allowed_dev
                };
                subdirs.push((
                    c_name.to_owned(),
                    child_path,
                    child_name,
                    statx_mtime_utc(&stx),
                    next_dev,
                ));
                continue;
            }
            if mode_type != libc::S_IFREG {
                continue;
            }

            let raw_phys = stx.stx_blocks.saturating_mul(512);
            let raw_apparent = stx.stx_size;
            let mod_at = statx_mtime_utc(&stx);

            if stx.stx_nlink > 1 {
                dir_files = dir_files.saturating_add(1);
                shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: node_path.clone(),
                    name: child_name,
                    modified_at: mod_at,
                    dev: statx_dev(&stx),
                    ino: stx.stx_ino,
                    clone_id: None,
                    is_placeholder: false,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: true,
                    is_hardlink: true,
                });
                continue;
            }

            if is_sparse_file_entry(&child_name, false, false, raw_phys, raw_apparent) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            size_bytes = size_bytes.saturating_add(raw_phys);
            apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
            file_count = file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);

            children.push(DiskTreeNode {
                name: child_name,
                path: child_path,
                size_bytes: raw_phys,
                apparent_bytes: raw_apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: mod_at,
                children: Vec::new(),
            });
        }

        progress.record_batch(dir_files, dir_bytes);

        if !subdirs.is_empty() {
            enum OpenChild {
                Dir(Dir),
                PermissionDenied,
                Skip,
            }
            let open_child =
                |parent_fd: std::os::fd::BorrowedFd<'_>, sub_cstr: &CStr| -> OpenChild {
                    match openat(parent_fd, sub_cstr, dir_open_flags(), Mode::empty()) {
                        Ok(fd) => Dir::from_fd(fd).map_or(OpenChild::Skip, OpenChild::Dir),
                        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                            OpenChild::PermissionDenied
                        }
                        Err(_) => OpenChild::Skip,
                    }
                };
            let denied_tuple =
                |sub_path: PathBuf, sub_name: String, sub_mod: Option<DateTime<Utc>>| {
                    let mut ex = DiskTreeScanExtras::default();
                    ex.record_permission_denied(sub_path.clone());
                    (
                        DiskTreeNode {
                            name: sub_name,
                            path: sub_path,
                            size_bytes: 0,
                            apparent_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                            is_dir: true,
                            modified_at: sub_mod,
                            children: Vec::new(),
                        },
                        ex,
                        Vec::new(),
                    )
                };

            let sub_results: Vec<_> = if subdirs.len() == 1 {
                if let Some((sub_cstr, sub_path, sub_name, sub_mod, sub_dev)) = subdirs.pop() {
                    let next_dir = open_child(dir.as_fd(), sub_cstr.as_c_str());
                    drop(dir);
                    match next_dir {
                        OpenChild::Dir(sub_dir) => vec![scan_dir_kept_statx(
                            sub_dir,
                            sub_path.clone(),
                            sub_path,
                            sub_name,
                            sub_mod,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            fd_depth,
                            progress,
                            cancel,
                        )?],
                        OpenChild::PermissionDenied => {
                            vec![denied_tuple(sub_path, sub_name, sub_mod)]
                        }
                        OpenChild::Skip => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            } else if fd_depth < MAX_LIVE_PARENT_FD_DEPTH {
                let parent_fd = dir.as_fd();
                if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    subdirs
                        .into_par_iter()
                        .filter_map(|(sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_child(parent_fd, sub_cstr.as_c_str()) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                } else {
                    subdirs
                        .into_iter()
                        .filter_map(|(sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_child(parent_fd, sub_cstr.as_c_str()) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                }
            } else {
                drop(dir);
                let open_from_path = |sub_path: &Path| -> OpenChild {
                    match openat(AT_FDCWD, sub_path, dir_open_flags(), Mode::empty()) {
                        Ok(fd) => Dir::from_fd(fd).map_or(OpenChild::Skip, OpenChild::Dir),
                        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                            OpenChild::PermissionDenied
                        }
                        Err(_) => OpenChild::Skip,
                    }
                };
                if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    subdirs
                        .into_par_iter()
                        .filter_map(|(_sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_from_path(&sub_path) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    0,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                } else {
                    subdirs
                        .into_iter()
                        .filter_map(|(_sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_from_path(&sub_path) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    0,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                }
            };

            for (child_node, sub_extras, sub_shared) in sub_results {
                size_bytes = size_bytes.saturating_add(child_node.size_bytes);
                apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
                file_count = file_count.saturating_add(child_node.file_count);
                dir_count = dir_count
                    .saturating_add(child_node.dir_count)
                    .saturating_add(1);
                merge_scan_extras(&mut extras, sub_extras);
                shared_candidates.extend(sub_shared);
                children.push(child_node);
            }
        }

        sort_disk_children(&mut children);

        Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                is_dir: true,
                modified_at,
                children,
            },
            extras,
            shared_candidates,
        ))
    }

    pub(super) fn try_scan_disk_tree_linux_statx(
        root: &Path,
        walk_root: &Path,
        root_meta: &Metadata,
        max_depth: Option<usize>,
        firmlink_policy: &FirmlinkWalkPolicy,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<Option<(DiskTreeNode, DiskTreeScanExtras)>, StatxScanError> {
        if cancel.is_cancelled() {
            return Err(StatxScanError::Cancelled);
        }
        let root_fd = match openat(AT_FDCWD, walk_root, dir_open_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                let mut extras = DiskTreeScanExtras::default();
                extras.record_permission_denied(root.to_path_buf());
                return Ok(Some((
                    DiskTreeNode {
                        name: node_name(root),
                        path: root.to_path_buf(),
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: modified_utc(root_meta),
                        children: Vec::new(),
                    },
                    extras,
                )));
            }
            Err(_) => return Ok(None),
        };
        let Ok(root_dir) = Dir::from_fd(root_fd) else {
            return Ok(None);
        };
        let root_dev = match statx_entry(root_dir.as_raw_fd(), c".") {
            Ok(stx) => statx_dev(&stx),
            Err(StatxEntryError::Unsupported) => return Ok(None),
            Err(StatxEntryError::Skip) => return Ok(None),
        };

        let keep_limit = max_depth.unwrap_or(usize::MAX);
        match scan_dir_kept_statx(
            root_dir,
            walk_root.to_path_buf(),
            root.to_path_buf(),
            node_name(root),
            modified_utc(root_meta),
            0,
            keep_limit,
            root_dev,
            firmlink_policy,
            0,
            progress,
            cancel,
        ) {
            Ok((mut tree, mut extras, shared_candidates)) => {
                if cancel.is_cancelled() {
                    return Err(StatxScanError::Cancelled);
                }
                finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
                Ok(Some((tree, extras)))
            }
            Err(StatxScanError::Unsupported) => Ok(None),
            Err(StatxScanError::Cancelled) => Err(StatxScanError::Cancelled),
        }
    }
}

/// Scans `root` in parallel (`jwalk`/`rayon`) and builds a recursive [`DiskTreeNode`] tree
/// sorted by `size_bytes` descending, respecting `max_depth` and `cancel`.
pub fn scan_disk_tree(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<DiskTreeNode, AnalyzerError> {
    scan_disk_tree_with_cloud_stats(root, max_depth, cancel).map(|(tree, _stats)| tree)
}

/// Scans `root` like [`scan_disk_tree`], also returning [`DiskTreeCloudStats`] tracking
/// cloud-only placeholders (`SF_DATALESS` / Windows Cloud Filter) whose allocated bytes are
/// counted as `0`.
pub fn scan_disk_tree_with_cloud_stats(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<(DiskTreeNode, DiskTreeCloudStats), AnalyzerError> {
    scan_disk_tree_with_progress(root, max_depth, cancel, None)
}

/// Scans `root` recursively using parallel workers while invoking an optional throttled
/// `on_progress` callback for long-running scans (`>= 250ms` and `>= 4096` files).
pub fn scan_disk_tree_with_progress(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
) -> Result<(DiskTreeNode, DiskTreeCloudStats), AnalyzerError> {
    scan_disk_tree_full_inner(root, max_depth, cancel, on_progress, false)
        .map(|(tree, extras)| (tree, extras.cloud_stats))
}

/// Full Space Lens 3.0 scan returning `(DiskTreeNode, DiskTreeScanExtras)` with cloud stats,
/// `EACCES`/`EPERM` unreadable paths (capped at 200), per-path provenance flags, and pre-compacted
/// full-tree flat/extension/age/MIME indices computed before IPC compaction.
pub fn scan_disk_tree_full(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
) -> Result<(DiskTreeNode, DiskTreeScanExtras), AnalyzerError> {
    scan_disk_tree_full_inner(root, max_depth, cancel, on_progress, true)
}

fn scan_disk_tree_full_inner(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
    on_progress: Option<&(dyn Fn(DiskScanProgress) + Sync + Send)>,
    populate_precompacted: bool,
) -> Result<(DiskTreeNode, DiskTreeScanExtras), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some((tree, mut extras)) = windows_mft::try_scan_ntfs_volume(root, max_depth, cancel)
        {
            if populate_precompacted {
                extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
            }
            return Ok((tree, extras));
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "NTFS MFT fast path skipped or failed; falling back to parallel read_dir scanner"
        );
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if !root_meta.is_dir() {
        let is_file = root_meta.is_file();
        let mut extras = DiskTreeScanExtras::default();
        let is_placeholder =
            is_file && broomie_platform::is_cloud_placeholder_metadata_at(root, &root_meta);
        if is_placeholder {
            extras.record_provenance(root.to_path_buf(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
            extras.cloud_stats.placeholder_files = 1;
            extras.cloud_stats.placeholder_apparent_bytes = root_meta.len();
        }
        let phys = if is_placeholder {
            0
        } else {
            physical_size(&root_meta, || root.to_path_buf())
        };
        let apparent = root_meta.len();
        let name = node_name(root);
        if is_sparse_file_entry(&name, false, is_placeholder, phys, apparent) {
            extras.record_provenance(root.to_path_buf(), NodeProvenanceFlags::SPARSE_FILE);
        }
        let tree = DiskTreeNode {
            name,
            path: root.to_path_buf(),
            size_bytes: phys,
            apparent_bytes: apparent,
            file_count: u64::from(is_file),
            dir_count: 0,
            is_dir: false,
            modified_at: modified_utc(&root_meta),
            children: Vec::new(),
        };
        if populate_precompacted {
            extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
        }
        return Ok((tree, extras));
    }

    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let progress = ScanProgressTracker::new(on_progress);
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some((tree, mut extras)) = macos_bulk::try_scan_disk_tree_getattrlistbulk(
            root,
            &walk_root,
            &root_meta,
            max_depth,
            &firmlink_policy,
            &progress,
            cancel,
        ) {
            if populate_precompacted {
                extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
            }
            return Ok((tree, extras));
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "macOS getattrlistbulk fast path skipped or failed; falling back to parallel read_dir scanner"
        );
    }

    #[cfg(target_os = "linux")]
    {
        match linux_statx::try_scan_disk_tree_linux_statx(
            root,
            &walk_root,
            &root_meta,
            max_depth,
            &firmlink_policy,
            &progress,
            cancel,
        ) {
            Ok(Some((tree, mut extras))) => {
                if populate_precompacted {
                    extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
                }
                return Ok((tree, extras));
            }
            Ok(None) => {}
            Err(linux_statx::StatxScanError::Cancelled) => return Err(AnalyzerError::Cancelled),
            Err(linux_statx::StatxScanError::Unsupported) => {}
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "Linux statx/dirfd fast path skipped or unsupported; falling back to parallel read_dir scanner"
        );
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    let keep_limit = max_depth.unwrap_or(usize::MAX);
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    let apfs_state = AtomicU8::new(0);

    let (mut tree, mut extras, shared_candidates) = scan_dir_kept_parallel(
        walk_root,
        root.to_path_buf(),
        node_name(root),
        modified_utc(&root_meta),
        0,
        keep_limit,
        root_dev,
        &firmlink_policy,
        &apfs_state,
        &progress,
        cancel,
    )?;

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
    if populate_precompacted {
        extras.populate_precompacted_indices(&tree, PRECOMPACT_FLAT_TOP_N);
    }
    Ok((tree, extras))
}

/// Default node budget for `DiskTreeNode` payloads sent over daemon IPC.
///
/// Compacts pathological trees (>32,000 nodes) below [`MAX_DAEMON_FRAME_BYTES`] while leaving
/// typical scans untouched.
pub const MAX_IPC_DISK_TREE_NODES: usize = 32_000;

/// Counts the total number of nodes in `tree` iteratively.
#[must_use]
pub fn count_disk_tree_nodes(tree: &DiskTreeNode) -> usize {
    let mut count = 0usize;
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        count += 1;
        for child in &node.children {
            stack.push(child);
        }
    }
    count
}

/// Progressively compacts `tree` so its total node count is at most `max_nodes`, collapsing the
/// deepest and smallest subtrees first while preserving exact rolled-up `size_bytes`,
/// `apparent_bytes`, `file_count`, and `dir_count` on `tree` and all retained directory nodes.
///
/// Returns `true` if the tree was modified; trees already within `max_nodes` are untouched.
pub fn compact_disk_tree_for_ipc(tree: &mut DiskTreeNode, max_nodes: usize) -> bool {
    let initial_nodes = count_disk_tree_nodes(tree);
    if initial_nodes <= max_nodes {
        return false;
    }

    if max_nodes <= 1 {
        tree.children.clear();
        return true;
    }

    struct CompactNodeInfo {
        depth: usize,
        subtree_nodes: usize,
        child_count: usize,
        size_bytes: u64,
    }

    enum Pass1Frame<'a> {
        Enter(&'a DiskTreeNode, usize, Option<usize>),
        Exit(usize, Option<usize>),
    }

    let mut nodes: Vec<CompactNodeInfo> = Vec::with_capacity(initial_nodes);
    let mut stack = Vec::with_capacity(64);
    stack.push(Pass1Frame::Enter(tree, 0, None));

    while let Some(frame) = stack.pop() {
        match frame {
            Pass1Frame::Enter(node, depth, parent_id) => {
                let id = nodes.len();
                nodes.push(CompactNodeInfo {
                    depth,
                    subtree_nodes: 1,
                    child_count: node.children.len(),
                    size_bytes: node.size_bytes,
                });
                stack.push(Pass1Frame::Exit(id, parent_id));
                for child in node.children.iter().rev() {
                    stack.push(Pass1Frame::Enter(child, depth + 1, Some(id)));
                }
            }
            Pass1Frame::Exit(id, parent_id) => {
                if let Some(pid) = parent_id {
                    nodes[pid].subtree_nodes = nodes[pid]
                        .subtree_nodes
                        .saturating_add(nodes[id].subtree_nodes);
                }
            }
        }
    }

    let mut prunable: Vec<usize> = (0..nodes.len())
        .filter(|&id| nodes[id].depth >= 1 && nodes[id].child_count > 0)
        .collect();
    prunable.sort_unstable_by(|&a, &b| {
        nodes[b]
            .depth
            .cmp(&nodes[a].depth)
            .then_with(|| nodes[a].size_bytes.cmp(&nodes[b].size_bytes))
            .then_with(|| a.cmp(&b))
    });

    let mut collapse = vec![false; nodes.len()];
    let mut remaining = nodes.len();
    for id in prunable {
        if remaining <= max_nodes {
            break;
        }
        collapse[id] = true;
        remaining = remaining.saturating_sub(nodes[id].child_count);
    }

    let mut cursor = 0usize;
    let mut mut_stack: Vec<&mut DiskTreeNode> = Vec::with_capacity(64);
    mut_stack.push(tree);
    while let Some(node) = mut_stack.pop() {
        let id = cursor;
        cursor += 1;
        if collapse[id] {
            node.children.clear();
            cursor += nodes[id].subtree_nodes.saturating_sub(1);
        } else {
            for child in node.children.iter_mut().rev() {
                mut_stack.push(child);
            }
        }
    }

    // Extreme flat directory fallback: keep only the largest top-level children within budget.
    if remaining > max_nodes {
        let keep_children = max_nodes.saturating_sub(1);
        for child in &mut tree.children {
            if !child.children.is_empty() {
                let removed = count_disk_tree_nodes(child).saturating_sub(1);
                child.children.clear();
                remaining = remaining.saturating_sub(removed);
            }
        }
        if remaining > max_nodes && tree.children.len() > keep_children {
            tree.children.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                    .then_with(|| a.name.cmp(&b.name))
            });
            tree.children.truncate(keep_children);
        }
    }

    true
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_rollup_parallel(
    start_dir: PathBuf,
    kept_ancestor_path: &Path,
    expected_dev: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<SubtreeAccumulator, AnalyzerError> {
    let mut acc = SubtreeAccumulator::default();
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let rd = match std::fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    acc.extras.record_permission_denied(dir_path);
                }
                continue;
            }
        };
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;
        let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let is_dir = meta.is_dir();

            if is_dir {
                let child_path = entry.path();
                if firmlink_policy.is_twin(&child_path) {
                    acc.extras
                        .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                    continue;
                }
                if is_virtual_pseudo_fs_root(&child_path)
                    || is_windows_reparse_point_metadata(&meta)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let entry_dev = meta.dev();
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(entry_dev),
                        false,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                acc.dir_count = acc.dir_count.saturating_add(1);
                pending_subdirs.push((child_path, next_dev));
                continue;
            }
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || is_windows_reparse_point_metadata(&meta)
            {
                continue;
            }

            let child_path = entry.path();
            let is_placeholder =
                broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
            let raw_phys = if is_placeholder {
                0
            } else {
                physical_size(&meta, || child_path.clone())
            };
            let raw_apparent = meta.len();

            #[cfg(unix)]
            let (dev, ino, is_hardlink) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino(), meta.nlink() > 1)
            };
            #[cfg(not(unix))]
            let (dev, ino, is_hardlink) = (0u64, 0u64, false);

            #[cfg(target_os = "macos")]
            let clone_id = if !is_placeholder
                && raw_phys > 0
                && meta.is_file()
                && apfs_state.load(AtomicOrdering::Relaxed) != 2
            {
                if let Some(info) = query_apfs_clone_info(&child_path) {
                    apfs_state
                        .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                        .ok();
                    if info.shares_all_blocks && info.clone_id != 0 {
                        Some(info.clone_id)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            #[cfg(not(target_os = "macos"))]
            let clone_id: Option<u64> = None;

            if is_hardlink || clone_id.is_some() {
                dir_files = dir_files.saturating_add(1);
                acc.shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: kept_ancestor_path.to_path_buf(),
                    name: entry.file_name().to_string_lossy().into_owned(),
                    modified_at: modified_utc(&meta),
                    dev,
                    ino,
                    clone_id,
                    is_placeholder,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: false,
                    is_hardlink,
                });
                continue;
            }

            let child_name = entry.file_name().to_string_lossy().into_owned();
            if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
                acc.extras
                    .record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            if is_placeholder {
                acc.extras
                    .record_provenance(child_path, NodeProvenanceFlags::CLOUD_PLACEHOLDER);
                acc.extras.cloud_stats.placeholder_files =
                    acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                    .extras
                    .cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(raw_apparent);
            }
            acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
            acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
            acc.file_count = acc.file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);
        }

        progress.record_batch(dir_files, dir_bytes);

        if pending_subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub_acc = pending_subdirs
                .into_par_iter()
                .try_fold(SubtreeAccumulator::default, |mut fold, (sub, sub_dev)| {
                    let part = scan_dir_rollup_parallel(
                        sub,
                        kept_ancestor_path,
                        sub_dev,
                        firmlink_policy,
                        apfs_state,
                        progress,
                        cancel,
                    )?;
                    fold.merge(part);
                    Ok::<SubtreeAccumulator, AnalyzerError>(fold)
                })
                .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                    a.merge(b);
                    Ok(a)
                })?;
            acc.merge(sub_acc);
        } else {
            stack.extend(pending_subdirs);
        }
    }

    Ok(acc)
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_kept_parallel(
    fs_dir: PathBuf,
    node_path: PathBuf,
    node_name_str: String,
    modified_at: Option<DateTime<Utc>>,
    depth: usize,
    keep_limit: usize,
    expected_dev: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    apfs_state: &AtomicU8,
    progress: &ScanProgressTracker<'_>,
    cancel: &CancellationToken,
) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    if depth >= keep_limit {
        let acc = scan_dir_rollup_parallel(
            fs_dir,
            &node_path,
            expected_dev,
            firmlink_policy,
            apfs_state,
            progress,
            cancel,
        )?;
        return Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes: acc.size_bytes,
                apparent_bytes: acc.apparent_bytes,
                file_count: acc.file_count,
                dir_count: acc.dir_count,
                is_dir: true,
                modified_at,
                children: Vec::new(),
            },
            acc.extras,
            acc.shared_candidates,
        ));
    }

    let rd = match std::fs::read_dir(&fs_dir) {
        Ok(rd) => rd,
        Err(err) => {
            let mut extras = DiskTreeScanExtras::default();
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                extras.record_permission_denied(node_path.clone());
            }
            return Ok((
                DiskTreeNode {
                    name: node_name_str,
                    path: node_path,
                    size_bytes: 0,
                    apparent_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                extras,
                Vec::new(),
            ));
        }
    };

    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);
    #[cfg(not(target_os = "macos"))]
    let _ = apfs_state;

    let mut size_bytes = 0u64;
    let mut apparent_bytes = 0u64;
    let mut file_count = 0u64;
    let mut dir_count = 0u64;
    let mut extras = DiskTreeScanExtras::default();
    let mut shared_candidates = Vec::new();
    let mut children: Vec<DiskTreeNode> = Vec::new();
    let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>, u64)> = Vec::new();
    let mut dir_files = 0u64;
    let mut dir_bytes = 0u64;

    for entry_res in rd {
        let Ok(entry) = entry_res else {
            continue;
        };
        let child_path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();

        if is_dir {
            let child_name = entry.file_name().to_string_lossy().into_owned();
            if firmlink_policy.is_twin(&child_path) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::FIRMLINK_TWIN);
                children.push(DiskTreeNode {
                    name: child_name,
                    path: child_path,
                    size_bytes: 0,
                    apparent_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                    is_dir: true,
                    modified_at: modified_utc(&meta),
                    children: Vec::new(),
                });
                continue;
            }
            if is_virtual_pseudo_fs_root(&child_path)
                || is_windows_reparse_point_metadata(&meta)
                || broomie_platform::is_cloud_placeholder_metadata(&meta)
            {
                continue;
            }
            #[cfg(unix)]
            let next_dev = {
                use std::os::unix::fs::MetadataExt;
                let entry_dev = meta.dev();
                let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &child_path,
                    expected_dev,
                    Some(entry_dev),
                    false,
                ) else {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: modified_utc(&meta),
                        children: Vec::new(),
                    });
                    continue;
                };
                next_dev
            };
            #[cfg(not(unix))]
            let next_dev = expected_dev;
            subdirs.push((child_path, child_name, modified_utc(&meta), next_dev));
            continue;
        }
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || is_windows_reparse_point_metadata(&meta)
        {
            continue;
        }

        let is_placeholder = broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
        let raw_phys = if is_placeholder {
            0
        } else {
            physical_size(&meta, || child_path.clone())
        };
        let raw_apparent = meta.len();
        let mod_at = modified_utc(&meta);
        let child_name = entry.file_name().to_string_lossy().into_owned();

        #[cfg(unix)]
        let (dev, ino, is_hardlink) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino(), meta.nlink() > 1)
        };
        #[cfg(not(unix))]
        let (dev, ino, is_hardlink) = (0u64, 0u64, false);

        #[cfg(target_os = "macos")]
        let clone_id = if !is_placeholder
            && raw_phys > 0
            && meta.is_file()
            && apfs_state.load(AtomicOrdering::Relaxed) != 2
        {
            if let Some(info) = query_apfs_clone_info(&child_path) {
                apfs_state
                    .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
                if info.shares_all_blocks && info.clone_id != 0 {
                    Some(info.clone_id)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let clone_id: Option<u64> = None;

        if is_hardlink || clone_id.is_some() {
            dir_files = dir_files.saturating_add(1);
            shared_candidates.push(SharedFileCandidate {
                full_path: child_path,
                parent_kept_path: node_path.clone(),
                name: child_name,
                modified_at: mod_at,
                dev,
                ino,
                clone_id,
                is_placeholder,
                raw_phys,
                raw_apparent,
                within_keep_limit: true,
                is_hardlink,
            });
            continue;
        }

        if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
            extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
        }

        if is_placeholder {
            extras.record_provenance(child_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
            extras.cloud_stats.placeholder_files =
                extras.cloud_stats.placeholder_files.saturating_add(1);
            extras.cloud_stats.placeholder_apparent_bytes = extras
                .cloud_stats
                .placeholder_apparent_bytes
                .saturating_add(raw_apparent);
        }
        size_bytes = size_bytes.saturating_add(raw_phys);
        apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
        file_count = file_count.saturating_add(1);
        dir_files = dir_files.saturating_add(1);
        dir_bytes = dir_bytes.saturating_add(raw_phys);

        children.push(DiskTreeNode {
            name: child_name,
            path: child_path,
            size_bytes: raw_phys,
            apparent_bytes: raw_apparent,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: mod_at,
            children: Vec::new(),
        });
    }

    progress.record_batch(dir_files, dir_bytes);

    if !subdirs.is_empty() {
        let sub_results: Vec<_> = if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            subdirs
                .into_par_iter()
                .map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        sub_dev,
                        firmlink_policy,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        } else {
            subdirs
                .into_iter()
                .map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                    scan_dir_kept_parallel(
                        sub_fs.clone(),
                        sub_fs,
                        sub_name,
                        sub_mod,
                        depth + 1,
                        keep_limit,
                        sub_dev,
                        firmlink_policy,
                        apfs_state,
                        progress,
                        cancel,
                    )
                })
                .collect::<Result<Vec<_>, AnalyzerError>>()?
        };

        for (child_node, sub_extras, sub_shared) in sub_results {
            size_bytes = size_bytes.saturating_add(child_node.size_bytes);
            apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
            file_count = file_count.saturating_add(child_node.file_count);
            dir_count = dir_count
                .saturating_add(child_node.dir_count)
                .saturating_add(1);
            merge_scan_extras(&mut extras, sub_extras);
            shared_candidates.extend(sub_shared);
            children.push(child_node);
        }
    }

    sort_disk_children(&mut children);

    Ok((
        DiskTreeNode {
            name: node_name_str,
            path: node_path,
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at,
            children,
        },
        extras,
        shared_candidates,
    ))
}

#[derive(Debug, Clone)]
struct BoundedLargeFile(LargeFileEntry);

impl PartialEq for BoundedLargeFile {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for BoundedLargeFile {}

impl PartialOrd for BoundedLargeFile {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BoundedLargeFile {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_large_file_best_first(&self.0, &other.0)
    }
}

fn compare_large_file_best_first(a: &LargeFileEntry, b: &LargeFileEntry) -> Ordering {
    b.size_bytes
        .cmp(&a.size_bytes)
        .then_with(|| b.age_days.cmp(&a.age_days))
        .then_with(|| a.path.cmp(&b.path))
}

fn push_large_bounded(heap: &mut BinaryHeap<BoundedLargeFile>, top: usize, cand: BoundedLargeFile) {
    if heap.len() < top {
        heap.push(cand);
    } else if let Some(mut worst) = heap.peek_mut()
        && cand < *worst
    {
        *worst = cand;
    }
}

#[cfg(unix)]
fn large_file_allocated_bytes(meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn large_file_allocated_bytes(meta: &Metadata) -> u64 {
    meta.len()
}

fn find_large_old_dir_parallel(
    start_dir: PathBuf,
    expected_dev: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    filter: &LargeOldFilter,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<BinaryHeap<BoundedLargeFile>, AnalyzerError> {
    let mut heap: BinaryHeap<BoundedLargeFile> = BinaryHeap::with_capacity(filter.top);
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if firmlink_policy.is_twin(&child_path)
                    || is_virtual_pseudo_fs_root(&child_path)
                    || is_windows_reparse_point_metadata(&meta)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(meta.dev()),
                        false,
                    ) else {
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                subdirs.push((child_path, next_dev));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let is_cloud_placeholder =
                broomie_platform::is_cloud_placeholder_metadata_at(&child_path, &meta);
            if is_cloud_placeholder && !filter.include_cloud_placeholders {
                continue;
            }
            let size_bytes = meta.len();
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            if heap.len() == filter.top
                && let Some(worst) = heap.peek()
                && size_bytes < worst.0.size_bytes
            {
                continue;
            }
            let Some(modified_at) = modified_utc(&meta) else {
                continue;
            };
            let age_days = now
                .signed_duration_since(modified_at)
                .num_days()
                .max(0)
                .cast_unsigned();
            if let Some(min_age) = filter.min_age_days
                && age_days < min_age
            {
                continue;
            }
            let allocated_bytes = if is_cloud_placeholder {
                0
            } else {
                large_file_allocated_bytes(&meta)
            };
            let cloud_provider = if is_cloud_placeholder {
                broomie_platform::detect_cloud_provider_for_path(&child_path)
                    .map(|p| p.display_name().to_string())
            } else {
                None
            };
            push_large_bounded(
                &mut heap,
                filter.top,
                BoundedLargeFile(LargeFileEntry {
                    path: child_path,
                    size_bytes,
                    allocated_bytes,
                    is_cloud_placeholder,
                    cloud_provider,
                    age_days,
                    modified_at,
                }),
            );
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
            let sub_heap = subdirs
                .into_par_iter()
                .try_fold(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut local, (sub, sub_dev)| {
                        let part = find_large_old_dir_parallel(
                            sub,
                            sub_dev,
                            firmlink_policy,
                            filter,
                            now,
                            cancel,
                        )?;
                        for item in part {
                            push_large_bounded(&mut local, filter.top, item);
                        }
                        Ok::<BinaryHeap<BoundedLargeFile>, AnalyzerError>(local)
                    },
                )
                .try_reduce(
                    || BinaryHeap::with_capacity(filter.top),
                    |mut a, b| {
                        for item in b {
                            push_large_bounded(&mut a, filter.top, item);
                        }
                        Ok(a)
                    },
                )?;
            for item in sub_heap {
                push_large_bounded(&mut heap, filter.top, item);
            }
        } else {
            stack.extend(subdirs);
        }
    }

    Ok(heap)
}

/// Finds files under `root` matching size and age criteria in `filter`, sorted largest-first
/// and truncated to `filter.top`.
pub fn find_large_old_files(
    root: &Path,
    filter: &LargeOldFilter,
    cancel: &CancellationToken,
) -> Result<Vec<LargeFileEntry>, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if filter.top == 0 || !root_meta.is_dir() {
        return Ok(Vec::new());
    }

    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some(matches) = macos_bulk::try_find_large_old_files_bulk(
            &walk_root,
            &root_meta,
            &firmlink_policy,
            filter,
            now,
            cancel,
        ) {
            return Ok(matches);
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    let heap =
        find_large_old_dir_parallel(walk_root, root_dev, &firmlink_policy, filter, now, cancel)?;
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut matches: Vec<LargeFileEntry> = heap.into_iter().map(|e| e.0).collect();
    matches.sort_by(compare_large_file_best_first);
    Ok(matches)
}

fn is_real_home_dir(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct MeasureSharedCandidate {
    path: PathBuf,
    dev: u64,
    ino: u64,
    clone_id: Option<u64>,
    phys: u64,
    is_hardlink: bool,
}

fn finalize_measured_shared(mut total: u64, mut shared: Vec<MeasureSharedCandidate>) -> u64 {
    if shared.is_empty() {
        return total;
    }
    shared.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, unused_mut))]
    let mut clone_tracker = ApfsCloneTracker::new();

    for cand in shared {
        if cand.is_hardlink && !seen_hardlinks.insert((cand.dev, cand.ino)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if let Some(cid) = cand.clone_id
            && clone_tracker.is_duplicate_full_clone(
                cand.dev,
                ApfsCloneInfo {
                    clone_id: cid,
                    shares_all_blocks: true,
                },
            )
        {
            continue;
        }
        total = total.saturating_add(cand.phys);
    }
    total
}

#[derive(Default)]
struct MeasureParallelAcc {
    total: u64,
    shared: Vec<MeasureSharedCandidate>,
}

impl MeasureParallelAcc {
    fn merge(&mut self, other: Self) {
        self.total = self.total.saturating_add(other.total);
        self.shared.extend(other.shared);
    }
}

fn measure_dir_parallel_inner(
    start_dir: PathBuf,
    expected_dev: u64,
    firmlink_policy: &FirmlinkWalkPolicy,
    min_age_days: Option<u64>,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> MeasureParallelAcc {
    let mut acc = MeasureParallelAcc::default();
    let mut stack = vec![(start_dir, expected_dev)];
    #[cfg(not(unix))]
    let _ = (expected_dev, firmlink_policy);

    while let Some((dir_path, dir_expected_dev)) = stack.pop() {
        if cancel.is_cancelled() {
            return MeasureParallelAcc::default();
        }
        let Ok(rd) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if firmlink_policy.is_twin(&child_path)
                    || is_virtual_pseudo_fs_root(&child_path)
                    || is_windows_reparse_point_metadata(&meta)
                    || broomie_platform::is_cloud_placeholder_metadata(&meta)
                {
                    continue;
                }
                #[cfg(unix)]
                let next_dev = {
                    use std::os::unix::fs::MetadataExt;
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        Some(meta.dev()),
                        false,
                    ) else {
                        continue;
                    };
                    next_dev
                };
                #[cfg(not(unix))]
                let next_dev = dir_expected_dev;
                subdirs.push((child_path, next_dev));
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = modified_utc(&meta) else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let phys = physical_size(&meta, || child_path.clone());
            if phys == 0 {
                continue;
            }
            #[cfg(unix)]
            let (dev, ino, is_hardlink) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino(), meta.nlink() > 1)
            };
            #[cfg(not(unix))]
            let (dev, ino, is_hardlink) = (0u64, 0u64, false);

            #[cfg(target_os = "macos")]
            let clone_id = if meta.is_file()
                && let Some(info) = query_apfs_clone_info(&child_path)
                && info.shares_all_blocks
                && info.clone_id != 0
            {
                Some(info.clone_id)
            } else {
                None
            };
            #[cfg(not(target_os = "macos"))]
            let clone_id: Option<u64> = None;

            if is_hardlink || clone_id.is_some() {
                acc.shared.push(MeasureSharedCandidate {
                    path: child_path,
                    dev,
                    ino,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|(s, sub_dev)| {
                    measure_dir_parallel_inner(
                        s,
                        sub_dev,
                        firmlink_policy,
                        min_age_days,
                        now,
                        cancel,
                    )
                })
                .reduce(MeasureParallelAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        } else {
            stack.extend(subdirs);
        }
    }

    acc
}

fn measure_dir_physical_bytes(root: &Path, min_age_days: Option<u64>) -> u64 {
    measure_dir_physical_bytes_with_cancel(root, min_age_days, &CancellationToken::new())
}

pub(crate) fn measure_dir_physical_bytes_with_cancel(
    root: &Path,
    min_age_days: Option<u64>,
    cancel: &CancellationToken,
) -> u64 {
    if cancel.is_cancelled() || !root.is_dir() {
        return 0;
    }

    let Ok(root_meta) = std::fs::metadata(root) else {
        return 0;
    };
    if !root_meta.is_dir() {
        return 0;
    }
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);

    #[cfg(target_os = "macos")]
    {
        if let Some(total) = macos_bulk::try_measure_dir_physical_bytes_bulk(
            &walk_root,
            &root_meta,
            &firmlink_policy,
            min_age_days,
            now,
            cancel,
        ) {
            return total;
        }
        if cancel.is_cancelled() {
            return 0;
        }
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let root_dev = 0u64;

    let acc = measure_dir_parallel_inner(
        walk_root,
        root_dev,
        &firmlink_policy,
        min_age_days,
        now,
        cancel,
    );
    if cancel.is_cancelled() {
        return 0;
    }
    finalize_measured_shared(acc.total, acc.shared)
}

/// Pure read-only helper surfacing high-value heavy directories that exist under `paths`:
/// `Old Downloads 90d+`, `Xcode DerivedData/Simulators`, `iOS Backups`, `Docker/OrbStack Data`,
/// `Steam Library`, and `mise installs`.
pub fn collect_hidden_space_insights(paths: &StandardPaths) -> Vec<HiddenSpaceInsight> {
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Old Downloads (90+ days untouched) + 2. High-value heavy directories
    let mut candidates: Vec<(&str, &str, PathBuf, &str, Option<u64>)> = Vec::with_capacity(16);

    let downloads = paths.home.join("Downloads");
    if downloads.is_dir() {
        candidates.push((
            "old_downloads_90d",
            "Old Downloads (90d+)",
            downloads,
            "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.",
            Some(90),
        ));
    }

    let mut dir_candidates: Vec<(&str, &str, PathBuf, &str)> = vec![
        (
            "xcode_derived_data",
            "Xcode DerivedData",
            paths.home.join("Library/Developer/Xcode/DerivedData"),
            "Xcode build intermediates; safe to clean stale project build caches when Xcode is closed.",
        ),
        (
            "xcode_simulators",
            "Xcode Simulators",
            paths.home.join("Library/Developer/CoreSimulator/Devices"),
            "iOS/tvOS/watchOS simulator device volumes; prune unavailable runtimes with 'xcrun simctl delete unavailable'.",
        ),
        (
            "xcode_simulator_caches",
            "Xcode Simulator Caches",
            paths.home.join("Library/Developer/CoreSimulator/Caches"),
            "Xcode CoreSimulator dyld and runtime caches; clean safely when simulators are stopped.",
        ),
        (
            "ios_backups",
            "iOS Backups",
            paths
                .home
                .join("Library/Application Support/MobileSync/Backup"),
            "Local iPhone/iPad device backups; remove obsolete device backups via Finder or Apple Devices.",
        ),
        (
            "orbstack_data",
            "OrbStack Data",
            paths.home.join("OrbStack"),
            "OrbStack Linux VM and container storage; reclaim space via 'orb' or 'docker system prune'.",
        ),
        (
            "orbstack_state",
            "OrbStack State",
            paths.home.join(".orbstack"),
            "OrbStack VM disk images and state; inspect unused volumes and images before pruning.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("Library/Containers/com.docker.docker/Data"),
            "Docker Desktop VM disk images and container layers; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join(".local/share/docker"),
            "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("AppData/Local/Docker"),
            "Docker Desktop WSL/VM disk images; prune unused data with 'docker system prune'.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("Library/Application Support/Steam"),
            "Installed Steam games and shader caches; uninstall unused titles from the Steam client.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".local/share/Steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".steam/steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("AppData/Local/Steam"),
            "Steam local library and caches; uninstall unused titles from the Steam client.",
        ),
        (
            "mise_installs",
            "mise installs",
            paths.home.join(".local/share/mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ),
    ];

    if is_real_home_dir(&paths.home)
        && let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        dir_candidates.push((
            "mise_installs",
            "mise installs",
            xdg_data.join("mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ));
    }

    for (id, label, path, hint) in dir_candidates {
        if !path.is_dir() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !visited_dirs.insert(canonical) {
            continue;
        }
        candidates.push((id, label, path, hint, None));
    }

    let mut insights: Vec<HiddenSpaceInsight> = candidates
        .into_par_iter()
        .filter_map(|(id, label, path, hint, min_age)| {
            let size_bytes = measure_dir_physical_bytes(&path, min_age);
            if size_bytes == 0 {
                return None;
            }
            Some(HiddenSpaceInsight {
                id: id.to_string(),
                label: label.to_string(),
                path,
                size_bytes,
                hint: hint.to_string(),
            })
        })
        .collect();

    if cfg!(target_os = "linux") && is_real_home_dir(&paths.home) {
        insights.extend(crate::btrfs::collect_live_btrfs_hidden_space_insights());
    }

    insights.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.path.cmp(&b.path))
    });

    insights
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_mft_rec(
        frn: u32,
        base_frn: u64,
        flags: u16,
        usn: [u8; 2],
        attrs: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        rec[0x20..0x28].copy_from_slice(&base_frn.to_le_bytes());
        rec[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

        let mut pos = 0x38usize;
        for attr in attrs {
            rec[pos..pos + attr.len()].copy_from_slice(attr);
            pos += attr.len();
        }
        rec[pos..pos + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());

        let s0 = [rec[510], rec[511]];
        let s1 = [rec[1022], rec[1023]];
        rec[0x30..0x32].copy_from_slice(&usn);
        rec[0x32..0x34].copy_from_slice(&s0);
        rec[0x34..0x36].copy_from_slice(&s1);
        rec[510..512].copy_from_slice(&usn);
        rec[1022..1024].copy_from_slice(&usn);
        rec
    }

    fn mk_std_info(file_attrs: u32) -> Vec<u8> {
        let len = 24 + 48;
        let mut attr = vec![0u8; len];
        attr[0..4].copy_from_slice(&NTFS_ATTR_STANDARD_INFORMATION.to_le_bytes());
        attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        attr[16..20].copy_from_slice(&48u32.to_le_bytes());
        attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        attr[24 + 0x20..24 + 0x24].copy_from_slice(&file_attrs.to_le_bytes());
        attr
    }

    fn mk_attr_list(entries: &[(u32, u64)]) -> Vec<u8> {
        let content_len = entries.len() * 32;
        let total_len = 24 + content_len;
        let mut attr = vec![0u8; total_len];
        attr[0..4].copy_from_slice(&NTFS_ATTR_ATTRIBUTE_LIST.to_le_bytes());
        attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
        attr[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        for (i, &(atype, target_frn)) in entries.iter().enumerate() {
            let off = 24 + i * 32;
            attr[off..off + 4].copy_from_slice(&atype.to_le_bytes());
            attr[off + 4..off + 6].copy_from_slice(&32u16.to_le_bytes());
            attr[off + 16..off + 24].copy_from_slice(&target_frn.to_le_bytes());
        }
        attr
    }

    fn mk_filename(parent_frn: u64, namespace: u8, name: &str, file_attrs: u32) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let content_len = 66 + utf16.len() * 2;
        let total_len = (24 + content_len + 7) & !7;
        let mut attr = vec![0u8; total_len];
        attr[0..4].copy_from_slice(&NTFS_ATTR_FILE_NAME.to_le_bytes());
        attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
        attr[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        attr[24..32].copy_from_slice(&parent_frn.to_le_bytes());
        attr[24 + 0x38..24 + 0x3C].copy_from_slice(&file_attrs.to_le_bytes());
        attr[24 + 64] = utf16.len() as u8;
        attr[24 + 65] = namespace;
        for (i, ch) in utf16.iter().enumerate() {
            let off = 24 + 66 + i * 2;
            attr[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        attr
    }

    fn mk_nonres_data(starting_vcn: u64, alloc: u64, real: u64, runlist: &[u8]) -> Vec<u8> {
        let run_off = 0x40usize;
        let total_len = (run_off + runlist.len() + 7) & !7;
        let mut attr = vec![0u8; total_len];
        attr[0..4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
        attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
        attr[8] = 1;
        attr[0x10..0x18].copy_from_slice(&starting_vcn.to_le_bytes());
        attr[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
        attr[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
        attr[0x30..0x38].copy_from_slice(&real.to_le_bytes());
        attr[run_off..run_off + runlist.len()].copy_from_slice(runlist);
        attr
    }

    #[test]
    fn extended_mft_handles_subdir_root_attr_list_sparse_runs_and_cloud_filter() {
        // FRN 5: C:\
        let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
        // FRN 10: C:\Users
        let r10 = build_test_mft_rec(10, 0, 3, [2, 0], &[mk_filename(5, 1, "Users", 0)]);
        // FRN 11: C:\Users\Work
        let r11 = build_test_mft_rec(11, 0, 3, [3, 0], &[mk_filename(10, 1, "Work", 0)]);
        // FRN 12: C:\Users\Work\vm.vhdx — sparse run (4 clusters sparse + 2 clusters real = 8192 physical, 65536 apparent)
        // Plus extension record FRN 13 referenced by $ATTRIBUTE_LIST adding 1 more real cluster (4096 physical)
        let r12 = build_test_mft_rec(
            12,
            0,
            1,
            [4, 0],
            &[
                mk_std_info(0),
                mk_attr_list(&[(NTFS_ATTR_DATA, 13)]),
                mk_filename(11, 1, "vm.vhdx", 0),
                // Run1: sparse 4 clusters (0x01, 0x04), Run2: 2 clusters at LCN 50 (0x11, 0x02, 0x32), End (0x00)
                mk_nonres_data(0, 24_576, 65_536, &[0x01, 0x04, 0x11, 0x02, 0x32, 0x00]),
            ],
        );
        let r13 = build_test_mft_rec(
            13,
            12,
            1,
            [5, 0],
            &[mk_nonres_data(6, 4096, 0, &[0x11, 0x01, 0x64, 0x00])],
        );
        // FRN 14: Cloud placeholder file with FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x0040_0000)
        let r14 = build_test_mft_rec(
            14,
            0,
            1,
            [6, 0],
            &[
                mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
                mk_filename(11, 1, "cloud.zip", 0),
                mk_nonres_data(0, 40_960, 40_960, &[0x11, 0x0A, 0x10, 0x00]),
            ],
        );

        let mut raw_mft = Vec::new();
        raw_mft.extend_from_slice(&r5);
        raw_mft.extend_from_slice(&r10);
        raw_mft.extend_from_slice(&r11);
        raw_mft.extend_from_slice(&r12);
        raw_mft.extend_from_slice(&r13);
        raw_mft.extend_from_slice(&r14);

        let (tree, extras) = build_disk_tree_from_extended_mft_slice(
            &raw_mft,
            1024,
            4096,
            Path::new(r"C:\Users\Work"),
            None,
        )
        .expect("should resolve subdirectory root FRN");

        assert_eq!(tree.name, "Work");
        assert_eq!(tree.file_count, 2);
        // vm.vhdx: (2 + 1) * 4096 = 12288 physical; cloud.zip: 0 physical
        assert_eq!(tree.size_bytes, 12_288);
        assert_eq!(tree.apparent_bytes, 65_536 + 40_960);
        assert_eq!(extras.cloud_stats.placeholder_files, 1);
        assert_eq!(extras.cloud_stats.placeholder_apparent_bytes, 40_960);
        assert!(
            extras
                .provenance_by_path
                .get(&Path::new(r"C:\Users\Work").join("vm.vhdx"))
                .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
        );
    }

    #[test]
    fn firmlink_twin_set_and_scan_disk_tree_full_capture_sparse_and_precompacted() {
        let firmlinks_raw = "# comment\nApplications\tApplications\nUsers\tUsers\n";
        let twins = compute_firmlink_twin_set(Path::new("/"), firmlinks_raw);
        assert!(twins.contains(Path::new("/System/Volumes/Data/Applications")));
        assert!(twins.contains(Path::new("/System/Volumes/Data/Users")));

        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("disk.qcow2");
        let f = std::fs::File::create(&big).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::IO::DeviceIoControl;
            use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

            let mut bytes_returned = 0u32;
            // SAFETY: `f` is an open writable file handle and `FSCTL_SET_SPARSE` takes null buffers.
            let ok = unsafe {
                DeviceIoControl(
                    f.as_raw_handle() as _,
                    FSCTL_SET_SPARSE,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(
                ok,
                0,
                "FSCTL_SET_SPARSE failed: {}",
                std::io::Error::last_os_error()
            );
        }
        f.set_len(1024 * 1024).unwrap(); // 1 MiB sparse file with 0 allocated blocks

        let normal = tmp.path().join("hello.txt");
        std::fs::write(&normal, b"hello world").unwrap();

        let cancel = CancellationToken::new();
        let (tree, extras) = scan_disk_tree_full(tmp.path(), None, &cancel, None).unwrap();
        assert_eq!(tree.file_count, 2);
        assert!(
            extras
                .provenance_by_path
                .get(&big)
                .is_some_and(|fl| fl.contains(NodeProvenanceFlags::SPARSE_FILE))
        );
        assert!(!extras.precompacted_apparent_flat.is_empty());
        assert_eq!(extras.precompacted_apparent_flat[0].name, "disk.qcow2");
        assert!(!extras.precompacted_extensions.is_empty());
        assert!(!extras.precompacted_apparent_extensions.is_empty());
        assert_eq!(
            extras.precompacted_apparent_extensions[0].extension,
            "qcow2"
        );
        assert_eq!(
            extras.precompacted_apparent_extensions[0].total_bytes,
            1024 * 1024
        );
        assert!(!extras.precompacted_mime_histogram.is_empty());
    }

    #[test]
    fn firmlink_walk_policy_crosses_firmlinks_and_skips_data_mount_and_usb() {
        let firmlinks_raw = "Applications\tApplications\nUsers\tUsers\nusr/local\tusr/local\n";
        let policy = FirmlinkWalkPolicy::from_firmlinks_raw(
            Path::new("/"),
            Path::new("/"),
            Some(200),
            firmlinks_raw,
        );
        // Normal SSV path stays on dev 100
        assert_eq!(
            policy.next_dev_if_allowed(Path::new("/usr"), 100, Some(100), false),
            Some(100)
        );
        // Nested firmlink /usr/local crosses into Data dev 200 even if macOS marks is_mount_point=true
        assert_eq!(
            policy.next_dev_if_allowed(Path::new("/usr/local"), 100, Some(200), true),
            Some(200)
        );
        // Firmlink /Users crosses into Data dev 200 and children inside keep Data dev 200
        let users_dev = policy
            .next_dev_if_allowed(Path::new("/Users"), 100, Some(200), true)
            .expect("firmlink /Users must cross into Data volume");
        assert_eq!(users_dev, 200);
        assert_eq!(
            policy.next_dev_if_allowed(Path::new("/Users/alice"), users_dev, Some(200), false),
            Some(200)
        );
        // Unrelated USB volume mounted inside /Users/alice is still skipped
        assert_eq!(
            policy.next_dev_if_allowed(Path::new("/Users/alice/USB"), users_dev, Some(300), true),
            None
        );
        // /System/Volumes/Data itself is NOT a firmlink mount -> skipped when scanning /
        assert_eq!(
            policy.next_dev_if_allowed(Path::new("/System/Volumes/Data"), 100, Some(200), true),
            None
        );
        assert!(policy.is_twin(Path::new("/System/Volumes/Data/Users")));
    }

    #[test]
    fn extended_mft_keeps_attr_list_unnamed_base_and_zero_byte_prealloc_apparent() {
        // FRN 5: C:\
        let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
        // FRN 20: base record whose $FILE_NAME spilled into extension record FRN 21,
        // and whose non-resident $DATA is preallocated (alloc=32 KiB) with 0 real_size.
        let r20 = build_test_mft_rec(
            20,
            0,
            1,
            [2, 0],
            &[
                mk_attr_list(&[(NTFS_ATTR_FILE_NAME, 21)]),
                mk_nonres_data(0, 32_768, 0, &[0x11, 0x08, 0x10, 0x00]),
            ],
        );
        // FRN 21: extension record holding the $FILE_NAME ("prealloc.bin")
        let r21 = build_test_mft_rec(21, 20, 1, [3, 0], &[mk_filename(5, 1, "prealloc.bin", 0)]);
        // FRN 22: truly unnamed non-root record with no extension name -> dropped post-merge
        let r22 = build_test_mft_rec(22, 0, 1, [4, 0], &[]);

        let mut raw_mft = Vec::new();
        raw_mft.extend_from_slice(&r5);
        raw_mft.extend_from_slice(&r20);
        raw_mft.extend_from_slice(&r21);
        raw_mft.extend_from_slice(&r22);

        let (tree, _extras) =
            build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, Path::new(r"C:\"), None)
                .expect("should build tree with attribute-list file");

        assert_eq!(tree.file_count, 1);
        let child = tree
            .children
            .iter()
            .find(|c| c.name == "prealloc.bin")
            .expect("unnamed base record with extension $FILE_NAME must survive merge");
        assert_eq!(child.size_bytes, 32_768);
        assert_eq!(child.apparent_bytes, 0);
    }

    #[test]
    fn cloud_placeholder_sets_provenance_bit_and_excludes_sparse_flag() {
        let root = Path::new(r"C:\Users\Work");
        let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
        let r10 = build_test_mft_rec(10, 0, 3, [2, 0], &[mk_filename(5, 3, "Users", 0)]);
        let r11 = build_test_mft_rec(11, 0, 3, [3, 0], &[mk_filename(10, 3, "Work", 0)]);
        let r12 = build_test_mft_rec(12, 0, 3, [4, 0], &[mk_filename(11, 3, "OneDrive", 0)]);
        // Cloud-only placeholder with `.vhdx` extension (would falsely trigger sparse container if
        // placeholder guard failed).
        let r13 = build_test_mft_rec(
            13,
            0,
            1,
            [5, 0],
            &[
                mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
                mk_filename(11, 1, "invoice.zip", 0),
                mk_nonres_data(0, 50_000, 50_000, &[0x11, 0x0A, 0x10, 0x00]),
            ],
        );
        let r14 = build_test_mft_rec(
            14,
            0,
            1,
            [6, 0],
            &[
                mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
                mk_filename(12, 1, "archive.vhdx", 0),
                mk_nonres_data(0, 81_920, 81_920, &[0x11, 0x0A, 0x10, 0x00]),
            ],
        );

        let mut raw_mft = Vec::new();
        for rec in [&r5, &r10, &r11, &r12, &r13, &r14] {
            raw_mft.extend_from_slice(rec);
        }

        // Kept path
        let (_tree, extras) =
            build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, root, None)
                .expect("kept tree");
        for p in [
            root.join("invoice.zip"),
            root.join("OneDrive").join("archive.vhdx"),
        ] {
            let flags = extras
                .provenance_by_path
                .get(&p)
                .copied()
                .expect("placeholder provenance recorded");
            assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
            assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));
        }

        // Rollup path (`max_depth: Some(0)`)
        let (_rollup_tree, rollup_extras) =
            build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, root, Some(0))
                .expect("rollup tree");
        let rollup_flags = rollup_extras
            .provenance_by_path
            .get(&root.join("OneDrive").join("archive.vhdx"))
            .copied()
            .expect("rollup placeholder provenance recorded");
        assert!(rollup_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        assert!(!rollup_flags.contains(NodeProvenanceFlags::SPARSE_FILE));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_scan_and_large_old_handle_zero_block_cloud_placeholders() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let onedrive = tmp.path().join("OneDrive");
        std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");
        let placeholder = onedrive.join("invoice.zip");
        let f = std::fs::File::create(&placeholder).expect("create placeholder");
        f.set_len(50 * 1024 * 1024).expect("set apparent len");

        let cancel = CancellationToken::new();
        let (_tree, extras) =
            scan_disk_tree_full(tmp.path(), None, &cancel, None).expect("scan succeeds");
        let flags = extras
            .provenance_by_path
            .get(&placeholder)
            .copied()
            .expect("cloud placeholder provenance recorded on macOS");
        assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));

        let large = find_large_old_files(
            tmp.path(),
            &LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: None,
                top: 10,
                include_cloud_placeholders: false,
            },
            &cancel,
        )
        .expect("find_large_old_files succeeds");
        assert!(
            large.iter().all(|entry| entry.path != placeholder),
            "cloud placeholder must not appear in Large & Old Files by default"
        );

        let large_with_cloud = find_large_old_files(
            tmp.path(),
            &LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: None,
                top: 10,
                include_cloud_placeholders: true,
            },
            &cancel,
        )
        .expect("find_large_old_files with cloud placeholders succeeds");
        let found = large_with_cloud
            .iter()
            .find(|entry| entry.path == placeholder)
            .expect("cloud placeholder included when opted in");
        assert!(found.is_cloud_placeholder);
        assert_eq!(found.allocated_bytes, 0);
        assert_eq!(found.local_bytes(), 0);
        assert_eq!(found.cloud_provider.as_deref(), Some("OneDrive"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_statx_counts_only_s_isreg_and_btrfs_subvol_policy_allows_same_uuid() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        std::fs::write(root.join("regular.bin"), vec![0x41u8; 8192]).expect("write reg");
        std::os::unix::fs::symlink(root.join("regular.bin"), root.join("link.bin"))
            .expect("symlink");
        nix::unistd::mkfifo(
            &root.join("pipe.fifo"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("mkfifo");
        std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
        std::os::unix::fs::symlink(root.join("regular.bin"), root.join("sub/sub_link.bin"))
            .expect("sub symlink");
        nix::unistd::mkfifo(
            &root.join("sub/sub_pipe.fifo"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("sub mkfifo");

        let cancel = CancellationToken::new();
        let (tree, _extras) =
            scan_disk_tree_full(root, Some(1), &cancel, None).expect("scan_disk_tree_full");
        assert_eq!(
            tree.file_count, 1,
            "both kept and rollup statx paths must count ONLY S_ISREG regular files, got {:?}",
            tree
        );
        assert_eq!(tree.apparent_bytes, 8192);

        // Verify Linux Btrfs subvolume policy allows sibling subvolumes sharing the same Btrfs
        // superblock/UUID (`/@home`, `/@log`) while rejecting foreign mounts (`/tmp`, foreign btrfs)
        // and duplicate/ancestor bind mounts (`/@`).
        let sample_mountinfo = "\
33 2 0:30 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw,subvol=/@
58 33 0:30 /@home /home rw,noatime shared:199 - btrfs /dev/mapper/root rw,subvol=/@home
60 33 0:30 /@log /var/log rw,noatime shared:152 - btrfs /dev/mapper/root rw,subvol=/@log
31 33 0:28 / /tmp rw,nosuid - tmpfs tmpfs rw
99 33 0:77 /@ext /mnt/usb rw,noatime - btrfs /dev/sdb1 rw,subvol=/@ext
100 33 0:30 /@ /mnt/bind-root rw,noatime - btrfs /dev/mapper/root rw,subvol=/@
101 33 0:30 / /mnt/top-level rw,noatime - btrfs /dev/mapper/root rw,subvol=/
";
        let fsid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let policy = LinuxBtrfsSubvolPolicy::from_mountinfo_raw(
            Path::new("/"),
            Some(fsid),
            sample_mountinfo,
        );
        assert!(policy.allows_subvol_with_probe(Path::new("/home"), 57, Some(fsid), false));
        assert!(policy.allows_subvol_with_probe(Path::new("/var/log"), 58, Some(fsid), false));
        assert!(!policy.allows_subvol_with_probe(Path::new("/tmp"), 53, None, false));
        assert!(!policy.allows_subvol_with_probe(Path::new("/mnt/usb"), 77, Some([9; 8]), false));
        assert!(!policy.allows_subvol_with_probe(
            Path::new("/mnt/bind-root"),
            32,
            Some(fsid),
            false
        ));
        assert!(!policy.allows_subvol_with_probe(
            Path::new("/mnt/top-level"),
            5,
            Some(fsid),
            false
        ));
        // Unmounted embedded Btrfs subvolume sharing fsid with major == 0 is also allowed.
        assert!(policy.allows_subvol_with_probe(
            Path::new("/var/lib/containers/subvol"),
            200,
            Some(fsid),
            true
        ));
    }
}
