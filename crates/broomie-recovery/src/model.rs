//! Core data transfer objects and error types for `broomie-recovery`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Errors returned by `broomie-recovery` operations.
#[derive(Debug)]
pub enum RecoveryError {
    /// Underlying filesystem or device I/O error.
    Io(std::io::Error),

    /// Platform abstraction error from `broomie-platform`.
    Platform(broomie_platform::PlatformError),

    /// Permission denied when opening a raw block device or protected directory.
    PermissionDenied {
        /// Path that failed to open.
        path: PathBuf,
        /// Actionable guidance (e.g. UDisks2/polkit or `.img` workflow).
        hint: String,
    },

    /// Destination path resides on the same backing physical volume as the scan source.
    SameDriveDestination {
        /// Recovery source path.
        source_path: PathBuf,
        /// Target destination directory.
        dest: PathBuf,
        /// Explanation of why the backing volumes collide.
        reason: String,
    },

    /// Destination backing drive could not be verified and explicit override was not set.
    UnknownDestination {
        /// Recovery source path.
        source_path: PathBuf,
        /// Target destination directory.
        dest: PathBuf,
        /// Explanation of why the backing drive could not be verified.
        reason: String,
    },

    /// Target restore or export path failed safety validation.
    UnsafeTargetPath {
        /// Rejected path.
        path: PathBuf,
        /// Reason the path was rejected.
        reason: String,
    },

    /// Path traversal or null-byte injection detected in untrusted metadata.
    PathTraversal(String),

    /// Source volume is encrypted and must be unlocked before raw/metadata recovery.
    EncryptedVolume {
        /// Detected encryption provider (`LUKS`, `BitLocker`, `FileVault`, etc.).
        provider: String,
        /// Guidance for unlocking before scanning.
        hint: String,
    },

    /// Filesystem is recognized as unsupported for metadata/unused-space scanning.
    UnsupportedFilesystem(String),

    /// Disk image `.map` file is invalid or incompatible with source/image.
    InvalidImageMap(String),

    /// Operation was cancelled via `CancellationToken`.
    Cancelled,

    /// Requested item, snapshot, or path was not found.
    NotFound(String),

    /// Corrupt or malformed binary format in metadata, partition table, or container.
    InvalidFormat(String),

    /// Insufficient free space on the destination volume.
    InsufficientSpace {
        /// Required byte count.
        required: u64,
        /// Available free bytes on destination filesystem.
        available: u64,
    },

    /// Source drive is reporting critical S.M.A.R.T. failure indicators; direct scanning is blocked.
    FailingDriveBlocked {
        /// Source path that triggered the S.M.A.R.T. safety gate.
        source: PathBuf,
        /// Critical S.M.A.R.T. failure indicators.
        reasons: Vec<String>,
    },

    /// JSON serialization/deserialization error.
    Json(serde_json::Error),
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Platform(err) => write!(f, "platform error: {err}"),
            Self::PermissionDenied { path, hint } => {
                write!(f, "permission denied opening {}: {hint}", path.display())
            }
            Self::SameDriveDestination {
                source_path,
                dest,
                reason,
            } => write!(
                f,
                "refused destination {} on same physical drive as source {}: {reason}",
                dest.display(),
                source_path.display()
            ),
            Self::UnknownDestination {
                source_path,
                dest,
                reason,
            } => write!(
                f,
                "cannot prove destination {} is separate from source {}: {reason}",
                dest.display(),
                source_path.display()
            ),
            Self::UnsafeTargetPath { path, reason } => {
                write!(f, "unsafe target path {}: {reason}", path.display())
            }
            Self::PathTraversal(msg) => write!(f, "path traversal rejected: {msg}"),
            Self::EncryptedVolume { provider, hint } => {
                write!(
                    f,
                    "encrypted volume ({provider}) cannot be scanned directly: {hint}"
                )
            }
            Self::UnsupportedFilesystem(fs) => {
                write!(f, "unsupported filesystem for unused-space recovery: {fs}")
            }
            Self::InvalidImageMap(msg) => write!(f, "invalid disk image map: {msg}"),
            Self::Cancelled => write!(f, "recovery operation cancelled"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "invalid format: {msg}"),
            Self::InsufficientSpace {
                required,
                available,
            } => write!(
                f,
                "insufficient free space: need {required} bytes, only {available} bytes available"
            ),
            Self::FailingDriveBlocked { source, reasons } => write!(
                f,
                "refused recovery scan on failing drive {} ({}): create a byte-to-byte disk image (.img) first or pass --allow-failing-drive to override",
                source.display(),
                reasons.join("; ")
            ),
            Self::Json(err) => write!(f, "JSON error: {err}"),
        }
    }
}

impl std::error::Error for RecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Platform(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RecoveryError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<broomie_platform::PlatformError> for RecoveryError {
    fn from(err: broomie_platform::PlatformError) -> Self {
        Self::Platform(err)
    }
}

impl From<serde_json::Error> for RecoveryError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Layer-1 S.M.A.R.T. health status used to gate recovery scans on failing drives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveSmartStatus {
    /// Drive S.M.A.R.T. telemetry is healthy (or the source is an exempted `.img` file).
    Healthy,
    /// Drive has non-critical S.M.A.R.T. warnings; scanning is allowed with caution.
    Warning {
        /// Human-readable warning reasons.
        reasons: Vec<String>,
    },
    /// Drive exhibits Backblaze/Scrutiny critical failure indicators; direct scanning is blocked.
    Failing {
        /// Human-readable failure indicators.
        reasons: Vec<String>,
    },
    /// S.M.A.R.T. telemetry is unavailable on this host/device.
    Unavailable,
}

/// Recovery tier classification (1 = highest reliability/unprivileged, 4 = deep raw carving).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RecoveryTier {
    /// Tier 1: OS Trash / Recycle Bin and Broomie audit-log 1-click Undo.
    TrashUndo = 1,
    /// Tier 2: Read-only CoW snapshots & Volume Shadow Copies.
    Snapshot = 2,
    /// Tier 3: Filesystem metadata undelete (NTFS `$MFT`, FAT/exFAT, ext journal/indirect, HFS+).
    FilesystemMetadata = 3,
    /// Tier 4: Unused-space or full-raw signature file carving.
    RawCarving = 4,
}

impl RecoveryTier {
    /// Numeric tier value (`1..=4`).
    #[must_use]
    pub const fn tier_number(self) -> u8 {
        self as u8
    }
}

/// Type of recovery scan source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoverySourceKind {
    /// Mounted or raw block device / partition volume.
    Volume,
    /// Raw `.img` disk or partition image file.
    Image,
}

/// Deep scan mode for Tier 3/4 recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanMode {
    /// Default safe mode: reads allocation map and carves only unallocated clusters/blocks.
    UnusedOnly,
    /// Explicit deep mode: scans every sector of the source regardless of allocation bitmap.
    FullRaw,
}

/// High-level media category for filtering carved or undeleted candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MediaCategory {
    /// Raster images and camera RAW photos.
    Image,
    /// Office documents and PDFs.
    Document,
    /// Compressed archives and package containers.
    Archive,
    /// Audio files.
    Audio,
    /// Video containers.
    Video,
    /// Database files (e.g. SQLite).
    Database,
    /// Any other / unknown file type.
    Other,
}

/// Set/bitmask of [`MediaCategory`] values enabled for scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCategories {
    /// Enabled categories.
    pub categories: BTreeSet<MediaCategory>,
}

impl Default for ScanCategories {
    fn default() -> Self {
        Self::all()
    }
}

impl ScanCategories {
    /// Enables every [`MediaCategory`].
    #[must_use]
    pub fn all() -> Self {
        let mut categories = BTreeSet::new();
        categories.insert(MediaCategory::Image);
        categories.insert(MediaCategory::Document);
        categories.insert(MediaCategory::Archive);
        categories.insert(MediaCategory::Audio);
        categories.insert(MediaCategory::Video);
        categories.insert(MediaCategory::Database);
        categories.insert(MediaCategory::Other);
        Self { categories }
    }

    /// Empty category set.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            categories: BTreeSet::new(),
        }
    }

    /// Builds a category set from a slice.
    #[must_use]
    pub fn from_slice(items: &[MediaCategory]) -> Self {
        Self {
            categories: items.iter().copied().collect(),
        }
    }

    /// Inserts a category.
    pub fn insert(&mut self, category: MediaCategory) {
        self.categories.insert(category);
    }

    /// Returns `true` if `category` is enabled.
    #[must_use]
    pub fn contains(&self, category: MediaCategory) -> bool {
        self.categories.contains(&category)
    }

    /// Returns `true` if no categories are selected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.categories.is_empty()
    }
}

/// Estimated probability that a candidate can be recovered intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Recoverability {
    /// All blocks/clusters are unallocated and contain non-zero payload (or resident/verified).
    High,
    /// Some clusters have been reallocated to active files.
    Partial {
        /// Percentage (`1..=99`) of candidate bytes still residing in free clusters.
        intact_pct: u8,
    },
    /// All clusters have been reallocated / overwritten.
    Overwritten,
    /// Clusters are free, but sampled payload is all zeroes (typical after SSD TRIM/UNMAP).
    TrimSuspected,
    /// Recoverability could not be verified against an allocation bitmap.
    Unverified,
}

/// Structural validation confidence for a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationLevel {
    /// Full container/chunk/footer/CRC structural verification succeeded.
    Validated,
    /// Header and partial structure matched, but full end-to-end validation was bounded/skipped.
    Heuristic,
    /// Signature or metadata only; payload integrity was not verified.
    Unverified,
}

/// Behavior when a restored or exported filename already exists at the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    /// Automatically append ` (1)`, ` (2)`, etc. without ever overwriting existing files.
    Rename,
    /// Leave existing file untouched and skip the conflicting item.
    Skip,
}

/// Result of comparing source and destination physical backing volumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DestinationCheck {
    /// Destination provably lives on a different backing physical device than the source.
    Separate,
    /// Destination shares a backing physical device or filesystem with the source.
    SameDrive {
        /// Human-readable reason explaining the collision.
        reason: String,
    },
    /// Backing physical device relationship could not be determined.
    Unknown {
        /// Human-readable reason explaining why provenance is unknown.
        reason: String,
    },
}

/// Lightweight DTO bridging `broomie-storage` `AuditRecord` into Layer 1 `broomie-recovery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDeletionRef {
    /// Cleaning session identifier.
    pub session_id: String,
    /// UTC timestamp when the clean action occurred.
    pub timestamp: DateTime<Utc>,
    /// Cleaner or rule identifier.
    pub cleaner_id: String,
    /// Original filesystem path passed to Trash/Clean.
    pub path: String,
    /// Size in bytes recorded at deletion time.
    pub size_bytes: u64,
    /// Deletion mode (e.g. `"Trash"`, `"Permanent"`, `"DryRun"`).
    pub deletion_mode: String,
    /// Outcome (e.g. `"Trashed"`, `"Deleted"`).
    pub outcome: String,
}

/// An item currently sitting in an OS Trash / Recycle Bin directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashItem {
    /// Deterministic item identifier within the trash listing.
    pub id: String,
    /// Display filename.
    pub name: String,
    /// Current path of the trashed payload on disk.
    pub trash_path: PathBuf,
    /// Optional metadata file path (`.trashinfo`, `$I*`, etc.).
    pub metadata_path: Option<PathBuf>,
    /// Original path before deletion, if known from metadata.
    pub original_path: Option<PathBuf>,
    /// Deletion timestamp, if recorded.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Size in bytes (from metadata or filesystem stat).
    pub size_bytes: u64,
    /// Whether the trashed item is a directory.
    pub is_dir: bool,
    /// Root trash directory containing this entry.
    pub source_trash_dir: PathBuf,
}

/// A Broomie cleaning session correlated with live OS Trash entries for 1-Click Undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditUndoSession {
    /// Broomie `session_id`.
    pub session_id: String,
    /// Distinct cleaner IDs involved in this session.
    pub cleaner_ids: Vec<String>,
    /// Session timestamp (earliest or latest record timestamp in the session).
    pub timestamp: DateTime<Utc>,
    /// Live trash items matched to this audit session.
    pub matched_items: Vec<TrashItem>,
    /// Audited paths from the session no longer found in live Trash.
    pub unmatched_paths: Vec<String>,
    /// Combined byte size of `matched_items`.
    pub total_bytes: u64,
}

/// Non-fatal permission warning recorded while scanning an OS Trash directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashPermissionNotice {
    /// Trash directory path that failed to open due to `PermissionDenied`.
    pub path: PathBuf,
    /// Actionable user guidance (e.g. enabling Full Disk Access on macOS).
    pub hint: String,
}

/// Non-fatal permission notice recorded when inspecting a raw block device fails
/// with `PermissionDenied` under an unprivileged user session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrivePermissionNotice {
    /// Raw block device or source path that could not be opened directly.
    pub path: PathBuf,
    /// Actionable guidance (e.g. root elevation / `sudo`, or scanning a `.img` disk image).
    pub hint: String,
    /// Whether opening this raw block device requires root / Administrator elevation.
    #[serde(default)]
    pub requires_elevation: bool,
    /// Concise underlying access-denied reason for diagnostics and UI details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_denied_reason: Option<String>,
}

/// Combined outcome of scanning OS Trash directories, preserving accessible items and
/// surfacing non-fatal permission notices instead of failing the whole scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashScanReport {
    /// Trash entries discovered across accessible OS Trash directories.
    pub items: Vec<TrashItem>,
    /// Directories that could not be enumerated because access was denied.
    pub permission_notices: Vec<TrashPermissionNotice>,
}

/// Per-item or per-directory failure recorded while emptying OS Trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEmptyError {
    /// Path of the trashed item or Trash directory that could not be emptied.
    pub path: PathBuf,
    /// Human-readable error detail.
    pub error: String,
}

/// Outcome summary emitted after inspecting (dry-run) or emptying OS Trash directories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyTrashSummary {
    /// Whether this run was a dry-run preview (no files or metadata deleted).
    pub dry_run: bool,
    /// Number of top-level trashed items removed (or previewed in dry-run).
    pub items_removed: usize,
    /// Total reclaimed (or reclaimable in dry-run) payload bytes.
    pub bytes_freed: u64,
    /// Number of entries/items that failed to delete.
    pub failed_count: usize,
    /// Detailed per-item or per-directory errors encountered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<TrashEmptyError>,
    /// Non-fatal permission warnings (such as missing macOS Full Disk Access on `~/.Trash`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_notices: Vec<TrashPermissionNotice>,
    /// Distinct OS Trash root directories inspected/emptied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trash_roots: Vec<PathBuf>,
}

/// Snapshot backend provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotProvider {
    /// Btrfs Snapper (`/.snapshots/<id>/snapshot` + `info.xml`).
    Snapper,
    /// Timeshift Btrfs/RSYNC snapshots.
    Timeshift,
    /// ZFS read-only `.zfs/snapshot` directories.
    Zfs,
    /// macOS APFS Time Machine local snapshots (`tmutil`).
    ApfsTimeMachine,
    /// Windows Volume Shadow Copy Service (`vssadmin`).
    WindowsVss,
}

/// Metadata describing a discovered read-only point-in-time snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Stable identifier (e.g. `snapper:42`, `zfs:tank/home@daily`, `vss:1`).
    pub id: String,
    /// Snapshot provider type.
    pub provider: SnapshotProvider,
    /// Snapshot label or timestamp name.
    pub name: String,
    /// Snapshot creation timestamp if available.
    pub created_at: Option<DateTime<Utc>>,
    /// Read-only filesystem path or device root for browsing.
    pub root_path: PathBuf,
    /// Associated volume / subvolume / dataset description.
    pub volume: String,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Whether the snapshot root is read-only.
    pub is_read_only: bool,
}

/// Single directory or file entry returned when browsing inside a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Entry basename.
    pub name: String,
    /// Path relative to the snapshot root.
    pub rel_path: PathBuf,
    /// `true` if this entry is a directory.
    pub is_dir: bool,
    /// Size in bytes (0 for directories).
    pub size_bytes: u64,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
}

/// Detected full-disk or volume encryption state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionStatus {
    /// No encryption header detected.
    Unencrypted,
    /// Linux LUKS container (`version` 1 or 2).
    Luks {
        /// LUKS header version (`1` or `2`).
        version: u8,
    },
    /// Windows BitLocker (`-FVE-FS-`).
    BitLocker,
    /// macOS APFS FileVault.
    FileVault,
    /// Unlocked or detected `dm-crypt` device-mapper target.
    DmCrypt,
    /// Encryption state could not be determined (e.g. unreadable header).
    Unknown,
}

/// Partition table layout scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionScheme {
    /// GUID Partition Table.
    Gpt,
    /// Master Boot Record (DOS partition table).
    Mbr,
    /// Unpartitioned volume with a filesystem header directly at LBA 0.
    Superfloppy,
    /// Unknown or unreadable partition layout.
    Unknown,
}

/// A parsed MBR or GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionEntry {
    /// 1-based partition index.
    pub index: u32,
    /// Optional partition label (UTF-16LE from GPT).
    pub name: Option<String>,
    /// Human-readable partition type description.
    pub type_name: String,
    /// Optional GPT type GUID string or MBR hex type.
    pub type_guid: Option<String>,
    /// Byte offset from the start of the disk/image.
    pub start_offset: u64,
    /// Partition length in bytes.
    pub size_bytes: u64,
    /// Bootable / active flag (MBR `0x80` or GPT legacy BIOS bootable attribute).
    pub bootable: bool,
    /// Optional probed filesystem name.
    pub filesystem_hint: Option<String>,
}

/// Discovered block device or mounted volume available for inspection/recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveEntry {
    /// Stable device identifier (e.g. `sda1`, `nvme0n1p2`, `C:`).
    pub id: String,
    /// Friendly display name or model/label.
    pub name: String,
    /// Device node path (e.g. `/dev/nvme0n1p2`, `\\.\C:`, `/dev/disk2s1`).
    pub device_path: PathBuf,
    /// Active mount points, if currently mounted.
    pub mount_points: Vec<PathBuf>,
    /// Total capacity in bytes.
    pub total_bytes: u64,
    /// Logical sector size in bytes (typically 512 or 4096).
    pub sector_size: u32,
    /// Detected filesystem type if known.
    pub filesystem: Option<String>,
    /// `true` if device is removable (USB/SD card).
    pub removable: bool,
    /// `Some(true)` if non-rotational SSD/NVMe, `Some(false)` if spinning HDD, `None` if unknown.
    pub is_ssd: Option<bool>,
    /// `true` if this volume hosts the running OS (`/`, `/boot`, `C:\`, etc.).
    pub is_system_volume: bool,
    /// Detected encryption status.
    pub encryption: EncryptionStatus,
    /// Partition scheme if applicable.
    pub scheme: PartitionScheme,
}

/// Detailed inspection report for a drive or disk image file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveInspection {
    /// Summary entry for the inspected source.
    pub drive: DriveEntry,
    /// Parsed MBR/GPT partitions (if partitioned).
    pub partitions: Vec<PartitionEntry>,
    /// Optional formatted sector-0 hex preview.
    pub header_hex: Option<String>,
    /// Safety and hardware warnings (SSD TRIM, system volume, encryption, permissions).
    pub warnings: Vec<String>,
    /// Estimated unallocated bytes if filesystem bitmap could be probed.
    pub free_bytes_estimate: Option<u64>,
    /// Non-fatal permission notice when raw block device inspection was denied under an
    /// unprivileged user session (`None` when the source opened normally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_notice: Option<DrivePermissionNotice>,
}

impl DriveInspection {
    /// Returns `true` if inspecting this source hit a privilege boundary that requires elevation.
    #[must_use]
    pub fn requires_elevation(&self) -> bool {
        self.permission_notice
            .as_ref()
            .is_some_and(|notice| notice.requires_elevation)
    }

    /// Returns the concise access-denied reason when raw inspection was blocked, if any.
    #[must_use]
    pub fn access_denied_reason(&self) -> Option<&str> {
        self.permission_notice
            .as_ref()
            .and_then(|notice| notice.access_denied_reason.as_deref())
    }
}

/// Contiguous byte extent on the source device/image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extent {
    /// Byte offset from the start of the source (or [`Self::SPARSE_OFFSET`] for sparse holes).
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
}

impl Extent {
    /// Sentinel `offset` representing a zero-filled sparse hole with no physical disk backing.
    pub const SPARSE_OFFSET: u64 = u64::MAX;

    /// Creates a sparse (zero-filled) extent of `length` bytes.
    #[must_use]
    pub const fn sparse(length: u64) -> Self {
        Self {
            offset: Self::SPARSE_OFFSET,
            length,
        }
    }

    /// Returns `true` if this extent represents a zero-filled sparse hole.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.offset == Self::SPARSE_OFFSET
    }
}

/// File timestamps recovered from filesystem metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryTimestamps {
    /// Creation / birth timestamp.
    pub created: Option<DateTime<Utc>>,
    /// Content modification timestamp.
    pub modified: Option<DateTime<Utc>>,
    /// Last access timestamp.
    pub accessed: Option<DateTime<Utc>>,
    /// Metadata / MFT entry change timestamp.
    pub mft_changed: Option<DateTime<Utc>>,
}

/// A recoverable file candidate discovered by Tier 3 metadata parsing or Tier 4 carving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCandidate {
    /// Unique candidate ID within a scan session.
    pub id: u64,
    /// Discovery tier (`FilesystemMetadata` or `RawCarving`).
    pub tier: RecoveryTier,
    /// Format or kind name (e.g. `"PNG"`, `"NTFS Deleted File"`, `"MP4"`).
    pub kind: String,
    /// Media category for filtering.
    pub category: MediaCategory,
    /// Suggested file extension without leading dot (e.g. `"png"`, `"pdf"`).
    pub extension: String,
    /// Original filename if recovered from metadata.
    pub original_name: Option<String>,
    /// Reconstructed virtual directory path if available.
    pub virtual_path: Option<String>,
    /// Primary start byte offset on source (0 for inline resident-only files).
    pub offset: u64,
    /// Byte extents storing the file's data on the source.
    pub extents: Vec<Extent>,
    /// Logical file size in bytes.
    pub size_bytes: u64,
    /// Structural validation confidence.
    pub validation: ValidationLevel,
    /// Estimated recoverability health.
    pub recoverability: Recoverability,
    /// Recovered timestamps if available.
    pub timestamps: RecoveryTimestamps,
    /// Optional inline resident payload (e.g. small NTFS `$DATA`), capped to memory budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_data: Option<Vec<u8>>,
}

/// Node in a reconstructed virtual directory hierarchy for Tier 3 undelete results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTreeNode {
    /// Display name of the folder or file.
    pub name: String,
    /// Full reconstructed virtual path.
    pub virtual_path: String,
    /// `true` for directory nodes.
    pub is_dir: bool,
    /// Associated [`RecoveryCandidate::id`] for file leaf nodes.
    pub candidate_id: Option<u64>,
    /// Cumulative size in bytes.
    pub size_bytes: u64,
    /// Child nodes (sorted directories first, then descending by size / ascending by name).
    pub children: Vec<VirtualTreeNode>,
}

/// Configuration for running a Tier 3 + Tier 4 recovery scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryScanConfig {
    /// Path to block device, partition, or `.img` file.
    pub source_path: PathBuf,
    /// Source kind (`Volume` or `Image`).
    pub source_kind: RecoverySourceKind,
    /// Unused-space default vs explicit full-raw carving.
    pub mode: ScanMode,
    /// Media categories to keep.
    pub categories: ScanCategories,
    /// Optional hard cap on candidate count.
    pub max_candidates: Option<usize>,
    /// Optional per-carved-file size cap in bytes.
    pub max_file_size: Option<u64>,
    /// Whether to cache small resident NTFS `$DATA` payloads in candidate DTOs.
    pub include_resident_data: bool,
}

/// Incremental progress update emitted during a recovery scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryScanProgress {
    /// Current phase description (`"metadata"`, `"carving"`, `"tree"`).
    pub phase: String,
    /// Bytes processed so far.
    pub bytes_scanned: u64,
    /// Total target bytes to scan.
    pub total_bytes: u64,
    /// Total candidates found so far.
    pub candidates_found: usize,
    /// Count of unreadable bad-sector ranges encountered.
    pub bad_sector_ranges: usize,
}

/// Final summary returned when a Tier 3 + Tier 4 recovery scan completes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryScanSummary {
    /// Scanned source path.
    pub source_path: PathBuf,
    /// Source kind.
    pub source_kind: RecoverySourceKind,
    /// Detected filesystem label (e.g. `"NTFS"`, `"FAT32"`, `"Unknown"`).
    pub filesystem: String,
    /// Scan mode used.
    pub mode: ScanMode,
    /// Total size of source in bytes.
    pub total_bytes: u64,
    /// Total bytes scanned.
    pub bytes_scanned: u64,
    /// Discovered candidates.
    pub candidates: Vec<RecoveryCandidate>,
    /// Reconstructed virtual directory tree (when metadata entries exist).
    pub virtual_tree: Option<VirtualTreeNode>,
    /// Recorded unreadable sector ranges.
    pub bad_ranges: Vec<Extent>,
    /// Non-fatal warnings (e.g. SSD TRIM note, fallback notices, skipped corrupted records).
    pub warnings: Vec<String>,
    /// `true` if cancelled before full completion.
    pub cancelled: bool,
}

/// Processing state of a byte range in a [`DiskImageMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskImageRangeState {
    /// Successfully read and written to `.img`.
    Finished,
    /// Failed media read; zero-filled in `.img`.
    Unreadable,
    /// Not yet copied.
    Pending,
}

/// Single tracked range in a [`DiskImageMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskImageMapRange {
    /// Byte offset from start of source.
    pub offset: u64,
    /// Byte length of this range.
    pub length: u64,
    /// Current state.
    pub state: DiskImageRangeState,
}

/// Persistent JSON `.map` file enabling pause/resume byte-to-byte disk imaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskImageMap {
    /// Schema version (`1`).
    pub version: u32,
    /// Source device or image path.
    pub source_path: PathBuf,
    /// Destination `.img` path.
    pub image_path: PathBuf,
    /// Total source length in bytes.
    pub total_bytes: u64,
    /// Logical sector size used when subdividing unreadable blocks.
    pub sector_size: u32,
    /// Primary chunk/block size in bytes.
    pub block_size: u64,
    /// Ordered list of contiguous ranges covering `0..total_bytes`.
    pub ranges: Vec<DiskImageMapRange>,
}

/// Incremental progress update emitted during disk imaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskImageProgress {
    /// Total bytes handled (`Finished + Unreadable`).
    pub bytes_done: u64,
    /// Total unreadable bytes zero-filled so far.
    pub bytes_unreadable: u64,
    /// Total bytes in the source.
    pub total_bytes: u64,
    /// Current byte offset being copied.
    pub current_offset: u64,
}

/// Summary returned when [`crate::create_disk_image`] finishes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskImageSummary {
    /// Source path.
    pub source_path: PathBuf,
    /// Output `.img` path.
    pub image_path: PathBuf,
    /// Output `.map` path.
    pub map_path: PathBuf,
    /// Total source length in bytes.
    pub total_bytes: u64,
    /// Bytes successfully written from source (excluding unreadable zero-fills).
    pub bytes_written: u64,
    /// Unreadable bytes zero-filled in the image.
    pub bytes_unreadable: u64,
    /// Coalesced unreadable extents.
    pub bad_ranges: Vec<Extent>,
    /// `true` when zero `Pending` ranges remain.
    pub completed: bool,
    /// `true` if stopped early via cancellation.
    pub cancelled: bool,
}

/// Kind of preview payload generated for a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreviewKind {
    /// Resized PNG thumbnail (max 320×320).
    ImageThumbnailPng,
    /// UTF-8 printable text or metadata snippet.
    TextSnippet,
    /// Formatted hexadecimal + ASCII dump.
    HexDump,
    /// Candidate could not be previewed (e.g. empty or unreadable).
    Unsupported,
}

/// Preview payload returned by [`crate::preview_candidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewPayload {
    /// Candidate ID previewed.
    pub candidate_id: u64,
    /// Preview representation kind.
    pub kind: PreviewKind,
    /// Raw bytes (PNG bytes for `ImageThumbnailPng`, raw sample otherwise).
    pub data: Vec<u8>,
    /// Formatted text for `TextSnippet` or `HexDump`.
    pub text: Option<String>,
    /// Thumbnail width when `kind == ImageThumbnailPng`.
    pub width: Option<u32>,
    /// Thumbnail height when `kind == ImageThumbnailPng`.
    pub height: Option<u32>,
    /// `true` if the candidate exceeded the preview byte cap and was truncated.
    pub truncated: bool,
    /// Optional informational note.
    pub note: Option<String>,
}

/// Per-item outcome of restoring Trash/Snapshot items or exporting carved candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryExportItemResult {
    /// Optional candidate ID (for Tier 3/4 exports).
    pub candidate_id: Option<u64>,
    /// Item label or filename.
    pub label: String,
    /// Description of the source (trash path, snapshot relative path, or offset).
    pub source_desc: String,
    /// Destination path written (or planned in `dry_run`).
    pub destination: Option<PathBuf>,
    /// Bytes written (or planned in `dry_run`).
    pub bytes_written: u64,
    /// `true` if skipped due to `ConflictPolicy::Skip`.
    pub skipped: bool,
    /// `true` if executed in dry-run mode.
    pub dry_run: bool,
    /// Error message if this specific item failed.
    pub error: Option<String>,
}

/// Aggregate summary of a restore or export operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryExportSummary {
    /// Number of items requested.
    pub total_requested: usize,
    /// Number of items restored/exported (or validated in `dry_run`).
    pub succeeded: usize,
    /// Number of items skipped by conflict policy.
    pub skipped: usize,
    /// Number of items that failed.
    pub failed: usize,
    /// Total bytes written (or planned in `dry_run`).
    pub bytes_written: u64,
    /// Whether this was a dry-run preview without filesystem writes.
    pub dry_run: bool,
    /// Individual item outcomes.
    pub items: Vec<RecoveryExportItemResult>,
}

/// Active phase of the 4-phase GNU `ddrescue` imaging engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DdrescuePhase {
    /// Phase 1: Copy healthy blocks while skipping past bad regions.
    Copy,
    /// Phase 2: Trim edges of damaged regions sector-by-sector.
    Trim,
    /// Phase 3: Scrape remaining interior sectors of damaged regions.
    Scrape,
    /// Phase 4: Retry previously unreadable bad sectors.
    Retry,
    /// All phases completed with no remaining non-tried/non-trimmed/non-scraped ranges.
    Finished,
}

impl DdrescuePhase {
    /// Returns the GNU `ddrescue` mapfile status character for this phase.
    #[must_use]
    pub const fn to_gnu_char(self) -> char {
        match self {
            Self::Copy => '?',
            Self::Trim => '*',
            Self::Scrape => '/',
            Self::Retry => '-',
            Self::Finished => '+',
        }
    }

    /// Parses a GNU `ddrescue` mapfile status character into a [`DdrescuePhase`].
    #[must_use]
    pub const fn from_gnu_char(c: char) -> Option<Self> {
        match c {
            '?' => Some(Self::Copy),
            '*' => Some(Self::Trim),
            '/' => Some(Self::Scrape),
            '-' => Some(Self::Retry),
            '+' => Some(Self::Finished),
            _ => None,
        }
    }
}

impl fmt::Display for DdrescuePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Copy => "Copy",
            Self::Trim => "Trim",
            Self::Scrape => "Scrape",
            Self::Retry => "Retry",
            Self::Finished => "Finished",
        };
        f.write_str(s)
    }
}

/// Recovery status of a byte range in a GNU `ddrescue` `.mapfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DdrescueRangeStatus {
    /// `'?'`: Not yet tried.
    NonTried,
    /// `'*'`: Failed block read; waiting to be trimmed from edges.
    NonTrimmed,
    /// `'/'`: Interior between trimmed bad edges; waiting to be scraped sector-by-sector.
    NonScraped,
    /// `'-'`: Confirmed unreadable bad sector(s).
    BadSector,
    /// `'+'`: Successfully rescued and written to `.img`.
    Finished,
}

impl DdrescueRangeStatus {
    /// Returns the GNU `ddrescue` mapfile range character.
    #[must_use]
    pub const fn to_gnu_char(self) -> char {
        match self {
            Self::NonTried => '?',
            Self::NonTrimmed => '*',
            Self::NonScraped => '/',
            Self::BadSector => '-',
            Self::Finished => '+',
        }
    }

    /// Parses a GNU `ddrescue` mapfile range character.
    #[must_use]
    pub const fn from_gnu_char(c: char) -> Option<Self> {
        match c {
            '?' => Some(Self::NonTried),
            '*' => Some(Self::NonTrimmed),
            '/' => Some(Self::NonScraped),
            '-' => Some(Self::BadSector),
            '+' => Some(Self::Finished),
            _ => None,
        }
    }
}

/// Single contiguous byte range in a [`DdrescueMapfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdrescueMapRange {
    /// Byte offset from the start of the source.
    pub offset: u64,
    /// Byte length of this range.
    pub length: u64,
    /// Recovery status of this range.
    pub status: DdrescueRangeStatus,
}

/// Parsed or active GNU `ddrescue` `.mapfile` state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdrescueMapfile {
    /// Current byte offset cursor.
    pub current_pos: u64,
    /// Current or next active phase.
    pub current_phase: DdrescuePhase,
    /// Current pass number within the active phase.
    pub current_pass: u32,
    /// Total byte length of the source image/device.
    pub total_bytes: u64,
    /// Logical sector size in bytes.
    pub sector_size: u32,
    /// Ordered, coalesced domain ranges covering `0..total_bytes`.
    pub ranges: Vec<DdrescueMapRange>,
    /// Preserved `#` comment lines from the mapfile header.
    pub comments: Vec<String>,
}

/// Tunable parameters for the 4-phase GNU `ddrescue` disk imager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DdrescueOptions {
    /// Cluster/block read size in bytes during Phase 1 (`Copy`).
    pub block_size: u64,
    /// Base skip distance in bytes when a read error occurs in Phase 1 (`Copy`).
    pub skip_size: u64,
    /// Maximum retry passes over `BadSector` (`'-'`) sectors in Phase 4 (`Retry`).
    pub max_retries: u32,
    /// Whether to allow imaging when destination backing drive provenance is `Unknown`.
    pub allow_unknown_destination: bool,
}

impl Default for DdrescueOptions {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
            skip_size: 64 * 1024,
            max_retries: 2,
            allow_unknown_destination: false,
        }
    }
}

/// Single spatial bin in a [`BadSectorHeatmap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeatmapBin {
    /// 0-based bin index.
    pub index: usize,
    /// Start byte offset of this bin.
    pub start_offset: u64,
    /// Exact byte length covered by this bin.
    pub length: u64,
    /// Bytes marked `Finished` (`'+'`) in this bin.
    pub good_bytes: u64,
    /// Bytes marked `BadSector` (`'-'`) in this bin.
    pub bad_bytes: u64,
    /// Bytes marked `NonTrimmed` (`'*'`) in this bin.
    pub non_trimmed_bytes: u64,
    /// Bytes marked `NonScraped` (`'/'`) in this bin.
    pub non_scraped_bytes: u64,
    /// Bytes marked `NonTried` (`'?'`) in this bin.
    pub untried_bytes: u64,
}

/// Spatial distribution of rescued, damaged, and pending sectors across a disk image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadSectorHeatmap {
    /// Total source bytes covered.
    pub total_bytes: u64,
    /// Partitioned bins covering `0..total_bytes`.
    pub bins: Vec<HeatmapBin>,
}

/// Incremental progress snapshot emitted by the 4-phase `ddrescue` engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdrescueProgress {
    /// Active phase.
    pub phase: DdrescuePhase,
    /// Current pass number.
    pub pass: u32,
    /// Bytes rescued so far (`'+'`).
    pub bytes_rescued: u64,
    /// Bytes not yet tried (`'?'`).
    pub bytes_non_tried: u64,
    /// Bytes waiting to be trimmed (`'*'`).
    pub bytes_non_trimmed: u64,
    /// Bytes waiting to be scraped (`'/'`).
    pub bytes_non_scraped: u64,
    /// Bytes confirmed unreadable (`'-'`).
    pub bytes_bad: u64,
    /// Total source size in bytes.
    pub total_bytes: u64,
    /// Current byte offset cursor.
    pub current_offset: u64,
}

/// Final summary returned by the 4-phase GNU `ddrescue` imager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdrescueSummary {
    /// Source device or image path.
    pub source_path: PathBuf,
    /// Output `.img` file path.
    pub image_path: PathBuf,
    /// Output GNU `.mapfile` path.
    pub mapfile_path: PathBuf,
    /// Total source size in bytes.
    pub total_bytes: u64,
    /// Total rescued bytes (`'+'`).
    pub bytes_rescued: u64,
    /// Total bad bytes (`'-'`).
    pub bytes_bad: u64,
    /// Remaining non-trimmed bytes (`'*'`).
    pub bytes_non_trimmed: u64,
    /// Remaining non-scraped bytes (`'/'`).
    pub bytes_non_scraped: u64,
    /// Remaining non-tried bytes (`'?'`).
    pub bytes_non_tried: u64,
    /// Ordered list of phases completed during execution.
    pub phases_completed: Vec<DdrescuePhase>,
    /// Number of retry passes executed in Phase 4.
    pub retries_performed: u32,
    /// Coalesced unreadable extents (`BadSector`).
    pub bad_ranges: Vec<Extent>,
    /// 64-bin bad-sector heatmap.
    pub heatmap: BadSectorHeatmap,
    /// `true` if all ranges are either `Finished` or `BadSector` and retries completed.
    pub completed: bool,
    /// `true` if stopped early via cancellation.
    pub cancelled: bool,
}

/// Source mechanism that discovered a partition candidate during lost partition search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PartitionDiscoverySource {
    /// Active primary GUID Partition Table (LBA 1).
    PrimaryGpt,
    /// Backup GUID Partition Table (last LBA).
    BackupGpt,
    /// Master Boot Record partition table (LBA 0).
    Mbr,
    /// Unreferenced filesystem superblock / boot sector found by signature scan.
    FilesystemSignatureScan,
}

/// Status of a discovered partition candidate relative to the live partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LostPartitionStatus {
    /// Referenced in the live primary MBR or primary GPT.
    Existing,
    /// Not referenced in any live partition table; discovered via signature scan.
    DeletedOrLost,
    /// Recovered from a valid Backup GPT while the primary GPT was missing or damaged.
    BackupTableRecovered,
}

/// Confidence level for a discovered partition candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PartitionConfidence {
    /// Validated CRC32 table entry or full filesystem geometry match.
    High,
    /// Partial metadata match or heuristic size estimate.
    Medium,
    /// Weak or unverified signature match.
    Low,
}

/// A partition discovered during strictly read-only lost partition search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostPartitionCandidate {
    /// 1-based candidate index.
    pub index: u32,
    /// Byte offset from the start of the disk/image.
    pub start_offset: u64,
    /// Partition length in bytes.
    pub size_bytes: u64,
    /// Detected filesystem name (e.g. `"NTFS"`, `"FAT32"`, `"ext4"`, `"APFS"`).
    pub filesystem: String,
    /// Optional volume label or GPT partition name.
    pub label: Option<String>,
    /// Table or scanner that discovered this partition.
    pub scheme_source: PartitionDiscoverySource,
    /// Relationship to the live partition table.
    pub status: LostPartitionStatus,
    /// Discovery confidence level.
    pub confidence: PartitionConfidence,
    /// Diagnostic notes about discovery or geometry validation.
    pub notes: Vec<String>,
}

/// Report returned by strictly read-only lost partition search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostPartitionReport {
    /// Inspected source path.
    pub source_path: PathBuf,
    /// Total source length in bytes.
    pub total_bytes: u64,
    /// Logical sector size in bytes.
    pub sector_size: u32,
    /// Partition scheme detected at the beginning of the disk/image.
    pub primary_scheme: PartitionScheme,
    /// `true` if a valid CRC32-verified Backup GPT was found at the end of the source.
    pub backup_gpt_valid: bool,
    /// Discovered existing, backup-recovered, and deleted/lost partitions.
    pub partitions: Vec<LostPartitionCandidate>,
    /// Non-fatal warnings encountered during inspection.
    pub warnings: Vec<String>,
    /// Explicit notice confirming strict read-only inspection without modifying partition tables.
    pub read_only_notice: String,
}
